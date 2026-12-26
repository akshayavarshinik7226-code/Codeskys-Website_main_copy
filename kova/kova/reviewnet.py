"""Network side of the review engine (kova.reviewengine): what a review measures over the network.

* ``authorize(conn, cfg, project, url)`` decides whether a URL may be probed at all. Reviews only ever probe
  addresses Codeskys itself recorded for the project (its deployment URL, its hosted site address, its verified
  custom domains), never a URL typed by a person, and only on hosts Codeskys serves: the sites / app domains, the
  public URL of this server, the project's verified domains, or, for the local Docker backend, the loopback app
  ports and this server's own ``/live/`` pages (the same rule as ``kova.monitor``).
* ``fetch(...)`` performs one GET/HEAD. Public hosts are resolved once, every address must be public (no private,
  loopback, link-local, metadata or reserved ranges, ``kova.outhooks.checked_target``) and the connection goes to
  the address that passed the check, so DNS rebinding cannot swap in an internal address. Redirects are never
  followed here; the caller decides, and a redirect target goes through ``authorize`` again. Bodies are read up to
  ``MAX_BODY`` bytes and are never stored by the engine (only their size and the markers it looks for).
* ``tls_info(...)`` makes a real TLS handshake with certificate verification and reports the certificate's
  validity dates, issuer and the exact verification error.
* ``osv_query`` / ``latest_versions`` ask the public advisory database (OSV.dev, the database pip-audit and
  npm audit draw on) and the package registries (PyPI, npm) about exact package versions. Only package names and
  versions leave this server; fixed hosts, no user input in the host part.
* ``run_isolated_audit`` runs pip-audit / npm audit in a throw-away Docker container when a Docker engine is
  available: only the manifest and lock file are mounted (read-only), never the project's code; no privileges,
  CPU / memory / process / time limits, read-only root filesystem, nothing installed into this backend.
"""
from __future__ import annotations

import json
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit

import requests

MAX_BODY = 512 * 1024
USER_AGENT = "Codeskys-Review/1 (+read-only deployment review)"
OSV_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
PYPI_URL = "https://pypi.org/pypi/{name}/json"
NPM_URL = "https://registry.npmjs.org/{name}/latest"
AUDIT_TIMEOUT = 180


class ProbeRefused(Exception):
    """The URL may not be probed (not an address of this project, or not a public / approved host)."""


# ---------------------------------------------------------------------------------------------- authorization

def approved_hosts(conn, cfg, project) -> set:
    """Host names Codeskys serves for this project (lower case)."""
    from .engine import coolify_settings
    hosts = set()
    for key in ("SITES_DOMAIN", "STATIC_SITES_DOMAIN"):
        domain = (cfg.get(key) or "").strip(".").lower()
        if domain:
            hosts.add(f"{project['slug']}.{domain}")
    public = urlsplit(cfg.get("PUBLIC_URL") or "").hostname
    if public:
        hosts.add(public.lower())
    try:
        base = (coolify_settings(conn, cfg).get("base_domain") or "").strip(".").lower()
    except Exception:          # settings table missing in a bare test database
        base = ""
    if base:
        hosts.add(f"*.{base}")
    for r in conn.execute("SELECT hostname FROM domains WHERE project_id = ? AND status IN ('verified','active')",
                          (project["id"],)).fetchall():
        hosts.add(r["hostname"].lower())
    return hosts


def _host_approved(host: str, hosts: set) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(host == h or (h.startswith("*.") and host.endswith(h[1:]) and host != h[2:]) for h in hosts)


def authorize(conn, cfg, project, url: str) -> dict:
    """{"url", "address", "local"} for a URL a review may probe, else ProbeRefused (with a safe message)."""
    from .monitor import _local_app_url
    from .outhooks import HookError, checked_target
    url = (url or "").strip()
    if url.startswith("/"):
        base = (cfg.get("PUBLIC_URL") or "").rstrip("/")
        if not base:
            raise ProbeRefused("The deployment address is relative and this server has no public URL configured.")
        url = base + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise ProbeRefused("The recorded address is not a plain http(s) URL.")
    if _local_app_url(cfg, url):
        return {"url": url, "address": "127.0.0.1", "local": True}
    if not _host_approved(parts.hostname, approved_hosts(conn, cfg, project)):
        raise ProbeRefused(f"{parts.hostname} is not a host Codeskys serves for this project, so it is not probed.")
    allow_private = bool(cfg.get("MONITOR_ALLOW_PRIVATE"))
    try:
        # checked_target only accepts https; the http:// variant of an approved host is checked the same way.
        _, addresses = checked_target(url.replace("http://", "https://", 1) if parts.scheme == "http" else url,
                                      allow_private)
    except HookError as exc:
        raise ProbeRefused(str(exc).replace("Webhooks cannot be sent to", "Reviews do not probe")
                           .replace("Webhook URLs", "Probed URLs")) from None
    return {"url": url, "address": addresses[0] if addresses else None, "local": False}


# ---------------------------------------------------------------------------------------------- HTTP

def fetch(target: dict, method: str = "GET", timeout: float = 10.0, path: str | None = None) -> dict:
    """One request to an authorized ``target`` (from ``authorize``). Never raises for network problems:
    {"ok": bool, "status", "headers", "body" (bytes, at most MAX_BODY), "bytes", "truncated", "ttfb_ms",
    "total_ms", "error", "error_kind"}."""
    import certifi
    import urllib3
    url = urljoin(target["url"], path) if path else target["url"]
    parts = urlsplit(url)
    https = parts.scheme == "https"
    port = parts.port or (443 if https else 80)
    connect_to = target.get("address") or parts.hostname
    kw = {"port": port, "retries": False, "maxsize": 1, "timeout": urllib3.Timeout(connect=timeout, read=timeout)}
    if https:
        pool = urllib3.HTTPSConnectionPool(connect_to, server_hostname=parts.hostname, assert_hostname=parts.hostname,
                                           cert_reqs="CERT_REQUIRED", ca_certs=certifi.where(), **kw)
    else:
        pool = urllib3.HTTPConnectionPool(connect_to, **kw)
    host = parts.hostname if port == (443 if https else 80) else f"{parts.hostname}:{port}"
    req_path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    out = {"ok": False, "url": url, "status": None, "headers": {}, "body": b"", "bytes": 0, "truncated": False,
           "ttfb_ms": None, "total_ms": None, "error": "", "error_kind": ""}
    started = time.monotonic()
    try:
        r = pool.urlopen(method, req_path, headers={"Host": host, "User-Agent": USER_AGENT, "Accept": "*/*",
                                                    "Accept-Encoding": "gzip, deflate"},
                         redirect=False, retries=False, preload_content=False, decode_content=False)
        out["ttfb_ms"] = int((time.monotonic() - started) * 1000)
        body = b""
        if method != "HEAD":
            for chunk in r.stream(64 * 1024, decode_content=False):
                body += chunk
                if len(body) > MAX_BODY:
                    out["truncated"] = True
                    body = body[:MAX_BODY]
                    break
        r.release_conn()
        out.update(ok=True, status=r.status, headers={k.lower(): v for k, v in r.headers.items()}, bytes=len(body))
        enc = out["headers"].get("content-encoding", "")
        out["wire_bytes"] = len(body)
        try:
            if enc in ("gzip", "deflate") and body and not out["truncated"]:
                import zlib
                body = zlib.decompress(body, 16 + zlib.MAX_WBITS if enc == "gzip" else zlib.MAX_WBITS)
        except Exception:
            pass
        out["body"] = body
    except urllib3.exceptions.SSLError as exc:
        out.update(error=_tls_reason(exc), error_kind="tls")
    except (urllib3.exceptions.ConnectTimeoutError, urllib3.exceptions.ReadTimeoutError):
        out.update(error=f"no answer within {timeout:g} s", error_kind="timeout")
    except urllib3.exceptions.NewConnectionError:
        out.update(error="connection refused or host unreachable", error_kind="connect")
    except urllib3.exceptions.HTTPError as exc:
        out.update(error=exc.__class__.__name__, error_kind="http")
    except OSError as exc:
        out.update(error=exc.__class__.__name__, error_kind="connect")
    finally:
        out["total_ms"] = int((time.monotonic() - started) * 1000)
        pool.close()
    return out


def _tls_reason(exc) -> str:
    text = str(exc)
    for marker in ("certificate has expired", "self-signed certificate", "self signed certificate",
                   "unable to get local issuer certificate", "Hostname mismatch", "hostname mismatch",
                   "certificate is not yet valid", "wrong version number", "handshake failure"):
        if marker.lower() in text.lower():
            return "TLS: " + marker
    return "TLS handshake or certificate verification failed"


# ---------------------------------------------------------------------------------------------- TLS

def tls_info(host: str, address: str | None, port: int = 443, timeout: float = 10.0) -> dict:
    """Verified TLS handshake. {"valid": bool, "error", "not_before", "not_after", "days_left", "issuer",
    "subject", "san", "protocol"}."""
    ctx = ssl.create_default_context()
    try:
        import certifi
        ctx.load_verify_locations(certifi.where())
    except Exception:
        pass
    out = {"valid": False, "error": "", "not_before": None, "not_after": None, "days_left": None, "issuer": "",
           "subject": "", "san": [], "protocol": ""}
    try:
        with socket.create_connection((address or host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                out["protocol"] = tls.version() or ""
    except ssl.SSLCertVerificationError as exc:
        out["error"] = f"certificate rejected: {exc.verify_message or 'verification failed'}"
        return out
    except ssl.SSLError as exc:
        out["error"] = f"TLS handshake failed ({exc.reason or exc.__class__.__name__})"
        return out
    except socket.timeout:
        out["error"] = f"no TLS answer on port {port} within {timeout:g} s"
        return out
    except OSError as exc:
        out["error"] = f"cannot connect to port {port} ({exc.__class__.__name__})"
        return out
    nb = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc)
    na = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    flat = lambda seq: ", ".join(f"{k}={v}" for rdn in seq for k, v in rdn)
    out.update(valid=True, not_before=nb.isoformat(timespec="seconds"), not_after=na.isoformat(timespec="seconds"),
               days_left=(na - datetime.now(timezone.utc)).days, issuer=flat(cert.get("issuer", ()))[:200],
               subject=flat(cert.get("subject", ()))[:200],
               san=[v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:10])
    return out


# ---------------------------------------------------------------------------------------------- advisories

def osv_query(packages: list, timeout: float = 15.0) -> dict:
    """{(ecosystem, name, version): [{"id", "summary", "severity", "fixed", "aliases"}]} for exact versions.
    ``packages``: [(ecosystem "PyPI"|"npm", name, version)]. Raises requests.RequestException when OSV cannot
    be reached (the caller reports the check as ERROR, never as clean)."""
    out = {p: [] for p in packages}
    for i in range(0, len(packages), 500):
        chunk = packages[i:i + 500]
        body = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]}
        r = requests.post(OSV_URL, json=body, timeout=timeout, headers={"User-Agent": USER_AGENT})
        r.raise_for_status()
        results = r.json().get("results") or []
        for pkg, res in zip(chunk, results):
            out[pkg] = [{"id": v.get("id")} for v in (res or {}).get("vulns") or [] if v.get("id")]
    ids = sorted({v["id"] for vs in out.values() for v in vs})[:60]

    def detail(vid):
        try:
            r = requests.get(OSV_VULN_URL + quote(vid), timeout=timeout, headers={"User-Agent": USER_AGENT})
            return vid, (r.json() if r.status_code == 200 else {})
        except (requests.RequestException, ValueError):
            return vid, {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        details = dict(pool.map(detail, ids))
    for (eco, name, _version), vulns in out.items():
        for v in vulns:
            d = details.get(v["id"]) or {}
            v["summary"] = (d.get("summary") or d.get("details") or "")[:240]
            v["aliases"] = [a for a in d.get("aliases") or [] if a.startswith(("CVE-", "GHSA-"))][:3]
            v["severity"] = _osv_severity(d)
            fixed = []
            for aff in d.get("affected") or []:
                if (aff.get("package") or {}).get("name", "").lower() != name.lower():
                    continue
                for rng in aff.get("ranges") or []:
                    fixed += [ev["fixed"] for ev in rng.get("events") or [] if ev.get("fixed")]
            v["fixed"] = sorted(set(fixed))[:3]
    return {pkg: dedupe_aliases(vulns) for pkg, vulns in out.items()}


def dedupe_aliases(vulns: list) -> list:
    """One entry per vulnerability: OSV lists the same issue under several ids (GHSA-…, PYSEC-…, CVE-…). The record
    that states a severity is kept; the other ids are added to its aliases."""
    kept = []
    for v in sorted(vulns, key=lambda v: (not v.get("severity"), v.get("id", ""))):
        names = {v.get("id")} | set(v.get("aliases") or [])
        twin = next((k for k in kept if names & ({k.get("id")} | set(k.get("aliases") or []))), None)
        if twin is None:
            kept.append(v)
        else:
            twin["aliases"] = sorted((set(twin.get("aliases") or []) | names) - {twin.get("id")})[:4]
            twin["fixed"] = twin.get("fixed") or v.get("fixed") or []
    return kept


def _osv_severity(d: dict) -> str:
    """Severity label from the advisory itself (database_specific.severity, as GitHub publishes it); "" when
    the advisory does not state one. CVSS vectors are not converted into invented scores."""
    label = str(((d.get("database_specific") or {}).get("severity") or "")).lower()
    return {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}.get(label, "")


def latest_versions(packages: list, timeout: float = 8.0) -> dict:
    """{(ecosystem, name): latest version or None} from PyPI / the npm registry (at most 40 packages)."""
    def one(pkg):
        eco, name = pkg
        url = (PYPI_URL if eco == "PyPI" else NPM_URL).format(name=quote(name, safe="@"))
        try:
            r = requests.get(url, timeout=timeout, headers={"User-Agent": USER_AGENT})
            if r.status_code != 200:
                return pkg, None
            data = r.json()
            return pkg, (data.get("info") or {}).get("version") if eco == "PyPI" else data.get("version")
        except (requests.RequestException, ValueError):
            return pkg, None
    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(pool.map(one, packages[:40]))


# ---------------------------------------------------------------------------------------------- isolated tools

def docker_available(cfg) -> str | None:
    """The docker binary when a Docker engine answers and isolated scanning is allowed, else None."""
    if not cfg.get("REVIEW_DOCKER_AUDIT", True):
        return None
    binary = shutil.which("docker")
    if not binary:
        return None
    try:
        r = subprocess.run([binary, "version", "--format", "{{.Server.Version}}"], capture_output=True, text=True,
                           timeout=8)
        return binary if r.returncode == 0 and r.stdout.strip() else None
    except (OSError, subprocess.SubprocessError):
        return None


def run_isolated_audit(cfg, tool: str, files: dict) -> dict:
    """Run ``pip-audit`` or ``npm audit`` on ``files`` ({name: text}: only the manifest / lock file) in a
    disposable container. {"ran": bool, "returncode", "report" (parsed JSON or None), "error"}."""
    binary = docker_available(cfg)
    if not binary:
        return {"ran": False, "error": "no Docker engine is available to this server for isolated scanning"}
    work = Path(tempfile.mkdtemp(prefix="codeskys-review-"))
    try:
        for name, text in files.items():
            (work / name).write_text(text, encoding="utf-8")
        if tool == "pip-audit":
            image = cfg.get("REVIEW_PY_IMAGE") or "python:3.12-slim"
            # --no-deps --disable-pip: only the exact pins listed are audited; nothing is downloaded or built,
            # so no package code ever runs. pip-audit itself is installed inside the throw-away container.
            script = ("pip install --quiet --no-cache-dir --disable-pip-version-check pip-audit==2.7.3 >/dev/null 2>&1 "
                      "&& pip-audit --no-deps --disable-pip --progress-spinner off -f json -r /src/requirements.txt")
            env = ["-e", "HOME=/tmp", "-e", "PIP_CACHE_DIR=/tmp/pip", "-e", "PYTHONUSERBASE=/tmp/py",
                   "-e", "PATH=/tmp/py/bin:/usr/local/bin:/usr/bin:/bin"]
            script = script.replace("pip install", "pip install --user")
        else:
            image = cfg.get("REVIEW_NODE_IMAGE") or "node:20-bookworm-slim"
            # --package-lock-only: reads the lock file; no install, no lifecycle scripts.
            script = "cd /tmp/w && cp /src/* . && npm audit --json --package-lock-only --ignore-scripts"
            env = ["-e", "HOME=/tmp", "-e", "npm_config_cache=/tmp/npm", "-e", "npm_config_update_notifier=false"]
        args = [binary, "run", "--rm", "--network", "bridge", "--memory", "512m", "--cpus", "1", "--pids-limit", "256",
                "--read-only", "--tmpfs", "/tmp:rw,size=256m,exec", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--user", "65534:65534",
                "-v", f"{work}:/src:ro", *env, image, "sh", "-c",
                ("mkdir -p /tmp/w && " if tool != "pip-audit" else "") + script]
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=AUDIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            return {"ran": False, "error": f"{tool} did not finish within {AUDIT_TIMEOUT} s"}
        except OSError as exc:
            return {"ran": False, "error": f"{tool} could not be started ({exc.__class__.__name__})"}
        try:
            report = json.loads(r.stdout[r.stdout.find("{"):]) if "{" in r.stdout else None
        except ValueError:
            report = None
        if report is None:
            return {"ran": False, "returncode": r.returncode,
                    "error": f"{tool} produced no report (exit {r.returncode}): {(r.stderr or '').strip()[-200:]}"}
        return {"ran": True, "returncode": r.returncode, "report": report, "error": ""}
    finally:
        shutil.rmtree(work, ignore_errors=True)
