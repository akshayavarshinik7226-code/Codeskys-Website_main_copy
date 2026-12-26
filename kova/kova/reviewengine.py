"""Review engine: runs independent, evidence-producing checks against one project and stores every result.

A review is a row in ``project_reviews`` (engine 2) that moves ``queued`` -> ``running`` -> ``completed`` /
``failed`` / ``cancelled`` on the durable job queue (``kova.jobs``, job kind ``review``). Each check registered
in ``kova.reviewchecks`` runs on its own, inside a try/except, and is stored in ``review_checks`` with:

* a status: PASSED, FAILED, WARNING, SKIPPED (with the reason: not applicable to this project, or not possible
  here), ERROR (the check itself could not execute; never turned into a pass), RUNNING while it runs;
* the actual result, its evidence (secret values are never part of it), the recommended solution and its
  execution time.

FAILED and WARNING checks produce findings (``review_findings``) that carry the severity; severity counts are
counted from findings. ``overall`` is computed only from the stored check results (``overall_status``): a review
whose mandatory checks failed or could not execute is never reported as passed.

A review is read-only: checks SELECT from the project's tables and make GET/HEAD requests to the project's own
recorded addresses (``kova.reviewnet``); they never change source, settings, environment variables or the running
application. Uploaded code is never executed: the source is read from the stored archive (or fetched file by file
from the Git provider), and dependency audits run in an isolated container or against the public advisory
database with package names and versions only.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import traceback
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from .db import utcnow
from .jobs import enqueue, handler
from .security import redact

ENGINE_VERSION = 2
STATUSES = ("PASSED", "FAILED", "WARNING", "SKIPPED", "ERROR", "RUNNING")
SEVERITIES = ("critical", "high", "medium", "low", "info")
CATEGORIES = (("project_structure", "Project Structure"), ("configuration", "Configuration"),
              ("deployment", "Deployment"), ("security", "Security"), ("dependencies", "Dependencies"),
              ("application_health", "Application Health"), ("performance", "Performance"))
CATEGORY_LABELS = dict(CATEGORIES)
REVIEW_TIMEOUT = 300           # seconds for one whole review; checks not started by then are SKIPPED
MAX_TEXT = 512 * 1024          # bytes of one source file the engine reads
UNKNOWN = "UNKNOWN"


class ReviewBusy(Exception):
    def __init__(self, review_id):
        super().__init__(f"Review #{review_id} is still running for this project.")
        self.review_id = review_id


# ---------------------------------------------------------------------------------------------- check model

@dataclass
class Finding:
    title: str
    description: str = ""
    evidence: list = field(default_factory=list)
    file: str | None = None
    line: int | None = None
    severity: str | None = None          # None: the check's severity
    impact: str = ""
    recommendation: str = ""
    doc_url: str | None = None
    rule_id: str | None = None


@dataclass
class Outcome:
    status: str
    result: str
    evidence: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    severity: str | None = None
    applicable: bool = True


def passed(result, evidence=()):
    return Outcome("PASSED", result, list(evidence))


def failed(result, evidence=(), findings=None, severity=None):
    return Outcome("FAILED", result, list(evidence), findings or [], severity)


def warning(result, evidence=(), findings=None, severity=None):
    return Outcome("WARNING", result, list(evidence), findings or [], severity)


def not_applicable(reason):
    """SKIPPED because the check does not apply to this project (never a pass, never counted against it)."""
    return Outcome("SKIPPED", "Not applicable: " + reason, applicable=False)


def unavailable(reason, evidence=()):
    """SKIPPED because the check applies but could not be carried out here (counts as not verified)."""
    return Outcome("SKIPPED", "Not checked: " + reason, list(evidence))


@dataclass
class Check:
    id: str
    rule: str
    name: str
    category: str
    severity: str
    description: str
    recommendation: str
    fn: Callable
    mandatory: bool = False
    impact: str = ""
    doc_url: str | None = None


REGISTRY: list = []


def check(id, *, rule, name, category, severity, description, recommendation="", mandatory=False, impact="",
          doc_url=None):
    assert category in CATEGORY_LABELS and severity in SEVERITIES

    def register(fn):
        REGISTRY.append(Check(id, rule, name, category, severity, description, recommendation, fn, mandatory,
                              impact, doc_url))
        return fn
    return register


def checks() -> list:
    from . import reviewchecks  # noqa: F401  (registers the checks)
    order = {c: i for i, (c, _) in enumerate(CATEGORIES)}
    return sorted(REGISTRY, key=lambda c: order[c.category])     # stable: definition order inside a category


# ---------------------------------------------------------------------------------------------- source views

class SourceView:
    """The project's source as the review sees it: relative paths (from the top of the upload or repository)
    and a bounded reader. Nothing is extracted to disk and nothing is executed."""

    def __init__(self, kind, origin, files: dict, reader, complete=True, zip_path=None, deployment=None):
        self.kind, self.origin, self.files, self._reader = kind, origin, files, reader
        self.complete, self.zip_path, self.deployment = complete, zip_path, deployment
        self._cache = {}
        self.root_dir = ""                # application root inside the source (set by the context)

    def read(self, path: str):
        if path not in self._cache:
            self._cache[path] = self._reader(path) if path in self.files else None
        return self._cache[path]

    # application-relative view (the folder that is deployed)
    @property
    def app_files(self) -> set:
        pre = self.root_dir + "/" if self.root_dir else ""
        return {p[len(pre):] for p in self.files if p.startswith(pre)}

    def app_read(self, path: str):
        return self.read((self.root_dir + "/" if self.root_dir else "") + path)

    def app_path(self, path: str) -> str:
        return (self.root_dir + "/" if self.root_dir else "") + path


def upload_source(cfg, conn, project) -> tuple:
    """(SourceView, None) for the stored archive of the production deployment (else the newest one), or
    (None, reason)."""
    from .uploads import _members, _source_root, upload_root
    folder = upload_root(cfg) / str(project["id"])
    rows = conn.execute("SELECT id, number, status, commit_sha FROM deployments WHERE project_id = ? ORDER BY id DESC",
                        (project["id"],)).fetchall()
    arts = []
    for d in rows:
        path = folder / f"{d['id']}.snapshot.zip"
        if not path.is_file():
            path = folder / f"{d['id']}.zip"
        if path.is_file():
            arts.append((d, path))
    if not arts:
        return None, "no deployment archive is stored for this project (none was uploaded yet, or it was removed at expiry)"
    dep, path = next(((d, p) for d, p in arts if d["id"] == project["current_deployment_id"]), arts[0])
    try:
        with zipfile.ZipFile(path) as zf:
            kept = _members(zf)
    except (zipfile.BadZipFile, OSError) as exc:
        return None, f"the stored archive of deployment #{dep['number']} cannot be read ({exc.__class__.__name__})"
    root = _source_root([n for n, _ in kept])
    infos = {n[len(root):]: i for n, i in kept if n.startswith(root) and n[len(root):]}

    def reader(rel):
        info = infos.get(rel)
        if info is None or info.file_size > MAX_TEXT:
            return None
        try:
            with zipfile.ZipFile(path) as zf:
                return zf.read(info).decode("utf-8", errors="replace")
        except (zipfile.BadZipFile, OSError, RuntimeError):
            return None
    view = SourceView("upload", f"upload archive of deployment #{dep['number']}",
                      {r: i.file_size for r, i in infos.items()}, reader, True, path, dict(dep))
    view.infos = infos
    return view, None


_GIT_TEXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg",
             ".env", ".txt", ".html", ".php", ".sh", ".conf", ".properties")
GIT_FETCH_LIMIT = 60


def git_source(cfg, conn, project) -> tuple:
    """(SourceView, None) of the project's Git repository (file list + up to GIT_FETCH_LIMIT files read through
    the provider API), or (None, reason)."""
    from . import analyzer
    from .gitinfo import GitError, _Remote, parse_repo
    if not cfg.get("GIT_LOOKUPS", True):
        return None, "repository lookups are turned off on this server (KOVA_GIT_LOOKUPS=0)"
    if not project["repo_url"]:
        return None, "the project has no repository URL"
    try:
        info = parse_repo(project["repo_url"])
    except GitError as exc:
        return None, str(exc)
    if info["provider"] not in ("github", "gitlab", "bitbucket"):
        return None, "only GitHub, GitLab and Bitbucket repositories can be read file by file"
    token = None
    if project["git_account_id"]:
        row = conn.execute("SELECT token_cipher FROM git_accounts WHERE id = ?", (project["git_account_id"],)).fetchone()
        if row is not None and cfg.get("ENCRYPTION_KEY"):
            try:
                from .crypto import Secrets
                token = Secrets(cfg["ENCRYPTION_KEY"]).decrypt(row["token_cipher"])
            except Exception:
                token = None
    ref = project["branch"] or "main"
    remote = _Remote(info, ref, token, 8.0)
    try:
        paths = remote.paths()
    except GitError as exc:
        return None, str(exc)
    except Exception as exc:          # provider unreachable, rate limited, unexpected answer
        return None, f"the Git provider could not be read ({exc.__class__.__name__})"
    wanted = list(dict.fromkeys(analyzer.wanted_files(set(paths))))
    extra = ["Dockerfile", "docker-compose.yml", "compose.yaml", ".env", "settings.py", "runtime.txt", ".python-version",
             ".nvmrc", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile", "Pipfile.lock"]
    root = (project["root_dir"] or "").strip("/")
    for name in extra:
        for p in (name, f"{root}/{name}" if root else name):
            if p in paths and p not in wanted:
                wanted.append(p)
    rest = [p for p in paths if p.endswith(_GIT_TEXT) and p not in wanted and "node_modules/" not in p
            and not p.startswith((".git/", "venv/", ".venv/"))]
    rest.sort(key=lambda p: (p.count("/"), p))
    fetch = (wanted + rest)[:GIT_FETCH_LIMIT]
    texts = {}
    for p in fetch:
        try:
            texts[p] = remote.read(p)
        except Exception:
            texts[p] = None
    readable_total = len([p for p in paths if p.endswith(_GIT_TEXT) or p in wanted])
    view = SourceView("git", f"{info['provider']} {info['full_name']}@{ref}", {p: None for p in paths},
                      lambda p: texts.get(p), complete=not remote.truncated and len(fetch) >= readable_total)
    view.fetched = sorted(p for p, t in texts.items() if t is not None)
    view.listed_total = len(paths)
    return view, None


# ---------------------------------------------------------------------------------------------- context

class Context:
    """Everything a check needs, computed lazily once per review and shared between checks."""

    def __init__(self, conn, cfg, project, review, settings):
        self.conn, self.cfg, self.project, self.review, self.settings = conn, cfg, dict(project), review, settings
        self._memo = {}

    def memo(self, key, fn):
        if key not in self._memo:
            self._memo[key] = fn()
        return self._memo[key]

    # ---- source
    @property
    def source(self):
        return self.memo("source", self._load_source)[0]

    @property
    def source_reason(self):
        return self.memo("source", self._load_source)[1]

    def _load_source(self):
        if self.project["source_type"] == "upload":
            view, reason = upload_source(self.cfg, self.conn, self.project)
        else:
            view, reason = git_source(self.cfg, self.conn, self.project)
        if view is not None:
            view.root_dir = self._app_root(view)
        return view, reason

    def _app_root(self, view) -> str:
        from . import projectscan
        configured = (self.project["root_dir"] or "").strip("/")
        if configured:
            return configured
        if view.zip_path is not None:
            rep = self.readiness_for(view)
            if rep and rep.get("root_dir") and rep["kind"] in ("application", "static"):
                return rep["root_dir"].strip("/")
        try:
            return projectscan.detect(set(view.files), view.read)[1] or ""
        except Exception:
            return ""

    def readiness_for(self, view):
        def run():
            from . import readiness
            from .uploads import source_builds_enabled
            try:
                builds = source_builds_enabled(self.conn, self.cfg)
            except Exception:
                builds = False
            return readiness.check(view.zip_path, self.cfg, root_dir=self.project["root_dir"] or "", builds=builds)
        return self.memo("readiness", run) if view is not None and view.zip_path is not None else None

    @property
    def readiness(self):
        return self.readiness_for(self.source)

    # ---- deployments
    @property
    def deployments(self):
        return self.memo("deployments", lambda: [dict(r) for r in self.conn.execute(
            "SELECT * FROM deployments WHERE project_id = ? ORDER BY id DESC LIMIT 50", (self.project["id"],))])

    @property
    def latest(self):
        return self.deployments[0] if self.deployments else None

    @property
    def production(self):
        cur = self.project["current_deployment_id"]
        return next((d for d in self.deployments if d["id"] == cur), None)

    def deployment_url(self):
        """(url, None) of the live deployment as Codeskys recorded it, or (None, reason). Never user input."""
        def run():
            from . import engine
            from .uploads import site_url
            prod = self.production
            if prod is None:
                return None, "the project has no production deployment"
            if prod["status"] != "ready":
                return None, f"the production deployment #{prod['number']} is {prod['status']}"
            if prod["provider"] == engine.JOB:
                return None, "this project is a Python job: it produces results, not a website"
            if prod["provider"] == engine.SIMULATOR:
                return None, "the production deployment is simulated (no real application runs)"
            if self.project["source_type"] == "upload" and prod["provider"] == engine.STATIC:
                return site_url(self.cfg, self.project["slug"]), None
            if prod["url"]:
                return prod["url"], None
            return None, "the production deployment has no recorded URL"
        return self.memo("url", run)

    def target(self):
        """(authorized target, None) or (None, reason)."""
        def run():
            from .reviewnet import ProbeRefused, authorize
            url, reason = self.deployment_url()
            if url is None:
                return None, reason
            try:
                return authorize(self.conn, self.cfg, self.project, url), None
            except ProbeRefused as exc:
                return None, str(exc)
        return self.memo("target", run)

    def main_response(self):
        """The live GET of the deployment URL, with the configured retries. None when there is no target."""
        def run():
            from .reviewnet import fetch
            target, _ = self.target()
            if target is None:
                return None
            attempts = []
            for i in range(1 + max(0, int(self.settings["retries"]))):
                r = fetch(target, timeout=float(self.settings["timeout_s"]))
                attempts.append(r)
                if r["ok"] and (r["status"] or 0) < 500:
                    break
                if i < self.settings["retries"]:
                    time.sleep(min(2.0, 0.5 * (i + 1)))
            last = attempts[-1]
            last["attempts"] = len(attempts)
            last["attempt_summary"] = [f"HTTP {a['status']} in {a['total_ms']} ms" if a["ok"] else
                                       f"{a['error']} after {a['total_ms']} ms" for a in attempts]
            return last
        return self.memo("main", run)

    def get_path(self, path, site_relative=True):
        """GET of ``path`` on the deployment (same host as the authorized target). ``site_relative``: ``/x`` means
        ``x`` under the site's own base (a site published at /live/<slug>/ has its /.env at /live/<slug>/.env);
        otherwise ``path`` is from the host root, as a page's own references are. None without a target."""
        from urllib.parse import urljoin, urlsplit
        from .reviewnet import fetch
        target, _ = self.target()
        if target is None:
            return None
        base = target["url"]
        parts = urlsplit(base)
        folder = parts.path[:parts.path.rfind("/") + 1] or "/"
        url = f"{parts.scheme}://{parts.netloc}{folder}{path.lstrip('/')}" if site_relative else urljoin(base, path)
        if urlsplit(url).netloc != urlsplit(base).netloc:
            raise ValueError("a review only requests paths on the deployment's own host")
        return self.memo("path:" + url, lambda: fetch(target, timeout=float(self.settings["timeout_s"]), path=url))

    def time_left(self) -> float:
        return self.review["deadline"] - time.monotonic()


def load_settings(conn, project_id) -> dict:
    row = conn.execute("SELECT * FROM review_settings WHERE project_id = ?", (project_id,)).fetchone()
    if row is None:
        return {"health_path": "", "health_required": False, "essential_paths": [], "timeout_s": 10, "retries": 2}
    return {"health_path": row["health_path"], "health_required": bool(row["health_required"]),
            "essential_paths": [p for p in row["essential_paths"].split("\n") if p.strip()],
            "timeout_s": row["timeout_s"], "retries": row["retries"]}


# ---------------------------------------------------------------------------------------------- status maths

def overall_status(rows) -> str:
    """'failed' | 'incomplete' | 'warnings' | 'passed' from stored check rows (dicts with status, severity,
    mandatory, applicable)."""
    rows = list(rows)
    if any(r["status"] == "FAILED" and r["severity"] in ("critical", "high") for r in rows):
        return "failed"
    if any(r["status"] == "FAILED" and r["mandatory"] for r in rows):
        return "failed"
    if any(r["mandatory"] and (r["status"] in ("ERROR", "RUNNING") or (r["status"] == "SKIPPED" and r["applicable"]))
           for r in rows):
        return "incomplete"
    if not any(r["status"] == "PASSED" for r in rows):
        return "incomplete"
    if any(r["status"] in ("FAILED", "WARNING", "ERROR") for r in rows):
        return "warnings"
    return "passed"


def tally(check_rows, finding_rows) -> dict:
    out = {"total_checks": len(check_rows)}
    for s, col in (("PASSED", "passed_count"), ("FAILED", "failed_count"), ("WARNING", "warning_count"),
                   ("SKIPPED", "skipped_count"), ("ERROR", "error_count")):
        out[col] = sum(1 for r in check_rows if r["status"] == s)
    for sev in SEVERITIES:
        out[f"{sev}_count"] = sum(1 for f in finding_rows if f["severity"] == sev)
    return out


def fingerprint(rule_id, file, title, evidence=None) -> str:
    """Identity of a finding across reviews: the rule, the file and the title (titles name the package, path or
    variable). Evidence is left out: it holds measurements (timings, sizes) that change on every run."""
    key = "|".join([rule_id, file or "", title])
    return hashlib.sha1(key.encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------------------------- lifecycle

def start(conn, project, user_id, rerun_of=None) -> int:
    """Create a queued review and its job. Raises ReviewBusy when one is already queued or running."""
    active = conn.execute("SELECT id FROM project_reviews WHERE project_id = ? AND status IN ('queued','running')",
                          (project["id"],)).fetchone()
    if active is not None:
        raise ReviewBusy(active["id"])
    total = len(checks())
    scope = ",".join(c for c, _ in CATEGORIES)
    try:
        cur = conn.execute(
            "INSERT INTO project_reviews (project_id, status, scope, summary, findings, created_by, created_at, engine, "
            "progress_total, rerun_of) VALUES (?, 'queued', ?, '{}', '[]', ?, ?, ?, ?, ?)",
            (project["id"], scope, user_id, utcnow(), ENGINE_VERSION, total, rerun_of))
    except sqlite3.IntegrityError:            # a concurrent request won the race (unique active index)
        conn.rollback()
        row = conn.execute("SELECT id FROM project_reviews WHERE project_id = ? AND status IN ('queued','running')",
                           (project["id"],)).fetchone()
        raise ReviewBusy(row["id"] if row else 0) from None
    review_id = cur.lastrowid
    # enqueue commits the review row and its job together: a queued review never exists without its job.
    enqueue(conn, "review", {"review_id": review_id}, dedupe_key=f"review:{review_id}", max_attempts=1)
    return review_id


def cancel(conn, review_id) -> str:
    """Cancel a queued review at once; ask a running one to stop before its next check. Returns the status."""
    row = conn.execute("SELECT status FROM project_reviews WHERE id = ?", (review_id,)).fetchone()
    if row is None:
        return ""
    if row["status"] == "queued":
        conn.execute("UPDATE project_reviews SET status = 'cancelled', completed_at = ?, overall = 'incomplete', "
                     "error = 'Cancelled before it started.' WHERE id = ? AND status = 'queued'", (utcnow(), review_id))
        conn.execute("UPDATE jobs SET state = 'cancelled', updated_at = ? WHERE dedupe_key = ? AND state = 'pending'",
                     (utcnow(), f"review:{review_id}"))
        conn.commit()
        return "cancelled"
    if row["status"] == "running":
        conn.execute("UPDATE project_reviews SET cancel_requested = 1 WHERE id = ?", (review_id,))
        conn.commit()
        return "cancelling"
    return row["status"]


def reap_stale(conn, cfg) -> int:
    """Mark reviews whose worker vanished as failed (a restart mid-review, a job that was dropped)."""
    limit = int(cfg.get("REVIEW_TIMEOUT") or REVIEW_TIMEOUT) + 180
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=limit)).isoformat(timespec="seconds")
    n = conn.execute("UPDATE project_reviews SET status = 'failed', overall = 'incomplete', completed_at = ?, "
                     "error = 'The review worker stopped before the review finished. Run it again.' "
                     "WHERE engine >= 2 AND status = 'running' AND started_at < ?", (utcnow(), cutoff)).rowcount
    # Queued, but its job is gone or finished without running it.
    for r in conn.execute("SELECT r.id FROM project_reviews r LEFT JOIN jobs j ON j.dedupe_key = 'review:' || r.id "
                          "WHERE r.status = 'queued' AND (j.id IS NULL OR j.state IN ('failed','done','cancelled'))"
                          ).fetchall():
        n += conn.execute("UPDATE project_reviews SET status = 'failed', overall = 'incomplete', completed_at = ?, "
                          "error = 'The review job was lost before it started. Run it again.' WHERE id = ?",
                          (utcnow(), r["id"])).rowcount
    if n:
        conn.commit()
    return n


def queue_position(conn, review_id) -> int | None:
    job = conn.execute("SELECT id, state FROM jobs WHERE dedupe_key = ?", (f"review:{review_id}",)).fetchone()
    if job is None or job["state"] != "pending":
        return None
    return conn.execute("SELECT COUNT(*) FROM jobs WHERE id < ? AND state IN ('pending','running')",
                        (job["id"],)).fetchone()[0]


def public_hosts(ctx) -> tuple:
    """Host names whose URLs a student may see in results: the project's own authorized public host (never an IP
    address, loopback or internal name: those stay redacted)."""
    import ipaddress
    from urllib.parse import urlsplit
    try:
        target, _ = ctx.target()
    except Exception:
        return ()
    if not target or target["local"]:
        return ()
    host = urlsplit(target["url"]).hostname or ""
    try:
        ipaddress.ip_address(host)
        return ()
    except ValueError:
        return (host,) if "." in host else ()


def scrub(text, hosts=()) -> str:
    """kova.security.redact, except URLs on ``hosts`` (the project's own public address) are kept."""
    import re
    text = str(text or "")
    kept = []
    for host in hosts:
        def keep(m):
            kept.append(m.group(0))
            return f"\x00{len(kept) - 1}\x00"
        text = re.sub(r"https?://" + re.escape(host) + r"(?![\w.-])[^\s\"'<>]*", keep, text)
    text = redact(text)
    for i, value in enumerate(kept):
        text = text.replace(f"\x00{i}\x00", value)
    return text


def _store_check(conn, review_id, c: Check, out: Outcome, started_at, ms, hosts=()) -> tuple:
    redact = lambda t: scrub(t, hosts)  # noqa: E731
    sev = out.severity or c.severity
    if out.status not in STATUSES:
        out = Outcome("ERROR", f"The check returned an unknown status {out.status!r}.")
    evidence = [redact(str(e))[:400] for e in out.evidence][:40]
    conn.execute(
        "UPDATE review_checks SET severity = ?, status = ?, applicable = ?, result = ?, evidence = ?, duration_ms = ?, "
        "finished_at = ? WHERE review_id = ? AND check_id = ?",
        (sev, out.status, 1 if out.applicable else 0, redact(out.result)[:2000], json.dumps(evidence), ms, utcnow(),
         review_id, c.id))
    row_id = conn.execute("SELECT id FROM review_checks WHERE review_id = ? AND check_id = ?",
                          (review_id, c.id)).fetchone()["id"]
    if out.status in ("FAILED", "WARNING"):
        findings = out.findings or [Finding(c.name, out.result, out.evidence)]
        for f in findings[:50]:
            fsev = f.severity or sev
            fev = [redact(str(e))[:400] for e in f.evidence][:30]
            rule = f.rule_id or c.rule
            conn.execute(
                "INSERT INTO review_findings (review_id, check_row_id, rule_id, severity, category, title, description, "
                "evidence, file, line, impact, recommendation, doc_url, fingerprint) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (review_id, row_id, rule, fsev, c.category, redact(f.title)[:200], redact(f.description or out.result)[:2000],
                 json.dumps(fev), f.file, f.line, f.impact or c.impact, f.recommendation or c.recommendation,
                 f.doc_url or c.doc_url, fingerprint(rule, f.file, f.title, fev)))
    return sev, out.status


def run(conn, cfg, review_id, beat=lambda *a: True) -> str:
    """Execute a queued review. Returns its final status. Never raises."""
    row = conn.execute("SELECT * FROM project_reviews WHERE id = ?", (review_id,)).fetchone()
    if row is None or row["status"] not in ("queued", "running"):
        return row["status"] if row else ""
    project = conn.execute("SELECT * FROM projects WHERE id = ?", (row["project_id"],)).fetchone()
    if project is None:
        return ""
    if row["cancel_requested"]:
        cancel(conn, review_id)
        return "cancelled"
    started_wall, started = utcnow(), time.monotonic()
    timeout = int(cfg.get("REVIEW_TIMEOUT") or REVIEW_TIMEOUT)
    plan = checks()
    conn.execute("DELETE FROM review_findings WHERE review_id = ?", (review_id,))     # a restarted job starts over
    conn.execute("DELETE FROM review_checks WHERE review_id = ?", (review_id,))
    conn.execute("UPDATE project_reviews SET status = 'running', started_at = ?, progress_total = ?, progress_done = 0 "
                 "WHERE id = ?", (started_wall, len(plan), review_id))
    for c in plan:
        conn.execute("INSERT INTO review_checks (review_id, check_id, rule_id, name, category, severity, status, mandatory, "
                     "description, recommendation, result) VALUES (?,?,?,?,?,?,'SKIPPED',?,?,?,'Not started yet.')",
                     (review_id, c.id, c.rule, c.name, c.category, c.severity, 1 if c.mandatory else 0, c.description,
                      c.recommendation))
    conn.commit()
    status, error = "completed", None
    try:
        ctx = Context(conn, cfg, project, {"id": review_id, "deadline": started + timeout}, load_settings(conn, project["id"]))
        for i, c in enumerate(plan):
            stop = conn.execute("SELECT cancel_requested FROM project_reviews WHERE id = ?", (review_id,)).fetchone()[0]
            if stop or ctx.time_left() <= 0:
                why = "the review was cancelled before this check ran" if stop else \
                      f"the review reached its {timeout} s time limit before this check ran"
                for rest in plan[i:]:
                    _store_check(conn, review_id, rest, unavailable(why), None, 0)
                status = "cancelled" if stop else "completed"
                error = "Cancelled while running." if stop else f"Time limit of {timeout} s reached; remaining checks were not run."
                break
            at = utcnow()
            conn.execute("UPDATE review_checks SET status = 'RUNNING', started_at = ? WHERE review_id = ? AND check_id = ?",
                         (at, review_id, c.id))
            conn.execute("UPDATE project_reviews SET current_check = ? WHERE id = ?", (c.name, review_id))
            conn.commit()
            t0 = time.monotonic()
            try:
                out = c.fn(ctx)
                if not isinstance(out, Outcome):
                    out = Outcome("ERROR", "The check produced no result.")
            except Exception as exc:          # a broken check is reported as ERROR, never as a pass
                out = Outcome("ERROR", f"The check could not execute: {exc.__class__.__name__}: {str(exc)[:200]}")
                traceback.print_exc()
            _store_check(conn, review_id, c, out, at, int((time.monotonic() - t0) * 1000), public_hosts(ctx))
            conn.execute("UPDATE project_reviews SET progress_done = ? WHERE id = ?", (i + 1, review_id))
            conn.commit()
            beat()
        try:
            from .reviewchecks import facts as project_facts
            facts = project_facts(ctx)
        except Exception:             # the summary must not fail because a heuristic did
            facts = ctx.memo("facts", lambda: {})
        source = ctx.source
        dep_id = source.deployment["id"] if source is not None and source.deployment else \
            (ctx.production or {}).get("id")
    except Exception as exc:                  # the engine itself failed: the review is failed, not completed
        traceback.print_exc()
        status, error, facts, source, dep_id = "failed", f"The review engine stopped: {exc.__class__.__name__}", {}, None, None
        conn.rollback()
        conn.execute("UPDATE review_checks SET status = 'ERROR', result = 'The review stopped before this check finished.' "
                     "WHERE review_id = ? AND status = 'RUNNING'", (review_id,))
    check_rows = [dict(r) for r in conn.execute("SELECT * FROM review_checks WHERE review_id = ?", (review_id,))]
    finding_rows = [dict(r) for r in conn.execute("SELECT * FROM review_findings WHERE review_id = ?", (review_id,))]
    counts = tally(check_rows, finding_rows)
    overall = "incomplete" if status in ("failed", "cancelled") else overall_status(check_rows)
    summary = {"counts": {s: counts[f"{s}_count"] for s in SEVERITIES}, "facts": facts,
               "passed": [f"{r['name']}: {r['result']}" for r in check_rows if r["status"] == "PASSED"],
               "source": {"kind": source.kind, "origin": source.origin, "complete": source.complete} if source else None,
               "source_deployment": ({"id": source.deployment["id"], "number": source.deployment["number"]}
                                     if source is not None and source.deployment else None)}
    legacy = [{"code": f["rule_id"], "severity": f["severity"], "category": f["category"], "title": f["title"],
               "detail": f["description"], "evidence": json.loads(f["evidence"]), "recommendation": f["recommendation"],
               "fix": f["recommendation"], "fingerprint": f["fingerprint"]} for f in finding_rows]
    ms = int((time.monotonic() - started) * 1000)
    conn.execute(
        "UPDATE project_reviews SET status = ?, completed_at = ?, duration_ms = ?, overall = ?, summary = ?, findings = ?, "
        "deployment_id = ?, current_check = NULL, error = ?, " + ", ".join(f"{k} = ?" for k in counts) + " WHERE id = ?",
        (status, utcnow(), ms, overall, json.dumps(summary), json.dumps(legacy), dep_id, error, *counts.values(),
         review_id))
    conn.commit()
    return status


@handler("review")
def _review_job(conn, app_config, payload, beat):
    run(conn, app_config, int(payload.get("review_id") or 0), beat)
