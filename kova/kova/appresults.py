"""Results of a deployed project (``#/projects/<slug>/results``): what the student's deployment actually does.

Two kinds of project (``result_kind``):

* **job**: a Python batch / command-line project run by ``kova.pyjobs`` in an isolated container. Its results
  (steps, exit codes, stdout / stderr, generated files) are served by ``kova.pyjobs`` and shown as before.
* **web**: every other deployed project (static / React sites, Flask, FastAPI, Django, Node.js, Docker). A
  *verification* requests the project's own recorded address and stores what it measured: HTTP status, response
  time, safe response headers, HTTPS and certificate, health endpoint, container status and deployment state. The
  checks are the ones of the review engine (``kova.reviewchecks``), so a verification and a review never disagree;
  the same SSRF rules apply (``kova.reviewnet``: only the project's own addresses, public addresses pinned, no
  private / loopback / metadata targets except the local backend's own app ports).

A verification runs on the job queue (``verify``) and is kept as its own row in ``app_verifications``; older rows
are never overwritten. Build output comes from the deployment log, runtime output from the deployment engine (the
application container's own log) or, for sites Codeskys serves itself, from its request log. When something is not
available the API says so; nothing is filled in.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, jsonify, request

from .auth import current_user, login_required
from .db import audit, get_db, utcnow
from .jobs import enqueue, handler

bp = Blueprint("appresults", __name__, url_prefix="/api")

# The review checks a verification runs: (check id, short label, counts against "passed" when it does not pass)
CHECKS = (("DEP-002", "Deployment status", True), ("DEP-003", "Live URL recorded", True),
          ("DEP-004", "Live URL reachable", True), ("DEP-005", "HTTP response", False),
          ("DEP-006", "No server errors", False), ("HLT-001", "Application availability", True),
          ("DEP-007", "HTTPS", False), ("DEP-008", "TLS certificate", False), ("DEP-009", "HTTP to HTTPS redirect", False),
          ("HLT-002", "Health endpoint", False), ("HLT-003", "Container", False), ("HLT-005", "Ready to serve", True))
SAFE_HEADERS = ("content-type", "content-length", "content-encoding", "cache-control", "date", "last-modified", "etag",
                "server", "location", "strict-transport-security", "x-frame-options", "x-content-type-options",
                "content-security-policy", "referrer-policy", "vary")
VERIFY_TIMEOUT = 120
_ERRORISH = re.compile(r"(?i)\b(error|exception|traceback|fatal|critical|unhandled|panic|failed)\b")


class VerificationBusy(Exception):
    def __init__(self, vid):
        super().__init__(f"Verification #{vid} is still running.")
        self.verification_id = vid


# ---------------------------------------------------------------------------------------------- project kind

def result_kind(conn, cfg, project) -> str:
    """'job' (batch / command-line), 'web' (deployed web application) or 'none' (never deployed)."""
    from .engine import JOB
    from .pyjobs import project_dir
    latest = conn.execute("SELECT provider FROM deployments WHERE project_id = ? ORDER BY id DESC LIMIT 1",
                          (project["id"],)).fetchone()
    if latest is not None and latest["provider"] == JOB:
        return "job"
    try:
        if any(project_dir(cfg, project["id"]).glob("source-*.zip")):
            return "job"
    except OSError:
        pass
    return "web" if latest is not None else "none"


# ---------------------------------------------------------------------------------------------- verification

def start(conn, project, user_id) -> int:
    active = conn.execute("SELECT id FROM app_verifications WHERE project_id = ? AND status IN ('queued','running')",
                          (project["id"],)).fetchone()
    if active is not None:
        raise VerificationBusy(active["id"])
    dep = project["current_deployment_id"]
    try:
        cur = conn.execute("INSERT INTO app_verifications (project_id, deployment_id, status, created_by, created_at) "
                           "VALUES (?,?, 'queued', ?, ?)", (project["id"], dep, user_id, utcnow()))
    except sqlite3.IntegrityError:
        conn.rollback()
        row = conn.execute("SELECT id FROM app_verifications WHERE project_id = ? AND status IN ('queued','running')",
                           (project["id"],)).fetchone()
        raise VerificationBusy(row["id"] if row else 0) from None
    vid = cur.lastrowid
    enqueue(conn, "verify", {"verification_id": vid}, dedupe_key=f"verify:{vid}", max_attempts=1)  # commits both
    return vid


def reap_stale(conn) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=VERIFY_TIMEOUT + 180)).isoformat(timespec="seconds")
    n = conn.execute("UPDATE app_verifications SET status = 'failed', overall = 'incomplete', completed_at = ?, "
                     "error = 'The verification worker stopped before it finished. Run it again.' "
                     "WHERE status = 'running' AND started_at < ?", (utcnow(), cutoff)).rowcount
    for r in conn.execute("SELECT v.id FROM app_verifications v LEFT JOIN jobs j ON j.dedupe_key = 'verify:' || v.id "
                          "WHERE v.status = 'queued' AND (j.id IS NULL OR j.state IN ('failed','done','cancelled'))").fetchall():
        n += conn.execute("UPDATE app_verifications SET status = 'failed', overall = 'incomplete', completed_at = ?, "
                          "error = 'The verification job was lost before it started. Run it again.' WHERE id = ?",
                          (utcnow(), r["id"])).rowcount
    if n:
        conn.commit()
    return n


def run(conn, cfg, vid) -> str:
    """Execute a queued verification. Never raises; returns its final status."""
    from .reviewengine import REGISTRY, Context, Outcome, checks, load_settings, overall_status, public_hosts, scrub
    row = conn.execute("SELECT * FROM app_verifications WHERE id = ?", (vid,)).fetchone()
    if row is None or row["status"] not in ("queued", "running"):
        return row["status"] if row else ""
    project = conn.execute("SELECT * FROM projects WHERE id = ?", (row["project_id"],)).fetchone()
    started = time.monotonic()
    conn.execute("UPDATE app_verifications SET status = 'running', started_at = ? WHERE id = ?", (utcnow(), vid))
    conn.commit()
    status, error = "completed", None
    results, details = [], {}
    try:
        checks()                                               # registers the review checks
        by_id = {c.id: c for c in REGISTRY}
        ctx = Context(conn, cfg, project, {"id": 0, "deadline": started + VERIFY_TIMEOUT}, load_settings(conn, project["id"]))
        ctx._memo["source"] = (None, "a verification does not read the source")
        for cid, label, mandatory in CHECKS:
            c = by_id[cid]
            t0 = time.monotonic()
            try:
                out = c.fn(ctx)
            except Exception as exc:                            # an error is reported, never a pass
                out = Outcome("ERROR", f"The check could not execute: {exc.__class__.__name__}")
            hosts = public_hosts(ctx)
            results.append({"check_id": cid, "name": label, "status": out.status, "applicable": out.applicable,
                            "severity": out.severity or c.severity, "mandatory": mandatory,
                            "result": scrub(out.result, hosts)[:1000],
                            "evidence": [scrub(e, hosts)[:300] for e in out.evidence][:20],
                            "recommendation": c.recommendation, "duration_ms": int((time.monotonic() - t0) * 1000)})
        hosts = public_hosts(ctx)
        url, url_reason = ctx.deployment_url()
        main = ctx._memo.get("main")
        details["url_reason"] = None if url else url_reason
        target, refused = ctx.target()
        details["probe"] = None if target else refused
        if main:
            details["response"] = {
                "reachable": bool(main["ok"]), "status": main["status"], "ttfb_ms": main["ttfb_ms"],
                "total_ms": main["total_ms"], "bytes": main["bytes"], "error": scrub(main["error"], hosts) or None,
                "error_kind": main["error_kind"] or None, "attempts": main.get("attempts"),
                "attempt_summary": [scrub(a, hosts) for a in main.get("attempt_summary", [])],
                "headers": {k: scrub(v, hosts)[:300] for k, v in main["headers"].items() if k in SAFE_HEADERS}}
        tls = ctx._memo.get("tls")
        if tls:
            details["tls"] = {k: tls[k] for k in ("valid", "error", "not_before", "not_after", "days_left", "issuer",
                                                  "subject", "san", "protocol")}
        engine_status = ctx._memo.get("engine_status")
        if engine_status:
            details["container"] = {"status": engine_status[0], "error": scrub(engine_status[1], hosts) or None}
        by = {r["check_id"]: r for r in results}
        overall = overall_status([{"status": r["status"], "severity": r["severity"], "mandatory": r["mandatory"],
                                   "applicable": r["applicable"]} for r in results])
        health = by["HLT-002"]
        health_result = "not_configured" if not health["applicable"] else health["status"].lower()
        https = by["DEP-007"]
        https_result = "not_applicable" if not https["applicable"] else https["status"].lower()
        fields = (url, main["status"] if main and main["ok"] else None, main["total_ms"] if main and main["ok"] else None,
                  https_result, health_result)
    except Exception as exc:
        import traceback
        traceback.print_exc()
        status, error, overall, fields = "failed", f"The verification stopped: {exc.__class__.__name__}", "incomplete", \
            (None, None, None, None, None)
    if status == "completed" and main is not None and not main["ok"]:
        error = details["response"]["error"]
    conn.execute("UPDATE app_verifications SET status = ?, overall = ?, url = ?, http_status = ?, response_ms = ?, "
                 "https_result = ?, health_result = ?, error = ?, checks = ?, details = ?, completed_at = ?, duration_ms = ? "
                 "WHERE id = ?", (status, overall, *fields, error, json.dumps(results), json.dumps(details), utcnow(),
                                  int((time.monotonic() - started) * 1000), vid))
    conn.commit()
    return status


@handler("verify")
def _verify_job(conn, app_config, payload, beat):
    run(conn, app_config, int(payload.get("verification_id") or 0))


def _public(row, full=True) -> dict:
    out = {k: row[k] for k in ("id", "deployment_id", "status", "overall", "http_status", "response_ms", "https_result",
                               "health_result", "error", "created_at", "started_at", "completed_at", "duration_ms")}
    out["url"] = row["url"]
    checks = json.loads(row["checks"] or "[]")
    out["counts"] = {s.lower(): sum(1 for c in checks if c["status"] == s) for s in ("PASSED", "FAILED", "WARNING",
                                                                                      "SKIPPED", "ERROR")}
    if full:
        out["checks"] = checks
        out["details"] = json.loads(row["details"] or "{}")
    return out


# ---------------------------------------------------------------------------------------------- helpers

def _project(slug, need=None):
    from .projects import _load_project
    return _load_project(slug, need)


def _nf(what="Project"):
    return jsonify(error=f"{what} not found."), 404


def _dep_brief(d):
    if d is None:
        return None
    from .projects import _dep_public
    pub = _dep_public(d)
    return {k: pub[k] for k in ("id", "number", "status", "stage", "target", "branch", "commit_sha", "trigger", "provider",
                                "error", "created_at", "started_at", "finished_at", "duration_ms", "is_simulated")}


def _runtime_facts(p):
    """Framework and runtime as detected from the stored source (UNKNOWN when there is no source here)."""
    from .reviewchecks import facts
    from .reviewengine import Context, load_settings
    db = get_db()
    try:
        ctx = Context(db, current_app.config, p, {"id": 0, "deadline": time.monotonic() + 20}, load_settings(db, p["id"]))
        f = facts(ctx)
        return {"framework": f["framework"], "runtime": f["runtime"], "runtime_version": f["runtime_version"],
                "source": f["source"]}
    except Exception:
        from .gitinfo import FRAMEWORKS
        return {"framework": FRAMEWORKS.get(p["framework"], {}).get("name", "UNKNOWN"), "runtime": "UNKNOWN",
                "runtime_version": "UNKNOWN", "source": None}


# ---------------------------------------------------------------------------------------------- API

@bp.get("/projects/<slug>/results")
@login_required
def overview(slug):
    from .projects import live_url
    p = _project(slug)
    if p is None:
        return _nf()
    db, cfg = get_db(), current_app.config
    reap_stale(db)
    kind = result_kind(db, cfg, p)
    latest = db.execute("SELECT * FROM deployments WHERE project_id = ? ORDER BY id DESC LIMIT 1", (p["id"],)).fetchone()
    prod = db.execute("SELECT * FROM deployments WHERE id = ?", (p["current_deployment_id"],)).fetchone() \
        if p["current_deployment_id"] else None
    out = {"kind": kind, "can_run": _project(slug, "developer") is not None, "source_type": p["source_type"],
           "deployments": db.execute("SELECT COUNT(*) FROM deployments WHERE project_id = ?", (p["id"],)).fetchone()[0],
           "latest": _dep_brief(latest), "production": _dep_brief(prod)}
    if kind != "web":
        return jsonify(out)
    out["live_url"] = live_url(p, prod) if prod is not None and prod["status"] == "ready" else None
    out["app_state"] = p["app_state"] or None
    out["paused"] = bool(p["is_paused"])
    out |= _runtime_facts(p)
    last = db.execute("SELECT * FROM app_verifications WHERE project_id = ? ORDER BY id DESC LIMIT 1", (p["id"],)).fetchone()
    done = db.execute("SELECT * FROM app_verifications WHERE project_id = ? AND status = 'completed' ORDER BY id DESC "
                      "LIMIT 1", (p["id"],)).fetchone()
    ok = db.execute("SELECT id, completed_at, http_status, response_ms FROM app_verifications WHERE project_id = ? AND "
                    "http_status IS NOT NULL AND http_status < 500 ORDER BY id DESC LIMIT 1", (p["id"],)).fetchone()
    out["verification"] = _public(done) if done else None
    out["active_verification"] = last["id"] if last is not None and last["status"] in ("queued", "running") else None
    out["last_success"] = dict(ok) if ok else None
    out["verified_current_deployment"] = bool(done and done["deployment_id"] == p["current_deployment_id"])
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
    up = db.execute("SELECT COUNT(*) n, SUM(ok) ok, MAX(CASE WHEN ok = 1 THEN ts END) last_ok, MAX(ts) last FROM "
                    "uptime_checks WHERE project_id = ? AND ts >= ?", (p["id"], since)).fetchone()
    out["uptime_24h"] = {"checks": up["n"], "ok": up["ok"] or 0, "last_ok": up["last_ok"], "last": up["last"]} \
        if up["n"] else None
    return jsonify(out)


@bp.post("/projects/<slug>/results/verify")
@login_required
def verify(slug):
    from .ratelimit import rate_limit
    p = _project(slug, "developer")
    if p is None:
        return _nf()
    db = get_db()
    reap_stale(db)
    if result_kind(db, current_app.config, p) != "web":
        return jsonify(error="Verification applies to deployed web applications. Batch jobs show their run results."), 409
    active = db.execute("SELECT id FROM app_verifications WHERE project_id = ? AND status IN ('queued','running')",
                        (p["id"],)).fetchone()
    if active is not None:
        return jsonify(error=f"Verification #{active['id']} is already running.", verification_id=active["id"]), 409
    if rate_limit(db, f"verify:{p['id']}", limit=20, per_seconds=300):
        return jsonify(error="Verifications are running very frequently for this project. Wait a moment."), 429
    try:
        vid = start(db, p, current_user()["id"])
    except VerificationBusy as exc:
        return jsonify(error=str(exc), verification_id=exc.verification_id), 409
    audit("project.verified", actor_id=current_user()["id"], target=f"verification #{vid}", project_id=p["id"])
    return jsonify(verification=_public(db.execute("SELECT * FROM app_verifications WHERE id = ?", (vid,)).fetchone())), 202


@bp.get("/projects/<slug>/results/verifications")
@login_required
def history(slug):
    p = _project(slug)
    if p is None:
        return _nf()
    reap_stale(get_db())
    rows = get_db().execute("SELECT * FROM app_verifications WHERE project_id = ? ORDER BY id DESC LIMIT 100",
                            (p["id"],)).fetchall()
    return jsonify(verifications=[_public(r, False) for r in rows])


@bp.get("/projects/<slug>/results/verifications/<int:vid>")
@login_required
def verification(slug, vid):
    p = _project(slug)
    if p is None:
        return _nf()
    reap_stale(get_db())
    row = get_db().execute("SELECT * FROM app_verifications WHERE id = ? AND project_id = ?", (vid, p["id"])).fetchone()
    if row is None:
        return _nf("Verification")
    return jsonify(verification=_public(row))


def _deployment_of(p, dep_id):
    db = get_db()
    if dep_id:
        return db.execute("SELECT * FROM deployments WHERE id = ? AND project_id = ?", (dep_id, p["id"])).fetchone()
    return db.execute("SELECT * FROM deployments WHERE project_id = ? ORDER BY id DESC LIMIT 1", (p["id"],)).fetchone()


@bp.get("/projects/<slug>/results/output")
@login_required
def deployment_output(slug):
    """Build output and deployment events of one deployment (default: the newest), grouped by stage."""
    from .projects import _is_admin, _safe_logs
    from .security import for_student
    p = _project(slug)
    if p is None:
        return _nf()
    d = _deployment_of(p, request.args.get("deployment", type=int))
    if d is None:
        return jsonify(deployment=None, logs=[], stages=[], events=[], available=False,
                       reason="The project has no deployment yet.")
    rows = _safe_logs(d, p, limit=5000)
    if not _is_admin():
        rows = [r | {"line": for_student(r["line"], "(line hidden: it referred to platform internals)")} for r in rows]
    stages = []
    for r in rows:
        if not stages or stages[-1]["stage"] != r["stage"]:
            stages.append({"stage": r["stage"] or "build", "from": r["ts"], "to": r["ts"], "lines": 0, "errors": 0,
                           "warnings": 0})
        s = stages[-1]
        s["to"], s["lines"] = r["ts"], s["lines"] + 1
        s["errors"] += r["level"] == "error"
        s["warnings"] += r["level"] == "warn"
    dep = _dep_brief(d)
    events = [{"ts": d["created_at"], "event": f"Deployment #{d['number']} created ({d['trigger']})"}]
    if d["started_at"]:
        events.append({"ts": d["started_at"], "event": "Build started"})
    if d["finished_at"]:
        events.append({"ts": d["finished_at"], "event": f"Finished: {d['status']}" + (f" - {dep['error']}" if dep["error"] else "")})
    if d["expired_at"]:
        events.append({"ts": d["expired_at"], "event": "Expired"})
    errors = [r for r in rows if r["level"] == "error"][-50:]
    return jsonify(deployment=dep, logs=rows, stages=stages, events=events, errors=errors, available=bool(rows),
                   reason=None if rows else f"Deployment #{d['number']} has no build log.")


@bp.get("/projects/<slug>/results/runtime-logs")
@login_required
def runtime_logs(slug):
    """What the running application writes (its container log), or for sites Codeskys serves itself, the requests
    it answered. ``available: false`` with the reason when neither can be read."""
    from . import engine
    from .reviewengine import scrub
    p = _project(slug)
    if p is None:
        return _nf()
    db, cfg = get_db(), current_app.config
    prod = db.execute("SELECT * FROM deployments WHERE id = ?", (p["current_deployment_id"],)).fetchone() \
        if p["current_deployment_id"] else None
    lines = max(20, min(request.args.get("lines", 300, type=int), 1000))
    if prod is None:
        return jsonify(available=False, source=None, reason="The project has no production deployment.", lines=[])
    if prod["provider"] == engine.STATIC:
        rows = db.execute("SELECT ts, method, path, status, ms, bytes FROM edge_requests WHERE project_id = ? "
                          "ORDER BY id DESC LIMIT ?", (p["id"], lines)).fetchall()
        out = [{"ts": r["ts"], "line": f"{r['method']} {r['path']} -> {r['status']} ({r['ms'] or 0:.0f} ms, {r['bytes']} B)",
                "error": r["status"] >= 500} for r in reversed(rows)]
        return jsonify(available=bool(out), source="requests served by Codeskys static hosting", lines=out,
                       reason=None if out else "No requests have been recorded for this site yet.")
    if prod["provider"] == engine.SIMULATOR:
        return jsonify(available=False, source=None, lines=[], reason="The deployment is simulated: no application runs.")
    if prod["provider"] != engine.COOLIFY or not p["provider_ref"]:
        return jsonify(available=False, source=None, lines=[], reason="No running container is managed for this project.")
    if cfg.get("LOCAL_DOCKER"):
        from .localdocker import engine_info
        if not engine_info(timeout=6).get("ok"):
            return jsonify(available=False, source=None, lines=[],
                           reason="The local Docker engine is not running, so the container log cannot be read.")
    try:
        api, _ = engine.client_for(db, cfg)
        data = api.app_logs(p["provider_ref"], lines=lines)
    except Exception as exc:
        return jsonify(available=False, source=None, lines=[],
                       reason=f"The deployment engine did not return the application log ({exc.__class__.__name__}).")
    text = data.get("logs") if isinstance(data, dict) else data
    text = text if isinstance(text, str) else ""
    from .logsafety import project_secrets, redact
    secrets = project_secrets(db, cfg, p["id"])
    out = []
    for ln in text.splitlines()[-lines:]:
        m = re.match(r"^(\d{4}-\d{2}-\d{2}T[\d:.]+Z?)\s+(.*)$", ln)
        line = scrub(redact(m.group(2) if m else ln, secrets))
        out.append({"ts": m.group(1) if m else None, "line": line[:2000], "error": bool(_ERRORISH.search(line))})
    return jsonify(available=bool(out), source="application container output", lines=out,
                   reason=None if out else "The application has not written any output.")
