"""Profile, password, personal API tokens, notifications and activity feed."""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request

from .auth import current_user, login_required
from .db import audit, get_db, utcnow
from .security import for_student, hash_password, verify_password
from .users import MIN_PASSWORD, ValidationError, check_password, public_user

bp = Blueprint("account", __name__, url_prefix="/api")


def token_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


@bp.patch("/account")
@login_required
def update_profile():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()[:80]
    if not name:
        return jsonify(error="Enter your name."), 400
    db = get_db()
    user = current_user()
    db.execute("UPDATE users SET name = ? WHERE id = ?", (name, user["id"]))
    db.commit()
    audit("account.updated", actor_id=user["id"])
    return jsonify(user=public_user(db.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()))


@bp.post("/account/password")
@login_required
def change_password():
    data = request.get_json(silent=True) or {}
    user = current_user()
    if not verify_password(str(data.get("current", "")), user["password_hash"]):
        return jsonify(error="Your current password is incorrect."), 400
    new = str(data.get("new", ""))
    try:
        check_password(new, user["email"])
    except ValidationError as exc:
        return jsonify(error=str(exc)), 400
    if verify_password(new, user["password_hash"]):
        return jsonify(error="Your new password must be different from your current password."), 400
    db = get_db()
    db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new), user["id"]))
    db.commit()
    from .mfa import revoke_others
    signed_out = revoke_others(db, user["id"])          # other browsers must sign in with the new password
    audit("account.password_changed", actor_id=user["id"], ip=request.remote_addr, detail=f"{signed_out} other sessions ended")
    return jsonify(ok=True, other_sessions_ended=signed_out)


# ---------------------------------------------------------------- tokens

# full   — everything the user can do in the dashboard
# deploy — read everything, and trigger/cancel/redeploy/rollback/upload deployments; nothing else
# read   — GET requests only
TOKEN_SCOPES = {"full": "Full access", "deploy": "Read + deploy", "read": "Read only"}
DEPLOY_WRITE = ("/deploy", "/redeploy", "/promote", "/rollback", "/cancel", "/upload")

@bp.get("/tokens")
@login_required
def list_tokens():
    rows = get_db().execute("SELECT * FROM api_tokens WHERE user_id = ? AND project_id IS NULL ORDER BY id DESC",
                            (current_user()["id"],)).fetchall()
    return jsonify(tokens=[_token_public(r) for r in rows], scopes=list(TOKEN_SCOPES))


def _token_public(r):
    return {"id": r["id"], "name": r["name"], "prefix": r["prefix"], "created_at": r["created_at"],
            "last_used_at": r["last_used_at"], "expires_at": r["expires_at"], "scope": r["scope"],
            "request_count": r["request_count"]}


def _token_fields(data):
    """(name, scope, expires_at) from a create request, or raises ValueError with the student-facing message."""
    name = str(data.get("name", "")).strip()[:60]
    if not name:
        raise ValueError("Name the token so you can recognise it later.")
    days = data.get("expires_days")
    expires = None
    if days:
        try:
            expires = (datetime.now(timezone.utc) + timedelta(days=int(days))).isoformat(timespec="seconds")
        except (TypeError, ValueError):
            raise ValueError("Expiry must be a number of days.") from None
    scope = str(data.get("scope") or "full")
    if scope not in TOKEN_SCOPES:
        raise ValueError("Scope must be one of: " + ", ".join(TOKEN_SCOPES))
    return name, scope, expires


@bp.post("/tokens")
@login_required
def create_token():
    try:
        name, scope, expires = _token_fields(request.get_json(silent=True) or {})
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    raw = "kova_" + secrets.token_urlsafe(32)
    db = get_db()
    user = current_user()
    db.execute("INSERT INTO api_tokens (user_id, name, prefix, token_hash, created_at, expires_at, scope) "
               "VALUES (?,?,?,?,?,?,?)", (user["id"], name, raw[:12], token_hash(raw), utcnow(), expires, scope))
    db.commit()
    audit("token.created", actor_id=user["id"], target=name)
    return jsonify(token=raw, tokens=list_tokens().get_json()["tokens"]), 201


@bp.delete("/tokens/<int:tid>")
@login_required
def revoke_token(tid):
    db = get_db()
    user = current_user()
    db.execute("DELETE FROM api_tokens WHERE id = ? AND user_id = ?", (tid, user["id"]))
    db.commit()
    audit("token.revoked", actor_id=user["id"], target=str(tid))
    return list_tokens()


# ---------------------------------------------------------------- project API tokens
# A project token works like a personal one (same scopes, acts as its creator) but only reaches one project:
# kova.__init__.bearer_token refuses every other path. Managing these needs the dashboard session.

def _token_project(slug):
    from .projects import _load_project
    return _load_project(slug, "developer")


def _project_api(p):
    rows = get_db().execute("SELECT * FROM api_tokens WHERE project_id = ? AND user_id = ? ORDER BY id DESC",
                            (p["id"], current_user()["id"])).fetchall()
    base = request.host_url.rstrip("/") + "/api/v1"
    return jsonify(tokens=[_token_public(r) for r in rows], scopes=TOKEN_SCOPES, base_url=base,
                   openapi_url=request.host_url.rstrip("/") + "/api/openapi.json",
                   endpoints=[{"method": m, "path": path.format(slug=p["slug"]), "scope": sc, "description": d}
                              for m, path, sc, d in PROJECT_ENDPOINTS])


PROJECT_ENDPOINTS = (
    ("GET", "/projects/{slug}", "read", "Project settings and live deployment"),
    ("GET", "/projects/{slug}/deployments", "read", "Deployment history"),
    ("GET", "/deployments/<id>", "read", "One deployment's status"),
    ("GET", "/deployments/<id>/logs", "read", "Build and runtime logs"),
    ("GET", "/projects/{slug}/env", "read", "Environment variable names"),
    ("GET", "/projects/{slug}/app", "read", "Running application state"),
    ("POST", "/projects/{slug}/deploy", "deploy", "Build and deploy the saved settings"),
    ("POST", "/projects/{slug}/rollback", "deploy", "Redeploy the previous successful version"),
    ("POST", "/deployments/<id>/cancel", "deploy", "Cancel a queued or running build"),
    ("PATCH", "/projects/{slug}", "full", "Change build settings (does not deploy)"),
    ("POST", "/projects/{slug}/app/restart", "full", "Restart the running app"),
)


@bp.get("/projects/<slug>/api-tokens")
@login_required
def project_tokens(slug):
    p = _token_project(slug)
    if p is None:
        return jsonify(error="Project not found."), 404
    return _project_api(p)


@bp.post("/projects/<slug>/api-tokens")
@login_required
def create_project_token(slug):
    p = _token_project(slug)
    if p is None:
        return jsonify(error="Project not found."), 404
    try:
        name, scope, expires = _token_fields(request.get_json(silent=True) or {})
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    raw = "kova_" + secrets.token_urlsafe(32)
    db = get_db()
    user = current_user()
    db.execute("INSERT INTO api_tokens (user_id, name, prefix, token_hash, created_at, expires_at, scope, project_id) "
               "VALUES (?,?,?,?,?,?,?,?)", (user["id"], name, raw[:12], token_hash(raw), utcnow(), expires, scope, p["id"]))
    db.commit()
    audit("token.created", actor_id=user["id"], target=name, project_id=p["id"], detail=f"project token, scope {scope}")
    out = _project_api(p).get_json()
    return jsonify(out | {"token": raw}), 201


@bp.delete("/projects/<slug>/api-tokens/<int:tid>")
@login_required
def revoke_project_token(slug, tid):
    p = _token_project(slug)
    if p is None:
        return jsonify(error="Project not found."), 404
    db = get_db()
    user = current_user()
    db.execute("DELETE FROM api_tokens WHERE id = ? AND user_id = ? AND project_id = ?", (tid, user["id"], p["id"]))
    db.commit()
    audit("token.revoked", actor_id=user["id"], target=str(tid), project_id=p["id"])
    return _project_api(p)


# ---------------------------------------------------------------- notifications

@bp.get("/notifications")
@login_required
def notifications():
    db = get_db()
    uid = current_user()["id"]
    rows = db.execute("SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 100", (uid,)).fetchall()
    unread = db.execute("SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND is_read = 0", (uid,)).fetchone()["n"]
    # Rows written before bodies were filtered on insert are filtered here as well.
    return jsonify(unread=unread, notifications=[{k: r[k] for k in ("id", "kind", "title", "link", "created_at")}
                                                 | {"body": for_student(r["body"]), "is_read": bool(r["is_read"])}
                                                 for r in rows])


@bp.post("/notifications/read")
@login_required
def mark_read():
    data = request.get_json(silent=True) or {}
    db = get_db()
    uid = current_user()["id"]
    if data.get("id"):
        db.execute("UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?", (data["id"], uid))
    else:
        db.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (uid,))
    db.commit()
    return notifications()


# ---------------------------------------------------------------- activity

@bp.get("/activity")
@login_required
def activity():
    user = current_user()
    db = get_db()
    if user["role"] == "admin":
        rows = db.execute("SELECT a.*, u.name AS actor, p.name AS pname, p.slug AS pslug FROM audit_log a "
                          "LEFT JOIN users u ON u.id = a.actor_id LEFT JOIN projects p ON p.id = a.project_id "
                          "ORDER BY a.id DESC LIMIT 200").fetchall()
    else:
        rows = db.execute("SELECT a.*, u.name AS actor, p.name AS pname, p.slug AS pslug FROM audit_log a "
                          "LEFT JOIN users u ON u.id = a.actor_id LEFT JOIN projects p ON p.id = a.project_id "
                          "WHERE a.actor_id = ? OR p.owner_id = ? ORDER BY a.id DESC LIMIT 200",
                          (user["id"], user["id"])).fetchall()
    return jsonify(activity=[{"id": r["id"], "ts": r["ts"], "action": r["action"], "target": r["target"],
                              "detail": r["detail"], "ip": r["ip"] if user["role"] == "admin" else None,
                              "actor": r["actor"] or "System", "project": r["pname"], "project_slug": r["pslug"]}
                             for r in rows])
