"""Project data, storage and reviews: what is really stored for a project, and an evidence-based review of it.

Data & storage (``/api/projects/<slug>/storage/...``):

* ``overview``: the deployment artifacts Codeskys keeps for the project (one archive per uploaded deployment, the
  unpacked site folders), their sizes over time, the server disk they live on and the upload limits.
* ``files``: the file explorer of the deployed source (the archive of the production deployment, or of the newest
  one): path, type, size, compressed size, modification time recorded in the archive and CRC-32.
* ``files/raw``: one file of it (developers and above; never more than ``MAX_DOWNLOAD_BYTES``).
* ``files/verify``: integrity: every member's CRC-32 is re-checked and the archive's SHA-1 is compared with the
  digest recorded when it was uploaded.
* ``datasets``: the data files: format, size, rows/columns (CSV/TSV), parse validation, CRC status, the source
  files that reference them, and their versions across the stored deployments.

Reviews (``/api/projects/<slug>/reviews``): start, status, summary, findings, checks, cancel, rerun and history of
reviews run by the review engine (``kova.reviewengine``, checks in ``kova.reviewchecks``) on the job queue, plus
the per-project review settings (health endpoint, essential pages, timeout, retries).

Nothing here runs uploaded code. Reads are open to every project member (viewer), downloads and new reviews to
developers and above (kova.teams), exactly like the rest of the project API.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import posixpath
import re
import shutil
import time
import zipfile
from pathlib import Path

from flask import Blueprint, Response, current_app, jsonify, request

from .auth import current_user, login_required
from .db import audit, get_db, utcnow

bp = Blueprint("projectdata", __name__, url_prefix="/api")

MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024
MAX_PROFILE_BYTES = 25 * 1024 * 1024       # data files larger than this are listed, not parsed
MAX_SCAN_BYTES = 512 * 1024                # text files scanned for secrets / references
MAX_VERSIONS = 10                          # stored deployments compared for dataset versions


# ---------------------------------------------------------------------------------------------------- helpers

def _project(slug, need=None):
    from .projects import _load_project
    return _load_project(slug, need)


def _not_found():
    return jsonify(error="Project not found."), 404


def _upload_root() -> Path:
    from .uploads import upload_root
    return upload_root(current_app.config)


def _artifacts(project) -> list:
    """The deployment archives kept for an uploaded project, newest first: [{deployment row fields, path, bytes}]."""
    folder = _upload_root() / str(project["id"])
    rows = get_db().execute("SELECT id, number, status, target, provider, commit_sha, created_at, finished_at "
                            "FROM deployments WHERE project_id = ? ORDER BY id DESC", (project["id"],)).fetchall()
    out = []
    for d in rows:
        # The kept source snapshot (kova.uploads.keep_snapshot), else the staged zip (Python jobs keep theirs).
        path = folder / f"{d['id']}.snapshot.zip"
        if not path.is_file():
            path = folder / f"{d['id']}.zip"
        if path.is_file():
            out.append({**{k: d[k] for k in d.keys()}, "path": path, "bytes": path.stat().st_size})
    return out


def _source(project):
    """(deployment row dict, archive path) of the source shown for the project: production, else the newest stored
    archive. (None, None) when nothing is stored (Git projects, or every archive was removed at expiry)."""
    arts = _artifacts(project)
    if not arts:
        return None, None
    prod_id = get_db().execute("SELECT current_deployment_id FROM projects WHERE id = ?", (project["id"],)).fetchone()
    prod_id = prod_id[0] if prod_id else None
    chosen = next((a for a in arts if a["id"] == prod_id), arts[0])
    return chosen, chosen["path"]


def _no_source(project) -> str:
    if project["source_type"] != "upload":
        return ("The source of this project lives in its Git repository; Codeskys does not keep a copy on this "
                "server, so there are no files to browse here.")
    return "No deployment archive is stored for this project (none was uploaded yet, or it was removed at expiry)."


def _members(zf) -> list:
    from .uploads import _members as members
    return members(zf)


def _root_of(names) -> str:
    from .uploads import _source_root
    return _source_root(list(names))


def _iso(date_time) -> str | None:
    try:
        y, mo, d, h, mi, s = date_time
        return f"{y:04d}-{mo:02d}-{d:02d}T{h:02d}:{mi:02d}:{s:02d}"
    except (TypeError, ValueError):
        return None


def _ext(path: str) -> str:
    name = posixpath.basename(path).lower()
    return posixpath.splitext(name)[1]


def _dir_size(path: Path, limit: int = 20000) -> tuple:
    total = count = 0
    for i, f in enumerate(path.rglob("*")):
        if i >= limit:
            break
        if f.is_file():
            count += 1
            total += f.stat().st_size
    return total, count


# ---------------------------------------------------------------------------------------------------- storage

@bp.get("/projects/<slug>/storage/overview")
@login_required
def storage_overview(slug):
    from .uploads import human_size
    p = _project(slug)
    if p is None:
        return _not_found()
    cfg = current_app.config
    arts = _artifacts(p)
    site_bytes = site_files = 0
    folder = _upload_root() / str(p["id"])
    if folder.is_dir():
        for d in folder.iterdir():
            if d.is_dir():
                b, c = _dir_size(d)
                site_bytes += b
                site_files += c
    archive_bytes = sum(a["bytes"] for a in arts)
    _dep, src = _source(p)
    files = dirs = unpacked = 0
    if src is not None:
        try:
            with zipfile.ZipFile(src) as zf:
                kept = _members(zf)
            files = len(kept)
            dirs = len({posixpath.dirname(n) for n, _ in kept if "/" in n})
            unpacked = sum(i.file_size for _, i in kept)
        except (zipfile.BadZipFile, OSError):
            pass
    try:
        disk = shutil.disk_usage(_upload_root() if _upload_root().exists() else Path(cfg["INSTANCE_DIR"]))
        disk = {"total_bytes": disk.total, "used_bytes": disk.used, "free_bytes": disk.free,
                "used_pct": round(disk.used * 100 / disk.total, 1) if disk.total else None}
    except OSError:
        disk = None
    used = archive_bytes + site_bytes
    history, running = [], 0
    for a in reversed(arts):            # oldest first: storage as each deployment added its archive
        running += a["bytes"]
        history.append({"deployment": a["number"], "id": a["id"], "at": a["created_at"], "bytes": a["bytes"],
                        "cumulative_bytes": running, "status": a["status"]})
    max_upload = int(cfg["MAX_UPLOAD_MB"]) * 1024 * 1024
    return jsonify(
        source_type=p["source_type"], available=bool(arts) or site_bytes > 0,
        reason=None if arts else _no_source(p),
        project={"used_bytes": used, "used": human_size(used), "archives": len(arts), "archive_bytes": archive_bytes,
                 "site_bytes": site_bytes, "site_files": site_files},
        source={"files": files, "directories": dirs, "unpacked_bytes": unpacked},
        limits={"upload_bytes": max_upload, "upload_files": int(cfg["MAX_UPLOAD_FILES"]),
                "upload_used_pct": round(unpacked * 100 / max_upload, 1) if max_upload else None},
        disk=disk, history=history,
        artifacts=[{"deployment": a["number"], "id": a["id"], "status": a["status"], "target": a["target"],
                    "at": a["created_at"], "bytes": a["bytes"], "sha1": a["commit_sha"]} for a in arts])


@bp.get("/projects/<slug>/storage/files")
@login_required
def storage_files(slug):
    from .readiness import file_kind
    p = _project(slug)
    if p is None:
        return _not_found()
    dep, src = _source(p)
    if src is None:
        return jsonify(available=False, reason=_no_source(p), files=[], deployment=None)
    try:
        with zipfile.ZipFile(src) as zf:
            kept = _members(zf)
    except (zipfile.BadZipFile, OSError):
        return jsonify(available=False, reason="The stored archive of this deployment cannot be read.", files=[],
                       deployment={"id": dep["id"], "number": dep["number"]})
    root = _root_of([n for n, _ in kept])
    files = [{"path": n[len(root):], "kind": file_kind(n), "ext": _ext(n), "bytes": i.file_size,
              "compressed_bytes": i.compress_size, "modified": _iso(i.date_time), "crc32": f"{i.CRC:08x}",
              "mode": oct((i.external_attr >> 16) & 0o777) if (i.external_attr >> 16) & 0o777 else None}
             for n, i in kept if n.startswith(root)]
    return jsonify(available=True, root=root.rstrip("/"), files=files,
                   deployment={"id": dep["id"], "number": dep["number"], "status": dep["status"], "at": dep["created_at"]},
                   can_download=_project(slug, "developer") is not None)


def _member(src: Path, rel: str):
    """(ZipFile, ZipInfo) for ``rel`` (a path as listed by storage_files), or (None, None)."""
    zf = zipfile.ZipFile(src)
    kept = dict(_members(zf))
    root = _root_of(list(kept))
    info = kept.get(root + rel)
    if info is None:
        zf.close()
        return None, None
    return zf, info


@bp.get("/projects/<slug>/storage/files/raw")
@login_required
def storage_file_raw(slug):
    p = _project(slug, "developer")
    if p is None:
        return _not_found()
    rel = str(request.args.get("path") or "")
    _dep, src = _source(p)
    if src is None or not rel or ".." in rel.split("/"):
        return jsonify(error="File not found."), 404
    try:
        zf, info = _member(src, rel)
    except (zipfile.BadZipFile, OSError):
        return jsonify(error="The stored archive cannot be read."), 500
    if info is None:
        return jsonify(error="File not found."), 404
    with zf:
        if info.file_size > MAX_DOWNLOAD_BYTES:
            return jsonify(error="This file is larger than 50 MB; download the whole project archive instead."), 413
        data = zf.read(info)
    audit("storage.file_downloaded", actor_id=current_user()["id"], target=rel[:200], project_id=p["id"])
    name = posixpath.basename(rel).replace('"', "") or "file"
    # Always a download, never rendered on the Codeskys origin (an uploaded .html must not run here).
    return Response(data, mimetype="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "X-Content-Type-Options": "nosniff"})


@bp.post("/projects/<slug>/storage/files/verify")
@login_required
def storage_verify(slug):
    p = _project(slug, "developer")
    if p is None:
        return _not_found()
    dep, src = _source(p)
    if src is None:
        return jsonify(error=_no_source(p)), 404
    started = time.monotonic()
    h = hashlib.sha1()
    with open(src, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    digest = h.hexdigest()
    try:
        with zipfile.ZipFile(src) as zf:
            bad = zf.testzip()
            count = len(zf.infolist())
    except (zipfile.BadZipFile, OSError) as exc:
        return jsonify(ok=False, archive_ok=False, error=f"The archive cannot be read: {exc}"[:300])
    recorded = (dep.get("commit_sha") or "").lower()
    matches = recorded == digest if re.fullmatch(r"[0-9a-f]{40}", recorded) else None
    return jsonify(ok=bad is None and matches is not False, archive_ok=bad is None, first_bad_member=bad,
                   members_checked=count, sha1=digest, recorded_sha1=recorded or None, matches_upload=matches,
                   deployment={"id": dep["id"], "number": dep["number"]},
                   duration_ms=int((time.monotonic() - started) * 1000))


# ---------------------------------------------------------------------------------------------------- datasets

DATA_FORMATS = {".csv": "CSV", ".tsv": "TSV", ".json": "JSON", ".jsonl": "JSON Lines", ".ndjson": "JSON Lines",
                ".parquet": "Parquet", ".xlsx": "Excel workbook", ".xls": "Excel 97 workbook", ".sqlite": "SQLite",
                ".sqlite3": "SQLite", ".db": "Database file", ".feather": "Feather", ".arrow": "Arrow",
                ".pkl": "Pickle", ".pickle": "Pickle", ".npy": "NumPy array", ".npz": "NumPy archive", ".h5": "HDF5",
                ".hdf5": "HDF5", ".xml": "XML", ".geojson": "GeoJSON", ".avro": "Avro", ".orc": "ORC",
                ".joblib": "joblib model", ".onnx": "ONNX model", ".pt": "PyTorch model", ".pth": "PyTorch model"}
_MAGIC = {".parquet": (b"PAR1", b"PAR1"), ".sqlite": (b"SQLite format 3\x00", None), ".sqlite3": (b"SQLite format 3\x00", None),
          ".xlsx": (b"PK\x03\x04", None), ".npy": (b"\x93NUMPY", None), ".h5": (b"\x89HDF\r\n\x1a\n", None),
          ".hdf5": (b"\x89HDF\r\n\x1a\n", None), ".feather": (b"ARROW1", b"ARROW1"), ".arrow": (b"ARROW1", b"ARROW1")}


def profile(path: str, data: bytes | None, size: int) -> dict:
    """Validation of one data file from its bytes (None when too large to read): what could be checked, and how."""
    ext = _ext(path)
    out = {"validation": "not_checked", "detail": "", "rows": None, "columns": None, "header": None}
    if data is None:
        out["detail"] = f"larger than {MAX_PROFILE_BYTES // (1024 * 1024)} MB: listed, not parsed"
        return out
    if size == 0:
        return out | {"validation": "invalid", "detail": "the file is empty"}
    if ext in (".csv", ".tsv"):
        text = data.decode("utf-8-sig", errors="replace")
        rows = list(csv.reader(io.StringIO(text), delimiter="\t" if ext == ".tsv" else ","))
        rows = [r for r in rows if r]
        if not rows:
            return out | {"validation": "invalid", "detail": "no rows"}
        width = len(rows[0])
        ragged = sum(1 for r in rows[1:] if len(r) != width)
        out.update(rows=len(rows) - 1, columns=width, header=rows[0][:40])
        if ragged:
            return out | {"validation": "warning", "detail": f"{ragged} row{'s' if ragged != 1 else ''} do not have "
                                                            f"{width} columns like the header"}
        return out | {"validation": "valid", "detail": "consistent column count on every row"}
    if ext in (".json", ".geojson"):
        try:
            doc = json.loads(data.decode("utf-8-sig"))
        except (ValueError, UnicodeDecodeError) as exc:
            return out | {"validation": "invalid", "detail": f"not valid JSON: {str(exc)[:120]}"}
        kind = type(doc).__name__.replace("dict", "object").replace("list", "array")
        if isinstance(doc, list):
            out["rows"] = len(doc)
            if doc and isinstance(doc[0], dict):
                out["columns"] = len(doc[0])
                out["header"] = list(doc[0])[:40]
        elif isinstance(doc, dict):
            out["columns"] = len(doc)
            out["header"] = list(doc)[:40]
        return out | {"validation": "valid", "detail": f"valid JSON ({kind})"}
    if ext in (".jsonl", ".ndjson"):
        lines = [ln for ln in data.decode("utf-8-sig", errors="replace").splitlines() if ln.strip()]
        bad = 0
        for ln in lines:
            try:
                json.loads(ln)
            except ValueError:
                bad += 1
        out["rows"] = len(lines)
        return out | ({"validation": "warning", "detail": f"{bad} line(s) are not valid JSON"} if bad
                      else {"validation": "valid", "detail": "every line is valid JSON"})
    if ext in _MAGIC:
        head, tail = _MAGIC[ext]
        ok = data.startswith(head) and (tail is None or data.endswith(tail))
        return out | ({"validation": "valid", "detail": "file signature matches the format"} if ok else
                      {"validation": "invalid", "detail": "file signature does not match the format"})
    return out | {"detail": "format not inspected (stored as is)"}


def _versions(project, names: set) -> dict:
    """{path: [{"deployment", "crc32"}...]} across the stored archives (newest first), to tell versions apart."""
    out = {n: [] for n in names}
    for a in _artifacts(project)[:MAX_VERSIONS]:
        try:
            with zipfile.ZipFile(a["path"]) as zf:
                kept = _members(zf)
        except (zipfile.BadZipFile, OSError):
            continue
        root = _root_of([n for n, _ in kept])
        for n, info in kept:
            rel = n[len(root):]
            if rel in out:
                out[rel].append({"deployment": a["number"], "crc32": f"{info.CRC:08x}", "bytes": info.file_size})
    return out


@bp.get("/projects/<slug>/storage/datasets")
@login_required
def storage_datasets(slug):
    from .readiness import file_kind
    p = _project(slug)
    if p is None:
        return _not_found()
    dep, src = _source(p)
    if src is None:
        return jsonify(available=False, reason=_no_source(p), datasets=[])
    try:
        zf = zipfile.ZipFile(src)
    except (zipfile.BadZipFile, OSError):
        return jsonify(available=False, reason="The stored archive of this deployment cannot be read.", datasets=[])
    with zf:
        kept = _members(zf)
        root = _root_of([n for n, _ in kept])
        rel = {n[len(root):]: i for n, i in kept if n.startswith(root)}
        data = {r: i for r, i in rel.items() if file_kind(r) == "data"}
        code = {r: i for r, i in rel.items() if _ext(r) in (".py", ".js", ".ts", ".ipynb", ".r", ".sql", ".php")
                and i.file_size <= MAX_SCAN_BYTES}
        texts = {}
        for r, i in code.items():
            try:
                texts[r] = zf.read(i).decode("utf-8", errors="replace")
            except (zipfile.BadZipFile, OSError):
                pass
        versions = _versions(p, set(data))
        out = []
        for r, info in sorted(data.items()):
            crc_ok = None
            blob = None
            try:
                if info.file_size <= MAX_PROFILE_BYTES:
                    blob = zf.read(info)          # reading checks the CRC-32
                    crc_ok = True
            except zipfile.BadZipFile:
                crc_ok = False
            name = posixpath.basename(r)
            used_by = sorted(s for s, t in texts.items() if name in t)[:12]
            seen = versions.get(r, [])
            distinct = []
            for v in seen:
                if not distinct or distinct[-1]["crc32"] != v["crc32"]:
                    distinct.append(v)
            out.append({"path": r, "name": name, "format": DATA_FORMATS.get(_ext(r), _ext(r).lstrip(".").upper() or "?"),
                        "bytes": info.file_size, "modified": _iso(info.date_time), "crc32": f"{info.CRC:08x}",
                        "integrity": "ok" if crc_ok else "corrupt" if crc_ok is False else "not_checked",
                        **profile(r, blob if crc_ok else None, info.file_size), "used_by": used_by,
                        "version": len(distinct), "first_seen": seen[-1]["deployment"] if seen else None,
                        "history": seen})
    return jsonify(available=True, deployment={"id": dep["id"], "number": dep["number"]}, datasets=out)


# ---------------------------------------------------------------------------------------------------- reviews
# Reviews run on the review engine (kova.reviewengine, checks in kova.reviewchecks) through the job queue.
# Reviews stored before it (engine 1: findings as JSON only) stay readable through the same endpoints.

from . import reviewengine  # noqa: E402  (registers the "review" job handler)

_COUNT_COLS = (("total", "total_checks"), ("passed", "passed_count"), ("failed", "failed_count"),
               ("warning", "warning_count"), ("skipped", "skipped_count"), ("error", "error_count"))


def _finding_public(f) -> dict:
    keys = f.keys()
    return {"id": f["id"], "rule_id": f["rule_id"], "code": f["rule_id"], "severity": f["severity"],
            "category": f["category"], "category_label": reviewengine.CATEGORY_LABELS.get(f["category"], f["category"]),
            "title": f["title"], "description": f["description"], "detail": f["description"],
            "evidence": json.loads(f["evidence"]), "file": f["file"], "line": f["line"], "impact": f["impact"],
            "recommendation": f["recommendation"], "doc_url": f["doc_url"], "fingerprint": f["fingerprint"],
            "check_id": f["check_id"] if "check_id" in keys else None,
            "check_name": f["check_name"] if "check_name" in keys else None}


def _check_public(c) -> dict:
    return {"id": c["id"], "check_id": c["check_id"], "rule_id": c["rule_id"], "name": c["name"],
            "category": c["category"], "category_label": reviewengine.CATEGORY_LABELS.get(c["category"], c["category"]),
            "severity": c["severity"], "status": c["status"], "mandatory": bool(c["mandatory"]),
            "applicable": bool(c["applicable"]), "description": c["description"], "result": c["result"],
            "evidence": json.loads(c["evidence"]), "recommendation": c["recommendation"],
            "duration_ms": c["duration_ms"], "started_at": c["started_at"], "finished_at": c["finished_at"]}


_FINDINGS_SQL = ("SELECT f.*, c.check_id, c.name AS check_name FROM review_findings f "
                 "LEFT JOIN review_checks c ON c.id = f.check_row_id WHERE f.review_id = ?")
_SEV_ORDER = "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"


def _review_public(row, full=False) -> dict:
    summary = json.loads(row["summary"] or "{}")
    engine2 = row["engine"] >= 2
    counts = {s: row[f"{s}_count"] for s in reviewengine.SEVERITIES} if engine2 else summary.get("counts", {})
    out = {"id": row["id"], "engine": row["engine"], "status": row["status"], "overall": row["overall"],
           "scope": row["scope"].split(","), "created_at": row["created_at"], "started_at": row["started_at"],
           "completed_at": row["completed_at"], "duration_ms": row["duration_ms"], "counts": counts,
           "checks_summary": {k: row[col] for k, col in _COUNT_COLS} if engine2 else None,
           "progress": {"done": row["progress_done"], "total": row["progress_total"], "current": row["current_check"]},
           "source_deployment": summary.get("source_deployment"), "error": row["error"], "rerun_of": row["rerun_of"]}
    if not full:
        return out
    db = get_db()
    if engine2:
        checks = [_check_public(c) for c in db.execute("SELECT * FROM review_checks WHERE review_id = ? ORDER BY id",
                                                       (row["id"],))]
        findings = [_finding_public(f) for f in db.execute(_FINDINGS_SQL + f" ORDER BY {_SEV_ORDER}, f.category, f.id",
                                                           (row["id"],))]
        cats = []
        for key, label in reviewengine.CATEGORIES:
            mine = [c for c in checks if c["category"] == key]
            cats.append({"key": key, "label": label, "total": len(mine),
                         **{s.lower(): sum(1 for c in mine if c["status"] == s) for s in reviewengine.STATUSES}})
        out.update(findings=findings, checks=checks, categories=cats,
                   passed=[f"{c['name']}: {c['result']}" for c in checks if c["status"] == "PASSED"])
    else:            # engine 1: the findings JSON stored before the review engine
        out.update(findings=[f | {"id": None, "rule_id": f.get("code"), "description": f.get("detail", ""),
                                  "category_label": f.get("category"), "file": None, "line": None, "impact": "",
                                  "doc_url": None} for f in json.loads(row["findings"] or "[]")],
                   checks=[], categories=[], passed=summary.get("passed", []))
    out.update(facts=summary.get("facts", {}), source=summary.get("source"))
    return out


def _review_row(p, review_id):
    return get_db().execute("SELECT * FROM project_reviews WHERE id = ? AND project_id = ?", (review_id, p["id"])).fetchone()


def _review_not_found():
    return jsonify(error="Review not found."), 404


@bp.get("/projects/<slug>/reviews")
@login_required
def list_reviews(slug):
    p = _project(slug)
    if p is None:
        return _not_found()
    db = get_db()
    reviewengine.reap_stale(db, current_app.config)
    rows = db.execute("SELECT * FROM project_reviews WHERE project_id = ? ORDER BY id DESC LIMIT 100", (p["id"],)).fetchall()
    active = next((r["id"] for r in rows if r["status"] in ("queued", "running")), None)
    return jsonify(reviews=[_review_public(r) for r in rows], active=active,
                   can_run=_project(slug, "developer") is not None)


def _start(p, rerun_of=None):
    from .ratelimit import rate_limit
    user, db = current_user(), get_db()
    reviewengine.reap_stale(db, current_app.config)
    active = db.execute("SELECT id FROM project_reviews WHERE project_id = ? AND status IN ('queued','running')",
                        (p["id"],)).fetchone()
    if active is not None:          # a double click must not start a second review (nor use up the limit)
        return jsonify(error=f"Review #{active['id']} is already running for this project.", review_id=active["id"]), 409
    if rate_limit(db, f"review:{p['id']}", limit=10, per_seconds=300):
        return jsonify(error="Reviews are running very frequently for this project. Wait a moment."), 429
    try:
        review_id = reviewengine.start(db, p, user["id"], rerun_of=rerun_of)
    except reviewengine.ReviewBusy as exc:
        return jsonify(error=str(exc), review_id=exc.review_id), 409
    audit("project.review_started", actor_id=user["id"], target=f"review #{review_id}", project_id=p["id"],
          detail=f"rerun of #{rerun_of}" if rerun_of else None)
    return jsonify(review=_review_public(_review_row(p, review_id))), 202


@bp.post("/projects/<slug>/reviews")
@login_required
def create_review(slug):
    p = _project(slug, "developer")
    if p is None:
        return _not_found()
    return _start(p)


@bp.post("/projects/<slug>/reviews/<int:review_id>/rerun")
@login_required
def rerun_review(slug, review_id):
    p = _project(slug, "developer")
    if p is None:
        return _not_found()
    if _review_row(p, review_id) is None:
        return _review_not_found()
    return _start(p, rerun_of=review_id)


@bp.post("/projects/<slug>/reviews/<int:review_id>/cancel")
@login_required
def cancel_review(slug, review_id):
    p = _project(slug, "developer")
    if p is None:
        return _not_found()
    row = _review_row(p, review_id)
    if row is None:
        return _review_not_found()
    if row["status"] not in ("queued", "running"):
        return jsonify(error=f"Review #{review_id} is already {row['status']}."), 409
    state = reviewengine.cancel(get_db(), review_id)
    audit("project.review_cancelled", actor_id=current_user()["id"], target=f"review #{review_id}", project_id=p["id"])
    return jsonify(status=state, review=_review_public(_review_row(p, review_id)))


@bp.get("/projects/<slug>/reviews/<int:review_id>/status")
@login_required
def review_status(slug, review_id):
    p = _project(slug)
    if p is None:
        return _not_found()
    reviewengine.reap_stale(get_db(), current_app.config)
    row = _review_row(p, review_id)
    if row is None:
        return _review_not_found()
    out = _review_public(row)
    out["queue_position"] = reviewengine.queue_position(get_db(), review_id) if row["status"] == "queued" else None
    out["cancel_requested"] = bool(row["cancel_requested"])
    return jsonify(review=out)


@bp.get("/projects/<slug>/reviews/<int:review_id>/summary")
@login_required
def review_summary(slug, review_id):
    p = _project(slug)
    if p is None:
        return _not_found()
    row = _review_row(p, review_id)
    if row is None:
        return _review_not_found()
    full = _review_public(row, True)
    return jsonify(summary={k: full[k] for k in ("id", "status", "overall", "counts", "checks_summary", "categories",
                                                 "duration_ms", "started_at", "completed_at", "facts", "source",
                                                 "source_deployment", "error")})


@bp.get("/projects/<slug>/reviews/<int:review_id>/findings")
@login_required
def review_findings(slug, review_id):
    p = _project(slug)
    if p is None:
        return _not_found()
    row = _review_row(p, review_id)
    if row is None:
        return _review_not_found()
    items = _review_public(row, True)["findings"]
    sev, cat, q = request.args.get("severity"), request.args.get("category"), (request.args.get("q") or "").lower()
    items = [f for f in items if (not sev or f["severity"] == sev) and (not cat or f["category"] == cat) and
             (not q or q in (f["title"] + " " + (f["description"] or "") + " " + " ".join(f["evidence"])).lower())]
    return jsonify(findings=items, total=len(items))


@bp.get("/projects/<slug>/reviews/<int:review_id>/findings/<int:finding_id>")
@login_required
def review_finding(slug, review_id, finding_id):
    p = _project(slug)
    if p is None:
        return _not_found()
    if _review_row(p, review_id) is None:
        return _review_not_found()
    db = get_db()
    f = db.execute(_FINDINGS_SQL + " AND f.id = ?", (review_id, finding_id)).fetchone()
    if f is None:
        return jsonify(error="Finding not found."), 404
    c = db.execute("SELECT * FROM review_checks WHERE id = ?", (f["check_row_id"],)).fetchone()
    return jsonify(finding=_finding_public(f), check=_check_public(c) if c else None)


@bp.get("/projects/<slug>/reviews/<int:review_id>/checks")
@login_required
def review_checks(slug, review_id):
    p = _project(slug)
    if p is None:
        return _not_found()
    row = _review_row(p, review_id)
    if row is None:
        return _review_not_found()
    st, cat = (request.args.get("status") or "").upper(), request.args.get("category")
    items = [c for c in _review_public(row, True)["checks"] if (not st or c["status"] == st) and
             (not cat or c["category"] == cat)]
    return jsonify(checks=items, total=len(items))


@bp.get("/projects/<slug>/reviews/<int:review_id>")
@login_required
def get_review(slug, review_id):
    p = _project(slug)
    if p is None:
        return _not_found()
    db = get_db()
    row = _review_row(p, review_id)
    if row is None:
        return _review_not_found()
    out = _review_public(row, True)
    against = request.args.get("compare", type=int)
    prev = db.execute("SELECT * FROM project_reviews WHERE project_id = ? AND id = ? AND status = 'completed'",
                      (p["id"], against)).fetchone() if against else \
        db.execute("SELECT * FROM project_reviews WHERE project_id = ? AND id < ? AND status = 'completed' "
                   "ORDER BY id DESC LIMIT 1", (p["id"], review_id)).fetchone()
    if prev is not None and row["status"] == "completed":
        old = {f["fingerprint"]: f for f in _review_public(prev, True)["findings"]}
        new = {f["fingerprint"]: f for f in out["findings"]}
        out["comparison"] = {"against": prev["id"], "against_at": prev["created_at"],
                             "new": [f["fingerprint"] for f in out["findings"] if f["fingerprint"] not in old],
                             "resolved": [old[k] for k in old if k not in new],
                             "unchanged": sum(1 for k in new if k in old)}
    return jsonify(review=out)


# ---------------------------------------------------------------------------------------------- review settings

_PATH_OK = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,199}$")


@bp.get("/projects/<slug>/review-settings")
@login_required
def get_review_settings(slug):
    p = _project(slug)
    if p is None:
        return _not_found()
    return jsonify(settings=reviewengine.load_settings(get_db(), p["id"]),
                   can_edit=_project(slug, "developer") is not None)


@bp.put("/projects/<slug>/review-settings")
@login_required
def put_review_settings(slug):
    p = _project(slug, "developer")
    if p is None:
        return _not_found()
    data = request.get_json(silent=True) or {}
    health = str(data.get("health_path") or "").strip()
    pages = data.get("essential_paths") or []
    if isinstance(pages, str):
        pages = pages.splitlines()
    pages = [str(x).strip() for x in pages if str(x).strip()]
    for path in ([health] if health else []) + pages:
        if not _PATH_OK.match(path) or "//" in path or ".." in path.split("/"):
            return jsonify(error=f"{path[:60]!r} is not a path on your site (it must start with / and name no host)."), 400
    if len(pages) > 20:
        return jsonify(error="At most 20 essential pages."), 400
    try:
        timeout = int(data.get("timeout_s", 10))
        retries = int(data.get("retries", 2))
    except (TypeError, ValueError):
        return jsonify(error="Timeout and retries must be whole numbers."), 400
    if not 3 <= timeout <= 30 or not 0 <= retries <= 3:
        return jsonify(error="Timeout must be 3-30 seconds and retries 0-3."), 400
    db = get_db()
    db.execute("INSERT INTO review_settings (project_id, health_path, health_required, essential_paths, timeout_s, retries, "
               "updated_by, updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(project_id) DO UPDATE SET "
               "health_path = excluded.health_path, health_required = excluded.health_required, "
               "essential_paths = excluded.essential_paths, timeout_s = excluded.timeout_s, retries = excluded.retries, "
               "updated_by = excluded.updated_by, updated_at = excluded.updated_at",
               (p["id"], health, 1 if data.get("health_required") else 0, "\n".join(pages), timeout, retries,
                current_user()["id"], utcnow()))
    db.commit()
    audit("project.review_settings", actor_id=current_user()["id"], target=p["slug"], project_id=p["id"])
    return jsonify(settings=reviewengine.load_settings(db, p["id"]))
