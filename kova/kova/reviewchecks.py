"""The checks of the review engine (kova.reviewengine), one function each, grouped by category.

Every check returns an ``Outcome`` built from something it actually read or measured: the stored source, the
project and deployment rows, the deployment logs, the container status reported by the deployment engine, or a
request to the project's own address (``kova.reviewnet``). When a check cannot do that it says so (SKIPPED with
the reason, or ERROR) instead of passing. Severities are fixed per rule. Secret values are never copied into a
result: only their kind and location.

Detection reuses the modules the deployment itself uses (``kova.readiness``, ``kova.projectscan``,
``kova.dockerfiles``, ``kova.buildpolicy``), so a review describes the project the way a deployment would build it.
"""
from __future__ import annotations

import json
import posixpath
import re
import shlex
import statistics
import time
import zipfile

from .reviewengine import (UNKNOWN, Finding, check, failed, not_applicable, passed, unavailable, warning)

PY_FRAMEWORKS = {"flask", "django", "fastapi", "streamlit", "gradio", "dash"}
NODE_SERVER = {"nextjs", "nuxt", "svelte", "node", "nestjs"}
NODE_STATIC = {"react", "cra", "vue", "angular", "astro", "gatsby"}
PY_MANIFESTS = ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py")
LOCKS = {"package-lock.json": "npm", "yarn.lock": "yarn", "pnpm-lock.yaml": "pnpm", "bun.lockb": "bun",
         "poetry.lock": "poetry", "Pipfile.lock": "pipenv", "uv.lock": "uv", "composer.lock": "composer"}
CONFIG_NAMES = ("next.config.js", "next.config.mjs", "next.config.ts", "vite.config.js", "vite.config.ts",
                "vite.config.mjs", "angular.json", "nuxt.config.ts", "nuxt.config.js", "svelte.config.js",
                "astro.config.mjs", "astro.config.ts", "gatsby-config.js", "tsconfig.json", "Procfile", "runtime.txt",
                ".python-version", ".nvmrc", ".node-version", "manage.py", ".env.example", "nginx.conf", "vercel.json",
                "netlify.toml", "app.json", "setup.cfg", "tox.ini", "pytest.ini", ".flaskenv", "babel.config.js",
                "webpack.config.js", "tailwind.config.js", "postcss.config.js")
COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
TEXT_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg",
            ".env", ".txt", ".md", ".html", ".php", ".rb", ".go", ".java", ".sh", ".ipynb", ".conf", ".properties")
SCAN_LIMIT = 400               # text files scanned for secrets / env usage per review


# ============================================================================================== shared helpers

def _src(ctx):
    return ctx.source


def _no_source(ctx):
    return unavailable(f"source code is not available, so source inspection was skipped ({ctx.source_reason})")


def detected_framework(ctx):
    """The framework the source shows (the deployment's own detection), or None."""
    def run():
        from . import projectscan
        src = ctx.source
        if src is None:
            return None
        rep = ctx.readiness
        if rep and rep.get("framework") and rep["kind"] in ("application", "static"):
            return rep["framework"]
        try:
            return projectscan.choose(src.app_files, src.app_read)
        except Exception:
            return None
    return ctx.memo("detected_fw", run)


def framework(ctx):
    """The framework a deployment uses: the project's setting, else the detected one."""
    return ctx.project["framework"] or detected_framework(ctx) or None


def family(fw) -> str:
    if fw in PY_FRAMEWORKS:
        return "python"
    if fw in NODE_SERVER:
        return "node"
    if fw in NODE_STATIC:
        return "node-static"
    if fw == "static":
        return "static"
    if fw in ("docker", "compose", "spring", "php", "laravel", "docs"):
        return fw
    return "unknown"


def project_family(ctx) -> str:
    fw = detected_framework(ctx) if ctx.source is not None else None
    return family(fw or ctx.project["framework"])


def settings_for(ctx) -> dict:
    """{"install", "build", "start", "output", "port", "static", "sources": {key: "configured"|"detected"}}:
    the commands a deployment would use (the project's own setting wins, as in kova.dockerfiles)."""
    def run():
        from . import projectscan
        from .dockerfiles import DockerfileError, settings
        p = ctx.project
        fw = framework(ctx)
        src = ctx.source
        proj = {k: p[k] for k in ("framework", "install_command", "build_command", "start_command", "output_dir", "port",
                                   "node_version", "root_dir")}
        proj["framework"] = fw
        sources = {k: ("configured" if p[f] else "detected") for k, f in
                   (("install", "install_command"), ("build", "build_command"), ("start", "start_command"),
                    ("output", "output_dir"), ("port", "port"))}
        if src is not None and fw:
            try:
                if not proj["start_command"]:
                    proj["start_command"] = projectscan.entry_start(fw, src.app_files, src.app_read) or ""
                over = projectscan.auto_settings(proj, src.app_files, src.app_read)[0]
                proj |= {k: v for k, v in over.items() if not proj.get(k)}
            except Exception:
                pass
        try:
            s = settings(proj)
        except DockerfileError as exc:
            return {"install": "", "build": "", "start": "", "output": "", "port": p["port"], "static": False,
                    "sources": sources, "error": str(exc), "framework": fw}
        return s | {"sources": sources, "error": "", "framework": fw}
    return ctx.memo("settings", run)


def _words(cmd: str) -> list:
    try:
        return shlex.split(cmd or "")
    except ValueError:
        return (cmd or "").split()


def _pkg(ctx):
    src = ctx.source
    if src is None or "package.json" not in src.app_files:
        return None
    try:
        data = json.loads(src.app_read("package.json") or "")
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _text_files(ctx, limit=SCAN_LIMIT):
    """[(path, text)] of readable text files of the whole source (bounded), skipping vendored folders."""
    def run():
        src = ctx.source
        out = []
        for p in sorted(src.files):
            if len(out) >= limit:
                break
            if not p.lower().endswith(TEXT_EXT) and posixpath.basename(p) not in (".env", "Dockerfile"):
                continue
            if any(part in ("node_modules", ".git", "venv", ".venv", "site-packages", "dist", "build", "__pycache__")
                   for part in p.split("/")[:-1]):
                continue
            size = src.files.get(p)
            if size is not None and size > 512 * 1024:
                continue
            text = src.read(p)
            if text is not None:
                out.append((p, text))
        return out
    return ctx.memo("texts", run)


def _coverage(ctx) -> str:
    src = ctx.source
    texts = _text_files(ctx)
    if src.kind == "git":
        return (f"{len(texts)} text files read through the provider API (of {src.listed_total} files in the repository"
                f"{'; partial coverage' if not src.complete else ''})")
    return f"{len(texts)} text files of the {src.origin}"


def facts(ctx) -> dict:
    """The detected project facts shown on the review; UNKNOWN wherever nothing was found."""
    def run():
        from . import projectscan
        src = ctx.source
        p = ctx.project
        fw = framework(ctx)
        s = settings_for(ctx)
        rep = ctx.readiness or {}
        out = {k: UNKNOWN for k in ("project_type", "framework", "language", "runtime", "runtime_version", "root_dir",
                                    "entry_point", "package_manager", "install", "build", "start", "output", "port",
                                    "dockerfile", "compose", "label")}
        out.update(dependency_files=[], lock_files=[], config_files=[], services=[], files=None, unpacked=None,
                   source=src.origin if src else None, source_complete=src.complete if src else None)
        from .gitinfo import FRAMEWORKS
        if fw:
            out["framework"] = FRAMEWORKS.get(fw, {}).get("name", fw)
        out["install"] = s["install"] or ("none" if fw else UNKNOWN)
        out["build"] = s["build"] or ("none" if fw else UNKNOWN)
        out["start"] = s["start"] or ("served as static files" if s.get("static") else UNKNOWN)
        out["output"] = s["output"] or ("none" if fw and not s.get("static") else UNKNOWN)
        if s.get("port"):
            out["port"] = s["port"]
        out["settings"] = {"install": out["install"], "build": out["build"], "start": out["start"], "runtime": None}
        out["setting_sources"] = s.get("sources", {})
        if src is None:
            return out
        files, read = src.app_files, src.app_read
        out["files"] = len(src.files)
        out["root_dir"] = src.root_dir or "."
        if rep:
            out["project_type"] = rep.get("label") or rep.get("kind") or UNKNOWN
            out["unpacked"] = rep.get("unpacked")
            out["services"] = rep.get("services") or []
            out["counts"] = rep.get("counts") or {}
        elif fw:
            out["project_type"] = f"{FRAMEWORKS.get(fw, {}).get('name', fw)} application"
            try:
                from .readiness import _services
                out["services"] = _services(files, read)
            except Exception:
                pass
        fam = family(fw)
        if fam == "python":
            out["language"] = "Python"
            v, why = projectscan.python_version(files, read)
            out["runtime"] = "Python"
            out["runtime_version"] = f"{v} ({why})" if why else f"{v} (platform default; the project does not declare one)"
        elif fam in ("node", "node-static"):
            out["language"] = "TypeScript" if "tsconfig.json" in files or any(f.endswith((".ts", ".tsx")) for f in files) \
                else "JavaScript"
            major, why = projectscan.node_version(files, read)
            out["runtime"] = "Node.js"
            out["runtime_version"] = f"{major} ({why})" if major else \
                f"{p['node_version'] or '20'} (project setting; package files do not require another version)"
        elif fam == "static":
            out["language"] = "HTML / CSS / JavaScript"
            out["runtime"] = "Codeskys static hosting"
            out["runtime_version"] = "not applicable"
        elif fam == "spring":
            out["language"], out["runtime"] = "Java", "Java"
            out["runtime_version"] = projectscan.java_version(files, read)[0]
        elif fam in ("php", "laravel"):
            out["language"], out["runtime"] = "PHP", "PHP"
            out["runtime_version"] = projectscan.php_version(files, read)[0]
        elif fam == "docker":
            m = re.search(r"^\s*FROM\s+(?:--\S+\s+)?([^\s]+)", read("Dockerfile") or "", re.M | re.I)
            if m:
                image = m.group(1)
                out["runtime"] = f"Dockerfile base image {image}"
                name = image.split("/")[-1]
                lang = {"python": "Python", "node": "JavaScript", "nginx": "static files (nginx)", "openjdk": "Java",
                        "eclipse-temurin": "Java", "php": "PHP", "golang": "Go", "ruby": "Ruby"}
                out["language"] = next((v for k, v in lang.items() if name.startswith(k)), UNKNOWN)
                out["runtime_version"] = image.split(":", 1)[1] if ":" in image else "latest (no tag)"
        version = out["runtime_version"].split(" ")[0]
        out["settings"]["runtime"] = None if out["runtime"] == UNKNOWN else \
            out["runtime"] + (f" {version}" if re.match(r"\d", version) else "")
        if fam == "static" or s.get("static"):
            out["port"] = "not applicable (served by Codeskys)"
            if rep.get("kind") == "static":
                out["output"] = (rep.get("settings") or {}).get("output") or "."
        out["entry_point"] = entry_point(ctx) or UNKNOWN
        locks = sorted(f for f in files if f in LOCKS)
        out["lock_files"] = locks
        out["dependency_files"] = sorted(f for f in files if f in PY_MANIFESTS + ("package.json", "composer.json",
                                                                                  "pom.xml", "build.gradle"))
        if locks:
            out["package_manager"] = LOCKS[locks[0]]
        elif "package.json" in files:
            out["package_manager"] = "npm (no lock file)"
        elif "requirements.txt" in files:
            out["package_manager"] = "pip"
        elif "pyproject.toml" in files:
            out["package_manager"] = "pip (pyproject.toml)"
        elif fam == "static":
            out["package_manager"] = "none (no dependency manifest)"
        out["dockerfile"] = "Dockerfile" if "Dockerfile" in files else "none"
        out["compose"] = next((c for c in COMPOSE_NAMES if c in files), "none")
        out["config_files"] = sorted(f for f in files if f in CONFIG_NAMES)
        out["label"] = out["project_type"]
        return out
    return ctx.memo("facts", run)


def entry_point(ctx) -> str | None:
    """The file the start command (or static site) begins with, when it can be told from the source."""
    from .buildpolicy import required_files
    src = ctx.source
    if src is None:
        return None
    s = settings_for(ctx)
    files = src.app_files
    fam = project_family(ctx)
    if fam == "docker":
        return "Dockerfile" if "Dockerfile" in files else None
    if fam == "compose":
        return next((c for c in COMPOSE_NAMES if c in files), None)
    if s.get("static") or fam == "static":
        out = (s.get("output") or "").strip("/")
        rep = ctx.readiness or {}
        if fam == "static" and rep.get("kind") == "static":
            return "index.html"            # the archive's site root is the application root
        if not s.get("build"):
            cand = f"{out}/index.html" if out else "index.html"
            return cand if cand in files else None
        return next((c for c in ("index.html", "public/index.html", "src/main.tsx", "src/main.ts", "src/main.jsx",
                                  "src/main.js", "src/index.js", "src/index.tsx") if c in files), None)
    for what, paths in required_files("", s.get("start") or ""):
        hit = next((p for p in paths if p in files), None)
        if hit:
            return hit
    words = _words(s.get("start") or "")
    if words[:2] in (["npm", "start"], ["yarn", "start"], ["pnpm", "start"]) or words[:3] == ["npm", "run", "start"]:
        pkg = _pkg(ctx) or {}
        start = ((pkg.get("scripts") or {}).get("start") or "") if isinstance(pkg.get("scripts"), dict) else ""
        m = re.search(r"\bnode\s+([\w./-]+)", start)
        if m:
            name = m.group(1) if m.group(1).endswith((".js", ".mjs", ".cjs")) else m.group(1) + ".js"
            return name if name in files else m.group(1)
        if pkg.get("main"):
            return str(pkg["main"])
        return "server.js" if "server.js" in files else None
    for w in words[1:]:
        if w.endswith((".py", ".js", ".mjs")) and w in files:
            return w
    return None


# ============================================================================================== A. Project Structure

@check("STR-001", rule="codeskys.structure.source_available", name="Source code available",
       category="project_structure", severity="high", mandatory=True,
       description="The project's source is read from the stored upload archive or from its Git repository.",
       recommendation="Upload the project again, or check that the repository and branch exist and are readable.")
def source_available(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    if src.kind == "git":
        return passed(f"Repository listed: {src.listed_total} files on {src.origin}; {len(src.fetched)} files read"
                      + ("" if src.complete else " (partial: large repositories are read selectively)"),
                      [f"origin: {src.origin}", f"files read: {', '.join(src.fetched[:12])}"])
    return passed(f"{len(src.files)} files read from the {src.origin}", [f"origin: {src.origin}"])


@check("STR-002", rule="codeskys.structure.archive_integrity", name="Archive integrity",
       category="project_structure", severity="critical",
       description="Every member of the stored archive is checked against its CRC-32 checksum.",
       recommendation="Upload the project again from an intact copy.")
def archive_integrity(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    if src.zip_path is None:
        return not_applicable("the source is read from the Git provider, not from a stored archive")
    with zipfile.ZipFile(src.zip_path) as zf:
        bad = zf.testzip()
        count = len(zf.infolist())
    if bad:
        return failed("A stored file does not match its CRC-32 checksum.", [bad],
                      [Finding("Damaged file in the stored archive", "The archive member does not match its checksum.",
                               [bad], file=bad)])
    return passed(f"{count} archive members match their CRC-32 checksums")


@check("STR-003", rule="codeskys.structure.detection", name="Project type and framework detection",
       category="project_structure", severity="high", mandatory=True,
       description="Identifies the project type, framework, language, runtime, entry point, package manager and build "
                   "settings from the source, the way the deployment detects them.",
       recommendation="Make sure the application's entry point and dependency manifest are part of the source.")
def detection(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    f = facts(ctx)
    rep = ctx.readiness or {}
    ev = [f"{k.replace('_', ' ')}: {f[k]}" for k in ("project_type", "framework", "language", "runtime_version",
                                                     "root_dir", "entry_point", "package_manager", "start")]
    if rep.get("kind") == "unsafe":
        return failed("The project must not be deployed: " + rep["summary"], ev,
                      [Finding("Project must not be deployed", rep["summary"], [rep["summary"]], severity="critical",
                               rule_id="codeskys.structure.unsafe",
                               recommendation="Remove the intentionally vulnerable or host-access configuration.")],
                      severity="critical")
    problems = [p for p in rep.get("problems", []) if p["origin"] in ("source", "unsupported")]
    if problems:
        return failed("No deployable application was found: " + problems[0]["message"], ev + [p["message"] for p in problems],
                      [Finding("No deployable application found", problems[0]["message"], [p["message"] for p in problems],
                               recommendation=rep.get("missing") or "Add the application's entry point and manifest.")])
    if f["framework"] == UNKNOWN:
        return warning("The framework could not be identified from the source.", ev,
                       [Finding("Framework not identified", "Neither a known framework nor a Dockerfile was found.", ev,
                                severity="medium")], severity="medium")
    return passed(f"{f['project_type']} ({f['framework']}, {f['language']})", ev)


@check("STR-004", rule="codeskys.structure.multiple_apps", name="Single application in the source",
       category="project_structure", severity="low",
       description="Detects several deployable applications in one upload or repository.",
       recommendation="Confirm the application root in Project → Configuration.")
def multiple_apps(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    rep = ctx.readiness
    if rep is None:
        from .analyzer import analyze
        try:
            apps = analyze({p: src.read(p) for p in src.files}).get("apps") or []
        except Exception:
            return unavailable("the repository layout could not be analysed")
        roots = sorted({a.get("root") or "." for a in apps if a.get("deploy_path")})
        if len(roots) > 1 and not ctx.project["root_dir"]:
            return warning(f"{len(roots)} applications were found.", roots)
        return passed("one application" if roots else "no separate applications found", roots)
    several = [w for w in rep.get("warnings", []) if w.startswith("Several applications were found")]
    cands = [c["root"] or "." for c in rep.get("candidates", []) if c.get("deployable")]
    if several:
        return warning(several[0], cands)
    return passed(f"{max(1, len(cands))} deployable application(s); root {src.root_dir or 'top level'}", cands)


@check("STR-005", rule="codeskys.structure.machine_paths", name="No paths from the developer's computer",
       category="project_structure", severity="medium",
       description="Finds absolute paths such as C:\\Users\\... or /home/<name>/ that do not exist on a server.",
       recommendation="Use paths relative to the project folder.")
def machine_paths(ctx):
    from . import projectscan
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    found = projectscan.machine_paths(src.app_files, src.app_read)
    if found:
        return warning(f"{len(found)} file(s) open files by absolute paths.", [f"{f}: {p}" for f, p in found],
                       [Finding("Path from the developer's computer", f"{f} refers to {p}", [p], file=src.app_path(f))
                        for f, p in found])
    return passed("no absolute developer paths in the top-level source files")


@check("STR-006", rule="codeskys.structure.confidential_documents", name="No confidential documents",
       category="project_structure", severity="medium",
       description="Finds documents marked confidential or owner-only in the deployed source.",
       recommendation="Remove private documents from the upload.")
def confidential(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    rep = ctx.readiness
    if rep is None:
        return not_applicable("only stored upload archives are checked for confidential documents")
    if rep.get("confidential"):
        public = (ctx.production or {}).get("provider") == "static"
        return warning("Documents marked confidential are part of the deployed source"
                       + (" and the site is published as files, so they may be publicly reachable." if public else "."),
                       rep["confidential"], [Finding("Confidential document in the source", "", [c], file=c)
                                             for c in rep["confidential"]], severity="high" if public else "medium")
    return passed("no documents marked confidential")


@check("STR-007", rule="codeskys.structure.data_files", name="Data files parse cleanly",
       category="project_structure", severity="low",
       description="Validates CSV, TSV and JSON data files (column counts, JSON syntax) and finds empty data files.",
       recommendation="Fix or replace the files listed.")
def data_files(ctx):
    from .projectdata import DATA_FORMATS, profile
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    if src.zip_path is None:
        return not_applicable("data files are validated in stored upload archives")
    bad, empty, checked = [], [], 0
    with zipfile.ZipFile(src.zip_path) as zf:
        for rel, info in src.infos.items():
            ext = posixpath.splitext(rel.lower())[1]
            if ext in DATA_FORMATS and info.file_size == 0:
                empty.append(rel)
            elif ext in (".csv", ".tsv", ".json") and 0 < info.file_size <= 25 * 1024 * 1024:
                checked += 1
                try:
                    prof = profile(rel, zf.read(info), info.file_size)
                except (zipfile.BadZipFile, OSError):
                    continue
                if prof["validation"] in ("warning", "invalid"):
                    bad.append((rel, prof["detail"]))
    if bad or empty:
        out = [Finding("Data file does not parse cleanly", d, [f"{r}: {d}"], file=r, severity="medium") for r, d in bad]
        out += [Finding("Empty data file", "The file contains no bytes.", [r], file=r) for r in empty]
        return warning(f"{len(bad)} data file(s) with structural problems, {len(empty)} empty.",
                       [f"{r}: {d}" for r, d in bad] + empty, out, severity="medium" if bad else "low")
    if not checked:
        return not_applicable("the source contains no CSV, TSV or JSON data files")
    return passed(f"{checked} data file(s) parse cleanly")


# ============================================================================================== B. Configuration

@check("CFG-001", rule="codeskys.config.framework_supported", name="Framework supported",
       category="configuration", severity="high", mandatory=True,
       description="The project's framework is one Codeskys builds, and matches what the source contains.",
       recommendation="Choose the framework your app uses in Project → Configuration, or add a Dockerfile.")
def framework_supported(ctx):
    from . import projectscan
    from .gitinfo import FRAMEWORKS
    configured = ctx.project["framework"]
    if configured and configured not in FRAMEWORKS:
        return failed(f"The configured framework {configured!r} is not supported.", [f"configured: {configured}"])
    src = _src(ctx)
    if src is None:
        if configured:
            return passed(f"configured framework {FRAMEWORKS[configured]['name']} is supported "
                          "(not compared with the source: source unavailable)", [f"configured: {configured}"])
        return _no_source(ctx)
    found = detected_framework(ctx)
    unsupported = projectscan.unsupported_reason(src.app_files, src.app_read)
    if not found and unsupported:
        return failed(unsupported, [unsupported])
    ev = [f"configured: {configured or 'not set'}", f"detected in source: {found or UNKNOWN}"]
    if found and configured and family(found) != family(configured) and configured not in ("docker", "compose"):
        return warning(f"The project is set to {FRAMEWORKS[configured]['name']}, but the source looks like "
                       f"{FRAMEWORKS.get(found, {}).get('name', found)}.", ev, severity="medium")
    if not found and not configured:
        return failed("No supported framework was found in the source and none is configured.", ev)
    name = FRAMEWORKS.get(found or configured, {}).get("name", found or configured)
    return passed(f"{name} is supported", ev)


@check("CFG-002", rule="codeskys.config.app_root", name="Application root exists",
       category="configuration", severity="high", mandatory=True,
       description="The configured (or detected) application root is a folder of the source that contains files.",
       recommendation="Set the application root to the folder that holds the app (Project → Configuration).")
def app_root(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    root = (ctx.project["root_dir"] or "").strip("/")
    if root and not src.app_files:
        return failed(f"The configured application root {root}/ does not exist in the source.", [f"root: {root}/"])
    where = f"{src.root_dir}/" if src.root_dir else "top level"
    return passed(f"{where} ({'configured' if root else 'detected'}) contains {len(src.app_files)} files")


@check("CFG-003", rule="codeskys.config.entry_point", name="Entry point exists",
       category="configuration", severity="high", mandatory=True,
       description="The file the start command (or the static site) begins with exists in the application root.",
       recommendation="Correct the start command, or add the entry file the command names.")
def entry_exists(ctx):
    from .buildpolicy import required_files
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    s = settings_for(ctx)
    fam = project_family(ctx)
    files = src.app_files
    if fam == "docker":
        return passed("Dockerfile present") if "Dockerfile" in files else failed("The Dockerfile is missing.")
    if fam == "compose":
        c = next((c for c in COMPOSE_NAMES if c in files), None)
        return passed(f"{c} present") if c else failed("The compose file is missing.")
    missing = [(what, paths) for what, paths in required_files(s.get("install") or "", s.get("start") or "")
               if not any(p in files for p in paths)]
    if missing:
        what, paths = missing[0]
        return failed(f"{what} is not in the application root.", [f"start: {s.get('start')}"] + [", ".join(p) for _, p in missing],
                      [Finding("Entry file referenced by the commands is missing", f"{what} was not found.",
                               paths, file=src.app_path(paths[0]))])
    ep = entry_point(ctx)
    if ep and (ep in files or s.get("static")):
        return passed(f"entry point {ep}", [f"start: {s.get('start') or 'static files'}"])
    if s.get("static") and s.get("build"):
        return passed("built during deployment; source entry " + (ep or "chosen by the build tool"),
                      [f"build: {s['build']}", f"output: {s.get('output')}"])
    if ep:
        return warning(f"The start command refers to {ep}, which could not be confirmed in the source.",
                       [f"start: {s.get('start')}"], severity="medium")
    return failed("No entry point could be identified for the start command.", [f"start: {s.get('start') or 'none'}"])


@check("CFG-004", rule="codeskys.config.manifest", name="Dependency manifest exists",
       category="configuration", severity="high",
       description="Python projects list dependencies in requirements.txt / pyproject.toml / Pipfile; Node.js "
                   "projects in package.json.",
       recommendation="Add the dependency manifest of your project to the application root.")
def manifest(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    fam = project_family(ctx)
    files = src.app_files
    if fam == "python":
        have = [m for m in PY_MANIFESTS if m in files]
        if have:
            return passed(", ".join(have))
        return warning("No requirements.txt, pyproject.toml or Pipfile: Codeskys installs the packages it recognises "
                       "in the imports, without versions you chose.", severity="medium")
    if fam in ("node", "node-static"):
        return passed("package.json") if "package.json" in files else failed("package.json is missing.")
    if fam in ("spring",):
        have = [m for m in ("pom.xml", "build.gradle", "build.gradle.kts") if m in files]
        return passed(", ".join(have)) if have else failed("No pom.xml or build.gradle.")
    if fam == "laravel":
        return passed("composer.json") if "composer.json" in files else failed("composer.json is missing.")
    return not_applicable(f"{fam} projects install nothing from a manifest at deployment"
                          if fam in ("static", "docker", "compose", "php", "docs") else "the project type is unknown")


def _script_exists(pkg, cmd) -> tuple:
    """(script name or None, exists) for npm/yarn/pnpm run commands."""
    w = _words(cmd)
    if not w or w[0] not in ("npm", "yarn", "pnpm", "bun"):
        return None, True
    if len(w) >= 3 and w[1] in ("run", "run-script"):
        name = w[2]
    elif w[0] in ("yarn", "pnpm", "bun") and len(w) >= 2 and w[1] not in ("install", "add", "ci", "i"):
        name = w[1]
    elif len(w) >= 2 and w[1] in ("start", "test"):
        name = w[1]
    else:
        return None, True
    scripts = (pkg or {}).get("scripts") if isinstance((pkg or {}).get("scripts"), dict) else {}
    return name, name in scripts or (name == "start" and "server.js" in (pkg or {}).get("_files", ()))


@check("CFG-005", rule="codeskys.config.install_command", name="Install command valid",
       category="configuration", severity="high",
       description="The install command is a valid single command and the files and tools it relies on exist "
                   "(npm ci needs package-lock.json, pip -r needs its requirements file, ...).",
       recommendation="Correct the install command in Project → Configuration, or leave it empty for the default.")
def install_command(ctx):
    from .buildpolicy import required_files
    s = settings_for(ctx)
    if s.get("error"):
        return failed(s["error"], [s["error"]])
    cmd = s.get("install") or ""
    if not cmd:
        return not_applicable("no install step for this project")
    src = _src(ctx)
    src_note = s["sources"].get("install", "detected")
    if src is None:
        return unavailable("the command is valid, but the files it uses cannot be checked without the source",
                           [f"install ({src_note}): {cmd}"])
    files = src.app_files
    w = _words(cmd)
    problems = [f"{what} is missing" for what, paths in required_files(cmd, "") if not any(p in files for p in paths)]
    if w[:2] == ["npm", "ci"] and "package-lock.json" not in files:
        problems.append("npm ci requires package-lock.json, which is missing")
    if w[:1] == ["yarn"] and "package.json" not in files:
        problems.append("yarn needs package.json")
    if w[:1] == ["pnpm"] and "pnpm-lock.yaml" not in files and "--frozen-lockfile" in w:
        problems.append("pnpm --frozen-lockfile needs pnpm-lock.yaml")
    if w[:1] == ["poetry"] and "pyproject.toml" not in files:
        problems.append("poetry needs pyproject.toml")
    if problems:
        return failed("; ".join(problems).capitalize() + ".", [f"install ({src_note}): {cmd}"] + problems)
    return passed(f"{cmd} ({src_note})")


@check("CFG-006", rule="codeskys.config.build_command", name="Build command valid",
       category="configuration", severity="high",
       description="The build command exists and refers to a script or file that exists; front-end frameworks "
                   "that must be built have a build step.",
       recommendation="Add the build script to package.json, or correct the build command.")
def build_command(ctx):
    s = settings_for(ctx)
    fam = project_family(ctx)
    if s.get("error"):
        return failed(s["error"], [s["error"]])
    cmd = s.get("build") or ""
    if fam in ("docker", "compose"):
        return not_applicable("the build is defined by the Dockerfile / compose file")
    if not cmd:
        if fam == "node-static":
            return failed("This front-end framework must be built, but there is no build command.")
        return not_applicable("this project has no build step")
    src = _src(ctx)
    if src is None:
        return unavailable("the scripts the command runs cannot be checked without the source", [f"build: {cmd}"])
    pkg = _pkg(ctx)
    name, ok = _script_exists(pkg, cmd)
    if name and not ok:
        return failed(f'package.json has no "{name}" script, so "{cmd}" fails.',
                      [f"build ({s['sources'].get('build')}): {cmd}", "scripts: " + ", ".join(sorted((pkg or {}).get("scripts") or {}))],
                      [Finding("Build script missing", f'"{cmd}" runs a script that package.json does not define.',
                               [cmd], file=src.app_path("package.json"))])
    if "manage.py" in cmd and "manage.py" not in src.app_files:
        return failed(f'"{cmd}" needs manage.py, which is missing.', [cmd])
    return passed(f"{cmd} ({s['sources'].get('build')})")


@check("CFG-007", rule="codeskys.config.start_command", name="Start command configured",
       category="configuration", severity="high", mandatory=True,
       description="A server application has a start command (configured or detected) that refers to an existing "
                   "script or module.",
       recommendation="Set the start command in Project → Configuration (for example gunicorn app:app).")
def start_command(ctx):
    s = settings_for(ctx)
    fam = project_family(ctx)
    if s.get("error"):
        return failed(s["error"], [s["error"]])
    if fam in ("docker",):
        src = _src(ctx)
        text = (src.app_read("Dockerfile") if src else None) or ""
        if not src:
            return _no_source(ctx)
        if re.search(r"^\s*(CMD|ENTRYPOINT)\b", text, re.M | re.I):
            return passed("CMD / ENTRYPOINT in the Dockerfile")
        return failed("The Dockerfile has no CMD or ENTRYPOINT, so the container has nothing to run.")
    if fam == "compose":
        return not_applicable("each compose service defines its own command")
    if s.get("static"):
        return not_applicable("static sites are served as files; no start command runs")
    cmd = s.get("start") or ""
    if not cmd:
        return failed("No start command is configured and none could be detected.")
    src = _src(ctx)
    if src is not None and fam in ("node",):
        pkg = _pkg(ctx) or {}
        name, ok = _script_exists(pkg | {"_files": tuple(src.app_files)}, cmd)
        if name and not ok:
            return failed(f'"{cmd}" runs the "{name}" script, which package.json does not define.', [cmd],
                          [Finding("Start script missing", "", [cmd], file=src.app_path("package.json"))])
    return passed(f"{cmd} ({s['sources'].get('start')})")


@check("CFG-008", rule="codeskys.config.runtime_version", name="Runtime version supported",
       category="configuration", severity="medium",
       description="The Python or Node.js version the project declares is one Codeskys provides.",
       recommendation="Declare a supported version (.python-version / runtime.txt, or engines.node / Node setting).")
def runtime_version(ctx):
    from . import projectscan
    from .dockerfiles import NODE_IMAGES
    fam = project_family(ctx)
    src = _src(ctx)
    if fam == "python":
        if src is None:
            return _no_source(ctx)
        v, why = projectscan.python_version(src.app_files, src.app_read)
        if "does not offer" in why:
            return warning(why, [why])
        return passed(f"Python {v}" + (f" ({why})" if why else " (platform default; none declared)"),
                      [f"supported: {', '.join(projectscan.PYTHON_VERSIONS)}"])
    if fam in ("node", "node-static"):
        configured = str(ctx.project["node_version"] or "20")
        if configured not in NODE_IMAGES:
            return failed(f"Node.js {configured} is not offered (available: {', '.join(NODE_IMAGES)}).", [configured])
        if src is None:
            return passed(f"Node.js {configured} (project setting; not compared with package.json: source unavailable)")
        major, why = projectscan.node_version(src.app_files, src.app_read)
        if major and str(major) not in NODE_IMAGES:
            return warning(f"The project needs Node.js {major}, which is not offered.", [why])
        return passed(f"Node.js {major or configured}" + (f" ({why})" if why else ""),
                      [f"available: {', '.join(NODE_IMAGES)}"])
    if fam == "docker":
        if src is None:
            return _no_source(ctx)
        m = re.search(r"^\s*FROM\s+(?:--\S+\s+)?([^\s]+)", src.app_read("Dockerfile") or "", re.M | re.I)
        if not m:
            return failed("The Dockerfile has no FROM instruction.")
        image = m.group(1)
        eol = re.match(r"(?:.*/)?(python):(2\.|3\.[0-7]\b)|(?:.*/)?(node):(\d+)", image)
        if eol and (eol.group(2) or (eol.group(4) and int(eol.group(4)) < 18)):
            return warning(f"The base image {image} uses a runtime version that no longer receives security fixes.",
                           [image])
        return passed(f"base image {image}" + ("" if ":" in image else " (no tag: 'latest' changes over time)"))
    return not_applicable("no language runtime version applies to this project type")


@check("CFG-009", rule="codeskys.config.port", name="Port configuration valid",
       category="configuration", severity="medium",
       description="The application port is a valid TCP port and agrees with the start command and Dockerfile.",
       recommendation="Set the port the application listens on in Project → Configuration.")
def port_config(ctx):
    s = settings_for(ctx)
    if s.get("static"):
        return not_applicable("static sites are served by Codeskys on its own port")
    port = s.get("port")
    try:
        port = int(port)
    except (TypeError, ValueError):
        return failed(f"The port {port!r} is not a number.")
    if not 1 <= port <= 65535:
        return failed(f"Port {port} is outside 1-65535.", [str(port)])
    ev = [f"port: {port} ({s['sources'].get('port')})"]
    cmd = s.get("start") or ""
    m = re.search(r"(?:--port[ =]|-p\s|--server\.port[ =]|-b\s+\S*:|--bind[ =]\S*:)(\d{2,5})", cmd)
    if m and int(m.group(1)) != port:
        return warning(f"The start command listens on {m.group(1)}, the project expects {port}.", ev + [cmd])
    src = _src(ctx)
    if src is not None and "Dockerfile" in src.app_files and project_family(ctx) == "docker":
        ex = re.findall(r"^\s*EXPOSE\s+(\d{2,5})", src.app_read("Dockerfile") or "", re.M | re.I)
        if ex and str(port) not in ex and ctx.project["port"]:
            return warning(f"The Dockerfile exposes {', '.join(ex)}, the project is set to {port}.", ev + [f"EXPOSE {e}" for e in ex])
    return passed(f"port {port}", ev)


_FRAMEWORK_FILES = {"django": [("manage.py", ["manage.py"])],
                    "angular": [("angular.json", ["angular.json"])],
                    "cra": [("public/index.html", ["public/index.html"])],
                    "react": [("index.html (Vite entry page)", ["index.html"])],
                    "vue": [("index.html or vue.config.js", ["index.html", "vue.config.js", "public/index.html"])],
                    "nuxt": [("nuxt.config", ["nuxt.config.ts", "nuxt.config.js", "nuxt.config.mjs"])],
                    "svelte": [("svelte.config.js", ["svelte.config.js", "svelte.config.ts"])],
                    "astro": [("astro.config", ["astro.config.mjs", "astro.config.ts", "astro.config.js"])],
                    "gatsby": [("gatsby-config", ["gatsby-config.js", "gatsby-config.ts", "gatsby-config.mjs"])],
                    "nextjs": [("a pages/ or app/ folder", ["__next_dir__"])]}


@check("CFG-010", rule="codeskys.config.framework_files", name="Required configuration files",
       category="configuration", severity="medium",
       description="Framework-specific files the build needs (manage.py for Django, angular.json for Angular, the "
                   "Vite entry page, ...).",
       recommendation="Add the missing framework file to the application root.")
def framework_files(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    fw = detected_framework(ctx) or ctx.project["framework"]
    need = _FRAMEWORK_FILES.get(fw)
    if not need:
        return not_applicable(f"no framework-specific configuration file is required for {fw or 'this project'}")
    files = src.app_files
    missing = []
    for what, paths in need:
        if paths == ["__next_dir__"]:
            if not any(f.startswith(("pages/", "app/", "src/pages/", "src/app/")) for f in files):
                missing.append(what)
        elif not any(p in files for p in paths):
            missing.append(what)
    if missing:
        return failed(f"Missing: {', '.join(missing)}.", missing)
    return passed("present: " + ", ".join(w for w, _ in need))


@check("CFG-011", rule="codeskys.config.docker", name="Docker configuration valid",
       category="configuration", severity="high",
       description="A Dockerfile starts with FROM and has CMD/ENTRYPOINT; a compose file parses, defines services and "
                   "does not request privileged mode, host networking or the Docker socket.",
       recommendation="Correct the Dockerfile / compose file as described in the evidence.")
def docker_config(ctx):
    import yaml
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    files = src.app_files
    compose = next((c for c in COMPOSE_NAMES if c in files), None)
    if "Dockerfile" not in files and not compose:
        return not_applicable("the project has no Dockerfile or compose file")
    problems, ev = [], []
    if "Dockerfile" in files:
        text = src.app_read("Dockerfile") or ""
        instr = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        first = next((i for i in instr if not i.upper().startswith("ARG")), "")
        if not first.upper().startswith("FROM"):
            problems.append("Dockerfile: the first instruction (after ARG) is not FROM")
        if not any(i.upper().startswith(("CMD", "ENTRYPOINT")) for i in instr):
            problems.append("Dockerfile: no CMD or ENTRYPOINT")
        ev.append(f"Dockerfile: {len(instr)} instructions")
    if compose:
        try:
            doc = yaml.safe_load(src.app_read(compose) or "") or {}
        except yaml.YAMLError as exc:
            doc = None
            problems.append(f"{compose}: not valid YAML ({str(exc).splitlines()[0][:120]})")
        if doc is not None:
            services = doc.get("services") if isinstance(doc, dict) else None
            if not isinstance(services, dict) or not services:
                problems.append(f"{compose}: no services defined")
            else:
                ev.append(f"{compose}: services {', '.join(list(services)[:10])}")
                for name, svc in services.items():
                    svc = svc if isinstance(svc, dict) else {}
                    if svc.get("privileged"):
                        problems.append(f"{compose}: service {name} is privileged")
                    if str(svc.get("network_mode", "")) == "host":
                        problems.append(f"{compose}: service {name} uses host networking")
                    if any("docker.sock" in str(v) for v in svc.get("volumes") or []):
                        problems.append(f"{compose}: service {name} mounts the Docker socket")
    if problems:
        return failed("; ".join(problems) + ".", ev + problems,
                      [Finding("Docker configuration problem", p, [p], file=src.app_path("Dockerfile" if p.startswith("Dockerfile")
                                                                                       else compose)) for p in problems])
    return passed("; ".join(ev), ev)


_ENV_PY = re.compile(r"""os\.environ\[\s*["']([A-Z][A-Z0-9_]{1,60})["']\s*\]|os\.(?:environ\.get|getenv)\(\s*["']([A-Z][A-Z0-9_]{1,60})["']\s*\)""")
_ENV_JS = re.compile(r"""process\.env\.([A-Z][A-Z0-9_]{1,60})\b(?!\s*(?:\|\||\?\?))""")
_PLATFORM_ENV = {"PORT", "HOST", "NODE_ENV", "PYTHONUNBUFFERED", "PATH", "HOME", "PWD", "HOSTNAME", "DEBUG", "TZ",
                 "LANG", "CI", "PYTHONPATH", "WEB_CONCURRENCY", "VERCEL", "NETLIFY", "RENDER", "DYNO"}


@check("CFG-012", rule="codeskys.config.env_missing", name="Required environment variables set",
       category="configuration", severity="medium",
       description="Environment variables the code reads without a fallback (os.environ['X'], os.getenv('X'), "
                   "process.env.X) are set for the project.",
       recommendation="Add the missing variables in Environment variables (mark credentials as secret).")
def env_missing(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    have = {r["key"] for r in ctx.conn.execute("SELECT key FROM env_vars WHERE project_id = ?", (ctx.project["id"],))}
    have |= {k for k in _PLATFORM_ENV} | {k for k in have}
    need = {}
    pre = src.root_dir + "/" if src.root_dir else ""
    for path, text in _text_files(ctx):
        if not path.startswith(pre) or not path.endswith((".py", ".js", ".mjs", ".cjs", ".ts")):
            continue
        rx = _ENV_PY if path.endswith(".py") else _ENV_JS
        for m in rx.finditer(text):
            name = m.group(1) or (m.group(2) if m.lastindex and m.lastindex >= 2 else None)
            if name and not name.startswith(("CODESKYS_", "NEXT_PUBLIC_", "VITE_", "REACT_APP_")) and name not in have:
                need.setdefault(name, f"{path}:{_line_of(text, m.start())}")
    if need:
        return warning(f"{len(need)} variable(s) the code requires are not set for the project.",
                       [f"{k} (read at {v})" for k, v in sorted(need.items())],
                       [Finding(f"Environment variable {k} is not set", f"The code reads {k} without a fallback value.",
                                [v], file=v.rsplit(":", 1)[0], line=int(v.rsplit(":", 1)[1])) for k, v in sorted(need.items())[:30]])
    return passed(f"every variable read without a fallback is set ({_coverage(ctx)})")


# ============================================================================================== C. Deployment

@check("DEP-001", rule="codeskys.deploy.exists", name="Deployment exists",
       category="deployment", severity="medium", mandatory=True,
       description="The project has at least one deployment record.", recommendation="Deploy the project.")
def deployment_exists(ctx):
    if not ctx.deployments:
        return failed("The project has never been deployed.")
    return passed(f"{len(ctx.deployments)} deployment(s); newest #{ctx.latest['number']} created {ctx.latest['created_at']}")


@check("DEP-002", rule="codeskys.deploy.latest_status", name="Latest deployment succeeded",
       category="deployment", severity="high", mandatory=True,
       description="The newest deployment finished successfully and is not simulated.",
       recommendation="Open the deployment for its logs and diagnosis, correct it and redeploy.")
def latest_status(ctx):
    from . import engine
    from .security import for_student
    d = ctx.latest
    if d is None:
        return unavailable("there is no deployment")
    ident = f"deployment #{d['number']} ({d['status']})"
    if d["provider"] == engine.SIMULATOR:
        return warning(f"{ident} is simulated: no real application was built or started.", [ident], severity="medium")
    if d["status"] == "ready":
        return passed(f"{ident}, finished {d['finished_at'] or d['created_at']}", [ident])
    if d["status"] == "failed":
        return failed(f"{ident}: {for_student(d['error']) or 'the deployment failed'}", [ident])
    if d["status"] in ("queued", "building"):
        return warning(f"{ident} is still in progress; its outcome is not known yet.", [ident], severity="info")
    return warning(f"{ident}.", [ident, for_student(d["teardown_note"]) or ""], severity="low")


@check("DEP-003", rule="codeskys.deploy.url_exists", name="Deployment URL recorded",
       category="deployment", severity="high", mandatory=True,
       description="The production deployment has an address visitors can open.",
       recommendation="Redeploy; if it persists, open the deployment's logs.")
def url_exists(ctx):
    from . import engine
    prod = ctx.production
    if prod is not None and prod["provider"] == engine.JOB:
        return not_applicable("this project is a Python job without a website")
    url, reason = ctx.deployment_url()
    if url is None:
        return failed(f"No live address: {reason}.", [reason])
    return passed(url, [url])


@check("DEP-004", rule="codeskys.deploy.reachable", name="Deployment URL reachable",
       category="deployment", severity="high", mandatory=True,
       description="A GET request to the deployment address gets an HTTP answer (with the configured retries).",
       recommendation="Check the deployment's logs and container status; restart or redeploy the application.")
def reachable(ctx):
    from . import engine
    prod = ctx.production
    if prod is not None and prod["provider"] == engine.JOB:
        return not_applicable("this project is a Python job without a website")
    target, reason = ctx.target()
    if target is None:
        url, _ = ctx.deployment_url()
        return unavailable(reason) if url else unavailable(f"there is no live address ({reason})")
    r = ctx.main_response()
    if r["ok"]:
        return passed(f"HTTP {r['status']} from {target['url']} in {r['total_ms']} ms", r["attempt_summary"])
    return failed(f"{target['url']} did not answer: {r['error']}.", r["attempt_summary"])


@check("DEP-005", rule="codeskys.deploy.http_valid", name="Valid HTTP response",
       category="deployment", severity="medium",
       description="The home page answers 2xx, or redirects (3xx) to a location.",
       recommendation="Make the application serve its home page (or redirect it) at the deployment address.")
def http_valid(ctx):
    r = ctx.main_response()
    if r is None or not r["ok"]:
        return unavailable("no HTTP answer to inspect" + (f" ({r['error']})" if r else ""))
    st = r["status"]
    ev = [f"HTTP {st}", f"content-type: {r['headers'].get('content-type', 'none')}"]
    if 200 <= st < 300:
        return passed(f"HTTP {st}", ev)
    if 300 <= st < 400:
        loc = r["headers"].get("location")
        return passed(f"HTTP {st} redirect to {loc}", ev) if loc else failed(f"HTTP {st} without a Location header.", ev)
    if st >= 500:
        return unavailable("the server answered with an error; see the server-error check", ev)
    return failed(f"The home page answers HTTP {st}.", ev)


@check("DEP-006", rule="codeskys.deploy.server_errors", name="No server errors",
       category="deployment", severity="high",
       description="Neither the home page nor a request for a missing page answers with HTTP 5xx.",
       recommendation="Open the application logs: a 5xx answer means the application raised an error.")
def server_errors(ctx):
    r = ctx.main_response()
    if r is None or not r["ok"]:
        return unavailable("no HTTP answer to inspect" + (f" ({r['error']})" if r else ""))
    nf = ctx.get_path("/codeskys-review-missing-page")
    ev = [f"/: HTTP {r['status']}"] + ([f"/codeskys-review-missing-page: HTTP {nf['status']}"] if nf and nf["ok"] else [])
    bad = [e for e in ev if re.search(r"HTTP 5\d\d", e)]
    if bad:
        return failed("The application answers with server errors.", ev)
    return passed("no 5xx answers", ev)


def _public_target(ctx):
    target, reason = ctx.target()
    if target is None:
        return None, unavailable(reason or "no live address")
    if target["local"]:
        return None, not_applicable("the deployment runs on this computer's loopback address (local backend); it is "
                                    "not reachable from the internet, so HTTPS does not apply")
    return target, None


@check("DEP-007", rule="codeskys.deploy.https", name="HTTPS enabled",
       category="deployment", severity="high",
       description="The deployment answers over HTTPS with a certificate that verifies for its host name.",
       recommendation="Serve the application over HTTPS (Codeskys domains get certificates automatically).")
def https_enabled(ctx):
    from urllib.parse import urlsplit
    from .reviewnet import ProbeRefused, authorize, fetch
    target, skip = _public_target(ctx)
    if skip:
        return skip
    parts = urlsplit(target["url"])
    if parts.scheme == "https":
        r = ctx.main_response()
        if r["ok"]:
            return passed(f"answered over verified HTTPS (HTTP {r['status']})", [target["url"]])
        if r["error_kind"] == "tls":
            return failed(f"The HTTPS connection failed: {r['error']}.", [target["url"], r["error"]])
        return unavailable(f"no answer over HTTPS ({r['error']})")
    https_url = "https://" + parts.netloc + "/"
    try:
        alt = authorize(ctx.conn, ctx.cfg, ctx.project, https_url)
    except ProbeRefused as exc:
        return unavailable(str(exc))
    r = fetch(alt, timeout=float(ctx.settings["timeout_s"]))
    if r["ok"]:
        return warning("HTTPS works, but the recorded address uses plain HTTP.", [target["url"], f"{https_url}: HTTP {r['status']}"],
                       severity="medium")
    return failed("The deployment is served over plain HTTP only.", [target["url"], f"{https_url}: {r['error']}"])


@check("DEP-008", rule="codeskys.deploy.tls_certificate", name="TLS certificate valid",
       category="deployment", severity="high",
       description="A verified TLS handshake: the certificate chains to a trusted root, matches the host name and "
                   "is not expired (warning under 14 days).",
       recommendation="Renew or replace the certificate.")
def tls_certificate(ctx):
    from urllib.parse import urlsplit
    from .reviewnet import tls_info
    target, skip = _public_target(ctx)
    if skip:
        return skip
    parts = urlsplit(target["url"])
    if parts.scheme != "https":
        return unavailable("the recorded address is not HTTPS")
    t = ctx.memo("tls", lambda: tls_info(parts.hostname, target["address"], parts.port or 443,
                                         float(ctx.settings["timeout_s"])))
    if not t["valid"]:
        return failed(f"The certificate is not valid: {t['error']}.", [t["error"]])
    ev = [f"subject: {t['subject']}", f"issuer: {t['issuer']}", f"valid from {t['not_before']} to {t['not_after']}",
          f"protocol: {t['protocol']}", "names: " + ", ".join(t["san"])]
    if t["days_left"] < 14:
        return warning(f"The certificate expires in {t['days_left']} day(s).", ev, severity="medium")
    return passed(f"valid for {t['days_left']} more days (issuer {t['issuer'][:80]})", ev)


@check("DEP-009", rule="codeskys.deploy.http_redirect", name="HTTP redirects to HTTPS",
       category="deployment", severity="medium",
       description="A plain-HTTP request to the host is redirected to HTTPS (or plain HTTP is not offered).",
       recommendation="Redirect http:// to https:// at the proxy.")
def http_redirect(ctx):
    from urllib.parse import urlsplit
    from .reviewnet import ProbeRefused, authorize, fetch
    target, skip = _public_target(ctx)
    if skip:
        return skip
    parts = urlsplit(target["url"])
    if parts.scheme != "https":
        return unavailable("the recorded address is plain HTTP; see HTTPS enabled")
    try:
        alt = authorize(ctx.conn, ctx.cfg, ctx.project, f"http://{parts.hostname}/")
    except ProbeRefused as exc:
        return unavailable(str(exc))
    r = fetch(alt, timeout=float(ctx.settings["timeout_s"]))
    if not r["ok"]:
        return passed(f"plain HTTP is not offered ({r['error']})", [f"http://{parts.hostname}/: {r['error']}"])
    loc = r["headers"].get("location", "")
    ev = [f"http://{parts.hostname}/: HTTP {r['status']}" + (f" -> {loc}" if loc else "")]
    if 300 <= r["status"] < 400 and loc.startswith("https://"):
        return passed(f"HTTP {r['status']} redirect to HTTPS", ev)
    return warning("Plain HTTP is served without a redirect to HTTPS.", ev)


@check("DEP-010", rule="codeskys.deploy.timeout", name="Responds within the timeout",
       category="deployment", severity="medium",
       description="The deployment answers within the configured timeout (Review settings).",
       recommendation="Find what makes the first response slow (start-up work, slow queries).")
def within_timeout(ctx):
    r = ctx.main_response()
    if r is None:
        return unavailable(ctx.target()[1] or "no live address")
    limit = ctx.settings["timeout_s"]
    if r["ok"]:
        return passed(f"answered in {r['total_ms']} ms (limit {limit} s)", r["attempt_summary"])
    if r["error_kind"] == "timeout":
        return failed(f"No answer within {limit} s.", r["attempt_summary"])
    return unavailable(f"the request failed before timing out ({r['error']})", r["attempt_summary"])


@check("DEP-011", rule="codeskys.deploy.matches_record", name="Live deployment matches its record",
       category="deployment", severity="medium",
       description="The production pointer, the stored archive digest and (for static sites) the served home page "
                   "match the deployment record.",
       recommendation="Redeploy so the live site and its record agree.")
def matches_record(ctx):
    import hashlib
    from . import engine
    prod = ctx.production
    if prod is None:
        return unavailable("there is no production deployment")
    ev = [f"production: deployment #{prod['number']} ({prod['status']})"]
    problems = []
    if prod["status"] != "ready":
        problems.append(f"the production pointer refers to a deployment that is {prod['status']}")
    src = _src(ctx)
    verified = []
    if src is not None and src.zip_path is not None and src.deployment and src.deployment["id"] == prod["id"]:
        recorded = (prod["commit_sha"] or "").lower()
        if re.fullmatch(r"[0-9a-f]{40}", recorded):
            h = hashlib.sha1()
            with open(src.zip_path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            if src.zip_path.name.endswith(".snapshot.zip"):
                ev.append("archive digest: a source snapshot is kept, the digest recorded is of the original upload")
            elif h.hexdigest() == recorded:
                verified.append("stored archive SHA-1 matches the digest recorded at upload")
            else:
                problems.append("the stored archive's SHA-1 differs from the digest recorded at upload")
    if prod["provider"] == engine.STATIC and src is not None and src.zip_path is not None:
        r = ctx.main_response()
        rep = ctx.readiness or {}
        site = (rep.get("root_dir") or "").strip("/")
        name = (site + "/" if site else "") + "index.html"
        info = getattr(src, "infos", {}).get(name)
        if r and r["ok"] and r["status"] == 200 and info is not None and not r["truncated"]:
            with zipfile.ZipFile(src.zip_path) as zf:
                stored = zf.read(info)
            if hashlib.sha1(stored).hexdigest() == hashlib.sha1(r["body"]).hexdigest():
                verified.append(f"served home page is byte-identical to {name} of the archive")
            else:
                problems.append(f"the served home page differs from {name} in the stored archive")
    if problems:
        return warning("; ".join(problems).capitalize() + ".", ev + problems + verified)
    if not verified:
        return unavailable("the running application does not report which build it runs, so it cannot be compared "
                           "with the record", ev)
    return passed("; ".join(verified), ev + verified)


# ============================================================================================== D. Security

_SECRET_NAMES = re.compile(r"(^|/)(\.env(\.[\w-]+)?|id_rsa|id_ed25519|id_ecdsa|credentials\.json|service[-_]account.*\.json|"
                           r"\.npmrc|\.pypirc|\.netrc|[\w.-]+\.(pem|key|p12|pfx|keystore|jks|ppk))$", re.I)
_EXAMPLE = re.compile(r"\.(example|sample|template|dist|defaults?)$|(^|/)example", re.I)
SECRET_PATTERNS = (
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    ("Stripe secret key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{32,}\b")),
    ("SendGrid key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("Twilio key", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("database URL with password", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@'\"]+:[^\s@'\"]{3,}@")),
    ("hard-coded credential", re.compile(r"""(?i)\b(?:password|passwd|secret|api_?key|access_?token|auth_?token|secret_?key)\b\s*[:=]\s*["']([^"'\s]{8,})["']""")),
)
_PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|changeme|change-me|your[-_].*|<.*>|\$\{.*\}|example.*|placeholder|dummy|test|"
                          r"password|secret|none|null|todo|.*xxxx.*)$")


@check("SEC-001", rule="codeskys.security.secret_files", name="No secret or key files in the source",
       category="security", severity="high",
       description="Files that normally hold credentials (.env, private keys, keystores, service-account JSON) are "
                   "not part of the source.",
       recommendation="Remove them, rotate what they contain, and set the values as secret environment variables.")
def secret_files(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    exposed = sorted(p for p in src.files if _SECRET_NAMES.search(p) and not _EXAMPLE.search(p))
    if exposed:
        public = (ctx.production or {}).get("provider") == "static"
        return failed(f"{len(exposed)} credential file(s) are part of the source"
                      + ("; the site is published as files, so they can be downloaded." if public else "."), exposed,
                      [Finding("Secret or key file in the source", "Anyone with access to the project files"
                               + (" or the site" if public else "") + " can read it.", [p], file=p) for p in exposed],
                      severity="critical" if public else "high")
    return passed(f"no credential files among {len(src.files)} files")


@check("SEC-002", rule="codeskys.security.secret_values", name="No credentials in source files",
       category="security", severity="high",
       description="Scans text files for private keys, cloud and API tokens, database URLs with passwords and "
                   "hard-coded credentials. Values are never shown: only their kind and location.",
       recommendation="Revoke the credentials and read them from environment variables instead.")
def secret_values(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    hits = []
    for path, text in _text_files(ctx):
        if _EXAMPLE.search(path) or path.endswith(".md"):
            continue
        for label, rx in SECRET_PATTERNS:
            for m in rx.finditer(text):
                if label == "hard-coded credential" and (_PLACEHOLDER.match(m.group(1)) or "os.environ" in m.group(0)):
                    continue
                hits.append((path, _line_of(text, m.start()), label))
                break
        if len(hits) >= 40:
            break
    if hits:
        return failed(f"{len(hits)} credential-like value(s) found (values not shown).",
                      [f"{p}:{ln}: {label}" for p, ln, label in hits],
                      [Finding(f"{label.capitalize()} in source", f"Text matching the format of a {label} was found. "
                               "The value itself is not shown.", [f"{p}:{ln}: {label} (value redacted)"], file=p, line=ln,
                               severity="medium" if label == "hard-coded credential" else None)
                       for p, ln, label in hits])
    return passed(f"no known credential formats found ({_coverage(ctx)})")


_SENSITIVE_PATHS = (("/.env", lambda b, ct: bool(re.search(rb"^\s*[A-Z][A-Z0-9_]{2,}\s*=", b[:4096], re.M)) and b"<html" not in b[:2048].lower()),
                    ("/.git/HEAD", lambda b, ct: b.startswith(b"ref: refs/") or bool(re.fullmatch(rb"[0-9a-f]{40}\s*", b[:64]))),
                    ("/.git/config", lambda b, ct: b"[core]" in b[:2048]),
                    ("/.env.production", lambda b, ct: bool(re.search(rb"^\s*[A-Z][A-Z0-9_]{2,}\s*=", b[:4096], re.M)) and b"<html" not in b[:2048].lower()),
                    ("/.DS_Store", lambda b, ct: b[4:8] == b"Bud1"),
                    ("/id_rsa", lambda b, ct: b"PRIVATE KEY" in b[:200]),
                    ("/backup.sql", lambda b, ct: bool(re.search(rb"(?i)(CREATE TABLE|INSERT INTO)", b[:8192]))))


@check("SEC-003", rule="codeskys.security.public_sensitive_files", name="Sensitive files not publicly reachable",
       category="security", severity="critical",
       description="Requests a fixed list of sensitive paths (/.env, /.git/HEAD, /.git/config, ...) on the live "
                   "deployment and inspects the content signature (a site that answers every path with its home page "
                   "is not counted). Response content is not stored.",
       recommendation="Remove the files from the published folder and rotate any credential they held.")
def public_sensitive(ctx):
    target, reason = ctx.target()
    if target is None:
        return unavailable(reason or "no live address")
    if not ctx.main_response()["ok"]:
        return unavailable("the deployment did not answer")
    exposed, checked = [], []
    for path, looks in _SENSITIVE_PATHS:
        r = ctx.get_path(path)
        if not r["ok"]:
            checked.append(f"{path}: {r['error']}")
            continue
        checked.append(f"{path}: HTTP {r['status']}")
        if r["status"] == 200 and r["body"] and looks(r["body"], r["headers"].get("content-type", "")):
            exposed.append(f"{path}: HTTP 200, {r['bytes']} bytes, content matches the file type (not stored)")
    if exposed:
        return failed(f"{len(exposed)} sensitive file(s) can be downloaded from the live site.", exposed + checked,
                      [Finding(f"Publicly downloadable: {e.split(':')[0]}", e, [e]) for e in exposed])
    return passed(f"{len(_SENSITIVE_PATHS)} sensitive paths checked; none served", checked)


_SECRETISH_KEY = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE|CREDENTIAL|ACCESS_KEY|DATABASE_URL|DSN)", re.I)


@check("SEC-004", rule="codeskys.security.env_plain_secrets", name="Credential variables marked secret",
       category="security", severity="high",
       description="Environment variables whose names look like credentials are stored as secret (values are "
                   "encrypted and hidden from collaborators).",
       recommendation="Mark them as secret in Environment variables.")
def env_plain(ctx):
    env = ctx.conn.execute("SELECT key, is_secret FROM env_vars WHERE project_id = ?", (ctx.project["id"],)).fetchall()
    if not env:
        return not_applicable("the project has no environment variables")
    plain = sorted(e["key"] for e in env if not e["is_secret"] and _SECRETISH_KEY.search(e["key"]))
    if plain:
        return failed(f"{len(plain)} credential-like variable(s) are not marked secret.", plain,
                      [Finding(f"{k} is stored as a plain variable", "Its value is shown to everyone with access to the "
                               "project.", [k]) for k in plain])
    return passed(f"{len(env)} variable(s); every credential-like name is secret")


_DEBUG_RULES = (
    (re.compile(r"^\s*DEBUG\s*=\s*True\b", re.M), "settings.py", "Django DEBUG = True"),
    (re.compile(r"\.run\([^)]*debug\s*=\s*True", re.S), ".py", "Flask/Dash app.run(debug=True)"),
    (re.compile(r"^\s*FLASK_(?:DEBUG\s*=\s*(?:1|true)|ENV\s*=\s*development)\b", re.M | re.I), ".flaskenv", "Flask debug mode"),
)


@check("SEC-005", rule="codeskys.security.debug_config", name="Debug mode off in configuration",
       category="security", severity="high",
       description="Finds debug switches that expose stack traces and an interactive debugger in production "
                   "(Django DEBUG = True, app.run(debug=True), FLASK_DEBUG, uvicorn --reload, NODE_ENV=development).",
       recommendation="Turn debug off for the deployment (read it from an environment variable that defaults to off).")
def debug_config(ctx):
    hits = []
    env = {r["key"]: r for r in ctx.conn.execute("SELECT key, value, is_secret FROM env_vars WHERE project_id = ?",
                                                  (ctx.project["id"],))}
    for key in ("FLASK_DEBUG", "DJANGO_DEBUG", "DEBUG"):
        row = env.get(key)
        if row is not None and not row["is_secret"] and str(row["value"]).strip().lower() in ("1", "true", "yes", "on"):
            hits.append(("environment variables", None, f"{key} is set to a true value"))
    if (env.get("NODE_ENV") is not None and not env["NODE_ENV"]["is_secret"]
            and str(env["NODE_ENV"]["value"]).strip() == "development"):
        hits.append(("environment variables", None, "NODE_ENV=development"))
    s = settings_for(ctx)
    if "--reload" in (s.get("start") or "") or "--debug" in (s.get("start") or ""):
        hits.append(("start command", None, f"start command runs with {'--reload' if '--reload' in s['start'] else '--debug'}"))
    src = _src(ctx)
    if src is not None:
        for path, text in _text_files(ctx):
            for rx, where, label in _DEBUG_RULES:
                if (path.endswith(where) or posixpath.basename(path) == where) and (m := rx.search(text)):
                    hits.append((path, _line_of(text, m.start()), label))
    if hits:
        return failed(f"{len(hits)} debug setting(s) are on.", [f"{p}{':' + str(ln) if ln else ''}: {l}" for p, ln, l in hits],
                      [Finding(label, f"Found in {p}.", [label], file=p if ln else None, line=ln) for p, ln, label in hits])
    if src is None:
        return passed("no debug switches in environment variables or the start command (source not available: "
                      "files not checked)")
    return passed(f"no debug switches found ({_coverage(ctx)}, environment variables, start command)")


_DEBUG_MARKERS = ((b"Werkzeug Debugger", "Werkzeug interactive debugger"),
                  (b"You're seeing this error because you have <code>DEBUG = True</code>", "Django debug page"),
                  (b"DEBUG = True", "Django debug page"),
                  (b"Traceback (most recent call last)", "Python traceback"),
                  (b"Whoops! There was an error", "Laravel/Whoops debug page"),
                  (b"<title>Error</title>", None),
                  (b"    at ", "Node.js stack trace"))


@check("SEC-006", rule="codeskys.security.debug_exposed", name="No debug pages exposed",
       category="security", severity="high",
       description="Requests a page that does not exist and looks for debugger pages and stack traces in the answer.",
       recommendation="Turn debug mode off and let the framework show a plain error page.")
def debug_exposed(ctx):
    target, reason = ctx.target()
    if target is None:
        return unavailable(reason or "no live address")
    r = ctx.get_path("/codeskys-review-missing-page")
    if not r["ok"]:
        return unavailable(f"the request failed ({r['error']})")
    body = r["body"][:200000]
    found = []
    for marker, label in _DEBUG_MARKERS:
        if label and marker in body:
            if label == "Node.js stack trace" and not re.search(rb"\n\s+at [\w.<>]+ \(/", body):
                continue
            found.append(label)
    if found:
        return failed("The live application shows debugging output to visitors.", [f"/codeskys-review-missing-page: "
                      f"HTTP {r['status']}"] + sorted(set(found)))
    return passed(f"error page (HTTP {r['status']}) shows no debugger or stack trace")


@check("SEC-007", rule="codeskys.security.headers", name="Security headers",
       category="security", severity="low",
       description="The home page sends X-Content-Type-Options, frame protection (X-Frame-Options or CSP "
                   "frame-ancestors) and, over HTTPS, Strict-Transport-Security.",
       recommendation="Add the missing headers in the application or proxy.")
def security_headers(ctx):
    r = ctx.main_response()
    if r is None or not r["ok"]:
        return unavailable("no HTTP answer to inspect")
    h = r["headers"]
    missing = []
    if h.get("x-content-type-options", "").lower() != "nosniff":
        missing.append("X-Content-Type-Options: nosniff")
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        missing.append("X-Frame-Options or CSP frame-ancestors")
    if r["url"].startswith("https://") and "strict-transport-security" not in h:
        missing.append("Strict-Transport-Security")
    present = [k for k in ("content-security-policy", "x-frame-options", "x-content-type-options",
                           "strict-transport-security", "referrer-policy") if k in h]
    if missing:
        return warning(f"Missing: {', '.join(missing)}.", ["present: " + (", ".join(present) or "none")] + missing)
    return passed("present: " + ", ".join(present), present)


@check("SEC-008", rule="codeskys.security.risky_config", name="No risky configuration",
       category="security", severity="medium",
       description="Hard-coded Django SECRET_KEY, ALLOWED_HOSTS = ['*'], CORS allowing every origin with credentials, "
                   "containers that run as root.",
       recommendation="Read secrets from environment variables, restrict hosts and origins, add a USER to the Dockerfile.")
def risky_config(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    found = []
    for path, text in _text_files(ctx):
        if path.endswith(".py"):
            m = re.search(r"""^\s*SECRET_KEY\s*=\s*["'][^"']{10,}["']""", text, re.M)
            if m and "settings" in path:
                found.append(Finding("Django SECRET_KEY written in settings", "Sessions and signed data can be forged "
                                     "by anyone who has the source.", [f"{path}:{_line_of(text, m.start())} (value redacted)"],
                                     file=path, line=_line_of(text, m.start()), severity="high"))
            m = re.search(r"""^\s*ALLOWED_HOSTS\s*=\s*\[\s*["']\*["']\s*\]""", text, re.M)
            if m:
                found.append(Finding("ALLOWED_HOSTS accepts every host", "", [f"{path}:{_line_of(text, m.start())}"],
                                     file=path, line=_line_of(text, m.start()), severity="low"))
            if re.search(r"CORS\(\s*\w+[^)]*supports_credentials\s*=\s*True", text) and \
                    re.search(r"""origins\s*=\s*["']\*["']|CORS\(\s*\w+\s*,\s*supports_credentials""", text):
                found.append(Finding("CORS allows every origin with credentials", "", [path], file=path))
        if path.endswith((".js", ".ts")) and re.search(r"cors\(\s*\{[^}]*origin\s*:\s*(?:true|['\"]\*['\"])[^}]*credentials\s*:\s*true", text, re.S):
            found.append(Finding("CORS allows every origin with credentials", "", [path], file=path))
    df = src.app_read("Dockerfile") if "Dockerfile" in src.app_files else None
    if df is not None and not re.search(r"^\s*USER\s+(?!root\b|0\b)\S+", df, re.M | re.I):
        found.append(Finding("Container runs as root", "The Dockerfile has no USER instruction for a non-root user.",
                             ["Dockerfile: no USER"], file=src.app_path("Dockerfile"), severity="low"))
    if found:
        worst = min((f.severity or "medium" for f in found), key=["critical", "high", "medium", "low", "info"].index)
        return failed(f"{len(found)} risky setting(s).", [f.title for f in found], found, severity=worst) \
            if worst in ("critical", "high") else warning(f"{len(found)} risky setting(s).", [f.title for f in found], found,
                                                          severity=worst)
    return passed(f"no risky settings found ({_coverage(ctx)})")


@check("SEC-009", rule="codeskys.security.webhook_secret", name="Webhook signing secret set",
       category="security", severity="low",
       description="Git projects verify push webhooks with a signing secret.",
       recommendation="Rotate the hook URLs in DevOps to create a secret.")
def webhook_secret(ctx):
    if ctx.project["source_type"] == "upload":
        return not_applicable("uploaded projects receive no push webhooks")
    if not ctx.project["webhook_secret"]:
        return warning("Push webhooks cannot be verified: no signing secret is set.")
    return passed("a signing secret is set (its value is not shown)")


@check("SEC-010", rule="codeskys.security.insecure_url", name="No insecure HTTP address",
       category="security", severity="medium",
       description="The address recorded and shared for the deployment is not a plain-HTTP address on a public host.",
       recommendation="Use the https:// address of the deployment.")
def insecure_url(ctx):
    url, reason = ctx.deployment_url()
    if url is None:
        return unavailable(reason)
    target, why = ctx.target()
    if target is not None and target["local"]:
        return not_applicable("local loopback deployment (not public)")
    if target is None and url.startswith("/"):
        return unavailable(why)
    if (target["url"] if target else url).startswith("http://"):
        return failed("The deployment address uses plain HTTP: traffic, cookies and form data travel unencrypted.",
                      [target["url"] if target else url])
    return passed("the recorded address uses HTTPS", [target["url"] if target else url])


# ============================================================================================== E. Dependencies

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*((?:===|[=<>!~]=|[<>])\s*[0-9A-Za-z*][^;#,\s]*"
                       r"(?:\s*,\s*(?:===|[=<>!~]=|[<>])\s*[0-9A-Za-z*][^;#,\s]*)*)?\s*(;[^#]*)?(#.*)?$")


def _requirements(text: str) -> tuple:
    """([(name, spec, line_no)], [invalid lines])"""
    good, bad = [], []
    for i, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r", "-c", "--", "-e", "-i", "--index-url", "--extra-index-url", "--find-links")) \
                or "://" in line or line.startswith((".", "/")):
            continue
        m = _REQ_LINE.match(line)
        if m:
            good.append((m.group(1), (m.group(3) or "").replace(" ", ""), i))
        else:
            bad.append(f"line {i}: {line[:80]}")
    return good, bad


@check("DEPS-001", rule="codeskys.deps.manifest_valid", name="Dependency manifests are valid",
       category="dependencies", severity="high",
       description="package.json is valid JSON, requirements.txt lines are valid requirement specifiers, "
                   "pyproject.toml is valid TOML.",
       recommendation="Fix the syntax errors listed in the evidence.")
def manifest_valid(ctx):
    import tomllib
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    files = src.app_files
    problems, ok = [], []
    if "package.json" in files:
        try:
            data = json.loads(src.app_read("package.json") or "")
            if not isinstance(data, dict):
                problems.append("package.json: the top level is not an object")
            elif "scripts" in data and not isinstance(data["scripts"], dict):
                problems.append('package.json: "scripts" is not an object')
            else:
                ok.append(f"package.json ({len(data.get('dependencies') or {})} dependencies, "
                          f"{len(data.get('devDependencies') or {})} dev)")
        except ValueError as exc:
            problems.append(f"package.json: invalid JSON ({str(exc)[:100]})")
    if "requirements.txt" in files:
        good, bad = _requirements(src.app_read("requirements.txt") or "")
        problems += [f"requirements.txt {b}" for b in bad]
        if not bad:
            ok.append(f"requirements.txt ({len(good)} requirements)")
    if "pyproject.toml" in files:
        try:
            tomllib.loads(src.app_read("pyproject.toml") or "")
            ok.append("pyproject.toml")
        except tomllib.TOMLDecodeError as exc:
            problems.append(f"pyproject.toml: invalid TOML ({str(exc)[:100]})")
    if not problems and not ok:
        return not_applicable("no package.json, requirements.txt or pyproject.toml")
    if problems:
        return failed(f"{len(problems)} problem(s) in dependency manifests.", problems + ok,
                      [Finding("Invalid dependency manifest", p, [p], file=src.app_path(p.split(" ")[0].rstrip(":")))
                       for p in problems])
    return passed("; ".join(ok), ok)


@check("DEPS-002", rule="codeskys.deps.lockfile", name="Lock file present",
       category="dependencies", severity="low",
       description="Node.js projects commit a lock file; Poetry / Pipenv projects commit theirs.",
       recommendation="Commit package-lock.json (or the lock file of your package manager).")
def lockfile(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    files = src.app_files
    if "package.json" in files:
        locks = [l for l in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb") if l in files]
        return passed(", ".join(locks)) if locks else warning(
            "No Node.js lock file: every build resolves dependency versions again.", ["package.json"],
            [Finding("No Node.js lock file", "", ["package.json"], file=src.app_path("package.json"))])
    if "pyproject.toml" in files and "[tool.poetry" in (src.app_read("pyproject.toml") or ""):
        return passed("poetry.lock") if "poetry.lock" in files else warning("Poetry project without poetry.lock.")
    if "Pipfile" in files:
        return passed("Pipfile.lock") if "Pipfile.lock" in files else warning("Pipenv project without Pipfile.lock.")
    if "requirements.txt" in files:
        return not_applicable("requirements.txt projects pin versions in the file itself (see the pinning check)")
    return not_applicable("no package manager manifest")


@check("DEPS-003", rule="codeskys.deps.unlisted_imports", name="Imported packages are listed",
       category="dependencies", severity="medium",
       description="Python imports are covered by requirements.txt (a missing dependency fails with "
                   "ModuleNotFoundError or is installed without a version you chose).",
       recommendation="Add the packages to requirements.txt with versions.")
def unlisted_imports(ctx):
    from . import projectscan
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    files = src.app_files
    if not any(f.endswith(".py") for f in files):
        return not_applicable("no Python files")
    add, unknown = projectscan.missing_python_packages(files, src.app_read)
    out = []
    if add:
        out.append(Finding("Imported packages missing from requirements.txt" if "requirements.txt" in files else
                           "No requirements.txt for imported packages", "Codeskys installs them at build time, without a "
                           "version you chose.", add, file=src.app_path("requirements.txt") if "requirements.txt" in files else None,
                           severity="medium"))
    if unknown:
        out.append(Finding("Imports that match no known package", "If one of these is not a module of the project, the app "
                           "fails with ModuleNotFoundError.", unknown[:15], severity="low"))
    if out:
        return warning(f"{len(add)} missing, {len(unknown)} unknown import(s).", add + unknown[:15], out,
                       severity="medium" if add else "low")
    return passed("every import is listed or part of the project")


@check("DEPS-004", rule="codeskys.deps.unpinned", name="Python dependencies pinned",
       category="dependencies", severity="low",
       description="Every requirement in requirements.txt is pinned to one version (==), so later builds install the "
                   "same release and the versions can be audited.",
       recommendation="Pin versions (package==1.2.3).")
def unpinned(ctx):
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    if "requirements.txt" not in src.app_files:
        return not_applicable("no requirements.txt")
    good, _bad = _requirements(src.app_read("requirements.txt") or "")
    loose = [(n, spec, ln) for n, spec, ln in good if not re.fullmatch(r"===?[0-9][^,]*", spec)]
    if loose:
        unversioned = sum(1 for _, spec, _ in loose if not spec)
        return warning(f"{len(loose)} of {len(good)} requirement(s) are not pinned to one version "
                       f"({unversioned} without any version, {len(loose) - unversioned} with a range).",
                       [f"{n}{spec} (line {ln})" for n, spec, ln in loose],
                       [Finding(f"{n} is not pinned", ("No version is given" if not spec else f"The range {spec} allows")
                                + ": a later build can install a different release, and exact versions are needed for "
                                "the vulnerability audit.", [f"{n}{spec}"], file=src.app_path("requirements.txt"), line=ln)
                        for n, spec, ln in loose[:30]])
    return passed(f"all {len(good)} requirement(s) are pinned to an exact version")


def exact_versions(ctx) -> dict:
    """{"pypi": [(name, version, where)], "npm": [...], "notes": [...]} from pins and lock files."""
    def run():
        src = ctx.source
        out = {"pypi": [], "npm": [], "notes": []}
        files = src.app_files
        if "requirements.txt" in files:
            for name, spec, ln in _requirements(src.app_read("requirements.txt") or "")[0]:
                m = re.fullmatch(r"===?([0-9][0-9A-Za-z.+!-]*)", spec)
                if m:
                    out["pypi"].append((name.lower(), m.group(1), f"requirements.txt:{ln}"))
                else:
                    out["notes"].append(f"{name}: no exact version in requirements.txt")
        if "poetry.lock" in files or "Pipfile.lock" in files:
            if "poetry.lock" in files:
                for m in re.finditer(r'\[\[package\]\]\s*name\s*=\s*"([^"]+)"\s*version\s*=\s*"([^"]+)"', src.app_read("poetry.lock") or ""):
                    out["pypi"].append((m.group(1).lower(), m.group(2), "poetry.lock"))
            if "Pipfile.lock" in files:
                try:
                    lock = json.loads(src.app_read("Pipfile.lock") or "{}")
                    for section in ("default",):
                        for n, v in (lock.get(section) or {}).items():
                            ver = str((v or {}).get("version", "")).lstrip("=")
                            if ver:
                                out["pypi"].append((n.lower(), ver, "Pipfile.lock"))
                except ValueError:
                    out["notes"].append("Pipfile.lock is not valid JSON")
        if "package-lock.json" in files:
            try:
                lock = json.loads(src.app_read("package-lock.json") or "{}")
                pkgs = lock.get("packages")
                if isinstance(pkgs, dict) and pkgs:
                    for key, v in pkgs.items():
                        if key.startswith("node_modules/") and isinstance(v, dict) and v.get("version") and not v.get("link"):
                            out["npm"].append((key.rsplit("node_modules/", 1)[1], v["version"], "package-lock.json"))
                else:
                    def walk(deps):
                        for n, v in (deps or {}).items():
                            if isinstance(v, dict) and v.get("version"):
                                out["npm"].append((n, v["version"], "package-lock.json"))
                                walk(v.get("dependencies"))
                    walk(lock.get("dependencies"))
            except ValueError:
                out["notes"].append("package-lock.json is not valid JSON")
            if src.app_read("package-lock.json") is None:
                out["notes"].append("package-lock.json could not be read (larger than 512 KB, or not fetched)")
        elif "package.json" in files:
            out["notes"].append("no package-lock.json: Node.js versions are not exact")
        seen, uniq = set(), {"pypi": [], "npm": []}
        for eco in ("pypi", "npm"):
            for n, v, w in out[eco]:
                if (n, v) not in seen:
                    seen.add((n, v))
                    uniq[eco].append((n, v, w))
        return uniq | {"notes": out["notes"]}
    return ctx.memo("versions", run)


def _audit_with_tools(ctx, versions):
    """Findings from pip-audit / npm audit run in an isolated container, or None when that is not possible."""
    from .reviewnet import docker_available, run_isolated_audit
    if not docker_available(ctx.cfg):
        return None
    src = ctx.source
    vulns, ran, errors = [], [], []
    if versions["pypi"] and "requirements.txt" in src.app_files:
        pins = "\n".join(f"{n}=={v}" for n, v, w in versions["pypi"] if w.startswith("requirements.txt"))
        res = run_isolated_audit(ctx.cfg, "pip-audit", {"requirements.txt": pins + "\n"})
        if res["ran"]:
            ran.append("pip-audit 2.7.3 (isolated container)")
            for dep in res["report"].get("dependencies", []):
                for v in dep.get("vulns", []):
                    vulns.append(("PyPI", dep["name"], dep.get("version", ""), v.get("id"), v.get("description", "")[:200],
                                  v.get("fix_versions") or [], [a for a in v.get("aliases", []) if a.startswith("CVE-")][:2], ""))
        else:
            errors.append(f"pip-audit: {res['error']}")
    if versions["npm"] and "package-lock.json" in src.app_files:
        lock = src.app_read("package-lock.json")
        res = run_isolated_audit(ctx.cfg, "npm-audit", {"package.json": src.app_read("package.json") or "{}",
                                                        "package-lock.json": lock or "{}"})
        if res["ran"]:
            ran.append("npm audit --package-lock-only (isolated container)")
            for name, v in (res["report"].get("vulnerabilities") or {}).items():
                via = [x for x in v.get("via", []) if isinstance(x, dict)]
                if not via:
                    continue
                vulns.append(("npm", name, v.get("range", ""), via[0].get("url", "").rsplit("/", 1)[-1] or via[0].get("source"),
                              via[0].get("title", "")[:200], [str(v.get("fixAvailable"))] if v.get("fixAvailable") else [],
                              [], {"moderate": "medium"}.get(v.get("severity"), v.get("severity", ""))))
        else:
            errors.append(f"npm audit: {res['error']}")
    if not ran:
        return None
    return {"vulns": vulns, "tools": ran, "errors": errors}


@check("DEPS-005", rule="codeskys.deps.vulnerabilities", name="No known vulnerable dependencies",
       category="dependencies", severity="high",
       description="Exact dependency versions (pins and lock files) are audited with pip-audit / npm audit in an "
                   "isolated container when this server has a Docker engine, otherwise against the OSV.dev advisory "
                   "database (package names and versions only). Unpinned dependencies cannot be audited.",
       recommendation="Upgrade the vulnerable packages to a fixed version.",
       doc_url="https://osv.dev/")
def vulnerabilities(ctx):
    import requests
    from .reviewnet import osv_query
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    versions = exact_versions(ctx)
    total = len(versions["pypi"]) + len(versions["npm"])
    if not total:
        if any(f in src.app_files for f in ("requirements.txt", "package.json", "pyproject.toml", "Pipfile")):
            return unavailable("no exact dependency versions to audit (" + "; ".join(versions["notes"][:3]) +
                               "). Pin versions or commit a lock file.", versions["notes"][:10])
        return not_applicable("the project declares no dependencies")
    if not ctx.cfg.get("REVIEW_ADVISORIES", True):
        return unavailable("advisory lookups are turned off on this server (KOVA_REVIEW_ADVISORIES=0)")
    tool = _audit_with_tools(ctx, versions)
    if tool is not None:
        vulns, how = tool["vulns"], ", ".join(tool["tools"])
        notes = tool["errors"]
    else:
        pk = [("PyPI", n, v) for n, v, _ in versions["pypi"]] + [("npm", n, v) for n, v, _ in versions["npm"]]
        try:
            found = osv_query(pk)
        except (requests.RequestException, ValueError) as exc:
            return unavailable(f"the OSV.dev advisory database could not be reached ({exc.__class__.__name__}); "
                               "dependencies were NOT audited")
        vulns = [(eco, n, v, x["id"], x.get("summary", ""), x.get("fixed", []), x.get("aliases", []), x.get("severity", ""))
                 for (eco, n, v), xs in found.items() for x in xs]
        how, notes = "OSV.dev advisory database (no Docker engine for pip-audit / npm audit on this server)", []
    ev = [f"audited {total} exact versions with {how}"] + notes + versions["notes"][:5]
    if not vulns:
        return passed(f"no known vulnerabilities in {total} exact dependency versions ({how})", ev)
    where = {(n, v): w for n, v, w in versions["pypi"] + versions["npm"]}
    out = []
    for eco, n, v, vid, summary, fixed, aliases, sev in vulns[:50]:
        loc = where.get((n.lower() if eco == "PyPI" else n, v), "")
        out.append(Finding(f"{n} {v}: {vid}", (summary or "Known vulnerability.") +
                           ("" if sev else " (the advisory states no severity; reported as medium)"),
                           [f"{eco} {n}=={v}", f"advisory {vid}" + (f" ({', '.join(aliases)})" if aliases else ""),
                            ("fixed in " + ", ".join(map(str, fixed))) if fixed else "no fixed version listed"],
                           file=src.app_path(loc.split(":")[0]) if loc else None,
                           line=int(loc.split(":")[1]) if loc.count(":") == 1 else None,
                           severity=sev or "medium", rule_id="codeskys.deps.vulnerable",
                           recommendation=f"Upgrade {n} to {fixed[0]} or later." if fixed else "Replace or upgrade the package.",
                           doc_url=f"https://osv.dev/vulnerability/{vid}" if vid else None))
    worst = min((f.severity for f in out), key=["critical", "high", "medium", "low", "info"].index)
    return failed(f"{len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'} in "
                  f"{len({(e, n) for e, n, *_ in vulns})} package(s).", ev, out, severity=worst)


@check("DEPS-006", rule="codeskys.deps.outdated", name="Dependencies up to date",
       category="dependencies", severity="low",
       description="Compares exact versions with the latest release on PyPI / npm (direct dependencies, at most 40). "
                   "Outdated is not the same as vulnerable.",
       recommendation="Plan upgrades of the packages listed (test before deploying).")
def outdated(ctx):
    from .reviewnet import latest_versions
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    versions = exact_versions(ctx)
    direct = []
    pkg = _pkg(ctx) or {}
    names = set(pkg.get("dependencies") or {}) | set(pkg.get("devDependencies") or {}) if isinstance(pkg, dict) else set()
    direct += [("PyPI", n, v) for n, v, w in versions["pypi"] if w.startswith("requirements.txt")]
    direct += [("npm", n, v) for n, v, w in versions["npm"] if n in names]
    if not direct:
        return not_applicable("no exact versions of direct dependencies to compare") if not versions["notes"] else \
            unavailable("no exact versions of direct dependencies to compare", versions["notes"][:5])
    if not ctx.cfg.get("REVIEW_ADVISORIES", True):
        return unavailable("registry lookups are turned off on this server")
    latest = latest_versions([(e, n) for e, n, _ in direct])
    known = [(e, n, v, latest.get((e, n))) for e, n, v in direct[:40] if latest.get((e, n))]
    if not known:
        return unavailable("the package registries could not be reached")

    def major(x):
        m = re.match(r"(\d+)", str(x))
        return int(m.group(1)) if m else None
    old = [(e, n, v, l) for e, n, v, l in known if l != v and not re.search(r"(a|b|rc|dev|alpha|beta)", str(l))]
    ev = [f"{n}: {v} -> {l}" for e, n, v, l in old]
    if old:
        behind = [x for x in old if major(x[3]) is not None and major(x[2]) is not None and major(x[3]) > major(x[2])]
        return warning(f"{len(old)} of {len(known)} direct dependencies have newer releases ({len(behind)} major).", ev,
                       [Finding(f"{n} {v} is outdated (latest {l})", "A newer release exists; this is not a vulnerability "
                                "by itself.", [f"{e} {n}: {v} -> {l}"], severity="low" if (e, n, v, l) in behind else "info")
                        for e, n, v, l in old[:40]], severity="low")
    return passed(f"{len(known)} direct dependencies are on their latest release")


@check("DEPS-007", rule="codeskys.deps.runtime_compat", name="Runtime and dependency compatibility",
       category="dependencies", severity="medium",
       description="package.json engines.node agrees with the project's Node version; requires-python and pinned "
                   "packages agree with the Python version used.",
       recommendation="Align the runtime version with what the dependencies require.")
def runtime_compat(ctx):
    from . import projectscan
    src = _src(ctx)
    if src is None:
        return _no_source(ctx)
    fam = project_family(ctx)
    if fam == "python":
        v, why = projectscan.python_version(src.app_files, src.app_read)
        if "does not offer" in why:
            return warning(why, [why])
        return passed(f"Python {v}" + (f": {why}" if why else " (no version constraints found)"))
    if fam in ("node", "node-static"):
        configured = str(ctx.project["node_version"] or "20")
        major, why = projectscan.node_version(src.app_files, src.app_read)
        if major and str(major) != configured and not ctx.project["node_version"]:
            return passed(f"Node.js {major} is selected automatically ({why})", [why])
        if major and str(major) != configured:
            return warning(f"The dependencies need Node.js {major}, but the project is set to {configured}.", [why])
        return passed(f"Node.js {configured} satisfies the declared engines", [why] if why else [])
    return not_applicable("no Python or Node.js dependencies")


_INSTALL_FAIL = re.compile(r"(npm ERR!|ERR_PNPM_\w+|error An unexpected error occurred|Could not find a version that "
                           r"satisfies|No matching distribution found|Failed building wheel|ResolutionImpossible|"
                           r"error: subprocess-exited-with-error|ERESOLVE|Cannot find module|ModuleNotFoundError)")


@check("DEPS-008", rule="codeskys.deps.install_failures", name="Dependency installation succeeded",
       category="dependencies", severity="high",
       description="Reads the build log of the newest deployment for dependency installation errors (pip / npm "
                   "resolution and build failures). No installation is run by the review.",
       recommendation="Correct the dependency versions named in the log and redeploy.")
def install_failures(ctx):
    from .security import for_student
    d = ctx.latest
    if d is None:
        return unavailable("there is no deployment whose build log could be read")
    lines = ctx.conn.execute("SELECT line FROM deploy_logs WHERE deployment_id = ? ORDER BY id LIMIT 5000",
                             (d["id"],)).fetchall()
    if not lines:
        return unavailable(f"deployment #{d['number']} has no build log")
    hits = [for_student(r["line"], "")[:200] for r in lines if _INSTALL_FAIL.search(r["line"])][:12]
    hits = [h for h in hits if h]
    if hits:
        return failed(f"The build log of deployment #{d['number']} shows dependency errors.", hits,
                      [Finding("Dependency installation error in the build log", f"Deployment #{d['number']}", hits)],
                      severity="high" if d["status"] == "failed" else "medium")
    return passed(f"no installation errors in {len(lines)} log lines of deployment #{d['number']} ({d['status']})")


# ============================================================================================== F. Application Health

def _samples(ctx, n=3):
    def run():
        from .reviewnet import fetch
        target, _ = ctx.target()
        if target is None:
            return None
        out = [ctx.main_response()]
        for _ in range(n - 1):
            time.sleep(0.3)
            out.append(fetch(target, timeout=float(ctx.settings["timeout_s"])))
        return out
    return ctx.memo("samples", run)


@check("HLT-001", rule="codeskys.health.availability", name="HTTP availability",
       category="application_health", severity="high", mandatory=True,
       description="Three consecutive requests to the deployment; each must get an answer below HTTP 500.",
       recommendation="Check the application logs and container status; restart or redeploy.")
def availability(ctx):
    from . import engine
    prod = ctx.production
    if prod is not None and prod["provider"] == engine.JOB:
        return not_applicable("this project is a Python job without a website")
    target, reason = ctx.target()
    if target is None:
        return unavailable(reason or "no live address")
    s = _samples(ctx)
    good = [x for x in s if x["ok"] and x["status"] < 500]
    ev = [f"sample {i + 1}: " + (f"HTTP {x['status']} in {x['total_ms']} ms" if x["ok"] else x["error"]) for i, x in enumerate(s)]
    if len(good) == len(s):
        return passed(f"{len(s)}/{len(s)} requests answered", ev)
    if good:
        return warning(f"{len(good)}/{len(s)} requests answered: the application is unstable.", ev, severity="medium")
    return failed("The application did not answer any request.", ev)


@check("HLT-002", rule="codeskys.health.endpoint", name="Health endpoint",
       category="application_health", severity="medium",
       description="GETs the health endpoint configured in Review settings; a 2xx answer passes. Without a "
                   "configured endpoint the check does not apply.",
       recommendation="Make the health endpoint answer 200 when the application works, or correct its path.")
def health_endpoint(ctx):
    path = ctx.settings["health_path"]
    if not path:
        return not_applicable("no health endpoint is configured for this project (Reviews → Review settings)")
    target, reason = ctx.target()
    if target is None:
        return unavailable(reason or "no live address")
    r = ctx.get_path(path)
    ev = [f"GET {path}: " + (f"HTTP {r['status']} in {r['total_ms']} ms" if r["ok"] else r["error"])]
    if r["ok"] and 200 <= r["status"] < 300:
        return passed(f"{path} answered HTTP {r['status']}", ev)
    sev = "high" if ctx.settings["health_required"] else "medium"
    if ctx.settings["health_required"]:
        return failed(f"The required health endpoint {path} is not healthy.", ev, severity=sev)
    return warning(f"The health endpoint {path} did not answer 2xx.", ev, severity=sev)


def _engine_status(ctx):
    def run():
        from . import engine
        p = ctx.project
        if not p["provider_ref"] or p["provider"] != engine.COOLIFY:
            return None, "no container is managed for this project"
        if ctx.cfg.get("LOCAL_DOCKER"):
            # The local backend lists no containers when its Docker engine is down, which reads as "exited":
            # that is not a crash, so the engine must answer before its container status means anything.
            from .localdocker import engine_info
            info = engine_info(timeout=6)
            if not info.get("ok"):
                return None, "the deployment engine could not be asked: the local Docker engine is not running"
        try:
            api, _ = engine.client_for(ctx.conn, ctx.cfg)
            remote = api.get_app(p["provider_ref"])
        except Exception as exc:
            return None, f"the deployment engine could not be asked: {str(exc)[:160] or exc.__class__.__name__}"
        return str((remote or {}).get("status") or "unknown"), None
    return ctx.memo("engine_status", run)


@check("HLT-003", rule="codeskys.health.container", name="Container running and healthy",
       category="application_health", severity="high",
       description="The status the deployment engine (Coolify, or the local Docker backend) reports for the "
                   "application container: running, healthy, exited or restarting.",
       recommendation="Open the application logs; a container that exited crashed at start-up or ran out of memory.")
def container(ctx):
    from . import engine
    prod = ctx.production
    if prod is None:
        return unavailable("there is no production deployment")
    if prod["provider"] in (engine.STATIC, engine.JOB, engine.SIMULATOR):
        return not_applicable("no long-running container: " + {"static": "the site is served as files by Codeskys",
                                                                "job": "a Python job runs and exits",
                                                                "simulator": "the deployment is simulated"}[prod["provider"]])
    status, err = _engine_status(ctx)
    if status is None:
        return Outcome_error(err) if "could not be asked" in (err or "") else unavailable(err)
    ev = [f"engine status: {status}"]
    st = status.lower()
    if st.startswith("running") and "unhealthy" not in st:
        return passed(f"container {status}", ev)
    if "unhealthy" in st or st.startswith("degraded"):
        return failed(f"The container is {status}.", ev)
    if st.startswith(("exited", "stopped", "dead")):
        return failed(f"The container is {status}: the application is not running (crashed or stopped).", ev,
                      severity="critical" if not ctx.project["is_paused"] else "medium")
    if st.startswith(("starting", "restarting")):
        return warning(f"The container is {status}.", ev, severity="medium")
    return warning(f"The engine reports an unrecognised status {status!r}.", ev, severity="low")


def Outcome_error(msg):
    from .reviewengine import Outcome
    return Outcome("ERROR", msg[0].upper() + msg[1:] + ".")


@check("HLT-004", rule="codeskys.health.restarts", name="No crash loop",
       category="application_health", severity="high",
       description="Container samples collected by the metrics collector over the last hour: restart count and "
                   "health state.",
       recommendation="Read the application logs from just before the restarts.")
def restarts(ctx):
    from . import engine
    prod = ctx.production
    if prod is None or prod["provider"] in (engine.STATIC, engine.JOB, engine.SIMULATOR):
        return not_applicable("no long-running container")
    try:
        rows = ctx.conn.execute("SELECT ts, restarts, health FROM app_metrics WHERE project_id = ? AND ts >= ? "
                                "ORDER BY ts", (ctx.project["id"], _hours_ago(1))).fetchall()
    except Exception:
        rows = []
    if not rows:
        return unavailable("no container samples were collected in the last hour (metrics collector not running)")
    counts = [r["restarts"] for r in rows if r["restarts"] is not None]
    grew = (counts[-1] - counts[0]) if len(counts) >= 2 else 0
    unhealthy = sum(1 for r in rows if (r["health"] or "").lower() == "unhealthy")
    ev = [f"{len(rows)} samples since {rows[0]['ts']}", f"restart counter {counts[0] if counts else '?'} -> "
          f"{counts[-1] if counts else '?'}", f"unhealthy samples: {unhealthy}"]
    if grew >= 3:
        return failed(f"The container restarted {grew} times in the last hour (crash loop).", ev)
    if grew or unhealthy:
        return warning(f"{grew} restart(s) and {unhealthy} unhealthy sample(s) in the last hour.", ev, severity="medium")
    return passed(f"no restarts in {len(rows)} samples over the last hour", ev)


def _hours_ago(h):
    from datetime import datetime, timedelta, timezone
    return (datetime.now(timezone.utc) - timedelta(hours=h)).isoformat(timespec="seconds")


@check("HLT-005", rule="codeskys.health.readiness", name="Deployment ready to serve",
       category="application_health", severity="high", mandatory=True,
       description="The newest deployment is production and ready, its address answers below HTTP 500, and (when a "
                   "container is managed) the container is running.",
       recommendation="Resolve the failing parts listed in the evidence.")
def deployment_ready(ctx):
    from . import engine
    latest, prod = ctx.latest, ctx.production
    if latest is None:
        return failed("The project has never been deployed.")
    if latest["provider"] == engine.JOB:
        return not_applicable("this project is a Python job without a website")
    ev, bad, unknown = [], [], []
    ev.append(f"newest deployment #{latest['number']}: {latest['status']}")
    if latest["status"] != "ready":
        bad.append(f"the newest deployment is {latest['status']}")
    if prod is None or prod["id"] != latest["id"]:
        ev.append(f"production: {('#' + str(prod['number'])) if prod else 'none'}")
        if latest["status"] == "ready":
            bad.append("the newest ready deployment is not production")
    r = ctx.main_response()
    if r is None:
        unknown.append(f"address not probed ({ctx.target()[1]})")
    elif not r["ok"] or r["status"] >= 500:
        bad.append("the address does not answer correctly (" + (r["error"] or f"HTTP {r['status']}") + ")")
    else:
        ev.append(f"address: HTTP {r['status']}")
    if prod is not None and prod["provider"] == engine.COOLIFY:
        status, err = _engine_status(ctx)
        if status is None:
            unknown.append(f"container status unknown ({err})")
        elif not status.lower().startswith("running") or "unhealthy" in status.lower():
            bad.append(f"container {status}")
        else:
            ev.append(f"container: {status}")
    if bad:
        return failed("Not ready: " + "; ".join(bad) + ".", ev + bad + unknown)
    if unknown:
        return unavailable("; ".join(unknown), ev)
    return passed("ready: " + ", ".join(ev), ev)


# ============================================================================================== G. Performance

def _is_html(r):
    return r is not None and r["ok"] and "html" in r["headers"].get("content-type", "").lower()


@check("PRF-001", rule="codeskys.perf.response_time", name="Response time",
       category="performance", severity="medium",
       description="Median time to first byte and total time of three requests to the home page "
                   "(warning above 3 s, failure above 10 s).",
       recommendation="Cache expensive work and avoid start-up work in the request path.")
def response_time(ctx):
    target, reason = ctx.target()
    if target is None:
        return unavailable(reason or "no live address")
    s = [x for x in (_samples(ctx) or []) if x["ok"]]
    if not s:
        return unavailable("no request was answered, so nothing could be timed")
    ttfb = statistics.median(x["ttfb_ms"] for x in s)
    total = statistics.median(x["total_ms"] for x in s)
    ev = [f"samples: {', '.join(str(x['total_ms']) + ' ms' for x in s)}", f"median time to first byte: {ttfb:.0f} ms",
          f"median total: {total:.0f} ms", "measured from the Codeskys server"]
    if total > 10000:
        return failed(f"Median response time {total / 1000:.1f} s is excessive.", ev, severity="high")
    if total > 3000:
        return warning(f"Median response time {total / 1000:.1f} s is slow.", ev)
    return passed(f"median {total:.0f} ms (first byte {ttfb:.0f} ms)", ev)


@check("PRF-002", rule="codeskys.perf.response_size", name="Home page size",
       category="performance", severity="low",
       description="Size of the home page response (transferred and decoded); warning above 2 MB.",
       recommendation="Split or lazy-load large content; compress responses.")
def response_size(ctx):
    r = ctx.main_response()
    if r is None or not r["ok"]:
        return unavailable("no HTTP answer to measure")
    if r["status"] >= 300:
        return unavailable(f"the home page answered HTTP {r['status']} (no body to measure)")
    wire = r.get("wire_bytes", r["bytes"])
    decoded = len(r["body"])
    ev = [f"transferred: {wire} bytes" + (" (truncated at 512 KB)" if r["truncated"] else ""),
          f"decoded: {decoded} bytes", f"content-length header: {r['headers'].get('content-length', 'none')}"]
    size = int(r["headers"].get("content-length") or 0) or wire
    if r["truncated"] or size > 2 * 1024 * 1024:
        return warning(f"The home page is larger than {'512 KB (measurement stopped)' if r['truncated'] else '2 MB'}.", ev)
    return passed(f"{wire} bytes transferred", ev)


@check("PRF-003", rule="codeskys.perf.compression", name="Text responses compressed",
       category="performance", severity="low",
       description="HTML / CSS / JavaScript responses over 1 KB are sent compressed when the client accepts gzip.",
       recommendation="Enable gzip or Brotli compression in the application or proxy.")
def compression(ctx):
    r = ctx.main_response()
    if r is None or not r["ok"] or r["status"] >= 300:
        return unavailable("no successful HTTP answer to inspect")
    ct = r["headers"].get("content-type", "").lower()
    if not any(t in ct for t in ("html", "css", "javascript", "json", "text/")):
        return not_applicable(f"the home page is {ct or 'not text'}")
    if len(r["body"]) < 1024:
        return not_applicable("the home page is under 1 KB")
    enc = r["headers"].get("content-encoding", "")
    if enc:
        return passed(f"content-encoding: {enc}", [f"content-encoding: {enc}"])
    return warning("The home page is sent uncompressed.", [f"{len(r['body'])} bytes, no content-encoding"])


@check("PRF-004", rule="codeskys.perf.favicon", name="Favicon available",
       category="performance", severity="info",
       description="Websites serve a favicon (/favicon.ico or a <link rel=icon>); browsers request it on every visit.",
       recommendation="Add a favicon to the site.")
def favicon(ctx):
    r = ctx.main_response()
    if r is None or not r["ok"]:
        return unavailable("no HTTP answer to inspect")
    if not _is_html(r):
        return not_applicable("the home page is not an HTML page")
    m = re.search(rb"""<link[^>]+rel=["']?(?:shortcut )?icon["']?[^>]*href=["']([^"']+)["']""", r["body"], re.I) or \
        re.search(rb"""<link[^>]+href=["']([^"']+)["'][^>]*rel=["']?(?:shortcut )?icon""", r["body"], re.I)
    path = m.group(1).decode("utf-8", "replace") if m else "/favicon.ico"
    if path.startswith("data:"):
        return passed("inline favicon (data URI)")
    if path.startswith(("http://", "https://", "//")):
        return passed(f"favicon on another host: {path[:100]} (not requested)")
    f = ctx.get_path(path, site_relative=not m)
    ev = [f"{path}: " + (f"HTTP {f['status']}, {f['headers'].get('content-type', '?')}" if f["ok"] else f["error"])]
    if f["ok"] and f["status"] == 200 and "html" not in f["headers"].get("content-type", ""):
        return passed(f"{path} served", ev)
    return warning("No favicon is served.", ev)


@check("PRF-005", rule="codeskys.perf.essential_pages", name="Essential pages available",
       category="performance", severity="medium",
       description="GETs the essential pages listed in Review settings; each must answer 2xx or 3xx.",
       recommendation="Fix the routes listed.")
def essential_pages(ctx):
    paths = ctx.settings["essential_paths"]
    if not paths:
        return not_applicable("no essential pages are configured (Reviews → Review settings)")
    target, reason = ctx.target()
    if target is None:
        return unavailable(reason or "no live address")
    res = [(p, ctx.get_path(p)) for p in paths[:20]]
    ev = [f"{p}: " + (f"HTTP {r['status']} in {r['total_ms']} ms" if r["ok"] else r["error"]) for p, r in res]
    broken = [p for p, r in res if not r["ok"] or r["status"] >= 400]
    if broken:
        return failed(f"{len(broken)} of {len(res)} essential page(s) are broken.", ev,
                      [Finding(f"Essential page {p} is broken", e, [e]) for (p, _), e in zip(res, ev) if p in broken])
    return passed(f"{len(res)} essential page(s) answer", ev)


@check("PRF-006", rule="codeskys.perf.broken_assets", name="Home page assets load",
       category="performance", severity="medium",
       description="Requests the scripts, stylesheets and images the home page references on its own host (at most "
                   "15) and reports the ones that fail.",
       recommendation="Correct the asset paths, or add the missing files to the deployment.")
def broken_assets(ctx):
    from urllib.parse import urljoin, urlsplit
    r = ctx.main_response()
    if r is None or not r["ok"]:
        return unavailable("no HTTP answer to inspect")
    if not _is_html(r) or r["status"] != 200:
        return not_applicable("the home page is not an HTML page")
    base = r["url"]
    host = urlsplit(base).netloc
    refs = re.findall(rb"""<(?:script|img)[^>]+src=["']([^"'#]+)["']|<link[^>]+rel=["']?stylesheet["']?[^>]*href=["']([^"'#]+)["']""",
                      r["body"], re.I)
    urls = []
    for a, b in refs:
        u = (a or b).decode("utf-8", "replace").strip()
        if not u or u.startswith(("data:", "blob:", "javascript:")):
            continue
        full = urljoin(base, u)
        if urlsplit(full).netloc != host:
            continue
        path = urlsplit(full).path + (("?" + urlsplit(full).query) if urlsplit(full).query else "")
        if path not in urls:
            urls.append(path)
    if not urls:
        return not_applicable("the home page references no local scripts, stylesheets or images")
    res = [(u, ctx.get_path(u, site_relative=False)) for u in urls[:15]]
    ev = [f"{u}: " + (f"HTTP {x['status']}" if x["ok"] else x["error"]) for u, x in res]
    broken = [u for u, x in res if not x["ok"] or x["status"] >= 400]
    if broken:
        return warning(f"{len(broken)} of {len(res)} asset(s) fail to load.", ev,
                       [Finding(f"Broken asset {u}", "", [e]) for (u, _), e in zip(res, ev) if u in broken])
    return passed(f"{len(res)} referenced asset(s) load", ev)
