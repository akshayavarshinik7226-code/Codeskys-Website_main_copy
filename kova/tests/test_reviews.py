"""Review engine (kova.reviewengine, kova.reviewchecks, kova.reviewnet): detection, configuration, deployment and
HTTPS verification, health, security, dependency audits, status maths, persistence, history, ownership, errors,
skipped checks, duplicates and cancellation.

Network-facing checks are exercised against real HTTP / TLS servers on 127.0.0.1 (the Codeskys app itself, a
small WSGI app, a TLS server with a self-signed certificate); only the public advisory database and public DNS are
replaced by fakes."""
import io
import json
import os
import socket
import ssl
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from unittest import mock

from werkzeug.serving import make_server

from kova import jobs, reviewengine, reviewnet
from kova.db import connect, migrate
from kova.reviewengine import Context, SourceView, checks, load_settings, overall_status, tally
from kova.users import create_user
from .base import AppTestCase, STUDENT
from .test_uploads import make_zip


def free_port(lo=21000, hi=39000):
    import random
    for _ in range(200):
        port = random.randint(lo, hi)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError("no free port")


class Server:
    """A WSGI app on 127.0.0.1:<port> in a thread."""

    def __init__(self, app, port=None):
        self.port = port or free_port()
        self.srv = make_server("127.0.0.1", self.port, app, threaded=True)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.srv.shutdown()


def tiny_app(routes):
    """routes: {path: (status, headers, body)}; anything else 404."""
    def app(environ, start_response):
        status, headers, body = routes.get(environ["PATH_INFO"], ("404 Not Found", [("Content-Type", "text/html")], b"nope"))
        start_response(status, headers)
        return [body]
    return app


class ReviewCase(AppTestCase):
    def setUp(self):
        super().setUp()
        self.login(STUDENT[0], STUDENT[2])
        self.app.config["REVIEW_DOCKER_AUDIT"] = False       # the isolated tools are exercised separately
        self.n = 0

    # ---------------------------------------------------------------- fixtures
    def project(self, **fields):
        self.n += 1
        conn = connect(self.app.config["DATABASE"])
        row = {"owner_id": self.student_id, "name": f"P{self.n}", "slug": f"p{self.n}-{os.getpid()}", "repo_url": "",
               "hook_token": f"tok{self.n}", "created_at": "2026-12-01T00:00:00+00:00",
               "updated_at": "2026-12-01T00:00:00+00:00", "source_type": "git", "framework": "static"} | fields
        cols = ",".join(row)
        pid = conn.execute(f"INSERT INTO projects ({cols}) VALUES ({','.join('?' * len(row))})", list(row.values())).lastrowid
        conn.commit()
        conn.close()
        return pid

    def deployment(self, pid, *, status="ready", provider="coolify", url=None, number=1, current=True, error=None):
        conn = connect(self.app.config["DATABASE"])
        did = conn.execute("INSERT INTO deployments (project_id, number, status, branch, created_at, finished_at, provider, url, error) "
                           "VALUES (?,?,?,?,?,?,?,?,?)", (pid, number, status, "main", "2026-12-01T00:00:00+00:00",
                                                          "2026-12-01T00:01:00+00:00", provider, url, error)).lastrowid
        if current:
            conn.execute("UPDATE projects SET current_deployment_id = ? WHERE id = ?", (did, pid))
        conn.commit()
        conn.close()
        return did

    def ctx(self, files=None, root_dir="", **fields):
        pid = self.project(root_dir=root_dir, **fields)
        conn = connect(self.app.config["DATABASE"])
        self.addCleanup(conn.close)
        project = conn.execute("SELECT * FROM projects WHERE id = ?", (pid,)).fetchone()
        ctx = Context(conn, self.app.config, project, {"id": 0, "deadline": time.monotonic() + 120},
                      load_settings(conn, pid))
        if files is not None:
            view = SourceView("git", "test source", {p: len(t) for p, t in files.items()}, files.get)
            view.fetched, view.listed_total, view.root_dir = sorted(files), len(files), root_dir
            ctx._memo["source"] = (view, None)
        return ctx

    def refresh(self, ctx):
        """A new context for the same project (after inserting deployments / settings)."""
        project = ctx.conn.execute("SELECT * FROM projects WHERE id = ?", (ctx.project["id"],)).fetchone()
        new = Context(ctx.conn, self.app.config, project, ctx.review, load_settings(ctx.conn, project["id"]))
        if "source" in ctx._memo:
            new._memo["source"] = ctx._memo["source"]
        return new

    @staticmethod
    def run_check(ctx, cid):
        return next(c for c in checks() if c.id == cid).fn(ctx)

    def send(self, path, form, client=None):
        c = client or self.client
        return c.post(path, data=form, content_type="multipart/form-data", headers={"X-CSRF-Token": self.csrf(c)})

    def upload(self, files, name="Fleet"):
        r = self.send("/api/projects/upload", {"name": name, "file": (io.BytesIO(make_zip(files).getvalue()), "s.zip")})
        self.assertEqual(r.status_code, 201, r.get_json())
        self.drain()
        return r.get_json()["project"]["slug"]

    def drain(self):
        jobs.drain(self.app.config["DATABASE"], self.app.config)

    def review(self, slug, client=None):
        r = self.post(f"/api/projects/{slug}/reviews", client=client)
        self.assertEqual(r.status_code, 202, r.get_json())
        self.assertEqual(r.get_json()["review"]["status"], "queued")
        self.drain()
        rid = r.get_json()["review"]["id"]
        return (client or self.client).get(f"/api/projects/{slug}/reviews/{rid}").get_json()["review"]

    def other_client(self, role=None, slug=None):
        conn = connect(self.app.config["DATABASE"])
        uid = create_user(conn, "o2@example.test", "Other", "other-pass-123456", role="student")
        if role:
            pid = conn.execute("SELECT id FROM projects WHERE slug = ?", (slug,)).fetchone()[0]
            conn.execute("INSERT INTO project_members (project_id, user_id, role, added_by, added_at) "
                         "VALUES (?,?,?,?,datetime('now'))", (pid, uid, role, self.student_id))
            conn.commit()
        conn.close()
        other = self.app.test_client()
        self.login("o2@example.test", "other-pass-123456", client=other)
        return other


def by_id(review):
    return {c["check_id"]: c for c in review["checks"]}


# ======================================================================================================= detection

class DetectionTests(ReviewCase):
    FLASK = {"app.py": "from flask import Flask\napp = Flask(__name__)\n", "requirements.txt": "flask==3.0.0\ngunicorn==22.0.0\n"}

    def test_python_flask_project(self):
        from kova.reviewchecks import facts
        ctx = self.ctx(self.FLASK, framework="flask")
        f = facts(ctx)
        self.assertEqual((f["language"], f["framework"], f["entry_point"], f["package_manager"]),
                         ("Python", "Python (Flask)", "app.py", "pip"))
        self.assertIn("no Python version is set", f["runtime_version"])    # nothing declared: said so, not invented
        self.assertEqual(f["dependency_files"], ["requirements.txt"])
        self.assertEqual(self.run_check(ctx, "STR-003").status, "PASSED")

    def test_declared_python_version_is_reported_with_its_source(self):
        from kova.reviewchecks import facts
        f = facts(self.ctx(self.FLASK | {"runtime.txt": "python-3.11.9"}, framework="flask"))
        self.assertTrue(f["runtime_version"].startswith("3.11"), f["runtime_version"])
        self.assertIn("runtime.txt", f["runtime_version"])

    def test_node_typescript_project(self):
        from kova.reviewchecks import facts
        files = {"package.json": json.dumps({"scripts": {"start": "node server.js"}, "dependencies": {"express": "4.19.2"}}),
                 "package-lock.json": "{}", "server.js": "require('express')", "tsconfig.json": "{}"}
        f = facts(self.ctx(files, framework="node"))
        self.assertEqual((f["language"], f["package_manager"], f["lock_files"], f["entry_point"]),
                         ("TypeScript", "npm", ["package-lock.json"], "server.js"))

    def test_unknown_values_are_unknown(self):
        from kova.reviewchecks import facts
        ctx = self.ctx({"notes.txt": "hello"}, framework="")
        f = facts(ctx)
        self.assertEqual(f["framework"], "UNKNOWN")
        self.assertEqual(f["entry_point"], "UNKNOWN")
        self.assertEqual(self.run_check(ctx, "STR-003").status, "WARNING")


# ======================================================================================================= configuration

class ConfigurationTests(ReviewCase):
    def test_missing_entry_file_fails(self):
        ctx = self.ctx({"requirements.txt": "fastapi==0.110.0\n", "api.py": "x"}, framework="fastapi",
                       start_command="uvicorn main:app --host 0.0.0.0 --port 8000")
        out = self.run_check(ctx, "CFG-003")
        self.assertEqual(out.status, "FAILED", out.result)
        self.assertIn("main.py", " ".join(out.evidence))

    def test_missing_build_script_fails(self):
        files = {"package.json": json.dumps({"scripts": {"dev": "vite"}}), "package-lock.json": "{}", "index.html": "x",
                 "vite.config.js": ""}
        out = self.run_check(self.ctx(files, framework="react"), "CFG-006")
        self.assertEqual(out.status, "FAILED")
        self.assertIn('"build"', out.result)

    def test_npm_ci_without_lock_file_fails(self):
        files = {"package.json": json.dumps({"scripts": {"start": "node s.js"}}), "s.js": ""}
        out = self.run_check(self.ctx(files, framework="node", install_command="npm ci"), "CFG-005")
        self.assertEqual(out.status, "FAILED")
        self.assertIn("package-lock.json", out.result)

    def test_valid_commands_pass(self):
        files = {"package.json": json.dumps({"scripts": {"build": "vite build"},
                                             "dependencies": {"react": "18.3.1"}, "devDependencies": {"vite": "5.4.0"}}),
                 "package-lock.json": "{}",
                 "index.html": "x", "vite.config.js": ""}
        ctx = self.ctx(files, framework="react")
        for cid in ("CFG-004", "CFG-005", "CFG-006", "CFG-010"):
            self.assertEqual(self.run_check(ctx, cid).status, "PASSED", cid)

    def test_invalid_port_fails(self):
        out = self.run_check(self.ctx(DetectionTests.FLASK, framework="flask", port=70000), "CFG-009")
        self.assertEqual(out.status, "FAILED")

    def test_configured_root_that_does_not_exist(self):
        out = self.run_check(self.ctx({"app.py": "x"}, root_dir="backend", framework="flask"), "CFG-002")
        self.assertEqual(out.status, "FAILED")

    def test_dockerfile_without_cmd_and_privileged_compose(self):
        files = {"Dockerfile": "FROM python:3.12-slim\nRUN pip install flask\n",
                 "docker-compose.yml": "services:\n  web:\n    build: .\n    privileged: true\n"}
        out = self.run_check(self.ctx(files, framework="docker"), "CFG-011")
        self.assertEqual(out.status, "FAILED")
        self.assertTrue(any("no CMD" in e for e in out.evidence))
        self.assertTrue(any("privileged" in e for e in out.evidence))

    def test_required_env_vars(self):
        files = DetectionTests.FLASK | {"app.py": "import os\nKEY = os.environ['STRIPE_KEY']\nPORT = os.getenv('PORT')\n"
                                                  "X = os.getenv('OPTIONAL', 'd')\n"}
        ctx = self.ctx(files, framework="flask")
        out = self.run_check(ctx, "CFG-012")
        self.assertEqual(out.status, "WARNING")
        self.assertEqual([f.title for f in out.findings], ["Environment variable STRIPE_KEY is not set"])
        self.assertEqual((out.findings[0].file, out.findings[0].line), ("app.py", 2))
        conn = ctx.conn
        conn.execute("INSERT INTO env_vars (project_id, key, value, is_secret, created_at, updated_at) VALUES (?,?,?,1,?,?)",
                     (ctx.project["id"], "STRIPE_KEY", "", "x", "x"))
        conn.commit()
        self.assertEqual(self.run_check(self.refresh(ctx), "CFG-012").status, "PASSED")

    def test_framework_mismatch_is_a_warning(self):
        out = self.run_check(self.ctx(DetectionTests.FLASK, framework="nextjs"), "CFG-001")
        self.assertEqual(out.status, "WARNING")


# ======================================================================================================= source unavailable

class SkippedTests(ReviewCase):
    def test_unavailable_source_is_skipped_never_passed(self):
        pid = self.project(repo_url="https://example.invalid/x.git")
        ctx = self.ctx(None)
        ctx._memo["source"] = (None, "the Git provider could not be read (ConnectionError)")
        for cid in ("STR-001", "SEC-001", "SEC-002", "DEPS-005", "CFG-003"):
            out = self.run_check(ctx, cid)
            self.assertEqual((out.status, out.applicable), ("SKIPPED", True), cid)
            self.assertIn("source inspection was skipped", out.result)
        self.assertTrue(pid)

    def test_skipped_and_error_checks_are_not_passes(self):
        rows = [{"status": "PASSED", "severity": "high", "mandatory": 1, "applicable": 1},
                {"status": "SKIPPED", "severity": "high", "mandatory": 1, "applicable": 1}]
        self.assertEqual(overall_status(rows), "incomplete")
        rows[1]["applicable"] = 0                                   # not applicable: does not block
        self.assertEqual(overall_status(rows), "passed")
        rows.append({"status": "ERROR", "severity": "low", "mandatory": 1, "applicable": 1})
        self.assertEqual(overall_status(rows), "incomplete")
        self.assertEqual(tally(rows, [])["passed_count"], 1)
        self.assertEqual(overall_status([{"status": "SKIPPED", "severity": "low", "mandatory": 0, "applicable": 0}]),
                         "incomplete")                               # nothing ran: never "passed"


# ======================================================================================================= severity / status

class StatusMathsTests(ReviewCase):
    def row(self, status, severity="medium", mandatory=0):
        return {"status": status, "severity": severity, "mandatory": mandatory, "applicable": 1}

    def test_overall(self):
        self.assertEqual(overall_status([self.row("PASSED"), self.row("FAILED", "critical")]), "failed")
        self.assertEqual(overall_status([self.row("PASSED"), self.row("FAILED", "low", 1)]), "failed")
        self.assertEqual(overall_status([self.row("PASSED"), self.row("FAILED", "low")]), "warnings")
        self.assertEqual(overall_status([self.row("PASSED"), self.row("WARNING")]), "warnings")
        self.assertEqual(overall_status([self.row("PASSED"), self.row("PASSED", mandatory=1)]), "passed")

    def test_fingerprints_ignore_changing_measurements(self):
        from kova.reviewengine import fingerprint
        self.assertEqual(fingerprint("r", None, "Deployment URL reachable", ["no answer after 10012 ms"]),
                         fingerprint("r", None, "Deployment URL reachable", ["no answer after 10031 ms"]))
        self.assertNotEqual(fingerprint("r", "a.py", "t"), fingerprint("r", "b.py", "t"))

    def test_counts_come_from_findings(self):
        t = tally([self.row("FAILED"), self.row("WARNING"), self.row("SKIPPED")],
                  [{"severity": "critical"}, {"severity": "critical"}, {"severity": "info"}])
        self.assertEqual((t["critical_count"], t["info_count"], t["failed_count"], t["skipped_count"], t["total_checks"]),
                         (2, 1, 1, 1, 3))


# ======================================================================================================= SSRF / authorization

def fake_dns(address):
    return lambda host, port, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]


class AuthorizationTests(ReviewCase):
    def setUp(self):
        super().setUp()
        self.app.config["SITES_DOMAIN"] = "sites.example.test"
        conn = connect(self.app.config["DATABASE"])
        self.addCleanup(conn.close)
        self.conn = conn
        self.pid = self.project(slug="shop")
        self.p = conn.execute("SELECT * FROM projects WHERE id = ?", (self.pid,)).fetchone()

    def refused(self, url, dns="93.184.216.34"):
        with mock.patch("socket.getaddrinfo", fake_dns(dns)):
            with self.assertRaises(reviewnet.ProbeRefused, msg=url):
                reviewnet.authorize(self.conn, self.app.config, self.p, url)

    def test_blocks_private_metadata_and_foreign_hosts(self):
        self.refused("http://169.254.169.254/latest/meta-data/")
        self.refused("http://10.0.0.5/")
        self.refused("http://localhost:8080/")
        self.refused("http://127.0.0.1:5000/")                      # not a local app port without the local backend
        self.refused("https://evil.example.com/")
        self.refused("https://user:pw@shop.sites.example.test/")
        self.refused("ftp://shop.sites.example.test/")
        self.refused("https://other.sites.example.test/")           # another student's site
        self.refused("https://shop.sites.example.test/", dns="10.1.2.3")       # approved name -> private address
        self.refused("https://shop.sites.example.test/", dns="169.254.169.254")

    def test_allows_the_projects_own_public_host_pinned(self):
        with mock.patch("socket.getaddrinfo", fake_dns("93.184.216.34")):
            t = reviewnet.authorize(self.conn, self.app.config, self.p, "https://shop.sites.example.test/")
        self.assertEqual((t["address"], t["local"]), ("93.184.216.34", False))

    def test_verified_custom_domain_only(self):
        self.conn.execute("INSERT INTO domains (project_id, hostname, status, verify_token, created_at) VALUES (?,?,?,?,?)",
                          (self.pid, "www.shop.test", "pending", "t", "x"))
        self.conn.commit()
        self.refused("https://www.shop.test/")
        self.conn.execute("UPDATE domains SET status = 'verified' WHERE hostname = 'www.shop.test'")
        self.conn.commit()
        with mock.patch("socket.getaddrinfo", fake_dns("93.184.216.34")):
            reviewnet.authorize(self.conn, self.app.config, self.p, "https://www.shop.test/")


# ======================================================================================================= live HTTP checks

class LiveChecksTests(ReviewCase):
    """A real HTTP app on a local backend port (LOCAL_DOCKER loopback rule, exactly like the uptime monitor)."""

    def live_ctx(self, routes, **settings):
        self.app.config["LOCAL_DOCKER"] = True
        self.app.config["LOCAL_DOCKER_PORT_BASE"] = 20000
        server = Server(tiny_app(routes)).__enter__()
        self.addCleanup(server.__exit__)
        ctx = self.ctx(None, framework="flask", provider="coolify")
        ctx._memo["source"] = (None, "test: no source")
        self.deployment(ctx.project["id"], url=f"http://127.0.0.1:{server.port}")
        if settings:
            ctx.conn.execute("INSERT INTO review_settings (project_id, health_path, health_required, essential_paths, "
                             "timeout_s, retries, updated_at) VALUES (?,?,?,?,?,?,?)",
                             (ctx.project["id"], settings.get("health_path", ""), int(settings.get("health_required", 0)),
                              "\n".join(settings.get("essential", [])), 5, 0, "x"))
            ctx.conn.commit()
        return self.refresh(ctx)

    HOME = ("200 OK", [("Content-Type", "text/html")],
            b"<html><head><link rel='icon' href='/fav.png'><link rel='stylesheet' href='/missing.css'></head>"
            b"<script src='/app.js'></script>" + b"x" * 2000 + b"</html>")

    def test_reachable_status_timing_and_assets(self):
        ctx = self.live_ctx({"/": self.HOME, "/app.js": ("200 OK", [("Content-Type", "text/javascript")], b"1"),
                             "/fav.png": ("200 OK", [("Content-Type", "image/png")], b"\x89PNG")})
        self.assertEqual(self.run_check(ctx, "DEP-004").status, "PASSED")
        self.assertEqual(self.run_check(ctx, "DEP-005").status, "PASSED")
        self.assertEqual(self.run_check(ctx, "DEP-006").status, "PASSED")
        self.assertEqual(self.run_check(ctx, "HLT-001").status, "PASSED")
        rt = self.run_check(ctx, "PRF-001")
        self.assertEqual(rt.status, "PASSED")
        self.assertTrue(any("median total" in e for e in rt.evidence))
        self.assertEqual(self.run_check(ctx, "PRF-004").status, "PASSED")
        assets = self.run_check(ctx, "PRF-006")
        self.assertEqual(assets.status, "WARNING")
        self.assertEqual([f.title for f in assets.findings], ["Broken asset /missing.css"])
        self.assertEqual(self.run_check(ctx, "PRF-003").status, "WARNING")          # 2 KB of HTML, uncompressed
        for cid in ("DEP-007", "DEP-008", "DEP-009"):
            out = self.run_check(ctx, cid)
            self.assertEqual((out.status, out.applicable), ("SKIPPED", False), cid)   # loopback: HTTPS does not apply

    def test_server_errors_and_debug_pages(self):
        boom = ("500 INTERNAL SERVER ERROR", [("Content-Type", "text/html")],
                b"<h1>Werkzeug Debugger</h1>Traceback (most recent call last):")
        ctx = self.live_ctx({"/": boom, "/codeskys-review-missing-page": boom})
        self.assertEqual(self.run_check(ctx, "DEP-006").status, "FAILED")
        dbg = self.run_check(ctx, "SEC-006")
        self.assertEqual(dbg.status, "FAILED")
        self.assertIn("Werkzeug interactive debugger", dbg.evidence)

    def test_unreachable_app_fails_honestly(self):
        self.app.config["LOCAL_DOCKER"] = True
        ctx = self.ctx(None, framework="flask")
        ctx._memo["source"] = (None, "x")
        self.deployment(ctx.project["id"], url=f"http://127.0.0.1:{free_port()}")    # nothing listens there
        ctx = self.refresh(ctx)
        out = self.run_check(ctx, "DEP-004")
        self.assertEqual(out.status, "FAILED")
        self.assertIn("did not answer", out.result)
        self.assertEqual(self.run_check(ctx, "HLT-001").status, "FAILED")
        self.assertEqual(self.run_check(ctx, "PRF-001").status, "SKIPPED")            # nothing timed: not invented

    def test_public_sensitive_file_detected_by_content(self):
        env = ("200 OK", [("Content-Type", "text/plain")], b"DB_PASSWORD=hunter2\nAPI_KEY=abc\n")
        ctx = self.live_ctx({"/": self.HOME, "/.env": env})
        out = self.run_check(ctx, "SEC-003")
        self.assertEqual(out.status, "FAILED")
        self.assertNotIn("hunter2", json.dumps(out.evidence))

    def test_spa_fallback_is_not_a_sensitive_file(self):
        def spa(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/html")])
            return [b"<html><body>app</body></html>"]
        self.app.config["LOCAL_DOCKER"] = True
        server = Server(spa).__enter__()
        self.addCleanup(server.__exit__)
        ctx = self.ctx(None)
        ctx._memo["source"] = (None, "x")
        self.deployment(ctx.project["id"], url=f"http://127.0.0.1:{server.port}")
        self.assertEqual(self.run_check(self.refresh(ctx), "SEC-003").status, "PASSED")

    def test_health_endpoint_policy(self):
        ok = ("200 OK", [("Content-Type", "application/json")], b'{"ok":true}')
        ctx = self.live_ctx({"/": self.HOME, "/healthz": ok}, health_path="/healthz")
        self.assertEqual(self.run_check(ctx, "HLT-002").status, "PASSED")
        ctx = self.live_ctx({"/": self.HOME}, health_path="/healthz")
        self.assertEqual(self.run_check(ctx, "HLT-002").status, "WARNING")
        ctx = self.live_ctx({"/": self.HOME}, health_path="/healthz", health_required=True)
        self.assertEqual(self.run_check(ctx, "HLT-002").status, "FAILED")
        ctx = self.live_ctx({"/": self.HOME})
        out = self.run_check(ctx, "HLT-002")
        self.assertEqual((out.status, out.applicable), ("SKIPPED", False))

    def test_essential_pages(self):
        ctx = self.live_ctx({"/": self.HOME, "/about": self.HOME}, essential=["/about", "/pricing"])
        out = self.run_check(ctx, "PRF-005")
        self.assertEqual(out.status, "FAILED")
        self.assertEqual([f.title for f in out.findings], ["Essential page /pricing is broken"])

    def test_container_status_from_the_engine(self):
        ctx = self.live_ctx({"/": self.HOME})
        ctx.conn.execute("UPDATE projects SET provider = 'coolify', provider_ref = 'app-1' WHERE id = ?", (ctx.project["id"],))
        ctx.conn.commit()
        api = mock.Mock()
        api.get_app.return_value = {"status": "exited:unhealthy"}
        engine_up = mock.patch("kova.localdocker.engine_info", return_value={"ok": True})
        engine_up.start()
        self.addCleanup(engine_up.stop)
        with mock.patch("kova.engine.client_for", return_value=(api, None)):
            out = self.run_check(self.refresh(ctx), "HLT-003")
        self.assertEqual(out.status, "FAILED")
        api.get_app.return_value = {"status": "running:healthy"}
        with mock.patch("kova.engine.client_for", return_value=(api, None)):
            self.assertEqual(self.run_check(self.refresh(ctx), "HLT-003").status, "PASSED")
        with mock.patch("kova.engine.client_for", side_effect=RuntimeError("engine down")):
            self.assertEqual(self.run_check(self.refresh(ctx), "HLT-003").status, "ERROR")

    def test_stopped_local_docker_engine_is_not_a_crash(self):
        ctx = self.live_ctx({"/": self.HOME})
        ctx.conn.execute("UPDATE projects SET provider = 'coolify', provider_ref = 'app-1' WHERE id = ?", (ctx.project["id"],))
        ctx.conn.commit()
        api = mock.Mock()
        api.get_app.return_value = {"status": "exited"}         # what the local backend says without an engine
        with mock.patch("kova.localdocker.engine_info", return_value={"ok": False, "error": "engine not running"}), \
                mock.patch("kova.engine.client_for", return_value=(api, None)):
            out = self.run_check(self.refresh(ctx), "HLT-003")
        self.assertEqual(out.status, "ERROR")
        self.assertIn("Docker engine is not running", out.result)
        api.get_app.assert_not_called()


# ======================================================================================================= HTTPS / TLS

def self_signed(tmp, host="localhost", days=30):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=days)).add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
            .sign(key, hashes.SHA256()))
    cp, kp = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
    open(cp, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(kp, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cp, kp


class TlsTests(ReviewCase):
    def tls_server(self):
        tmp = tempfile.mkdtemp()
        cp, kp = self_signed(tmp)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cp, kp)
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(5)
        port = sock.getsockname()[1]
        stop = threading.Event()

        def serve():
            sock.settimeout(0.5)
            while not stop.is_set():
                try:
                    conn, _ = sock.accept()
                except OSError:
                    continue
                try:
                    with ctx.wrap_socket(conn, server_side=True) as s:
                        s.recv(1024)
                except (ssl.SSLError, OSError):
                    pass
        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(lambda: (stop.set(), sock.close()))
        return port

    def test_real_handshake_rejects_a_self_signed_certificate(self):
        port = self.tls_server()
        t = reviewnet.tls_info("localhost", "127.0.0.1", port, timeout=5)
        self.assertFalse(t["valid"])
        self.assertIn("certificate rejected", t["error"])
        self.assertIn("self", t["error"].lower())

    def test_nothing_listening(self):
        t = reviewnet.tls_info("localhost", "127.0.0.1", free_port(), timeout=3)
        self.assertFalse(t["valid"])
        self.assertIn("cannot connect", t["error"])

    def public_ctx(self, url):
        self.app.config["SITES_DOMAIN"] = "sites.example.test"
        ctx = self.ctx(None, slug="shop")
        ctx._memo["source"] = (None, "x")
        self.deployment(ctx.project["id"], url=url)
        ctx = self.refresh(ctx)
        ctx._memo["target"] = ({"url": url, "address": "93.184.216.34", "local": False}, None)
        return ctx

    def test_certificate_verdicts(self):
        ctx = self.public_ctx("https://shop.sites.example.test/")
        base = {"valid": True, "error": "", "not_before": "2026-01-01", "not_after": "2027-01-01", "issuer": "CN=R3",
                "subject": "CN=shop", "san": ["shop.sites.example.test"], "protocol": "TLSv1.3"}
        with mock.patch("kova.reviewnet.tls_info", return_value=base | {"days_left": 80}):
            self.assertEqual(self.run_check(ctx, "DEP-008").status, "PASSED")
        ctx._memo.pop("tls")
        with mock.patch("kova.reviewnet.tls_info", return_value=base | {"days_left": 5}):
            self.assertEqual(self.run_check(ctx, "DEP-008").status, "WARNING")
        ctx._memo.pop("tls")
        with mock.patch("kova.reviewnet.tls_info", return_value={**base, "valid": False, "days_left": None,
                                                                  "error": "certificate rejected: certificate has expired"}):
            out = self.run_check(ctx, "DEP-008")
        self.assertEqual(out.status, "FAILED")
        self.assertIn("expired", out.result)

    def test_https_scheme_alone_is_not_https(self):
        ctx = self.public_ctx("https://shop.sites.example.test/")
        ctx._memo["main"] = {"ok": False, "error": "TLS: certificate has expired", "error_kind": "tls", "status": None,
                             "attempt_summary": [], "total_ms": 3}
        self.assertEqual(self.run_check(ctx, "DEP-007").status, "FAILED")

    def test_plain_http_deployment(self):
        ctx = self.public_ctx("http://shop.sites.example.test/")
        down = {"ok": False, "error": "connection refused or host unreachable", "error_kind": "connect"}
        with mock.patch("socket.getaddrinfo", fake_dns("93.184.216.34")), \
                mock.patch("kova.reviewnet.fetch", return_value=down):
            self.assertEqual(self.run_check(ctx, "DEP-007").status, "FAILED")
        self.assertEqual(self.run_check(ctx, "SEC-010").status, "FAILED")

    def test_redirect_to_https(self):
        ctx = self.public_ctx("https://shop.sites.example.test/")
        moved = {"ok": True, "status": 301, "headers": {"location": "https://shop.sites.example.test/"}, "error": ""}
        with mock.patch("socket.getaddrinfo", fake_dns("93.184.216.34")), \
                mock.patch("kova.reviewnet.fetch", return_value=moved):
            self.assertEqual(self.run_check(ctx, "DEP-009").status, "PASSED")
        served = {"ok": True, "status": 200, "headers": {}, "error": ""}
        with mock.patch("socket.getaddrinfo", fake_dns("93.184.216.34")), \
                mock.patch("kova.reviewnet.fetch", return_value=served):
            self.assertEqual(self.run_check(ctx, "DEP-009").status, "WARNING")


# ======================================================================================================= security

class SecurityTests(ReviewCase):
    def test_secret_values_are_located_never_copied(self):
        files = {"app.py": "import os\nAWS = 'AKIAABCDEFGHIJKLMNOP'\npassword = 'correct-horse-battery'\nX = os.getenv('Y')\n",
                 "config.example.py": "password = 'example-only-value'\n", "id_rsa": "k"}
        ctx = self.ctx(files, framework="flask")
        out = self.run_check(ctx, "SEC-002")
        self.assertEqual(out.status, "FAILED")
        self.assertEqual(sorted((f.file, f.line) for f in out.findings), [("app.py", 2), ("app.py", 3)])
        blob = json.dumps([out.result, out.evidence, [f.__dict__ for f in out.findings]])
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", blob)
        self.assertNotIn("correct-horse-battery", blob)
        files_out = self.run_check(ctx, "SEC-001")
        self.assertEqual((files_out.status, files_out.evidence), ("FAILED", ["id_rsa"]))

    def test_debug_settings(self):
        files = {"manage.py": "", "web/settings.py": "DEBUG = True\nALLOWED_HOSTS = ['*']\nSECRET_KEY = 'abcdefghijklmnop'\n",
                 "requirements.txt": "django==5.0\n"}
        ctx = self.ctx(files, framework="django")
        out = self.run_check(ctx, "SEC-005")
        self.assertEqual(out.status, "FAILED")
        self.assertEqual((out.findings[0].file, out.findings[0].line), ("web/settings.py", 1))
        risky = self.run_check(ctx, "SEC-008")
        self.assertEqual(risky.status, "FAILED")                       # hard-coded SECRET_KEY is high
        self.assertIn("ALLOWED_HOSTS accepts every host", risky.evidence)
        self.assertNotIn("abcdefghijklmnop", json.dumps([f.__dict__ for f in risky.findings]))

    def test_results_keep_only_the_projects_own_public_address(self):
        from kova.reviewengine import scrub
        out = scrub("https://shop.codeskys.app/x ok; http://10.0.0.1:8080/ 127.0.0.1:20021 https://evil.test/ "
                    "https://shop.codeskys.app.evil.test/", ("shop.codeskys.app",))
        self.assertEqual(out, "https://shop.codeskys.app/x ok; [address] [address] [address] [address]")
        self.assertEqual(scrub("https://shop.codeskys.app/"), "[address]")

    def test_plain_credential_variables(self):
        ctx = self.ctx({"index.html": "x"})
        ctx.conn.execute("INSERT INTO env_vars (project_id, key, value, is_secret, created_at, updated_at) "
                         "VALUES (?, 'STRIPE_API_KEY', 'v', 0, 'x', 'x')", (ctx.project["id"],))
        ctx.conn.commit()
        out = self.run_check(self.refresh(ctx), "SEC-004")
        self.assertEqual((out.status, out.evidence), ("FAILED", ["STRIPE_API_KEY"]))


# ======================================================================================================= dependencies

class DependencyTests(ReviewCase):
    def test_vulnerable_pinned_package(self):
        ctx = self.ctx({"app.py": "import flask", "requirements.txt": "flask==0.12\nrequests==2.31.0\n"}, framework="flask")
        found = {("PyPI", "flask", "0.12"): [{"id": "GHSA-562c-5r94-xh97", "summary": "Denial of service", "fixed": ["0.12.3"],
                                               "aliases": ["CVE-2018-1000656"], "severity": "high"}],
                 ("PyPI", "requests", "2.31.0"): []}
        with mock.patch("kova.reviewnet.osv_query", return_value=found) as q:
            out = self.run_check(ctx, "DEPS-005")
        self.assertEqual(q.call_args[0][0], [("PyPI", "flask", "0.12"), ("PyPI", "requests", "2.31.0")])
        self.assertEqual(out.status, "FAILED")
        f = out.findings[0]
        self.assertEqual((f.severity, f.file, f.line), ("high", "requirements.txt", 1))
        self.assertIn("fixed in 0.12.3", f.evidence)

    def test_one_issue_under_several_advisory_ids_is_one_finding(self):
        got = reviewnet.dedupe_aliases([
            {"id": "PYSEC-2026-2151", "aliases": ["CVE-2026-27205", "GHSA-68rp-wp8r-4726"], "severity": "", "fixed": ["3.1.3"]},
            {"id": "GHSA-68rp-wp8r-4726", "aliases": ["CVE-2026-27205"], "severity": "low", "fixed": ["3.1.3"]},
            {"id": "GHSA-other", "aliases": [], "severity": "high", "fixed": []}])
        self.assertEqual([v["id"] for v in got], ["GHSA-68rp-wp8r-4726", "GHSA-other"])
        self.assertIn("PYSEC-2026-2151", got[0]["aliases"])

    def test_clean_audit_passes_and_unreachable_database_is_not_a_pass(self):
        import requests
        ctx = self.ctx({"requirements.txt": "requests==2.32.3\n", "app.py": "import requests"}, framework="flask")
        with mock.patch("kova.reviewnet.osv_query", return_value={("PyPI", "requests", "2.32.3"): []}):
            self.assertEqual(self.run_check(ctx, "DEPS-005").status, "PASSED")
        ctx._memo.pop("versions", None)
        with mock.patch("kova.reviewnet.osv_query", side_effect=requests.ConnectionError("down")):
            out = self.run_check(ctx, "DEPS-005")
        self.assertEqual((out.status, out.applicable), ("SKIPPED", True))
        self.assertIn("NOT audited", out.result)

    def test_unpinned_dependencies_cannot_be_audited(self):
        ctx = self.ctx({"requirements.txt": "flask\nrequests>=2\n", "app.py": "import flask"}, framework="flask")
        out = self.run_check(ctx, "DEPS-005")
        self.assertEqual((out.status, out.applicable), ("SKIPPED", True))
        unp = self.run_check(ctx, "DEPS-004")
        self.assertEqual(unp.status, "WARNING")
        self.assertEqual([(f.title, f.line) for f in unp.findings], [("flask is not pinned", 1), ("requests is not pinned", 2)])
        self.assertIn("1 without any version, 1 with a range", unp.result)

    def test_npm_lock_file_versions_and_outdated(self):
        lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/express": {"version": "4.17.1"},
                                                   "node_modules/ms": {"version": "2.0.0"}}}
        files = {"package.json": json.dumps({"dependencies": {"express": "^4.17.1"}, "scripts": {"start": "node s.js"}}),
                 "package-lock.json": json.dumps(lock), "s.js": ""}
        ctx = self.ctx(files, framework="node")
        with mock.patch("kova.reviewnet.osv_query", return_value={("npm", "express", "4.17.1"): [], ("npm", "ms", "2.0.0"): []}) as q:
            self.assertEqual(self.run_check(ctx, "DEPS-005").status, "PASSED")
        self.assertEqual(sorted(q.call_args[0][0]), [("npm", "express", "4.17.1"), ("npm", "ms", "2.0.0")])
        with mock.patch("kova.reviewnet.latest_versions", return_value={("npm", "express"): "5.1.0"}):
            out = self.run_check(ctx, "DEPS-006")
        self.assertEqual(out.status, "WARNING")
        self.assertEqual(out.evidence, ["express: 4.17.1 -> 5.1.0"])
        self.assertIn("not a vulnerability", out.findings[0].description)

    def test_invalid_manifests(self):
        ctx = self.ctx({"package.json": "{broken", "requirements.txt": "flask==\n"}, framework="node")
        out = self.run_check(ctx, "DEPS-001")
        self.assertEqual(out.status, "FAILED")
        self.assertTrue(any("invalid JSON" in e for e in out.evidence))
        self.assertTrue(any("requirements.txt line 1" in e for e in out.evidence))

    def test_install_failure_in_build_log(self):
        ctx = self.ctx({"app.py": "x"}, framework="flask")
        did = self.deployment(ctx.project["id"], status="failed", error="build failed")
        ctx.conn.execute("INSERT INTO deploy_logs (deployment_id, ts, line) VALUES (?, 'x', ?)",
                         (did, "ERROR: No matching distribution found for flaskk==9.9"))
        ctx.conn.commit()
        out = self.run_check(self.refresh(ctx), "DEPS-008")
        self.assertEqual((out.status, out.severity), ("FAILED", "high"))

    def test_isolated_tool_runner_reports_missing_engine(self):
        with mock.patch("shutil.which", return_value=None):
            res = reviewnet.run_isolated_audit({}, "pip-audit", {"requirements.txt": "flask==3.0.0\n"})
        self.assertEqual(res["ran"], False)
        self.assertIn("no Docker engine", res["error"])


# ======================================================================================================= API, persistence

class ApiTests(ReviewCase):
    SITE = {"index.html": "<h1>Fleet</h1><script src='app.js'></script>", "app.js": "console.log(1)",
            "data/fleet.csv": "id,name\n1,a\n", "certs/server.key": "DB_PASSWORD=hunter2\n"}

    def test_full_review_is_persisted_and_shown(self):
        slug = self.upload(self.SITE)
        rev = self.review(slug)
        self.assertEqual(rev["status"], "completed")
        self.assertEqual(rev["engine"], 2)
        checks_ = by_id(rev)
        self.assertEqual(len(checks_), len(checks()))
        self.assertEqual(checks_["SEC-001"]["status"], "FAILED")
        self.assertEqual(rev["overall"], "failed")
        self.assertEqual(rev["counts"]["critical"], 1)                # the key file, on a static (public) site
        self.assertEqual(rev["checks_summary"]["total"], len(checks()))
        self.assertEqual(sum(rev["checks_summary"][k] for k in ("passed", "failed", "warning", "skipped", "error")),
                         rev["checks_summary"]["total"])
        self.assertNotIn("hunter2", json.dumps(rev))
        # Database rows match what the API shows
        conn = connect(self.app.config["DATABASE"])
        n_checks = conn.execute("SELECT COUNT(*) FROM review_checks WHERE review_id = ?", (rev["id"],)).fetchone()[0]
        n_find = conn.execute("SELECT COUNT(*) FROM review_findings WHERE review_id = ?", (rev["id"],)).fetchone()[0]
        orphan = conn.execute("SELECT COUNT(*) FROM review_findings f LEFT JOIN review_checks c ON c.id = f.check_row_id "
                              "WHERE f.review_id = ? AND c.status NOT IN ('FAILED','WARNING')", (rev["id"],)).fetchone()[0]
        conn.close()
        self.assertEqual((n_checks, n_find, orphan), (len(rev["checks"]), len(rev["findings"]), 0))
        # Sub-resources
        f = rev["findings"][0]
        one = self.client.get(f"/api/projects/{slug}/reviews/{rev['id']}/findings/{f['id']}").get_json()
        self.assertEqual(one["finding"]["title"], f["title"])
        self.assertIn(one["check"]["status"], ("FAILED", "WARNING"))
        crit = self.client.get(f"/api/projects/{slug}/reviews/{rev['id']}/findings?severity=critical").get_json()
        self.assertEqual(crit["total"], 1)
        sk = self.client.get(f"/api/projects/{slug}/reviews/{rev['id']}/checks?status=skipped").get_json()
        self.assertTrue(sk["total"] > 0 and all(c["status"] == "SKIPPED" for c in sk["checks"]))
        summ = self.client.get(f"/api/projects/{slug}/reviews/{rev['id']}/summary").get_json()["summary"]
        self.assertEqual(summ["counts"], rev["counts"])
        self.assertEqual(len(summ["categories"]), 7)
        st = self.client.get(f"/api/projects/{slug}/reviews/{rev['id']}/status").get_json()["review"]
        self.assertEqual((st["status"], st["progress"]["done"]), ("completed", len(checks())))

    def test_history_keeps_every_review(self):
        slug = self.upload(self.SITE)
        first = self.review(slug)
        r = self.send(f"/api/projects/{slug}/upload", {"file": (io.BytesIO(make_zip({"index.html": "<h1>ok</h1>"}).getvalue()), "s.zip")})
        self.assertEqual(r.status_code, 201)
        self.drain()
        second = self.review(slug)
        listed = self.client.get(f"/api/projects/{slug}/reviews").get_json()["reviews"]
        self.assertEqual([x["id"] for x in listed], [second["id"], first["id"]])
        again = self.client.get(f"/api/projects/{slug}/reviews/{first['id']}").get_json()["review"]
        self.assertEqual(by_id(again)["SEC-001"]["status"], "FAILED")            # the original results, unchanged
        self.assertEqual(by_id(second)["SEC-001"]["status"], "PASSED")
        self.assertIn("codeskys.security.secret_files", [x["rule_id"] for x in second["comparison"]["resolved"]])

    def test_duplicate_reviews_are_refused(self):
        slug = self.upload({"index.html": "x"})
        a = self.post(f"/api/projects/{slug}/reviews")
        b = self.post(f"/api/projects/{slug}/reviews")
        self.assertEqual((a.status_code, b.status_code), (202, 409))
        self.assertEqual(b.get_json()["review_id"], a.get_json()["review"]["id"])
        conn = connect(self.app.config["DATABASE"])                     # the database refuses a second one too
        pid = conn.execute("SELECT id FROM projects WHERE slug = ?", (slug,)).fetchone()[0]
        with self.assertRaises(Exception):
            conn.execute("INSERT INTO project_reviews (project_id, status, scope, summary, findings, created_at) "
                         "VALUES (?, 'running', '', '{}', '[]', 'x')", (pid,))
        conn.close()
        self.assertEqual(self.client.get(f"/api/projects/{slug}/reviews").get_json()["active"], a.get_json()["review"]["id"])

    def test_cancel_a_queued_review(self):
        slug = self.upload({"index.html": "x"})
        rid = self.post(f"/api/projects/{slug}/reviews").get_json()["review"]["id"]
        r = self.post(f"/api/projects/{slug}/reviews/{rid}/cancel")
        self.assertEqual(r.get_json()["status"], "cancelled")
        self.drain()
        got = self.client.get(f"/api/projects/{slug}/reviews/{rid}").get_json()["review"]
        self.assertEqual((got["status"], got["overall"], got["checks"]), ("cancelled", "incomplete", []))
        self.assertEqual(self.post(f"/api/projects/{slug}/reviews/{rid}/cancel").status_code, 409)
        self.assertEqual(self.post(f"/api/projects/{slug}/reviews").status_code, 202)     # a new one may start

    def test_cancel_while_running_stops_before_the_next_check(self):
        slug = self.upload({"index.html": "x"})
        rid = self.post(f"/api/projects/{slug}/reviews").get_json()["review"]["id"]
        first = reviewengine.REGISTRY[0]
        orig = first.fn

        def cancelling(ctx):
            ctx.conn.execute("UPDATE project_reviews SET cancel_requested = 1 WHERE id = ?", (rid,))
            ctx.conn.commit()
            return orig(ctx)
        first.fn = cancelling
        try:
            self.drain()
        finally:
            first.fn = orig
        got = self.client.get(f"/api/projects/{slug}/reviews/{rid}").get_json()["review"]
        self.assertEqual(got["status"], "cancelled")
        statuses = [c["status"] for c in got["checks"]]
        self.assertNotEqual(statuses[0], "SKIPPED")
        self.assertTrue(all(s == "SKIPPED" for s in statuses[1:]))
        self.assertTrue(all("cancelled" in c["result"] for c in got["checks"][1:]))

    def test_rerun(self):
        slug = self.upload({"index.html": "x"})
        first = self.review(slug)
        r = self.post(f"/api/projects/{slug}/reviews/{first['id']}/rerun")
        self.assertEqual(r.status_code, 202)
        self.drain()
        second = self.client.get(f"/api/projects/{slug}/reviews/{r.get_json()['review']['id']}").get_json()["review"]
        self.assertEqual((second["rerun_of"], second["status"]), (first["id"], "completed"))

    def test_a_crashing_check_is_an_error_not_a_pass(self):
        slug = self.upload({"index.html": "x"})
        target = next(c for c in reviewengine.REGISTRY if c.id == "STR-005")
        orig = target.fn
        target.fn = lambda ctx: 1 / 0
        try:
            rev = self.review(slug)
        finally:
            target.fn = orig
        c = by_id(rev)["STR-005"]
        self.assertEqual(c["status"], "ERROR")
        self.assertIn("ZeroDivisionError", c["result"])
        self.assertEqual(rev["status"], "completed")
        self.assertNotEqual(rev["overall"], "passed")
        self.assertEqual(rev["checks_summary"]["error"], 1)

    def test_time_limit_skips_remaining_checks(self):
        slug = self.upload({"index.html": "x"})
        self.app.config["REVIEW_TIMEOUT"] = -1
        rev = self.review(slug)
        self.assertTrue(all(c["status"] == "SKIPPED" and c["applicable"] for c in rev["checks"]))
        self.assertEqual(rev["overall"], "incomplete")
        self.assertIn("Time limit", rev["error"])

    def test_stale_running_review_is_failed(self):
        slug = self.upload({"index.html": "x"})
        rid = self.post(f"/api/projects/{slug}/reviews").get_json()["review"]["id"]
        conn = connect(self.app.config["DATABASE"])
        conn.execute("UPDATE project_reviews SET status = 'running', started_at = '2026-01-01T00:00:00+00:00' WHERE id = ?", (rid,))
        conn.commit()
        conn.close()
        st = self.client.get(f"/api/projects/{slug}/reviews/{rid}/status").get_json()["review"]
        self.assertEqual((st["status"], st["overall"]), ("failed", "incomplete"))

    def test_review_settings(self):
        slug = self.upload({"index.html": "x"})
        r = self.client.put(f"/api/projects/{slug}/review-settings", json={"health_path": "/healthz", "essential_paths": "/\n/about",
                                                                            "timeout_s": 8, "retries": 1},
                            headers={"X-CSRF-Token": self.csrf()})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(r.get_json()["settings"]["essential_paths"], ["/", "/about"])
        for bad in ({"health_path": "http://169.254.169.254/"}, {"health_path": "//evil.test/x"},
                    {"essential_paths": ["/../etc"]}, {"timeout_s": 999}):
            r = self.client.put(f"/api/projects/{slug}/review-settings", json=bad, headers={"X-CSRF-Token": self.csrf()})
            self.assertEqual(r.status_code, 400, bad)

    def test_legacy_reviews_stay_readable(self):
        slug = self.upload({"index.html": "x"})
        conn = connect(self.app.config["DATABASE"])
        pid = conn.execute("SELECT id FROM projects WHERE slug = ?", (slug,)).fetchone()[0]
        old = [{"code": "security.secret_files", "severity": "high", "category": "security", "title": "Old", "detail": "d",
                "evidence": ["a"], "recommendation": "r", "fingerprint": "f"}]
        rid = conn.execute("INSERT INTO project_reviews (project_id, status, scope, summary, findings, created_at, engine) "
                           "VALUES (?, 'completed', 'source', ?, ?, 'x', 1)",
                           (pid, json.dumps({"counts": {"high": 1}, "passed": ["p"], "facts": {}}), json.dumps(old))).lastrowid
        conn.commit()
        conn.close()
        got = self.client.get(f"/api/projects/{slug}/reviews/{rid}").get_json()["review"]
        self.assertEqual((got["engine"], got["findings"][0]["title"], got["passed"], got["checks"]), (1, "Old", ["p"], []))


class OwnershipTests(ReviewCase):
    def test_other_accounts_get_nothing(self):
        slug = self.upload({"index.html": "x"})
        rid = self.review(slug)["id"]
        other = self.other_client()
        for path in ("reviews", f"reviews/{rid}", f"reviews/{rid}/status", f"reviews/{rid}/summary", f"reviews/{rid}/findings",
                     f"reviews/{rid}/checks", "review-settings"):
            self.assertEqual(other.get(f"/api/projects/{slug}/{path}").status_code, 404, path)
        for path in ("reviews", f"reviews/{rid}/rerun", f"reviews/{rid}/cancel"):
            self.assertEqual(self.post(f"/api/projects/{slug}/{path}", client=other).status_code, 404, path)
        r = other.put(f"/api/projects/{slug}/review-settings", json={}, headers={"X-CSRF-Token": self.csrf(other)})
        self.assertEqual(r.status_code, 404)

    def test_viewer_reads_but_cannot_run(self):
        slug = self.upload({"index.html": "x"})
        rid = self.review(slug)["id"]
        viewer = self.other_client("viewer", slug)
        self.assertEqual(viewer.get(f"/api/projects/{slug}/reviews/{rid}").status_code, 200)
        self.assertFalse(viewer.get(f"/api/projects/{slug}/reviews").get_json()["can_run"])
        self.assertEqual(self.post(f"/api/projects/{slug}/reviews", client=viewer).status_code, 404)
        self.assertEqual(self.post(f"/api/projects/{slug}/reviews/{rid}/rerun", client=viewer).status_code, 404)

    def test_review_ids_do_not_cross_projects(self):
        a = self.upload({"index.html": "x"}, name="A")
        b = connect(self.app.config["DATABASE"]).execute("SELECT slug FROM projects WHERE id = ?",
                                                          (self.project(),)).fetchone()[0]
        rid = self.review(a)["id"]
        self.assertEqual(self.client.get(f"/api/projects/{b}/reviews/{rid}").status_code, 404)


# ======================================================================================================= end to end over HTTP

class EndToEndTests(ReviewCase):
    """The Codeskys app itself on a loopback port, serving a real uploaded static site under /live/."""

    def test_static_site_is_probed_and_matches_its_archive(self):
        port = free_port()
        self.app.config.update(PUBLIC_URL=f"http://127.0.0.1:{port}", LOCAL_DOCKER=True)
        slug = self.upload({"index.html": "<html><head><link rel='icon' href='/x.ico'></head><body>Hi</body></html>",
                            ".env": "SECRET_TOKEN=abc123456\n",
                            "keys/deploy.pem": "-----BEGIN PRIVATE KEY-----\nabc123456\n"})
        with Server(self.app, port):
            rev = self.review(slug)
        c = by_id(rev)
        self.assertEqual(c["DEP-004"]["status"], "PASSED", c["DEP-004"]["result"])
        self.assertNotIn("127.0.0.1", json.dumps(rev))                # internal addresses are redacted for students
        self.assertEqual(c["DEP-011"]["status"], "PASSED", c["DEP-011"]["result"])     # served bytes == archive
        self.assertEqual(c["SEC-001"]["status"], "FAILED")                  # the key file (.env is stripped at upload)
        self.assertEqual(c["SEC-001"]["severity"], "critical")              # published as files: downloadable
        self.assertEqual(c["SEC-003"]["status"], "PASSED")                  # /live/<slug>/.env is not served
        self.assertEqual(c["PRF-001"]["status"], "PASSED")
        self.assertNotIn("abc123456", json.dumps(rev))


class MigrationTests(AppTestCase):
    def test_existing_reviews_survive_migration_32(self):
        from kova.db import MIGRATIONS
        path = os.path.join(self.tmp, "old.db")
        conn = connect(path)
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
        for n, script in enumerate(MIGRATIONS[:31], start=1):
            conn.executescript(script)
            conn.execute("INSERT INTO schema_version VALUES (?)", (n,))
        conn.execute("INSERT INTO users (email, name, role, password_hash, created_at) VALUES ('a@b.c','A','student','x','x')")
        conn.execute("INSERT INTO projects (owner_id, name, slug, repo_url, hook_token, created_at, updated_at) "
                     "VALUES (1,'P','p','', 't','x','x')")
        conn.execute("INSERT INTO project_reviews (project_id, status, scope, summary, findings, created_at, duration_ms) "
                     "VALUES (1,'completed','source','{\"counts\":{}}','[]','2026-12-01',5)")
        conn.commit()
        conn.close()
        self.assertEqual(migrate(path), len(MIGRATIONS))
        conn = connect(path)
        row = conn.execute("SELECT * FROM project_reviews").fetchone()
        self.assertEqual((row["id"], row["engine"], row["duration_ms"], row["completed_at"]), (1, 1, 5, "2026-12-01"))
        conn.close()
