"""Results page backend (kova.appresults): project kind, web application verification against real local HTTP
servers, HTTPS failures, health endpoint policy, build output, runtime logs, verification history, batch job
results, ownership and duplicate protection."""
import json
from unittest import mock

from kova import jobs
from kova.db import connect
from .test_reviews import ReviewCase, Server, free_port, tiny_app

HTML = ("200 OK", [("Content-Type", "text/html")], b"<html><head><title>App</title></head><body>ok</body></html>")
JSON_OK = ("200 OK", [("Content-Type", "application/json")], b'{"ok": true}')
BOOM = ("500 INTERNAL SERVER ERROR", [("Content-Type", "text/html")], b"Internal Server Error")


class ResultsCase(ReviewCase):
    def setUp(self):
        super().setUp()
        self.app.config["LOCAL_DOCKER"] = True
        self.app.config["LOCAL_DOCKER_PORT_BASE"] = 20000

    def web_project(self, routes=None, framework="flask", url=None, status="ready", **fields):
        port = None
        if routes is not None:
            server = Server(tiny_app(routes)).__enter__()
            self.addCleanup(server.__exit__)
            port = server.port
        pid = self.project(framework=framework, provider="coolify", **fields)
        did = self.deployment(pid, status=status, url=url or (f"http://127.0.0.1:{port}" if port else None))
        slug = connect(self.app.config["DATABASE"]).execute("SELECT slug FROM projects WHERE id = ?", (pid,)).fetchone()[0]
        return slug, pid, did

    def verify(self, slug, expect=202):
        r = self.post(f"/api/projects/{slug}/results/verify")
        self.assertEqual(r.status_code, expect, r.get_json())
        if expect != 202:
            return r.get_json()
        self.assertEqual(r.get_json()["verification"]["status"], "queued")
        self.drain()
        vid = r.get_json()["verification"]["id"]
        return self.client.get(f"/api/projects/{slug}/results/verifications/{vid}").get_json()["verification"]

    @staticmethod
    def check(v, cid):
        return next(c for c in v["checks"] if c["check_id"] == cid)


class WebVerificationTests(ResultsCase):
    def test_deployed_react_python_and_node_apps(self):
        for fw in ("react", "flask", "node"):
            slug, _, did = self.web_project({"/": HTML}, framework=fw)
            o = self.client.get(f"/api/projects/{slug}/results").get_json()
            self.assertEqual((o["kind"], o["production"]["id"]), ("web", did), fw)
            v = self.verify(slug)
            self.assertEqual(v["status"], "completed", fw)
            self.assertEqual((v["http_status"], self.check(v, "DEP-004")["status"]), (200, "PASSED"), fw)
            self.assertIsInstance(v["response_ms"], int)
            self.assertEqual(v["details"]["response"]["headers"]["content-type"], "text/html")
            self.assertEqual(v["https_result"], "not_applicable")          # loopback local backend: said so
            self.assertEqual(v["deployment_id"], did)
            o = self.client.get(f"/api/projects/{slug}/results").get_json()
            self.assertEqual(o["verification"]["id"], v["id"])
            self.assertTrue(o["verified_current_deployment"])
            self.assertEqual(o["last_success"]["http_status"], 200)

    def test_http_errors_are_reported_as_they_are(self):
        slug, _, _ = self.web_project({"/": BOOM, "/codeskys-review-missing-page": BOOM})
        v = self.verify(slug)
        self.assertEqual(v["http_status"], 500)
        self.assertEqual(self.check(v, "DEP-006")["status"], "FAILED")
        self.assertEqual(v["overall"], "failed")
        self.assertIsNone(self.client.get(f"/api/projects/{slug}/results").get_json()["last_success"])

    def test_offline_application(self):
        slug, _, _ = self.web_project(url=f"http://127.0.0.1:{free_port()}")
        conn = connect(self.app.config["DATABASE"])
        conn.execute("INSERT INTO review_settings (project_id, timeout_s, retries, updated_at) SELECT id, 3, 0, 'x' "
                     "FROM projects WHERE slug = ?", (slug,))
        conn.commit()
        v = self.verify(slug)
        self.assertEqual((v["status"], v["http_status"], v["response_ms"]), ("completed", None, None))   # nothing invented
        self.assertFalse(v["details"]["response"]["reachable"])
        self.assertRegex(v["error"], "refused|no answer within")       # Windows times out, Linux refuses
        self.assertEqual(self.check(v, "DEP-004")["status"], "FAILED")
        self.assertEqual(v["overall"], "failed")

    def test_invalid_https(self):
        slug, _, _ = self.web_project(url="https://shop.sites.example.test/")
        target = {"url": "https://shop.sites.example.test/", "address": "93.184.216.34", "local": False}
        tls_fail = {"ok": False, "url": target["url"], "status": None, "headers": {}, "body": b"", "bytes": 0,
                    "truncated": False, "ttfb_ms": None, "total_ms": 40, "error": "TLS: certificate has expired",
                    "error_kind": "tls"}
        cert = {"valid": False, "error": "certificate rejected: certificate has expired", "not_before": None,
                "not_after": None, "days_left": None, "issuer": "", "subject": "", "san": [], "protocol": ""}
        with mock.patch("kova.reviewnet.authorize", return_value=target), \
                mock.patch("kova.reviewnet.fetch", return_value=tls_fail), \
                mock.patch("kova.reviewnet.tls_info", return_value=cert):
            v = self.verify(slug)
        self.assertEqual(v["https_result"], "failed")
        self.assertEqual(self.check(v, "DEP-008")["status"], "FAILED")
        self.assertIn("expired", v["details"]["tls"]["error"])
        self.assertEqual(v["error"], "TLS: certificate has expired")

    def test_health_endpoint_not_configured_is_not_a_pass(self):
        slug, pid, _ = self.web_project({"/": HTML, "/healthz": JSON_OK})
        v = self.verify(slug)
        self.assertEqual(v["health_result"], "not_configured")
        self.assertFalse(self.check(v, "HLT-002")["applicable"])
        conn = connect(self.app.config["DATABASE"])
        conn.execute("INSERT INTO review_settings (project_id, health_path, updated_at) VALUES (?, '/healthz', 'x')", (pid,))
        conn.commit()
        self.assertEqual(self.verify(slug)["health_result"], "passed")
        conn.execute("UPDATE review_settings SET health_path = '/nope' WHERE project_id = ?", (pid,))
        conn.commit()
        self.assertEqual(self.verify(slug)["health_result"], "warning")

    def test_history_is_kept_and_duplicates_refused(self):
        slug, _, _ = self.web_project({"/": HTML})
        r1 = self.post(f"/api/projects/{slug}/results/verify")
        r2 = self.post(f"/api/projects/{slug}/results/verify")
        self.assertEqual((r1.status_code, r2.status_code), (202, 409))
        self.drain()
        self.verify(slug)
        hist = self.client.get(f"/api/projects/{slug}/results/verifications").get_json()["verifications"]
        self.assertEqual(len(hist), 2)
        old = self.client.get(f"/api/projects/{slug}/results/verifications/{hist[1]['id']}").get_json()["verification"]
        self.assertEqual((old["id"], old["status"], old["http_status"]), (r1.get_json()["verification"]["id"], "completed", 200))

    def test_stored_records_hide_secrets_and_internal_addresses(self):
        slug, _, _ = self.web_project({"/": ("200 OK", [("Content-Type", "text/html"), ("Set-Cookie", "session=SECRETCOOKIE")], b"x")})
        v = self.verify(slug)
        self.assertNotIn("set-cookie", v["details"]["response"]["headers"])
        self.assertNotIn("SECRETCOOKIE", json.dumps(v))


class OutputAndLogsTests(ResultsCase):
    def test_build_output_of_each_historical_deployment(self):
        slug, pid, d1 = self.web_project({"/": HTML})
        d2 = self.deployment(pid, number=2, status="failed", error="npm run build exited with 1", current=False)
        conn = connect(self.app.config["DATABASE"])
        for did, stage, level, line in ((d1, "build", "info", "Installing dependencies"), (d1, "deploy", "success", "Live"),
                                        (d2, "build", "error", "npm ERR! missing script: build")):
            conn.execute("INSERT INTO deploy_logs (deployment_id, ts, level, stage, line) VALUES (?, '2026-12-01T00:00:05+00:00', ?, ?, ?)",
                         (did, level, stage, line))
        conn.commit()
        latest = self.client.get(f"/api/projects/{slug}/results/output").get_json()
        self.assertEqual((latest["deployment"]["id"], [e["line"] for e in latest["errors"]]), (d2, ["npm ERR! missing script: build"]))
        self.assertTrue(any("failed" in e["event"] for e in latest["events"]))
        first = self.client.get(f"/api/projects/{slug}/results/output?deployment={d1}").get_json()
        self.assertEqual([s["stage"] for s in first["stages"]], ["build", "deploy"])
        self.assertEqual(self.client.get(f"/api/projects/{slug}/results").get_json()["latest"]["status"], "failed")

    def test_no_build_log_is_said_not_invented(self):
        slug, _, _ = self.web_project({"/": HTML})
        out = self.client.get(f"/api/projects/{slug}/results/output").get_json()
        self.assertEqual((out["available"], out["logs"]), (False, []))
        self.assertIn("no build log", out["reason"])

    def test_runtime_errors_from_the_container_log(self):
        slug, pid, _ = self.web_project({"/": HTML})
        conn = connect(self.app.config["DATABASE"])
        conn.execute("UPDATE projects SET provider_ref = 'app-1' WHERE id = ?", (pid,))
        conn.commit()
        api = mock.Mock()
        api.app_logs.return_value = {"logs": "2026-12-25T09:00:00Z Booting worker\n2026-12-25T09:00:01Z Traceback (most recent call last):\n"
                                             "  KeyError: 'DATABASE_URL'"}
        with mock.patch("kova.localdocker.engine_info", return_value={"ok": True}), \
                mock.patch("kova.engine.client_for", return_value=(api, None)):
            out = self.client.get(f"/api/projects/{slug}/results/runtime-logs").get_json()
        self.assertTrue(out["available"])
        self.assertEqual([l["ts"] for l in out["lines"]][:2], ["2026-12-25T09:00:00Z", "2026-12-25T09:00:01Z"])
        self.assertEqual([l["error"] for l in out["lines"]], [False, True, False])
        with mock.patch("kova.localdocker.engine_info", return_value={"ok": False}):
            out = self.client.get(f"/api/projects/{slug}/results/runtime-logs").get_json()
        self.assertFalse(out["available"])
        self.assertIn("Docker engine is not running", out["reason"])

    def test_static_site_runtime_log_is_its_request_log(self):
        slug = self.upload({"index.html": "<h1>x</h1>"})
        pid = connect(self.app.config["DATABASE"]).execute("SELECT id FROM projects WHERE slug = ?", (slug,)).fetchone()[0]
        conn = connect(self.app.config["DATABASE"])
        conn.execute("INSERT INTO edge_requests (project_id, ts, method, path, status, ms, bytes, client, scope) "
                     "VALUES (?, '2026-12-25T09:00:00+00:00', 'GET', '/', 500, 3.2, 10, 'x', 'site')", (pid,))
        conn.commit()
        out = self.client.get(f"/api/projects/{slug}/results/runtime-logs").get_json()
        self.assertEqual((out["available"], out["lines"][0]["error"]), (True, True))
        self.assertIn("-> 500", out["lines"][0]["line"])


class KindTests(ResultsCase):
    def test_project_with_no_deployment(self):
        pid = self.project()
        slug = connect(self.app.config["DATABASE"]).execute("SELECT slug FROM projects WHERE id = ?", (pid,)).fetchone()[0]
        o = self.client.get(f"/api/projects/{slug}/results").get_json()
        self.assertEqual((o["kind"], o["latest"], o["deployments"]), ("none", None, 0))
        self.verify(slug, expect=409)

    def write_job_run(self, pid, did, exit_code):
        from kova.pyjobs import run_dir
        d = run_dir(self.app.config, pid, did)
        d.mkdir(parents=True, exist_ok=True)
        (d / "logs").mkdir(exist_ok=True)
        (d / "logs" / "1.out").write_text("rows: 3\n", encoding="utf-8")
        (d / "logs" / "1.err").write_text("" if exit_code == 0 else "ValueError: bad input\n", encoding="utf-8")
        res = {"deployment": did, "passed": exit_code == 0, "error": None if exit_code == 0 else "step 1 exited with 1",
               "steps": [{"n": 1, "name": "main", "status": "passed" if exit_code == 0 else "failed", "exit": exit_code,
                          "duration_ms": 120}], "checks": [], "files": [], "duration_ms": 150,
               "plan": {"steps": [{"name": "main", "argv": ["python", "src/main.py"]}], "checks": [], "source": "proposal"},
               "limits": {"network": "none", "memory": "512m", "cpus": 1}, "image": "python:3.12-slim",
               "generated_at": "2026-12-25T09:00:00+00:00", "analysis": {"scripts": []}}
        (d / "results.json").write_text(json.dumps(res), encoding="utf-8")

    def test_batch_jobs_show_their_recorded_runs(self):
        for exit_code, status in ((0, "ready"), (1, "failed")):
            pid = self.project(framework="static")
            did = self.deployment(pid, status=status, provider="job")
            self.write_job_run(pid, did, exit_code)
            slug = connect(self.app.config["DATABASE"]).execute("SELECT slug FROM projects WHERE id = ?", (pid,)).fetchone()[0]
            self.assertEqual(self.client.get(f"/api/projects/{slug}/results").get_json()["kind"], "job")
            job = self.client.get(f"/api/projects/{slug}/job").get_json()
            self.assertEqual((job["latest_results"], job["runs"][0]["status"]), (did, status))
            res = self.client.get(f"/api/deployments/{did}/results").get_json()
            self.assertEqual(res["steps"][0]["exit"], exit_code)
            err = self.client.get(f"/api/deployments/{did}/results/log/1/err").get_json()["text"]
            self.assertEqual(err, "" if exit_code == 0 else "ValueError: bad input\n")
            self.verify(slug, expect=409)                       # web verification does not apply to jobs

    def test_ownership(self):
        slug, _, _ = self.web_project({"/": HTML})
        vid = self.verify(slug)["id"]
        other = self.other_client()
        for path in ("results", "results/verifications", f"results/verifications/{vid}", "results/output",
                     "results/runtime-logs"):
            self.assertEqual(other.get(f"/api/projects/{slug}/{path}").status_code, 404, path)
        self.assertEqual(self.post(f"/api/projects/{slug}/results/verify", client=other).status_code, 404)
