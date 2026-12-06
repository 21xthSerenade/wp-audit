"""Live API tests for the wp-audit web GUI (v1.2, P0).

Starts the real server headless on 127.0.0.1 with an ephemeral port
and exercises it over HTTP with urllib — localhost only, temp dirs
only. No real audit runs: the job runner is faked, the hunt network
layers are faked (the real hunt engine still runs).
"""

import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from wpaudit.gui import server as gui_mod

try:  # `python -m unittest discover -s tests` (tests dir on sys.path)
    from test_gui import _write, _write_json
except ImportError:  # `python -m unittest tests.test_gui_api`
    from tests.test_gui import _write, _write_json


def _http(method, url, payload=None):
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=body, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"raw": raw}


def _http_text(url):
    with urllib.request.urlopen(url, timeout=15) as resp:
        return resp.status, resp.read().decode("utf-8")


def _wait_job(base, job_id, timeout=20):
    """Poll /api/jobs/<id> until the job reaches a terminal status."""
    import time
    deadline = time.time() + timeout
    final = None
    while time.time() < deadline:
        _status, final = _http("GET", base + "/api/jobs/" + job_id)
        if final.get("status") in ("done", "failed", "cancelled",
                                   "stopped"):
            return final
        time.sleep(0.2)
    return final
    with urllib.request.urlopen(url, timeout=15) as resp:
        return resp.status, resp.read().decode("utf-8")


class GuiApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="wp-audit-gui-api-")
        cls.audits = os.path.join(cls.tmp, "audits")
        cls.hunt_dir = os.path.join(cls.tmp, "hunt")
        cls.data_dir = os.path.join(cls.tmp, "data")
        os.makedirs(cls.data_dir)
        audit_dir = os.path.join(cls.audits, "hello-dolly-1.7.2")
        _write_json(os.path.join(audit_dir, "fetch.json"), {
            "meta": {"slug": "hello-dolly", "version": "1.7.2",
                     "active_installs": 1000000}})
        _write_json(os.path.join(audit_dir, "static.json"),
                    {"findings": []})
        _write_json(os.path.join(audit_dir, "verdict.json"), {
            "decision": "NO-FINDING", "decisions": []})
        _write_json(os.path.join(audit_dir, "audit.json"), {
            "plugin": {"slug": "hello-dolly", "version": "1.7.2"},
            "verdict": {"decision": "NO-FINDING"}, "findings": []})
        cls.ledger = os.path.join(cls.tmp, "ledger.md")
        _write(cls.ledger,
               "# Ledger\n\n"
               "## 1. Hello Dolly 1.7.2 — Nothing parked — PARKED\n\n"
               "- **Severity:** CVSS 3.1 Low\n")
        cls.config_path = os.path.join(cls.tmp, "config.yaml")
        cls.app = gui_mod.GuiApp(
            root=cls.tmp, audits_dir=cls.audits,
            hunt_dir=cls.hunt_dir, data_dir=cls.data_dir,
            ledger_path=cls.ledger, config_path=cls.config_path)

        def fake_runner(app, job):
            job.append_log("[10:00:00] Stage 1 done: static ok.\n")
            job.append_log("[10:00:01] probe 2/4 probes planned.\n")
            return 0

        cls.app.job_runner = fake_runner
        cls.app.hunt_query_fn = lambda kind, page, per_page: (
            [] if page > 1 else [
                {"slug": "fake-%d" % i, "active_installs": "120,000+"}
                for i in range(8)])
        cls.app.hunt_fetch_fn = lambda slug, kind="plugin": {
            "meta": {"name": slug, "slug": slug, "version": "1.0",
                     "active_installs": "120,000+",
                     "last_updated": "2020-01-01", "changelog": ""},
            "patchstack": {"patched": 1, "present": 0,
                           "vdp_status": "none"},
            "cves": []}
        cls.app.hunt_version_fetch_fn = lambda slug, kind="plugin": "1.0"
        cls.server = gui_mod.make_server(cls.app, host="127.0.0.1",
                                         port=0)
        cls.port = cls.server.server_address[1]
        cls.base = "http://127.0.0.1:%d" % cls.port
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_server_binds_localhost_only(self):
        host, port = self.server.server_address[:2]
        self.assertEqual(host, "127.0.0.1")
        self.assertNotEqual(port, 0)

    def test_index_and_static_assets_render(self):
        status, body = _http_text(self.base + "/")
        self.assertEqual(status, 200)
        self.assertIn("wp-audit", body)
        self.assertIn("view-dashboard", body)
        self.assertIn("view-audit", body)
        self.assertIn("view-results", body)
        self.assertIn("view-ledger", body)
        self.assertIn("view-hunt", body)
        self.assertIn("view-lab", body)
        self.assertIn("view-corpus", body)
        self.assertIn("view-settings", body)
        status, js = _http_text(self.base + "/app.js")
        self.assertEqual(status, 200)
        self.assertIn("/api/dashboard", js)
        status, css = _http_text(self.base + "/style.css")
        self.assertEqual(status, 200)
        self.assertIn("--bg:", css)

    def test_health_and_dashboard_live(self):
        status, data = _http("GET", self.base + "/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        status, data = _http("GET", self.base + "/api/dashboard")
        self.assertEqual(status, 200)
        self.assertEqual(data["scoreboard"]["audits_total"], 1)
        self.assertEqual(data["recent_audits"][0]["slug"], "hello-dolly")
        self.assertEqual(data["recent_audits"][0]["verdict"], "NO-FINDING")
        self.assertIn("lab", data)

    def test_results_ledger_queue_lab_corpus_settings_pages(self):
        for path in ("/api/results", "/api/ledger", "/api/queue",
                     "/api/lab", "/api/corpus", "/api/settings",
                     "/api/audits", "/api/hunt/categories"):
            status, data = _http("GET", self.base + path)
            self.assertEqual(status, 200, path)
            self.assertNotIn("error", data, path)
        status, data = _http("GET", self.base + "/api/ledger")
        self.assertEqual(len(data["entries"]), 1)
        status, data = _http("GET", self.base + "/api/settings")
        self.assertEqual(data["gui_port"], 8765)
        self.assertNotIn("wpscan_token", data)

    def test_audits_and_coverage_endpoints(self):
        status, data = _http("GET", self.base + "/api/audits/hello-dolly")
        self.assertEqual(status, 200)
        self.assertEqual(data["slug"], "hello-dolly")
        status, data = _http("GET", self.base + "/api/coverage/hello-dolly")
        self.assertEqual(status, 200)
        self.assertIn("100%", data["statement"])
        status, data = _http("GET", self.base + "/api/audits/nope-slug")
        self.assertEqual(status, 404)

    def test_shortlist_endpoint_uses_real_engine(self):
        # B5: POST /api/hunt/shortlist starts a background job (201 +
        # job id); the picks arrive in job.result when it is done.
        status, data = _http("POST", self.base + "/api/hunt/shortlist",
                             {"category": "high", "count": 5,
                              "kind": "plugin"})
        self.assertEqual(status, 201, data)
        job_id = data["id"]
        final = _wait_job(self.base, job_id)
        self.assertEqual(final["status"], "done", final)
        result = final["result"]
        self.assertEqual(len(result["picks"]), 5)
        self.assertEqual(result["picks"][0]["installs"], 120000)
        self.assertTrue(all("profiles" in p for p in result["picks"]))
        self.assertTrue(os.path.isfile(result["file"]))
        # Fixed-format job log: stage headers, one line per
        # candidate, summary line.
        log_text = "\n".join(final["log"])
        self.assertIn("[shortlist] stage: gather", log_text)
        self.assertIn("[shortlist] summary: evaluated=", log_text)
        # No focus key is sent by the frontend any more (B3); a bad
        # category now fails the job instead of failing the request.
        status, data = _http("POST", self.base + "/api/hunt/shortlist",
                             {"category": "nope", "count": 5})
        self.assertEqual(status, 201, data)
        final = _wait_job(self.base, data["id"])
        self.assertEqual(final["status"], "failed")
        self.assertIn("unknown install category", final["error"])

    def test_queue_add_and_round_report(self):
        status, data = _http("POST", self.base + "/api/queue",
                             {"action": "add", "slugs": ["fake-1"]})
        self.assertEqual(status, 200)
        self.assertEqual(data["slugs"], ["fake-1"])
        status, data = _http("POST", self.base + "/api/queue/round-report",
                             {})
        self.assertEqual(status, 200)
        self.assertIn("hello-dolly", data["markdown"])

    def test_job_endpoints_reject_non_localhost_lab(self):
        status, data = _http("POST", self.base + "/api/jobs",
                             {"slug": "hello-dolly",
                              "lab_url": "http://203.0.113.9:8080"})
        self.assertEqual(status, 400)
        self.assertIn("lab-url", data["error"])

    def test_job_start_and_poll_with_fake_runner(self):
        status, data = _http("POST", self.base + "/api/jobs",
                             {"slug": "hello-dolly", "preset": "quick",
                              "dry_run": True})
        self.assertEqual(status, 201, data)
        job_id = data["id"]
        import time
        deadline = time.time() + 10
        final = None
        while time.time() < deadline:
            status, final = _http("GET", self.base + "/api/jobs/" + job_id)
            self.assertEqual(status, 200)
            if final["status"] in ("done", "failed", "cancelled"):
                break
            time.sleep(0.2)
        self.assertEqual(final["status"], "done")
        self.assertEqual(final["stage"], 1)
        self.assertEqual(final["probes_run"], 2)
        self.assertEqual(final["probes_planned"], 4)
        self.assertIn("Stage 1 done", "\n".join(final["log"]))

    def test_queue_run_endpoints(self):
        # B6/B7 over HTTP: run starts (201 + job id), a second run
        # while active is rejected (409), pause/resume/stop work,
        # and /api/queue reports the live run status.
        import time
        status, data = _http("POST", self.base + "/api/queue",
                             {"action": "add",
                              "slugs": ["fake-9", "fake-10"]})
        self.assertEqual(status, 200, data)
        old_runner = self.app.job_runner

        def blocking_runner(app, job):
            time.sleep(4)
            return 0

        try:
            self.app.job_runner = blocking_runner
            status, data = _http("POST", self.base + "/api/queue/run",
                                 {})
            self.assertEqual(status, 201, data)
            job_id = data["id"]
            status, data = _http("POST", self.base + "/api/queue/run",
                                 {})
            self.assertEqual(status, 409, data)
            status, q = _http("GET", self.base + "/api/queue")
            self.assertEqual(status, 200)
            self.assertIsNotNone(q["run"])
            self.assertEqual(q["run"]["status"], "running")
            # "fake-1" was queued by an earlier test, so the run
            # starts there; the live status must name that slug.
            self.assertEqual(q["run"]["current_slug"], q["slugs"][0])
            self.assertEqual(q["run"]["remaining"], len(q["slugs"]))
            items = {i["slug"]: i["status"] for i in q["items"]}
            self.assertEqual(items[q["slugs"][0]], "running")
            self.assertEqual(items["fake-9"], "queued")
            status, data = _http("POST", self.base + "/api/queue/run/pause",
                                 {"job_id": job_id})
            self.assertEqual(status, 200, data)
            self.assertEqual(data["status"], "paused")
            status, q = _http("GET", self.base + "/api/queue")
            self.assertEqual(q["run"]["status"], "paused")
            status, data = _http("POST",
                                 self.base + "/api/queue/run/resume",
                                 {"job_id": job_id})
            self.assertEqual(status, 200, data)
            self.assertEqual(data["status"], "running")
            status, data = _http("POST", self.base + "/api/queue/run/stop",
                                 {"job_id": job_id})
            self.assertEqual(status, 200, data)
            self.assertEqual(data["status"], "stopped")
            final = _wait_job(self.base, job_id)
            self.assertEqual(final["status"], "stopped")
            status, q = _http("GET", self.base + "/api/queue")
            self.assertEqual(q["run"]["status"], "stopped")
        finally:
            self.app.job_runner = old_runner

    def test_queue_run_control_without_active_run_404(self):
        for action in ("pause", "resume", "stop"):
            status, _data = _http(
                "POST", self.base + "/api/queue/run/" + action, {})
            self.assertEqual(status, 404, action)

    def test_queue_run_empty_queue_400(self):
        # A fresh app with no queued slugs cannot start a run.
        import tempfile
        tmp = tempfile.mkdtemp(prefix="wp-audit-gui-empty-")
        try:
            empty_app = gui_mod.GuiApp(
                root=tmp, audits_dir=os.path.join(tmp, "audits"),
                hunt_dir=os.path.join(tmp, "hunt"),
                data_dir=os.path.join(tmp, "data"),
                config_path=os.path.join(tmp, "config.yaml"))
            with self.assertRaises(ValueError):
                gui_mod.start_queue_run_job(empty_app)
        finally:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)

    def test_corpus_endpoint_includes_engine_counts(self):
        # C9: engine totals live in /api/corpus.
        status, data = _http("GET", self.base + "/api/corpus")
        self.assertEqual(status, 200)
        engine = data["engine"]
        for key in ("total", "probes", "exploits", "payloads",
                    "tactics", "vectors"):
            self.assertIn(key, engine, key)
            self.assertIsInstance(engine[key], int, key)
            self.assertGreater(engine[key], 0, key)
        self.assertEqual(engine["total"], engine["probes"]
                         + engine["exploits"] + engine["payloads"]
                         + engine["tactics"] + engine["vectors"])

    def test_settings_empty_lab_url_saves_ok(self):
        # B8: an empty Lab URL field must not fail the save.
        status, data = _http("POST", self.base + "/api/settings",
                             {"lab_url": "http://127.0.0.1:8081"})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["lab_url"], "http://127.0.0.1:8081")
        status, data = _http("POST", self.base + "/api/settings",
                             {"lab_url": ""})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["lab_url"], "http://127.0.0.1:8081")
        status, data = _http("POST", self.base + "/api/settings",
                             {"lab_url": "http://example.com:8080"})
        self.assertEqual(status, 400)

    def test_served_frontend_matches_new_contract(self):
        # B3/B4/B6/B7/B8/C9/C10/C11: the served files carry the new
        # behaviour (no Hunt focus toggles, no focus in the
        # shortlist request, add-to-queue clears the table, queue
        # run + live controls, settings popup, engine grid,
        # full nav labels, spinners).
        status, js = _http_text(self.base + "/app.js")
        self.assertEqual(status, 200)
        self.assertNotIn('"focus-chk"', js)
        self.assertNotIn("esc(s[2])", js)
        # The shortlist request itself must carry no focus field
        # (the server defaults it from Settings); "focus" still
        # legitimately appears in the Settings save payload.
        shortlist_post = js.split(
            'post("/api/hunt/shortlist"')[1].split("}).then(")[0]
        self.assertNotIn("focus", shortlist_post)
        self.assertIn("shortlistPicks = []", js)
        self.assertIn('addToQueueBtn").disabled = true', js)
        self.assertIn("runQueueBtn", js)
        self.assertIn("/api/queue/run", js)
        self.assertIn("queuePauseBtn", js)
        self.assertIn("queueStopBtn", js)
        self.assertIn("showSettingsPopup", js)
        self.assertIn("settingsModal", js)
        self.assertIn("corpusEngineGrid", js)
        self.assertIn("spinnerHtml", js)
        self.assertIn("shortlistTerm", js)
        self.assertIn("clearShortlistTermBtn", js)
        status, css = _http_text(self.base + "/style.css")
        self.assertEqual(status, 200)
        self.assertIn(".spinner", css)
        self.assertIn("font-size: 9px", css)
        self.assertIn(".btn-warn", css)
        status, html = _http_text(self.base + "/")
        self.assertEqual(status, 200)
        self.assertIn("shortlistTerm", html)
        self.assertIn("corpusEngineGrid", html)
        self.assertIn("settingsModal", html)
        self.assertIn("runQueueBtn", html)
        self.assertIn("queueLiveControls", html)
        self.assertNotIn("focusRow", html)

    def test_unknown_route_404(self):
        status, _data = _http("GET", self.base + "/api/nope")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
