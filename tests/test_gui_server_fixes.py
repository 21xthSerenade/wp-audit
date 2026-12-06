"""Regression tests for the GUI bug-fix round (server side).

Covers: queue stop marking a finished target "stopped" (item 1),
probes-planned parsing + ETA (item 5), skipped-stage tracking
(item 6), the repeated per-finding verdict (item 9), the misleading
hit rate (item 10), the empty results path (item 3b), and the GUI
--allow-destructive flag (item 11).

Unit tests only, except one small live-HTTP check for the results
route. Fixtures live in temp dirs; no real audit ever runs.
"""

import json
import os
import shutil
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from wpaudit.gui import server as gui_mod
from wpaudit import queue as queue_mod


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def _write_json(path, data):
    _write(path, json.dumps(data))


def _http(method, url, payload=None):
    body = json.dumps(payload).encode("utf-8") if payload is not None \
        else None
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


def _make_audit(audits_dir, slug, version, decision, decisions=None,
                findings=None):
    """Write one audit dir with audit.json + verdict.json (+ static)."""
    audit_dir = os.path.join(audits_dir, "%s-%s" % (slug, version))
    _write_json(os.path.join(audit_dir, "fetch.json"), {
        "meta": {"slug": slug, "version": version,
                 "active_installs": 100000}})
    _write_json(os.path.join(audit_dir, "static.json"), {
        "findings": findings if findings is not None else []})
    if decisions is None:
        decisions = [{"finding_id": "S1", "decision": decision}] \
            if decision != "NO-FINDING" else []
    _write_json(os.path.join(audit_dir, "verdict.json"), {
        "decision": decision, "decisions": decisions})
    _write_json(os.path.join(audit_dir, "audit.json"), {
        "plugin": {"slug": slug, "version": version},
        "verdict": {"decision": decision},
        "findings": findings if findings is not None else []})
    return audit_dir


class GuiFixFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-gui-fixes-")
        self.audits = os.path.join(self.tmp, "audits")
        self.hunt_dir = os.path.join(self.tmp, "hunt")
        self.data_dir = os.path.join(self.tmp, "data")
        os.makedirs(self.data_dir)
        self.ledger = os.path.join(self.tmp, "ledger.md")
        _write(self.ledger, "# Ledger\n")
        self.config_path = os.path.join(self.tmp, "config.yaml")
        self.app = gui_mod.GuiApp(
            root=self.tmp, audits_dir=self.audits,
            hunt_dir=self.hunt_dir, data_dir=self.data_dir,
            ledger_path=self.ledger, config_path=self.config_path)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestQueueStopMarksFinishedDone(GuiFixFixture):
    """Item 1: stop after a completed audit must not erase it."""

    def test_stop_after_completed_audit_marks_done(self):
        calls = []

        def runner(app, job):
            calls.append(job.slug)
            _make_audit(app.audits_dir, job.slug, "1.0", "PARK")
            # Stop requested just as the audit finished.
            job.stop_requested = True
            return 0

        self.app.job_runner = runner
        self.app.queue_update("add", slugs=["fake-one", "fake-two"])
        job = gui_mod.Job("q1", "queue")
        gui_mod._default_queue_runner(self.app, job)
        state = self.app.queue_state()
        done = state["done"]["fake-one"]
        self.assertEqual(done["status"], "done")
        self.assertEqual(done["version"], "1.0")
        self.assertEqual(done["verdict"], "PARK")
        # The stop only prevented the NEXT target from starting.
        self.assertEqual(calls, ["fake-one"])
        self.assertEqual(state["run"], None)
        self.assertEqual(
            sum(1 for s in state["slugs"]
                if (state["done"].get(s) or {}).get("status") != "done"),
            1)
        items = {i["slug"]: i for i in state["items"]}
        self.assertEqual(items["fake-two"]["status"], "queued")

    def test_stop_with_no_result_marks_stopped(self):
        def runner(app, job):
            job.stop_requested = True
            return 0

        self.app.job_runner = runner
        self.app.queue_update("add", slugs=["fake-one"])
        job = gui_mod.Job("q1", "queue")
        gui_mod._default_queue_runner(self.app, job)
        done = self.app.queue_state()["done"]["fake-one"]
        self.assertEqual(done["status"], "stopped")
        self.assertEqual(done["version"], "?")

    def test_queue_state_version_placeholder_falls_back(self):
        _make_audit(self.audits, "fake-one", "2.3", "PARK")
        self.app.queue_update("add", slugs=["fake-one"])
        # A stale "?" entry must not hide the finished audit's version.
        queue_mod.save_queue_state(self.audits, {
            "slugs": ["fake-one"],
            "done": {"fake-one": {"slug": "fake-one", "version": "?",
                                  "verdict": "?", "findings": "?",
                                  "status": "done"}}})
        state = self.app.queue_state()
        self.assertEqual(state["items"][0]["version"], "2.3")


class TestProbesAndEta(GuiFixFixture):
    """Item 5: probes planned parsing + ETA estimate."""

    def _running_job(self):
        job = gui_mod.Job("j1", "audit", slug="fake-one")
        job.status = "running"
        return job

    def test_probes_planned_from_spec_form(self):
        job = self._running_job()
        job.append_log("Stage 1 done: 91 probes planned.")
        self.assertEqual(job.probes_planned, 91)

    def test_probes_planned_from_library_form(self):
        job = self._running_job()
        job.append_log(
            "  Runnable probes planned (library): 91 (+ 16 CVE-derived)")
        self.assertEqual(job.probes_planned, 91)

    def test_probes_run_of_planned_still_works(self):
        job = self._running_job()
        job.append_log("probe 2 of 4")
        self.assertEqual(job.probes_run, 2)
        self.assertEqual(job.probes_planned, 4)

    def test_eta_computed_while_running(self):
        job = self._running_job()
        job._started_mono = time.monotonic() - 10.0
        job.append_log("Stage 1 done: 100 probes planned.")
        job.append_log("probe 20 of 100")
        self.assertEqual(job.probes_run, 20)
        self.assertEqual(job.probes_planned, 100)
        # 10s for 20 probes -> ~40s left for the other 80.
        self.assertIsNotNone(job.eta_seconds)
        self.assertGreaterEqual(job.eta_seconds, 30)
        self.assertLessEqual(job.eta_seconds, 50)

    def test_eta_cleared_when_finished_or_not_running(self):
        job = self._running_job()
        job._started_mono = time.monotonic() - 10.0
        job.append_log("probe 20 of 100")
        self.assertIsNotNone(job.eta_seconds)
        job.append_log("probe 100 of 100")
        self.assertIsNone(job.eta_seconds)
        queued = gui_mod.Job("j2", "audit", slug="fake-one")
        queued.append_log("probe 20 of 100")
        self.assertIsNone(queued.eta_seconds)


class TestSkippedStages(GuiFixFixture):
    """Item 6: skipped stages are tracked on the job."""

    def test_skipped_stages_in_to_dict(self):
        job = gui_mod.Job("j1", "audit", slug="fake-one")
        job.append_log("Stage 1 done: static ok.")
        job.append_log("Stage 2 skipped: --static-only.")
        job.append_log("Stage 3 done.")
        job.append_log("Stage 4 skipped: lab down.")
        data = job.to_dict(log_tail=0)
        self.assertEqual(data["skipped_stages"], [2, 4])
        self.assertEqual(data["stage"], 4)

    def test_no_skipped_stages_is_empty_list(self):
        job = gui_mod.Job("j1", "audit", slug="fake-one")
        job.append_log("Stage 1 done: static ok.")
        self.assertEqual(job.to_dict(log_tail=0)["skipped_stages"], [])


class TestSingleVerdict(GuiFixFixture):
    """Item 9: one overall verdict, never the per-finding list joined."""

    def test_many_park_decisions_give_one_verdict(self):
        decisions = [{"finding_id": "S%d" % i, "decision": "PARK"}
                     for i in range(1, 72)]
        _make_audit(self.audits, "many-park", "1.0", "PARK",
                    decisions=decisions,
                    findings=[{"id": "S%d" % i} for i in range(1, 72)])
        rows = self.app.list_audits()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verdict"], "PARK")
        self.assertNotIn(";", rows[0]["verdict"])

    def test_fallback_is_first_decision_only(self):
        audit_dir = os.path.join(self.audits, "no-overall-1.0")
        _write_json(os.path.join(audit_dir, "verdict.json"), {
            "decisions": [{"finding_id": "S1", "decision": "PARK"},
                          {"finding_id": "S2", "decision": "SKIP"}]})
        _write_json(os.path.join(audit_dir, "audit.json"), {
            "plugin": {"slug": "no-overall", "version": "1.0"},
            "findings": [{"id": "S1"}, {"id": "S2"}]})
        rows = self.app.list_audits()
        self.assertEqual(rows[0]["verdict"], "PARK")

    def test_finish_audit_job_verdict_is_single(self):
        decisions = [{"finding_id": "S%d" % i, "decision": "PARK"}
                     for i in range(1, 72)]
        _make_audit(self.audits, "many-park", "1.0", "PARK",
                    decisions=decisions,
                    findings=[{"id": "S%d" % i} for i in range(1, 72)])
        job = gui_mod.Job("j1", "audit", slug="many-park")
        gui_mod._finish_audit_job(self.app, job)
        self.assertEqual(job.verdict, "PARK")

    def test_queue_read_audit_result_fallback_is_single(self):
        audit_dir = os.path.join(self.audits, "verdict-only-1.0")
        _write_json(os.path.join(audit_dir, "verdict.json"), {
            "decision": "PARK",
            "decisions": [{"finding_id": "S1", "decision": "PARK"},
                          {"finding_id": "S2", "decision": "PARK"},
                          {"finding_id": "S3", "decision": "PARK"}]})
        res = queue_mod._read_audit_result("verdict-only", self.audits)
        self.assertEqual(res["verdict"], "PARK")


class TestHitRate(GuiFixFixture):
    """Item 10: hit rate counts only lab-confirmed findings."""

    def test_parked_static_only_is_not_a_hit(self):
        _make_audit(self.audits, "parked-one", "1.0", "PARK",
                    findings=[{"id": "S1", "cvss_score": 3.1}])
        board = self.app.dashboard()["scoreboard"]
        self.assertEqual(board["audits_total"], 1)
        self.assertEqual(board["audits_with_findings"], 1)
        self.assertEqual(board["audits_with_confirmed_findings"], 0)
        self.assertEqual(board["hit_rate"], 0.0)

    def test_confirmed_finding_is_a_hit(self):
        _make_audit(self.audits, "parked-one", "1.0", "PARK",
                    findings=[{"id": "S1", "cvss_score": 3.1}])
        _make_audit(self.audits, "confirmed-one", "2.0",
                    "SUBMIT-CANDIDATE",
                    findings=[{"id": "S1", "cvss_score": 7.5}])
        board = self.app.dashboard()["scoreboard"]
        self.assertEqual(board["audits_total"], 2)
        self.assertEqual(board["audits_with_confirmed_findings"], 1)
        self.assertEqual(board["hit_rate"], 50.0)


class TestAllowDestructive(GuiFixFixture):
    """Item 11: allow_destructive reaches the audit subprocess."""

    def _install_fake_runner(self):
        def fake_runner(app, job):
            job.append_log("Stage 1 done.")
            return 0

        self.app.job_runner = fake_runner

    def test_start_job_accepts_allow_destructive(self):
        self._install_fake_runner()
        job = gui_mod.start_job(self.app, {
            "slug": "fake-one", "allow_destructive": True})
        job.thread.join(timeout=15)
        self.assertTrue(job.allow_destructive)
        self.assertTrue(job.to_dict(log_tail=0)["allow_destructive"])
        self.assertIn("--allow-destructive", gui_mod._audit_argv(
            self.app, job))
        self.assertEqual(job.status, "done")

    def test_allow_destructive_defaults_off(self):
        self._install_fake_runner()
        job = gui_mod.start_job(self.app, {"slug": "fake-one"})
        job.thread.join(timeout=15)
        self.assertFalse(job.allow_destructive)
        self.assertNotIn("--allow-destructive",
                         gui_mod._audit_argv(self.app, job))

    def test_queue_run_accepts_allow_destructive(self):
        self._install_fake_runner()
        self.app.queue_update("add", slugs=["fake-one"])
        job = gui_mod.start_queue_run_job(
            self.app, {"allow_destructive": True})
        job.thread.join(timeout=15)
        self.assertTrue(job.allow_destructive)
        job.slug = "fake-one"
        self.assertIn("--allow-destructive",
                      gui_mod._audit_argv(self.app, job))
        self.assertEqual(job.status, "done")


class TestEmptyResultsPath(unittest.TestCase):
    """Item 3b: GET /api/results/ returns the results index."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="wp-audit-gui-results-")
        cls.audits = os.path.join(cls.tmp, "audits")
        _write(os.path.join(cls.audits, "results-fake-one", "low", "S1",
                            "poc.md"), "# PoC\n")
        cls.app = gui_mod.GuiApp(
            root=cls.tmp, audits_dir=cls.audits,
            hunt_dir=os.path.join(cls.tmp, "hunt"),
            data_dir=os.path.join(cls.tmp, "data"),
            ledger_path=os.path.join(cls.tmp, "ledger.md"),
            config_path=os.path.join(cls.tmp, "config.yaml"))
        cls.server = gui_mod.make_server(cls.app, host="127.0.0.1",
                                         port=0)
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_empty_results_path_returns_index(self):
        status, data = _http("GET", self.base + "/api/results/")
        self.assertEqual(status, 200)
        self.assertEqual([t["slug"] for t in data["targets"]],
                         ["fake-one"])
        status, data = _http("GET", self.base + "/api/results")
        self.assertEqual(status, 200)
        self.assertEqual([t["slug"] for t in data["targets"]],
                         ["fake-one"])


class TestQueuePreset(GuiFixFixture):
    """Queue preset: Run! sends one preset to every target."""

    def _run_queue(self, payload):
        captured = []

        def runner(app, job):
            captured.append(gui_mod._audit_argv(app, job))
            _make_audit(app.audits_dir, job.slug, "1.0", "PARK")
            return 0

        self.app.job_runner = runner
        self.app.queue_update("add", slugs=["fake-one"])
        job = gui_mod.start_queue_run_job(self.app, payload)
        job.thread.join(timeout=10)
        self.assertFalse(job.thread.is_alive())
        return job, captured

    def test_queue_run_uses_preset(self):
        job, captured = self._run_queue({"preset": "deep"})
        self.assertEqual(job.preset, "deep")
        self.assertEqual(len(captured), 1)
        self.assertIn("--preset", captured[0])
        self.assertIn("deep", captured[0])
        self.assertEqual(job.status, "done")

    def test_queue_run_defaults_to_full(self):
        job, captured = self._run_queue({})
        self.assertEqual(job.preset, "full")
        self.assertIn("--preset", captured[0])
        self.assertIn("full", captured[0])

    def test_queue_run_rejects_unknown_preset(self):
        self.app.queue_update("add", slugs=["fake-one"])
        with self.assertRaises(ValueError):
            gui_mod.start_queue_run_job(self.app, {"preset": "nope"})


if __name__ == "__main__":
    unittest.main()
