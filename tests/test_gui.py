"""Tests for the wp-audit web GUI (v1.2, P0).

Unit tests only (no HTTP server here — see test_gui_api.py).
Fixtures live in temp dirs; the repo's own audits/ dir is only read
as a live-data fixture in one test. No real audit/probe ever runs:
job tests inject a fake runner, hunt tests inject fake fetch/query
layers while the real build_category_shortlist engine runs.
"""

import json
import os
import re
import shutil
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from wpaudit.gui import server as gui_mod
from wpaudit import i18n as i18n_mod
from wpaudit import settings as settings_mod


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def _write_json(path, data):
    _write(path, json.dumps(data))


class GuiFixture(unittest.TestCase):
    """Temp repo root with one audit, one results folder, one ledger."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-gui-")
        self.audits = os.path.join(self.tmp, "audits")
        self.hunt_dir = os.path.join(self.tmp, "hunt")
        self.data_dir = os.path.join(self.tmp, "data")
        os.makedirs(self.data_dir)
        audit_dir = os.path.join(self.audits, "akismet-5.7.2")
        _write_json(os.path.join(audit_dir, "fetch.json"), {
            "meta": {"slug": "akismet", "version": "5.7.2",
                     "active_installs": 5000000}})
        _write_json(os.path.join(audit_dir, "static.json"), {
            "findings": [{"id": "S1", "cvss_score": 3.1,
                          "kind": "sink-test"}]})
        _write_json(os.path.join(audit_dir, "verdict.json"), {
            "decision": "PARK",
            "decisions": [{
                "finding_id": "S1", "plugin": "Akismet",
                "version": "5.7.2", "decision": "PARK",
                "rationale": "static-only, below the gate",
                "cvss_score": 3.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L",
                "severity": "low", "approved": False,
                "checks_passed": 5, "checks_failed": 4,
                "gate": [{"item": "lab_confirmed",
                          "label": "Lab CONFIRMED", "result": "FAIL",
                          "note": "static-only"}]}]})
        _write_json(os.path.join(audit_dir, "audit.json"), {
            "plugin": {"slug": "akismet", "version": "5.7.2"},
            "verdict": {"decision": "PARK"},
            "findings": [{"id": "S1"}]})
        _write(os.path.join(audit_dir, "progress.log"),
               "[10:00:00] Stage 1 done: 29 files, 1 static finding.\n"
               "[10:00:01] Verdict done: PARK (1 finding).\n")
        finding_dir = os.path.join(self.audits, "results-akismet",
                                   "low", "S1")
        _write(os.path.join(finding_dir, "poc.md"), "# PoC\nStep 1.\n")
        _write(os.path.join(finding_dir, "documentation.md"),
               "# Documentation\nDetails.\n")
        _write(os.path.join(finding_dir, "manual-test.md"),
               "# Manual test\nSteps.\n")
        _write(os.path.join(finding_dir, "technique.md"),
               "# Technique\nVector.\n")
        _write(os.path.join(finding_dir, "patchstack-draft.md"),
               "# Test title here\n\n## Description\n\n"
               "A long enough description of the finding for the "
               "validator to accept this field as complete text.\n\n"
               "## Proof of Concept\n\nA long enough proof of concept "
               "with steps to reproduce the finding in the lab.\n\n"
               "## Impact\n\nA long enough impact statement describing "
               "what an attacker gains from this finding.\n")
        self.ledger = os.path.join(self.tmp, "ledger.md")
        _write(self.ledger,
               "# Ledger\n\n"
               "## 1. Akismet 5.7.2 — Test finding — PARKED (static-only)\n\n"
               "- **Severity:** CVSS 3.1 Low\n\nBody text.\n")
        self.config_path = os.path.join(self.tmp, "config.yaml")
        self.app = gui_mod.GuiApp(
            root=self.tmp, audits_dir=self.audits,
            hunt_dir=self.hunt_dir, data_dir=self.data_dir,
            ledger_path=self.ledger, config_path=self.config_path)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestHostBinding(unittest.TestCase):
    def test_default_host_is_localhost_only(self):
        self.assertEqual(gui_mod.DEFAULT_HOST, "127.0.0.1")
        self.assertEqual(gui_mod.DEFAULT_PORT, 8765)

    def test_refuses_0000_by_default(self):
        with self.assertRaises(ValueError):
            gui_mod.check_host("0.0.0.0")
        with self.assertRaises(ValueError):
            gui_mod.check_host("192.168.1.10")

    def test_allows_localhost_variants(self):
        for host in ("127.0.0.1", "localhost", "::1"):
            self.assertEqual(gui_mod.check_host(host), host)

    def test_remote_host_needs_explicit_flag(self):
        self.assertEqual(
            gui_mod.check_host("0.0.0.0", allow_remote_host=True),
            "0.0.0.0")
        with self.assertRaises(ValueError):
            gui_mod.make_server(gui_mod.GuiApp(root="/tmp"),
                                host="0.0.0.0", port=0)


class TestProfilesFallback(unittest.TestCase):
    def test_fallback_never_breaks_without_profiles_module(self):
        # wpaudit.profiles is built by a parallel workstream; the GUI
        # must work whether it exists or not.
        self.assertEqual(gui_mod.detect_profiles_for("some-plugin", {}),
                         ["none"])

    def test_fallback_keyword_detection(self):
        found = gui_mod.detect_profiles_for(
            "woo-shop", {"name": "WooCommerce Shop Addon",
                         "tags": ["woocommerce", "shop"]})
        self.assertIn("woocommerce", found)
        found = gui_mod.detect_profiles_for(
            "my-course", {"name": "Course Manager LMS",
                          "tags": ["lms", "course"]})
        self.assertIn("lms", found)


class TestGuiSettings(unittest.TestCase):
    def test_gui_defaults_neutral(self):
        self.assertEqual(settings_mod.load_gui_port({}), 8765)
        self.assertEqual(settings_mod.load_gui_theme({}), "dark")
        self.assertEqual(settings_mod.load_gui_port(
            {"gui": {"port": 9000}}), 9000)
        self.assertEqual(settings_mod.load_gui_theme(
            {"gui": {"theme": "light"}}), "light")

    def test_gui_port_out_of_range_falls_back(self):
        self.assertEqual(settings_mod.load_gui_port(
            {"gui": {"port": 70000}}), 8765)
        self.assertEqual(settings_mod.load_gui_port(
            {"gui": {"port": "nope"}}), 8765)

    def test_gui_i18n_keys_present_en_and_id(self):
        for key in ("gui_title", "gui_dashboard", "gui_audit_runner",
                    "gui_results", "gui_ledger", "gui_hunt_queue",
                    "gui_lab", "gui_corpus", "gui_settings",
                    "gui_server_started", "gui_host_refused",
                    "gui_lab_url_rejected", "gui_no_finding_coverage"):
            entry = i18n_mod.STRINGS.get(key)
            self.assertIsInstance(entry, dict, key)
            self.assertIn("en", entry, key)
            self.assertIn("id", entry, key)
            self.assertTrue(entry["en"], key)
            self.assertTrue(entry["id"], key)


class TestDashboardAndResults(GuiFixture):
    def test_dashboard_returns_live_data_not_mock_rows(self):
        data = self.app.dashboard()
        board = data["scoreboard"]
        self.assertEqual(board["audits_total"], 1)
        self.assertEqual(board["findings_total"], 1)
        self.assertEqual(board["ledger_total"], 1)
        self.assertEqual(board["findings_by_severity"]["low"], 1)
        recent = data["recent_audits"]
        self.assertEqual(len(recent), 1)
        self.assertEqual(recent[0]["slug"], "akismet")
        self.assertEqual(recent[0]["version"], "5.7.2")
        self.assertIn("lab", data)
        self.assertEqual(data["lab"]["lab_url"], "http://127.0.0.1:8080")

    def test_list_audits_reads_real_audit_dirs(self):
        rows = self.app.list_audits()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["slug"], "akismet")
        self.assertEqual(rows[0]["verdict"], "PARK")
        self.assertTrue(rows[0]["has_results"])

    def test_results_index_and_finding_detail(self):
        targets = self.app.results_index()
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["slug"], "akismet")
        self.assertEqual(targets[0]["by_severity"]["low"], ["S1"])
        detail = self.app.finding_detail("akismet", "low", "S1")
        self.assertIsNotNone(detail)
        self.assertEqual(detail["cvss_score"], 3.1)
        self.assertEqual(detail["decision"]["decision"], "PARK")
        self.assertEqual(detail["gate"][0]["item"], "lab_confirmed")
        self.assertIn("Step 1.", detail["docs"]["poc.md"])
        self.assertIn("Manual test", detail["docs"]["manual-test.md"])
        self.assertIsNotNone(detail["draft_check"])
        self.assertIn("missing", detail["draft_check"])
        self.assertIsNone(self.app.finding_detail("akismet", "low", "S99"))
        self.assertIsNone(self.app.finding_detail("akismet", "high", "S1"))

    def test_coverage_statement_for_no_finding(self):
        coverage = self.app.coverage_statement("akismet")
        self.assertIn("100%", coverage["statement"])
        self.assertTrue(any("Stage 1" in line
                            for line in coverage["stages"]))

    def test_ledger_entries_live(self):
        data = self.app.ledger_entries()
        self.assertEqual(len(data["entries"]), 1)
        entry = data["entries"][0]
        self.assertEqual(entry["id"], 1)
        self.assertEqual(entry["status"], "PARKED")
        self.assertIn("CVSS", entry["severity"])
        self.assertEqual(data["by_status"], {"PARKED": 1})
        full = self.app.ledger_entry(1)
        self.assertIn("Akismet", full["text"])
        self.assertIsNone(self.app.ledger_entry(99))

    def test_repo_audits_dir_reads_as_live_fixture(self):
        repo_root = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        app = gui_mod.GuiApp(root=repo_root)
        rows = app.list_audits()
        slugs = [r["slug"] for r in rows]
        self.assertIn("akismet", slugs)
        targets = app.results_index()
        self.assertTrue(any(t["slug"] == "akismet" for t in targets))


class TestQueue(GuiFixture):
    def test_add_remove_reorder_with_dedupe_indicator(self):
        state = self.app.queue_update("add", slugs=["akismet", "AKISMET ",
                                                    "hello-dolly", ""])
        self.assertEqual(state["slugs"], ["akismet", "hello-dolly"])
        item = [i for i in state["items"] if i["slug"] == "akismet"][0]
        self.assertTrue(item["already_audited"])
        self.assertEqual(item["audited_version"], "5.7.2")
        other = [i for i in state["items"] if i["slug"] == "hello-dolly"][0]
        self.assertFalse(other["already_audited"])
        state = self.app.queue_update(
            "reorder", order=["hello-dolly", "akismet"])
        self.assertEqual(state["slugs"], ["hello-dolly", "akismet"])
        state = self.app.queue_update("remove", slugs=["akismet"])
        self.assertEqual(state["slugs"], ["hello-dolly"])
        with self.assertRaises(ValueError):
            self.app.queue_update("reorder", order=["hello-dolly", "nope"])
        state = self.app.queue_update("clear")
        self.assertEqual(state["slugs"], [])

    def test_round_report_uses_real_engine(self):
        self.app.queue_update("add", slugs=["akismet"])
        report = self.app.round_report()
        self.assertIn("akismet", report["markdown"])
        self.assertEqual(report["totals"]["targets"], 1)
        self.assertTrue(report["file"] and os.path.isfile(report["file"]))


class TestJobs(GuiFixture):
    def test_rejects_non_localhost_lab_url(self):
        with self.assertRaises(ValueError):
            gui_mod.start_job(self.app, {
                "slug": "akismet", "lab_url": "http://example.com:8080"})

    def test_rejects_bad_slug_and_preset(self):
        with self.assertRaises(ValueError):
            gui_mod.start_job(self.app, {"slug": "../escape"})
        with self.assertRaises(ValueError):
            gui_mod.start_job(self.app, {"slug": "akismet",
                                         "preset": "ultra"})

    def test_job_runs_with_fake_runner_and_parses_log(self):
        seen = []

        def fake_runner(app, job):
            seen.append(job.slug)
            for line in ("[10:00:00] Stage 1 done: static ok.\n",
                         "[10:00:01] probe 3/10 probes planned.\n",
                         "[10:00:02] Stage 2 done.\n"):
                job.append_log(line)
            return 0

        self.app.job_runner = fake_runner
        job = gui_mod.start_job(self.app, {
            "slug": "akismet", "preset": "quick", "dry_run": True})
        job.thread.join(timeout=10)
        self.assertEqual(seen, ["akismet"])
        self.assertEqual(job.status, "done")
        self.assertEqual(job.stage, 2)
        self.assertEqual(job.probes_run, 3)
        self.assertEqual(job.probes_planned, 10)
        self.assertEqual(job.verdict, "PARK")
        self.assertEqual(job.audit_dir, "akismet-5.7.2")
        data = job.to_dict()
        self.assertIn("Stage 1 done", "\n".join(data["log"]))

    def test_cancel_marks_job_cancelled(self):
        job = gui_mod.Job("test-cancel", "audit", slug="akismet")
        with self.app._jobs_lock:
            self.app._jobs[job.id] = job
        job.status = "running"
        cancelled = gui_mod.cancel_job(self.app, "test-cancel")
        self.assertEqual(cancelled.status, "cancelled")
        self.assertIsNone(gui_mod.cancel_job(self.app, "missing-job"))


class TestShortlist(GuiFixture):
    def _fake_layers(self):
        slugs = ["fake-one", "fake-two", "fake-three", "fake-four",
                 "fake-five", "fake-six", "fake-seven", "fake-eight"]

        def query_fn(kind, page, per_page):
            if page > 1:
                return []
            return [{"slug": s, "active_installs": "120,000+"}
                    for s in slugs]

        def fetch_fn(slug, kind="plugin"):
            return {
                "meta": {"name": slug, "slug": slug, "version": "1.0",
                         "active_installs": "120,000+",
                         "last_updated": "2020-01-01",
                         "changelog": "Bug fixes."},
                "patchstack": {"patched": 2, "present": 0,
                               "vdp_status": "none"},
                "cves": []}

        return query_fn, fetch_fn

    def test_shortlist_calls_real_hunt_engine(self):
        query_fn, fetch_fn = self._fake_layers()
        self.app.hunt_query_fn = query_fn
        self.app.hunt_fetch_fn = fetch_fn
        # Version fetch: pretend nothing was audited before.
        self.app.hunt_version_fetch_fn = lambda slug, kind="plugin": "1.0"
        result = self.app.build_shortlist("high", 5, kind="plugin")
        self.assertEqual(result["category"], "high")
        self.assertEqual(len(result["picks"]), 5)
        self.assertTrue(all(p["installs"] == 120000
                            for p in result["picks"]))
        self.assertTrue(all(p["classification"] == "cold"
                            for p in result["picks"]))
        self.assertTrue(all("profiles" in p for p in result["picks"]))
        # The engine wrote the real shortlist file + state.
        self.assertTrue(os.path.isfile(result["file"]))
        self.assertTrue(os.path.isfile(
            os.path.join(self.hunt_dir, "state.json")))

    def test_shortlist_rejects_bad_category_and_count(self):
        with self.assertRaises(ValueError):
            self.app.build_shortlist("nope", 5)
        with self.assertRaises(ValueError):
            self.app.build_shortlist("high", 99)

    def test_hunt_categories_come_from_engine(self):
        data = self.app.hunt_categories()
        keys = [c["key"] for c in data["categories"]]
        self.assertEqual(keys, ["low", "medium", "high", "critical"])
        self.assertEqual(data["counts"], [5, 10, 15, 20])
        high = [c for c in data["categories"] if c["key"] == "high"][0]
        self.assertEqual((high["min"], high["max"]), (50000, 500000))

    def test_shortlist_to_queue_groups_by_profile(self):
        result = self.app.shortlist_to_queue(
            ["woocommerce-shop", "plain-plugin"])
        self.assertIn("woocommerce", result["groups"])
        queue = result["queue"]
        self.assertEqual(queue["slugs"][0], "woocommerce-shop")
        self.assertIn("plain-plugin", queue["slugs"])


class TestSettingsSave(GuiFixture):
    def test_settings_data_never_shows_secrets(self):
        data = self.app.settings_data()
        self.assertNotIn("wpscan_token", data)
        self.assertNotIn("token", json.dumps(data).lower())
        self.assertEqual(data["gui_port"], 8765)
        self.assertEqual(data["gui_theme"], "dark")

    def test_save_settings_roundtrip(self):
        saved = self.app.save_settings({
            "gui_port": 9000, "gui_theme": "light",
            "language": "id", "tactics_budget": 10000,
            "severity_focus": {"low": False, "medium": True}})
        self.assertEqual(saved["gui_port"], 9000)
        self.assertEqual(saved["gui_theme"], "light")
        self.assertEqual(saved["language"], "id")
        self.assertFalse(saved["severity_focus"]["low"])
        # Read back from the file, not from memory.
        again = self.app.settings_data()
        self.assertEqual(again["gui_port"], 9000)
        self.assertEqual(again["gui_theme"], "light")

    def test_save_settings_refuses_secrets_and_bad_values(self):
        with self.assertRaises(ValueError):
            self.app.save_settings({"wpscan_token": "abc"})
        with self.assertRaises(ValueError):
            self.app.save_settings({"telegram_token": "abc"})
        with self.assertRaises(ValueError):
            self.app.save_settings({"gui_port": 70000})
        with self.assertRaises(ValueError):
            self.app.save_settings({"gui_theme": "pink"})
        with self.assertRaises(ValueError):
            self.app.save_settings({"language": "fr"})
        with self.assertRaises(ValueError):
            self.app.save_settings(
                {"lab_url": "http://example.com:8080"})

    def test_lab_data_shows_detected_profile_and_auto_toggle(self):
        self.app.queue_update("add", slugs=["woocommerce-shop"])
        data = self.app.lab_data()
        self.assertEqual(data["lab_url"], "http://127.0.0.1:8080")
        self.assertIn("woocommerce", data["detected_profile"])
        self.assertEqual(data["detected_for"], "woocommerce-shop")
        self.assertFalse(data["allow_multisite_auto"])
        names = [p["name"] for p in data["profiles"]]
        self.assertIn("woocommerce", names)
        self.assertIn("lms", names)
        self.assertIn("multisite", names)

    def test_corpus_data_shape(self):
        data = self.app.corpus_data()
        self.assertIn("corpus", data)
        self.assertIn("freshness", data)
        self.assertIn("derived", data)
        self.assertIn("total", data["corpus"])


class _BrokenPipeHandler:
    """Fake request handler whose client went away mid-response."""

    def __init__(self):
        self.status = None
        self.headers = {}

    def send_response(self, status):
        self.status = status

    def send_header(self, key, value):
        self.headers[key] = value

    def end_headers(self):
        pass

    @property
    def wfile(self):
        raise BrokenPipeError(32, "Broken pipe")


class TestJsonResponseBrokenPipe(unittest.TestCase):
    def test_broken_pipe_is_silent(self):
        # A browser that navigates away mid-response must not raise
        # (and must not print a traceback): the client is gone.
        handler = _BrokenPipeHandler()
        gui_mod._json_response(handler, 200, {"ok": True})
        self.assertEqual(handler.status, 200)

    def test_handle_error_swallows_disconnect(self):
        # Backstop: any other write path that hits a dead client
        # must not print the "Exception occurred during processing"
        # traceback either. handle_error lives on the server, not
        # the request handler.
        server = gui_mod.GuiServer.__new__(gui_mod.GuiServer)
        try:
            raise BrokenPipeError(32, "Broken pipe")
        except BrokenPipeError:
            server.handle_error(None, ("127.0.0.1", 1))

    def test_handle_error_still_reports_real_errors(self):
        # A non-disconnect error must still go through the default
        # handler (which logs it) instead of being swallowed.
        server = gui_mod.GuiServer.__new__(gui_mod.GuiServer)
        logged = []

        def _capture(self, request, client_address):
            logged.append(sys.exc_info()[1])

        with mock.patch.object(socketserver.BaseServer,
                               "handle_error", _capture):
            try:
                raise ValueError("boom")
            except ValueError:
                server.handle_error(None, ("127.0.0.1", 1))
        self.assertEqual(len(logged), 1)
        self.assertIsInstance(logged[0], ValueError)


class TestDerivedEntryCount(unittest.TestCase):
    def test_probe_library_dict_counts_probes_not_keys(self):
        # probe_library.json is {"_notes": ..., "probes": [...]} —
        # len(data) counts its 2 keys, not its 8,798 probes.
        data = {"_notes": "x", "probes": list(range(10))}
        self.assertEqual(gui_mod._derived_entry_count(
            "probe_library.json", data), 10)

    def test_plain_list_counts_entries(self):
        self.assertEqual(gui_mod._derived_entry_count(
            "patterns.json", ["a", "b", "c"]), 3)

    def test_dict_without_known_key_counts_keys(self):
        self.assertEqual(gui_mod._derived_entry_count(
            "tools.json", {"a": 1, "b": 2}), 2)


class TestShortlistLogAndFocus(TestShortlist):
    """B3 (server-side focus) + B5 (fixed-format shortlist log)."""

    def test_shortlist_log_lines_fixed_format(self):
        query_fn, fetch_fn = self._fake_layers()
        self.app.hunt_query_fn = query_fn
        self.app.hunt_fetch_fn = fetch_fn
        self.app.hunt_version_fetch_fn = lambda slug, kind="plugin": "1.0"
        lines = []
        result = self.app.build_shortlist("high", 2, kind="plugin",
                                          log_fn=lines.append)
        self.assertIn("[shortlist] stage: gather — category high, "
                      "count 2, kind plugin", lines)
        self.assertTrue(any(line.startswith("[shortlist] stage: select")
                            for line in lines))
        pattern = re.compile(
            r"\[shortlist\] fake-\w+ \| installs=\d+ \| patched=\d+ "
            r"\| (COLD|FRESH|HOT) \| (PICKED|SKIPPED) \(.+\)")
        candidates = [line for line in lines if pattern.match(line)]
        self.assertEqual(len(candidates), 7)  # count + 5 evaluated
        self.assertEqual(sum(1 for line in candidates
                             if "| PICKED (" in line), 2)
        self.assertEqual(sum(1 for line in candidates
                             if "| SKIPPED (" in line), 5)
        self.assertIn("[shortlist] summary: evaluated=7 pages=1 "
                      "dedupe_skipped=0 picks=2", lines)
        self.assertEqual(len(result["picks"]), 2)

    def test_shortlist_focus_defaults_from_settings_low_off(self):
        # Low OFF in Settings; the request omits focus entirely, so
        # the server must default it from settings — the Low-only
        # candidate ranks below the clean one and loses the single
        # slot.
        self.app.save_settings({"severity_focus": {"low": False}})

        def query_fn(kind, page, per_page):
            if page > 1:
                return []
            return [{"slug": "low-cve-one", "active_installs": "120,000+"},
                    {"slug": "clean-one", "active_installs": "120,000+"}]

        def fetch_fn(slug, kind="plugin"):
            cves = ([{"cvss": 3.0, "published": "2020-01-01"}]
                    if slug == "low-cve-one" else [])
            return {
                "meta": {"name": slug, "slug": slug, "version": "1.0",
                         "active_installs": "120,000+",
                         "last_updated": "2020-01-01",
                         "changelog": "Bug fixes."},
                "patchstack": {"patched": 1, "present": 0,
                               "vdp_status": "none"},
                "cves": cves}

        self.app.hunt_query_fn = query_fn
        self.app.hunt_fetch_fn = fetch_fn
        self.app.hunt_version_fetch_fn = lambda slug, kind="plugin": "1.0"
        result = self.app.build_shortlist("high", 1, kind="plugin")
        self.assertFalse(
            result["applied_filters"]["severity_focus"]["low"])
        self.assertEqual([p["slug"] for p in result["picks"]],
                         ["clean-one"])


class TestSettingsEmptyLabUrl(GuiFixture):
    """B8: a blank Lab URL field must not fail the whole save."""

    def test_empty_lab_url_saves_ok_and_keeps_previous(self):
        self.app.save_settings({"lab_url": "http://127.0.0.1:8081"})
        saved = self.app.save_settings({"lab_url": ""})
        self.assertEqual(saved["lab_url"], "http://127.0.0.1:8081")
        saved = self.app.save_settings({"lab_url": "   "})
        self.assertEqual(saved["lab_url"], "http://127.0.0.1:8081")
        self.assertEqual(self.app.settings_data()["lab_url"],
                         "http://127.0.0.1:8081")

    def test_empty_lab_url_on_fresh_config_saves_ok(self):
        saved = self.app.save_settings({"lab_url": "", "gui_port": 9000})
        self.assertEqual(saved["gui_port"], 9000)
        # No previous value: the default lab URL survives the save.
        self.assertEqual(saved["lab_url"], "http://127.0.0.1:8080")

    def test_nonempty_bad_lab_url_still_rejected(self):
        with self.assertRaises(ValueError):
            self.app.save_settings({"lab_url": "http://example.com:8080"})


class TestCorpusEngine(GuiFixture):
    """C9: /api/corpus carries the live engine totals."""

    def test_corpus_data_includes_engine_counts(self):
        data = self.app.corpus_data()
        engine = data["engine"]
        for key in ("total", "probes", "exploits", "payloads",
                    "tactics", "vectors"):
            self.assertIn(key, engine, key)
            self.assertIsInstance(engine[key], int, key)
            self.assertGreater(engine[key], 0, key)
        self.assertEqual(
            engine["total"],
            engine["probes"] + engine["exploits"] + engine["payloads"]
            + engine["tactics"] + engine["vectors"])


class TestShortlistJob(GuiFixture):
    """B5: the shortlist build runs as a background job."""

    def _install_fakes(self):
        self.app.hunt_query_fn = lambda kind, page, per_page: (
            [] if page > 1 else [
                {"slug": "fake-%d" % i, "active_installs": "120,000+"}
                for i in range(8)])
        self.app.hunt_fetch_fn = lambda slug, kind="plugin": {
            "meta": {"name": slug, "slug": slug, "version": "1.0",
                     "active_installs": "120,000+",
                     "last_updated": "2020-01-01", "changelog": ""},
            "patchstack": {"patched": 1, "present": 0,
                           "vdp_status": "none"},
            "cves": []}
        self.app.hunt_version_fetch_fn = lambda slug, kind="plugin": "1.0"

    def test_shortlist_job_builds_and_returns_result(self):
        self._install_fakes()
        job = gui_mod.start_shortlist_job(
            self.app, {"category": "high", "count": 2, "kind": "plugin"})
        job.thread.join(timeout=15)
        self.assertEqual(job.status, "done")
        self.assertEqual(len(job.result["picks"]), 2)
        self.assertEqual(job.result["evaluated"], 7)
        self.assertIn("file", job.result)
        self.assertTrue(any("[shortlist] summary:" in line
                            for line in job.log_lines))
        self.assertTrue(any(line.startswith("[shortlist] fake-")
                            for line in job.log_lines))

    def test_shortlist_job_fails_on_bad_category(self):
        self._install_fakes()
        job = gui_mod.start_shortlist_job(
            self.app, {"category": "nope", "count": 5})
        job.thread.join(timeout=15)
        self.assertEqual(job.status, "failed")
        self.assertIn("unknown install category", job.error)


class TestQueueRun(GuiFixture):
    """B6/B7: queue-run job, live status derivation, real pause."""

    def _install_instant_runner(self):
        def fake_runner(app, job):
            job.append_log("[10:00:00] audit %s done." % job.slug)
            return 0
        self.app.job_runner = fake_runner

    def test_queue_run_job_runs_targets_sequentially(self):
        self._install_instant_runner()
        self.app.queue_update("add", slugs=["fake-one", "fake-two"])
        job = gui_mod.start_queue_run_job(self.app)
        job.thread.join(timeout=15)
        self.assertEqual(job.status, "done")
        self.assertEqual([r["slug"] for r in job.result["results"]],
                         ["fake-one", "fake-two"])
        self.assertTrue(all(r["status"] == "done"
                            for r in job.result["results"]))
        state = self.app.queue_state()
        self.assertEqual(state["done"]["fake-one"]["status"], "done")
        self.assertEqual(state["done"]["fake-two"]["status"], "done")
        self.assertEqual(state["run"]["status"], "done")
        self.assertEqual(state["run"]["remaining"], 0)
        self.assertIn("queue: [1/2] audit fake-one ...",
                      "\n".join(job.log_lines))

    def test_queue_run_rejects_empty_queue(self):
        with self.assertRaises(ValueError):
            gui_mod.start_queue_run_job(self.app)

    def test_second_queue_run_while_active_rejected(self):
        started = threading.Event()

        def blocking_runner(app, job):
            started.set()
            time.sleep(5)
            return 0

        self.app.queue_runner = blocking_runner
        self.app.queue_update("add", slugs=["fake-one"])
        job = gui_mod.start_queue_run_job(self.app)
        try:
            self.assertTrue(started.wait(timeout=5))
            with self.assertRaises(ValueError):
                gui_mod.start_queue_run_job(self.app)
            stopped = gui_mod.stop_queue_job(self.app)
            self.assertIsNotNone(stopped)
        finally:
            job.thread.join(timeout=10)
        self.assertEqual(job.status, "stopped")

    def test_queue_state_derives_live_statuses(self):
        self.app.queue_update("add", slugs=["fake-one", "fake-two"])
        job = gui_mod.Job("test-live", "queue")
        job.status = "running"
        job.current_slug = "fake-one"
        with self.app._jobs_lock:
            self.app._jobs[job.id] = job
            self.app._queue_job_id = job.id
        state = self.app.queue_state()
        by_slug = {i["slug"]: i["status"] for i in state["items"]}
        self.assertEqual(by_slug["fake-one"], "running")
        self.assertEqual(by_slug["fake-two"], "queued")
        self.assertEqual(state["run"]["status"], "running")
        self.assertEqual(state["run"]["current_slug"], "fake-one")
        self.assertEqual(state["run"]["remaining"], 2)
        job.paused = True
        job.status = "paused"
        state = self.app.queue_state()
        by_slug = {i["slug"]: i["status"] for i in state["items"]}
        self.assertEqual(by_slug["fake-one"], "paused")
        self.assertEqual(state["run"]["status"], "paused")

    def test_queue_pause_freezes_subprocess_for_real(self):
        # The fake audit runner runs a REAL subprocess through the
        # same Popen pattern the GUI uses (start_new_session=True),
        # so SIGSTOP/SIGCONT act on a live process group, not a
        # flag: state T while paused, S/R after resume.
        def sleep_runner(app, job):
            proc = subprocess.Popen(
                ["sleep", "30"], stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True,
                start_new_session=True)
            job.proc = proc
            return proc.wait()

        self.app.job_runner = sleep_runner
        self.app.queue_update("add", slugs=["fake-one"])
        job = gui_mod.start_queue_run_job(self.app)
        try:
            deadline = time.time() + 10
            while job.proc is None and time.time() < deadline:
                time.sleep(0.1)
            self.assertIsNotNone(job.proc,
                                 "audit subprocess never started")
            proc = job.proc
            self.assertEqual(job.status, "running")
            paused = gui_mod.pause_queue_job(self.app)
            self.assertIsNotNone(paused)
            self.assertEqual(job.status, "paused")
            time.sleep(0.3)
            self.assertEqual(gui_mod._proc_state(proc.pid), "T")
            self.assertIsNone(proc.poll())
            resumed = gui_mod.resume_queue_job(self.app)
            self.assertIsNotNone(resumed)
            self.assertEqual(job.status, "running")
            time.sleep(0.3)
            self.assertIn(gui_mod._proc_state(proc.pid), ("S", "R"))
            stopped = gui_mod.stop_queue_job(self.app)
            self.assertIsNotNone(stopped)
            self.assertEqual(job.status, "stopped")
            proc.wait(timeout=10)
            self.assertIsNotNone(proc.returncode)
        finally:
            if job.proc is not None and job.proc.poll() is None:
                try:
                    job.proc.kill()
                except Exception:
                    pass
            job.thread.join(timeout=10)
        self.assertEqual(job.status, "stopped")

    def test_pause_resume_stop_without_active_run_return_none(self):
        self.assertIsNone(gui_mod.pause_queue_job(self.app))
        self.assertIsNone(gui_mod.resume_queue_job(self.app))
        self.assertIsNone(gui_mod.stop_queue_job(self.app))


if __name__ == "__main__":
    unittest.main()
