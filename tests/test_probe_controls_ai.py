"""Tests for per-probe controls + the AI/DOM/timing/webhook/
email-session vectors (wpaudit/probes.py, data/attack_matrix.json,
data/probe_controls.json).

Pure-function tests with dummy data only: the real library and
matrix are only READ; probe runs stub run_curl in-process (no lab,
no network, no real curl).
"""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from wpaudit import probes as probes_mod

REPO_ROOT = os.path.join(os.path.dirname(__file__), "..")
REPO_DATA = os.path.join(REPO_ROOT, "data")


def _load_json(name):
    with open(os.path.join(REPO_DATA, name), encoding="utf-8") as fh:
        return json.load(fh)


class TestProbeControlsAiData(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = _load_json("probe_library.json")["probes"]
        cls.by_id = {p["id"]: p for p in cls.library}
        cls.overlay = _load_json("probe_controls.json")["controls"]
        cls.matrix = _load_json("attack_matrix.json")
        cls.vectors = {v["id"]: v for v in cls.matrix["vectors"]}

    def test_probe_count_did_not_shrink(self):
        self.assertGreaterEqual(len(self.library), 4393)

    def test_controls_overlay_coverage(self):
        self.assertGreaterEqual(len(self.overlay), 4000)
        positives = sum(1 for e in self.overlay.values()
                        if e.get("positive_control"))
        negatives = sum(1 for e in self.overlay.values()
                        if e.get("negative_control"))
        self.assertGreaterEqual(positives, 4000)
        self.assertGreaterEqual(negatives, 2000)
        # Every overlay entry refers to a real probe.
        for pid in self.overlay:
            self.assertIn(pid, self.by_id)

    def test_loader_merges_overlay(self):
        """load_library merges probe_controls.json onto the probes:
        compact `true` expands to the default admin/200 control and
        depends_on is carried over."""
        with tempfile.TemporaryDirectory() as tmp:
            library = {"probes": [
                {"id": "probe-a", "method": "GET",
                 "url_template": "{lab}/?a=1", "role": "subscriber",
                 "class": "xss"},
                {"id": "probe-b", "method": "POST",
                 "url_template": "{lab}/wp-admin/admin-ajax.php",
                 "data": "action=do_thing", "role": "unauthenticated",
                 "class": "idor"},
            ]}
            lib_path = os.path.join(tmp, "probe_library.json")
            with open(lib_path, "w", encoding="utf-8") as fh:
                json.dump(library, fh)
            overlay = {"controls": {
                "probe-a": {"positive_control": True,
                            "depends_on": ["probe-b"]},
                "probe-b": {"positive_control": True,
                            "negative_control": {
                                "role": "unauthenticated",
                                "expected_status": 200,
                                "params": {"action": "do_nothing"}}}}}
            with open(os.path.join(tmp, "probe_controls.json"),
                      "w", encoding="utf-8") as fh:
                json.dump(overlay, fh)
            old_fn = probes_mod._library_path
            old_cache = probes_mod._LIBRARY_CACHE
            probes_mod._library_path = lambda: lib_path
            probes_mod._LIBRARY_CACHE = None
            try:
                loaded = probes_mod.load_library()
            finally:
                probes_mod._library_path = old_fn
                probes_mod._LIBRARY_CACHE = old_cache
            probe_a = loaded["probe-a"]
            self.assertIsInstance(probe_a["positive_control"], dict)
            self.assertEqual(probe_a["positive_control"]["role"],
                             "admin")
            self.assertEqual(probe_a["depends_on"], ["probe-b"])
            probe_b = loaded["probe-b"]
            self.assertEqual(
                probe_b["negative_control"]["params"],
                {"action": "do_nothing"})

    def test_matrix_has_new_vectors(self):
        for vector_id in ("ai-endpoint", "webhook-incoming-auth",
                          "webhook-outgoing-ssrf", "dom-hash-xss",
                          "dom-postmessage-token", "timing-oracle",
                          "auth-reset-token", "auth-session-fixation",
                          "email-session"):
            self.assertIn(vector_id, self.vectors, vector_id)
            self.assertTrue(self.vectors[vector_id]["probe_ids"],
                            vector_id)

    def test_vector_probe_ids_exist_in_library(self):
        # Every non-placeholder probe_id in the matrix exists in the
        # library. The `p-<vector-id>` ids are placeholders from the
        # old matrix (the derivation's own verification skips them
        # the same way) — they are per-vector template slots, not
        # library probes.
        placeholders = []
        real_refs = 0
        for vector in self.matrix["vectors"]:
            for pid in vector.get("probe_ids") or []:
                if pid.startswith("p-"):
                    placeholders.append(pid)
                    continue
                real_refs += 1
                self.assertIn(pid, self.by_id,
                              "%s references missing probe %s"
                              % (vector["id"], pid))
        self.assertGreater(real_refs, 0)
        self.assertGreater(len(placeholders), 0)
        self.assertTrue(all(pid.startswith("p-")
                            for pid in placeholders))

    def test_ai_probes_carry_provenance(self):
        """Every AI-vector probe carries a CVE id or a source."""
        ai_ids = self.vectors["ai-endpoint"]["probe_ids"]
        self.assertGreaterEqual(len(ai_ids), 17)
        for pid in ai_ids:
            probe = self.by_id[pid]
            self.assertTrue(probe.get("cve_id") or probe.get("cve_ids")
                            or probe.get("source"),
                            "%s has no provenance" % pid)

    def test_webhook_dom_timing_email_probes_carry_provenance(self):
        for vector_id in ("webhook-incoming-auth",
                          "webhook-outgoing-ssrf", "dom-hash-xss",
                          "dom-postmessage-token", "timing-oracle",
                          "auth-reset-token", "auth-session-fixation",
                          "email-session"):
            for pid in self.vectors[vector_id]["probe_ids"]:
                probe = self.by_id[pid]
                self.assertTrue(
                    probe.get("cve_id") or probe.get("cve_ids")
                    or probe.get("source"),
                    "%s (%s) has no provenance" % (pid, vector_id))


class _StubCurl:
    """Fake run_curl: writes the body to curl's -o path (and headers
    to -D when present) and returns the http code as stdout."""

    def __init__(self, status=200, body="", headers=""):
        self.status = status
        self.body = body
        self.headers = headers
        self.calls = []

    def __call__(self, args, timeout=35):
        self.calls.append(list(args))
        out_path = None
        hdr_path = None
        for i, arg in enumerate(args):
            if arg == "-o" and i + 1 < len(args):
                out_path = args[i + 1]
            if arg == "-D" and i + 1 < len(args):
                hdr_path = args[i + 1]
        if out_path:
            with open(out_path, "w", encoding="utf-8") as fh:
                fh.write(self.body)
        if hdr_path:
            with open(hdr_path, "w", encoding="utf-8") as fh:
                fh.write(self.headers)
        return 0, str(self.status), ""


def _base_probe(**overrides):
    probe = {
        "id": "test-probe", "method": "GET",
        "url_template": "{lab}/?a=1", "role": "unauthenticated",
        "class": "xss", "expected_status": 200,
        "scope": "in-scope",
    }
    probe.update(overrides)
    return probe


class TestRunProbeControls(unittest.TestCase):
    def _run(self, probe, stub, monotonic_values=None):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(probes_mod, "run_curl", stub):
                if monotonic_values is not None:
                    with mock.patch("time.monotonic",
                                    side_effect=monotonic_values):
                        return probes_mod.run_probe(
                            "http://127.0.0.1/wp", probe,
                            output_dir=tmp)
                return probes_mod.run_probe("http://127.0.0.1/wp",
                                            probe, output_dir=tmp)

    def test_unavailable_control_does_not_demote(self):
        """Positive control that cannot run (no cookie jar for the
        role) is recorded unavailable and a CONFIRMED verdict stands."""
        probe = _base_probe(
            vulnerable_marker="CANARY",
            positive_control={"role": "subscriber",
                              "expected_status": 200})
        stub = _StubCurl(status=200, body="hello CANARY")
        result = self._run(probe, stub)
        self.assertEqual(result["verdict"], "CONFIRMED")
        self.assertEqual(
            result["controls"]["positive"]["status_code"], None)

    def test_failed_control_demotes_confirmed(self):
        """A control that RAN and failed drops CONFIRMED to
        inconclusive."""
        probe = _base_probe(
            vulnerable_marker="CANARY",
            positive_control={"role": "unauthenticated",
                              "expected_status": 200})
        stub = _StubCurl(status=403, body="CANARY")
        # Main probe: marker hit but status 403, not 200 -> the
        # verdict starts inconclusive; use a 200 main run instead.
        stub_main = _StubCurl(status=200, body="CANARY")
        calls = {"n": 0}

        def flaky(args, timeout=35):
            calls["n"] += 1
            if calls["n"] == 1:
                return stub_main(args, timeout)
            return stub(args, timeout)

        result = self._run(probe, flaky)
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertIn("control failed", result["note"])
        self.assertFalse(result["controls"]["positive"]["passed"])

    def test_timing_threshold_confirms_with_baseline(self):
        """Timing probe: main 5000 ms vs baseline 100 ms, threshold
        4000 ms -> CONFIRMED."""
        probe = _base_probe(
            timing_threshold_ms=4000,
            negative_control={"role": "unauthenticated",
                              "expected_status": 200,
                              "params": {"a": "plain"}})
        stub = _StubCurl(status=200, body="ok")
        # Two monotonic calls per request: main 100->105 (5000 ms),
        # negative control 105->105.1 (100 ms).
        result = self._run(probe, stub,
                           monotonic_values=[100.0, 105.0,
                                             105.0, 105.1])
        self.assertEqual(result["verdict"], "CONFIRMED")
        self.assertIn(">= threshold", result["note"])

    def test_timing_threshold_closes_below_threshold(self):
        """Timing probe: main 200 ms vs baseline 100 ms, threshold
        4000 ms -> closed (no exploitable delay)."""
        probe = _base_probe(
            timing_threshold_ms=4000,
            negative_control={"role": "unauthenticated",
                              "expected_status": 200,
                              "params": {"a": "plain"}})
        stub = _StubCurl(status=200, body="ok")
        result = self._run(probe, stub,
                           monotonic_values=[100.0, 100.2,
                                             100.2, 100.3])
        self.assertEqual(result["verdict"], "closed")
        self.assertIn("< threshold", result["note"])

    def test_timing_without_baseline_is_inconclusive(self):
        """Timing probe with no negative control -> the delay cannot
        be attributed, never CONFIRMED."""
        probe = _base_probe(timing_threshold_ms=4000)
        stub = _StubCurl(status=200, body="ok")
        result = self._run(probe, stub,
                           monotonic_values=[100.0, 105.0])
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertIn("without a baseline", result["note"])

    def test_browser_evaluation_caps_verdict(self):
        """A DOM/browser probe can never be CONFIRMED from curl,
        even with a marker hit."""
        probe = _base_probe(vulnerable_marker="CANARY",
                            evaluation="browser")
        stub = _StubCurl(status=200, body="CANARY")
        result = self._run(probe, stub)
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertIn("evaluation=browser", result["note"])

    def test_manual_evaluation_caps_verdict(self):
        probe = _base_probe(vulnerable_marker="CANARY",
                            evaluation="manual")
        stub = _StubCurl(status=200, body="CANARY")
        result = self._run(probe, stub)
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertIn("evaluation=manual", result["note"])

    def test_header_marker_scope(self):
        """marker_scope headers: the marker is checked against the
        response headers, not the body."""
        probe = _base_probe(marker_scope="headers",
                            vulnerable_marker="Set-Cookie: test=1")
        stub = _StubCurl(status=200, body="no marker here",
                         headers="HTTP/1.1 200 OK\r\n"
                                 "Set-Cookie: test=1\r\n")
        result = self._run(probe, stub)
        self.assertEqual(result["verdict"], "CONFIRMED")


if __name__ == "__main__":
    unittest.main()
