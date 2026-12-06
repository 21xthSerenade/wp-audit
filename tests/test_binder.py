"""Unit tests for the mass-tactic binder (v1.1 Task 3a).

SAFE tests only: pure functions with DUMMY static-analysis data,
plus a mocked _execute_request for the probes.py control hook
(no network, no lab, no curl). Nothing here sends a request,
downloads anything, or runs an audit/probe/exploit.

Run:  python3 -m unittest tests.test_binder -v   (from repo root)
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import binder, probes


DEMO_STATIC = {
    "entry_points": [
        {"type": "ajax-nopriv", "name": "demo_search",
         "callback": "demo_search_cb", "file": "inc/ajax.php",
         "line": 10, "role": "unauthenticated",
         "gates": {"has_nonce": False, "has_cap_check": False,
                   "capabilities": []}},
        {"type": "rest", "name": "demo/v1/items/(?P<id>[\\d]+)",
         "callback": "demo_items", "file": "inc/rest.php",
         "line": 5, "role": "unauthenticated",
         "gates": {"has_permission_callback": False,
                   "permission_callback_true": False}},
        {"type": "shortcode", "name": "demo_gallery",
         "callback": "demo_gallery_cb", "file": "inc/shortcode.php",
         "line": 3, "role": "subscriber", "gates": {}},
        {"type": "cron", "name": "demo_cleanup",
         "callback": "demo_cleanup_cb", "file": "inc/cron.php",
         "line": 7, "role": "subscriber", "gates": {}},
    ],
    "sinks": [
        {"kind": "sink-echo", "pattern": "sink-echo-user-input",
         "file": "inc/ajax.php", "line": 22,
         "snippet": "echo $_GET['q'];", "severity_hint": "high"},
        {"kind": "sink-upload", "pattern": "sink-upload",
         "file": "inc/ajax.php", "line": 40,
         "snippet": "move_uploaded_file($_FILES['file']['tmp_name'], $d);",
         "severity_hint": "high"},
        {"kind": "sink-unserialize", "pattern": "sink-unserialize-user-input",
         "file": "inc/ajax.php", "line": 55,
         "snippet": "unserialize($_POST['data']);",
         "severity_hint": "critical"},
        {"kind": "sink-sql", "pattern": "sink-sql-interp",
         "file": "inc/rest.php", "line": 30,
         "snippet": "$wpdb->query(\"SELECT * FROM t WHERE id=$_GET['id']\");",
         "severity_hint": "critical"},
        {"kind": "sink-echo", "pattern": "sink-echo-user-input",
         "file": "inc/other.php", "line": 9,
         "snippet": "echo $_GET['x'];", "severity_hint": "high"},
    ],
    "findings": [
        {"id": "S1", "kind": "missing-cap-check",
         "title": "Handler demo_search has no capability check",
         "file": "inc/ajax.php", "line": 10},
        {"id": "S2", "kind": "rest-no-perm",
         "title": "REST route demo/v1/items public",
         "file": "inc/rest.php", "line": 5},
    ],
}


class TestTargetForEntry(unittest.TestCase):
    def test_ajax_nopriv(self):
        target, reason = binder.target_for_entry(
            DEMO_STATIC["entry_points"][0])
        self.assertIsNone(reason)
        self.assertEqual(target["method"], "POST")
        self.assertEqual(target["path"], "/wp-admin/admin-ajax.php")
        self.assertEqual(target["fixed_params"], {"action": "demo_search"})
        self.assertEqual(target["role"], "unauthenticated")
        self.assertFalse(target["guarded"])

    def test_rest_route_regex_group_cleaned(self):
        target, reason = binder.target_for_entry(
            DEMO_STATIC["entry_points"][1])
        self.assertIsNone(reason)
        self.assertEqual(target["method"], "GET")
        self.assertEqual(target["path"], "/wp-json/demo/v1/items/1")
        self.assertEqual(target["fixed_params"], {})

    def test_shortcode_and_cron_skipped_with_reason(self):
        for entry in DEMO_STATIC["entry_points"][2:]:
            target, reason = binder.target_for_entry(entry)
            self.assertIsNone(target)
            self.assertTrue(reason)

    def test_guarded_target(self):
        entry = {"type": "ajax-auth", "name": "demo_save",
                 "callback": "demo_save_cb", "file": "inc/a.php",
                 "line": 1, "role": "subscriber",
                 "capability": "manage_options",
                 "gates": {"has_cap_check": True,
                           "capabilities": ["manage_options"]}}
        target, _reason = binder.target_for_entry(entry)
        self.assertTrue(target["guarded"])
        self.assertEqual(target["capability"], "manage_options")

    def test_admin_post_and_action(self):
        entry = {"type": "admin-post-nopriv", "name": "demo_form",
                 "callback": "cb", "file": "f.php", "line": 1,
                 "role": "unauthenticated", "gates": {}}
        target, _ = binder.target_for_entry(entry)
        self.assertEqual(target["path"], "/wp-admin/admin-post.php")
        entry = {"type": "admin-action", "name": "demo_act",
                 "callback": "cb", "file": "f.php", "line": 1,
                 "role": "subscriber", "gates": {}}
        target, _ = binder.target_for_entry(entry)
        self.assertEqual(target["path"], "/wp-admin/admin.php")


class TestExtractParams(unittest.TestCase):
    def test_superglobals(self):
        snippet = ("$a = $_GET['q']; $b = $_POST[\"title\"];\n"
                   "$c = $_REQUEST['id']; $d = $_FILES['up'];")
        self.assertEqual(
            binder.extract_params_from_snippet(snippet),
            ["q", "title", "id", "up"])

    def test_none_and_dedup(self):
        self.assertEqual(binder.extract_params_from_snippet("echo $x;"),
                         [])
        self.assertEqual(
            binder.extract_params_from_snippet(
                "$_GET['q'] . $_GET['q']"), ["q"])


class TestBuildTargetMap(unittest.TestCase):
    def test_targets_and_skipped(self):
        mapped = binder.build_target_map(DEMO_STATIC)
        self.assertEqual(len(mapped["targets"]), 2)
        self.assertEqual(len(mapped["skipped_entries"]), 2)
        kinds = {t["kind"] for t in mapped["targets"]}
        self.assertEqual(kinds, {"ajax-nopriv", "rest"})

    def test_unbound_sink_other_file(self):
        mapped = binder.build_target_map(DEMO_STATIC)
        self.assertEqual(len(mapped["unbound_sinks"]), 1)
        self.assertEqual(mapped["unbound_sinks"][0]["file"],
                         "inc/other.php")
        self.assertIn("no entry point", mapped["unbound_sinks"][0]["reason"])

    def test_same_file_sinks_attached(self):
        mapped = binder.build_target_map(DEMO_STATIC)
        ajax = [t for t in mapped["targets"]
                if t["kind"] == "ajax-nopriv"][0]
        self.assertEqual(len(ajax["sinks"]), 3)


class TestBuildBindings(unittest.TestCase):
    def test_sink_to_class_matching(self):
        built = binder.build_bindings(DEMO_STATIC, "form")
        keys = {(b["target_id"], b["param"], b["bug_class"])
                for b in built["bindings"]}
        self.assertIn(("ajax-nopriv:demo_search", "q", "xss"), keys)
        self.assertIn(("rest:demo/v1/items/(?P<id>[\\d]+)", "id", "sqli"),
                      keys)

    def test_finding_bindings(self):
        built = binder.build_bindings(DEMO_STATIC, "form")
        keys = {(b["target_id"], b["param"], b["bug_class"])
                for b in built["bindings"]}
        # missing-cap-check -> idor on the ajax entry (param q: first
        # sink param of that target).
        self.assertIn(("ajax-nopriv:demo_search", "q", "idor"), keys)
        # rest-no-perm -> idor + info-disclosure on the rest entry.
        rest_id = "rest:demo/v1/items/(?P<id>[\\d]+)"
        self.assertIn((rest_id, "id", "idor"), keys)
        self.assertIn((rest_id, "id", "info-disclosure"), keys)

    def test_file_upload_deferred_not_executable(self):
        built = binder.build_bindings(DEMO_STATIC, "form")
        upload = [b for b in built["bindings"]
                  if b["bug_class"] == "file-upload"]
        self.assertEqual(len(upload), 1)
        self.assertFalse(upload[0]["executable"])
        self.assertIn("multipart", upload[0]["reason"])
        self.assertEqual(len(built["deferred"]), 1)

    def test_uncovered_sink_kind(self):
        built = binder.build_bindings(DEMO_STATIC, "form")
        kinds = {u["kind"] for u in built["uncovered"]}
        self.assertIn("sink-unserialize", kinds)
        # No binding uses a class the library does not have.
        self.assertNotIn("sink-unserialize",
                         {b["sink_kinds"][0] for b in built["bindings"]
                          if b["sink_kinds"]})

    def test_scores_sorted_desc(self):
        built = binder.build_bindings(DEMO_STATIC, "form")
        scores = [b["score"] for b in built["bindings"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        # Critical SQLi sink outranks the high XSS sink.
        first = built["bindings"][0]
        self.assertEqual(first["bug_class"], "sqli")

    def test_dedup_same_target_param_class(self):
        static = {"entry_points": [DEMO_STATIC["entry_points"][0]],
                  "sinks": [
                      {"kind": "sink-echo",
                       "pattern": "sink-echo-user-input",
                       "file": "inc/ajax.php", "line": 22,
                       "snippet": "echo $_GET['q'];",
                       "severity_hint": "high"},
                      {"kind": "sink-echo",
                       "pattern": "sink-echo-user-input",
                       "file": "inc/ajax.php", "line": 23,
                       "snippet": "print $_GET['q'];",
                       "severity_hint": "high"},
                  ],
                  "findings": []}
        built = binder.build_bindings(static, "form")
        xss = [b for b in built["bindings"]
               if b["bug_class"] == "xss"]
        self.assertEqual(len(xss), 1)

    def test_empty_static_no_bindings(self):
        built = binder.build_bindings({}, "form")
        self.assertEqual(built["bindings"], [])
        self.assertEqual(built["targets"], [])


class TestExpectedStatus(unittest.TestCase):
    def test_unguarded_none(self):
        target, _ = binder.target_for_entry(DEMO_STATIC["entry_points"][0])
        self.assertIsNone(binder._expected_status(target))

    def test_guarded_unauthenticated_403(self):
        entry = {"type": "ajax-nopriv", "name": "x", "callback": "cb",
                 "file": "f.php", "line": 1, "role": "unauthenticated",
                 "gates": {"has_cap_check": True,
                           "capabilities": ["edit_posts"]}}
        target, _ = binder.target_for_entry(entry)
        self.assertEqual(binder._expected_status(target), 403)

    def test_guarded_subscriber_cap_read_none(self):
        entry = {"type": "ajax-auth", "name": "x", "callback": "cb",
                 "file": "f.php", "line": 1, "role": "subscriber",
                 "gates": {"has_cap_check": True,
                           "capabilities": ["read"]}}
        target, _ = binder.target_for_entry(entry)
        self.assertIsNone(binder._expected_status(target))

    def test_guarded_subscriber_cap_manage_options_403(self):
        entry = {"type": "ajax-auth", "name": "x", "callback": "cb",
                 "file": "f.php", "line": 1, "role": "subscriber",
                 "capability": "manage_options",
                 "gates": {"has_cap_check": True,
                           "capabilities": ["manage_options"]}}
        target, _ = binder.target_for_entry(entry)
        self.assertEqual(binder._expected_status(target), 403)


class TestBuildProbe(unittest.TestCase):
    def _binding(self):
        return {"id": "b0", "target_id": "ajax-nopriv:demo_search",
                "target_kind": "ajax-nopriv", "method": "POST",
                "path": "/wp-admin/admin-ajax.php",
                "fixed_params": {"action": "demo_search"},
                "role": "unauthenticated", "param": "q",
                "param_source": "sink", "bug_class": "xss",
                "guarded": False, "expected": None, "executable": True}

    def test_plain_payload_into_binding_param(self):
        tactic = {"id": "xss-00-00001", "bug_class": "xss",
                  "base_template": "<script>alert('{value}')</script>",
                  "payload": "<script>alert('WP-AUDIT-CANARY-XSS')</script>",
                  "mutations": []}
        probe = binder.build_probe(self._binding(), tactic)
        self.assertEqual(probe["params"]["q"],
                         "<script>alert('WP-AUDIT-CANARY-XSS')</script>")
        self.assertEqual(probe["params"]["action"], "demo_search")
        self.assertEqual(probe["method"], "POST")
        self.assertEqual(probe["vulnerable_marker"],
                         "WP-AUDIT-CANARY-XSS")
        self.assertTrue(probe["id"].startswith("binder-b0-xss-00-00001"))

    def test_param_template_routed_to_binding_param(self):
        # Template "{param}={value}" renders as "q=2": the value must
        # land in the binding param (here "s"), not in a stray "q".
        binding = self._binding()
        binding["param"] = "s"
        tactic = {"id": "idor-00-00001", "bug_class": "idor",
                  "base_template": "{param}={value}",
                  "payload": "q=2", "mutations": []}
        probe = binder.build_probe(binding, tactic)
        self.assertEqual(probe["params"]["s"], "2")
        self.assertNotIn("q", probe["params"])

    def test_param_template_extra_assignments_kept(self):
        tactic = {"id": "csrf-00-00001", "bug_class": "csrf",
                  "base_template": "action=delete&{param}={value}",
                  "payload": "action=delete&q=1", "mutations": []}
        probe = binder.build_probe(self._binding(), tactic)
        self.assertEqual(probe["params"]["action"], "delete")
        self.assertEqual(probe["params"]["q"], "1")

    def test_mutated_param_name_renamed(self):
        # Param-name mutation "Q=..." still routes to the binding param.
        tactic = {"id": "idor-00-00002", "bug_class": "idor",
                  "base_template": "{param}={value}",
                  "payload": "Q=2", "mutations": ["case_flip"]}
        probe = binder.build_probe(self._binding(), tactic)
        self.assertEqual(probe["params"]["q"], "2")
        self.assertNotIn("Q", probe["params"])

    def test_open_redirect_expected_200(self):
        tactic = {"id": "open-redirect-00-00001",
                  "bug_class": "open-redirect",
                  "base_template": "https://{value}",
                  "payload": "https://example.com", "mutations": []}
        probe = binder.build_probe(self._binding(), tactic)
        self.assertEqual(probe["expected"], 200)

    def test_guarded_expected_carried(self):
        binding = self._binding()
        binding["guarded"] = True
        binding["expected"] = 403
        tactic = {"id": "xss-00-00001", "bug_class": "xss",
                  "base_template": "<script>alert('{value}')</script>",
                  "payload": "<script>alert(1)</script>", "mutations": []}
        probe = binder.build_probe(binding, tactic)
        self.assertEqual(probe["expected"], 403)


class TestMarkers(unittest.TestCase):
    def test_canary_verbatim(self):
        tactic = {"bug_class": "xss",
                  "payload": "<svg onload=alert('WP-AUDIT-CANARY-XSS')>"}
        self.assertEqual(binder.marker_for_tactic(tactic),
                         "WP-AUDIT-CANARY-XSS")

    def test_mutated_canary_no_marker(self):
        # Lowercase canary does not match the marker regex — it
        # cannot confirm anything, so no marker is claimed.
        tactic = {"bug_class": "xss",
                  "payload": "<svg onload=alert('wp-audit-canary-xss')>"}
        self.assertIsNone(binder.marker_for_tactic(tactic))

    def test_lfi_root_marker(self):
        tactic = {"bug_class": "lfi",
                  "payload": "../../../../etc/passwd"}
        self.assertEqual(binder.marker_for_tactic(tactic), "root:")

    def test_sqli_no_marker(self):
        tactic = {"bug_class": "sqli", "payload": "' OR '1'='1"}
        self.assertIsNone(binder.marker_for_tactic(tactic))


class TestControlPair(unittest.TestCase):
    def _binding(self, guarded=False):
        return {"id": "b0", "target_id": "ajax-nopriv:demo_search",
                "method": "POST", "path": "/wp-admin/admin-ajax.php",
                "fixed_params": {"action": "demo_search"},
                "role": "unauthenticated", "param": "q",
                "guarded": guarded}

    def test_guarded_negative_is_unauth_403(self):
        tactic = {"bug_class": "xss",
                  "payload": "<script>alert('WP-AUDIT-CANARY-XSS')</script>",
                  "base_template": "<script>alert('{value}')</script>"}
        positive, negative = binder.build_control_pair(
            self._binding(guarded=True), tactic)
        self.assertEqual(positive, {"role": "admin",
                                    "expected_status": 200})
        self.assertEqual(negative, {"role": "unauthenticated",
                                    "expected_status": 403})

    def test_unguarded_negative_is_benign_baseline(self):
        tactic = {"bug_class": "xss",
                  "payload": "<script>alert('WP-AUDIT-CANARY-XSS')</script>",
                  "base_template": "<script>alert('{value}')</script>"}
        positive, negative = binder.build_control_pair(
            self._binding(guarded=False), tactic)
        self.assertEqual(positive["role"], "admin")
        self.assertEqual(negative["role"], "unauthenticated")
        self.assertEqual(negative["expected_status"], 200)
        self.assertEqual(negative["params"],
                         {"action": "demo_search", "q": "1"})
        self.assertEqual(negative["expected_marker_absent"],
                         "WP-AUDIT-CANARY-XSS")


class TestFamily(unittest.TestCase):
    def test_family_key(self):
        tactic = {"bug_class": "xss",
                  "base_template": "<script>alert('{value}')</script>"}
        self.assertEqual(binder.family_key(tactic),
                         ("xss", "<script>alert('{value}')</script>"))

    def test_family_stream_same_template_only(self):
        template = "<script>alert('{value}')</script>"
        siblings = list(binder.family_stream("xss", template, limit=5))
        self.assertEqual(len(siblings), 5)
        self.assertTrue(all(s["base_template"] == template
                            for s in siblings))
        self.assertTrue(all(s["bug_class"] == "xss" for s in siblings))
        payloads = [s["payload"] for s in siblings]
        self.assertEqual(len(payloads), len(set(payloads)))
        # First sibling is the unmutated base template.
        self.assertEqual(siblings[0]["mutations"], [])


class TestEstimateBinderCounts(unittest.TestCase):
    def test_counts_pure(self):
        counts = binder.estimate_binder_counts(DEMO_STATIC, "form")
        self.assertEqual(counts["targets"], 2)
        self.assertEqual(counts["bindings"], 6)
        self.assertEqual(counts["executable_bindings"], 5)
        self.assertEqual(counts["deferred_bindings"], 1)
        self.assertEqual(counts["unbound_sinks"], 1)
        self.assertEqual(counts["skipped_entries"], 2)
        self.assertEqual(counts["uncovered_sinks"], 1)
        # 5 executable bindings x 20 samples = 100 screen probes.
        self.assertEqual(counts["screen_probes"], 100)
        print("estimate_binder_counts(demo): %s" % (counts,))

    def test_budget_caps_screen_probes(self):
        counts = binder.estimate_binder_counts(DEMO_STATIC, "form",
                                               budget=10)
        self.assertEqual(counts["screen_probes"], 10)

    def test_empty_static_zero(self):
        counts = binder.estimate_binder_counts({}, "form")
        self.assertEqual(counts["bindings"], 0)
        self.assertEqual(counts["screen_probes"], 0)


class TestRunBinderGuards(unittest.TestCase):
    def test_non_localhost_refused_without_any_request(self):
        with self.assertRaises(ValueError):
            binder.run_binder({}, "https://example.com")
        with self.assertRaises(ValueError):
            binder.run_binder({}, "http://192.168.1.1:8080")

    def test_no_bindings_returns_without_any_request(self):
        summary = binder.run_binder({}, "http://127.0.0.1:8080")
        self.assertEqual(summary["status"], "no-bindings")
        self.assertEqual(summary["bindings"], 0)

    def test_zero_budget_skipped_without_any_request(self):
        summary = binder.run_binder(DEMO_STATIC, "http://127.0.0.1:8080",
                                    budget=0)
        self.assertEqual(summary["status"], "skipped")
        self.assertEqual(summary["budget_used"], 0)


class TestRunControlHook(unittest.TestCase):
    """The probes.py _run_control extension, with the HTTP layer
    mocked out — no network, no lab."""

    def _fake_exec(self, body="hello", status=200):
        calls = []

        def fake(lab_url, probe, cookies, context, output_dir,
                 capture_headers=False, auth_override=None):
            calls.append(dict(probe))
            return {"status_code": status, "body": body, "headers": "",
                    "returncode": 0, "stderr": "", "args": [],
                    "raw_request": "curl fake"}
        return calls, fake

    def test_get_params_override_rebuilds_query(self):
        calls, fake = self._fake_exec()
        probe = {"url_template": "{lab}/wp-admin/admin-ajax.php"
                                 "?action=x&q=PAYLOAD",
                 "method": "GET", "data": None}
        control = {"role": "unauthenticated", "expected_status": 200,
                   "params": {"action": "x", "q": "1"}}
        with mock.patch.object(probes, "_execute_request", fake):
            result = probes._run_control("http://127.0.0.1:8080", probe,
                                         control, {}, {}, None)
        self.assertTrue(result["passed"])
        self.assertIn("action=x&q=1", calls[0]["url_template"])

    def test_post_params_override_rebuilds_data(self):
        calls, fake = self._fake_exec()
        probe = {"url_template": "{lab}/wp-admin/admin-ajax.php",
                 "method": "POST", "data": "action=x&q=PAYLOAD"}
        control = {"role": "unauthenticated", "expected_status": 200,
                   "params": {"action": "x", "q": "1"}}
        with mock.patch.object(probes, "_execute_request", fake):
            result = probes._run_control("http://127.0.0.1:8080", probe,
                                         control, {}, {}, None)
        self.assertTrue(result["passed"])
        self.assertEqual(calls[0]["data"], "action=x&q=1")

    def test_marker_absent_fails_when_present(self):
        _calls, fake = self._fake_exec(
            body="page shows WP-AUDIT-CANARY-XSS here")
        probe = {"url_template": "{lab}/x", "method": "GET"}
        control = {"role": "unauthenticated", "expected_status": 200,
                   "params": {"q": "1"},
                   "expected_marker_absent": "WP-AUDIT-CANARY-XSS"}
        with mock.patch.object(probes, "_execute_request", fake):
            result = probes._run_control("http://127.0.0.1:8080", probe,
                                         control, {}, {}, None)
        self.assertFalse(result["passed"])
        self.assertIn("must be absent", result["note"])

    def test_marker_absent_passes_when_absent(self):
        _calls, fake = self._fake_exec(body="plain page")
        probe = {"url_template": "{lab}/x", "method": "GET"}
        control = {"role": "unauthenticated", "expected_status": 200,
                   "params": {"q": "1"},
                   "expected_marker_absent": "WP-AUDIT-CANARY-XSS"}
        with mock.patch.object(probes, "_execute_request", fake):
            result = probes._run_control("http://127.0.0.1:8080", probe,
                                         control, {}, {}, None)
        self.assertTrue(result["passed"])

    def test_marker_present_fails_when_absent(self):
        _calls, fake = self._fake_exec(body="plain page")
        probe = {"url_template": "{lab}/x", "method": "GET"}
        control = {"role": "unauthenticated", "expected_status": 200,
                   "expected_marker_present": "WP-AUDIT-CANARY-XSS"}
        with mock.patch.object(probes, "_execute_request", fake):
            result = probes._run_control("http://127.0.0.1:8080", probe,
                                         control, {}, {}, None)
        self.assertFalse(result["passed"])

    def test_status_mismatch_fails(self):
        _calls, fake = self._fake_exec(status=200)
        probe = {"url_template": "{lab}/x", "method": "GET"}
        control = {"role": "unauthenticated", "expected_status": 403}
        with mock.patch.object(probes, "_execute_request", fake):
            result = probes._run_control("http://127.0.0.1:8080", probe,
                                         control, {}, {}, None)
        self.assertFalse(result["passed"])

    def test_missing_cookie_jar_fails_without_raising(self):
        probe = {"url_template": "{lab}/x", "method": "GET"}
        control = {"role": "subscriber", "expected_status": 200}
        result = probes._run_control("http://127.0.0.1:8080", probe,
                                     control, {}, {}, None)
        self.assertFalse(result["passed"])
        self.assertIn("not available", result["note"])


if __name__ == "__main__":
    unittest.main()
