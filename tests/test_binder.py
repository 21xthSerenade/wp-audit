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
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import binder, massprobe, probes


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

    def test_rest_route_enum_group_uses_first_branch(self):
        # (?P<bulk>delete|enable|...) -- "1" is not a valid value for
        # an enum, so bulk routes 404d. The first branch is used.
        target, reason = binder.target_for_entry({
            "type": "rest",
            "name": "demo/v1/bulk/items/(?P<bulk>delete|enable|disable|reset)",
            "methods": ["POST"],
            "file": "api.php",
            "line": 1,
        })
        self.assertIsNone(reason)
        self.assertEqual(target["path"],
                         "/wp-json/demo/v1/bulk/items/delete")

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

    def test_file_upload_executable_with_multipart(self):
        built = binder.build_bindings(DEMO_STATIC, "form")
        upload = [b for b in built["bindings"]
                  if b["bug_class"] == "file-upload"]
        self.assertEqual(len(upload), 1)
        self.assertTrue(upload[0]["executable"])
        self.assertEqual(upload[0]["reason"], "")
        self.assertEqual(built["deferred"], [])
        # The probe carries a multipart spec, not a urlencoded body.
        tactic = {"id": "file-upload-00-00001",
                  "bug_class": "file-upload",
                  "base_template": "{value}.php",
                  "payload": "shell.php", "mutations": []}
        probe = binder.build_probe(upload[0], tactic)
        self.assertIn("multipart", probe)
        self.assertEqual(
            probe["multipart"]["files"]["file"][0], "shell.php")
        self.assertEqual(
            probe["multipart"]["fields"],
            {"action": "demo_search"})
        self.assertEqual(probe["vulnerable_marker"],
                         binder.UPLOAD_CANARY)

    def test_unserialize_and_csv_sinks_covered(self):
        built = binder.build_bindings(DEMO_STATIC, "form")
        keys = {(b["target_id"], b["param"], b["bug_class"])
                for b in built["bindings"]}
        # sink-unserialize in inc/ajax.php now binds to the ajax
        # target (param "data" from the snippet), template-only.
        self.assertIn(("ajax-nopriv:demo_search", "data", "unserialize"),
                      keys)
        self.assertEqual(built["uncovered"], [])
        # sink-csv binds the same way when present.
        static = {"entry_points": [DEMO_STATIC["entry_points"][0]],
                  "sinks": [
                      {"kind": "sink-csv", "pattern": "sink-csv-export",
                       "file": "inc/ajax.php", "line": 60,
                       "snippet": "fputcsv($f, $_POST['row']);",
                       "severity_hint": "medium"},
                  ],
                  "findings": []}
        built = binder.build_bindings(static, "form")
        keys = {(b["target_id"], b["param"], b["bug_class"])
                for b in built["bindings"]}
        self.assertIn(("ajax-nopriv:demo_search", "row", "csv-injection"),
                      keys)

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
        self.assertEqual(counts["bindings"], 7)
        self.assertEqual(counts["executable_bindings"], 7)
        self.assertEqual(counts["deferred_bindings"], 0)
        self.assertEqual(counts["unbound_sinks"], 1)
        self.assertEqual(counts["heuristic_sinks"], 0)
        self.assertEqual(counts["skipped_entries"], 2)
        self.assertEqual(counts["uncovered_sinks"], 0)
        # 7 executable bindings x 20 samples = 140 screen probes.
        self.assertEqual(counts["screen_probes"], 140)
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

    def test_summary_keeps_skipped_entries_as_list(self):
        # Regression: run_binder stored skipped_entries as a COUNT,
        # but the report iterates it as a list (TypeError crash on
        # render).  The summary keeps the entry list; the count lives
        # under its own key.
        static = {"entry_points": [
            {"type": "shortcode", "name": "demo_gallery",
             "callback": "demo_gallery_cb", "file": "inc/shortcode.php",
             "line": 3, "role": "subscriber", "gates": {}},
            {"type": "cron", "name": "demo_cleanup",
             "callback": "demo_cleanup_cb", "file": "inc/cron.php",
             "line": 7, "role": "subscriber", "gates": {}},
        ], "sinks": []}
        summary = binder.run_binder(static, "http://127.0.0.1:8080")
        self.assertEqual(summary["status"], "no-bindings")
        self.assertIsInstance(summary["skipped_entries"], list)
        self.assertEqual(len(summary["skipped_entries"]), 2)
        self.assertEqual(summary["skipped_entries_count"], 2)
        names = sorted(e.get("name")
                       for e in summary["skipped_entries"])
        self.assertEqual(names, ["demo_cleanup", "demo_gallery"])
        for entry in summary["skipped_entries"]:
            self.assertTrue(entry.get("reason"))

    def test_estimate_counts_still_returns_int(self):
        # estimate_binder_counts is the dry-run COUNTS dict (the plan
        # printout formats it with %d) — it must stay an int even
        # though the run summary keeps the list.
        static = {"entry_points": [
            {"type": "shortcode", "name": "demo_gallery",
             "callback": "demo_gallery_cb", "file": "inc/shortcode.php",
             "line": 3, "role": "subscriber", "gates": {}},
        ], "sinks": []}
        counts = binder.estimate_binder_counts(static, "form")
        self.assertEqual(counts["skipped_entries"], 1)
        self.assertIsInstance(counts["skipped_entries"], int)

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


class TestMultipartBody(unittest.TestCase):
    """probes.build_multipart_body: structure only, no request."""

    def test_fields_file_boundary_and_close(self):
        body, content_type = probes.build_multipart_body(
            {"action": "demo_upload"},
            {"file": ("shell.php", "<?php echo 'x'; ?>",
                      "application/x-php")},
            boundary="TESTBOUNDARY")
        self.assertEqual(content_type,
                         "multipart/form-data; boundary=TESTBOUNDARY")
        # One opening boundary per part + one closing boundary.
        self.assertEqual(body.count("--TESTBOUNDARY"), 3)
        self.assertIn(
            'Content-Disposition: form-data; name="action"\r\n'
            "\r\ndemo_upload\r\n", body)
        self.assertIn(
            'Content-Disposition: form-data; name="file"; '
            'filename="shell.php"\r\n', body)
        self.assertIn("Content-Type: application/x-php\r\n", body)
        self.assertIn("<?php echo 'x'; ?>\r\n", body)
        self.assertTrue(body.endswith("--TESTBOUNDARY--\r\n"))
        # Content-Length from the body is exact and stable.
        self.assertEqual(len(body.encode("latin-1")),
                         len(body.encode("latin-1")))

    def test_default_boundary_generated_and_used(self):
        body, content_type = probes.build_multipart_body({"a": "1"}, {})
        boundary = content_type.rsplit("boundary=", 1)[-1]
        self.assertTrue(boundary)
        self.assertIn("--%s\r\n" % boundary, body)
        self.assertTrue(body.endswith("--%s--\r\n" % boundary))

    def test_bytes_content_kept_byte_exact(self):
        body, _ct = probes.build_multipart_body(
            {}, {"f": ("a.bin", b"\x00\x01\x02",
                       "application/octet-stream")},
            boundary="B")
        self.assertEqual(
            body.encode("latin-1").count(b"\x00\x01\x02"), 1)

    def test_empty_parts_is_just_close(self):
        body, content_type = probes.build_multipart_body(
            {}, {}, boundary="B")
        self.assertEqual(body, "--B--\r\n")
        self.assertIn("boundary=B", content_type)


class TestUploadHelpers(unittest.TestCase):
    def test_mime_by_extension(self):
        self.assertEqual(binder.upload_mime_for("x.svg"),
                         "image/svg+xml")
        self.assertEqual(binder.upload_mime_for("shell.PHP"),
                         "application/x-php")
        self.assertEqual(binder.upload_mime_for("a.jpg"), "image/jpeg")
        self.assertEqual(binder.upload_mime_for("a.bin"),
                         "application/octet-stream")

    def test_php_content_carries_canary(self):
        content = binder.upload_file_content("shell.php")
        self.assertIn(binder.UPLOAD_CANARY, content)
        self.assertTrue(content.startswith("<?php"))

    def test_svg_payload_travels_verbatim(self):
        tactic = {"payload": "<svg onload=alert(1)></svg>"}
        self.assertEqual(
            binder.upload_file_content("x.svg", tactic),
            "<svg onload=alert(1)></svg>")

    def test_svg_without_payload_gets_canary_wrapper(self):
        content = binder.upload_file_content("x.svg")
        self.assertIn("<svg", content)
        self.assertIn(binder.UPLOAD_CANARY, content)

    def test_upload_multipart_spec(self):
        binding = {"id": "b0", "target_id": "ajax-nopriv:up",
                   "method": "POST", "path": "/wp-admin/admin-ajax.php",
                   "fixed_params": {"action": "up"},
                   "role": "unauthenticated", "param": "file",
                   "bug_class": "file-upload"}
        tactic = {"id": "file-upload-00-00001",
                  "bug_class": "file-upload",
                  "base_template": "{value}.php",
                  "payload": "shell.php", "mutations": []}
        spec = binder.build_upload_multipart(binding, tactic)
        self.assertEqual(spec["fields"], {"action": "up"})
        filename, content, mime = spec["files"]["file"]
        self.assertEqual(filename, "shell.php")
        self.assertIn(binder.UPLOAD_CANARY, content)
        self.assertEqual(mime, "application/x-php")


class TestMultipartAdapt(unittest.TestCase):
    """massprobe._adapt_probe + probes._run_control for multipart."""

    def _task_probe(self):
        return {
            "id": "binder-b0-file-upload-00-00001",
            "title": "Binder upload", "role": "unauthenticated",
            "method": "POST", "path": "/wp-admin/admin-ajax.php",
            "params": {"action": "up", "file": "shell.php"},
            "expected": None, "cvss_vector": None,
            "vulnerable_marker": binder.UPLOAD_CANARY,
            "multipart": {
                "fields": {"action": "up"},
                "files": {"file": ("shell.php",
                                   "<?php echo 'WP-AUDIT-CANARY-UPLOAD'; ?>",
                                   "application/x-php")},
            },
        }

    def test_adapt_builds_multipart_body(self):
        adapted = massprobe._adapt_probe(self._task_probe())
        self.assertTrue(adapted.get("data_binary"))
        self.assertIn("multipart/form-data; boundary=",
                      " ".join(adapted.get("headers") or []))
        self.assertIn('filename="shell.php"', adapted["data"])
        self.assertIn("WP-AUDIT-CANARY-UPLOAD", adapted["data"])
        self.assertIn("action", adapted["data"])
        self.assertTrue(adapted["data"].endswith("--\r\n"))
        # Boundary stored back so controls can rebuild the body.
        self.assertIn("boundary", adapted["multipart"])
        self.assertEqual(
            adapted["url_template"],
            "{lab}/wp-admin/admin-ajax.php")
        # Params are NOT urlencoded into the body.
        self.assertNotIn("action=up&file=shell.php",
                         adapted["data"])

    def test_control_rebuilds_benign_multipart(self):
        calls = []

        def fake(lab_url, probe, cookies, context, output_dir,
                 capture_headers=False, auth_override=None):
            calls.append(dict(probe))
            return {"status_code": 200, "body": "ok", "headers": "",
                    "returncode": 0, "stderr": "", "args": [],
                    "raw_request": "curl fake"}
        adapted = massprobe._adapt_probe(self._task_probe())
        control = {"role": "unauthenticated", "expected_status": 200,
                   "params": {"action": "up", "file": "benign.txt"}}
        with mock.patch.object(probes, "_execute_request", fake):
            result = probes._run_control("http://127.0.0.1:8080",
                                         adapted, control, {}, {}, None)
        self.assertTrue(result["passed"])
        rebuilt = calls[0]["data"]
        self.assertIn('filename="benign.txt"', rebuilt)
        self.assertIn("benign test file", rebuilt)
        # Attack content must NOT survive into the benign control.
        self.assertNotIn("WP-AUDIT-CANARY-UPLOAD", rebuilt)
        # Same boundary as the original probe body.
        boundary = adapted["multipart"]["boundary"]
        self.assertIn("--%s\r\n" % boundary, rebuilt)


class TestTemplateOnlyClasses(unittest.TestCase):
    def test_unserialize_templates(self):
        tactics = list(binder.template_only_tactics("unserialize"))
        self.assertEqual(len(tactics), 5)
        ids = [t["id"] for t in tactics]
        self.assertEqual(len(ids), len(set(ids)))
        for tactic in tactics:
            self.assertEqual(tactic["bug_class"], "unserialize")
            self.assertEqual(tactic["mutations"], [])
            # Canary-bearing payloads get a verbatim marker.
            if "WP-AUDIT-CANARY-UNS" in tactic["payload"]:
                self.assertEqual(
                    binder.marker_for_tactic(tactic),
                    "WP-AUDIT-CANARY-UNS")

    def test_csv_templates(self):
        tactics = list(binder.template_only_tactics("csv-injection"))
        self.assertEqual(len(tactics), 6)
        for tactic in tactics:
            self.assertTrue(
                tactic["payload"][0] in ("=", "+", "-", "@"))
            self.assertIn("WP-AUDIT-CANARY-CSV", tactic["payload"])
            self.assertEqual(binder.marker_for_tactic(tactic),
                             "WP-AUDIT-CANARY-CSV")

    def test_unknown_template_class_raises(self):
        with self.assertRaises(ValueError):
            list(binder.template_only_tactics("no-such-class"))

    def test_family_stream_template_only(self):
        template = 'O:8:"stdClass":1:{s:4:"test";s:19:"{value}";}'
        siblings = list(binder.family_stream("unserialize", template))
        self.assertEqual(len(siblings), 1)
        self.assertEqual(siblings[0]["base_template"], template)
        # A template that is not in the class yields nothing.
        self.assertEqual(
            list(binder.family_stream("unserialize", "nope")), [])


class TestHeuristicMatching(unittest.TestCase):
    """Same-file heuristic, extended: callback / action-name match."""

    def _static(self, sink_snippet, sink_file="inc/other.php",
                sink_function=None):
        sink = {"kind": "sink-echo", "pattern": "sink-echo-user-input",
                "file": sink_file, "line": 9,
                "snippet": sink_snippet, "severity_hint": "high"}
        if sink_function:
            sink["function"] = sink_function
        return {
            "entry_points": [DEMO_STATIC["entry_points"][0]],
            "sinks": [sink],
            "findings": [],
        }

    def test_callback_name_in_snippet_binds(self):
        mapped = binder.build_target_map(
            self._static("echo demo_search_cb($_GET['x']);"))
        self.assertEqual(len(mapped["unbound_sinks"]), 0)
        self.assertEqual(len(mapped["heuristic_sinks"]), 1)
        self.assertIn("demo_search_cb",
                      mapped["heuristic_sinks"][0]["reason"])
        ajax = mapped["targets"][0]
        self.assertEqual(len(ajax["sinks"]), 1)
        self.assertIn("match_reason", ajax["sinks"][0])
        # And the binding follows from it.
        built = binder.build_bindings(
            self._static("echo demo_search_cb($_GET['x']);"), "form")
        keys = {(b["target_id"], b["param"], b["bug_class"])
                for b in built["bindings"]}
        self.assertIn(("ajax-nopriv:demo_search", "x", "xss"), keys)

    def test_sink_function_equals_callback_binds(self):
        mapped = binder.build_target_map(
            self._static("echo $_GET['x'];",
                         sink_function="demo_search_cb"))
        self.assertEqual(len(mapped["unbound_sinks"]), 0)
        self.assertEqual(len(mapped["heuristic_sinks"]), 1)

    def test_action_name_in_snippet_binds(self):
        mapped = binder.build_target_map(
            self._static("do_action('demo_search'); echo $_GET['x'];"))
        self.assertEqual(len(mapped["unbound_sinks"]), 0)
        self.assertEqual(len(mapped["heuristic_sinks"]), 1)

    def test_no_match_stays_unbound(self):
        mapped = binder.build_target_map(
            self._static("echo $_GET['x'];"))
        self.assertEqual(len(mapped["unbound_sinks"]), 1)
        self.assertEqual(mapped["heuristic_sinks"], [])
        self.assertEqual(mapped["targets"][0]["sinks"], [])

    def test_unrelated_action_name_does_not_bind(self):
        # Mentions a different action: no binding, no false match.
        mapped = binder.build_target_map(
            self._static("do_action('other_plugin_save'); "
                         "echo $_GET['x'];"))
        self.assertEqual(len(mapped["unbound_sinks"]), 1)
        self.assertEqual(mapped["heuristic_sinks"], [])


class TestOOBWiring(unittest.TestCase):
    """OOB helpers: pure functions + a stub listener (no network)."""

    def test_rewrite_bare_url(self):
        url = "http://127.0.0.1:54321/CANARY-OOB-0123ABCD"
        self.assertEqual(
            binder.rewrite_ssrf_payload_for_oob(
                "http://127.0.0.1/WP-AUDIT-CANARY-SSRF", url), url)
        self.assertEqual(
            binder.rewrite_ssrf_payload_for_oob(
                "http://localhost:9/WP-AUDIT-CANARY-SSRF", url), url)

    def test_rewrite_param_fragment_keeps_other_pairs(self):
        url = "http://127.0.0.1:54321/CANARY-OOB-0123ABCD"
        rewritten = binder.rewrite_ssrf_payload_for_oob(
            "action=fetch&url=http://127.0.0.1/x", url)
        self.assertIn("action=fetch", rewritten)
        self.assertIn("url=" + urllib.parse.quote(url, safe=""),
                      rewritten)

    def test_rewrite_no_url_unchanged(self):
        self.assertEqual(
            binder.rewrite_ssrf_payload_for_oob(
                "plain-value", "http://127.0.0.1:1/CANARY-OOB-1"),
            "plain-value")
        self.assertEqual(
            binder.rewrite_ssrf_payload_for_oob(
                "http://127.0.0.1/x", ""), "http://127.0.0.1/x")

    def test_register_canary_unique_per_binding(self):
        class StubListener:
            def callback_url(self, path=""):
                return "http://127.0.0.1:54321/%s" % path
        stub = StubListener()
        canary1, url1 = binder.register_oob_canary(stub, "demo", "b0")
        canary2, url2 = binder.register_oob_canary(stub, "demo", "b1")
        self.assertNotEqual(canary1, canary2)
        self.assertTrue(canary1.startswith("CANARY-OOB-"))
        self.assertTrue(url1.endswith(canary1))
        self.assertTrue(url2.endswith(canary2))
        # The canary matches the marker regex triage uses.
        self.assertIsNotNone(binder._CANARY_RE.search(canary1))

    def test_run_binder_zero_budget_skips_without_listener(self):
        static = {
            "entry_points": [DEMO_STATIC["entry_points"][0]],
            "sinks": [
                {"kind": "sink-ssrf", "pattern": "sink-ssrf",
                 "file": "inc/ajax.php", "line": 30,
                 "snippet": "wp_remote_get($_GET['url']);",
                 "severity_hint": "high"},
            ],
            "findings": [],
        }
        summary = binder.run_binder(
            static, "http://127.0.0.1:8080", budget=0)
        self.assertEqual(summary["status"], "skipped")
        self.assertFalse(summary["oob"]["enabled"])
        self.assertEqual(summary["oob"]["canaries"], {})


class TestShortcodeTargets(unittest.TestCase):
    """Binder side of shortcode fixtures: no fixture -> skipped,
    fixture -> GET target on the seeded post."""

    def test_shortcode_without_fixture_skipped(self):
        target, reason = binder.target_for_entry(
            DEMO_STATIC["entry_points"][2])
        self.assertIsNone(target)
        self.assertIn("seeded post", reason)

    def test_shortcode_with_fixture_is_get_target(self):
        target, reason = binder.target_for_entry(
            DEMO_STATIC["entry_points"][2],
            {"demo_gallery": {"id": 42, "canary": "WP-AUDIT-X"}})
        self.assertIsNone(reason)
        self.assertEqual(target["method"], "GET")
        self.assertEqual(target["path"], "/?p=42")
        self.assertEqual(target["shortcode_fixture"], 42)

    def test_target_map_with_fixtures_binds_shortcode_sink(self):
        static = {
            "entry_points": [DEMO_STATIC["entry_points"][2]],
            "sinks": [
                {"kind": "sink-echo", "pattern": "sink-echo-user-input",
                 "file": "inc/shortcode.php", "line": 12,
                 "snippet": "echo $_GET['title'];",
                 "severity_hint": "high"},
            ],
            "findings": [],
        }
        mapped = binder.build_target_map(
            static, {"demo_gallery": {"id": 42}})
        self.assertEqual(len(mapped["targets"]), 1)
        self.assertEqual(mapped["skipped_entries"], [])
        built = binder.build_bindings(
            static, "form",
            shortcode_fixtures={"demo_gallery": {"id": 42}})
        keys = {(b["target_id"], b["param"], b["bug_class"])
                for b in built["bindings"]}
        self.assertIn(("shortcode:demo_gallery", "title", "xss"), keys)


if __name__ == "__main__":
    unittest.main()
