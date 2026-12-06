"""Unit tests for the v1.1 P2 real implementations (fuzz, threatmodel,
learn, compare, todo, skillgap, depgraph, pdf_export, guard auto-skip,
wordlist persistence, sync stub).

SAFE tests only: pure functions with DUMMY data, plus a fake
request function for fuzz execution (no network, no lab, no curl).
Nothing here sends a request, downloads anything, or runs an
audit/probe/exploit.

Run:  python3 -m unittest tests.test_p2_real -v   (from repo root)
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import (compare as compare_mod, depgraph as depgraph_mod,
                     fuzz as fuzz_mod, guarddb, learn as learn_mod,
                     pdf_export as pdf_mod, skillgap as skillgap_mod,
                     sync as sync_mod, threatmodel as threat_mod,
                     todo as todo_mod, wordlists as wordlists_mod)
from wpaudit import cli as cli_mod

DEMO_STATIC = {
    "slug": "demo-plugin",
    "entry_points": [
        {"type": "rest", "name": "demo/v1/items",
         "file": "inc/rest.php", "line": 5, "role": "unauthenticated"},
        {"type": "ajax-nopriv", "name": "demo_save",
         "file": "inc/ajax.php", "line": 10, "role": "subscriber"},
        {"type": "ajax-auth", "name": "demo_admin",
         "file": "inc/ajax.php", "line": 20, "role": "admin"},
    ],
    "sinks": [
        {"kind": "sink-sql", "file": "inc/rest.php", "line": 42,
         "snippet": "$wpdb->query($_GET['id'])"},
        {"kind": "sink-echo", "file": "inc/ajax.php", "line": 30,
         "snippet": "echo $_POST['name']"},
    ],
    "findings": [
        {"id": "S1", "kind": "sink-sql", "title": "SQL sink",
         "file": "inc/rest.php", "line": 42,
         "snippet": "$wpdb->query($_GET['id'])",
         "hypothesis": "user input reaches $wpdb->query",
         "guard": "", "missing_condition": "no prepare() call",
         "status": "candidate"},
    ],
}


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


class TestFuzzPlan(unittest.TestCase):
    def test_plan_targets(self):
        plan = fuzz_mod.plan_fuzz(DEMO_STATIC)
        self.assertEqual(plan["version"], "v1.1")
        kinds = [t["kind"] for t in plan["targets"]]
        self.assertIn("rest", kinds)
        self.assertIn("ajax", kinds)
        rest = [t for t in plan["targets"] if t["kind"] == "rest"][0]
        self.assertEqual(rest["route"], "/wp-json/demo/v1/items")
        self.assertIn("sqli", rest["payload_classes"])

    def test_plan_empty_static(self):
        plan = fuzz_mod.plan_fuzz({"entry_points": [], "sinks": []})
        self.assertEqual(plan["targets"], [])
        self.assertTrue(plan["notes"])

    def test_build_requests_pure(self):
        plan = fuzz_mod.plan_fuzz(DEMO_STATIC)
        expanded = fuzz_mod.build_fuzz_requests(plan)
        # Admin-role target is skipped (out of scope for fuzzing).
        self.assertEqual(len(expanded["skipped"]), 1)
        self.assertIn("admin", expanded["skipped"][0]["reason"])
        # First request per target is the baseline (no params).
        baselines = [r for r in expanded["requests"]
                     if r["fuzz_param"] is None]
        self.assertEqual(len(baselines), 2)
        # Payload requests use the first known param.
        payloads = [r for r in expanded["requests"]
                    if r["fuzz_param"] is not None]
        self.assertTrue(payloads)
        self.assertTrue(all(r["path"].startswith(("/wp-json/",
                                                   "/wp-admin/"))
                            for r in expanded["requests"]))

    def test_load_wordlist_builtin_fallback(self):
        tokens = fuzz_mod.load_wordlist("sqli",
                                        wordlist_dir="/nonexistent-dir")
        self.assertIn("1' OR 1=1--", tokens)
        self.assertEqual(fuzz_mod.load_wordlist("no-such-list",
                                                wordlist_dir="/nonexistent-dir"),
                         [])

    def test_load_wordlist_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(os.path.join(tmp, "params.txt"),
                   "# comment\nid\npost_id\nid\n\n")
            self.assertEqual(fuzz_mod.load_wordlist("params",
                                                    wordlist_dir=tmp),
                             ["id", "post_id"])

    def test_run_fuzz_fake_transport(self):
        plan = fuzz_mod.plan_fuzz(DEMO_STATIC)
        seen = []

        def fake_request(lab_url, probe, cookies, context, output_dir):
            seen.append(probe["id"])
            body = "ok baseline"
            if probe.get("fuzz_value") == "1' OR 1=1--":
                body = "You have an error in your SQL syntax near '1'"
            return {"id": probe["id"], "status_code": 200,
                    "response_body": body, "verdict": "inconclusive"}

        fuzz_mod.MAX_REQUESTS_PER_MINUTE = 60000  # no sleeping in tests
        try:
            result = fuzz_mod.run_fuzz(
                "http://127.0.0.1:8080", plan, request_fn=fake_request)
        finally:
            fuzz_mod.MAX_REQUESTS_PER_MINUTE = 60
        self.assertEqual(result["requests_sent"], len(seen))
        reasons = [i["reason"] for i in result["interesting"]]
        self.assertTrue(any("error marker" in r for r in reasons))

    def test_run_fuzz_dry_run_sends_nothing(self):
        plan = fuzz_mod.plan_fuzz(DEMO_STATIC)
        calls = []

        def fake_request(*args):
            calls.append(1)
            return {"status_code": 200, "response_body": ""}

        result = fuzz_mod.run_fuzz("http://127.0.0.1:8080", plan,
                                   dry_run=True, request_fn=fake_request)
        self.assertTrue(result["dry_run"])
        self.assertEqual(calls, [])
        self.assertGreater(result["requests_planned"], 0)

    def test_run_fuzz_rejects_remote_lab(self):
        plan = fuzz_mod.plan_fuzz(DEMO_STATIC)
        with self.assertRaises(ValueError):
            fuzz_mod.run_fuzz("http://example.com", plan, dry_run=True)

    def test_fuzz_kind_wrappers(self):
        plan = fuzz_mod.plan_fuzz(DEMO_STATIC)
        calls = []

        def fake_request(lab_url, probe, cookies, context, output_dir):
            calls.append(probe["id"])
            return {"id": probe["id"], "status_code": 200,
                    "response_body": "ok", "verdict": "inconclusive"}

        fuzz_mod.MAX_REQUESTS_PER_MINUTE = 60000
        try:
            rest = fuzz_mod.fuzz_rest("http://127.0.0.1:8080", plan,
                                      request_fn=fake_request)
            ajax = fuzz_mod.fuzz_ajax("http://127.0.0.1:8080", plan,
                                      request_fn=fake_request)
        finally:
            fuzz_mod.MAX_REQUESTS_PER_MINUTE = 60
        self.assertTrue(all("rest" in r.get("fuzz_target", "")
                            or "items" in r.get("fuzz_target", "")
                            for r in rest["results"]))
        self.assertTrue(all("demo_save" in r.get("fuzz_target", "")
                            for r in ajax["results"]))


class TestThreatModel(unittest.TestCase):
    def test_card_from_static_dict(self):
        card = threat_mod.build_threat_model(DEMO_STATIC)
        self.assertEqual(card["slug"], "demo-plugin")
        self.assertIn("unauthenticated",
                      card["entry_points_by_role"])
        # Low-role REST entry shares a file with a SQL sink.
        self.assertTrue(card["boundary_crossings"])
        self.assertEqual(card["crown_jewels"]["secret_options"], [])
        self.assertGreater(card["attack_surface_score"], 0)
        text = threat_mod.render_threat_model_md(card)
        self.assertIn("Trust boundaries", text)
        self.assertIn("Crown jewels", text)

    def test_card_from_plugin_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(os.path.join(tmp, "demo.php"),
                   "<?php\n"
                   "add_action('wp_ajax_nopriv_demo_save', 'demo_save');\n"
                   "function demo_save() {\n"
                   "  update_option('demo_api_key', $_POST['key']);\n"
                   "  echo $_POST['name'];\n"
                   "}\n")
            card = threat_mod.build_threat_model(tmp)
        self.assertIn("demo_api_key",
                      card["crown_jewels"]["secret_options"])
        self.assertTrue(card["entry_points_by_role"])


class TestLearn(unittest.TestCase):
    def test_explain_known_vector(self):
        explained = learn_mod.explain_vector("so-admin-render")
        self.assertIsNotNone(explained)
        self.assertTrue(explained["what"])
        self.assertTrue(explained["guards"])
        self.assertIn("attack-vector-thinking",
                      explained["learn_next"][-1])

    def test_explain_unknown_vector(self):
        self.assertIsNone(learn_mod.explain_vector("no-such-vector"))

    def test_explain_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(os.path.join(tmp, "matrix.json"),
                   json.dumps({"plugin_type": "other",
                               "priority_vectors": ["so-admin-render"]}))
            _write(os.path.join(tmp, "probe-plan.json"),
                   json.dumps({"plan": [
                       {"id": "sqli-error", "title": "SQLi probe",
                        "class": "sqli", "role": "unauthenticated",
                        "expected_status": 200,
                        "expected_marker": "SAFE",
                        "vulnerable_marker": "SQL syntax"}]}))
            _write(os.path.join(tmp, "static.json"),
                   json.dumps(DEMO_STATIC))
            _write(os.path.join(tmp, "verdict.json"),
                   json.dumps({"decisions": [
                       {"finding_id": "S1", "decision": "PARK",
                        "rationale": "static-only"}]}))
            explained = learn_mod.explain_audit(tmp)
        self.assertEqual(len(explained["vectors_tried"]), 1)
        self.assertEqual(len(explained["probes"]), 1)
        self.assertIn("safe = HTTP 200",
                      explained["probes"][0]["how_to_read"])
        self.assertEqual(len(explained["findings"]), 1)
        self.assertIn("Root:", explained["findings"][0]["chain"][0])
        self.assertEqual(explained["decisions"][0]["decision"], "PARK")

    def test_cmd_learn_no_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                code = learn_mod.cmd_learn(["no-such-slug-xyz"])
            finally:
                os.chdir(cwd)
        self.assertEqual(code, 2)


class TestCompare(unittest.TestCase):
    def test_compare_offline_dummy_audits(self):
        with tempfile.TemporaryDirectory() as tmp:
            for slug in ("alpha-plugin", "beta-plugin"):
                audit = os.path.join(tmp, "%s-1.0.0" % slug)
                _write(os.path.join(audit, "verdict.json"),
                       json.dumps({"decision": "NO-FINDING"}))
                _write(os.path.join(audit, "static.json"),
                       json.dumps({"findings": [], "entry_points": []}))
            result = compare_mod.compare_slugs(
                "alpha-plugin", "beta-plugin", audits_dir=tmp,
                online=False)
        self.assertEqual(result["first"], "tie")
        self.assertIn("Tie", result["recommendation"])
        # Both were audited locally, so neither gets the untried point.
        self.assertEqual(result["slug1"]["coldness"],
                         result["slug2"]["coldness"])

    def test_compare_untried_beats_audited(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit = os.path.join(tmp, "alpha-plugin-1.0.0")
            _write(os.path.join(audit, "verdict.json"),
                   json.dumps({"decision": "NO-FINDING"}))
            _write(os.path.join(audit, "static.json"),
                   json.dumps({"findings": [], "entry_points": []}))
            result = compare_mod.compare_slugs(
                "alpha-plugin", "beta-plugin", audits_dir=tmp,
                online=False)
        self.assertEqual(result["first"], "beta-plugin")
        self.assertIn("beta-plugin", result["recommendation"])


class TestTodo(unittest.TestCase):
    def test_add_list_due_done_drop(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "todo.json")
            item, created = todo_mod.add_item(
                "demo-plugin", "W1", title="weak candidate", cvss=4.3,
                retest_on="2000-01-01", store_path=store)
            self.assertTrue(created)
            item2, created2 = todo_mod.add_item(
                "demo-plugin", "W1", title="weak candidate",
                retest_on="2000-01-02", store_path=store)
            self.assertFalse(created2)  # update, not duplicate
            self.assertEqual(item2["retest_on"], "2000-01-02")
            todo_mod.add_item("demo-plugin", "W2", title="later",
                              retest_on="2999-01-01", store_path=store)
            listed = todo_mod.list_items(store)
            self.assertEqual([i["candidate_id"] for i in listed],
                             ["W1", "W2"])
            due = todo_mod.due_items(store)
            self.assertEqual([i["candidate_id"] for i in due], ["W1"])
            done = todo_mod.mark_done("demo-plugin", "W1",
                                      outcome="dead", store_path=store)
            self.assertEqual(done["status"], "dropped")
            self.assertEqual(todo_mod.list_items(store)[0]["candidate_id"],
                             "W2")
            self.assertIsNone(todo_mod.mark_done(
                "demo-plugin", "W9", store_path=store))
            dropped = todo_mod.drop_item("demo-plugin", "W2",
                                         reason="not worth it",
                                         store_path=store)
            self.assertEqual(dropped["status"], "dropped")
            self.assertEqual(todo_mod.list_items(store), [])

    def test_done_still_weak_requeues(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "todo.json")
            todo_mod.add_item("demo-plugin", "W1", retest_on="2000-01-01",
                              store_path=store)
            new_item = todo_mod.mark_done(
                "demo-plugin", "W1", outcome="still-weak",
                new_retest_on="2999-01-01", store_path=store)
            self.assertEqual(new_item["status"], "open")
            self.assertEqual(new_item["retest_on"], "2999-01-01")
            self.assertEqual(len(todo_mod.list_items(store)), 1)

    def test_collect_from_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit = os.path.join(tmp, "demo-plugin-1.0.0")
            _write(os.path.join(audit, "verdict.json"),
                   json.dumps({"decisions": [
                       {"finding_id": "S1", "decision": "PARK",
                        "rationale": "static-only",
                        "cvss_score": 4.3}]}))
            _write(os.path.join(audit, "static.json"),
                   json.dumps({"slug": "demo-plugin",
                               "findings": [
                                   {"id": "S1", "kind": "sink-sql",
                                    "title": "SQL sink",
                                    "status": "candidate"},
                                   {"id": "S2", "kind": "sink-echo",
                                    "title": "echo sink",
                                    "status": "candidate"}]}))
            store = os.path.join(tmp, "todo.json")
            added, skipped, found = todo_mod.collect_from_audit(
                "demo-plugin", audits_dir=tmp, store_path=store)
            self.assertEqual(found, audit)
            self.assertEqual(sorted(added), ["S1", "S2"])
            added2, skipped2, _ = todo_mod.collect_from_audit(
                "demo-plugin", audits_dir=tmp, store_path=store)
            self.assertEqual(added2, [])
            self.assertEqual(sorted(skipped2), ["S1", "S2"])

    def test_cmd_todo_list_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "todo.json")
            code = todo_mod.cmd_todo(["list", "--store-path", store])
        self.assertEqual(code, 0)


class TestSkillgap(unittest.TestCase):
    def test_missed_vector_recommends_skill(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(os.path.join(tmp, "matrix.json"),
                   json.dumps({"plugin_type": "other",
                               "priority_vectors": [
                                   "so-admin-render",
                                   "inj-sql-injection"]}))
            _write(os.path.join(tmp, "probe-plan.json"),
                   json.dumps({"plan": [
                       {"id": "sqli-error", "class": "sqli",
                        "role": "unauthenticated"}]}))
            _write(os.path.join(tmp, "static.json"),
                   json.dumps({"findings": [], "entry_points": []}))
            _write(os.path.join(tmp, "verdict.json"),
                   json.dumps({"decisions": []}))
            result = skillgap_mod.analyze_skillgap(tmp)
        self.assertTrue(result["usable"])
        missed = [v["id"] for v in result["missed_vectors"]]
        self.assertIn("so-admin-render", missed)
        skills = [r["skill"] for r in result["recommendations"]]
        self.assertIn("attack-vector-thinking", skills)
        self.assertLessEqual(len(result["recommendations"]), 3)
        rec = result["recommendations"][0]
        self.assertTrue(rec["file"].startswith("data/skills/"))
        self.assertTrue(rec["why"])

    def test_no_plan_data_unusable(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = skillgap_mod.analyze_skillgap(tmp)
            self.assertFalse(result["usable"])
            self.assertEqual(skillgap_mod.cmd_skillgap([tmp]), 1)


class TestDepgraph(unittest.TestCase):
    def test_graph_from_readme_and_composer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "demo-plugin")
            _write(os.path.join(root, "readme.txt"),
                   "=== Demo ===\nRequires Plugins: woocommerce, "
                   "contact-form-7\nRequires at least: 6.0\n")
            _write(os.path.join(root, "composer.json"),
                   json.dumps({"require": {
                       "wpackagist-plugin/woocommerce": "*",
                       "guzzlehttp/guzzle": "^7.0"}}))
            _write(os.path.join(root, "composer.lock"),
                   json.dumps({"packages": [
                       {"name": "guzzlehttp/guzzle",
                        "version": "7.5.0"}]}))
            plugins_dir = os.path.join(tmp, "plugins")
            os.makedirs(os.path.join(plugins_dir, "woocommerce"))
            graph = depgraph_mod.build_depgraph(
                root, slug="demo-plugin", plugins_dir=plugins_dir)
        self.assertEqual(graph["slug"], "demo-plugin")
        plugin_ids = [n["id"] for n in graph["nodes"]
                      if n["type"] == "plugin"]
        self.assertIn("woocommerce", plugin_ids)
        self.assertIn("contact-form-7", plugin_ids)
        lib = [n for n in graph["nodes"]
               if n["id"] == "guzzlehttp/guzzle"][0]
        self.assertEqual(lib["version"], "7.5.0")
        self.assertEqual(graph["missing"], ["contact-form-7"])
        self.assertTrue(graph["missing_checked"])
        self.assertEqual(graph["attack_surface_score"], 2.5)
        text = depgraph_mod.render_depgraph_md(graph)
        self.assertIn("contact-form-7", text)

    def test_no_deps(self):
        with tempfile.TemporaryDirectory() as tmp:
            graph = depgraph_mod.build_depgraph(tmp, slug="plain-plugin")
        self.assertEqual(graph["edges"], [])
        self.assertFalse(graph["missing_checked"])
        self.assertEqual(graph["attack_surface_score"], 0)


class TestPdfExport(unittest.TestCase):
    def _check_pdf_valid(self, path):
        with open(path, "rb") as handle:
            data = handle.read()
        self.assertTrue(data.startswith(b"%PDF-1.4"))
        self.assertIn(b"%%EOF", data)
        # startxref must point at the xref table.
        startxref = int(data.rsplit(b"startxref", 1)[1].strip()
                        .split(b"\n")[0])
        self.assertEqual(data[startxref:startxref + 4], b"xref")
        # Every xref offset must point at "<n> 0 obj".
        lines = data[startxref:].split(b"\n")
        self.assertEqual(lines[0], b"xref")
        count = int(lines[1].split()[1])
        for i in range(count):
            entry = lines[2 + i].decode("latin-1")
            if entry.endswith(" f "):
                continue
            offset = int(entry.split()[0])
            self.assertTrue(
                data[offset:].startswith(
                    ("%d 0 obj" % i).encode("latin-1")),
                "xref entry %d points at %d, not an object" % (i, offset))
        return data

    def test_write_pdf_single_page(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out.pdf")
            pdf_mod.write_pdf(path, "Test title", "Hello world\nSecond line")
            data = self._check_pdf_valid(path)
        self.assertIn(b"/Count 1", data)
        self.assertIn(b"Hello world", data)

    def test_write_pdf_multi_page(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out.pdf")
            text = "\n".join(
                ("## Section %d" % i if i % 50 == 0 else "line %d" % i)
                for i in range(200))
            pdf_mod.write_pdf(path, "Long report", text)
            data = self._check_pdf_valid(path)
        self.assertIn(b"/Count 4", data)  # 200 lines + title > 3 pages

    def test_export_report_pdf(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(os.path.join(tmp, "report.md"),
                   "# Audit report\n\nNo findings.\n")
            out, _title = pdf_mod.export_report_pdf(tmp)
            self.assertTrue(os.path.isfile(out))
            self._check_pdf_valid(out)

    def test_export_report_pdf_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                pdf_mod.export_report_pdf(tmp)

    def test_finding_card(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = os.path.join(tmp, "finding")
            _write(os.path.join(folder, "documentation.md"),
                   "# SQL injection in demo\n\nSeverity: High\n"
                   "CVSS: 8.8\nAffected version: 1.0.0\n\n"
                   "## Summary\n\nUser input reaches a query.\n\n"
                   "## Impact\n\nDatabase read.\n\n"
                   "## Suggested fix\n\nUse prepare().\n")
            _write(os.path.join(folder, "poc.md"), "curl .../demo?id=1'")
            out = pdf_mod.build_finding_card(folder)
            with open(out, "r", encoding="utf-8") as handle:
                card = handle.read()
        self.assertIn("SQL injection in demo", card)
        self.assertIn("8.8", card)
        self.assertIn("21xthSerenade", card)
        # Hunt internals must not leak into the vendor card.
        self.assertNotIn("probe plan", card.lower())
        self.assertNotIn("attack-vector matrix", card.lower())


class TestGuardAutoSkip(unittest.TestCase):
    def test_should_skip_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "guards.json")
            guarddb.record_guard(
                "demo-plugin", "H3",
                "current_user_can('manage_options') in the callback",
                "none", vector_id="ajax-missing-cap-check",
                store_path=store)
            skip, reason = guarddb.should_skip_probe(
                "demo-plugin", {"id": "ajax-cap-1", "class": "idor",
                                "vector_id": "ajax-missing-cap-check"},
                store_path=store)
            self.assertTrue(skip)
            self.assertIn("guard recorded", reason)
            skip2, _ = guarddb.should_skip_probe(
                "demo-plugin", {"id": "sqli-error", "class": "sqli"},
                store_path=store)
            self.assertFalse(skip2)
            skip3, _ = guarddb.should_skip_probe(
                "other-plugin", {"id": "x", "vector_id":
                                 "ajax-missing-cap-check"},
                store_path=store)
            self.assertFalse(skip3)

    def test_filter_probes(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "guards.json")
            guarddb.record_guard(
                "demo-plugin", "H1", "guarded", "none",
                vector_id="sqli", store_path=store)
            plan = [{"id": "sqli-error", "class": "sqli"},
                    {"id": "idor-object", "class": "idor"}]
            kept, skipped = guarddb.filter_probes(
                "demo-plugin", plan, store_path=store)
            self.assertEqual([p["id"] for p in kept], ["idor-object"])
            self.assertEqual([p["id"] for p in skipped], ["sqli-error"])
            self.assertEqual(skipped[0]["verdict"], "skipped")
            self.assertIn("skipped_by_guard", skipped[0])
            # Input dicts are not mutated.
            self.assertNotIn("skipped_by_guard", plan[0])


class TestWordlists(unittest.TestCase):
    def test_save_load_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = wordlists_mod.save_target_wordlist(
                "demo-plugin", ["Items", "id", "items", ""],
                base_dir=tmp)
            self.assertEqual(result["count"], 2)
            self.assertEqual(wordlists_mod.load_target_wordlist(
                "demo-plugin", base_dir=tmp), ["id", "items"])
            # Merge grows, never drops old tokens.
            result2 = wordlists_mod.save_target_wordlist(
                "demo-plugin", ["users"], base_dir=tmp)
            self.assertEqual(result2["count"], 3)
            self.assertEqual(wordlists_mod.load_target_wordlist(
                "demo-plugin", base_dir=tmp),
                ["id", "items", "users"])
            # Missing slug is not an error.
            self.assertEqual(wordlists_mod.load_target_wordlist(
                "no-such-plugin", base_dir=tmp), [])

    def test_save_creates_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = wordlists_mod.save_target_wordlist(
                "demo-plugin", ["a", "b"], base_dir=tmp)
            self.assertTrue(os.path.isfile(result["path"]))
            self.assertTrue(result["path"].endswith("demo-plugin.txt"))


class TestSyncStub(unittest.TestCase):
    """v1.2: sync is implemented (file-based export/import, no server).

    The old v1.1 stub assertion (export returns 2) is retired: export
    now writes a real bundle and returns 0.
    """

    def test_sync_export_implemented(self):
        import tarfile

        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "root")
            os.makedirs(os.path.join(base, "hunt"))
            with open(os.path.join(base, "hunt", "state.json"),
                      "w", encoding="utf-8") as fh:
                json.dump({"slugs": {}}, fh)
            cfg = os.path.join(tmp, "config.yaml")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write("language: en\n")
            out = os.path.join(tmp, "bundle.tar.gz")
            code = sync_mod.cmd_sync(
                sync_mod.build_sync_parser().parse_args(
                    ["--base-dir", base, "--config-path", cfg,
                     "export", out]))
            self.assertEqual(code, 0)
            self.assertTrue(os.path.isfile(out))
            with tarfile.open(out, "r:gz") as tf:
                self.assertIn("manifest.json", tf.getnames())

    def test_sync_bare_prints_status(self):
        code = sync_mod.cmd_sync(
            sync_mod.build_sync_parser().parse_args([]))
        self.assertEqual(code, 0)


class TestCliDispatch(unittest.TestCase):
    def test_fuzz_and_threatmodel_dispatched(self):
        handlers = cli_mod._COMMAND_HANDLERS
        self.assertIn("fuzz", handlers)
        self.assertIn("threatmodel", handlers)
        self.assertIn("fuzz", cli_mod.COMMANDS)
        self.assertIn("threatmodel", cli_mod.COMMANDS)

    def test_subcommand_helps(self):
        for build in (fuzz_mod.build_fuzz_parser,
                      threat_mod.build_threatmodel_parser,
                      learn_mod.build_learn_parser,
                      compare_mod.build_compare_parser,
                      todo_mod.build_todo_parser,
                      skillgap_mod.build_skillgap_parser,
                      pdf_mod.build_pdf_parser,
                      depgraph_mod.build_depgraph_parser,
                      sync_mod.build_sync_parser):
            parser = build()
            text = parser.format_help()
            self.assertIn("usage:", text.lower())


if __name__ == "__main__":
    unittest.main()
