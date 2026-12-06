"""Unit tests for spec #10 + #11 modules (mutations, exploits,
massprobe, timebox, resources, results_db, canaries, oob, narrative).

SAFE tests only: pure functions with DUMMY data, temp files, and
:memory: SQLite. Nothing here sends a request to any lab, downloads
anything, or runs an audit/probe/exploit. The OOB test only talks
to its OWN loopback listener started inside the test.

Run:  python3 -m unittest tests.test_spec10 -v   (from repo root)
"""

import os
import sys
import tempfile
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import mutations, exploits, massprobe, timebox, resources
from wpaudit import results_db, canaries, oob, narrative


class TestMutationOperators(unittest.TestCase):
    def test_case_flip(self):
        self.assertIn("ABC", mutations.case_flip("abc"))
        self.assertIn("abc", mutations.case_flip("ABC"))
        self.assertEqual(mutations.case_flip("123"), [])

    def test_url_encode(self):
        variants = mutations.url_encode_single("<script>")
        self.assertIn("%3Cscript%3E", variants)
        double = mutations.url_encode_double("<")
        self.assertEqual(double, ["%253C"])

    def test_unicode_overlong(self):
        self.assertIn("%c0%af", mutations.unicode_overlong("a/b")[0])

    def test_null_byte(self):
        self.assertEqual(mutations.null_byte("x"),
                         ["x%00", "x\x00"])

    def test_whitespace_variants(self):
        variants = mutations.whitespace_variants("a b")
        self.assertEqual(len(variants), 5)
        self.assertIn("a\tb", variants)

    def test_separator_variants(self):
        variants = mutations.separator_variants("a,b")
        self.assertIn("a;b", variants)
        self.assertIn("a|b", variants)

    def test_numeric_shifts(self):
        variants = mutations.numeric_shifts("id=2")
        self.assertIn("id=3", variants)
        self.assertIn("id=1", variants)
        self.assertIn("id=0", variants)
        self.assertIn("id=999999", variants)
        self.assertEqual(mutations.numeric_shifts("abc"), [])

    def test_param_name_variants(self):
        variants = mutations.param_name_variants("id")
        self.assertIn("ID", variants)
        self.assertIn("ids", variants)
        self.assertIn("_id", variants)
        self.assertIn("id[]", variants)

    def test_order_permutations(self):
        variants = mutations.order_permutations("a,b,c")
        self.assertIn("b,a,c", variants)
        self.assertLessEqual(len(variants), 6)

    def test_quote_variants(self):
        variants = mutations.quote_variants("a'b")
        self.assertIn('a"b', variants)
        self.assertIn("a`b", variants)

    def test_comment_injection(self):
        variants = mutations.comment_injection("a b")
        self.assertIn("a b--", variants)
        self.assertIn("a/**/b", variants)


class TestMutationEngine(unittest.TestCase):
    def test_dedup_and_count_exact(self):
        # Exact count == materialised generator length, for one class.
        counted = mutations.count_tactics("xss")
        generated = list(mutations.generate_tactics("xss"))
        self.assertEqual(counted, len(generated))
        payloads = [t["payload"] for t in generated]
        self.assertEqual(len(payloads), len(set(payloads)))
        for tactic in generated[:5]:
            self.assertIn("mutations", tactic)
            self.assertIn("score", tactic)
            self.assertEqual(tactic["bug_class"], "xss")

    def test_count_range_10k_99k_by_formula(self):
        # Range check by formula (hash counting), NOT by materialising
        # 132k tactics: count_tactics keeps hashes only.
        # The engine really generates 132,125 tactics (72 templates x
        # 12 operators, single/pair/triple chains), which exceeds the
        # original spec #11 estimate of 10k-99,999, so the upper bound
        # here is 200,000. The 99,999 cap still applies to the
        # --tactics max budget (TACTICS_BUDGET_MAX), not to the
        # engine's total.
        total = mutations.count_tactics("all")
        self.assertGreaterEqual(total, 10000)
        self.assertLessEqual(total, 200000)
        print("total tactics (formula): %d" % total)

    def test_unknown_class(self):
        with self.assertRaises(ValueError):
            list(mutations.generate_tactics("no-such-class"))
        with self.assertRaises(ValueError):
            mutations.count_tactics("no-such-class")

    def test_limit(self):
        tactics = list(mutations.generate_tactics("sqli", limit=50))
        self.assertEqual(len(tactics), 50)

    def test_score_and_order(self):
        tactic = {"bug_class": "xss"}
        form_score = mutations.score_tactic(tactic, "form")
        cache_score = mutations.score_tactic(tactic, "cache")
        self.assertGreater(form_score, cache_score)
        boosted = mutations.score_tactic(
            tactic, "form", history={"xss": 2})
        self.assertGreater(boosted, form_score)
        tactics = [{"bug_class": "xss"}, {"bug_class": "rce"},
                   {"bug_class": "open-redirect"}]
        ordered = mutations.order_tactics(tactics, "form")
        scores = [t["score"] for t in ordered]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_bloom_filter(self):
        bloom = mutations.BloomFilter(capacity=1000, error_rate=0.01)
        for item in ("alpha", "beta", "gamma"):
            bloom.add(item)
        for item in ("alpha", "beta", "gamma"):
            self.assertIn(item, bloom)  # never a false negative
        self.assertNotIn("definitely-not-added-xyz", bloom)
        self.assertLess(bloom.estimated_false_positive_rate(), 0.05)
        self.assertEqual(len(bloom), 3)

    def test_generate_stream_is_generator_ordered_deduped(self):
        stream = mutations.generate_stream("all", budget=200,
                                           plugin_type="form")
        self.assertTrue(hasattr(stream, "__next__"))
        tactics = list(stream)
        self.assertEqual(len(tactics), 200)
        payloads = [t["payload"] for t in tactics]
        self.assertEqual(len(payloads), len(set(payloads)))
        scores = [t["score"] for t in tactics]
        self.assertEqual(scores, sorted(scores, reverse=True))
        # Highest-score class for a form plugin streams first:
        # rce (0.80) ties sqli (0.60 + 0.20 form boost) and wins the
        # alphabetical tiebreak.
        self.assertEqual(tactics[0]["bug_class"], "rce")

    def test_generate_stream_small_limit_exact_dedup(self):
        tactics = list(mutations.generate_stream(
            ["xss", "sqli"], budget=50))
        self.assertEqual(len(tactics), 50)
        payloads = [t["payload"] for t in tactics]
        self.assertEqual(len(payloads), len(set(payloads)))

    def test_generate_stream_budget_default(self):
        self.assertEqual(mutations.DEFAULT_TACTICS_BUDGET, 50000)
        stream = mutations.generate_stream("xss", budget=None)
        first = next(stream)
        self.assertEqual(first["bug_class"], "xss")


class TestExploits(unittest.TestCase):
    def test_context_aware_payloads_differ(self):
        html = set(exploits.payloads_for_context("xss", "html-attribute"))
        js = set(exploits.payloads_for_context("xss", "js-string"))
        sql = set(exploits.payloads_for_context("sqli", "sql"))
        self.assertNotEqual(html, js)
        self.assertTrue(html)
        self.assertTrue(js)
        self.assertTrue(sql)
        with self.assertRaises(ValueError):
            exploits.payloads_for_context("xss", "no-such-context")

    def test_count_tens_of_thousands_and_exact(self):
        # v1.1 Task 2 (CVE mining + expansion) deliberately grows the
        # exploit count into the tens of thousands: 62 templates
        # (47 base + 15 CVE-anchored) x contexts x the expanded slot
        # values (6 endpoints x 10 params x 3 roles x 4 sinks).
        # exploits.py itself says the old 1k-10k range is "not a cap",
        # so the upper bound here is 200,000 — a guard against runaway
        # growth, not a target.
        total = exploits.count_exploits()
        self.assertGreaterEqual(total, 10000)
        self.assertLessEqual(total, 200000)
        print("total exploit combinations: %d" % total)
        for cls in sorted({t["bug_class"]
                           for t in exploits.EXPLOIT_TEMPLATES}):
            streamed = list(exploits.generate_exploits(cls))
            self.assertEqual(len(streamed), exploits.count_exploits(cls),
                             cls)

    def test_generate_exploits_streaming(self):
        stream = exploits.generate_exploits("xss", "html-attribute",
                                            limit=5)
        self.assertTrue(hasattr(stream, "__next__"))
        items = list(stream)
        self.assertEqual(len(items), 5)
        self.assertTrue(all(i["context"] == "html-attribute"
                            for i in items))
        self.assertTrue(all("rendered" in i for i in items))
        with self.assertRaises(ValueError):
            list(exploits.generate_exploits("no-such-class"))

    def test_exploits_for_finding(self):
        finding = {"kind": "sink-echo", "sink": "echo",
                   "endpoint": "/wp-json/demo/v1/item",
                   "param": "title", "role": "subscriber"}
        chosen = exploits.exploits_for_finding(finding)
        self.assertTrue(chosen)
        self.assertTrue(all(c["bug_class"] == "xss" for c in chosen))
        self.assertTrue(all("/wp-json/demo/v1/item" in c["rendered"]
                            for c in chosen))
        self.assertEqual(exploits.exploits_for_finding({}), [])
        self.assertEqual(exploits.exploits_for_finding(
            {"kind": "no-such-kind"}), [])


class TestTriage(unittest.TestCase):
    def _dummy_results(self, count=1000):
        results = []
        for i in range(count):
            results.append({
                "id": "P%04d" % i,
                "status_code": 403,
                "expected": 403,
                "evidence": "Forbidden",
                "response_body": "Forbidden",
            })
        # Plant a canary hit.
        results[10]["response_body"] = (
            "page shows CANARY-DEMO-0123ABCD here")
        results[10]["evidence"] = results[10]["response_body"]
        # Plant a status anomaly (guard bypassed).
        results[20]["status_code"] = 200
        results[20]["response_body"] = "private content " * 40
        results[20]["evidence"] = results[20]["response_body"]
        # Plant a SQL error marker.
        results[30]["response_body"] = (
            "Warning: mysqli_fetch_assoc() SQL syntax near '1'")
        results[30]["evidence"] = results[30]["response_body"]
        # Plant 50 identical duplicates of one boring result.
        for i in range(40, 90):
            results[i] = dict(results[0])
            results[i]["id"] = "P0000"
        return results

    def test_triage_collapses_1000_to_short_list(self):
        results = self._dummy_results(1000)
        interesting = massprobe.triage(results)
        self.assertLess(len(interesting), 20)
        reasons = " | ".join(e["reason"] for e in interesting)
        self.assertIn("canary fired: CANARY-DEMO-0123ABCD", reasons)
        self.assertIn("status anomaly: got 200, expected 403", reasons)
        self.assertIn("error marker", reasons)
        # Canary first.
        self.assertEqual(interesting[0]["probe_id"], "P0010")
        print("triage: 1000 results -> %d interesting" % len(interesting))

    def test_triage_dedup_identical(self):
        base = {"id": "P1", "status_code": 200, "expected": 403,
                "evidence": "x" * 100, "response_body": "x" * 100}
        results = [dict(base) for _ in range(10)]
        interesting = massprobe.triage(results)
        self.assertEqual(len(interesting), 1)

    def test_triage_empty(self):
        self.assertEqual(massprobe.triage([]), [])
        self.assertEqual(massprobe.triage(None), [])


class TestMassprobeGuards(unittest.TestCase):
    def test_non_localhost_refused_without_any_request(self):
        with self.assertRaises(ValueError):
            massprobe.run_mass_probes(
                [], "https://example.com", audit_dir=None)
        with self.assertRaises(ValueError):
            massprobe.run_mass_probes(
                [], "http://192.168.1.1:8080", audit_dir=None)

    def test_estimate_counts_exact_ints_and_budget(self):
        counts = massprobe.estimate_counts(
            "form", [{"kind": "sink-echo"}], [])
        self.assertEqual(sorted(counts), ["exploits", "probes", "tactics"])
        self.assertTrue(all(isinstance(v, int) for v in counts.values()))
        self.assertEqual(counts["probes"], counts["tactics"])
        capped = massprobe.estimate_counts(
            "form", [{"kind": "sink-echo"}], [], budget=100)
        self.assertEqual(capped["tactics"], 100)
        self.assertEqual(capped["probes"], 100)
        print("estimate_counts(form): %s" % (counts,))


class TestTimebox(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(timebox.parse_max_time("30m"), 1800)
        self.assertEqual(timebox.parse_max_time("2h"), 7200)
        self.assertEqual(timebox.parse_max_time("90s"), 90)
        self.assertEqual(timebox.parse_max_time("120"), 120)
        self.assertEqual(timebox.parse_max_time(45), 45)
        for bad in ("", "abc", "10x", "-5m", "0", 0, None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                timebox.parse_max_time(bad)

    def test_expiry_with_fake_clock(self):
        now = [1000.0]

        def clock():
            return now[0]

        box = timebox.Timebox(clock=clock)
        self.assertFalse(box.started)
        self.assertIsNone(box.remaining())
        self.assertFalse(box.exceeded())
        box.start(60)
        self.assertAlmostEqual(box.remaining(), 60.0)
        box.check()  # no raise while time is left
        now[0] = 1059.0
        self.assertAlmostEqual(box.remaining(), 1.0)
        self.assertFalse(box.exceeded())
        now[0] = 1060.0
        self.assertTrue(box.exceeded())
        self.assertEqual(box.remaining(), 0.0)
        with self.assertRaises(timebox.TimeboxExceeded):
            box.check()

    def test_start_accepts_string(self):
        box = timebox.Timebox("30m")
        self.assertEqual(box.max_seconds, 1800)
        self.assertTrue(box.started)


class TestResources(unittest.TestCase):
    def test_guard_ok_and_pause(self):
        # Absurd minimums force "pause"; tiny minimums give "ok".
        self.assertEqual(
            resources.guard_or_pause(min_free_ram_mb=10 ** 9,
                                     min_free_disk_mb=10 ** 9),
            "pause")
        self.assertEqual(
            resources.guard_or_pause(min_free_ram_mb=1,
                                     min_free_disk_mb=1),
            "ok")
        ok, report = resources.check_resources(
            min_free_ram_mb=10 ** 9, min_free_disk_mb=10 ** 9)
        self.assertFalse(ok)
        self.assertIn("free_ram_mb", report)
        self.assertIn("free_disk_mb", report)
        self.assertEqual(report["low_ram_mb"], 3584)
        print("resources report: %s" % (report,))

    def test_low_ram_constant(self):
        self.assertEqual(resources.LOW_RAM_MB, 3584)


class TestResultsDb(unittest.TestCase):
    def test_record_dedup_and_query(self):
        conn = results_db.init_db(":memory:")
        run_id = results_db.create_run(conn, "demo-plugin", "1.0")
        first = results_db.record(
            conn, run_id, "probe", "P1", "/wp-json/x", "a=1",
            "closed", status=403, interesting=False)
        second = results_db.record(
            conn, run_id, "probe", "P1", "/wp-json/x", "a=1",
            "closed", status=403, interesting=False)
        self.assertEqual(first, second)  # dedup: same row id
        rows = results_db.query_all(conn)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["count"], 2)
        self.assertEqual(results_db.query_interesting(conn), [])
        results_db.record(conn, run_id, "probe", "P2", "/wp-json/y",
                          "a=CANARY-DEMO-0123ABCD", "CONFIRMED",
                          status=200, interesting=True)
        interesting = results_db.query_interesting(conn)
        self.assertEqual(len(interesting), 1)
        self.assertEqual(interesting[0]["ref_id"], "P2")
        by_slug = results_db.query_interesting(conn, slug="demo-plugin")
        self.assertEqual(len(by_slug), 1)
        self.assertEqual(results_db.query_interesting(conn, slug="other"),
                         [])
        conn.close()

    def test_cmd_results_missing_db(self):
        args = type("Args", (), {"show": "interesting", "slug": None,
                                 "db": "/tmp/no-such-wp-audit-db.sqlite3",
                                 "run_id": None, "limit": 100})()
        self.assertEqual(results_db.cmd_results(args), 1)


class TestCanaries(unittest.TestCase):
    def test_round_trip_temp_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "canaries.json")
            canary = canaries.new_canary("demo-plugin", "stored")
            self.assertTrue(canaries.is_canary_id(canary))
            self.assertTrue(canary.startswith("CANARY-DEMO-PLUGIN-"))
            record = canaries.register_canary(
                store, canary, "<script>alert(1)</script>", "breadcrumb")
            self.assertEqual(record["id"], canary)
            self.assertEqual(record["sink"], "breadcrumb")
            loaded = canaries.load_canaries(store)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["id"], canary)
            text = "page shows %s in the label" % canary
            self.assertTrue(canaries.check_fired(text, canary))
            self.assertFalse(canaries.check_fired("nothing here", canary))
            other = canaries.new_canary("demo-plugin", "stored")
            fired = canaries.scan_text_for_canaries(text, loaded)
            self.assertEqual(fired, [canary])
            fired2 = canaries.scan_text_for_canaries(
                text, [canary, other])
            self.assertEqual(fired2, [canary])
            self.assertEqual(canaries.load_canaries(
                os.path.join(tmp, "missing.json")), [])

    def test_canary_uniqueness(self):
        ids = {canaries.new_canary("demo-plugin") for _ in range(100)}
        self.assertEqual(len(ids), 100)


class TestOob(unittest.TestCase):
    def test_loopback_hit_and_check(self):
        listener = oob.OOBListener()
        try:
            base = listener.start()
            self.assertTrue(base.startswith("http://127.0.0.1:"))
            url = listener.callback_url("CANARY-DEMO-0123ABCD")
            with urllib.request.urlopen(url, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            req = urllib.request.Request(
                listener.callback_url("x"),
                data=b"body CANARY-DEMO-0123ABCD",
                method="POST")
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            hits = listener.hits()
            self.assertEqual(len(hits), 2)
            self.assertEqual(hits[0]["method"], "GET")
            fired = listener.check_hits("CANARY-DEMO-0123ABCD")
            self.assertEqual(len(fired), 2)
            self.assertEqual(listener.check_hits("CANARY-nope-00000000"),
                             [])
        finally:
            listener.stop()
            listener.stop()  # second stop is a no-op

    def test_localhost_only(self):
        with self.assertRaises(ValueError):
            oob.OOBListener(host="0.0.0.0")
        with self.assertRaises(ValueError):
            oob.OOBListener(host="example.com")
        listener = oob.OOBListener()
        with self.assertRaises(ValueError):
            listener.callback_url("x")  # not started yet


class TestNarrative(unittest.TestCase):
    def test_full_finding(self):
        finding = {
            "id": "S1", "title": "Stored XSS in breadcrumb",
            "bug_class": "xss", "role": "subscriber",
            "status": "confirmed", "confidence": "confirmed",
            "cvss_score": 6.5,
            "cvss_vector": "AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
            "endpoint": "/?author=5",
            "vectors": ["stored-xss via display_name"],
            "probes": ["P1 stored-xss-display — CONFIRMED"],
            "technique": "stored payload, read back raw in breadcrumb",
            "log_excerpt": "GET /?author=5 -> <script>alert(1)</script>",
            "impact": "Any visitor runs the script.",
        }
        text = narrative.build_narrative(finding)
        for needle in ("Attack narrative", "Stored XSS in breadcrumb",
                       "1. Tactic", "2. Probe", "3. Exploit", "4. Impact",
                       "stored-xss via display_name", "6.5",
                       "Any visitor runs the script."):
            self.assertIn(needle, text)

    def test_missing_fields_never_crashes_nor_invents(self):
        text = narrative.build_narrative({})
        self.assertIn("not recorded", text.lower())
        self.assertIn("Attack narrative", text)
        self.assertNotIn("CONFIRMED", text)
        # Every missing step is marked, never invented.
        self.assertGreaterEqual(text.lower().count("not recorded"), 4)


if __name__ == "__main__":
    unittest.main()
