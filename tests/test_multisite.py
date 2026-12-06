"""Unit tests for the multisite module (wpaudit/multisite.py).

SAFE tests only: pure functions with dummy data plus CLI wiring
checks (--help output, dry-run plan). Nothing here sends a request
to any lab, downloads anything, or runs a probe. The dry-run path
returns the plan before any lab contact (no login, no curl).

Run:  python3 -m unittest tests.test_multisite -v   (from repo root)
"""

import io
import json
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import multisite
from wpaudit.cli import COMMANDS, _COMMAND_HANDLERS


class TestLoadChecks(unittest.TestCase):
    def test_loads_from_data_file(self):
        checks = multisite.load_checks()
        self.assertEqual(len(checks), 24)

    def test_all_four_categories_present(self):
        checks = multisite.load_checks()
        counts = multisite.count_by_category(checks)
        self.assertEqual(counts["network-admin"], 7)
        self.assertEqual(counts["subsite-isolation"], 7)
        self.assertEqual(counts["cross-subsite"], 7)
        self.assertEqual(counts["tenant-isolation"], 3)

    def test_every_check_has_required_fields(self):
        for check in multisite.load_checks():
            for field in multisite.REQUIRED_FIELDS:
                self.assertIn(field, check, check.get("id"))

    def test_ids_unique_and_prefixed(self):
        ids = [c["id"] for c in multisite.load_checks()]
        self.assertEqual(len(ids), len(set(ids)))
        for check_id in ids:
            self.assertTrue(check_id.startswith("ms-"), check_id)

    def test_checks_by_category_groups(self):
        grouped = multisite.checks_by_category(multisite.load_checks())
        self.assertEqual(set(grouped), set(multisite.CATEGORIES))
        self.assertEqual(len(grouped["network-admin"]), 7)

    def test_missing_file_raises(self):
        with self.assertRaises(ValueError):
            multisite.load_checks("/nonexistent/multisite_checks.json")

    def test_bad_check_raises(self):
        import tempfile
        bad = {"checks": [{"id": "ms-bad", "category": "nope"}]}
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as handle:
            json.dump(bad, handle)
            path = handle.name
        try:
            with self.assertRaises(ValueError):
                multisite.load_checks(path)
        finally:
            os.unlink(path)


class TestBuildProbe(unittest.TestCase):
    def test_probe_keeps_check_fields(self):
        check = multisite.load_checks()[0]
        probe = multisite.build_probe(check)
        self.assertEqual(probe["id"], check["id"])
        self.assertEqual(probe["url_template"], check["url_template"])
        self.assertEqual(probe["expected_status"],
                         check["expected_status"])
        self.assertEqual(probe["vulnerable_marker"],
                         check.get("vulnerable_marker"))
        self.assertEqual(probe["scope"], check.get("scope"))

    def test_build_plan_filters_categories(self):
        checks = multisite.load_checks()
        plan = multisite.build_plan(checks, categories=["cross-subsite"])
        self.assertEqual(len(plan), 7)
        self.assertTrue(all(p["category"] == "cross-subsite"
                            for p in plan))
        full = multisite.build_plan(checks)
        self.assertEqual(len(full), 24)

    def test_default_context_site2(self):
        ctx = multisite.default_context("http://127.0.0.1:8080")
        self.assertEqual(ctx["site2"], "http://127.0.0.1:8080/site2")
        ctx2 = multisite.default_context(
            "http://127.0.0.1:8080/",
            site2="http://site2.127.0.0.1:8080")
        self.assertEqual(ctx2["site2"], "http://site2.127.0.0.1:8080")
        self.assertEqual(ctx2["post_id"], 1)
        self.assertEqual(ctx2["admin_slug"], "admin")


class TestDryRun(unittest.TestCase):
    def test_dry_run_sends_no_request(self):
        # dry-run returns the plan before any lab contact.
        result = multisite.run_multisite(
            "http://127.0.0.1:8080", slug="dummy-slug", dry_run=True)
        self.assertEqual(result["status"], "dry-run")
        self.assertEqual(len(result["plan"]), 24)
        self.assertEqual(result["summary"]["total"], 24)
        for item in result["plan"]:
            self.assertIn(item["category"], multisite.CATEGORIES)
            self.assertTrue(item["url"].startswith("http://127.0.0.1:8080"))

    def test_dry_run_category_filter(self):
        result = multisite.run_multisite(
            "http://127.0.0.1:8080", categories=["network-admin"],
            dry_run=True)
        self.assertEqual(len(result["plan"]), 7)

    def test_dry_run_site2_url(self):
        result = multisite.run_multisite(
            "http://127.0.0.1:8080",
            site2="http://site2.example.test", dry_run=True)
        self.assertEqual(result["site2"], "http://site2.example.test")
        site2_urls = [i["url"] for i in result["plan"]
                      if "{site2}" in i["url"] or "site2" in i["url"]]
        self.assertTrue(site2_urls)


class TestCliWiring(unittest.TestCase):
    def test_multisite_in_commands(self):
        self.assertIn("multisite", COMMANDS)

    def test_multisite_handler_registered(self):
        self.assertIn("multisite", _COMMAND_HANDLERS)
        self.assertTrue(callable(_COMMAND_HANDLERS["multisite"]))

    def test_multisite_help_lists_options(self):
        proc = subprocess.run(
            [sys.executable, "-m", "wpaudit.cli", "multisite", "--help"],
            capture_output=True, text=True, timeout=60,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--site2", proc.stdout)
        self.assertIn("--dry-run", proc.stdout)
        self.assertIn("--categories", proc.stdout)

    def test_main_help_mentions_multisite(self):
        proc = subprocess.run(
            [sys.executable, "-m", "wpaudit.cli", "--help"],
            capture_output=True, text=True, timeout=60,
            cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("multisite", proc.stdout)

    def test_cmd_multisite_dry_run(self):
        parser = multisite.build_multisite_parser()
        args = parser.parse_args(
            ["dummy-slug", "--dry-run", "--lab-url",
             "http://127.0.0.1:8080"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = multisite.cmd_multisite(args)
        self.assertEqual(code, 0)
        self.assertIn("dry-run", buf.getvalue())
        self.assertIn("24 checks planned", buf.getvalue())

    def test_cmd_multisite_unknown_category(self):
        parser = multisite.build_multisite_parser()
        args = parser.parse_args(["--categories", "nope",
                                  "--lab-url", "http://127.0.0.1:8080"])
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = multisite.cmd_multisite(args)
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
