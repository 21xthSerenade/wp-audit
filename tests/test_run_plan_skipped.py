"""Unit tests for the AMP 2026-12-07 crash + upload-limit fixes.

1. run_plan must NOT die on a CVE auto-probe that carries
   skipped=True and no url_template (out-of-scope CWE / missing
   library template): the 2026-12-07 AMP audit (50 CVE entries)
   crashed Stage 2 with KeyError: 'url_template' on the first such
   probe. Skipped and malformed probes are recorded as skipped and
   the run continues.
2. _execute_request raises a descriptive ValueError (naming the
   probe) instead of a bare KeyError when a probe has no URL.
3. lab-up.sh starts the PHP server with generous -d limits (the AMP
   upload failed with HTTP 500 "exceeds the upload_max_filesize
   directive" under the system php.ini default of 2M), and the
   process patterns still match the new cmdline.

SAFE tests only: a fake run_curl (no network, no lab, no curl) and
source reads. Nothing here sends a request or runs an audit.

Run:  python3 -m unittest tests.test_run_plan_skipped -v   (from repo root)
"""

import json
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import probes as probes_mod

LAB_URL = "http://127.0.0.1:8080"


def _fake_run_curl_factory(status, body):
    """Fake run_curl: write `body` to the -o file, return the status."""
    def fake_run_curl(args, timeout=35):
        out_path = None
        for i, arg in enumerate(args):
            if arg == "-o" and i + 1 < len(args):
                out_path = args[i + 1]
        if out_path:
            with open(out_path, "w", encoding="utf-8") as handle:
                handle.write(body)
        return 0, "%d\n" % status, ""
    return fake_run_curl


class TestRunPlanSkippedProbes(unittest.TestCase):
    def setUp(self):
        self._real_run_curl = probes_mod.run_curl
        probes_mod.run_curl = _fake_run_curl_factory(200, "{}")

    def tearDown(self):
        probes_mod.run_curl = self._real_run_curl

    def test_skipped_and_malformed_probes_do_not_crash_run(self):
        """A skipped CVE probe (no url_template) and a malformed probe
        (no url_template, not skipped) are recorded as skipped; the
        run continues to the normal probe after them."""
        plan = [
            # CVE auto-probe shape: out-of-scope CWE, marked skipped,
            # no url_template at all.
            {"id": "cve-2026-00001-1",
             "title": "[CVE-2026-00001] Open redirect (out of scope)",
             "source": "cve-auto", "cve_id": "CVE-2026-00001",
             "cwe": "CWE-601", "role": "unauthenticated",
             "skipped": True, "scope": "out-of-scope",
             "skip_reason": "CWE-601 open redirect is out of scope"},
            # Malformed: runnable-looking but no URL.
            {"id": "broken-1", "title": "broken probe",
             "role": "unauthenticated", "method": "GET"},
            # Normal probe after both: must still run.
            {"id": "normal-1", "title": "normal probe",
             "url_template": "{lab}/?x=1", "method": "GET",
             "role": "unauthenticated"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            summary = probes_mod.run_plan(
                LAB_URL, plan, [], tmp, slug=None)
            dynamic = os.path.join(tmp, "dynamic.json")
            self.assertTrue(os.path.exists(dynamic))
            with open(dynamic, encoding="utf-8") as handle:
                payload = json.load(handle)
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["skipped"], 2)
        # run_plan returns counts only; the per-probe results live in
        # dynamic.json.
        results = payload.get("probes") or []
        by_id = {r["id"]: r for r in results}
        self.assertEqual(by_id["cve-2026-00001-1"]["verdict"], "skipped")
        self.assertIn("out of scope",
                      by_id["cve-2026-00001-1"].get("note", ""))
        self.assertEqual(by_id["broken-1"]["verdict"], "skipped")
        self.assertIn("no url_template",
                      by_id["broken-1"].get("note", ""))
        self.assertEqual(by_id["normal-1"]["status_code"], 200)
        self.assertNotEqual(by_id["normal-1"]["verdict"], "skipped")

    def test_execute_request_names_the_bad_probe(self):
        """A probe with no URL raises ValueError naming its id --
        not a bare KeyError that hides which probe is malformed."""
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError) as ctx:
                probes_mod._execute_request(
                    LAB_URL, {"id": "bad-1", "method": "GET"},
                    None, {}, tmp)
            self.assertIn("bad-1", str(ctx.exception))


class TestLabUpPhpLimits(unittest.TestCase):
    """lab/lab-up.sh must start PHP with generous upload/memory
    limits, and the process patterns must match the new cmdline."""

    def _script(self):
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(repo, "lab", "lab-up.sh"),
                  encoding="utf-8") as handle:
            return handle.read()

    def test_php_cmd_has_upload_overrides(self):
        script = self._script()
        match = re.search(r'PHP_CMD="\$\{PHP_CMD:-(.+)\}"', script)
        self.assertIsNotNone(match, "PHP_CMD default not found")
        cmd = match.group(1)
        self.assertIn("-d upload_max_filesize=64M", cmd)
        self.assertIn("-d post_max_size=64M", cmd)
        self.assertIn("-d memory_limit=512M", cmd)
        # -d flags must come BEFORE -S (php -d ... -S addr:port).
        self.assertLess(cmd.index("-d upload_max_filesize"),
                        cmd.index("-S "))

    def test_php_pattern_matches_old_and_new_cmdline(self):
        script = self._script()
        match = re.search(
            r'PHP_PATTERN="\$\{PHP_PATTERN:-(.+)\}"', script)
        self.assertIsNotNone(match, "PHP_PATTERN default not found")
        # The pattern holds shell variables (${WP_HOST}/${WP_PORT}):
        # expand them to the runtime defaults before matching.
        raw = match.group(1)
        expanded = raw.replace("${WP_HOST}", "127.0.0.1").replace(
            "${WP_PORT}", "8080")
        pattern = re.compile(expanded)
        self.assertTrue(pattern.search("php -S 127.0.0.1:8080"))
        self.assertTrue(pattern.search(
            "php -d upload_max_filesize=64M -d post_max_size=64M "
            "-d memory_limit=512M -S 127.0.0.1:8080"))


if __name__ == "__main__":
    unittest.main()
