"""Tests for the js-vuln-lib -> Stage 3 OSV wiring (wpaudit/stage3.py).

run_stage3() maps js-vuln-lib static findings to their OSV result
via deps.js_vuln_lib_to_osv() and records the mapping in
stage3.json as "js_vuln_lib_osv".

SAFE tests only: the OSV audit is stubbed with dummy data (no
network), no external tools run (tools=[]), the lab URL is
localhost and is never contacted, and all output goes to a temp
dir. Nothing here sends a request, runs an audit/probe/exploit,
or touches the real lab.
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import deps as deps_mod
from wpaudit import stage3 as stage3_mod


def _dummy_deps_result(vulns):
    return {
        "libraries": [{"name": "jquery", "version": "1.12.4",
                       "file": "assets/jquery.min.js",
                       "ecosystem": "npm"}],
        "vulns": vulns,
        "osv_queried": True,
    }


def _js_vuln_lib_finding():
    return {
        "kind": "js-vuln-lib",
        "title": ("Vulnerable JS library shipped: "
                   "jquery 1.12.4 (CVE-2020-11022)"),
        "file": "assets/jquery.min.js", "line": 1,
    }


class TestStage3JsVulnLibMapping(unittest.TestCase):
    def _run_stage3(self, tmp, findings, deps_result):
        orig = deps_mod.audit_js_deps
        deps_mod.audit_js_deps = lambda root_dir, query_osv=True: \
            deps_result
        try:
            static = {"root_dir": tmp, "findings": findings}
            data = stage3_mod.run_stage3(
                "http://127.0.0.1:8080/", tmp, static_summary=static,
                tools=[])
        finally:
            deps_mod.audit_js_deps = orig
        return data

    def test_confirmed_vulnerable_recorded_in_stage3_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = self._run_stage3(
                tmp, [_js_vuln_lib_finding()],
                _dummy_deps_result([{
                    "library": "jquery", "version": "1.12.4",
                    "id": "GHSA-abc", "summary": "XSS",
                    "aliases": ["CVE-2020-11022"],
                    "severity_hint": "medium", "cvss_score": 6.1}]))
            mapping = data.get("js_vuln_lib_osv")
            self.assertEqual(len(mapping), 1)
            self.assertEqual(mapping[0]["osv_status"],
                             "confirmed-vulnerable")
            self.assertEqual(mapping[0]["osv_vulns"], ["GHSA-abc"])
            # The file on disk carries the same mapping.
            with open(os.path.join(tmp, "stage3.json"),
                      encoding="utf-8") as fh:
                on_disk = json.load(fh)
            self.assertEqual(on_disk["js_vuln_lib_osv"], mapping)

    def test_no_js_vuln_lib_finding_means_empty_mapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = self._run_stage3(
                tmp, [{"kind": "sink-dom", "title": "DOM sink"}],
                _dummy_deps_result([]))
            self.assertEqual(data.get("js_vuln_lib_osv"), [])

    def test_osv_clean_recorded_when_no_vulns(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = self._run_stage3(
                tmp, [_js_vuln_lib_finding()],
                _dummy_deps_result([]))
            self.assertEqual(
                data["js_vuln_lib_osv"][0]["osv_status"], "osv-clean")


if __name__ == "__main__":
    unittest.main()
