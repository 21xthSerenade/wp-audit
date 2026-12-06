"""Tests for the code-injection probe template (coordinator fix, v1.2).

CWE-94/CWE-95 used to map to a missing "code-injection" template, so
every RCE record was skipped with a note and ExploitDB mining yielded
0 RCE probes. The template now exists in the probe library: the payload
echoes an arithmetic canary (482917+118238 = 601155) that only appears
in the response when the value is executed — a literal reflection of
the payload text cannot produce it, so the vulnerable marker cannot
false-positive on reflection.

Pure-function tests with dummy data — no network, no lab, no probing.
"""

import json
import os
import sys
import unittest
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from wpaudit import cve_probe as cve_probe_mod
from wpaudit import derive as derive_mod

REPO_DATA = os.path.join(os.path.dirname(__file__), "..", "data")


def _load_library():
    with open(os.path.join(REPO_DATA, "probe_library.json"),
              encoding="utf-8") as fh:
        return {p["id"]: p for p in json.load(fh)["probes"]}


class TestCodeInjectionTemplate(unittest.TestCase):
    def test_template_exists_with_required_fields(self):
        library = _load_library()
        template = library.get("code-injection")
        self.assertIsNotNone(template, "code-injection template missing")
        self.assertEqual(template["class"], "rce")
        self.assertEqual(template["method"], "GET")
        self.assertEqual(template["role"], "unauthenticated")
        self.assertEqual(template["scope"], "in-scope")
        self.assertEqual(template["vector_id"], "inj-command")
        self.assertIn("url_template", template)
        self.assertIn("control", template)
        self.assertEqual(template["control"]["id"],
                         "code-injection-ctrl")

    def test_canary_cannot_false_positive_on_reflection(self):
        library = _load_library()
        template = library["code-injection"]
        payload = urllib.parse.unquote(
            template["url_template"].split("=", 1)[1])
        # The vulnerable marker must NOT appear in the payload text
        # itself: a literal reflection of the input can never contain
        # it, so only execution produces a hit.
        self.assertNotIn(template["vulnerable_marker"], payload)
        # ...and the marker IS the computed result of the payload.
        self.assertEqual(482917 + 118238,
                         int(template["vulnerable_marker"]))
        # The expected marker IS the literal payload text (safe =
        # reflected literally, not executed).
        self.assertEqual(template["expected_marker"], "482917+118238")

    def test_cwe_94_and_95_not_missing_anymore(self):
        self.assertNotIn("code-injection",
                         cve_probe_mod._MISSING_TEMPLATES)
        self.assertIn("open-redirect",
                      cve_probe_mod._MISSING_TEMPLATES)
        self.assertEqual(cve_probe_mod.CWE_TO_PROBES["CWE-94"],
                         ["code-injection"])
        self.assertEqual(cve_probe_mod.CWE_TO_PROBES["CWE-95"],
                         ["code-injection"])


class TestCwe94MinesProbes(unittest.TestCase):
    def _record(self, cve_id, cwe):
        return {"id": cve_id,
                "description": ("Improper control of code generation "
                                "(%s) in Example Plugin allows an "
                                "unauthenticated attacker to execute "
                                "arbitrary code." % cwe),
                "cwe": cwe}

    def test_mine_cve_probes_builds_code_injection_probe(self):
        library = _load_library()
        probes, skipped = derive_mod.mine_cve_probes(
            [self._record("CVE-2026-00001", "CWE-94"),
             self._record("CVE-2026-00002", "CWE-95")], library)
        self.assertEqual(skipped, 0)
        self.assertEqual(len(probes), 2)
        for probe, cve_id in zip(probes, ("CVE-2026-00001",
                                         "CVE-2026-00002")):
            self.assertEqual(probe["template_id"], "code-injection")
            self.assertEqual(probe["source"], "cve-mined")
            self.assertEqual(probe["cve_id"], cve_id)
            self.assertEqual(probe["id"], "cve-%s-1" % cve_id.lower())

    def test_generate_cve_probes_no_longer_skips_cwe_94(self):
        out = cve_probe_mod.generate_cve_probes(
            [{"id": "CVE-2026-00003",
              "description": "Code injection (CWE-94) in Example Plugin.",
              "cwe": "CWE-94"}])
        self.assertEqual(len(out), 1)
        self.assertFalse(out[0].get("skipped"),
                         "CWE-94 must generate a real probe, not a "
                         "skipped entry: %r" % (out[0],))
        self.assertEqual(out[0]["template_id"], "code-injection")


if __name__ == "__main__":
    unittest.main()
