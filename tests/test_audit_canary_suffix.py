"""Unit tests for the per-audit canary suffix (2026-12-07).

One random suffix per audit run, e.g. AMP-A1B2C3D4: class markers
become WP-AUDIT-CANARY-<CLASS>-<SLUG>-<8 hex>, so a leftover marker
from an earlier audit (e.g. a stored payload still in the lab
database) cannot be misread as a new finding, and two findings in
one audit never share one marker.

Two mutation nuances the tests pin down (both pre-existing engine
behaviour, same in plain mode — the suffix only adds material):
- numeric_shifts can alter the hex digits inside the suffix
  (A1B2C3D4 -> A2B2C3D4), and comment_injection can append "--" to
  the payload, which the greedy canary regex swallows into the
  match. A mutant's marker is therefore not always the exact
  suffixed marker — but it always derives from it: every non-None
  marker starts with the class+slug prefix, and every BASE
  (unmutated) tactic carries the exact suffixed marker. Detection
  stays self-consistent per tactic because build_probe keys the
  marker check on marker_for_tactic of that same tactic.
- case_flip mutants of the canary return None (verbatim-only
  matching, by design) — a flipped canary cannot confirm anything.

SAFE tests only: pure functions with dummy data. Nothing here sends
a request, touches a lab, or runs a probe/exploit.

Run:  python3 -m unittest tests.test_audit_canary_suffix -v   (from repo root)
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import mutations
from wpaudit.binder import (
    _CANARY_RE,
    build_control_pair,
    build_probe,
    canary_in_payload,
    family_stream,
    marker_for_tactic,
    template_only_tactics,
    upload_file_content,
)
from wpaudit.canaries import (
    new_audit_suffix,
    suffix_canaries_in_text,
    with_audit_suffix,
)
from wpaudit.report import build_audit_json

SUFFIX = "AMP-A1B2C3D4"
RCE_MARKER = "WP-AUDIT-CANARY-RCE-" + SUFFIX
PHP_TEMPLATE = "'; echo WP-AUDIT-CANARY-RCE; //"


def _php_tactics(canary_suffix):
    """All rce tactics from the PHP eval templates (base_template
    carries the RCE canary)."""
    return [t for t in mutations.generate_tactics(
        "rce", canary_suffix=canary_suffix)
        if "WP-AUDIT-CANARY-RCE" in t["base_template"]]


class TestNewAuditSuffix(unittest.TestCase):
    def test_format_slug_plus_hex(self):
        suffix = new_audit_suffix("amp")
        self.assertRegex(suffix, r"^AMP-[0-9A-F]{8}$")

    def test_unique_across_calls(self):
        self.assertNotEqual(new_audit_suffix("amp"),
                            new_audit_suffix("amp"))

    def test_slug_sanitised_like_new_canary(self):
        self.assertRegex(new_audit_suffix("my-cool_plugin"),
                         r"^MY-COOL-PLUGIN-[0-9A-F]{8}$")
        self.assertRegex(new_audit_suffix(""),
                         r"^PLUGIN-[0-9A-F]{8}$")
        self.assertRegex(new_audit_suffix(None),
                         r"^PLUGIN-[0-9A-F]{8}$")

    def test_with_audit_suffix(self):
        self.assertEqual(with_audit_suffix("WP-AUDIT-CANARY-RCE", SUFFIX),
                         RCE_MARKER)
        self.assertEqual(with_audit_suffix("WP-AUDIT-CANARY-RCE", None),
                         "WP-AUDIT-CANARY-RCE")
        self.assertEqual(with_audit_suffix("WP-AUDIT-CANARY-RCE", ""),
                         "WP-AUDIT-CANARY-RCE")

    def test_suffix_canaries_in_text(self):
        self.assertEqual(
            suffix_canaries_in_text("a WP-AUDIT-CANARY-RCE b", SUFFIX),
            "a %s b" % RCE_MARKER)
        self.assertEqual(
            suffix_canaries_in_text("WP-AUDIT-CANARY-XSS", SUFFIX),
            "WP-AUDIT-CANARY-XSS-" + SUFFIX)
        # No-op without a suffix; other text (including plain
        # CANARY-* ids) is left alone.
        self.assertEqual(suffix_canaries_in_text("WP-AUDIT-CANARY-RCE",
                                                 None),
                         "WP-AUDIT-CANARY-RCE")
        self.assertEqual(suffix_canaries_in_text("CANARY-AMP-A1B2C3D4",
                                                 SUFFIX),
                         "CANARY-AMP-A1B2C3D4")
        self.assertEqual(suffix_canaries_in_text("plain text", SUFFIX),
                         "plain text")


class TestGenerateTacticsSuffix(unittest.TestCase):
    def test_base_php_tactics_carry_exact_suffixed_marker(self):
        php = _php_tactics(SUFFIX)
        base = [t for t in php if not t["mutations"]]
        self.assertEqual(len(base), 12)  # one per PHP template
        for tactic in base:
            self.assertIn(RCE_MARKER, tactic["payload"])
            self.assertEqual(marker_for_tactic(tactic), RCE_MARKER)

    def test_no_bare_marker_left_in_suffixed_tactics(self):
        # No payload carries the bare marker unsuffixed: a bare
        # WP-AUDIT-CANARY-RCE not followed by "-<slug>-<hex>".
        bare = re.compile(r"WP-AUDIT-CANARY-RCE(?![-][A-Z0-9])")
        for tactic in _php_tactics(SUFFIX):
            self.assertIsNone(bare.search(tactic["payload"]),
                              tactic["payload"])

    def test_mutant_markers_derive_from_suffixed_marker(self):
        # Every non-None marker starts with the class+slug prefix
        # (numeric_shifts may alter the hex digits, comment_injection
        # may append dashes — see the module docstring).
        for tactic in _php_tactics(SUFFIX):
            marker = marker_for_tactic(tactic)
            if marker is not None:
                self.assertTrue(
                    marker.startswith("WP-AUDIT-CANARY-RCE-AMP-"),
                    marker)

    def test_no_suffix_keeps_fixed_marker(self):
        php = _php_tactics(None)
        base = [t for t in php if not t["mutations"]]
        self.assertEqual(len(base), 12)
        for tactic in base:
            self.assertIn("WP-AUDIT-CANARY-RCE", tactic["payload"])
            self.assertEqual(marker_for_tactic(tactic),
                             "WP-AUDIT-CANARY-RCE")

    def test_base_value_canary_suffixed(self):
        # xss carries its canary in the base value, not the template.
        tactics = list(mutations.generate_tactics(
            "xss", limit=4, canary_suffix=SUFFIX))
        base = [t for t in tactics if not t["mutations"]]
        self.assertTrue(base)
        for tactic in base:
            self.assertIn("WP-AUDIT-CANARY-XSS-" + SUFFIX,
                          tactic["payload"])

    def test_generate_stream_threads_suffix(self):
        # The first base PHP tactic sits at stream position ~6339
        # (the OS-shell templates come first), so the budget must
        # reach past it.
        streamed = list(mutations.generate_stream(
            ["rce"], budget=8000, canary_suffix=SUFFIX))
        base = [t for t in streamed
                if not t["mutations"]
                and "WP-AUDIT-CANARY-RCE" in t["base_template"]]
        self.assertTrue(base)
        for tactic in base:
            self.assertIn(RCE_MARKER, tactic["payload"])


class TestCanaryRegex(unittest.TestCase):
    def test_regex_matches_plain_and_suffixed(self):
        self.assertEqual(
            _CANARY_RE.search("x WP-AUDIT-CANARY-RCE y").group(0),
            "WP-AUDIT-CANARY-RCE")
        self.assertEqual(
            _CANARY_RE.search("x %s y" % RCE_MARKER).group(0),
            RCE_MARKER)

    def test_canary_in_payload_returns_full_suffixed_marker(self):
        self.assertEqual(
            canary_in_payload("'; echo %s; //" % RCE_MARKER),
            RCE_MARKER)
        self.assertEqual(canary_in_payload("'; echo WP-AUDIT-CANARY-RCE; //"),
                         "WP-AUDIT-CANARY-RCE")
        # Verbatim-only: a case-flipped canary is not trusted.
        self.assertIsNone(
            canary_in_payload("'; echo wp-audit-canary-rce; //"))


class TestBinderThreading(unittest.TestCase):
    def _rce_binding(self):
        return {"id": "b1", "target_id": "t1", "param": "q",
                "role": "unauthenticated", "method": "GET", "path": "/x",
                "bug_class": "rce"}

    def test_build_probe_rce_marker_suffixed(self):
        tactic = [t for t in _php_tactics(SUFFIX)
                  if not t["mutations"]][0]
        probe = build_probe(self._rce_binding(), tactic, SUFFIX)
        self.assertEqual(probe["vulnerable_marker"], RCE_MARKER)
        self.assertIn(RCE_MARKER, probe["params"]["q"])

    def test_build_probe_file_upload_marker_and_content(self):
        binding = {"id": "b2", "target_id": "t2", "param": "f",
                   "role": "unauthenticated", "method": "POST",
                   "path": "/up", "bug_class": "file-upload"}
        tactic = {"id": "file-upload-00-00000", "bug_class": "file-upload",
                  "base_template": "{value}.php", "payload": "shell.php",
                  "mutations": []}
        probe = build_probe(binding, tactic, SUFFIX)
        marker = "WP-AUDIT-CANARY-UPLOAD-" + SUFFIX
        self.assertEqual(probe["vulnerable_marker"], marker)
        self.assertIn(marker, probe["multipart"]["files"]["f"][1])
        _, negative = build_control_pair(binding, tactic, SUFFIX)
        self.assertEqual(negative.get("expected_marker_absent"), marker)

    def test_build_probe_without_suffix_keeps_fixed_markers(self):
        probe = build_probe(self._rce_binding(),
                            [t for t in _php_tactics(None)
                             if not t["mutations"]][0])
        self.assertEqual(probe["vulnerable_marker"],
                         "WP-AUDIT-CANARY-RCE")
        self.assertEqual(
            upload_file_content("shell.php", {}, None),
            "<?php echo 'WP-AUDIT-CANARY-UPLOAD'; ?>")

    def test_family_stream_suffix(self):
        siblings = list(family_stream(
            "rce", PHP_TEMPLATE, limit=3, canary_suffix=SUFFIX))
        self.assertTrue(siblings)
        self.assertIn(RCE_MARKER, siblings[0]["payload"])
        self.assertEqual(marker_for_tactic(siblings[0]), RCE_MARKER)

    def test_template_only_tactics_suffix(self):
        csv = list(template_only_tactics("csv-injection", limit=2,
                                         canary_suffix=SUFFIX))
        for tactic in csv:
            self.assertIn("WP-AUDIT-CANARY-CSV-" + SUFFIX,
                          tactic["payload"])
        # unserialize keeps its fixed marker: the templates embed a
        # serialized length prefix (s:19) for the value.
        uns = list(template_only_tactics("unserialize", limit=1,
                                         canary_suffix=SUFFIX))
        self.assertIn('s:19:"WP-AUDIT-CANARY-UNS"',
                      uns[0]["payload"])


class TestCountsUnchanged(unittest.TestCase):
    def test_count_tactics_unchanged_by_suffix(self):
        # count_tactics is suffix-independent: it counts the plain
        # library, and the suffix changes no count pin.
        self.assertEqual(mutations.count_tactics("rce"), 58484)
        self.assertEqual(mutations.count_tactics("all"), 181731)


class TestAuditRecord(unittest.TestCase):
    def test_build_audit_json_records_suffix(self):
        audit = build_audit_json({"canary_suffix": SUFFIX})
        self.assertEqual(audit.get("canary_suffix"), SUFFIX)

    def test_build_audit_json_without_suffix(self):
        audit = build_audit_json({})
        self.assertIsNone(audit.get("canary_suffix"))


if __name__ == "__main__":
    unittest.main()
