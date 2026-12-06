"""Unit tests for locale (i18n) wiring.

SAFE tests only: pure string lookups against the STRINGS catalog and a
source scan for missing keys. Nothing here sends a request to any lab,
downloads anything, or runs an audit/probe/exploit.

Run:  python3 -m unittest tests.test_i18n -v   (from repo root)
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import i18n as i18n_mod
from wpaudit import presets as presets_mod

# (key, expected English, expected Indonesian) — a sample spanning the
# wired modules. Full %-spec parity is checked for every entry below.
SAMPLE = [
    ("unknown_preset_quick_full_deep",
     "unknown preset: %s (quick/full/deep)",
     "preset tidak dikenal: %s (quick/full/deep)"),
    ("no_findings",
     "No findings — no results folder created (no results folder = clean).",
     "No findings — tidak ada folder hasil dibuat (tidak ada folder hasil = bersih)."),
    ("wpscan_skipped",
     "WPScan skipped — no API token configured (free tier is 25/day)",
     "WPScan dilewati — tidak ada API token terkonfigurasi (free tier 25/hari)"),
    ("hunt_exhausted",
     "all targets have been audited",
     "semua target sudah diaudit"),
    ("yes", "YES", "YA"),
    ("no", "NO", "TIDAK"),
    ("cannot_build_integrity_manifest",
     "cannot build integrity manifest: %s",
     "tidak bisa membangun integrity manifest: %s"),
    ("checked_file_s",
     "  Checked       : %d file(s)",
     "  Diperiksa     : %d file"),
    ("not_a_valid_zip_file",
     "not a valid zip file: %s",
     "bukan file zip valid: %s"),
    ("unknown_severity_choose_from",
     "unknown severity: %s (choose from %s)",
     "severity tidak dikenal: %s (pilih dari %s)"),
    ("profile_ok",
     "  profile: %s ... OK",
     "  profile: %s ... OK"),
    ("suffix_without_control_pair",
     "; without control pair",
     "; tanpa control pair"),
]

_SPEC_RE = re.compile(r"%(\([^)]+\))?[#0\- +]*\d*(?:\.\d+)?[a-zA-Z%]|%%")
_KEY_RE = re.compile(r"(?:_t|_i18n\.t|[^a-zA-Z0-9_]t)\(\"([^\"]+)\"")


class TestI18nRendering(unittest.TestCase):
    def setUp(self):
        self._prev = i18n_mod.get_lang()

    def tearDown(self):
        i18n_mod.set_lang(self._prev)

    def test_default_language_is_english(self):
        i18n_mod.set_lang("en")
        self.assertEqual(i18n_mod.get_lang(), "en")
        self.assertEqual(i18n_mod.t("yes"), "YES")

    def test_sample_renders_english(self):
        for key, en, _id in SAMPLE:
            with self.subTest(key=key):
                self.assertEqual(i18n_mod.t(key, lang="en"), en)

    def test_sample_renders_indonesian(self):
        for key, _en, id_text in SAMPLE:
            with self.subTest(key=key):
                self.assertEqual(i18n_mod.t(key, lang="id"), id_text)

    def test_set_lang_switches_rendering(self):
        i18n_mod.set_lang("id")
        self.assertEqual(i18n_mod.t("yes"), "YA")
        self.assertEqual(i18n_mod.t("no"), "TIDAK")
        i18n_mod.set_lang("en")
        self.assertEqual(i18n_mod.t("yes"), "YES")

    def test_percent_formatting_survives_lookup(self):
        # t() returns the raw text, so % formatting applies at the call site.
        self.assertEqual(
            i18n_mod.t("unknown_preset_quick_full_deep", lang="en") % "deep",
            "unknown preset: deep (quick/full/deep)")
        self.assertEqual(
            i18n_mod.t("unknown_preset_quick_full_deep", lang="id") % "deep",
            "preset tidak dikenal: deep (quick/full/deep)")

    def test_module_helper_honors_language(self):
        i18n_mod.set_lang("id")
        self.assertEqual(
            presets_mod._t("unknown_preset_quick_full_deep",
                           "unknown preset: %s (quick/full/deep)"),
            "preset tidak dikenal: %s (quick/full/deep)")
        i18n_mod.set_lang("en")
        self.assertEqual(
            presets_mod._t("unknown_preset_quick_full_deep",
                           "unknown preset: %s (quick/full/deep)"),
            "unknown preset: %s (quick/full/deep)")

    def test_module_helper_falls_back_to_english_default(self):
        self.assertEqual(
            presets_mod._t("definitely_not_a_real_key", "fallback text"),
            "fallback text")


class TestI18nCatalog(unittest.TestCase):
    def test_every_entry_has_en_and_id(self):
        for key, value in i18n_mod.STRINGS.items():
            with self.subTest(key=key):
                self.assertIn("en", value)
                self.assertIn("id", value)
                self.assertIsInstance(value["en"], str)
                self.assertIsInstance(value["id"], str)
                self.assertTrue(value["en"], "empty English text")
                self.assertTrue(value["id"], "empty Indonesian text")

    def test_percent_spec_parity_en_vs_id(self):
        for key, value in i18n_mod.STRINGS.items():
            with self.subTest(key=key):
                self.assertEqual(
                    _SPEC_RE.findall(value["en"]),
                    _SPEC_RE.findall(value["id"]),
                    "%%-spec sequence differs between en and id")

    def test_no_duplicate_english_text_under_different_keys(self):
        # Identical English strings must share one key (shared-key rule).
        seen = {}
        for key, value in i18n_mod.STRINGS.items():
            en = value["en"]
            if en in seen:
                self.fail("English text %r under both %s and %s"
                          % (en, seen[en], key))
            seen[en] = key

    def test_all_call_site_keys_exist(self):
        pkg = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "wpaudit")
        missing = []
        for name in sorted(os.listdir(pkg)):
            if not name.endswith(".py"):
                continue
            path = os.path.join(pkg, name)
            src = open(path, encoding="utf-8").read()
            for key in set(_KEY_RE.findall(src)):
                if key not in i18n_mod.STRINGS:
                    missing.append("%s: %s" % (name, key))
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
