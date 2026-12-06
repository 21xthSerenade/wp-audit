"""Unit tests for the slug-mismatch warning on unzip (v1.1).

Covers: slug_mismatch_info on dummy ZIPs (matching folder -> no
warning; folder vs requested slug mismatch; folder vs header name
with no shared word -> warning; descriptive header names that share
a word with the folder -> no warning; theme zips; zips without a
top-level folder), the loud banner (names both sides), and the
confirmation behavior (YES continues, anything else / EOF on stdin
aborts with ValueError, i.e. a non-interactive run refuses to audit
the wrong code).

SAFE tests only: dummy ZIPs built in a temp dir, builtins.input
monkeypatched (no real prompt is ever shown), no network, no lab,
no execution of plugin code.

Run:  python3 -m unittest tests.test_slug_mismatch -v   (from repo root)
"""

import argparse
import io
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import cli as cli_mod
from wpaudit import zipinput as zip_mod


# Folder "dummy-test", Plugin Name "Dummy Test Plugin": the header
# slug ("dummy-test-plugin") shares words with the folder, so this
# is NOT a mismatch — the usual real-world shape (descriptive name,
# short folder).
PLUGIN_PHP = b"""<?php
/*
Plugin Name: Dummy Test Plugin
Version: 1.2.3
Description: Dummy plugin for unit tests.
*/
function dummy_test_init() { return true; }
"""

# Folder "hello-dolly", Plugin Name "Contact Form 7": no shared word
# at all — the folder and the code inside are two different plugins.
OTHER_PLUGIN_PHP = b"""<?php
/*
Plugin Name: Contact Form 7
Version: 5.9.0
Description: A completely different plugin in the wrong folder.
*/
function wpcf7_init() { return true; }
"""

THEME_CSS = b"""/*
Theme Name: Dummy Test Theme
Version: 0.9
Description: Dummy theme for unit tests.
*/
"""

OTHER_THEME_CSS = b"""/*
Theme Name: Twenty Twenty-Five
Version: 1.0
Description: A completely different theme in the wrong folder.
*/
"""


def _make_zip(path, members):
    """Write a zip at path; members is {zip_path: bytes}."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)


class TestSlugMismatchInfo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-mismatch-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _zip(self, name, members):
        path = os.path.join(self.tmp, name)
        _make_zip(path, members)
        return path

    def test_matching_folder_no_warning(self):
        path = self._zip("dummy-test.zip", {
            "dummy-test/dummy-test.php": PLUGIN_PHP,
        })
        info = zip_mod.slug_mismatch_info(path, requested_slug="dummy-test")
        self.assertFalse(info["mismatch"])
        self.assertEqual(info["reasons"], [])
        self.assertEqual(info["folder"], "dummy-test")
        self.assertEqual(info["derived_slug"], "dummy-test")

    def test_matching_folder_zip_mode_no_requested_slug(self):
        # Zip/URL mode: no requested slug, folder vs header name only.
        path = self._zip("dummy-test.zip", {
            "dummy-test/dummy-test.php": PLUGIN_PHP,
        })
        info = zip_mod.slug_mismatch_info(path)
        self.assertFalse(info["mismatch"])
        self.assertIsNone(info["requested"])

    def test_folder_vs_requested_slug_mismatch(self):
        # Asked for contact-form-7, the zip holds hello-dolly.
        path = self._zip("hello-dolly.zip", {
            "hello-dolly/hello-dolly.php": OTHER_PLUGIN_PHP,
        })
        info = zip_mod.slug_mismatch_info(
            path, requested_slug="contact-form-7")
        self.assertTrue(info["mismatch"])
        self.assertEqual(info["folder"], "hello-dolly")
        self.assertEqual(info["requested"], "contact-form-7")
        joined = " ".join(info["reasons"])
        self.assertIn("hello-dolly", joined)
        self.assertIn("contact-form-7", joined)

    def test_folder_vs_header_name_mismatch(self):
        # No requested slug (zip mode): folder hello-dolly, header
        # "Contact Form 7" — no shared word, so it still warns.
        path = self._zip("hello-dolly.zip", {
            "hello-dolly/hello-dolly.php": OTHER_PLUGIN_PHP,
        })
        info = zip_mod.slug_mismatch_info(path)
        self.assertTrue(info["mismatch"])
        joined = " ".join(info["reasons"])
        self.assertIn("hello-dolly", joined)
        self.assertIn("Contact Form 7", joined)

    def test_descriptive_header_name_shares_word_no_warning(self):
        # Folder "akismet", header "Akismet Anti-Spam": shares the
        # word "akismet" — a short folder for a descriptive name is
        # normal, not a mismatch.
        header = PLUGIN_PHP.replace(
            b"Dummy Test Plugin", b"Akismet Anti-Spam")
        path = self._zip("akismet.zip", {"akismet/akismet.php": header})
        info = zip_mod.slug_mismatch_info(path, requested_slug="akismet")
        self.assertFalse(info["mismatch"])

    def test_theme_mismatch(self):
        path = self._zip("some-theme.zip", {
            "some-theme/style.css": OTHER_THEME_CSS,
        })
        info = zip_mod.slug_mismatch_info(
            path, requested_slug="dummy-theme")
        self.assertTrue(info["mismatch"])
        self.assertEqual(info["kind"], "theme")
        self.assertIn("some-theme", " ".join(info["reasons"]))

    def test_theme_matching(self):
        path = self._zip("dummy-theme.zip", {
            "dummy-theme/style.css": THEME_CSS,
        })
        info = zip_mod.slug_mismatch_info(
            path, requested_slug="dummy-theme")
        self.assertFalse(info["mismatch"])

    def test_no_top_level_folder_uses_derived_slug(self):
        # Files at the zip root: the derived slug comes from the main
        # file name, and that is what is compared.
        path = self._zip("lonely.zip", {
            "lonely.php": PLUGIN_PHP.replace(
                b"Dummy Test Plugin", b"Lonely Plugin"),
        })
        info = zip_mod.slug_mismatch_info(path, requested_slug="lonely")
        self.assertFalse(info["mismatch"])
        self.assertIsNone(info["folder"])
        self.assertEqual(info["derived_slug"], "lonely")
        info2 = zip_mod.slug_mismatch_info(
            path, requested_slug="something-else")
        self.assertTrue(info2["mismatch"])

    def test_invalid_zip_raises_like_inspect_zip(self):
        path = os.path.join(self.tmp, "fake.zip")
        with open(path, "wb") as fh:
            fh.write(b"<html>not a zip</html>")
        with self.assertRaises(ValueError):
            zip_mod.slug_mismatch_info(path, requested_slug="x")


class TestMismatchBanner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-mismatch-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_banner_names_both_sides(self):
        path = os.path.join(self.tmp, "hello-dolly.zip")
        _make_zip(path, {
            "hello-dolly/hello-dolly.php": OTHER_PLUGIN_PHP,
        })
        info = zip_mod.slug_mismatch_info(
            path, requested_slug="contact-form-7")
        self.assertTrue(info["mismatch"])
        banner = "\n".join(zip_mod.format_slug_mismatch_banner(info))
        # Loud warning: both names must appear, plus the header name.
        self.assertIn("SLUG MISMATCH", banner)
        self.assertIn("contact-form-7", banner)
        self.assertIn("hello-dolly", banner)
        self.assertIn("Contact Form 7", banner)
        self.assertIn("YES", banner)


class TestMismatchConfirmation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-mismatch-")
        self.zip_path = os.path.join(self.tmp, "hello-dolly.zip")
        _make_zip(self.zip_path, {
            "hello-dolly/hello-dolly.php": OTHER_PLUGIN_PHP,
        })

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_matching_zip_needs_no_prompt(self):
        ok_path = os.path.join(self.tmp, "dummy-test.zip")
        _make_zip(ok_path, {"dummy-test/dummy-test.php": PLUGIN_PHP})
        # input must never be called for a matching zip.
        with mock.patch("builtins.input",
                        side_effect=AssertionError("must not prompt")):
            info = cli_mod._check_slug_mismatch(
                ok_path, requested_slug="dummy-test")
        self.assertFalse(info["mismatch"])

    def test_yes_continues(self):
        with mock.patch("builtins.input", return_value="YES"):
            info = cli_mod._check_slug_mismatch(
                self.zip_path, requested_slug="contact-form-7")
        self.assertTrue(info["mismatch"])  # warned, then confirmed

    def test_lowercase_y_continues(self):
        with mock.patch("builtins.input", return_value="y"):
            info = cli_mod._check_slug_mismatch(
                self.zip_path, requested_slug="contact-form-7")
        self.assertTrue(info["mismatch"])

    def test_no_aborts(self):
        with mock.patch("builtins.input", return_value="no"):
            with self.assertRaises(ValueError) as ctx:
                cli_mod._check_slug_mismatch(
                    self.zip_path, requested_slug="contact-form-7")
        self.assertIn("Cancelled", str(ctx.exception))
        self.assertIn("slug mismatch", str(ctx.exception))

    def test_empty_answer_aborts(self):
        with mock.patch("builtins.input", return_value=""):
            with self.assertRaises(ValueError) as ctx:
                cli_mod._check_slug_mismatch(
                    self.zip_path, requested_slug="contact-form-7")
        self.assertIn("Cancelled", str(ctx.exception))

    def test_eof_aborts_non_interactive(self):
        # Piped/scripted stdin: input raises EOFError -> abort, so a
        # non-interactive run never audits the wrong code silently.
        with mock.patch("builtins.input", side_effect=EOFError):
            with self.assertRaises(ValueError) as ctx:
                cli_mod._check_slug_mismatch(
                    self.zip_path, requested_slug="contact-form-7")
        self.assertIn("Cancelled", str(ctx.exception))

    def test_keyboard_interrupt_aborts(self):
        with mock.patch("builtins.input", side_effect=KeyboardInterrupt):
            with self.assertRaises(ValueError) as ctx:
                cli_mod._check_slug_mismatch(
                    self.zip_path, requested_slug="contact-form-7")
        self.assertIn("Cancelled", str(ctx.exception))

    def test_resolve_zip_source_aborts_on_mismatch_non_interactive(self):
        # The _resolve_audit_source zip path runs the same check
        # before any audit work starts.
        opts = argparse.Namespace(zip=self.zip_path, url=None,
                                  kind="plugin")
        with mock.patch("builtins.input", side_effect=EOFError):
            with self.assertRaises(ValueError) as ctx:
                cli_mod._resolve_audit_source(None, "plugin", opts)
        self.assertIn("Cancelled", str(ctx.exception))

    def test_resolve_zip_source_confirmed_mismatch_records_flag(self):
        opts = argparse.Namespace(zip=self.zip_path, url=None,
                                  kind="plugin")
        with mock.patch("builtins.input", return_value="YES"):
            src = cli_mod._resolve_audit_source(None, "plugin", opts)
        self.assertEqual(src["mode"], "zip")
        self.assertEqual(src["slug"], "hello-dolly")
        self.assertTrue(src["slug_mismatch_confirmed"])

    def test_resolve_zip_source_matching_records_no_mismatch(self):
        ok_path = os.path.join(self.tmp, "dummy-test.zip")
        _make_zip(ok_path, {"dummy-test/dummy-test.php": PLUGIN_PHP})
        opts = argparse.Namespace(zip=ok_path, url=None, kind="plugin")
        with mock.patch("builtins.input",
                        side_effect=AssertionError("must not prompt")):
            src = cli_mod._resolve_audit_source(None, "plugin", opts)
        self.assertEqual(src["slug"], "dummy-test")
        self.assertFalse(src["slug_mismatch_confirmed"])


if __name__ == "__main__":
    unittest.main()
