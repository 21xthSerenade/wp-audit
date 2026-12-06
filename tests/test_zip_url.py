"""Unit tests for audit from a local ZIP / direct URL (v1.1).

Covers: local zip validation (plugin + theme, with and without a
top-level directory), rejection of bad zips, Google Drive link
conversion, rejection of non-zip downloads, CLI flags
(--zip/--url/positional .zip), and run_static with a local zip
(copy + extract, original file untouched).

SAFE tests only: dummy ZIPs built in a temp dir, the download
transport monkeypatched to write fake content (no network, no live
URL is ever fetched), no lab, no execution of plugin code.

Run:  python3 -m unittest tests.test_zip_url -v   (from repo root)
"""

import argparse
import io
import os
import shutil
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import cli as cli_mod
from wpaudit import static as static_mod
from wpaudit import zipinput as zip_mod


PLUGIN_PHP = b"""<?php
/*
Plugin Name: Dummy Test Plugin
Version: 1.2.3
Description: Dummy plugin for unit tests.
*/
function dummy_test_init() { return true; }
"""

THEME_CSS = b"""/*
Theme Name: Dummy Test Theme
Version: 0.9
Description: Dummy theme for unit tests.
*/
"""

TEXT_ONLY = b"just some text, no headers here\n"


def _make_zip(path, members):
    """Write a zip at path; members is {zip_path: bytes}."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)


class TestInspectZip(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-ziptest-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _zip(self, name, members):
        path = os.path.join(self.tmp, name)
        _make_zip(path, members)
        return path

    def test_plugin_zip_with_top_dir(self):
        path = self._zip("dummy-test.zip", {
            "dummy-test/dummy-test.php": PLUGIN_PHP,
            "dummy-test/includes/helper.php": b"<?php // helper\n",
        })
        info = zip_mod.inspect_zip(path)
        self.assertEqual(info["kind"], "plugin")
        self.assertEqual(info["slug"], "dummy-test")
        self.assertEqual(info["name"], "Dummy Test Plugin")
        self.assertEqual(info["version"], "1.2.3")
        self.assertEqual(info["main_file"], "dummy-test/dummy-test.php")

    def test_plugin_zip_without_top_dir(self):
        path = self._zip("lonely.zip", {
            "lonely.php": PLUGIN_PHP,
            "readme.txt": b"readme\n",
        })
        info = zip_mod.inspect_zip(path)
        self.assertEqual(info["kind"], "plugin")
        # No single top-level directory: slug comes from the main file.
        self.assertEqual(info["slug"], "lonely")

    def test_plugin_zip_without_version(self):
        header = PLUGIN_PHP.replace(b"Version: 1.2.3\n", b"")
        path = self._zip("noversion.zip", {"noversion/noversion.php": header})
        info = zip_mod.inspect_zip(path)
        self.assertEqual(info["kind"], "plugin")
        self.assertIsNone(info["version"])

    def test_theme_zip(self):
        path = self._zip("dummy-theme.zip", {
            "dummy-theme/style.css": THEME_CSS,
            "dummy-theme/index.php": b"<?php // theme\n",
        })
        info = zip_mod.inspect_zip(path)
        self.assertEqual(info["kind"], "theme")
        self.assertEqual(info["slug"], "dummy-theme")
        self.assertEqual(info["name"], "Dummy Test Theme")
        self.assertEqual(info["version"], "0.9")

    def test_not_a_zip_rejected(self):
        path = os.path.join(self.tmp, "fake.zip")
        with open(path, "wb") as fh:
            fh.write(b"<html>not a zip at all</html>")
        with self.assertRaises(ValueError) as ctx:
            zip_mod.inspect_zip(path)
        self.assertIn("not a valid zip", str(ctx.exception))

    def test_empty_zip_rejected(self):
        path = self._zip("empty.zip", {})
        with self.assertRaises(ValueError) as ctx:
            zip_mod.inspect_zip(path)
        self.assertIn("empty", str(ctx.exception))

    def test_zip_without_headers_rejected(self):
        path = self._zip("plain.zip", {
            "notes.txt": TEXT_ONLY,
            "code.php": b"<?php echo 'no header';\n",
        })
        with self.assertRaises(ValueError) as ctx:
            zip_mod.inspect_zip(path)
        self.assertIn("Plugin Name", str(ctx.exception))
        self.assertIn("Theme Name", str(ctx.exception))

    def test_missing_file_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            zip_mod.inspect_zip(os.path.join(self.tmp, "nope.zip"))
        self.assertIn("not found", str(ctx.exception))

    def test_zip_slip_member_skipped(self):
        path = self._zip("slip.zip", {
            "slip/slip.php": PLUGIN_PHP,
            "../evil.php": b"<?php // must not escape\n",
            "/abs-evil.php": b"<?php // must not escape\n",
        })
        out = os.path.join(self.tmp, "extracted")
        root = static_mod.extract_zip(path, out)
        # The malicious members break the single-top-dir strip, so the
        # legit file keeps its directory; what matters is that the
        # escape attempts never leave the root.
        self.assertTrue(os.path.isfile(
            os.path.join(root, "slip", "slip.php")))
        self.assertFalse(os.path.exists(
            os.path.join(self.tmp, "evil.php")))
        self.assertFalse(os.path.exists("/abs-evil.php"))


class TestNormalizeDownloadUrl(unittest.TestCase):
    def test_drive_file_view_link(self):
        url = ("https://drive.google.com/file/d/1AbC2dEfGhIjKlMnOp/"
               "view?usp=sharing")
        self.assertEqual(
            zip_mod.normalize_download_url(url),
            "https://drive.google.com/uc?export=download&id=1AbC2dEfGhIjKlMnOp")

    def test_drive_open_link(self):
        url = "https://drive.google.com/open?id=1AbC2dEfGhIjKlMnOp"
        self.assertEqual(
            zip_mod.normalize_download_url(url),
            "https://drive.google.com/uc?export=download&id=1AbC2dEfGhIjKlMnOp")

    def test_drive_uc_link_gets_export(self):
        url = "https://drive.google.com/uc?id=1AbC2dEfGhIjKlMnOp"
        self.assertEqual(
            zip_mod.normalize_download_url(url),
            "https://drive.google.com/uc?export=download&id=1AbC2dEfGhIjKlMnOp")

    def test_direct_zip_url_unchanged(self):
        url = "https://example.com/builds/my-plugin-1.0-beta.zip"
        self.assertEqual(zip_mod.normalize_download_url(url), url)

    def test_non_http_scheme_rejected(self):
        with self.assertRaises(ValueError):
            zip_mod.normalize_download_url("ftp://example.com/a.zip")

    def test_empty_url_rejected(self):
        with self.assertRaises(ValueError):
            zip_mod.normalize_download_url("   ")

    def test_unrecognized_drive_link_rejected(self):
        with self.assertRaises(ValueError):
            zip_mod.normalize_download_url(
                "https://drive.google.com/drive/folders/1AbC2dEfGhIjKlMnOp")


class TestDownloadUrlZip(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-ziptest-")
        self._real_download = zip_mod.download_binary

    def tearDown(self):
        zip_mod.download_binary = self._real_download
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _fake_download(self, content):
        def _fake(url, path, **kwargs):
            with open(path, "wb") as fh:
                fh.write(content)
            return path
        zip_mod.download_binary = _fake

    def test_non_zip_content_rejected(self):
        # A share page (HTML) instead of the file: the download
        # "succeeds" but the content is not a zip.
        self._fake_download(b"<html><body>Google Drive preview</body></html>")
        dest = os.path.join(self.tmp, "download.zip")
        with self.assertRaises(ValueError) as ctx:
            zip_mod.download_url_zip(
                "https://example.com/not-a-zip.zip", dest)
        self.assertIn("not a valid zip", str(ctx.exception))

    def test_zip_without_headers_rejected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("notes.txt", TEXT_ONLY)
        self._fake_download(buf.getvalue())
        dest = os.path.join(self.tmp, "download.zip")
        with self.assertRaises(ValueError) as ctx:
            zip_mod.download_url_zip(
                "https://example.com/plain.zip", dest)
        self.assertIn("Plugin Name", str(ctx.exception))

    def test_valid_plugin_zip_accepted(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("dummy-test/dummy-test.php", PLUGIN_PHP)
        self._fake_download(buf.getvalue())
        dest = os.path.join(self.tmp, "download.zip")
        info = zip_mod.download_url_zip(
            "https://example.com/dummy-test.zip", dest)
        self.assertEqual(info["kind"], "plugin")
        self.assertEqual(info["slug"], "dummy-test")


class TestResolveAuditSource(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-ziptest-")
        self.zip_path = os.path.join(self.tmp, "dummy-test.zip")
        _make_zip(self.zip_path, {
            "dummy-test/dummy-test.php": PLUGIN_PHP,
        })

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _ns(self, **kwargs):
        opts = argparse.Namespace(zip=None, url=None, kind="plugin")
        for key, value in kwargs.items():
            setattr(opts, key, value)
        return opts

    def test_slug_mode_unchanged(self):
        src = cli_mod._resolve_audit_source(
            "redirection", "plugin", self._ns())
        self.assertEqual(src["mode"], "slug")
        self.assertEqual(src["slug"], "redirection")
        self.assertEqual(src["kind"], "plugin")

    def test_zip_flag(self):
        src = cli_mod._resolve_audit_source(
            None, "plugin", self._ns(zip=self.zip_path))
        self.assertEqual(src["mode"], "zip")
        self.assertEqual(src["slug"], "dummy-test")
        self.assertEqual(src["kind"], "plugin")
        self.assertEqual(src["version"], "1.2.3")

    def test_positional_zip_path(self):
        src = cli_mod._resolve_audit_source(
            self.zip_path, "plugin", self._ns())
        self.assertEqual(src["mode"], "zip")
        self.assertEqual(src["slug"], "dummy-test")

    def test_positional_missing_zip_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            cli_mod._resolve_audit_source(
                os.path.join(self.tmp, "ghost.zip"), "plugin", self._ns())
        self.assertIn("not found", str(ctx.exception))

    def test_zip_and_url_conflict(self):
        with self.assertRaises(ValueError):
            cli_mod._resolve_audit_source(
                None, "plugin",
                self._ns(zip=self.zip_path,
                         url="https://example.com/a.zip"))

    def test_slug_and_zip_conflict(self):
        with self.assertRaises(ValueError):
            cli_mod._resolve_audit_source(
                "redirection", "plugin", self._ns(zip=self.zip_path))

    def test_no_target(self):
        with self.assertRaises(ValueError):
            cli_mod._resolve_audit_source(None, "plugin", self._ns())

    def test_url_mode_normalizes_drive_link(self):
        src = cli_mod._resolve_audit_source(
            None, "plugin",
            self._ns(url="https://drive.google.com/file/d/ABC123/view"))
        self.assertEqual(src["mode"], "url")
        self.assertEqual(
            src["download_url"],
            "https://drive.google.com/uc?export=download&id=ABC123")
        self.assertIsNone(src["slug"])  # unknown until Stage 0 downloads

    def test_url_dry_run_refused(self):
        with self.assertRaises(ValueError) as ctx:
            cli_mod._resolve_audit_source(
                None, "plugin",
                self._ns(url="https://example.com/a.zip"),
                allow_download=False)
        self.assertIn("--dry-run", str(ctx.exception))


class TestCliFlags(unittest.TestCase):
    def test_help_shows_new_flags(self):
        parser = cli_mod.build_parser()
        help_text = parser.format_help()
        self.assertIn("--zip", help_text)
        self.assertIn("--url", help_text)
        self.assertIn(".zip", help_text)

    def test_parse_zip_and_url_flags(self):
        parser = cli_mod.build_parser()
        opts = parser.parse_args(["--zip", "/tmp/a.zip"])
        self.assertEqual(opts.zip, "/tmp/a.zip")
        self.assertIsNone(opts.url)
        opts = parser.parse_args(["--url", "https://example.com/a.zip"])
        self.assertEqual(opts.url, "https://example.com/a.zip")
        self.assertIsNone(opts.zip)


class TestRunStaticLocalZip(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-ziptest-")
        self.zip_path = os.path.join(self.tmp, "dummy-test.zip")
        _make_zip(self.zip_path, {
            "dummy-test/dummy-test.php": PLUGIN_PHP,
            "dummy-test/includes/helper.php": b"<?php // helper\n",
        })
        with open(self.zip_path, "rb") as fh:
            self.zip_bytes = fh.read()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_local_zip_static_flow(self):
        audit_dir = os.path.join(self.tmp, "audit")
        result = static_mod.run_static(
            audit_dir, "dummy-test",
            "https://example.com/dummy-test.zip",
            cve_list=[], local_zip=self.zip_path,
            source_label="local zip")
        self.assertEqual(result["source"], "local zip")
        self.assertTrue(os.path.isfile(
            os.path.join(audit_dir, "static.json")))
        self.assertTrue(os.path.isfile(
            os.path.join(audit_dir, "source", "dummy-test.zip")))
        self.assertTrue(os.path.isfile(
            os.path.join(audit_dir, "source", "dummy-test",
                         "dummy-test.php")))
        # The caller's original file is untouched.
        with open(self.zip_path, "rb") as fh:
            self.assertEqual(fh.read(), self.zip_bytes)


if __name__ == "__main__":
    unittest.main()
