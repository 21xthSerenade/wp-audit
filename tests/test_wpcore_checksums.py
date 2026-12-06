"""Unit tests for WordPress core checksum verification (wpaudit/wpcore.py).

SAFE tests only: pure functions with dummy data in a temporary
directory, plus a mocked checksums transport (a fake fetch function —
never hits wordpress.org). Nothing here sends a request to any lab,
downloads anything, or runs a probe.

Run:  python3 -m unittest tests.test_wpcore_checksums -v   (from repo root)
"""

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import wpcore


def _md5(data):
    return hashlib.md5(data).hexdigest()


class _FakeLab:
    """A tiny fake WordPress tree in a temp dir, with known contents."""

    FILES = {
        "wp-includes/version.php":
            b"<?php\n$wp_version = '6.8.1';\n",
        "wp-includes/functions.php":
            b"<?php\n// core functions\n",
        "wp-admin/admin.php":
            b"<?php\n// admin bootstrap\n",
        "wp-admin/includes/admin.php":
            b"<?php\n// admin includes\n",
        "index.php":
            b"<?php\n// front controller\n",
        "wp-config.php":
            b"<?php\n// site config (not a core file)\n",
    }

    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="wp-audit-wpcore-")
        for rel, content in self.FILES.items():
            path = os.path.join(self.root, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as handle:
                handle.write(content)

    def checksums(self):
        """Official-style checksum mapping for the core files only."""
        core = {rel: content for rel, content in self.FILES.items()
                if rel != "wp-config.php"}
        return {rel: _md5(content) for rel, content in core.items()}

    def fetch_ok(self, url, timeout=20):
        return 200, json.dumps({"checksums": self.checksums()})

    def write(self, rel, content):
        path = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(content)

    def remove(self, rel):
        os.remove(os.path.join(self.root, *rel.split("/")))

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)


class TestVerifyCoreChecksums(unittest.TestCase):
    def setUp(self):
        self.lab = _FakeLab()

    def tearDown(self):
        self.lab.cleanup()

    def test_clean_tree_passes(self):
        result = wpcore.verify_core_checksums(
            self.lab.root, fetch_fn=self.lab.fetch_ok)
        self.assertEqual(result["status"], "clean")
        self.assertEqual(result["version"], "6.8.1")
        self.assertEqual(result["checked"], 5)
        self.assertEqual(result["modified"], [])
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["extra"], [])
        self.assertIsNone(result["error"])

    def test_modified_file_flagged(self):
        self.lab.write("wp-includes/functions.php",
                       b"<?php\n// TAMPERED core file\n")
        result = wpcore.verify_core_checksums(
            self.lab.root, fetch_fn=self.lab.fetch_ok)
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["modified"], ["wp-includes/functions.php"])
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["checked"], 5)

    def test_missing_file_flagged(self):
        self.lab.remove("wp-admin/admin.php")
        result = wpcore.verify_core_checksums(
            self.lab.root, fetch_fn=self.lab.fetch_ok)
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["missing"], ["wp-admin/admin.php"])
        self.assertEqual(result["modified"], [])

    def test_extra_file_in_core_dir_flagged(self):
        self.lab.write("wp-includes/evil.php", b"<?php // not core\n")
        result = wpcore.verify_core_checksums(
            self.lab.root, fetch_fn=self.lab.fetch_ok)
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["extra"], ["wp-includes/evil.php"])

    def test_root_extras_ignored(self):
        # wp-config.php and other site files at the install root are
        # NOT core files — they must not be reported as extra.
        self.lab.write("custom.php", b"<?php // site file\n")
        result = wpcore.verify_core_checksums(
            self.lab.root, fetch_fn=self.lab.fetch_ok)
        self.assertEqual(result["status"], "clean")
        self.assertEqual(result["extra"], [])

    def test_unreachable_endpoint_reported_honestly(self):
        def fetch_down(url, timeout=20):
            return 0, "http_get failed: connection refused"

        result = wpcore.verify_core_checksums(
            self.lab.root, fetch_fn=fetch_down)
        self.assertEqual(result["status"], "unknown")
        self.assertIsNotNone(result["error"])
        self.assertIn("unreachable", result["error"])
        self.assertTrue(result["warnings"])
        # Never claim clean when the checksums could not be fetched.
        self.assertNotEqual(result["status"], "clean")

    def test_http_error_reported_honestly(self):
        def fetch_404(url, timeout=20):
            return 404, "not found"

        result = wpcore.verify_core_checksums(
            self.lab.root, fetch_fn=fetch_404)
        self.assertEqual(result["status"], "unknown")
        self.assertIn("HTTP 404", result["error"])

    def test_bad_json_reported_honestly(self):
        def fetch_garbage(url, timeout=20):
            return 200, "<html>not json</html>"

        result = wpcore.verify_core_checksums(
            self.lab.root, fetch_fn=fetch_garbage)
        self.assertEqual(result["status"], "unknown")
        self.assertIn("non-JSON", result["error"])

    def test_missing_wp_dir_is_skipped(self):
        result = wpcore.verify_core_checksums(
            "/nonexistent/wp-dir", fetch_fn=self.lab.fetch_ok)
        self.assertEqual(result["status"], "skipped")
        self.assertIsNotNone(result["error"])

    def test_unreadable_version_is_unknown(self):
        self.lab.remove("wp-includes/version.php")
        result = wpcore.verify_core_checksums(
            self.lab.root, fetch_fn=self.lab.fetch_ok)
        self.assertEqual(result["status"], "unknown")
        self.assertIn("version", result["error"])

    def test_explicit_version_overrides_version_php(self):
        # version.php is gone, but an explicit version still verifies.
        self.lab.remove("wp-includes/version.php")
        result = wpcore.verify_core_checksums(
            self.lab.root, version="6.8.1", fetch_fn=self.lab.fetch_ok)
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["missing"], ["wp-includes/version.php"])


class TestPreAuditCoreCheck(unittest.TestCase):
    def setUp(self):
        self.lab = _FakeLab()

    def tearDown(self):
        self.lab.cleanup()

    def test_clean_lab(self):
        result = wpcore.pre_audit_core_check(
            "http://127.0.0.1:8080", wp_dir=self.lab.root,
            fetch_fn=self.lab.fetch_ok)
        self.assertTrue(result["ran"])
        self.assertEqual(result["status"], "clean")

    def test_tampered_lab_warns(self):
        self.lab.write("wp-admin/admin.php", b"<?php\n// TAMPERED\n")
        result = wpcore.pre_audit_core_check(
            "http://127.0.0.1:8080", wp_dir=self.lab.root,
            fetch_fn=self.lab.fetch_ok)
        self.assertEqual(result["status"], "mismatch")
        banner = wpcore.format_core_check_banner(result)
        self.assertTrue(any("WARNING" in line for line in banner))
        self.assertTrue(any("wp-admin/admin.php" in line
                            for line in banner))

    def test_no_lab_dir_skips_without_crashing(self):
        result = wpcore.pre_audit_core_check(
            "http://127.0.0.1:8080", wp_dir="/nonexistent/wp-dir",
            fetch_fn=self.lab.fetch_ok)
        self.assertFalse(result["ran"])
        self.assertEqual(result["status"], "skipped")

    def test_banner_clean_has_no_warning(self):
        result = wpcore.pre_audit_core_check(
            "http://127.0.0.1:8080", wp_dir=self.lab.root,
            fetch_fn=self.lab.fetch_ok)
        banner = wpcore.format_core_check_banner(result)
        self.assertFalse(any("WARNING" in line for line in banner))
        self.assertTrue(any("OK" in line for line in banner))

    def test_banner_unknown_says_not_claimed_clean(self):
        def fetch_down(url, timeout=20):
            return 0, "http_get failed: connection refused"

        result = wpcore.pre_audit_core_check(
            "http://127.0.0.1:8080", wp_dir=self.lab.root,
            fetch_fn=fetch_down)
        self.assertEqual(result["status"], "unknown")
        banner = wpcore.format_core_check_banner(result)
        self.assertTrue(any("NOT claimed clean" in line
                            for line in banner))


class TestCmdWpcoreVerify(unittest.TestCase):
    def test_verify_clean_exit_0(self):
        lab = _FakeLab()
        try:
            import argparse
            from contextlib import redirect_stdout
            import io
            args = argparse.Namespace(wp_dir=lab.root,
                                      lab_url="http://127.0.0.1:8080",
                                      locale="en_US", version="6.8.1")
            # The command fetches live by default; inject the fake
            # transport by monkeypatching the module-level http_get.
            original = wpcore.http_get
            wpcore.http_get = lab.fetch_ok
            try:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = wpcore.cmd_wpcore_verify(args)
                self.assertEqual(code, 0)
                self.assertIn("OK", buf.getvalue())
            finally:
                wpcore.http_get = original
        finally:
            lab.cleanup()

    def test_verify_mismatch_exit_1(self):
        lab = _FakeLab()
        try:
            import argparse
            from contextlib import redirect_stdout
            import io
            lab.write("wp-includes/functions.php", b"<?php // TAMPERED\n")
            args = argparse.Namespace(wp_dir=lab.root,
                                      lab_url="http://127.0.0.1:8080",
                                      locale="en_US", version="6.8.1")
            original = wpcore.http_get
            wpcore.http_get = lab.fetch_ok
            try:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = wpcore.cmd_wpcore_verify(args)
                self.assertEqual(code, 1)
                self.assertIn("WARNING", buf.getvalue())
            finally:
                wpcore.http_get = original
        finally:
            lab.cleanup()


if __name__ == "__main__":
    unittest.main()
