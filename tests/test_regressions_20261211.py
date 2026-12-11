"""Regression tests for the 2026-12-11 bug batch.

1. Factory invented a lab object from VaultPress's guard hook
   wp_ajax_aioseop_ajax_save_meta (protect_aioseo_ajax) and fell back
   to manual steps for a plugin with no object at all.
2. Compat banner claimed requirements satisfied when lab versions
   were unknown.
3. download_binary gave up after 5 truncations even when every
   attempt made progress, silently skipping the slug-mismatch check.
"""

import io
import os
import tempfile
import unittest
import zipfile
from unittest import mock

from wpaudit import compat, factory, utils


class TestFactoryNoInventedObject(unittest.TestCase):
    def test_vaultpress_guard_hook_is_not_applicable(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "class.hotfixes.php"), "w") as fh:
                fh.write(
                    "<?php\n"
                    "// Protect All-in-one SEO from non-authorized users.\n"
                    "add_action( 'wp_ajax_aioseop_ajax_save_meta', "
                    "array( $this, 'protect_aioseo_ajax' ), 1 );\n"
                    "function protect_aioseo_ajax() { die(0); }\n")
            static_data = {"entry_points": [{
                "type": "ajax-auth",
                "name": "aioseop_ajax_save_meta",
                "callback": "protect_aioseo_ajax",
                "file": "class.hotfixes.php",
                "line": 3,
            }]}
            result = factory.ensure_type_fixtures(
                "http://127.0.0.1:8080", os.path.join(root, "jar.txt"),
                "other", "vaultpress", static_data=static_data,
                static_root=root)
            self.assertEqual(result["manual"], [])
            self.assertTrue(result["not_applicable"])
            record = result["objects"]["object"]
            self.assertTrue(record.get("not_applicable"))

    def test_guard_and_update_entries_filtered(self):
        spec = {"keywords": ("form",), "automation": "auto"}
        entries = [
            {"type": "ajax-auth", "name": "x_save_meta",
             "callback": "save_meta"},
            {"type": "ajax-auth", "name": "x_create_form",
             "callback": "protect_form"},
            {"type": "ajax-auth", "name": "x_create_form",
             "callback": "create_form"},
        ]
        ranked = factory._ranked_entries(entries, spec, ("ajax-auth",))
        self.assertEqual([e["callback"] for e in ranked], ["create_form"])

    def test_factory_report_has_no_manual_tutorial(self):
        result = {
            "plugin_type": "form",
            "objects": {"form": {"id": None, "label": "form",
                                 "setup": []}},
            "shortcodes": {}, "not_applicable": [],
            "manual": [{"object_key": "form", "object_label": "form",
                        "attempts": ["[AJAX] failed"],
                        "steps": ["1. Open the lab admin"]}],
        }
        text = factory.format_factory_report(result)
        self.assertNotIn("Open the lab admin", text)
        self.assertIn("coverage gap", text)


class TestCompatBannerUnknown(unittest.TestCase):
    def test_unknown_lab_not_satisfied(self):
        result = {
            "checked": True,
            "lab": {"wp_version": None, "php_version": None,
                    "wp_cli": False},
            "requirements": {"requires_wp": "6.7",
                             "requires_php": "7.4",
                             "requires_plugins": []},
            "gaps": [], "unresolved": [], "installed": [],
            "coverage": [
                {"item": "Lab WordPress version could not be determined",
                 "reason": "unknown, not a match"},
                {"item": "Lab PHP version could not be determined",
                 "reason": "unknown, not a match"},
            ],
        }
        lines = compat.format_compat_banner(result)
        text = "\n".join(lines)
        self.assertNotIn("All declared requirements satisfied", text)
        self.assertIn("not verified", text)


class _FakeResponse:
    def __init__(self, data, status=200, content_length=None):
        self._buf = io.BytesIO(data)
        self.status = status
        self._length = (len(data) if content_length is None
                        else content_length)

    def read(self, size=-1):
        return self._buf.read(size)

    def getheader(self, name):
        return str(self._length) if name == "Content-Length" else None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TestDownloadProgressRetries(unittest.TestCase):
    def test_progress_attempts_do_not_burn_retries(self):
        # A valid zip served in slices: every response truncates
        # after a few bytes but promises the full remaining length.
        # More truncations than the retry limit must still complete
        # because each attempt makes progress.
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("plugin/plugin.php", "<?php // test\n" * 50)
        payload = buf.getvalue()
        slice_size = max(1, len(payload) // 12)

        def fake_urlopen(req, timeout=None):
            range_header = req.get_header("Range")
            start = 0
            if range_header:
                start = int(range_header.split("=")[1].rstrip("-"))
            remaining = payload[start:]
            return _FakeResponse(remaining[:slice_size], status=206,
                                 content_length=len(remaining))

        with tempfile.TemporaryDirectory() as root:
            dest = os.path.join(root, "plugin.zip")
            with mock.patch("urllib.request.urlopen", fake_urlopen):
                out = utils.download_binary(
                    "https://example.invalid/plugin.zip", dest,
                    retries=3)
            self.assertEqual(out, dest)
            with open(dest, "rb") as fh:
                self.assertEqual(fh.read(), payload)


if __name__ == "__main__":
    unittest.main()
