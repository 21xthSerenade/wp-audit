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


class TestLabNonceHarvest(unittest.TestCase):
    def test_rest_nonce_via_admin_ajax(self):
        from wpaudit import lab
        calls = []

        def fake_http(opener, url, data=None, headers=None, timeout=20):
            calls.append(url)
            if "action=rest-nonce" in url:
                return 200, "abc123nonce"
            return 200, "<html>dashboard without wpApiSettings</html>"

        with mock.patch.object(lab, "_http", fake_http):
            nonce = lab._rest_nonce("http://127.0.0.1:8080", "jar.txt")
        self.assertEqual(nonce, "abc123nonce")
        self.assertIn("action=rest-nonce", calls[0])

    def test_upload_nonce_attribute_order(self):
        from wpaudit import lab
        page = ('<form action="update.php?action=upload-plugin">'
                '<input value="0123456789ab" name="_wpnonce" '
                'type="hidden"></form>')

        def fake_http(opener, url, data=None, headers=None, timeout=20):
            return 200, page

        with mock.patch.object(lab, "_http", fake_http):
            nonce = lab._admin_nonce_from_page(
                "http://127.0.0.1:8080", "jar.txt",
                "/wp-admin/plugin-install.php?tab=upload",
                "upload-plugin")
        self.assertEqual(nonce, "0123456789ab")

    def test_install_falls_back_to_rest(self):
        from wpaudit import lab
        with tempfile.TemporaryDirectory() as root:
            zip_path = os.path.join(root, "vaultpress.zip")
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("vaultpress/vaultpress.php", "<?php\n")
            with mock.patch.object(
                    lab, "_admin_nonce_from_page", return_value=None), \
                    mock.patch.object(
                        lab, "_install_plugin_via_rest",
                        return_value=True) as rest_install:
                ok = lab.install_plugin(
                    "http://127.0.0.1:8080", "jar.txt", zip_path)
            self.assertTrue(ok)
            rest_install.assert_called_once()


class TestResultsDownload(unittest.TestCase):
    def _app_with_results(self, root):
        from wpaudit.gui.server import GuiApp
        audits = os.path.join(root, "audits")
        for sev, fid in (("high", "F-1"), ("low", "F-2")):
            fdir = os.path.join(audits, "results-demo", sev, fid)
            os.makedirs(fdir)
            for doc in ("poc.md", "documentation.md", "manual-test.md",
                        "technique.md", "patchstack-draft.md"):
                with open(os.path.join(fdir, doc), "w") as fh:
                    fh.write("# %s %s\n" % (fid, doc))
        return GuiApp(root=root)

    def test_download_full_results_zip(self):
        import zipfile as zf_mod
        with tempfile.TemporaryDirectory() as root:
            app = self._app_with_results(root)
            filename, body = app.results_zip("demo")
            self.assertEqual(filename, "results-demo.zip")
            names = zf_mod.ZipFile(io.BytesIO(body)).namelist()
            self.assertEqual(len(names), 10)
            self.assertIn("results-demo/high/F-1/poc.md", names)
            self.assertIn("results-demo/low/F-2/patchstack-draft.md",
                          names)

    def test_download_single_finding_zip(self):
        import zipfile as zf_mod
        with tempfile.TemporaryDirectory() as root:
            app = self._app_with_results(root)
            filename, body = app.results_zip("demo", "high", "F-1")
            self.assertEqual(filename, "demo-high-F-1.zip")
            names = zf_mod.ZipFile(io.BytesIO(body)).namelist()
            self.assertEqual(len(names), 5)
            self.assertTrue(all(n.startswith("demo-high-F-1/")
                                for n in names))

    def test_download_missing_returns_none(self):
        with tempfile.TemporaryDirectory() as root:
            app = self._app_with_results(root)
            self.assertIsNone(app.results_zip("nope"))
            self.assertIsNone(app.results_zip("demo", "high", "F-99"))
            self.assertIsNone(app.results_zip("demo", "bogus", "F-1"))


class TestResultsBugs20261211Evening(unittest.TestCase):
    def test_finding_steps_join_character_list(self):
        from wpaudit.report import _finding_steps
        steps = _finding_steps({"steps": [list("curl http://x")]})
        self.assertEqual(steps, ["curl http://x"])

    def test_guard_hook_and_safe_sql_not_findings(self):
        from wpaudit.static import analyze
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "demo.php"), "w") as fh:
                fh.write(
                    "<?php\n"
                    "add_action('wp_ajax_other_save', "
                    "array($this, 'protect_other'), 1);\n"
                    "function q() { global $wpdb; "
                    "return $wpdb->get_row(\"SELECT * FROM "
                    "$wpdb->options\"); }\n"
                    "function r() { global $wpdb; "
                    "$table = esc_sql($this->table); "
                    "return $wpdb->get_row(\"SHOW CREATE TABLE "
                    "`$table`\"); }\n")
            result = analyze(root)
            kinds = [f["kind"] for f in result["findings"]]
            self.assertNotIn("missing-nonce", kinds)
            self.assertNotIn("missing-cap-check", kinds)
            self.assertNotIn("sink-sql", kinds)

    def test_dynamic_rest_route_name_not_finding(self):
        from wpaudit.static import analyze
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "demo.php"), "w") as fh:
                fh.write(
                    "<?php\n"
                    "register_rest_route($this->namespace, "
                    "'/validate', array('methods' => 'POST', "
                    "'callback' => array($this, 'validate')));\n")
            result = analyze(root)
            self.assertNotIn(
                "rest-no-perm",
                [f["kind"] for f in result["findings"]])


class TestBinderConfirmationGate(unittest.TestCase):
    def test_generic_template_probes_are_unbound(self):
        from wpaudit.probes import _is_unbound_template, load_library
        lib = load_library()
        self.assertTrue(_is_unbound_template(lib["idor-object"]))
        self.assertTrue(_is_unbound_template(lib["rest-no-perm"]))
        self.assertTrue(_is_unbound_template(lib["sqli-error"]))

    def test_bound_probe_is_not_template_capped(self):
        from wpaudit.probes import _is_unbound_template, load_library
        probe = dict(load_library()["idor-object"])
        probe["bound_finding_id"] = "S2"
        self.assertFalse(_is_unbound_template(probe))
        probe = dict(load_library()["idor-object"])
        probe["customized"] = True
        self.assertFalse(_is_unbound_template(probe))

    def test_sink_sql_plan_has_no_idor_probe(self):
        from wpaudit.probes import build_plan
        plan = build_plan(
            "other",
            [{"id": "S2", "kind": "sink-sql",
              "title": "Sink sink-sql-interp"}],
            {"priority_vectors": []})
        self.assertNotIn("idor-object", [p["id"] for p in plan])


class TestForminatorFactoryNonce(unittest.TestCase):
    def test_save_popup_actions_are_update_only(self):
        from wpaudit.factory import _is_guard_or_update_entry
        for action in ("forminator_save_captcha_popup",
                       "forminator_save_permissions",
                       "forminator_save_template"):
            self.assertTrue(_is_guard_or_update_entry(
                {"name": action, "callback": "save_popup"}), action)
        self.assertFalse(_is_guard_or_update_entry(
            {"name": "forminator_create_module_from_template",
             "callback": "create_module_from_template"}))

    def test_admin_page_candidates_include_plugin_page(self):
        from wpaudit.factory import _admin_page_candidates
        pages = _admin_page_candidates({}, "forminator")
        self.assertIn("/wp-admin/admin.php?page=forminator", pages)
