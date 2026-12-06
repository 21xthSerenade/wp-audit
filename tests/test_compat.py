"""Unit tests for the lab compatibility pre-check (wpaudit/compat.py).

SAFE tests only: pure functions with dummy data in temporary
directories, plus fake command runners / installers — no real
wp-cli call, no real install, no lab, no network. Nothing here
runs a probe or touches a live site.

Run:  python3 -m unittest tests.test_compat -v   (from repo root)
"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import compat
from wpaudit import report as report_mod

LAB_URL = "http://127.0.0.1:8080"


class FakeRunner:
    """Fake (argv, timeout) -> (rc, out, err) command runner.

    ``responses`` maps an argv tuple to a (rc, out, err) triple;
    unmatched commands return (-1, "", "not found"). Every call is
    recorded in ``calls``.
    """

    def __init__(self, responses=None):
        self.responses = dict(responses or {})
        self.calls = []

    def __call__(self, argv, timeout=60):
        self.calls.append(list(argv))
        key = tuple(argv)
        if key in self.responses:
            return self.responses[key]
        return -1, "", "not found: %s" % argv[0]

    def argv_called(self, *prefix):
        return any(list(call)[:len(prefix)] == list(prefix)
                   for call in self.calls)


def _write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)


class _FakeLabTree:
    """A tiny fake WordPress tree in a temp dir (file fallbacks)."""

    def __init__(self, wp_version="6.8.1", plugins=None):
        self.root = tempfile.mkdtemp(prefix="wp-audit-compat-")
        _write(os.path.join(self.root, "wp-includes", "version.php"),
               "<?php\n$wp_version = '%s';\n" % wp_version)
        for slug, version in (plugins or {}).items():
            header = ("<?php\n/*\nPlugin Name: %s\nVersion: %s\n*/\n"
                      % (slug, version))
            _write(os.path.join(self.root, "wp-content", "plugins",
                                slug, slug + ".php"), header)

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)


def _wp_cli_responses(wp_dir, wp_version="6.8.1", php_version="8.1.2",
                      plugins=None):
    """Fake wp-cli responses for one lab directory."""
    import json
    plugin_list = [{"name": slug, "status": "active",
                    "version": version}
                   for slug, version in (plugins or {}).items()]
    return {
        ("wp", "--version"): (0, "WP-CLI 2.11.0\n", ""),
        ("wp", "core", "version", "--path=%s" % wp_dir):
            (0, wp_version + "\n", ""),
        ("wp", "plugin", "list", "--path=%s" % wp_dir, "--format=json"):
            (0, json.dumps(plugin_list), ""),
        ("php", "-r", "echo PHP_VERSION;"): (0, php_version, ""),
    }


class ParseRequirementsTest(unittest.TestCase):
    def test_meta_only(self):
        req = compat.parse_requirements(
            {"requires": "6.5", "requires_php": "7.4"})
        self.assertEqual(req["requires_wp"], "6.5")
        self.assertEqual(req["requires_php"], "7.4")
        self.assertEqual(req["requires_plugins"], [])

    def test_readme_overrides_meta(self):
        root = tempfile.mkdtemp(prefix="wp-audit-compat-req-")
        try:
            _write(os.path.join(root, "readme.txt"),
                   "=== Example ===\nRequires at least: 6.6\n"
                   "Requires PHP: 8.0\n"
                   "Requires Plugins: woocommerce, contact-form-7\n")
            req = compat.parse_requirements(
                {"requires": "6.5", "requires_php": "7.4"}, root)
            self.assertEqual(req["requires_wp"], "6.6")
            self.assertEqual(req["requires_php"], "8.0")
            self.assertEqual(req["requires_plugins"],
                             ["woocommerce", "contact-form-7"])
            self.assertEqual(req["sources"]["wp"], "readme")
            self.assertEqual(req["sources"]["plugins"], "readme")
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_style_css_headers_for_themes(self):
        root = tempfile.mkdtemp(prefix="wp-audit-compat-theme-")
        try:
            _write(os.path.join(root, "style.css"),
                   "/*\nTheme Name: Example\n"
                   "Requires at least: 6.4\nRequires PHP: 7.4\n*/\n")
            req = compat.parse_requirements({}, root)
            self.assertEqual(req["requires_wp"], "6.4")
            self.assertEqual(req["requires_php"], "7.4")
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_missing_everything_stays_unknown(self):
        req = compat.parse_requirements({}, None)
        self.assertIsNone(req["requires_wp"])
        self.assertIsNone(req["requires_php"])
        self.assertEqual(req["requires_plugins"], [])


class VersionCompareTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(compat.parse_version("6.5"), (6, 5))
        self.assertEqual(compat.parse_version("v7.4.0"), (7, 4, 0))
        self.assertEqual(compat.parse_version(">= 8.1"), (8, 1))
        self.assertEqual(compat.parse_version("8.1.2-1ubuntu2"),
                         (8, 1, 2))
        self.assertIsNone(compat.parse_version(None))
        self.assertIsNone(compat.parse_version("unknown"))
        self.assertIsNone(compat.parse_version(""))

    def test_satisfies(self):
        self.assertTrue(compat.version_satisfies("6.8.1", "6.5"))
        self.assertTrue(compat.version_satisfies("6.5", "6.5"))
        self.assertTrue(compat.version_satisfies("6.5", "6.5.0"))
        self.assertFalse(compat.version_satisfies("6.4", "6.5"))
        self.assertFalse(compat.version_satisfies("7.4", "8.0"))

    def test_unknown_is_never_a_match(self):
        self.assertIsNone(compat.version_satisfies(None, "6.5"))
        self.assertIsNone(compat.version_satisfies("6.8", None))
        self.assertIsNone(compat.version_satisfies("unknown", "6.5"))


class GetLabInfoTest(unittest.TestCase):
    def test_wp_cli_path(self):
        tree = _FakeLabTree(wp_version="6.8.1",
                            plugins={"woocommerce": "10.0.0"})
        try:
            runner = FakeRunner(_wp_cli_responses(
                tree.root, plugins={"woocommerce": "10.0.0"}))
            info = compat.get_lab_info(LAB_URL, wp_dir=tree.root,
                                       runner=runner)
            self.assertEqual(info["wp_version"], "6.8.1")
            self.assertEqual(info["php_version"], "8.1.2")
            self.assertTrue(info["wp_cli"])
            self.assertEqual(info["plugins"],
                             {"woocommerce": "10.0.0"})
            self.assertEqual(info["errors"], [])
        finally:
            tree.cleanup()

    def test_file_fallback_without_wp_cli(self):
        tree = _FakeLabTree(wp_version="6.7.2",
                            plugins={"akismet": "5.3"})
        try:
            runner = FakeRunner()  # no wp-cli, no php
            info = compat.get_lab_info(LAB_URL, wp_dir=tree.root,
                                       runner=runner)
            self.assertFalse(info["wp_cli"])
            self.assertEqual(info["wp_version"], "6.7.2")
            self.assertIsNone(info["php_version"])
            self.assertEqual(info["plugins"], {"akismet": "5.3"})
        finally:
            tree.cleanup()

    def test_unknown_versions_stay_unknown(self):
        empty = tempfile.mkdtemp(prefix="wp-audit-compat-empty-")
        try:
            info = compat.get_lab_info(LAB_URL, wp_dir=empty,
                                       runner=FakeRunner())
            self.assertIsNone(info["wp_version"])
            self.assertIsNone(info["php_version"])
            self.assertIsNone(info["plugins"])
            self.assertTrue(info["errors"])
        finally:
            shutil.rmtree(empty, ignore_errors=True)

    def test_non_localhost_lab_is_rejected(self):
        with self.assertRaises(ValueError):
            compat.get_lab_info("http://example.com/",
                                runner=FakeRunner())


class RunCompatCheckTest(unittest.TestCase):
    def _runner(self, wp_dir, **kwargs):
        return FakeRunner(_wp_cli_responses(wp_dir, **kwargs))

    def test_matching_requirements_pass_silently(self):
        tree = _FakeLabTree(wp_version="6.8.1",
                            plugins={"woocommerce": "10.0.0"})
        try:
            installed = []
            result = compat.run_compat_check(
                {"slug": "example",
                 "requires": "6.5", "requires_php": "7.4"},
                None, LAB_URL, wp_dir=tree.root,
                runner=self._runner(
                    tree.root, plugins={"woocommerce": "10.0.0"}),
                installer=lambda slug: installed.append(slug) or
                {"ok": True, "method": "wp-cli", "detail": ""},
                core_updater=lambda: {"ok": True, "method": "wp-cli",
                                      "detail": ""})
            self.assertTrue(result["checked"])
            self.assertEqual(result["gaps"], [])
            self.assertEqual(result["installed"], [])
            self.assertEqual(result["unresolved"], [])
            self.assertEqual(result["coverage"], [])
            self.assertEqual(installed, [])
        finally:
            tree.cleanup()

    def test_missing_dependency_triggers_install_then_continues(self):
        root = tempfile.mkdtemp(prefix="wp-audit-compat-dep-")
        tree = _FakeLabTree(wp_version="6.8.1", plugins={})
        try:
            _write(os.path.join(root, "readme.txt"),
                   "Requires Plugins: woocommerce\n")
            calls = []

            def installer(slug):
                calls.append(slug)
                return {"ok": True, "method": "wp-cli",
                        "detail": "installed and activated via wp-cli"}

            result = compat.run_compat_check(
                {"slug": "example"}, root, LAB_URL, wp_dir=tree.root,
                runner=self._runner(tree.root),
                installer=installer,
                core_updater=lambda: {"ok": False, "method": "none",
                                      "detail": "unused"})
            self.assertEqual(calls, ["woocommerce"])
            self.assertEqual(len(result["installed"]), 1)
            self.assertEqual(result["installed"][0]["what"],
                             "woocommerce")
            self.assertEqual(result["unresolved"], [])
            self.assertTrue(any("woocommerce" in entry["item"]
                                for entry in result["coverage"]))
            self.assertTrue(any("auto-installed" in entry["item"]
                                for entry in result["coverage"]))
        finally:
            shutil.rmtree(root, ignore_errors=True)
            tree.cleanup()

    def test_uninstallable_dependency_warns_and_continues(self):
        root = tempfile.mkdtemp(prefix="wp-audit-compat-fail-")
        tree = _FakeLabTree(wp_version="6.8.1", plugins={})
        try:
            _write(os.path.join(root, "readme.txt"),
                   "Requires Plugins: some-private-addon\n")

            def installer(slug):
                return {"ok": False, "method": "wp-cli",
                        "detail": "not found on wordpress.org"}

            # Must return normally, never raise: the audit continues.
            result = compat.run_compat_check(
                {"slug": "example"}, root, LAB_URL, wp_dir=tree.root,
                runner=self._runner(tree.root),
                installer=installer)
            self.assertEqual(len(result["unresolved"]), 1)
            self.assertEqual(result["unresolved"][0]["what"],
                             "some-private-addon")
            self.assertIn("not found on wordpress.org",
                          result["unresolved"][0]["reason"])
            coverage_text = " ".join(
                entry["item"] + " " + entry["reason"]
                for entry in result["coverage"])
            self.assertIn("some-private-addon", coverage_text)
            self.assertIn("could not be auto-installed", coverage_text)
        finally:
            shutil.rmtree(root, ignore_errors=True)
            tree.cleanup()

    def test_wp_too_low_auto_updates_then_continues(self):
        tree = _FakeLabTree(wp_version="6.4.0", plugins={})
        try:
            runner = self._runner(tree.root, wp_version="6.4.0")

            def core_updater():
                # Fake a successful core update: later version reads
                # report the new version.
                runner.responses[("wp", "core", "version",
                                  "--path=%s" % tree.root)] = (
                    0, "6.8.1\n", "")
                return {"ok": True, "method": "wp-cli",
                        "detail": "updated"}

            result = compat.run_compat_check(
                {"slug": "example", "requires": "6.5"}, None, LAB_URL,
                wp_dir=tree.root, runner=runner,
                installer=lambda slug: {"ok": True, "method": "wp-cli",
                                        "detail": ""},
                core_updater=core_updater)
            self.assertEqual(len(result["installed"]), 1)
            self.assertEqual(result["installed"][0]["kind"],
                             "wordpress")
            self.assertEqual(result["unresolved"], [])
            self.assertEqual(result["lab"]["wp_version"], "6.8.1")
        finally:
            tree.cleanup()

    def test_wp_too_low_update_fails_is_unresolved_not_fatal(self):
        tree = _FakeLabTree(wp_version="6.4.0", plugins={})
        try:
            result = compat.run_compat_check(
                {"slug": "example", "requires": "6.5"}, None, LAB_URL,
                wp_dir=tree.root,
                runner=self._runner(tree.root, wp_version="6.4.0"),
                installer=lambda slug: {"ok": True, "method": "wp-cli",
                                        "detail": ""},
                core_updater=lambda: {"ok": False, "method": "wp-cli",
                                      "detail": "update failed"})
            self.assertEqual(len(result["unresolved"]), 1)
            self.assertEqual(result["unresolved"][0]["kind"],
                             "wordpress")
            coverage_text = " ".join(
                entry["item"] for entry in result["coverage"])
            self.assertIn("below the required version", coverage_text)
        finally:
            tree.cleanup()

    def test_php_too_low_cannot_be_auto_installed(self):
        tree = _FakeLabTree(wp_version="6.8.1", plugins={})
        try:
            core_calls = []
            install_calls = []
            result = compat.run_compat_check(
                {"slug": "example", "requires_php": "8.2"}, None,
                LAB_URL, wp_dir=tree.root,
                runner=self._runner(tree.root, php_version="7.4.33"),
                installer=lambda slug: install_calls.append(slug) or
                {"ok": True, "method": "wp-cli", "detail": ""},
                core_updater=lambda: core_calls.append(1) or
                {"ok": True, "method": "wp-cli", "detail": ""})
            self.assertEqual(len(result["unresolved"]), 1)
            self.assertEqual(result["unresolved"][0]["kind"], "php")
            self.assertEqual(core_calls, [])
            self.assertEqual(install_calls, [])
            coverage_text = " ".join(
                entry["item"] + " " + entry["reason"]
                for entry in result["coverage"])
            self.assertIn("cannot be auto-installed", coverage_text)
        finally:
            tree.cleanup()

    def test_unknown_lab_version_is_not_a_match(self):
        empty = tempfile.mkdtemp(prefix="wp-audit-compat-unk-")
        try:
            result = compat.run_compat_check(
                {"slug": "example", "requires": "6.5",
                 "requires_php": "7.4"},
                None, LAB_URL, wp_dir=empty, runner=FakeRunner(),
                installer=lambda slug: {"ok": True, "method": "wp-cli",
                                        "detail": ""})
            # Checked, but nothing was claimed to match.
            self.assertTrue(result["checked"])
            coverage_text = " ".join(
                entry["item"] + " " + entry["reason"]
                for entry in result["coverage"])
            self.assertIn("could not be determined", coverage_text)
            self.assertNotIn("satisfied", coverage_text)
        finally:
            shutil.rmtree(empty, ignore_errors=True)

    def test_non_localhost_lab_never_aborts(self):
        result = compat.run_compat_check(
            {"slug": "example", "requires": "6.5"}, None,
            "http://example.com/", runner=FakeRunner())
        self.assertFalse(result["checked"])
        self.assertTrue(result["coverage"])

    def test_static_only_skips_installs_but_records_gaps(self):
        root = tempfile.mkdtemp(prefix="wp-audit-compat-so-")
        tree = _FakeLabTree(wp_version="6.8.1", plugins={})
        try:
            _write(os.path.join(root, "readme.txt"),
                   "Requires Plugins: woocommerce\n")
            calls = []
            result = compat.run_compat_check(
                {"slug": "example"}, root, LAB_URL, wp_dir=tree.root,
                runner=self._runner(tree.root),
                installer=lambda slug: calls.append(slug) or
                {"ok": True, "method": "wp-cli", "detail": ""},
                install=False)
            self.assertEqual(calls, [])
            self.assertEqual(len(result["unresolved"]), 1)
            self.assertEqual(result["installed"], [])
        finally:
            shutil.rmtree(root, ignore_errors=True)
            tree.cleanup()


class RetryPluginInstallsTest(unittest.TestCase):
    def test_retry_moves_unresolved_to_installed(self):
        compat_data = {
            "slug": "example",
            "checked": True,
            "gaps": [{"kind": "plugin", "what": "woocommerce",
                      "required": "installed", "have": None,
                      "status": "unresolved",
                      "detail": "wp-cli is not available"}],
            "installed": [],
            "unresolved": [{"kind": "plugin", "what": "woocommerce",
                            "required": "installed", "have": None,
                            "reason": "wp-cli is not available"}],
            "coverage": [{"item": "Dependency 'woocommerce' is not "
                                  "installed in the lab and could not "
                                  "be auto-installed (wp-cli is not "
                                  "available)",
                          "reason": "required by example"}],
        }
        calls = []

        def installer(slug):
            calls.append(slug)
            return {"ok": True, "method": "wp-admin upload",
                    "detail": "installed via wp-admin upload"}

        out = compat.retry_plugin_installs(
            compat_data, LAB_URL, admin_cookies="/tmp/fake-jar.txt",
            installer=installer)
        self.assertIs(out, compat_data)
        self.assertEqual(calls, ["woocommerce"])
        self.assertEqual(out["unresolved"], [])
        self.assertEqual(len(out["installed"]), 1)
        self.assertEqual(out["gaps"][0]["status"], "installed")
        coverage_text = " ".join(entry["item"]
                                 for entry in out["coverage"])
        self.assertIn("auto-installed", coverage_text)
        self.assertNotIn("could not be auto-installed", coverage_text)

    def test_retry_keeps_failures_unresolved(self):
        compat_data = {
            "slug": "example", "checked": True,
            "gaps": [{"kind": "plugin", "what": "nope",
                      "required": "installed", "have": None,
                      "status": "unresolved", "detail": "x"}],
            "installed": [],
            "unresolved": [{"kind": "plugin", "what": "nope",
                            "required": "installed", "have": None,
                            "reason": "first try failed"}],
            "coverage": [],
        }
        out = compat.retry_plugin_installs(
            compat_data, LAB_URL, admin_cookies="/tmp/fake-jar.txt",
            installer=lambda slug: {"ok": False, "method": "none",
                                    "detail": "still failing"})
        self.assertEqual(len(out["unresolved"]), 1)
        self.assertIn("still failing", out["unresolved"][0]["reason"])
        self.assertEqual(out["installed"], [])


class BannerAndReportTest(unittest.TestCase):
    def test_banner_reports_installed_and_unresolved(self):
        result = {
            "checked": True,
            "lab": {"wp_version": "6.8.1", "php_version": "8.1.2",
                    "wp_cli": True},
            "requirements": {"requires_wp": "6.5",
                             "requires_php": "7.4",
                             "requires_plugins": ["woocommerce"]},
            "gaps": [{"kind": "plugin", "what": "woocommerce",
                      "status": "installed"}],
            "installed": [{"kind": "plugin", "what": "woocommerce",
                           "method": "wp-cli", "detail": ""}],
            "unresolved": [{"kind": "php", "what": "PHP",
                            "required": "8.2", "have": "8.1.2",
                            "reason": "cannot be auto-installed"}],
        }
        text = "\n".join(compat.format_compat_banner(result))
        self.assertIn("woocommerce", text)
        self.assertIn("wp-cli", text)
        self.assertIn("WARNING", text)
        self.assertIn("PHP", text)

    def test_banner_when_check_could_not_run(self):
        text = "\n".join(
            compat.format_compat_banner({"checked": False}))
        self.assertIn("could not run", text)

    def test_compat_coverage_lands_in_report_coverage(self):
        data = {"compat": {"coverage": [
            {"item": "Dependency 'woocommerce' is not installed",
             "reason": "required by example"}]},
                "coverage": []}
        items = report_mod._collect_coverage_items(
            data, {}, {}, {})
        self.assertTrue(any("woocommerce" in entry["item"]
                            for entry in items))
        self.assertTrue(any("required by example" in entry["reason"]
                            for entry in items))


class TestDefaultRunnerEnv(unittest.TestCase):
    def test_runner_sets_wp_cli_allow_root(self):
        # wp-cli refuses to run as root without WP_CLI_ALLOW_ROOT;
        # the lab runs as root, so every child the compat runner
        # spawns must carry it (it is ignored by other commands).
        code = ("import os, sys; sys.stdout.write("
                "os.environ.get('WP_CLI_ALLOW_ROOT') or '')")
        rc, out, _err = compat.default_runner(
            [sys.executable, "-c", code], timeout=20)
        self.assertEqual(rc, 0)
        self.assertEqual(out, "1")


if __name__ == "__main__":
    unittest.main()
