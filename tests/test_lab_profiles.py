"""Unit tests for lab profiles (wpaudit/lab_profiles.py + CLI wiring).

SAFE tests only: pure functions with dummy data and mocked installers.
Nothing here contacts a lab, downloads anything, installs a plugin, or
runs wp-cli. The installer and runner are fakes that only record calls.

Run:  python3 -m unittest tests.test_lab_profiles -v   (from repo root)
"""

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import lab_profiles
from wpaudit import cli as cli_mod

LAB_URL = "http://127.0.0.1:8080"

# Every plugin slug a profile may install. Each slug was verified to
# exist on wordpress.org (API check, 2026-12-06): woocommerce 11.3.1,
# woocommerce-gateway-stripe 11.2.0 (requires woocommerce),
# woocommerce-paypal-payments 4.2.2 (requires woocommerce),
# learnpress, learnpress-course-review 4.2.4 (requires learnpress).
VERIFIED_PLUGIN_SLUGS = {
    "woocommerce",
    "woocommerce-gateway-stripe",
    "woocommerce-paypal-payments",
    "learnpress",
    "learnpress-course-review",
}


class FakeInstaller(object):
    """Stand-in for compat.install_plugin_dependency: records calls."""

    def __init__(self, fail_slugs=()):
        self.calls = []
        self.fail_slugs = set(fail_slugs)

    def __call__(self, slug, lab_url, wp_dir=None, admin_cookies=None,
                 runner=None, downloader=None):
        self.calls.append({
            "slug": slug, "lab_url": lab_url, "wp_dir": wp_dir,
            "admin_cookies": admin_cookies, "runner": runner,
            "downloader": downloader,
        })
        if slug in self.fail_slugs:
            return {"ok": False, "method": "none",
                    "detail": "fake install failure for %s" % slug}
        return {"ok": True, "method": "wp-cli",
                "detail": "fake-installed %s" % slug}


class FakeRunner(object):
    """Stand-in for compat.default_runner: records argv, canned replies."""

    def __init__(self, config_get_rc=1, config_get_out="",
                 convert_rc=0):
        self.calls = []
        self.config_get_rc = config_get_rc
        self.config_get_out = config_get_out
        self.convert_rc = convert_rc

    def __call__(self, argv, timeout=60):
        self.calls.append(list(argv))
        if "config" in argv and "get" in argv:
            return (self.config_get_rc, self.config_get_out, "")
        if "multisite-convert" in argv:
            if self.convert_rc == 0:
                return (0, "Success: Network created.", "")
            return (self.convert_rc, "", "convert failed (fake)")
        return (0, "", "")


class TestProfileDefinitions(unittest.TestCase):
    def test_exactly_three_profiles(self):
        self.assertEqual(lab_profiles.list_profiles(),
                         ["lms", "multisite", "woocommerce"])

    def test_each_profile_has_required_fields(self):
        for name in lab_profiles.list_profiles():
            profile = lab_profiles.get_profile(name)
            self.assertIn("description", profile)
            self.assertIn("plugins", profile)
            self.assertIn("wp_cli_steps", profile)
            self.assertIn("notes", profile)
            self.assertTrue(profile["description"], name)
            self.assertTrue(profile["notes"], name)

    def test_every_plugin_slug_is_real(self):
        for name in lab_profiles.list_profiles():
            profile = lab_profiles.get_profile(name)
            for plugin in profile["plugins"]:
                slug = plugin["slug"]
                self.assertIn(slug, VERIFIED_PLUGIN_SLUGS,
                              "%s lists unverified slug %r" % (name, slug))
                self.assertEqual(slug, slug.strip().lower(), slug)
                self.assertTrue(plugin["why"], slug)

    def test_no_duplicate_slugs_inside_a_profile(self):
        for name in lab_profiles.list_profiles():
            slugs = [p["slug"]
                     for p in lab_profiles.get_profile(name)["plugins"]]
            self.assertEqual(len(slugs), len(set(slugs)), name)

    def test_woocommerce_dependencies(self):
        slugs = [p["slug"] for p in
                 lab_profiles.get_profile("woocommerce")["plugins"]]
        self.assertEqual(slugs, ["woocommerce",
                                 "woocommerce-gateway-stripe",
                                 "woocommerce-paypal-payments"])

    def test_lms_dependencies(self):
        slugs = [p["slug"] for p in
                 lab_profiles.get_profile("lms")["plugins"]]
        self.assertEqual(slugs, ["learnpress", "learnpress-course-review"])

    def test_multisite_has_no_plugins_but_a_convert_step(self):
        profile = lab_profiles.get_profile("multisite")
        self.assertEqual(profile["plugins"], [])
        self.assertEqual(len(profile["wp_cli_steps"]), 1)
        step = profile["wp_cli_steps"][0]
        self.assertIn("multisite-convert", step["argv"])
        self.assertEqual(step["skip_if"], "multisite")
        self.assertTrue(step["why"])

    def test_get_profile_unknown_rejected_with_available_names(self):
        with self.assertRaises(ValueError) as ctx:
            lab_profiles.get_profile("nope")
        message = str(ctx.exception)
        self.assertIn("nope", message)
        for name in lab_profiles.list_profiles():
            self.assertIn(name, message)

    def test_get_profile_case_insensitive(self):
        self.assertEqual(
            lab_profiles.get_profile("WooCommerce")["description"],
            lab_profiles.get_profile("woocommerce")["description"])

    def test_profile_plan_mentions_every_dependency(self):
        for name in lab_profiles.list_profiles():
            plan = lab_profiles.profile_plan(name)
            self.assertTrue(plan, name)
            text = "\n".join(plan)
            profile = lab_profiles.get_profile(name)
            for plugin in profile["plugins"]:
                self.assertIn(plugin["slug"], text, name)
            for step in profile["wp_cli_steps"]:
                self.assertIn(step["argv"][2], text, name)


class TestInstallProfile(unittest.TestCase):
    def test_installs_in_order_through_existing_installer(self):
        installer = FakeInstaller()
        runner = FakeRunner()
        result = lab_profiles.install_profile(
            "woocommerce", LAB_URL, wp_dir="/tmp/wp",
            admin_cookies="/tmp/cookies-admin.txt",
            runner=runner, installer=installer)
        self.assertTrue(result["ok"])
        self.assertEqual(
            [c["slug"] for c in installer.calls],
            ["woocommerce", "woocommerce-gateway-stripe",
             "woocommerce-paypal-payments"])
        self.assertEqual(result["installed"], [
            "woocommerce", "woocommerce-gateway-stripe",
            "woocommerce-paypal-payments"])
        self.assertEqual(result["failed"], [])
        for call in installer.calls:
            self.assertEqual(call["lab_url"], LAB_URL)
            self.assertEqual(call["wp_dir"], "/tmp/wp")
            self.assertEqual(call["admin_cookies"],
                             "/tmp/cookies-admin.txt")

    def test_one_failure_does_not_stop_the_rest(self):
        installer = FakeInstaller(
            fail_slugs={"woocommerce-gateway-stripe"})
        result = lab_profiles.install_profile(
            "woocommerce", LAB_URL, runner=FakeRunner(),
            installer=installer)
        self.assertFalse(result["ok"])
        self.assertEqual(len(installer.calls), 3)
        self.assertEqual(result["installed"],
                         ["woocommerce", "woocommerce-paypal-payments"])
        self.assertEqual(len(result["failed"]), 1)
        self.assertEqual(result["failed"][0]["item"],
                         "woocommerce-gateway-stripe")

    def test_unknown_profile_rejected_before_any_install(self):
        installer = FakeInstaller()
        with self.assertRaises(ValueError):
            lab_profiles.install_profile(
                "nope", LAB_URL, runner=FakeRunner(), installer=installer)
        self.assertEqual(installer.calls, [])

    def test_remote_lab_url_rejected_before_any_install(self):
        installer = FakeInstaller()
        with mock.patch.dict(os.environ,
                             {"WP_AUDIT_ALLOW_REMOTE_LAB": "0"}):
            with self.assertRaises(ValueError):
                lab_profiles.install_profile(
                    "woocommerce", "http://example.com",
                    runner=FakeRunner(), installer=installer)
        self.assertEqual(installer.calls, [])

    def test_multisite_step_runs_convert_with_path(self):
        runner = FakeRunner(config_get_rc=1, config_get_out="")
        result = lab_profiles.install_profile(
            "multisite", LAB_URL, wp_dir="/tmp/wp", runner=runner,
            installer=FakeInstaller())
        self.assertTrue(result["ok"])
        convert_calls = [c for c in runner.calls
                         if "multisite-convert" in c]
        self.assertEqual(len(convert_calls), 1)
        argv = convert_calls[0]
        self.assertEqual(argv[:3], ["wp", "core", "multisite-convert"])
        self.assertIn("--title=Lab Network", argv)
        self.assertIn("--base=/", argv)
        self.assertIn("--path=/tmp/wp", argv)
        self.assertEqual(result["skipped"], [])

    def test_multisite_step_skipped_when_already_a_network(self):
        runner = FakeRunner(config_get_rc=0, config_get_out="1\n")
        result = lab_profiles.install_profile(
            "multisite", LAB_URL, wp_dir="/tmp/wp", runner=runner,
            installer=FakeInstaller())
        self.assertTrue(result["ok"])
        convert_calls = [c for c in runner.calls
                         if "multisite-convert" in c]
        self.assertEqual(convert_calls, [])
        self.assertEqual(len(result["skipped"]), 1)
        self.assertIn("already", result["skipped"][0]["detail"])

    def test_multisite_step_failure_reported(self):
        runner = FakeRunner(config_get_rc=1, convert_rc=1)
        result = lab_profiles.install_profile(
            "multisite", LAB_URL, wp_dir="/tmp/wp", runner=runner,
            installer=FakeInstaller())
        self.assertFalse(result["ok"])
        self.assertEqual(len(result["failed"]), 1)
        self.assertIn("multisite-convert", result["failed"][0]["item"])


class TestCliWiring(unittest.TestCase):
    def test_lab_up_profile_flag_calls_profile_install(self):
        seen = {}

        def fake_run_lab_script(mode):
            seen["mode"] = mode
            return 0

        def fake_lab_up_profile(lab_url, profile, wp_dir):
            seen["profile"] = (lab_url, profile, wp_dir)
            return 0

        with mock.patch.object(cli_mod, "_run_lab_script",
                               fake_run_lab_script), \
                mock.patch.object(cli_mod, "lab_up_profile",
                                  fake_lab_up_profile):
            rc = cli_mod._cmd_lab(
                ["up", "--profile", "woocommerce"], {})
        self.assertEqual(rc, 0)
        self.assertEqual(seen["mode"], "up")
        self.assertEqual(seen["profile"],
                         (cli_mod.config.LAB_URL, "woocommerce", None))

    def test_lab_up_profile_skipped_when_script_fails(self):
        with mock.patch.object(cli_mod, "_run_lab_script",
                               lambda mode: 1), \
                mock.patch.object(cli_mod, "lab_up_profile",
                                  mock.Mock(side_effect=AssertionError(
                                      "must not run"))) as mocked:
            rc = cli_mod._cmd_lab(
                ["up", "--profile", "woocommerce"], {})
        self.assertEqual(rc, 1)
        mocked.assert_not_called()

    def test_lab_up_unknown_profile_rejected(self):
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stdout(io.StringIO()):
                cli_mod._cmd_lab(["up", "--profile", "nope"], {})
        self.assertEqual(ctx.exception.code, 2)

    def test_lab_up_profile_success_returns_zero(self):
        fake_result = {"profile": "lms", "ok": True,
                       "installed": ["learnpress",
                                     "learnpress-course-review"],
                       "failed": [], "skipped": [], "steps": []}
        with mock.patch.object(cli_mod, "_lab_admin_login",
                               return_value="/tmp/fake-jar.txt"), \
                mock.patch.object(tempfile, "mkdtemp",
                                  return_value="/tmp/fake-cookies"), \
                mock.patch.object(lab_profiles, "install_profile",
                                  return_value=fake_result) as mocked:
            with redirect_stdout(io.StringIO()):
                rc = cli_mod.lab_up_profile(LAB_URL, "lms",
                                            wp_dir="/tmp/wp")
        self.assertEqual(rc, 0)
        mocked.assert_called_once()
        _args, kwargs = mocked.call_args
        self.assertEqual(kwargs["admin_cookies"], "/tmp/fake-jar.txt")
        self.assertEqual(kwargs["wp_dir"], "/tmp/wp")

    def test_lab_up_profile_failure_returns_one(self):
        fake_result = {"profile": "woocommerce", "ok": False,
                       "installed": ["woocommerce"],
                       "failed": [{"item": "woocommerce-gateway-stripe",
                                   "detail": "fake failure"}],
                       "skipped": [], "steps": []}
        with mock.patch.object(cli_mod, "_lab_admin_login",
                               return_value="/tmp/fake-jar.txt"), \
                mock.patch.object(tempfile, "mkdtemp",
                                  return_value="/tmp/fake-cookies"), \
                mock.patch.object(lab_profiles, "install_profile",
                                  return_value=fake_result):
            with redirect_stdout(io.StringIO()):
                rc = cli_mod.lab_up_profile(LAB_URL, "woocommerce")
        self.assertEqual(rc, 1)

    def test_lab_up_profile_unknown_name_returns_two(self):
        with mock.patch.object(
                cli_mod, "_lab_admin_login",
                mock.Mock(side_effect=AssertionError("must not log in"))):
            with redirect_stdout(io.StringIO()):
                rc = cli_mod.lab_up_profile(LAB_URL, "nope")
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
