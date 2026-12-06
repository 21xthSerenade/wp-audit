"""Unit tests for auto lab profiles (v1.2, P0): wpaudit/profiles.py,
wpaudit/lab_profiles.py auto-apply, hunt shortlist profile field,
queue grouping, and the lab.auto_profiles / lab.allow_multisite_auto
settings.

SAFE tests only: pure functions with dummy data and mocked
installers/runners. Nothing here contacts a lab, downloads anything,
installs a plugin, runs wp-cli, or touches the network. The installer
and runner are fakes that only record calls; the lab-profile state
file is pointed at a temporary directory.

Run:  python3 -m unittest tests.test_lab_profiles_auto -v
      (from repo root)
"""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import lab_profiles
from wpaudit import profiles
from wpaudit import queue as queue_mod
from wpaudit import settings as settings_mod
from wpaudit import hunt as hunt_mod
from wpaudit import toolconfig as toolconfig_mod

LAB_URL = "http://127.0.0.1:8080"


class FakeInstaller(object):
    """Stand-in for compat.install_plugin_dependency: records calls."""

    def __init__(self, fail_slugs=()):
        self.calls = []
        self.fail_slugs = set(fail_slugs)

    def __call__(self, slug, lab_url, wp_dir=None, admin_cookies=None,
                 runner=None, downloader=None):
        self.calls.append(slug)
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


def _fresh_state():
    return {"applied": [], "multisite_prompted": False,
            "multisite_converted": False, "network": False,
            "lms_source": None, "snapshot_dir": None}


class TestDetectProfiles(unittest.TestCase):
    def test_woocommerce_from_tag_list(self):
        self.assertEqual(
            profiles.detect_profiles(
                "my-shop-addon", {"tags": ["woocommerce", "shop"]}),
            ["woocommerce"])

    def test_woocommerce_from_tag_dict(self):
        # wordpress.org returns tags as a {slug: name} dict.
        self.assertEqual(
            profiles.detect_profiles(
                "my-addon", {"tags": {"woocommerce": "WooCommerce"}}),
            ["woocommerce"])

    def test_woocommerce_from_tag_string(self):
        self.assertEqual(
            profiles.detect_profiles(
                "my-addon", {"tags": "woocommerce, ecommerce"}),
            ["woocommerce"])

    def test_woocommerce_from_category(self):
        self.assertEqual(
            profiles.detect_profiles(
                "my-addon", {"categories": ["eCommerce"]}),
            ["woocommerce"])

    def test_woocommerce_from_slug(self):
        self.assertEqual(
            profiles.detect_profiles("woocommerce-gateway-stripe", {}),
            ["woocommerce"])
        self.assertEqual(
            profiles.detect_profiles("my-woocommerce-addon", {}),
            ["woocommerce"])

    def test_lms_from_each_named_slug(self):
        for slug in ("learnpress-course-review", "lifterlms",
                     "tutor-lms", "tutor", "learndash"):
            self.assertEqual(profiles.detect_profiles(slug, {}), ["lms"],
                             slug)

    def test_lms_from_tags(self):
        self.assertEqual(
            profiles.detect_profiles(
                "course-addon", {"tags": ["lms", "courses"]}),
            ["lms"])

    def test_multisite_from_tag_and_slug(self):
        self.assertEqual(
            profiles.detect_profiles(
                "network-helper", {"tags": ["multisite"]}),
            ["multisite"])
        self.assertEqual(
            profiles.detect_profiles("multisite-enhancer", {}),
            ["multisite"])

    def test_multiple_profiles(self):
        # A WooCommerce LMS add-on needs both profiles.
        self.assertEqual(
            profiles.detect_profiles(
                "woocommerce-lms-bridge",
                {"tags": ["woocommerce", "lms"]}),
            ["woocommerce", "lms"])

    def test_no_profile(self):
        self.assertEqual(
            profiles.detect_profiles(
                "hello-dolly",
                {"name": "Hello Dolly",
                 "description": "A lyrical plugin."}),
            [])
        self.assertEqual(profiles.detect_profiles("akismet", {}), [])

    def test_description_whole_word_only(self):
        # "shop" inside "workshop"/"photoshop" must not fire.
        self.assertEqual(
            profiles.detect_profiles(
                "workshop-tool",
                {"description": "A photoshop workshop helper."}),
            [])

    def test_none_metadata(self):
        self.assertEqual(
            profiles.detect_profiles("woocommerce", None),
            ["woocommerce"])

    def test_result_is_canonical_order(self):
        result = profiles.detect_profiles(
            "multisite-lms-woocommerce",
            {"tags": ["multisite", "lms", "woocommerce"]})
        self.assertEqual(result, ["woocommerce", "lms", "multisite"])


class TestDetectFromHeader(unittest.TestCase):
    def test_woocommerce_and_lms(self):
        self.assertEqual(
            profiles.detect_profiles_from_header(
                "woocommerce, learnpress"),
            ["woocommerce", "lms"])

    def test_tutor_header(self):
        self.assertEqual(
            profiles.detect_profiles_from_header("tutor-lms"),
            ["lms"])

    def test_multisite_header(self):
        self.assertEqual(
            profiles.detect_profiles_from_header("multisite-tool"),
            ["multisite"])

    def test_empty_and_none(self):
        self.assertEqual(profiles.detect_profiles_from_header(""), [])
        self.assertEqual(profiles.detect_profiles_from_header(None), [])
        self.assertEqual(profiles.detect_profiles_from_header([]), [])

    def test_list_input(self):
        self.assertEqual(
            profiles.detect_profiles_from_header(
                ["woocommerce", "unrelated-plugin"]),
            ["woocommerce"])

    def test_unrelated_dependency(self):
        self.assertEqual(
            profiles.detect_profiles_from_header("contact-form-7"),
            [])

    def test_combined_helper_unions(self):
        self.assertEqual(
            profiles.detect_profile_for_slug(
                "my-addon", {"tags": ["woocommerce"]},
                requires_plugins="learnpress"),
            ["woocommerce", "lms"])
        # Without a header the helper equals detect_profiles.
        self.assertEqual(
            profiles.detect_profile_for_slug("tutor-lms", {}),
            ["lms"])


class TestConfirmProfiles(unittest.TestCase):
    def test_header_can_only_add(self):
        record = profiles.confirm_profiles(["woocommerce"], "learnpress")
        self.assertEqual(record["detected"], ["woocommerce"])
        self.assertEqual(record["from_header"], ["lms"])
        self.assertEqual(record["confirmed"], ["woocommerce", "lms"])
        self.assertEqual(record["requires_plugins"], ["learnpress"])

    def test_no_header_keeps_detected(self):
        record = profiles.confirm_profiles(["lms"], None)
        self.assertEqual(record["confirmed"], ["lms"])
        self.assertEqual(record["from_header"], [])
        self.assertEqual(record["requires_plugins"], [])

    def test_empty_header_keeps_detected(self):
        record = profiles.confirm_profiles(["woocommerce"], "")
        self.assertEqual(record["confirmed"], ["woocommerce"])


class TestLmsConflict(unittest.TestCase):
    def test_no_lms_requested_no_conflict(self):
        check = lab_profiles.lms_conflict([], ["woocommerce"])
        self.assertFalse(check["conflict"])
        self.assertEqual(check["action"], "apply")

    def test_target_is_learnpress_no_conflict(self):
        check = lab_profiles.lms_conflict(
            [], ["lms"], target_slug="learnpress")
        self.assertFalse(check["conflict"])
        self.assertEqual(check["action"], "apply")

    def test_target_is_other_lms_conflicts(self):
        for slug in ("tutor-lms", "lifterlms", "learndash"):
            check = lab_profiles.lms_conflict(
                [], ["lms"], target_slug=slug)
            self.assertTrue(check["conflict"], slug)
            self.assertEqual(check["action"], "skip", slug)
            self.assertIn("overlapping", check["reason"], slug)

    def test_already_applied_reuses(self):
        check = lab_profiles.lms_conflict(
            ["lms"], ["lms"], target_slug="tutor-lms",
            lms_source="learnpress")
        self.assertFalse(check["conflict"])
        self.assertEqual(check["action"], "reuse")

    def test_header_lms_source_conflicts(self):
        check = lab_profiles.lms_conflict(
            [], ["lms"], target_slug="my-addon",
            requires_plugins="tutor-lms")
        self.assertTrue(check["conflict"])
        self.assertEqual(check["action"], "skip")


class TestDecideMultisite(unittest.TestCase):
    def test_already_network_skips(self):
        self.assertEqual(
            lab_profiles.decide_multisite(
                True, True, already_network=True, prompted_before=False),
            "skip")

    def test_allow_auto_converts_without_prompt(self):
        self.assertEqual(
            lab_profiles.decide_multisite(True, False), "convert")
        self.assertEqual(
            lab_profiles.decide_multisite(True, True), "convert")

    def test_non_interactive_never_silently_converts(self):
        self.assertEqual(
            lab_profiles.decide_multisite(False, False), "skip")

    def test_interactive_first_time_prompts(self):
        self.assertEqual(
            lab_profiles.decide_multisite(False, True), "prompt")

    def test_prompted_before_does_not_prompt_again(self):
        self.assertEqual(
            lab_profiles.decide_multisite(
                False, True, prompted_before=True), "skip")


class TestMultisitePrompt(unittest.TestCase):
    def test_default_is_no(self):
        self.assertFalse(
            lab_profiles.prompt_multisite_convert(
                input_fn=lambda prompt: "", print_fn=lambda *a: None))
        self.assertFalse(
            lab_profiles.prompt_multisite_convert(
                input_fn=lambda prompt: "n", print_fn=lambda *a: None))
        self.assertFalse(
            lab_profiles.prompt_multisite_convert(
                input_fn=lambda prompt: "maybe", print_fn=lambda *a: None))

    def test_explicit_yes(self):
        self.assertTrue(
            lab_profiles.prompt_multisite_convert(
                input_fn=lambda prompt: "y", print_fn=lambda *a: None))
        self.assertTrue(
            lab_profiles.prompt_multisite_convert(
                input_fn=lambda prompt: "YES", print_fn=lambda *a: None))

    def test_eof_declines(self):
        def _raise(prompt):
            raise EOFError
        self.assertFalse(
            lab_profiles.prompt_multisite_convert(
                input_fn=_raise, print_fn=lambda *a: None))


class TestApplyAutoProfiles(unittest.TestCase):
    def _apply(self, detected, state=None, **kwargs):
        installer = FakeInstaller()
        runner = FakeRunner()
        kwargs.setdefault("installer", installer)
        kwargs.setdefault("runner", runner)
        record = lab_profiles.apply_auto_profiles(
            detected, LAB_URL, state=(state if state is not None
                                      else _fresh_state()),
            **kwargs)
        return record, installer, runner

    def test_only_detected_profiles_applied(self):
        record, installer, _runner = self._apply(["woocommerce"])
        self.assertEqual(record["applied"], ["woocommerce"])
        self.assertEqual(installer.calls,
                         ["woocommerce", "woocommerce-gateway-stripe",
                          "woocommerce-paypal-payments"])
        self.assertFalse(record["failed"])
        self.assertFalse(record["network"])

    def test_nothing_detected_nothing_applied(self):
        record, installer, _runner = self._apply([])
        self.assertEqual(record["applied"], [])
        self.assertEqual(installer.calls, [])

    def test_already_applied_is_skipped_not_reinstalled(self):
        state = _fresh_state()
        state["applied"] = ["woocommerce"]
        record, installer, _runner = self._apply(["woocommerce"],
                                                  state=state)
        self.assertEqual(record["applied"], [])
        self.assertEqual(installer.calls, [])
        self.assertEqual(len(record["skipped"]), 1)
        self.assertIn("already applied",
                      record["skipped"][0]["reason"])

    def test_second_lms_refused(self):
        record, installer, _runner = self._apply(
            ["lms"], target_slug="tutor-lms")
        self.assertEqual(record["applied"], [])
        self.assertEqual(installer.calls, [])
        self.assertEqual(len(record["skipped"]), 1)
        self.assertIn("overlapping", record["skipped"][0]["reason"])

    def test_multisite_non_interactive_skipped(self):
        record, installer, runner = self._apply(
            ["multisite"], interactive=False)
        self.assertEqual(record["applied"], [])
        self.assertFalse(record["network"])
        self.assertEqual(
            [c for c in runner.calls if "multisite-convert" in c], [])

    def test_multisite_auto_converts_and_snapshots_first(self):
        calls = []

        def snapshot_fn(lab_url, wp_dir):
            calls.append(("snapshot", lab_url))
            return {"snapshot_dir": "/tmp/pre-multisite"}

        record, _installer, runner = self._apply(
            ["multisite"], allow_multisite_auto=True,
            snapshot_fn=snapshot_fn)
        self.assertEqual(record["applied"], ["multisite"])
        self.assertTrue(record["network"])
        self.assertEqual(record["snapshot_dir"], "/tmp/pre-multisite")
        self.assertEqual(calls, [("snapshot", LAB_URL)])
        self.assertEqual(
            len([c for c in runner.calls if "multisite-convert" in c]), 1)

    def test_multisite_prompt_yes_converts(self):
        record, _installer, runner = self._apply(
            ["multisite"], interactive=True,
            confirm_fn=lambda: True,
            snapshot_fn=lambda u, w: {"snapshot_dir": "/tmp/snap"})
        self.assertEqual(record["applied"], ["multisite"])
        self.assertTrue(record["network"])
        self.assertTrue(record["multisite_prompted"])

    def test_multisite_prompt_no_does_not_convert(self):
        record, _installer, runner = self._apply(
            ["multisite"], interactive=True,
            confirm_fn=lambda: False,
            snapshot_fn=lambda u, w: (_ for _ in ()).throw(
                AssertionError("snapshot must not run when declined")))
        self.assertEqual(record["applied"], [])
        self.assertFalse(record["network"])
        self.assertTrue(record["multisite_prompted"])
        self.assertEqual(
            [c for c in runner.calls if "multisite-convert" in c], [])

    def test_multisite_prompted_once_per_conversion(self):
        # First audit: prompted + declined. Second audit with the
        # same state: no second prompt (confirm_fn must not run).
        state = _fresh_state()
        first, _, _ = self._apply(["multisite"], state=state,
                                  interactive=True,
                                  confirm_fn=lambda: False)
        self.assertTrue(first["multisite_prompted"])
        calls = []
        second, _, _ = self._apply(
            ["multisite"], state=state, interactive=True,
            confirm_fn=lambda: calls.append("prompted") or True)
        self.assertEqual(calls, [])
        self.assertEqual(second["applied"], [])

    def test_snapshot_failure_aborts_conversion(self):
        def snapshot_fn(lab_url, wp_dir):
            raise RuntimeError("mysqldump not found")

        record, _installer, runner = self._apply(
            ["multisite"], allow_multisite_auto=True,
            snapshot_fn=snapshot_fn)
        self.assertEqual(record["applied"], [])
        self.assertFalse(record["network"])
        self.assertEqual(len(record["failed"]), 1)
        self.assertIn("snapshot failed", record["failed"][0]["detail"])
        self.assertEqual(
            [c for c in runner.calls if "multisite-convert" in c], [])

    def test_install_failure_recorded_not_raised(self):
        installer = FakeInstaller(fail_slugs={"learnpress"})
        record = lab_profiles.apply_auto_profiles(
            ["lms"], LAB_URL, state=_fresh_state(),
            installer=installer, runner=FakeRunner(),
            target_slug="my-addon")
        self.assertEqual(record["applied"], [])
        self.assertEqual(len(record["failed"]), 1)
        self.assertEqual(record["failed"][0]["profile"], "lms")

    def test_state_file_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "lab-profiles.json")
            state = lab_profiles.load_lab_profile_state(path)
            self.assertEqual(state["applied"], [])
            lab_profiles.save_lab_profile_state(
                {"applied": ["woocommerce"], "multisite_prompted": True,
                 "multisite_converted": False, "network": False,
                 "lms_source": None, "snapshot_dir": None}, path)
            reloaded = lab_profiles.load_lab_profile_state(path)
            self.assertEqual(reloaded["applied"], ["woocommerce"])
            self.assertTrue(reloaded["multisite_prompted"])

    def test_broken_state_file_means_nothing_applied(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "lab-profiles.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("{not json")
            self.assertEqual(
                lab_profiles.load_lab_profile_state(path)["applied"], [])


class TestOffSwitchSettings(unittest.TestCase):
    def test_defaults(self):
        self.assertTrue(settings_mod.load_auto_profiles({}))
        self.assertFalse(settings_mod.load_allow_multisite_auto({}))
        self.assertTrue(settings_mod.load_auto_profiles())
        self.assertFalse(settings_mod.load_allow_multisite_auto())

    def test_config_values(self):
        self.assertFalse(settings_mod.load_auto_profiles(
            {"lab": {"auto_profiles": False}}))
        self.assertTrue(settings_mod.load_allow_multisite_auto(
            {"lab": {"allow_multisite_auto": True}}))
        # Top-level fallback keys still work.
        self.assertFalse(settings_mod.load_auto_profiles(
            {"auto_profiles": False}))

    def test_toolconfig_defaults(self):
        self.assertEqual(
            toolconfig_mod.DEFAULT_CONFIG["lab"],
            {"auto_profiles": True, "allow_multisite_auto": False})
        config = toolconfig_mod.load_tool_config(path="/nonexistent.yaml")
        self.assertTrue(settings_mod.load_auto_profiles(config))
        self.assertFalse(settings_mod.load_allow_multisite_auto(config))

    def test_set_one_writes_both_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "config.yaml")
            with mock.patch.object(toolconfig_mod, "CONFIG_PATH", path):
                with redirect_stdout(io.StringIO()):
                    rc = settings_mod._set_one("lab.auto_profiles", "off")
                self.assertEqual(rc, 0)
                with redirect_stdout(io.StringIO()):
                    rc = settings_mod._set_one(
                        "lab.allow_multisite_auto", "on")
                self.assertEqual(rc, 0)
                config = toolconfig_mod.load_tool_config(path=path)
                self.assertFalse(
                    settings_mod.load_auto_profiles(config))
                self.assertTrue(
                    settings_mod.load_allow_multisite_auto(config))

    def test_set_one_rejects_bad_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "config.yaml")
            with mock.patch.object(toolconfig_mod, "CONFIG_PATH", path):
                with redirect_stdout(io.StringIO()):
                    rc = settings_mod._set_one("lab.auto_profiles",
                                               "maybe")
                self.assertEqual(rc, 2)

    def test_reset_restores_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "config.yaml")
            with mock.patch.object(toolconfig_mod, "CONFIG_PATH", path):
                with redirect_stdout(io.StringIO()):
                    settings_mod._set_one("lab.auto_profiles", "off")
                with redirect_stdout(io.StringIO()):
                    rc = settings_mod._reset()
                self.assertEqual(rc, 0)
                config = toolconfig_mod.load_tool_config(path=path)
                self.assertTrue(
                    settings_mod.load_auto_profiles(config))
                self.assertFalse(
                    settings_mod.load_allow_multisite_auto(config))


class TestHuntProfileField(unittest.TestCase):
    def _meta(self, slug, name="Test", installs=60000):
        return {"slug": slug, "name": name, "version": "1.0",
                "active_installs": installs,
                "last_updated": "2020-01-01", "changelog": ""}

    def test_evaluate_seed_carries_profile(self):
        ev = hunt_mod._evaluate_seed(
            "woocommerce-gateway-stripe",
            {"meta": self._meta("woocommerce-gateway-stripe"),
             "patchstack": {"patched": 2, "present": 0},
             "cves": []},
            category="high")
        self.assertEqual(ev["profile"], ["woocommerce"])

    def test_evaluate_seed_no_profile(self):
        ev = hunt_mod._evaluate_seed(
            "hello-dolly",
            {"meta": self._meta("hello-dolly", name="Hello Dolly"),
             "patchstack": {"patched": 2, "present": 0},
             "cves": []},
            category="high")
        self.assertEqual(ev["profile"], [])

    def test_record_round_trip_keeps_profile(self):
        ev = hunt_mod._evaluate_seed(
            "tutor-lms",
            {"meta": self._meta("tutor-lms", name="Tutor LMS"),
             "patchstack": {"patched": 1, "present": 0},
             "cves": []},
            category="high")
        record = hunt_mod._record_from_evaluation(ev)
        self.assertEqual(record["profile"], ["lms"])
        back = hunt_mod._evaluation_from_record("tutor-lms", record)
        self.assertEqual(back["profile"], ["lms"])

    def test_record_without_profile_redetects_from_slug(self):
        record = {"kind": "plugin", "category": "high",
                  "name": "LearnPress", "version": "1.0",
                  "installs": 60000, "patched": 1, "total_bugs": 0,
                  "cve_count": 0, "max_cve_cvss": None,
                  "last_disclosure": None, "vdp": "not confirmed",
                  "pool": "primary", "classification": "cold",
                  "filter_reason": None}
        ev = hunt_mod._evaluation_from_record("learnpress", record)
        self.assertEqual(ev["profile"], ["lms"])

    def test_shortlist_renders_profile_column(self):
        picks = [{"slug": "woocommerce-gateway-stripe",
                  "record": {"name": "Stripe Gateway",
                             "installs": 600000, "version": "1.0",
                             "patched": 1, "cve_count": 0,
                             "last_disclosure": None, "vdp": "none",
                             "classification": "cold",
                             "profile": ["woocommerce"]},
                  "source": "primary"}]
        text = hunt_mod._render_category_shortlist(
            "high", picks, {}, "2026-12-06", 1, 1)
        self.assertIn("Profile", text)
        self.assertIn("woocommerce", text)

    def test_shortlist_renders_none_profile_as_dash(self):
        picks = [{"slug": "hello-dolly",
                  "record": {"name": "Hello Dolly", "installs": 60000,
                             "version": "1.0", "patched": 1,
                             "cve_count": 0, "last_disclosure": None,
                             "vdp": "none", "classification": "cold",
                             "profile": []},
                  "source": "primary"}]
        text = hunt_mod._render_category_shortlist(
            "high", picks, {}, "2026-12-06", 1, 1)
        self.assertIn("| - |", text)


class TestQueueGrouping(unittest.TestCase):
    def test_groups_by_profile_setup_order(self):
        plan = queue_mod.plan_queue(
            ["hello-dolly", "tutor-lms", "woocommerce-gateway-stripe",
             "multisite-tool", "learnpress"])
        groups = queue_mod.group_queue_by_profile(plan)
        keys = [g["profile"] for g in groups]
        self.assertEqual(keys, ["woocommerce", "lms", "multisite",
                                "none"])
        by_key = {g["profile"]: [t["slug"] for t in g["targets"]]
                  for g in groups}
        self.assertEqual(by_key["woocommerce"],
                         ["woocommerce-gateway-stripe"])
        self.assertEqual(by_key["lms"], ["tutor-lms", "learnpress"])
        self.assertEqual(by_key["multisite"], ["multisite-tool"])
        self.assertEqual(by_key["none"], ["hello-dolly"])

    def test_grouping_keeps_within_group_order(self):
        plan = queue_mod.plan_queue(
            ["learnpress", "tutor-lms", "lifterlms"])
        groups = queue_mod.group_queue_by_profile(plan)
        self.assertEqual(len(groups), 1)
        self.assertEqual([t["slug"] for t in groups[0]["targets"]],
                         ["learnpress", "tutor-lms", "lifterlms"])

    def test_explicit_mapping_wins_over_slug(self):
        plan = queue_mod.plan_queue(["my-addon", "hello-dolly"])
        groups = queue_mod.group_queue_by_profile(
            plan, {"my-addon": ["woocommerce"]})
        keys = [g["profile"] for g in groups]
        self.assertEqual(keys, ["woocommerce", "none"])

    def test_multi_profile_target_gets_combined_group(self):
        plan = queue_mod.plan_queue(["woo-lms-bridge", "hello-dolly"])
        groups = queue_mod.group_queue_by_profile(
            plan, {"woo-lms-bridge": ["woocommerce", "lms"]})
        self.assertEqual(groups[0]["profile"], "woocommerce+lms")
        self.assertEqual(groups[-1]["profile"], "none")

    def test_render_groups(self):
        plan = queue_mod.plan_queue(["tutor-lms", "hello-dolly"])
        text = queue_mod.render_queue_groups(
            queue_mod.group_queue_by_profile(plan))
        self.assertIn("[lms]", text)
        self.assertIn("tutor-lms", text)
        self.assertIn("none (bare lab)", text)

    def test_run_queue_groups_and_prints_group_headers(self):
        # run_queue with a profile map: the subprocess is faked, and
        # the group order is woocommerce first even though the input
        # order was hello-dolly first.
        seen = []

        def fake_run(cmd, **kwargs):
            seen.append(cmd[-1])
            return mock.Mock(returncode=0)

        with mock.patch.object(queue_mod.subprocess, "run", fake_run), \
                mock.patch.object(queue_mod, "_read_audit_result",
                                  return_value={"version": "1.0",
                                                "verdict": "clean",
                                                "findings": 0}):
            with tempfile.TemporaryDirectory() as tmp:
                with redirect_stdout(io.StringIO()) as out:
                    results = queue_mod.run_queue(
                        ["hello-dolly", "woocommerce-gateway-stripe"],
                        audits_dir=tmp,
                        profiles_by_slug={
                            "woocommerce-gateway-stripe": ["woocommerce"],
                            "hello-dolly": []})
        self.assertEqual([r["slug"] for r in results],
                         ["woocommerce-gateway-stripe", "hello-dolly"])
        self.assertIn("applying woocommerce profile",
                      out.getvalue())


class TestCliFlags(unittest.TestCase):
    def test_flags_exist(self):
        from wpaudit import cli as cli_mod
        parser = cli_mod.build_parser()
        parsed = parser.parse_args(
            ["hello-dolly", "--skip-profile-auto",
             "--allow-multisite-auto"])
        self.assertTrue(parsed.skip_profile_auto)
        self.assertTrue(parsed.allow_multisite_auto)

    def test_flags_default_off(self):
        from wpaudit import cli as cli_mod
        parser = cli_mod.build_parser()
        parsed = parser.parse_args(["hello-dolly"])
        self.assertFalse(parsed.skip_profile_auto)
        self.assertFalse(parsed.allow_multisite_auto)


if __name__ == "__main__":
    unittest.main()
