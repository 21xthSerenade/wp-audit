"""Unit tests for audit presets (quick / full / deep).

SAFE tests only: pure functions with DUMMY data, scripted input()
for the menu flow, and the CLI parser. Nothing here sends a request
to any lab, downloads anything, or runs an audit/probe/exploit.

Run:  python3 -m unittest tests.test_presets -v   (from repo root)
"""

import builtins
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import cli as cli_mod
from wpaudit import menu as menu_mod
from wpaudit import presets as presets_mod
from wpaudit import settings as settings_mod

# Dummy matrix vectors: ids + priorities only, no real data.
DUMMY_VECTORS = [
    {"id": "vec-a", "priority": 5},
    {"id": "vec-b", "priority": 4},
    {"id": "vec-c", "priority": 5},
    {"id": "vec-d", "priority": 2},
    {"id": "vec-e", "priority": 3},
]


class TestPresetDefinitions(unittest.TestCase):
    def test_three_presets_exist(self):
        self.assertEqual(presets_mod.preset_names(),
                         ["quick", "full", "deep"])
        self.assertEqual(presets_mod.DEFAULT_PRESET, "full")

    def test_preset_budgets(self):
        self.assertEqual(presets_mod.preset_tactics("quick"), 10000)
        self.assertEqual(presets_mod.preset_tactics("full"), 50000)
        self.assertEqual(presets_mod.preset_tactics("deep"), 132125)
        # Budgets come from the same constants the --tactics flag uses.
        self.assertEqual(presets_mod.preset_tactics("full"),
                         settings_mod.DEFAULT_TACTICS_BUDGET)
        self.assertEqual(presets_mod.preset_tactics("deep"),
                         settings_mod.TACTICS_BUDGET_MAX)

    def test_preset_vector_modes(self):
        self.assertEqual(presets_mod.get_preset("quick")["vectors"], "core")
        self.assertEqual(presets_mod.get_preset("full")["vectors"],
                         "default")
        self.assertEqual(presets_mod.get_preset("deep")["vectors"], "all")

    def test_get_preset_case_insensitive_and_copy(self):
        preset = presets_mod.get_preset("QUICK")
        self.assertIsNotNone(preset)
        self.assertEqual(preset["tactics"], 10000)
        preset["tactics"] = 1  # mutating the copy must not leak
        self.assertEqual(presets_mod.get_preset("quick")["tactics"], 10000)
        self.assertIsNone(presets_mod.get_preset("bogus"))
        self.assertIsNone(presets_mod.get_preset(None))

    def test_unknown_preset_raises(self):
        with self.assertRaises(ValueError):
            presets_mod.preset_tactics("bogus")
        with self.assertRaises(ValueError):
            presets_mod.preset_vectors("bogus", "form",
                                       vectors=DUMMY_VECTORS)
        with self.assertRaises(ValueError):
            presets_mod.apply_preset("bogus")


class TestPresetVectors(unittest.TestCase):
    def test_core_vectors_are_top_priority_only(self):
        self.assertEqual(presets_mod.core_vector_ids(DUMMY_VECTORS),
                         ["vec-a", "vec-c"])

    def test_all_vectors_sorted_by_priority_then_id(self):
        self.assertEqual(presets_mod.all_vector_ids(DUMMY_VECTORS),
                         ["vec-a", "vec-c", "vec-b", "vec-e", "vec-d"])

    def test_preset_vectors_quick(self):
        self.assertEqual(
            presets_mod.preset_vectors("quick", "form",
                                       vectors=DUMMY_VECTORS),
            ["vec-a", "vec-c"])

    def test_preset_vectors_deep(self):
        self.assertEqual(
            presets_mod.preset_vectors("deep", "form",
                                       vectors=DUMMY_VECTORS),
            ["vec-a", "vec-c", "vec-b", "vec-e", "vec-d"])

    def test_preset_vectors_full_uses_default_vectors(self):
        default = ["vec-b", "vec-e"]
        self.assertEqual(
            presets_mod.preset_vectors("full", "form",
                                       vectors=DUMMY_VECTORS,
                                       default_vectors=default),
            default)

    def test_apply_preset_bundle(self):
        bundle = presets_mod.apply_preset("deep", "form",
                                          vectors=DUMMY_VECTORS)
        self.assertEqual(bundle["name"], "deep")
        self.assertEqual(bundle["tactics"], 132125)
        self.assertEqual(bundle["vectors"],
                         ["vec-a", "vec-c", "vec-b", "vec-e", "vec-d"])
        bundle = presets_mod.apply_preset("quick", "form",
                                          vectors=DUMMY_VECTORS)
        self.assertEqual(bundle["tactics"], 10000)
        self.assertEqual(bundle["vectors"], ["vec-a", "vec-c"])

    def test_real_matrix_core_is_top_tier(self):
        # Sanity on the REAL matrix (read-only): core must be the
        # priority-5 tier and a strict subset of all vectors.
        vectors = presets_mod._load_matrix_vectors()
        core = presets_mod.core_vector_ids(vectors)
        all_ids = presets_mod.all_vector_ids(vectors)
        self.assertTrue(core)
        self.assertTrue(set(core) < set(all_ids))
        by_id = {v["id"]: v for v in vectors}
        self.assertTrue(all(by_id[i]["priority"] == 5 for i in core))


class TestPresetChoiceNormalisation(unittest.TestCase):
    def test_empty_means_full(self):
        self.assertEqual(presets_mod.normalize_preset_choice(""), "full")
        self.assertEqual(presets_mod.normalize_preset_choice(None), "full")
        self.assertEqual(presets_mod.normalize_preset_choice("   "), "full")

    def test_case_and_whitespace(self):
        self.assertEqual(presets_mod.normalize_preset_choice("QUICK"),
                         "quick")
        self.assertEqual(presets_mod.normalize_preset_choice("  deep "),
                         "deep")

    def test_unknown_means_full(self):
        self.assertEqual(presets_mod.normalize_preset_choice("bogus"),
                         "full")


class TestMenuPresetPrompt(unittest.TestCase):
    def test_old_numeric_prompt_is_gone(self):
        path = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "wpaudit", "menu.py")
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("Tactics budget (1-132125", source)
        self.assertNotIn("empty = default 50000", source)
        # The preset prompt is there instead.
        self.assertIn("Preset (quick/full/deep)", source)
        self.assertIn("_prompt_preset", source)

    def _run_flow(self, answers):
        """Run run_audit_flow with scripted input(); restore input()."""
        script = iter(answers)
        real_input = builtins.input

        def fake_input(prompt=""):
            sys.stdout.write(prompt)
            return next(script)

        builtins.input = fake_input
        try:
            return menu_mod.run_audit_flow()
        finally:
            builtins.input = real_input

    def test_flow_deep_preset(self):
        # kind, slug, static-only, dry-run, severity, preset
        result = self._run_flow(["", "akismet", "n", "n", "", "deep"])
        self.assertEqual(result["command"], "audit")
        self.assertEqual(result["args"], ["akismet"])
        self.assertEqual(result["kwargs"]["preset"], "deep")
        self.assertEqual(result["kwargs"]["tactics"], "132125")
        self.assertEqual(result["kwargs"]["kind"], "plugin")
        self.assertFalse(result["kwargs"]["static_only"])
        self.assertFalse(result["kwargs"]["dry_run"])

    def test_flow_empty_preset_defaults_to_full(self):
        result = self._run_flow(["", "akismet", "n", "n", "", ""])
        self.assertEqual(result["kwargs"]["preset"], "full")
        self.assertEqual(result["kwargs"]["tactics"], "50000")

    def test_flow_quick_preset_and_severity(self):
        result = self._run_flow(["plugin", "hello-dolly", "y", "n",
                                 "medium+", "quick"])
        self.assertEqual(result["kwargs"]["preset"], "quick")
        self.assertEqual(result["kwargs"]["tactics"], "10000")
        self.assertEqual(result["kwargs"]["severity"], "medium+")
        self.assertTrue(result["kwargs"]["static_only"])

    def test_flow_eof_at_preset_backs_out(self):
        script = iter(["", "akismet", "n", "n", ""])
        real_input = builtins.input

        def fake_input(prompt=""):
            try:
                return next(script)
            except StopIteration:
                raise EOFError

        builtins.input = fake_input
        try:
            self.assertIsNone(menu_mod.run_audit_flow())
        finally:
            builtins.input = real_input


class TestCliPresetWiring(unittest.TestCase):
    def test_tactics_flag_unchanged(self):
        # The CLI --tactics flag parsing is untouched by the presets.
        self.assertEqual(settings_mod.parse_tactics_flag("max"), 132125)
        self.assertEqual(settings_mod.parse_tactics_flag("20000"), 20000)
        self.assertEqual(settings_mod.parse_tactics_flag(None), 50000)
        with self.assertRaises(ValueError):
            settings_mod.parse_tactics_flag("999999")

    def test_parser_accepts_preset_and_tactics(self):
        parser = cli_mod.build_parser()
        opts = parser.parse_args(["--preset", "deep", "akismet"])
        self.assertEqual(opts.preset, "deep")
        self.assertIsNone(opts.tactics)
        opts = parser.parse_args(["--tactics", "max", "akismet"])
        self.assertEqual(opts.tactics, "max")
        self.assertIsNone(opts.preset)
        opts = parser.parse_args(["akismet"])
        self.assertIsNone(opts.preset)
        self.assertIsNone(opts.tactics)

    def test_action_to_argv_maps_preset_and_tactics(self):
        argv = cli_mod._action_to_argv(
            {"command": "audit", "args": ["akismet"],
             "kwargs": {"kind": "plugin", "preset": "deep",
                        "tactics": "132125"}})
        self.assertIn("--preset", argv)
        self.assertIn("deep", argv)
        self.assertIn("--tactics", argv)
        self.assertIn("132125", argv)
        argv = cli_mod._action_to_argv(
            {"command": "audit", "args": ["akismet"],
             "kwargs": {"preset": "full", "tactics": "50000"}})
        self.assertIn("full", argv)

    def test_dry_run_shows_preset(self):
        # Plan only, no execution: --dry-run with a preset prints the
        # preset name and applies its vector set to the generic plan.
        opts = cli_mod.build_parser().parse_args(
            ["--preset", "deep", "--dry-run", "akismet"])
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            real_stdout = sys.stdout
            sys.stdout = out
            try:
                code = cli_mod._dry_run_plan(
                    "akismet", "plugin", opts, tmp, focus=None,
                    lang="en", max_time_seconds=None, quiet=False,
                    tactics_budget=132125)
            finally:
                sys.stdout = real_stdout
        self.assertEqual(code, 0)
        self.assertIn("Audit preset: deep", out.getvalue())

    def test_dry_run_unknown_preset_raises(self):
        opts = cli_mod.build_parser().parse_args(
            ["--preset", "bogus", "--dry-run", "akismet"])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                cli_mod._dry_run_plan("akismet", "plugin", opts, tmp,
                                      focus=None, lang="en",
                                      max_time_seconds=None, quiet=False,
                                      tactics_budget=132125)


if __name__ == "__main__":
    unittest.main()
