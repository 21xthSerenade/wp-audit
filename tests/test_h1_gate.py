"""Unit tests for the HackerOne WP-plugin-only scope gate.

SAFE tests only: pure functions with DUMMY data and temp files.
Nothing here sends a request, downloads anything, or runs an
audit/probe/exploit.

Gate rule (user decision 2026-12-06): HackerOne mode covers
WordPress plugins that run in the local lab only (example:
Automattic). Airbnb, PayPal, Shopify, GitLab and any unknown
non-WordPress-plugin program are auto-rejected with a clear
message. The trial-report tracker (3 pooled allowance, refill on
Triaged/Resolved, 90-day pause) is unchanged — one test below
confirms its behaviour for an allowed program.

Run:  python3 -m unittest tests.test_h1_gate -v   (from repo root)
"""

import contextlib
import io
import json
import os
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import hackerone as h1
from wpaudit import h1ready

GATE_PHRASE = "HackerOne mode in wp-audit covers WordPress plugins"
REJECTED = ("airbnb", "paypal", "shopify", "gitlab")


class TestSwitchScopeGate(unittest.TestCase):
    def test_automattic_works(self):
        rules = h1.switch_scope("automattic")
        self.assertEqual(rules["slug"], "automattic")
        self.assertEqual(rules["name"], "Automattic")
        self.assertIn("assets", rules)

    def test_automattic_case_insensitive(self):
        self.assertEqual(h1.switch_scope("Automattic")["slug"],
                         "automattic")

    def test_non_wp_programs_rejected(self):
        for program in REJECTED:
            with self.subTest(program=program):
                with self.assertRaises(h1.ProgramOutOfScopeError) as ctx:
                    h1.switch_scope(program)
                self.assertIn(GATE_PHRASE, str(ctx.exception))
                self.assertIn("out of scope for this tool",
                              str(ctx.exception))

    def test_non_wp_programs_rejected_case_insensitive(self):
        with self.assertRaises(h1.ProgramOutOfScopeError):
            h1.switch_scope("Airbnb")

    def test_unknown_program_rejected(self):
        with self.assertRaises(h1.ProgramOutOfScopeError) as ctx:
            h1.switch_scope("some-new-program")
        self.assertIn(GATE_PHRASE, str(ctx.exception))

    def test_gate_helpers(self):
        self.assertTrue(h1.is_wp_plugin_program("automattic"))
        self.assertTrue(h1.is_wp_plugin_program(" Automattic "))
        for program in REJECTED + ("unknown-program",):
            self.assertFalse(h1.is_wp_plugin_program(program))
        h1.check_program_scope("automattic")  # no raise
        with self.assertRaises(h1.ProgramOutOfScopeError):
            h1.check_program_scope("gitlab")


class TestSpendGate(unittest.TestCase):
    def test_spend_rejected_for_non_wp_program(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "trials.json")
            with self.assertRaises(h1.ProgramOutOfScopeError) as ctx:
                h1.record_spend("shopify", "r-1", state_path=path)
            self.assertIn(GATE_PHRASE, str(ctx.exception))
            # Gate fires before any state is written.
            self.assertFalse(os.path.exists(path))

    def test_tracker_unchanged_for_allowed_program(self):
        # 3 pooled allowance, refill on Triaged/Resolved, 90-day pause
        # — behaviour for Automattic must be exactly as before.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "trials.json")
            self.assertEqual(h1.allowance(path)["remaining"], 3)
            spend = h1.record_spend("automattic", "r-1", state_path=path)
            self.assertTrue(spend["allowed"])
            self.assertEqual(spend["remaining"], 2)
            outcome = h1.record_outcome("r-1", "Triaged", state_path=path)
            self.assertEqual(outcome["remaining"], 3)
            self.assertIsNone(outcome["pause_until"])


class TestCmdHackeroneGate(unittest.TestCase):
    def _args(self, action, program, report_id="r-1"):
        return types.SimpleNamespace(h1_action=action, program=program,
                                     report_id=report_id, trials=None,
                                     outcome="Triaged",
                                     original_triaged=False)

    def test_scope_airbnb_rejected(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = h1.cmd_hackerone(self._args("scope", "airbnb"))
        self.assertEqual(code, 1)
        self.assertIn(GATE_PHRASE, buf.getvalue())

    def test_scope_automattic_ok(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = h1.cmd_hackerone(self._args("scope", "automattic"))
        self.assertEqual(code, 0)
        self.assertIn("Automattic", buf.getvalue())

    def test_spend_airbnb_rejected(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = h1.cmd_hackerone(self._args("spend", "paypal"))
        self.assertEqual(code, 1)
        self.assertIn(GATE_PHRASE, buf.getvalue())


class TestH1ReadyGate(unittest.TestCase):
    def _finding_folder(self, tmp, slug="jetpack"):
        folder = os.path.join(tmp, "results-%s" % slug, "medium", "F1")
        os.makedirs(folder)
        for name in h1ready.REQUIRED_FILES:
            with open(os.path.join(folder, name), "w",
                      encoding="utf-8") as fh:
                fh.write("dummy evidence\n")
        meta = {"slug": slug, "lab_confirmed": True, "cvss_score": 7.5}
        with open(os.path.join(folder, "finding.json"), "w",
                  encoding="utf-8") as fh:
            json.dump(meta, fh)
        return folder

    def test_gate_pass_automattic(self):
        status, _ = h1ready._check_program_gate("automattic")
        self.assertEqual(status, "pass")

    def test_gate_fail_non_wp(self):
        for program in REJECTED:
            with self.subTest(program=program):
                status, detail = h1ready._check_program_gate(program)
                self.assertEqual(status, "fail")
                self.assertIn(GATE_PHRASE, detail)

    def test_gate_fail_unknown(self):
        status, detail = h1ready._check_program_gate("new-program")
        self.assertEqual(status, "fail")
        self.assertIn(GATE_PHRASE, detail)

    def test_scope_check_rejects_non_wp(self):
        status, detail = h1ready._check_scope("jetpack", "gitlab")
        self.assertEqual(status, "fail")
        self.assertIn(GATE_PHRASE, detail)

    def test_scope_check_rejects_unknown(self):
        status, detail = h1ready._check_scope("jetpack", "new-program")
        self.assertEqual(status, "fail")
        self.assertIn(GATE_PHRASE, detail)

    def test_gate_fires_before_trial_budget(self):
        # Even with a healthy trial budget, a non-WP program must
        # fail on the FIRST check (program scope gate).
        with tempfile.TemporaryDirectory() as tmp:
            folder = self._finding_folder(tmp)
            trials = os.path.join(tmp, "trials.json")
            result = h1ready.check_readiness(
                [folder], program="airbnb", audits_dir=tmp,
                trials_path=trials)
            self.assertEqual(result["verdict"], "NOT READY")
            self.assertEqual(result["checks"][0]["name"],
                             "program scope gate (airbnb)")
            self.assertEqual(result["checks"][0]["status"], "fail")
            self.assertIn(GATE_PHRASE, result["checks"][0]["detail"])
            # Trial budget itself is fine — the gate, not the budget,
            # is what blocks it.
            budget = [c for c in result["checks"]
                      if c["name"] == "trial-report budget"][0]
            self.assertEqual(budget["status"], "pass")

    def test_automattic_ready_with_dummy_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = self._finding_folder(tmp)
            trials = os.path.join(tmp, "trials.json")
            result = h1ready.check_readiness(
                [folder], program="automattic", audits_dir=tmp,
                trials_path=trials)
            self.assertEqual(result["checks"][0]["status"], "pass")
            self.assertEqual(result["verdict"], "READY")


class TestBountyEstimateGate(unittest.TestCase):
    """Regression: bounty.py used to read PROGRAMS directly for
    estimates with no scope gate, so a non-WordPress-plugin program
    (Airbnb, PayPal, Shopify, GitLab) got a bounty range. The same
    WP-plugin-only gate as hackerone.py / h1ready.py now applies
    before any range is read. The trial-report tracker is untouched
    by this module — bounty.py never spends or refills reports."""

    def test_non_wp_programs_rejected_by_estimate(self):
        from wpaudit import bounty as bounty_mod
        for program in REJECTED:
            with self.subTest(program=program):
                with self.assertRaises(
                        h1.ProgramOutOfScopeError) as ctx:
                    bounty_mod.estimate("medium", program=program)
                self.assertIn(GATE_PHRASE, str(ctx.exception))

    def test_non_wp_programs_rejected_by_program_range(self):
        from wpaudit import bounty as bounty_mod
        with self.assertRaises(h1.ProgramOutOfScopeError):
            bounty_mod.program_range("shopify")

    def test_unknown_program_rejected(self):
        from wpaudit import bounty as bounty_mod
        with self.assertRaises(h1.ProgramOutOfScopeError) as ctx:
            bounty_mod.estimate("high", program="some-new-program")
        self.assertIn(GATE_PHRASE, str(ctx.exception))

    def test_automattic_estimate_unchanged(self):
        from wpaudit import bounty as bounty_mod
        low, high, note = bounty_mod.estimate("medium", cvss=5.0,
                                              program="automattic")
        self.assertEqual((low, high), (280, 370))
        self.assertIn("automattic", note)

    def test_bounty_cli_rejects_non_wp_program(self):
        from wpaudit import bounty as bounty_mod
        args = bounty_mod.build_bounty_parser().parse_args(
            ["paypal", "medium"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = bounty_mod.cmd_bounty(args)
        self.assertEqual(code, 2)
        self.assertIn(GATE_PHRASE, buf.getvalue())


if __name__ == "__main__":
    unittest.main()
