"""Unit tests for the interactive menu loop-back (CLI fix round).

Covers: after a menu action runs, the CLI returns to the main menu
instead of exiting (lab / settings / results / stats / clean / help
actions loop straight back; an audit pauses first so its output
stays readable before the screen clears).  Quit exits.  A
non-interactive invocation (argv given) still dispatches exactly
once and never shows the menu.

SAFE tests only: the menu and every handler are stubbed — nothing
here runs an audit, touches a lab, or opens a terminal UI.

Run:  python3 -m unittest tests.test_menu_loopback -v   (from repo root)
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import wpaudit.cli as cli_mod
import wpaudit.menu as menu_mod
from wpaudit import i18n as i18n_mod
from wpaudit.menu import render_menu
from wpaudit.ui import get_clear_sequence


class _MenuLoopTest(unittest.TestCase):
    """Drive cli.main([]) with a scripted menu + stubbed handlers."""

    def setUp(self):
        # cli.main() loads the tool config and sets the GLOBAL i18n
        # language from it — restore it afterwards, or every test
        # after this file that asserts English output fails.
        self._saved_lang = i18n_mod.get_lang()
        self.menu_calls = []
        self.handler_calls = []
        self.pause_calls = []
        self.script = []
        self._patches = []

        def fake_menu():
            self.menu_calls.append(1)
            return self.script.pop(0)

        self._patch(menu_mod, "run_main_menu", fake_menu)
        self._patch("wpaudit.events", "log_command",
                    lambda *args, **kwargs: True)
        # The first-run wizard would prompt on audit/queue/hunt.
        self._patch("wpaudit.init_wizard", "maybe_first_run_wizard",
                    lambda: None)

    def _patch(self, target, name, value):
        if isinstance(target, str):
            patcher = mock.patch(target + "." + name, value)
        else:
            patcher = mock.patch.object(target, name, value)
        patcher.start()
        self._patches.append(patcher)

    def tearDown(self):
        for patcher in reversed(self._patches):
            patcher.stop()
        i18n_mod.set_lang(self._saved_lang)

    def _stub_handler(self, command, code=0):
        def handler(rest, cfg):
            self.handler_calls.append((command, list(rest)))
            return code
        # patch.dict (a dict KEY), not patch.object (an attribute):
        # _dispatch looks the handler up with _COMMAND_HANDLERS.get.
        patcher = mock.patch.dict(cli_mod._COMMAND_HANDLERS,
                                  {command: handler})
        patcher.start()
        self._patches.append(patcher)
        return handler

    def _stub_audit(self, code=0):
        def audit(rest, cfg):
            self.handler_calls.append(("audit", list(rest)))
            return code
        self._patch(cli_mod, "_cmd_audit", audit)
        return audit

    def _stub_pause_input(self):
        def fake_input(prompt=""):
            self.pause_calls.append(prompt)
            return ""
        self._patch("builtins", "input", fake_input)


class TestMenuLoopBack(_MenuLoopTest):
    def test_lab_action_returns_to_menu(self):
        # Regression: the menu was single-shot — one lab action, then
        # the process exited instead of showing the menu again.
        self._stub_handler("lab")
        self.script = [{"command": "lab", "args": ["status"]},
                       {"command": "quit"}]
        code = cli_mod.main([])
        self.assertEqual(code, 0)
        self.assertEqual(len(self.menu_calls), 2,
                         "menu must be shown again after the lab action")
        self.assertEqual(self.handler_calls, [("lab", ["status"])])

    def test_each_submenu_action_loops_back(self):
        for command in ("lab", "settings", "results", "stats", "clean"):
            with self.subTest(command=command):
                self.menu_calls = []
                self.handler_calls = []
                self.script = [{"command": command, "args": []},
                               {"command": "quit"}]
                self._stub_handler(command)
                self.assertEqual(cli_mod.main([]), 0)
                self.assertEqual(len(self.menu_calls), 2)
                self.assertEqual(len(self.handler_calls), 1)

    def test_quit_exits_immediately(self):
        self.script = [{"command": "quit"}]
        self.assertEqual(cli_mod.main([]), 0)
        self.assertEqual(len(self.menu_calls), 1)
        self.assertEqual(self.handler_calls, [])

    def test_audit_pauses_then_returns_to_menu(self):
        # An audit loops back too — but only after a pause, so its
        # output stays readable before the redraw clears the screen.
        self._stub_audit()
        self._stub_pause_input()
        self.script = [{"command": "audit", "args": ["akismet"],
                        "kwargs": {}},
                       {"command": "quit"}]
        self.assertEqual(cli_mod.main([]), 0)
        self.assertEqual(self.handler_calls, [("audit", ["akismet"])])
        self.assertEqual(len(self.pause_calls), 1,
                         "audit must pause once before returning")
        self.assertEqual(len(self.menu_calls), 2)

    def test_theme_action_pauses_like_audit(self):
        self._stub_handler("theme")
        self._stub_pause_input()
        self.script = [{"command": "theme", "args": ["twentytwentyfour"],
                        "kwargs": {"kind": "theme"}},
                       {"command": "quit"}]
        self.assertEqual(cli_mod.main([]), 0)
        self.assertEqual(self.handler_calls,
                         [("theme", ["--kind", "theme",
                                     "twentytwentyfour"])])
        self.assertEqual(len(self.pause_calls), 1)
        self.assertEqual(len(self.menu_calls), 2)

    def test_non_interactive_does_not_loop(self):
        # argv given: exactly one dispatch, the menu never appears.
        self._stub_handler("lab")
        calls = self.menu_calls
        self.script = [{"command": "quit"}]
        self.assertEqual(cli_mod.main(["lab", "status"]), 0)
        self.assertEqual(calls, [])
        self.assertEqual(self.handler_calls, [("lab", ["status"])])

    def test_redraw_starts_with_full_clear(self):
        # The clean screen on loop-back: every menu render starts
        # with the full-clear sequence, so the stray newline the
        # menu writes when it leaves raw mode — and the action
        # output — are wiped by the next redraw.
        items = menu_mod.build_main_menu()
        text = render_menu(items, 0, 80, 24, title="WP-AUDIT")
        self.assertTrue(text.startswith(get_clear_sequence()))


if __name__ == "__main__":
    unittest.main()
