"""Unit tests for the narrow-terminal rendering fix (v1.1 Task 1).

Covers: the compact banner band (51-58 cols) and the plain fallback
below 51 cols, ellipsis truncation of info-block values, and
full-screen rendering at 40/50/60 columns with no line exceeding
the width, no banner overlap, and aligned colons.

SAFE tests only: pure rendering functions with fake lab data and
dummy values. Nothing here touches a lab, sends a request, or opens
a terminal UI. The info-block render reads the (cached) live counts
from the repo data files, as the doctor self-test does.

Run:  python3 -m unittest tests.test_narrow -v   (from repo root)
"""

import io
import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import banner as banner_mod
from wpaudit import doctor_cli
from wpaudit import info_block as info_block_mod
from wpaudit.menu import ALL_MENUS, _main_title, render_menu
from wpaudit.ui import (format_kv_lines, terminal_size, truncate_ellipsis,
                        visible_length, write_frame)


def _plain_lines(text):
    return [re.sub(r"\x1b\[[0-9;]*m", "", line)
            for line in text.split("\n")]


class TestBannerBands(unittest.TestCase):
    def test_band_boundaries(self):
        # Bands from the measured art widths + 4-space margins:
        # large (53 wide) >= 61, compact (43 wide) 51-60, plain < 51.
        self.assertEqual(banner_mod.select_banner_variant(120), "large")
        self.assertEqual(banner_mod.select_banner_variant(80), "large")
        self.assertEqual(banner_mod.select_banner_variant(61), "large")
        self.assertEqual(banner_mod.select_banner_variant(60), "compact")
        self.assertEqual(banner_mod.select_banner_variant(59), "compact")
        self.assertEqual(banner_mod.select_banner_variant(58), "compact")
        self.assertEqual(banner_mod.select_banner_variant(55), "compact")
        self.assertEqual(banner_mod.select_banner_variant(51), "compact")
        self.assertEqual(banner_mod.select_banner_variant(50), "plain")
        self.assertEqual(banner_mod.select_banner_variant(40), "plain")
        self.assertEqual(banner_mod.select_banner_variant(30), "plain")

    def test_measured_widths_drive_the_bands(self):
        self.assertEqual(banner_mod.LARGE_BANNER_WIDTH, 53)
        self.assertEqual(banner_mod.COMPACT_BANNER_WIDTH, 43)
        self.assertEqual(banner_mod.LARGE_BANNER_MIN_COLUMNS, 61)
        self.assertEqual(banner_mod.COMPACT_BANNER_MIN_COLUMNS, 51)

    def test_compact_art_fits_51_columns_with_margins(self):
        # 43 cols of art + 4 + 4 margins = 51 <= 51.
        self.assertEqual(banner_mod.COMPACT_BANNER_WIDTH, 43)
        self.assertLessEqual(
            banner_mod.COMPACT_BANNER_WIDTH,
            51 - 2 * banner_mod.BANNER_MARGIN)

    def test_banner_fits_at_every_narrow_width(self):
        for width in (40, 45, 50, 55, 59, 60):
            for color in (False, True):
                text = banner_mod.banner_text(width, color=color)
                for line in _plain_lines(text):
                    self.assertLessEqual(
                        len(line), width,
                        "banner line exceeds %d cols: %r"
                        % (width, line))

    def test_compact_art_renders_intact(self):
        # Stripped art rows equal the compact font's lines, in order —
        # no overlap, no wrap mid-art.
        for width in (51, 55, 58):
            text = banner_mod.banner_text(width)
            lines = _plain_lines(text)
            art = []
            for line in lines:
                if line.startswith("wp-audit "):
                    break
                art.append(line)
            self.assertEqual(
                [line.strip() for line in art],
                [line.strip() for line in banner_mod.COMPACT_LINES])
            self.assertEqual(len(set(line.strip() for line in art)),
                             len(art), "duplicate art rows (overlap)")

    def test_plain_fallback_below_51(self):
        # Below 51 cols there is no mangled mini art: the banner is
        # the plain text "WP-AUDIT" on its own line.
        for width in (40, 45, 50):
            text = banner_mod.banner_text(width)
            lines = _plain_lines(text)
            self.assertEqual(lines[0], "WP-AUDIT")
            self.assertEqual(banner_mod.select_banner_variant(width),
                             "plain")

    def test_explicit_compact_steps_down_to_plain_when_narrow(self):
        # A submenu asks for "compact"; on a 50-col terminal it must
        # step down to plain, never overflow.
        text = banner_mod.banner_text(50, variant="compact")
        self.assertEqual(banner_mod.select_banner_variant(50), "plain")
        for line in _plain_lines(text):
            self.assertLessEqual(len(line), 50)

    def test_wide_bands(self):
        self.assertEqual(banner_mod.select_banner_variant(61), "large")
        self.assertEqual(banner_mod.select_banner_variant(120), "large")
        self.assertEqual(
            [line.strip() for line in banner_mod.banner_text(51)
             .split("\n")[:3]],
            [line.strip() for line in banner_mod.COMPACT_LINES])
        self.assertEqual(
            [line.strip() for line in banner_mod.banner_text(120)
             .split("\n")[:5]],
            [line.strip() for line in banner_mod.LARGE_LINES])


class TestTruncateEllipsis(unittest.TestCase):
    def test_fits_unchanged(self):
        self.assertEqual(truncate_ellipsis("abc", 10), "abc")
        self.assertEqual(truncate_ellipsis("abc", 3), "abc")

    def test_truncates_with_ellipsis(self):
        self.assertEqual(truncate_ellipsis("abcdefgh", 5), "abcd\u2026")
        self.assertEqual(len(truncate_ellipsis("abcdefgh", 5)), 5)

    def test_tiny_widths(self):
        self.assertEqual(truncate_ellipsis("abcdefgh", 1), "\u2026")
        self.assertEqual(truncate_ellipsis("abcdefgh", 0), "")

    def test_format_kv_lines_truncate(self):
        pairs = [("Repo", "github.com/21xthSerenade/wp-audit"),
                 ("Focus", "Low+Medium+High+Critical+Zero-day \u2022 "
                           "EN \u2022 Rate limit OFF")]
        lines = format_kv_lines(pairs, 40, overflow="truncate")
        # Exactly one line per item, each fits, truncated values end
        # with an ellipsis, colons stay aligned.
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertLessEqual(len(line), 40)
            self.assertTrue(line.endswith("\u2026"), line)
        cols = {line.index(":") for line in lines}
        self.assertEqual(len(cols), 1)

    def test_format_kv_lines_truncate_short_values_unchanged(self):
        pairs = [("Version", "v1.2.0"), ("Telegram", "Connected")]
        lines = format_kv_lines(pairs, 80, overflow="truncate")
        self.assertEqual(lines, ["  Version  : v1.2.0",
                                 "  Telegram : Connected"])

    def test_format_kv_lines_wrap_default_unchanged(self):
        # The default overflow mode still wraps with a hanging indent
        # (single pair "Repo": prefix is 2 + 4 + 3 = 9 columns).
        pairs = [("Repo", "github.com/21xthSerenade/wp-audit")]
        lines = format_kv_lines(pairs, 40)
        self.assertGreater(len(lines), 1)
        self.assertTrue(lines[1].startswith(" " * 9))
        self.assertEqual(lines[0], "  Repo : github.com/21xthSerenade/wp-aud")


class TestInfoBlockNarrow(unittest.TestCase):
    def test_no_line_exceeds_width(self):
        for width in (40, 50, 60):
            text = info_block_mod.render_info_block(
                width, lab_status=doctor_cli.FAKE_LAB_STATUS)
            for line in text.split("\n"):
                self.assertLessEqual(len(line), width,
                                     "info-block line exceeds %d: %r"
                                     % (width, line))

    def test_one_line_per_item_no_continuation(self):
        for width in (40, 50, 60):
            text = info_block_mod.render_info_block(
                width, lab_status=doctor_cli.FAKE_LAB_STATUS)
            for line in text.split("\n"):
                self.assertRegex(line, r"^  [A-Za-z ]+ : ",
                                 "continuation line at %d: %r"
                                 % (width, line))

    def test_colons_aligned(self):
        for width in (40, 50, 60):
            text = info_block_mod.render_info_block(
                width, lab_status=doctor_cli.FAKE_LAB_STATUS)
            cols = set()
            for line in text.split("\n"):
                for index, char in enumerate(line):
                    if char == ":":
                        cols.add(index)
            self.assertEqual(len(cols), 1,
                             "colons at %s at width %d"
                             % (sorted(cols), width))

    def test_long_values_end_with_ellipsis_when_cut(self):
        text = info_block_mod.render_info_block(
            40, lab_status=doctor_cli.FAKE_LAB_STATUS)
        by_key = {}
        for line in text.split("\n"):
            match = re.match(r"^  ([A-Za-z ]+?) +: (.*)$", line)
            self.assertIsNotNone(match, line)
            by_key[match.group(1).strip()] = match.group(2)
        # Repo (34 chars) and Focus do not fit in 27 value columns.
        self.assertTrue(by_key["Repo"].endswith("\u2026"), by_key["Repo"])
        self.assertTrue(by_key["Focus"].endswith("\u2026"),
                        by_key["Focus"])
        # Short values are untouched (no ellipsis).
        self.assertFalse(by_key["Version"].endswith("\u2026"))
        self.assertFalse(by_key["Telegram"].endswith("\u2026"))

    def test_colored_form_fits_too(self):
        for width in (40, 50, 60):
            text = info_block_mod.render_info_block(
                width, color=True, lab_status=doctor_cli.FAKE_LAB_STATUS)
            for line in _plain_lines(text):
                self.assertLessEqual(len(line), width)


class TestFullScreenNarrow(unittest.TestCase):
    def test_main_menu_screen_fits_at_narrow_widths(self):
        for width in (40, 50, 60):
            title = "%s\n%s" % (
                banner_mod.banner_text(width),
                info_block_mod.render_info_block(
                    width, lab_status=doctor_cli.FAKE_LAB_STATUS))
            text = render_menu(ALL_MENUS["main"](), 0, width, 10,
                               title=title)
            for line in _plain_lines(text):
                self.assertLessEqual(visible_length(line), width,
                                     "menu line exceeds %d: %r"
                                     % (width, line))

    def test_doctor_narrow_check_passes(self):
        failures = []
        description = doctor_cli._check_narrow(failures)
        self.assertEqual(failures, [], description)


class TestRawModeFrame(unittest.TestCase):
    def test_write_frame_converts_lf_to_crlf(self):
        buf = io.StringIO()
        write_frame(buf, "AAA\nBBB\nCCC\n")
        self.assertEqual(buf.getvalue(), "AAA\r\nBBB\r\nCCC\r\n")

    def test_write_frame_never_doubles_carriage_return(self):
        buf = io.StringIO()
        write_frame(buf, "AAA\r\nBBB\n")
        self.assertEqual(buf.getvalue(), "AAA\r\nBBB\r\n")

    def test_write_frame_passes_plain_text_through(self):
        buf = io.StringIO()
        write_frame(buf, "no-newline")
        self.assertEqual(buf.getvalue(), "no-newline")


class TestCompactTitle(unittest.TestCase):
    def test_full_title_at_120x50(self):
        text = _main_title(120, 50, False,
                           lab_status=doctor_cli.FAKE_LAB_STATUS)
        self.assertIn("Payloads", text)
        self.assertIn("Lab", text)
        self.assertGreaterEqual(len(text.split("\n")), 15)

    def test_compact_title_on_short_terminal(self):
        full = _main_title(120, 50, False,
                           lab_status=doctor_cli.FAKE_LAB_STATUS)
        compact = _main_title(60, 25, False,
                              lab_status=doctor_cli.FAKE_LAB_STATUS)
        self.assertLess(len(compact.split("\n")),
                        len(full.split("\n")))
        self.assertIn("wp-audit", compact)
        self.assertIn("Lab", compact)
        self.assertNotIn("Payloads", compact)

    def test_compact_info_block_keeps_four_lines(self):
        text = info_block_mod.render_info_block(
            80, lab_status=doctor_cli.FAKE_LAB_STATUS, compact=True)
        lines = _plain_lines(text)
        self.assertEqual(len(lines), 4)
        keys = [line.split(":")[0].strip() for line in lines]
        self.assertEqual(keys, ["Version", "Lab", "Audits", "Focus"])

    def test_compact_title_leaves_room_for_menu(self):
        for width, height in ((60, 25), (50, 30), (40, 24)):
            text = _main_title(width, height, False,
                               lab_status=doctor_cli.FAKE_LAB_STATUS)
            rows_left = height - len(text.split("\n")) - 6
            self.assertGreaterEqual(rows_left, 5,
                                    "compact title at %dx%d leaves %d rows"
                                    % (width, height, rows_left))


class TestTerminalSize(unittest.TestCase):
    def test_size_from_tty(self):
        size = os.terminal_size((100, 40))
        with mock.patch("os.get_terminal_size", return_value=size):
            self.assertEqual(terminal_size(), (100, 40))

    def test_does_not_depend_on_shutil_name(self):
        # Regression: some Python builds spell the shutil helper
        # get_terminal_size, so shutil.getterminal_size raises
        # AttributeError — the size must still come from the tty,
        # never silently fall back to 80x24.
        size = os.terminal_size((63, 27))
        with mock.patch("os.get_terminal_size", return_value=size), \
                mock.patch("shutil.getterminal_size",
                           side_effect=AttributeError("no such name"),
                           create=True):
            self.assertEqual(terminal_size(), (63, 27))

    def test_env_fallback_when_no_tty(self):
        with mock.patch("os.get_terminal_size",
                        side_effect=OSError("no tty")), \
                mock.patch.dict(os.environ,
                                {"COLUMNS": "63", "LINES": "27"},
                                clear=False):
            self.assertEqual(terminal_size(), (63, 27))

    def test_default_fallback_when_nothing_known(self):
        env = {k: v for k, v in os.environ.items()
               if k not in ("COLUMNS", "LINES")}
        with mock.patch("os.get_terminal_size",
                        side_effect=OSError("no tty")), \
                mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(terminal_size(), (80, 24))

    def test_minimum_clamp(self):
        size = os.terminal_size((20, 5))
        with mock.patch("os.get_terminal_size", return_value=size):
            self.assertEqual(terminal_size(), (40, 10))


if __name__ == "__main__":
    unittest.main()
