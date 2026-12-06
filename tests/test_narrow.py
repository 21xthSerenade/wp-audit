"""Unit tests for the narrow-terminal rendering fix (v1.1 Task 1).

Covers: the mini banner band (< 60 cols), ellipsis truncation of
info-block values, and full-screen rendering at 40/50/60 columns
with no line exceeding the width, no banner overlap, and aligned
colons.

SAFE tests only: pure rendering functions with fake lab data and
dummy values. Nothing here touches a lab, sends a request, or opens
a terminal UI. The info-block render reads the (cached) live counts
from the repo data files, as the doctor self-test does.

Run:  python3 -m unittest tests.test_narrow -v   (from repo root)
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import banner as banner_mod
from wpaudit import doctor_cli
from wpaudit import info_block as info_block_mod
from wpaudit.menu import ALL_MENUS, render_menu
from wpaudit.ui import format_kv_lines, truncate_ellipsis, visible_length


def _plain_lines(text):
    return [re.sub(r"\x1b\[[0-9;]*m", "", line)
            for line in text.split("\n")]


class TestMiniBannerBand(unittest.TestCase):
    def test_band_boundaries(self):
        self.assertEqual(banner_mod.select_banner_variant(120), "large")
        self.assertEqual(banner_mod.select_banner_variant(119), "medium")
        self.assertEqual(banner_mod.select_banner_variant(80), "medium")
        self.assertEqual(banner_mod.select_banner_variant(79), "compact")
        self.assertEqual(banner_mod.select_banner_variant(60), "compact")
        self.assertEqual(banner_mod.select_banner_variant(59), "mini")
        self.assertEqual(banner_mod.select_banner_variant(50), "mini")
        self.assertEqual(banner_mod.select_banner_variant(40), "mini")
        self.assertEqual(banner_mod.select_banner_variant(39), "plain")
        self.assertEqual(banner_mod.select_banner_variant(30), "plain")

    def test_mini_art_fits_40_columns_with_margins(self):
        # 31 cols of art + 4 + 4 margins = 39 <= 40.
        self.assertEqual(banner_mod.MINI_BANNER_WIDTH, 31)
        self.assertLessEqual(
            banner_mod.MINI_BANNER_WIDTH,
            40 - 2 * banner_mod.BANNER_MARGIN)

    def test_banner_fits_at_every_narrow_width(self):
        for width in (40, 45, 50, 55, 59, 60):
            for color in (False, True):
                text = banner_mod.banner_text(width, color=color)
                for line in _plain_lines(text):
                    self.assertLessEqual(
                        len(line), width,
                        "banner line exceeds %d cols: %r"
                        % (width, line))

    def test_mini_art_renders_intact(self):
        # Stripped art rows equal the mini font's lines, in order —
        # no overlap, no wrap mid-art.
        for width in (40, 50, 59):
            text = banner_mod.banner_text(width)
            lines = _plain_lines(text)
            art = []
            for line in lines:
                if line.startswith("wp-audit "):
                    break
                art.append(line)
            self.assertEqual(
                [line.strip() for line in art],
                [line.strip() for line in banner_mod.MINI_LINES])
            self.assertEqual(len(set(line.strip() for line in art)),
                             len(art), "duplicate art rows (overlap)")

    def test_explicit_compact_steps_down_to_mini_when_narrow(self):
        # A submenu asks for "compact"; on a 50-col terminal it must
        # step down to mini, never overflow.
        text = banner_mod.banner_text(50, variant="compact")
        self.assertEqual(banner_mod.select_banner_variant(50), "mini")
        for line in _plain_lines(text):
            self.assertLessEqual(len(line), 50)

    def test_wide_bands_unchanged(self):
        self.assertEqual(banner_mod.select_banner_variant(80), "medium")
        self.assertEqual(banner_mod.select_banner_variant(120), "large")
        self.assertEqual(
            [line.strip() for line in banner_mod.banner_text(80)
             .split("\n")[:10]],
            [line.strip() for line in banner_mod.MEDIUM_LINES])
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
        pairs = [("Version", "v0.1.0"), ("Telegram", "Connected")]
        lines = format_kv_lines(pairs, 80, overflow="truncate")
        self.assertEqual(lines, ["  Version  : v0.1.0",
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


if __name__ == "__main__":
    unittest.main()
