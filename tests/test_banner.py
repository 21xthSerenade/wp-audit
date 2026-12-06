"""Unit tests for the Cantarella-style banner restyle (v1.2 fix round).

Covers: variant selection at the boundary widths (50/51,
58/59), uniform centering (every art line shares the same left
padding, computed from the longest line), the plain fallback below
51 cols, and the no-overflow guarantee at 40/50/60/80/120 cols
rendered through the real code path (banner_text + _main_title +
render_menu).

SAFE tests only: pure rendering functions with fake lab data.
Nothing here touches a lab, sends a request, or opens a terminal
UI.

Run:  python3 -m unittest tests.test_banner -v   (from repo root)
"""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import banner as banner_mod
from wpaudit import doctor_cli
from wpaudit import info_block as info_block_mod
from wpaudit.menu import ALL_MENUS, _main_title, render_menu
from wpaudit.ui import visible_length


def _plain_lines(text):
    return [re.sub(r"\x1b\[[0-9;]*m", "", line)
            for line in text.split("\n")]


def _art_lines(text):
    """Art rows of a banner_text render (before the version line)."""
    lines = _plain_lines(text)
    art = []
    for line in lines:
        if line.startswith("wp-audit "):
            break
        art.append(line)
    return art


def _leading_spaces(line):
    return len(line) - len(line.lstrip(" "))


class TestBannerBoundaries(unittest.TestCase):
    def test_compact_band_edges(self):
        # Compact art is 43 wide; 43 + 4 + 4 margins = 51.
        self.assertEqual(banner_mod.select_banner_variant(50), "plain")
        self.assertEqual(banner_mod.select_banner_variant(51), "compact")
        self.assertEqual(banner_mod.select_banner_variant(58), "compact")

    def test_large_band_edges(self):
        # Large art is 51 wide; 51 + 4 + 4 margins = 59.
        self.assertEqual(banner_mod.select_banner_variant(58), "compact")
        self.assertEqual(banner_mod.select_banner_variant(59), "large")
        self.assertEqual(banner_mod.select_banner_variant(60), "large")

    def test_bands_come_from_measured_widths(self):
        self.assertEqual(banner_mod.LARGE_BANNER_WIDTH, 51)
        self.assertEqual(banner_mod.COMPACT_BANNER_WIDTH, 43)
        self.assertEqual(banner_mod.LARGE_BANNER_MIN_COLUMNS,
                         banner_mod.LARGE_BANNER_WIDTH
                         + 2 * banner_mod.BANNER_MARGIN)
        self.assertEqual(banner_mod.COMPACT_BANNER_MIN_COLUMNS,
                         banner_mod.COMPACT_BANNER_WIDTH
                         + 2 * banner_mod.BANNER_MARGIN)

    def test_no_band_selects_art_wider_than_the_terminal(self):
        # For every width, the selected art fits inside the margins.
        for width in range(10, 201):
            variant = banner_mod.select_banner_variant(width)
            lines = banner_mod._variant_lines(variant)
            if variant == "plain":
                continue
            art_width = max(len(line) for line in lines)
            self.assertLessEqual(
                art_width, width - 2 * banner_mod.BANNER_MARGIN,
                "variant %r art is %d cols at width %d"
                % (variant, art_width, width))


class TestBannerCentering(unittest.TestCase):
    def test_all_art_lines_share_one_padding(self):
        # Cantarella's centerLines approach: the pad comes from the
        # LONGEST line, so every row gets the same pad and the art's
        # internal alignment never shifts.  The pad for a row is its
        # leading spaces minus the raw art line's own leading
        # spaces (FIGlet rows start with blanks on some rows).
        cases = [(51, banner_mod.COMPACT_LINES),
                 (58, banner_mod.COMPACT_LINES),
                 (59, banner_mod.LARGE_LINES),
                 (80, banner_mod.LARGE_LINES),
                 (120, banner_mod.LARGE_LINES)]
        for width, raw_lines in cases:
            text = banner_mod.banner_text(width)
            art = _art_lines(text)
            self.assertEqual(len(art), len(raw_lines))
            pads = set()
            for rendered, raw in zip(art, raw_lines):
                pads.add(_leading_spaces(rendered)
                         - _leading_spaces(raw))
            self.assertEqual(len(pads), 1,
                             "uneven centering pads %s at %d: %r"
                             % (sorted(pads), width, art))
            self.assertGreaterEqual(min(pads), banner_mod.BANNER_MARGIN,
                                    "art starts inside the margin at %d"
                                    % width)

    def test_colored_form_centers_the_same(self):
        for width in (51, 59, 120):
            plain = _art_lines(banner_mod.banner_text(width))
            colored = _art_lines(banner_mod.banner_text(width, color=True))
            self.assertEqual(plain, colored)


class TestBannerPlainFallback(unittest.TestCase):
    def test_below_51_is_plain_text(self):
        for width in (10, 30, 40, 49, 50):
            text = banner_mod.banner_text(width)
            self.assertEqual(_plain_lines(text)[0], "WP-AUDIT")
            self.assertEqual(_art_lines(text), ["WP-AUDIT"])

    def test_explicit_large_steps_down_below_51(self):
        text = banner_mod.banner_text(40, variant="large")
        self.assertEqual(_plain_lines(text)[0], "WP-AUDIT")
        for line in _plain_lines(text):
            self.assertLessEqual(len(line), 40)


class TestBannerNoOverflow(unittest.TestCase):
    def test_no_banner_line_exceeds_width(self):
        for width in (40, 50, 60, 80, 120):
            for color in (False, True):
                text = banner_mod.banner_text(width, color=color)
                for line in _plain_lines(text):
                    self.assertLessEqual(
                        len(line), width,
                        "banner line exceeds %d cols: %r" % (width, line))

    def test_full_title_renders_within_width(self):
        for width in (40, 50, 60, 80, 120):
            for height in (10, 24, 50):
                title = _main_title(width, height, False,
                                    lab_status=doctor_cli.FAKE_LAB_STATUS)
                for line in title.split("\n"):
                    self.assertLessEqual(
                        len(line), width,
                        "title line exceeds %d cols at %dx%d: %r"
                        % (width, width, height, line))

    def test_full_menu_screen_within_width(self):
        for width in (40, 50, 60, 80, 120):
            title = "%s\n%s" % (
                banner_mod.banner_text(width),
                info_block_mod.render_info_block(
                    width, lab_status=doctor_cli.FAKE_LAB_STATUS))
            text = render_menu(ALL_MENUS["main"](), 0, width, 24,
                               title=title)
            for line in _plain_lines(text):
                self.assertLessEqual(
                    visible_length(line), width,
                    "menu line exceeds %d cols: %r" % (width, line))


class TestBannerArt(unittest.TestCase):
    def test_large_is_figlet_standard_blocks(self):
        # LARGE is the FIGlet Standard "WP-" block and "AUDIT" block
        # (pyfiglet 1.0.4, embedded) joined with one space — row
        # widths 45/47/50/51/42, 5 rows.
        self.assertEqual(len(banner_mod.LARGE_LINES), 5)
        self.assertEqual([len(line) for line in banner_mod.LARGE_LINES],
                         [45, 47, 50, 51, 42])
        for row, line in enumerate(banner_mod.LARGE_LINES):
            wp_part = banner_mod.LARGE_WP_PARTS[row]
            self.assertEqual(line[:wp_part - 1],
                             banner_mod._WP_LINES[row])
            self.assertEqual(line[wp_part:],
                             banner_mod._AUDIT_LINES[row])

    def test_color_split_never_cuts_a_letter(self):
        # The teal/white boundary sits at the gap column between the
        # two blocks on every row: the teal part is exactly the WP-
        # block plus one space, the white part exactly the AUDIT
        # block.
        self.assertEqual(banner_mod.LARGE_WP_PARTS, [17, 18, 23, 24, 15])
        self.assertEqual(banner_mod.COMPACT_WP_PART, 17)
        for row, line in enumerate(banner_mod.COMPACT_LINES):
            wp_part = banner_mod.COMPACT_WP_PART
            self.assertEqual(line[:wp_part - 1].rstrip(),
                             " ".join(seg[row] for seg in
                                      (banner_mod._CW, banner_mod._CP,
                                       banner_mod._CH)).rstrip())

    def test_compact_font_uses_only_solid_strokes(self):
        # Hand-drawn mini font: only | _ / \ and spaces, so it stays
        # legible in Termux at default DPI.
        allowed = set("|_/\\ ")
        for line in banner_mod.COMPACT_LINES:
            self.assertTrue(set(line) <= allowed,
                            "compact art uses other chars: %r" % line)
        self.assertEqual(len(banner_mod.COMPACT_LINES), 3)
        self.assertEqual([len(line) for line in banner_mod.COMPACT_LINES],
                         [43, 43, 43])

    def test_colored_form_strips_to_plain_form(self):
        for width in (40, 51, 59, 80, 120):
            plain = banner_mod.banner_text(width)
            colored = banner_mod.banner_text(width, color=True)
            self.assertEqual(
                [line for line in _plain_lines(colored)],
                plain.split("\n"))

    def test_doctor_banner_check_passes(self):
        failures = []
        description = doctor_cli._check_banner(failures)
        self.assertEqual(failures, [], description)


if __name__ == "__main__":
    unittest.main()
