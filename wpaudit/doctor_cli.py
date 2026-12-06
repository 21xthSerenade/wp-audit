"""wp-audit — CLI self-test: `wp-audit doctor` (spec #12 + #13).

Headless/DRY-RUN only: renders EVERY menu (main + lab + settings +
results + stats + clean) at 80x24, 120x40, 60x10, 50x10 and 40x10 —
including the banner + info block, with FAKE lab data (no network,
no lab touches) — and asserts:

* no exceptions while rendering,
* no line exceeds the terminal width (visible length, ANSI excluded),
* at least 3 menu rows visible,
* every button has a non-empty label and a value that maps to a real
  action (``command`` in ``cli.COMMANDS`` + ``"audit"``; ``submenu``
  in ``menu.ALL_MENUS``; ``{"menu": "audit"}``; ``{"help": True}``;
  ``{"quit": True}`` / ``{"back": True}``),
* the banner uses the correct font per width band (large >= 120,
  medium 80–119, compact 60–79, mini 40–59, plain below 40), fits
  inside the 4-space margins on both sides, never overflows, and
  renders intact (stripped art rows equal the font's lines, no
  overlap / wrap mid-art),
* every info-block count equals the LIVE count recomputed from its
  source file in this test (this is what catches hardcoded counts),
* the info block is SINGLE COLUMN with all ``:`` separators at the
  SAME column index (spec #15) at 80, 120, 60, 50 and 40 columns,
  one line per item (long values truncate with an ellipsis, never
  wrap mid-value onto column 0),
* the key parser handles arrows, Enter, Esc, q, digits, Ctrl+C and
  pasted multi-key sequences.

``run_cli_selftest()`` returns ``(passed, failures)``;
``cmd_doctor(args)`` prints PASS/FAIL per check + an overall
verdict and returns 0/1.  It is wired by the coordinator into
``cli.py`` as the ``doctor`` command (see the wiring snippet in the
build report) — this module never touches ``cli.py`` itself.
"""

import io
import json
import os
import re

from .banner import banner_text
from .info_block import (DATA_DIR, get_cached_counts, render_info_block)
from .menu import (ALL_MENUS, MenuItem, parse_key_stream, render_menu,
                   run_menu)
from .ui import (get_clear_sequence, clear_screen, terminal_size,
                 visible_length, wrap_text)

# Fake lab status used by every headless render (no network, no lab).
FAKE_LAB_STATUS = {"wordpress": True, "mariadb": True, "php": False}

_CELL_RE = re.compile(r"\d+\) ")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(text):
    return _ANSI_RE.sub("", text or "")


def _check_lines_fit(text, width):
    """Every line's visible length must fit within ``width``."""
    bad = [line for line in text.split("\n")
           if visible_length(line) > width]
    return bad


def _count_menu_rows(text):
    """Number of rendered menu-area rows: menu cells PLUS the
    "more above" / "more below" indicator lines.

    Cantarella counts the window height this way: with max_rows=3 a
    long list shows 2 items + 1 indicator = 3 menu-area rows.  The
    "at least 3 rows" rule is about that window height, not about
    item cells alone.
    """
    plain = _strip_ansi(text)
    cells = sum(len(_CELL_RE.findall(line)) for line in plain.split("\n"))
    indicators = sum(1 for line in plain.split("\n")
                     if "more above" in line or "more below" in line)
    return cells + indicators


# ---------------------------------------------------------------------------
# Action validation
# ---------------------------------------------------------------------------

def validate_action(value):
    """Check one MenuItem value maps to a real action.

    Returns ``(ok, reason)``.  Underscore-prefixed keys are
    placeholders the menu resolves by prompting (``_toggle``,
    ``_prompt_value``, ``_prompt_slug``, ``_prompt_bounty``) and are
    ignored here — the ``command`` they carry is still validated.
    """
    if not isinstance(value, dict) or not value:
        return False, "empty action value"
    # Lazy import: cli.py imports this module lazily, so importing
    # COMMANDS at module top would risk a circular import.
    from .cli import COMMANDS, _EXTRA_COMMANDS
    # COMMANDS is the first-token list; _EXTRA_COMMANDS (history,
    # telegram, config, selftest, portfolio, replay, learn, compare)
    # is dispatched by main() too — all of them are real commands.
    real_commands = set(COMMANDS) | set(_EXTRA_COMMANDS) | {"audit"}
    if "command" in value:
        command = value.get("command")
        if command not in real_commands:
            return False, "unknown command %r" % (command,)
        args = value.get("args")
        if args is not None and not isinstance(args, list):
            return False, "args must be a list"
        return True, ""
    if "submenu" in value:
        name = value.get("submenu")
        if name not in ALL_MENUS:
            return False, "unknown submenu %r" % (name,)
        return True, ""
    if value.get("menu") == "audit":
        return True, ""
    if value.get("help") is True:
        return True, ""
    if value.get("quit") is True or value.get("back") is True:
        return True, ""
    return False, "value %r maps to no real action" % (value,)


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------

def _check_banner(failures):
    from .banner import (BANNER_MARGIN, COMPACT_LINES, LARGE_LINES,
                         MEDIUM_LINES, MINI_LINES, select_banner_variant)
    # Font band boundaries (spec #14 + narrow mini band).
    expected = {30: "plain", 39: "plain", 40: "mini", 50: "mini",
                55: "mini", 59: "mini", 60: "compact",
                79: "compact", 80: "medium", 100: "medium",
                119: "medium", 120: "large", 160: "large"}
    for width, want in sorted(expected.items()):
        got = select_banner_variant(width)
        if got != want:
            failures.append("banner variant at %d cols is %r, expected %r"
                            % (width, got, want))
    art_rows = {"large": 5, "medium": 10, "compact": 3, "mini": 3}
    expected_lines = {"large": LARGE_LINES, "medium": MEDIUM_LINES,
                      "compact": COMPACT_LINES, "mini": MINI_LINES}
    for width in (40, 50, 60, 80, 120):
        for color in (False, True):
            try:
                text = banner_text(width, color=color)
            except Exception as exc:
                failures.append("banner %dx color=%s raised: %s"
                                % (width, color, exc))
                continue
            bad = _check_lines_fit(text, width)
            if bad:
                failures.append(
                    "banner %dx color=%s overflows: %r"
                    % (width, color, bad[0][:60]))
            lines = [_strip_ansi(line) for line in text.split("\n")]
            variant = select_banner_variant(width)
            if variant == "plain":
                if not lines or lines[0] != "wp-audit":
                    failures.append(
                        "banner %d should fall back to plain text" % width)
                continue
            # Art lines = lines before the version line.
            art = []
            for line in lines:
                if line.startswith("wp-audit "):
                    break
                art.append(line)
            if len(art) != art_rows[variant]:
                failures.append(
                    "banner %d (%s) has %d art rows, expected %d"
                    % (width, variant, len(art), art_rows[variant]))
            # Art integrity (no overlap / wrap mid-art): the stripped
            # art rows must equal the font's own lines, in order, and
            # no two rows may be identical (a wrapped render would
            # duplicate fragments across rows).
            stripped = [line.strip() for line in art]
            want_lines = [line.strip()
                          for line in expected_lines[variant]]
            if stripped != want_lines:
                failures.append(
                    "banner %d (%s) art does not match the %s font "
                    "(overlap or wrap mid-art): %r"
                    % (width, variant, variant, art[0][:40]
                       if art else ""))
            if len(set(stripped)) != len(stripped):
                failures.append(
                    "banner %d (%s) has duplicate art rows (overlap)"
                    % (width, variant))
            for line in art:
                # Margin rule: art starts >= 4 spaces in and ends
                # >= 4 spaces before the edge (line <= width - 4).
                leading = len(line) - len(line.lstrip(" "))
                if leading < BANNER_MARGIN:
                    failures.append(
                        "banner %d art line starts %d spaces in (< 4): %r"
                        % (width, leading, line[:40]))
                if len(line) > width - BANNER_MARGIN:
                    failures.append(
                        "banner %d art line is %d cols (> width - 4): %r"
                        % (width, len(line), line[:40]))
                # Art content itself fits inside the margins.
                if len(line.strip()) > width - 2 * BANNER_MARGIN:
                    failures.append(
                        "banner %d art content is %d cols "
                        "(> width - 8): %r"
                        % (width, len(line.strip()), line[:40]))
    return "banner: correct font per width band, 4-space margins, no overflow"


def _menu_title(name, width, color=False):
    """The title a menu is rendered with in the test.

    Main menu: full banner + info block with fake lab data.
    Submenus: compact banner (spec #13: every screen keeps the
    banner in compact form + the footer hints).
    """
    if name == "main":
        return "%s\n%s" % (
            banner_text(width, color=color),
            render_info_block(width, color=color,
                              lab_status=FAKE_LAB_STATUS))
    return banner_text(width, variant="compact", color=color)


def _check_menus(failures):
    for name, builder in sorted(ALL_MENUS.items()):
        try:
            items = builder()
        except Exception as exc:
            failures.append("menu %r build raised: %s" % (name, exc))
            continue
        if not items:
            failures.append("menu %r has no items" % name)
            continue
        for item in items:
            if not item.label or not str(item.label).strip():
                failures.append("menu %r has a button with no label"
                                % name)
            ok, reason = validate_action(item.value)
            if not ok:
                failures.append("menu %r button %r: %s"
                                % (name, item.label, reason))
        for width, height in ((80, 24), (120, 40), (60, 10), (50, 10),
                              (40, 10)):
            for color in ((False, True) if name == "main" else (False,)):
                try:
                    title = _menu_title(name, width, color=color)
                    text = render_menu(items, 0, width, height,
                                       title=title)
                except Exception as exc:
                    failures.append(
                        "menu %r render %dx%d color=%s raised: %s"
                        % (name, width, height, color, exc))
                    continue
                bad = _check_lines_fit(text, width)
                if bad:
                    failures.append(
                        "menu %r %dx%d color=%s overflows: %r"
                        % (name, width, height, color, bad[0][:60]))
                rows = _count_menu_rows(text)
                if rows < 3:
                    failures.append(
                        "menu %r %dx%d shows only %d rows (< 3)"
                        % (name, width, height, rows))
                # The footer hints must be present on every screen.
                # (Compare on whitespace-normalised text: the hints
                # wrap onto two lines on narrow terminals.)
                flat = " ".join(_strip_ansi(text).split())
                if "1-9 quick select" not in flat:
                    failures.append(
                        "menu %r %dx%d is missing the footer hints"
                        % (name, width, height))
        # Selected-row windowing: render with the selection at the end
        # of a long menu and confirm it stays visible (no exception,
        # still >= 3 rows, still fits).
        try:
            title = _menu_title(name, 80)
            text = render_menu(items, len(items) - 1, 80, 24, title=title)
            if _count_menu_rows(text) < 3:
                failures.append(
                    "menu %r with selection at the end shows < 3 rows"
                    % name)
            if _check_lines_fit(text, 80):
                failures.append(
                    "menu %r with selection at the end overflows" % name)
        except Exception as exc:
            failures.append("menu %r end-selection render raised: %s"
                            % (name, exc))
    return ("all %d menus render at 80x24/120x40/60x10/50x10/40x10, "
            "buttons map to real actions" % len(ALL_MENUS))


def _check_info_block_counts(failures):
    """Recompute every count from its source IN THIS TEST and compare
    with the cached counts — this catches hardcoded counts."""
    counts, _from_cache = get_cached_counts()
    live = {}
    try:
        with open(os.path.join(DATA_DIR, "tools.json"),
                  encoding="utf-8") as fh:
            live["tools"] = len(json.load(fh)["tools"])
        with open(os.path.join(DATA_DIR, "probe_library.json"),
                  encoding="utf-8") as fh:
            live["probes"] = len(json.load(fh)["probes"])
        with open(os.path.join(DATA_DIR, "attack_matrix.json"),
                  encoding="utf-8") as fh:
            live["vectors"] = len(json.load(fh)["vectors"])
        from . import exploits as exploits_mod
        from . import mutations as mutations_mod
        live["exploits"] = exploits_mod.count_exploits()
        live["tactics"] = mutations_mod.count_tactics("all")
        # Distinct payloads, recomputed independently: union of every
        # CONTEXT_PAYLOADS string + every canaries.json payload.
        payloads = set()
        for by_class in (exploits_mod.CONTEXT_PAYLOADS or {}).values():
            for items in (by_class or {}).values():
                payloads.update(p for p in (items or [])
                                if isinstance(p, str))
        with open(os.path.join(DATA_DIR, "canaries.json"),
                  encoding="utf-8") as fh:
            for entry in json.load(fh)["canaries"]:
                if isinstance(entry, dict):
                    payloads.update(p for p in
                                    (entry.get("payloads") or [])
                                    if isinstance(p, str))
        live["payloads"] = len(payloads)
    except Exception as exc:
        failures.append("info-block live recount raised: %s" % exc)
        return "info-block counts vs live recount (recount failed)"
    for key, value in live.items():
        if counts.get(key) != value:
            failures.append(
                "info-block count %r is %r, live recount says %r "
                "(hardcoded or stale cache?)" % (key, counts.get(key),
                                                 value))
    # The rendered block itself must fit; key presence is asserted
    # by _check_info_block_format (colon alignment included).
    for width in (40, 50, 60, 80, 120):
        try:
            text = render_info_block(width, color=False,
                                     lab_status=FAKE_LAB_STATUS)
        except Exception as exc:
            failures.append("info-block render %d raised: %s"
                            % (width, exc))
            continue
        bad = _check_lines_fit(text, width)
        if bad:
            failures.append("info-block %d overflows: %r"
                            % (width, bad[0][:60]))
    return "info-block counts equal the live recount (tools/probes/exploits/payloads/tactics/vectors)"


def _check_info_block_format(failures):
    """Spec #15: SINGLE COLUMN ONLY, aligned colons.

    For every rendered info block (80/120/40): all ``:`` separators
    are at the SAME column index, every item line is
    ``"  " + key padded + " : " + value``, and no line carries a
    second colon.  A colon off by even one column fails the check.
    """
    expected_keys = ("Version", "Author", "Repo", "Tools", "Probes",
                     "Exploits", "Payloads", "Tactics", "Vectors",
                     "Lab", "Audits", "Focus", "Telegram")
    for width in (40, 50, 60, 80, 120):
        try:
            text = render_info_block(width, color=False,
                                     lab_status=FAKE_LAB_STATUS)
        except Exception as exc:
            failures.append("info-block format %d raised: %s"
                            % (width, exc))
            continue
        lines = text.split("\n")
        # 0. One line per item: long values truncate with an
        # ellipsis, they never wrap onto a continuation line (a
        # continuation is what a narrow terminal re-wraps onto
        # column 0, mid-value).
        for line in lines:
            if not re.match(r"^  [A-Za-z ]+ : ", line):
                failures.append(
                    "info-block %d: unexpected continuation line "
                    "(value wrapped instead of truncating): %r"
                    % (width, line[:60]))
        # 1. All colons at exactly one column.
        cols = set()
        for line in lines:
            for index, char in enumerate(line):
                if char == ":":
                    cols.add(index)
        if len(cols) != 1:
            failures.append(
                "info-block %d: colons at columns %s — must be exactly "
                "one column" % (width, sorted(cols)))
        # 2. Item lines match "  Key : Value"; no line has 2 colons.
        for line in lines:
            if line.count(":") > 1:
                failures.append(
                    "info-block %d: line has %d colons: %r"
                    % (width, line.count(":"), line[:60]))
            if line.startswith("  ") and ":" in line:
                if not re.match(r"^  [A-Za-z ]+ : ", line):
                    failures.append(
                        "info-block %d: malformed item line: %r"
                        % (width, line[:60]))
        # 3. Every expected key is present, in group order.
        seen = [re.match(r"^  ([A-Za-z ]+?) +: ", line).group(1).strip()
                if re.match(r"^  ([A-Za-z ]+?) +: ", line) else None
                for line in lines]
        seen = [key for key in seen if key]
        for key in expected_keys:
            if key not in seen:
                failures.append("info-block %d is missing key %r"
                                % (width, key))
        order = [key for key in expected_keys if key in seen]
        if [key for key in seen if key in expected_keys] != order:
            failures.append("info-block %d: keys out of group order: %r"
                            % (width, seen))
    return ("info-block format: single column, colons aligned, one "
            "line per item at 80/120/60/50/40")


def _check_narrow(failures):
    """Narrow terminals (40/50/60 cols): the full main-menu screen —
    banner + info block + menu — must render clean.

    Asserts per width: no rendered line exceeds the width, the banner
    art renders intact (stripped art rows equal the mini/compact
    font's lines — no overlap, no wrap mid-art), and the info block
    keeps its colons aligned on exactly one column with one line per
    item (long values truncated with an ellipsis, never wrapped
    mid-value onto column 0).
    """
    from .banner import (COMPACT_LINES, MINI_LINES,
                         select_banner_variant)
    expected_art = {"mini": MINI_LINES, "compact": COMPACT_LINES}
    for width in (40, 50, 60):
        try:
            title = _menu_title("main", width, color=False)
            text = render_menu(ALL_MENUS["main"](), 0, width, 10,
                               title=title)
        except Exception as exc:
            failures.append("narrow %d full-screen render raised: %s"
                            % (width, exc))
            continue
        plain = _strip_ansi(text)
        bad = _check_lines_fit(plain, width)
        if bad:
            failures.append("narrow %d full screen overflows: %r"
                            % (width, bad[0][:60]))
        lines = plain.split("\n")
        # Banner art integrity: art rows (before the version line)
        # stripped must equal the font's lines, in order, with no
        # duplicate rows (overlap would duplicate fragments).
        variant = select_banner_variant(width)
        art = []
        for line in lines:
            if line.startswith("wp-audit "):
                break
            if line.strip() == "" or line.startswith("\x1b"):
                continue
            art.append(line)
        # The clear sequence is the first line; drop it if present.
        art = [line for line in art if "\x1b" not in line]
        want = [line.strip() for line in expected_art.get(variant, [])]
        got = [line.strip() for line in art]
        if variant in expected_art and got != want:
            failures.append(
                "narrow %d (%s) banner art is not intact "
                "(overlap or wrap mid-art): %r"
                % (width, variant, got[0][:40] if got else ""))
        if len(set(got)) != len(got):
            failures.append("narrow %d banner art has duplicate rows "
                            "(overlap)" % width)
        # Info block: colons at exactly one column, one line per item.
        block = render_info_block(width, color=False,
                                  lab_status=FAKE_LAB_STATUS)
        block_lines = block.split("\n")
        cols = set()
        for line in block_lines:
            for index, char in enumerate(line):
                if char == ":":
                    cols.add(index)
        if len(cols) != 1:
            failures.append(
                "narrow %d info-block colons at columns %s — must be "
                "exactly one column" % (width, sorted(cols)))
        for line in block_lines:
            if not re.match(r"^  [A-Za-z ]+ : ", line):
                failures.append(
                    "narrow %d info-block continuation line (value "
                    "wrapped instead of truncating): %r"
                    % (width, line[:60]))
            if line.count(":") > 1:
                failures.append(
                    "narrow %d info-block line has %d colons: %r"
                    % (width, line.count(":"), line[:60]))
    return ("narrow widths 40/50/60: banner + menus + info block fit, "
            "no overlap, colons aligned")


_KEY_CASES = [
    (b"\x1b[A", ["up"]),
    (b"\x1b[B", ["down"]),
    (b"\x1b[C", ["right"]),
    (b"\x1b[D", ["left"]),
    (b"\x1b[A\x1b[B", ["up", "down"]),  # pasted two-key burst
    (b"\r", ["enter"]),
    (b"\n", ["enter"]),
    (b"\x1b", ["back"]),               # lone ESC = back, not half-arrow
    (b"\x1b[", ["back"]),              # truncated ESC [ = back
    (b"q", ["quit"]),
    (b"5", ["digit:5"]),
    (b"\x03", ["interrupt"]),          # Ctrl+C
    (b"\x7f", ["backspace"]),
    (b"k", ["up"]),
    (b"j", ["down"]),
]


def _check_keys(failures):
    for raw, expected in _KEY_CASES:
        try:
            got = parse_key_stream(raw)
        except Exception as exc:
            failures.append("key parser %r raised: %s" % (raw, exc))
            continue
        if got != expected:
            failures.append("key parser %r -> %r, expected %r"
                            % (raw, got, expected))
    return "key parser: arrows/Enter/Esc/q/digit/Ctrl+C/pasted bursts"


def _check_ui_helpers(failures):
    # Clear-sequence cache: the same object on repeat calls.
    first = get_clear_sequence()
    second = get_clear_sequence()
    if first is not second:
        failures.append("clear sequence is not cached (different objects)")
    if first != "\x1b[2J\x1b[3J\x1b[H":
        failures.append("clear sequence is not the full clear")
    # clear_screen() writes nothing when stdout is not a tty.
    buffer = io.StringIO()
    if clear_screen(file=buffer) is not False or buffer.getvalue() != "":
        failures.append("clear_screen wrote escape codes to a non-tty")
    # wrap_text: long words break mid-word, no line exceeds width.
    lines = wrap_text("https://example.com/" + "a" * 100, 40)
    if any(len(line) > 40 for line in lines):
        failures.append("wrap_text overflows on a long word")
    if not lines:
        failures.append("wrap_text returned no lines")
    # terminal_size is clamped to at least 40x10.
    width, height = terminal_size()
    if width < 40 or height < 10:
        failures.append("terminal_size %dx%d below the 40x10 minimum"
                        % (width, height))
    # MenuItem without a value is a bug (must raise).
    try:
        MenuItem("No action", None)
        failures.append("MenuItem accepted an empty action value")
    except ValueError:
        pass
    # run_menu refuses a non-tty (this VM test run has no tty).
    try:
        run_menu(ALL_MENUS["main"]())
        failures.append("run_menu did not refuse a non-tty stdin")
    except RuntimeError:
        pass
    except Exception as exc:
        failures.append("run_menu raised %r instead of RuntimeError "
                        "on a non-tty" % (type(exc).__name__,))
    return "ui helpers: clear cache, non-tty safety, wrap, size clamp, MenuItem guard"


def _check_windowing(failures):
    from .menu import compute_menu_window, visible_menu_rows
    if visible_menu_rows(24, 6) < 3 or visible_menu_rows(10, 6) != 3:
        failures.append("visible_menu_rows does not guarantee >= 3 rows")
    window = compute_menu_window(9, 8, 4)
    if not (window["start"] <= 8 < window["end"]):
        failures.append("compute_menu_window hides the selected row: %r"
                        % (window,))
    window = compute_menu_window(3, 0, 10)
    if window != {"start": 0, "end": 3,
                  "has_above": False, "has_below": False}:
        failures.append("compute_menu_window short-list case wrong: %r"
                        % (window,))
    return "windowing: selection stays visible, >= 3 rows on short terminals"


CHECKS = [
    ("banner", _check_banner),
    ("menus", _check_menus),
    ("info-block counts", _check_info_block_counts),
    ("info-block format", _check_info_block_format),
    ("narrow widths", _check_narrow),
    ("key parser", _check_keys),
    ("ui helpers", _check_ui_helpers),
    ("windowing", _check_windowing),
]


def _run_checks_detailed():
    """Run every check; return [(name, description, [failures])]."""
    results = []
    for name, check in CHECKS:
        failures = []
        try:
            description = check(failures)
        except Exception as exc:
            failures.append("check %r crashed: %s" % (name, exc))
            description = ""
        results.append((name, description, failures))
    return results


def run_cli_selftest():
    """Run every headless CLI check.

    Returns ``(passed, failures)`` — ``passed`` True only when every
    check ran without a failure.  Never raises for a failed check;
    unexpected exceptions inside a check are recorded as failures.
    """
    results = _run_checks_detailed()
    failures = [f for _name, _desc, check_failures in results
                for f in check_failures]
    return (not failures), failures


def cmd_doctor(args=None):
    """`wp-audit doctor` handler: print PASS/FAIL per check + overall
    verdict, return 0/1.  ``args`` is accepted (and ignored) so the
    cli.py wiring can pass its parsed args through."""
    print("wp-audit doctor — CLI self-test (headless, no lab, no audit)")
    passed_all = True
    for name, description, check_failures in _run_checks_detailed():
        if check_failures:
            passed_all = False
            print("FAIL: %s" % name)
            for failure in check_failures:
                print("  FAIL: %s" % failure)
        else:
            print("PASS: %s — %s" % (name, description))
    print("CLI self-test: %s" % ("PASS" if passed_all else "FAIL"))
    return 0 if passed_all else 1
