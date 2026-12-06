"""wp-audit — central UI palette + screen handling (spec #12).

Port of the Cantarella CLI interaction patterns
(``/tmp/cantarella-framework/packages/cli/src/ui.ts`` and
``uicache.ts``) to Python 3 stdlib — no Node, no prompt_toolkit, no
questionary.  Raw ANSI escapes only.

Palette: Hatsune Miku teal (#39C5BB, 57/197/187) is the primary accent.
There is no green anywhere in this file.

Every helper here is pure / headless-testable: functions that depend
on the terminal take ``width`` / ``height`` as parameters, and
``clear_screen()`` never emits escape codes when stdout is not a tty
(so piped output stays clean).
"""

import os
import re
import sys

# ---------------------------------------------------------------------------
# Palette (port of ui.ts)
# ---------------------------------------------------------------------------

TEAL = "\x1b[38;2;57;197;187m"
TEAL_BG = "\x1b[48;2;57;197;187m"
SOFT_CYAN = "\x1b[36m"
WHITE = "\x1b[37m"
# Spec #13 palette: White = primary text, Green = success / OK! /
# clean verdicts, Yellow = warnings / weak candidates / pending,
# Red = errors / High-Critical findings / failed checks, Teal =
# brand accent (headers, banner, selection highlight).
GREEN = "\x1b[32m"
YELLOW = "\x1b[33m"
RED = "\x1b[31m"
DIM = "\x1b[2m"
BLACK = "\x1b[30m"
BOLD = "\x1b[1m"
RESET = "\x1b[0m"

# Footer hints on EVERY screen (spec #13).
KEY_HINTS = "\u2191\u2193 move \u2022 Enter select \u2022 q quit \u2022 1-10 quick select"
KEY_HINTS_GRID = ("\u2190 \u2192 \u2191 \u2193 move \u2022 Enter select \u2022 "
                  "q quit \u2022 1-10 quick select")
PROMPT = "wp-audit > "

# Full terminal clear: clear the visible screen, clear the scrollback
# buffer, and move the cursor home.  Without the scrollback clear, old
# screens stay reachable by scrolling up in the terminal.
CLEAR_SCREEN_FULL = "\x1b[2J\x1b[3J\x1b[H"

# ---------------------------------------------------------------------------
# Clear-sequence cache (uicache.ts spirit)
# ---------------------------------------------------------------------------
# The clear sequence is a constant string, but it is resolved through a
# cache on first use so the menu engine never recomputes / re-reads it
# on every redraw — the same object is returned on every call.

_CLEAR_CACHE = {"sequence": None}


def get_clear_sequence():
    """Return the cached full-clear sequence (same object every call)."""
    if _CLEAR_CACHE["sequence"] is None:
        _CLEAR_CACHE["sequence"] = CLEAR_SCREEN_FULL
    return _CLEAR_CACHE["sequence"]


def write_frame(file, text):
    """Write a rendered menu frame to the live terminal.

    The interactive menu runs with the tty in raw mode
    (``tty.setraw``), which turns OPOST off — a bare ``"\\n"`` then
    only moves the cursor down without returning the carriage, so
    every line starts where the previous one ended (staircase) and
    long lines wrap mid-glyph.  Normalising each newline to
    ``"\\r\\n"`` makes the frame land exactly where the headless
    render puts it.  Input is expected to use ``"\\n"`` only (as
    ``render_menu`` produces); a stray ``"\\r\\n"`` is normalised
    first so the carriage return is never doubled.
    """
    out = file if file is not None else sys.stdout
    out.write((text or "").replace("\r\n", "\n").replace("\n", "\r\n"))


def clear_screen(file=None):
    """Write the cached clear sequence, but only on a real terminal.

    When stdout is piped / redirected (not a tty) nothing is written
    at all, so ``wp-audit ... | cat`` and log files never get escape
    codes.  ``file`` may be any object with ``write``/``isatty`` (a
    ``StringIO`` in tests is not a tty, so nothing is written).
    Returns True when the sequence was written, False otherwise.
    """
    out = file if file is not None else sys.stdout
    isatty = getattr(out, "isatty", None)
    try:
        tty = bool(isatty()) if callable(isatty) else False
    except Exception:
        tty = False
    if not tty:
        return False
    out.write(get_clear_sequence())
    out.flush()
    return True


# ---------------------------------------------------------------------------
# Terminal size
# ---------------------------------------------------------------------------

MIN_WIDTH = 40
MIN_HEIGHT = 10
DEFAULT_WIDTH = 80
DEFAULT_HEIGHT = 24


def terminal_size():
    """Return ``(columns, rows)`` clamped to at least 40x10.

    Queries the terminal directly with ``os.get_terminal_size`` on
    stdout, stderr, then stdin — the size the terminal actually
    reports, picked up fresh on every call so a resize is honoured.
    Falls back to the COLUMNS/LINES environment, then to 80x24
    when the size cannot be determined (piped output, no
    controlling terminal).  The minimum clamp guarantees the menu
    engine always has room for at least 3 menu rows.

    Deliberately NOT ``shutil.getterminal_size``: some Python
    builds spell it ``get_terminal_size`` instead, so calling the
    ``shutil`` name raises AttributeError and the size silently
    stuck at the 80x24 fallback on every terminal.
    """
    for fd in (1, 2, 0):
        try:
            size = os.get_terminal_size(fd)
        except (AttributeError, ValueError, OSError):
            continue
        return (max(MIN_WIDTH, int(size.columns)),
                max(MIN_HEIGHT, int(size.lines)))
    try:
        columns = int(os.environ.get("COLUMNS") or 0)
        rows = int(os.environ.get("LINES") or 0)
    except ValueError:
        columns = rows = 0
    if columns <= 0:
        columns = DEFAULT_WIDTH
    if rows <= 0:
        rows = DEFAULT_HEIGHT
    return (max(MIN_WIDTH, columns), max(MIN_HEIGHT, rows))


# ---------------------------------------------------------------------------
# ANSI-aware text helpers
# ---------------------------------------------------------------------------

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def visible_length(text):
    """Visible length of ``text`` — ANSI escape sequences do not count."""
    return len(_ANSI_RE.sub("", text or ""))


def truncate_ansi(text, max_visible):
    """Truncate styled text to ``max_visible`` visible chars.

    Escape sequences pass through whole and do not count towards the
    width, so a sequence is never cut in half.  The result always ends
    with RESET when any style was opened, so a cut style can never
    leak into the next line.
    """
    if max_visible <= 0:
        return ""
    visible = 0
    out = []
    opened = False
    i = 0
    text = text or ""
    while i < len(text) and visible < max_visible:
        if text[i] == "\x1b" and i + 1 < len(text) and text[i + 1] == "[":
            end = text.find("m", i)
            if end == -1:
                break
            seq = text[i:end + 1]
            out.append(seq)
            if seq != RESET:
                opened = True
            i = end + 1
            continue
        out.append(text[i])
        visible += 1
        i += 1
    if opened:
        out.append(RESET)
    return "".join(out)


def pad_ansi(text, width):
    """Pad (or truncate) styled text to exactly ``width`` visible cols."""
    visible = visible_length(text)
    if visible >= width:
        return truncate_ansi(text, width)
    return text + " " * (width - visible)


# ---------------------------------------------------------------------------
# Divider / footer / wrapping
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Aligned Key : Value lists (spec #15)
# ---------------------------------------------------------------------------

def truncate_ellipsis(text, max_len):
    """Truncate plain ``text`` to at most ``max_len`` visible columns.

    Fits unchanged when it already fits; otherwise the tail is cut
    and replaced with a single ellipsis character (``"…"``), so the
    result is exactly ``max_len`` columns and the reader can see the
    value was cut.  ``max_len <= 0`` returns ``""``; ``max_len == 1``
    returns just ``"…"``.  Plain text only — callers pass styled
    text through ``truncate_ansi`` instead.
    """
    text = text or ""
    max_len = max(0, int(max_len))
    if len(text) <= max_len:
        return text
    if max_len <= 0:
        return ""
    if max_len == 1:
        return "\u2026"
    return text[:max_len - 1] + "\u2026"


# ---------------------------------------------------------------------------
# Divider / footer / wrapping
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Aligned Key : Value lists (spec #15)
# ---------------------------------------------------------------------------

def format_kv_lines(pairs, width=None, indent=2, overflow="wrap"):
    """Format ``[(key, value), ...]`` as aligned ``Key : Value`` lines.

    Single column ONLY, one item per line (the two-column fallback
    from spec #14 is cancelled).  Every key is padded to the width of
    the LONGEST key in the block (computed dynamically), so all ``:``
    separators sit in exactly the same column::

        "  Version  : v1.2.0"
        "  Telegram : Connected"

    (2-space indent + key padded + ``" : "`` + value.)

    ``overflow`` decides what happens to a value that is too long
    for ``width``:

    * ``"wrap"`` (default) — the value wraps onto continuation lines
      indented under the value column; it never wraps mid-key and
      never adds a second column.  A single word longer than the
      room is broken mid-word.
    * ``"truncate"`` — the value is cut with an ellipsis
      (``truncate_ellipsis``) so the item stays on EXACTLY one line
      that fits within ``width``.  Nothing ever wraps mid-value onto
      column 0: on a narrow terminal a wrapped continuation is what
      the terminal itself would re-wrap onto column 0 when the
      rendered line is longer than the real screen.  The info block
      uses ``"truncate"`` for every line.

    Callers must not put ``":"`` in a value: any colon other than
    the separator breaks the alignment the doctor test asserts.
    Returns the lines (never empty when ``pairs`` is non-empty).
    Pure / headless-testable.
    """
    pairs = [(str(k), str(v)) for k, v in (pairs or [])]
    if not pairs:
        return []
    key_width = max(len(key) for key, _value in pairs)
    prefix_len = indent + key_width + 3  # "  " + key + " : "
    lines = []
    for key, value in pairs:
        prefix = " " * indent + key.ljust(key_width) + " : "
        if width is None or len(prefix) + len(value) <= width:
            lines.append((prefix + value).rstrip())
            continue
        if overflow == "truncate":
            room = max(1, width - len(prefix))
            lines.append(prefix + truncate_ellipsis(value, room))
            continue
        continuation = " " * prefix_len
        # Wrap the VALUE words; the first line carries the key.
        room_first = max(10, width - len(prefix))
        room_rest = max(10, width - len(continuation))
        words = value.split()
        current = ""
        first = True
        for word in words:
            room = room_first if first else room_rest
            if current == "":
                if len(word) <= room:
                    current = word
                else:
                    # Long word with no spaces: break it mid-word.
                    chunk_room = room
                    for i in range(0, len(word), chunk_room):
                        piece = word[i:i + chunk_room]
                        if first:
                            lines.append(prefix + piece)
                            first = False
                        else:
                            lines.append(continuation + piece)
                    current = ""
                continue
            if len(current) + 1 + len(word) <= room:
                current += " " + word
                continue
            if first:
                lines.append(prefix + current)
                first = False
            else:
                lines.append(continuation + current)
            current = ""
            if len(word) <= room_rest:
                current = word
            else:
                for i in range(0, len(word), max(10, room_rest)):
                    lines.append(continuation
                                 + word[i:i + max(10, room_rest)])
                current = ""
        if current != "":
            if first:
                lines.append(prefix + current)
            else:
                lines.append(continuation + current)
        if first:
            # Value was empty / only whitespace.
            lines.append(prefix.rstrip())
    return lines if lines else [""]


def divider(width=None, color=False):
    """A full-width ``-`` divider line.

    ``width`` defaults to the current terminal width.  With
    ``color=True`` the line is dim teal (as in Cantarella); the
    default is plain so headless rendering stays escape-free unless
    the caller asks for colour.
    """
    if width is None:
        width = terminal_size()[0]
    line = "-" * max(10, int(width))
    if color:
        return "%s%s%s%s" % (DIM, TEAL, line, RESET)
    return line


def key_hints_footer(hints=None):
    """Footer hint line, e.g. ``"↑↓ move • Enter select • q quit • 1-10 quick select"``.

    ``hints`` may be a list of hint strings (joined with ``" • "``) or
    a ready-made string.  With no argument the default menu hints are
    returned (spec #13: shown on EVERY screen).
    """
    if hints is None:
        return KEY_HINTS
    if isinstance(hints, str):
        return hints
    return " \u00b7 ".join(str(h) for h in hints)


def wrap_text(text, width):
    """Word-wrap plain text to ``width`` columns; return the lines.

    Long words with no spaces (like URLs) are broken mid-word, so no
    line ever runs past the width.  Never returns an empty list.
    (Port of ``wrapText`` in ui.ts.)
    """
    max_width = max(10, int(width))
    lines = []
    for paragraph in (text or "").split("\n"):
        if paragraph == "":
            lines.append("")
            continue
        words = paragraph.split()
        current = ""
        for word in words:
            if current == "":
                if len(word) <= max_width:
                    current = word
                else:
                    for i in range(0, len(word), max_width):
                        lines.append(word[i:i + max_width])
                continue
            if len(current) + 1 + len(word) <= max_width:
                current += " " + word
                continue
            lines.append(current)
            current = ""
            if len(word) <= max_width:
                current = word
            else:
                for i in range(0, len(word), max_width):
                    lines.append(word[i:i + max_width])
        if current != "":
            lines.append(current)
    return lines if lines else [""]
