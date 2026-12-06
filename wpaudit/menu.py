"""wp-audit — interactive menu engine (spec #12 + #13).

Port of the Cantarella CLI menu patterns
(``/tmp/cantarella-framework/packages/cli/src/menu.ts``) to Python 3
stdlib — raw ANSI escapes + termios, no Node, no prompt_toolkit, no
questionary.

Rules the engine enforces (hard, from the spec):

* Every menu button maps to a REAL action.  A ``MenuItem`` without a
  ``value`` is a bug: the constructor raises ``ValueError``.
* The interactive menu never executes a subcommand itself — it only
  returns an action descriptor (``{"command": ..., "args": [...]}``,
  optionally ``"kwargs"`` for audit flags; ``{"submenu": ...}``;
  ``{"menu": "audit"}`` for the audit prompt flow; ``{"help": True}``;
  ``{"quit": True}`` / ``{"back": True}``).  The coordinator
  (``cli.main``) dispatches the descriptor.
* Full screen clear (screen + scrollback + home, cached sequence
  from ``wpaudit.ui``) BEFORE drawing, and on every menu change.
* Headless-safe: ``render_menu`` is PURE (string in, string out) so
  the CLI self-test can render every menu at 80x24 / 120x40 / 40x10
  without opening a terminal UI.

Layout (spec #13 + Web GUI — exact main menu, after banner + info block +
divider):

    >  1) Audit Plugin/Theme       [start a new audit]
       2) Hunt Shortlist           [auto-build targets]
       3) Queue                    [run many targets]
       4) Results & Ledger         [findings & parked]
       5) Lab                      [up / status / doctor]
       6) Web GUI                  [local web UI on 127.0.0.1:8765]
       7) Stats Audit              [audit scoreboard]
       8) Settings                 [toggles & language]
       9) Help                     [usage & guides]
       10) Quit                    [exit]

Footer hints on EVERY screen:
``↑↓ move • Enter select • q quit • 1-10 quick select``.
Submenus mirror this shape: compact banner on submenus (one-line
header in the same palette on the smallest screens), same footer.

Selection highlight (spec #13 palette choice): teal background +
BOLD WHITE text.  White-on-teal reads on both light and dark
terminals; black-on-teal (Cantarella's default) can wash out on
light backgrounds, so wp-audit uses bold white instead.

Ctrl+C modes (ported from Cantarella ``MenuOptions.ctrlC``):

* ``"quit"`` (default) — Ctrl+C ends the whole CLI: ``run_menu``
  returns ``{"quit": True}``.
* ``"interrupt"`` — Ctrl+C stops only the CURRENT screen: ``run_menu``
  raises ``MenuInterrupt`` so the caller can return to the previous
  menu instead of quitting.  Submenus are run with ``"interrupt"``
  and the main menu catches ``MenuInterrupt`` to come back.
"""

import os
import select
import signal
import sys

from .ui import (BOLD, RESET, TEAL_BG, WHITE, clear_screen, divider,

                 get_clear_sequence, key_hints_footer, terminal_size,
                 truncate_ansi, visible_length, wrap_text, write_frame)

try:
    from . import i18n as _i18n
except ImportError:
    _i18n = None


def _t(key, default):
    """Localised user-facing string; English `default` when i18n is absent."""
    if _i18n is not None:
        try:
            if key in _i18n.STRINGS:
                return _i18n.t(key)
        except Exception:
            pass
    return default


# ---------------------------------------------------------------------------
# Menu items — value (action descriptor) is REQUIRED
# ---------------------------------------------------------------------------

# A value is one of:
#   {"command": "<name>", "args": [...], "kwargs": {...}} — a real
#       wp-audit command.  <name> is "audit" (plugin audit,
#       pseudo-command from cli._split_command) or one of
#       cli.COMMANDS.  "kwargs" (audit only) maps to CLI flags:
#       kind -> --kind, static_only -> --static-only,
#       dry_run -> --dry-run, tactics -> --tactics N,
#       preset -> --preset NAME, severity -> --severity X.
#   {"submenu": "<name>"} — open a submenu by name (see ALL_MENUS).
#   {"menu": "audit"}     — the audit prompt flow (kind/slug/options).
#   {"help": True}        — show the help screen, stay in the menu.
#   {"quit": True} / {"back": True} — leave the menu.
# Underscore-prefixed keys (e.g. "_toggle") are placeholders the
# menu resolves by prompting BEFORE returning the descriptor; the
# self-test ignores them when validating the action.


def action(command, *args, **kwargs):
    """Build an action descriptor for a real command."""
    value = {"command": command, "args": list(args)}
    if kwargs:
        value["kwargs"] = dict(kwargs)
    return value


def submenu(name):
    """Build an action descriptor that opens submenu ``name``."""
    return {"submenu": name}


def quit_action():
    return {"quit": True}


def back_action():
    return {"back": True}


class MenuItem(object):
    """One menu row: label, optional hint, REQUIRED action ``value``."""

    def __init__(self, label, value, hint=None):
        if not label or not str(label).strip():
            raise ValueError("MenuItem needs a non-empty label")
        if not isinstance(value, dict) or not value:
            raise ValueError(
                "MenuItem %r needs a non-empty action value "
                "(a button without a real action is a bug)" % (label,))
        self.label = str(label)
        self.hint = hint
        self.value = value

    def __repr__(self):
        return "MenuItem(%r, %r)" % (self.label, self.value)


class MenuInterrupt(Exception):
    """Ctrl+C in "interrupt" mode: stop this screen, go back one menu.

    Raised by ``run_menu(ctrl_c="interrupt")`` instead of returning
    ``{"quit": True}``.  The main menu catches it and re-shows itself;
    it never quits the whole CLI.
    """


# ---------------------------------------------------------------------------
# Layout (port of menu.ts: visibleMenuRows / computeMenuWindow /
# menuCellText / menuColumnWidth / computeMenuLayout / gridMove)
# ---------------------------------------------------------------------------

COLUMN_GAP = 4


def visible_menu_rows(rows, header_lines):
    """How many menu rows fit under the header on this terminal.

    The header, a blank line, and the prompt/footer block take the
    rest.  At least 3 rows are always shown, even on a very short
    terminal.
    """
    return max(3, int(rows) - int(header_lines) - 6)


def compute_menu_window(total, selected, max_rows):
    """Pick the slice of the list to show so the selection stays visible.

    Returns ``{"start", "end", "has_above", "has_below"}``.  When the
    list is taller than the screen, room is left for the "more above"
    / "more below" indicator rows.
    """
    total = int(total)
    selected = max(0, min(int(selected), max(0, total - 1))) \
        if total > 0 else 0
    max_rows = max(3, int(max_rows))
    if total <= max_rows:
        return {"start": 0, "end": total,
                "has_above": False, "has_below": False}
    inner = max(1, max_rows - 2)
    start = min(max(0, selected - inner // 2), total - inner)
    end = start + inner
    has_above = start > 0
    has_below = end < total
    if not has_above:
        end = min(total, start + max_rows - 1)
    if not has_below:
        start = max(0, total - (max_rows - 1))
    has_above = start > 0
    has_below = end < total
    return {"start": start, "end": end,
            "has_above": has_above, "has_below": has_below}


def menu_cell_text(item, index, selected):
    """Plain text of one menu cell, without colours.

    ``">  1) Label  [hint]"`` — the number is padded to 2 columns,
    exactly as in Cantarella.
    """
    number = "%2d)" % (index + 1)
    hint = ("  [%s]" % item.hint) if item.hint else ""
    return "%s %s %s%s" % (">" if selected else " ", number,
                           item.label, hint)


def menu_column_width(items):
    """Width of one column: the widest cell plus breathing room."""
    width = 0
    for index, item in enumerate(items):
        width = max(width, len(menu_cell_text(item, index, True)))
    return width + 2


def compute_menu_layout(width, height, header_lines, items):
    """Adaptive layout: two columns only when the terminal is wide
    enough for two columns AND tall enough to show every row without
    scrolling.  Otherwise a single scrollable column is used."""
    column_width = menu_column_width(items)
    menu_rows = (len(items) + 1) // 2
    total_rows = menu_rows + int(header_lines) + 6
    if (len(items) > 1
            and width >= 2 * column_width + COLUMN_GAP
            and height >= total_rows):
        return {"mode": "two-column", "columns": 2,
                "column_width": column_width, "menu_rows": menu_rows}
    return {"mode": "scroll", "columns": 1,
            "column_width": column_width, "menu_rows": len(items)}


def grid_move(selected, key, total):
    """Grid navigation for two-column mode.

    Items fill the first column top to bottom, then the second.
    Up/down wrap inside a column; left/right switch columns on the
    same row.
    """
    if total <= 0:
        return selected
    col_height = (total + 1) // 2
    col = 1 if selected >= col_height else 0
    row = selected - col * col_height

    def height_of(c):
        return col_height if c == 0 else total - col_height

    if key == "up":
        height = height_of(col)
        return col * col_height + ((row - 1 + height) % height)
    if key == "down":
        height = height_of(col)
        return col * col_height + ((row + 1) % height)
    other = 1 - col
    new_row = min(row, height_of(other) - 1)
    return other * col_height + new_row


# ---------------------------------------------------------------------------
# Pure rendering (headless): render_menu(items, selected, width, height)
# ---------------------------------------------------------------------------

def _fit_plain(text, width):
    """Truncate plain text to ``width`` visible columns."""
    if len(text) > width:
        return text[:width]
    return text


def _render_cell(item, index, selected, width):
    """One menu cell rendered to exactly ``width`` visible columns.

    The selected row is highlighted with the teal background + BOLD
    WHITE text (spec #13 palette choice — white-on-teal reads on
    both light and dark terminals), padded to the full width so the
    bar spans the row.
    """
    text = menu_cell_text(item, index, selected)
    if len(text) > width:
        text = text[:width]
    padded = text + " " * (width - len(text))
    if selected:
        return "%s%s%s%s%s" % (TEAL_BG, BOLD, WHITE, padded, RESET)
    return padded


def render_menu(items, selected, width, height, title=None, footer=None):
    """Render a full menu screen as a string (PURE, headless).

    ``title`` is shown above the menu (may be multi-line, e.g. the
    banner + info block — callers pre-fit it; lines longer than
    ``width`` are truncated by visible length, never wrapped, so
    coloured banner art is never mangled).  No line exceeds ``width``
    in visible length; no exception is raised for any ``width >= 40``
    / ``height >= 10``.  The string starts with the cached
    full-clear sequence so every redraw starts from a blank screen.
    """
    width = max(40, int(width))
    height = max(10, int(height))
    items = list(items or [])
    if items:
        selected = max(0, min(int(selected), len(items) - 1))
    else:
        selected = 0
    title_lines = []
    if title:
        for line in str(title).split("\n"):
            if visible_length(line) > width:
                line = truncate_ansi(line, width)
            title_lines.append(line)
    header_lines = len(title_lines) + 1  # title + one blank line
    layout = compute_menu_layout(width, height, header_lines, items)
    lines = [get_clear_sequence()]
    lines.extend(title_lines)
    lines.append("")
    if layout["mode"] == "two-column":
        col_height = (len(items) + 1) // 2
        col_w = layout["column_width"]
        for row in range(col_height):
            left = items[row]
            right = items[row + col_height] \
                if row + col_height < len(items) else None
            left_text = _render_cell(left, row, row == selected, col_w)
            if right is not None:
                right_text = _render_cell(right, row + col_height,
                                          row + col_height == selected,
                                          col_w)
            else:
                right_text = ""
            line = left_text + " " * COLUMN_GAP + right_text
            if visible_length(line) > width:
                line = truncate_ansi(line, width)
            lines.append(line)
    else:
        max_rows = visible_menu_rows(height, header_lines)
        window = compute_menu_window(len(items), selected, max_rows)
        if window["has_above"]:
            lines.append(_fit_plain("  \u25b2 more above", width))
        for index in range(window["start"], window["end"]):
            lines.append(_render_cell(items[index], index,
                                      index == selected, width))
        if window["has_below"]:
            lines.append(_fit_plain("  \u25bc more below", width))
    lines.append("")
    lines.append(divider(width))
    hints = footer if footer is not None else key_hints_footer()
    for line in wrap_text(hints, width):
        lines.append(line)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Key parsing (pure) + raw-mode reading
# ---------------------------------------------------------------------------

_ARROWS = {"A": "up", "B": "down", "C": "right", "D": "left"}

# Key tokens returned by parse_key_stream / read_key:
#   "up" "down" "left" "right" "enter" "back" "quit" "interrupt"
#   "backspace" "digit:N" "char:<c>" "eof"


def parse_key_stream(data):
    """Parse raw input bytes into key tokens (PURE, headless-testable).

    Handles escape sequences (``\\x1b[A`` up, ``\\x1b[B`` down,
    ``\\x1b[C`` right, ``\\x1b[D`` left), Enter (``\\r``/``\\n``),
    Ctrl+C (``\\x03`` -> ``"interrupt"``), Backspace (``\\x7f``),
    ``q`` (quit), ``j``/``k`` (down/up, vim keys, as in Cantarella),
    digit keys (``"digit:N"``) and other printable chars.

    Ambiguity rule: a lone ESC byte — or an ESC followed by anything
    that is not a complete arrow sequence, including a truncated
    ``"\\x1b["`` at the end of the buffer — is ``"back"``, never a
    half-read arrow.  A pasted ``"\\x1b[A\\x1b[B"`` parses as two keys
    (``["up", "down"]``).
    """
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    tokens = []
    i = 0
    while i < len(data):
        byte = data[i]
        if byte == 0x1b:  # ESC
            if i + 2 < len(data) and data[i + 1:i + 2] == b"[":
                arrow = _ARROWS.get(chr(data[i + 2]))
                if arrow is not None:
                    tokens.append(arrow)
                    i += 3
                    continue
                # ESC [ <other> — not an arrow: ESC is "back", rescan.
                tokens.append("back")
                i += 1
                continue
            # Lone ESC, or truncated "ESC [" at end of buffer.
            tokens.append("back")
            i += 1
            # Skip a dangling "[" left by a truncated sequence.
            if i < len(data) and data[i:i + 1] == b"[":
                i += 1
            continue
        if byte == 0x03:  # Ctrl+C
            tokens.append("interrupt")
            i += 1
            continue
        if byte in (0x0d, 0x0a):  # Enter
            tokens.append("enter")
            i += 1
            continue
        if byte == 0x7f:  # Backspace
            tokens.append("backspace")
            i += 1
            continue
        if byte == 0x08:  # Ctrl+H (backspace on some terminals)
            tokens.append("backspace")
            i += 1
            continue
        char = chr(byte)
        if char == "q":
            tokens.append("quit")
        elif char == "k":
            tokens.append("up")
        elif char == "j":
            tokens.append("down")
        elif char.isdigit():
            tokens.append("digit:%s" % char)
        elif char.isprintable():
            tokens.append("char:%s" % char)
        # Other control bytes are ignored.
        i += 1
    return tokens


def read_key(timeout=0.05, fd=None):
    """Read ONE key from stdin (raw mode must already be set by the
    caller) and return its token.

    Blocking read of the first byte; an ESC byte then waits up to
    ``timeout`` seconds (via select) for the rest of the sequence, so
    a lone ESC (back) is never confused with a half-read arrow, and a
    pasted multi-key burst is consumed one key at a time (the rest
    stays buffered for the next call).  ``fd`` defaults to stdin;
    callers that already selected on a descriptor pass it in.
    """
    if fd is None:
        fd = sys.stdin.fileno()
    first = os.read(fd, 1)
    if not first:
        return "eof"
    if first == b"\x1b":
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            return "back"
        second = os.read(fd, 1)
        if second != b"[":
            return "back"
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            return "back"
        third = os.read(fd, 1)
        arrow = _ARROWS.get(third.decode("ascii", "replace"))
        return arrow if arrow is not None else "back"
    parsed = parse_key_stream(first)
    return parsed[0] if parsed else "eof"


# ---------------------------------------------------------------------------
# SIGWINCH: redraw immediately on terminal resize
# ---------------------------------------------------------------------------

_RESIZE_PENDING = False


def _on_sigwinch(signum, frame):
    """SIGWINCH handler: only set a flag.

    A signal handler must not do terminal I/O, and a bare flag alone
    would not wake the blocking read in ``run_menu`` (PEP 475
    retries the syscall after the handler returns), so the flag is
    polled by ``_read_key_or_resize`` with a short select timeout.
    """
    global _RESIZE_PENDING
    _RESIZE_PENDING = True


def _take_resize_pending():
    """Return True once per pending resize, then clear the flag."""
    global _RESIZE_PENDING
    pending = _RESIZE_PENDING
    _RESIZE_PENDING = False
    return pending


def _read_key_or_resize(fd):
    """Read one key, returning ``"resize"`` promptly on SIGWINCH.

    Polls stdin with a 0.05s select timeout and checks the resize
    flag on every iteration, so a terminal resize redraws within
    ~50ms without waiting for a keypress — even while the loop runs
    in raw mode (``tty.setraw``).  When input is ready the key is
    read with the normal ``read_key`` path (ESC sequences, Ctrl+C,
    digits).  A failed select / read ends the menu ("eof").
    """
    while True:
        if _take_resize_pending():
            return "resize"
        try:
            ready, _, _ = select.select([fd], [], [], 0.05)
        except (OSError, ValueError):
            return "eof"
        if ready:
            try:
                return read_key(fd=fd)
            except KeyboardInterrupt:
                return "interrupt"
            except OSError:
                return "eof"


# ---------------------------------------------------------------------------
# Interactive loop
# ---------------------------------------------------------------------------

def _check_tty():
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise RuntimeError(
            _t("interactive_menu_needs_a_terminal_stdin", "Interactive menu needs a terminal (stdin/stdout is not a "
            "tty). Use subcommands instead, e.g. `wp-audit <slug>` or "
            "`wp-audit --help`."))


def run_menu(items, title=None, ctrl_c="quit", footer=None):
    """Run one interactive menu; return a result dict.

    ``title`` may be a string or a ``title(width, height)`` callable:
    a callable is re-invoked on every redraw with the FRESH terminal
    size, so a resize is picked up on the next redraw (spec #14).
    A SIGWINCH handler (installed for the life of the menu) makes a
    resize redraw IMMEDIATELY, with no keypress needed: the handler
    sets a flag, the read loop polls it, and the loop re-renders the
    full frame at the new size.

    Returns one of ``{"index": i}`` (Enter on row ``i``),
    ``{"quit": True}`` (``q`` / Esc on the main menu / Ctrl+C with
    ``ctrl_c="quit"``), ``{"back": True}`` (Esc / Backspace on a
    submenu) or raises ``MenuInterrupt`` (Ctrl+C with
    ``ctrl_c="interrupt"``).

    The screen is fully cleared before drawing, and re-cleared on
    every state change (each redraw starts with the cached clear
    sequence).  Only works on a tty; otherwise raises RuntimeError.
    """
    if ctrl_c not in ("quit", "interrupt"):
        raise ValueError('ctrl_c must be "quit" or "interrupt"')
    _check_tty()
    items = list(items)
    if not items:
        raise ValueError("run_menu needs at least one MenuItem")
    import termios
    import tty as tty_mod
    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    selected = 0
    number_buffer = ""
    old_winch = None
    try:
        tty_mod.setraw(fd)
        # SIGWINCH: redraw immediately on resize, no keypress
        # needed.  Installed only for the life of this menu and
        # restored afterwards; not available off the main thread
        # (signal.signal raises ValueError there) — then a resize
        # is picked up on the next keypress as before.
        try:
            old_winch = signal.signal(signal.SIGWINCH, _on_sigwinch)
        except (AttributeError, OSError, ValueError):
            old_winch = None
        while True:
            width, height = terminal_size()
            title_now = title(width, height) if callable(title) else title
            header_lines = (len(str(title_now).split("\n")) + 1) \
                if title_now else 1
            layout = compute_menu_layout(width, height, header_lines,
                                         items)
            two_column = layout["mode"] == "two-column"
            text = render_menu(items, selected, width, height,
                               title=title_now, footer=footer)
            write_frame(sys.stdout, text)
            sys.stdout.flush()
            key = _read_key_or_resize(fd)
            if key == "resize":
                # Fresh terminal_size() on the next loop iteration
                # re-renders the full frame at the new size.
                number_buffer = ""
                continue
            if key == "interrupt":
                if ctrl_c == "interrupt":
                    raise MenuInterrupt()
                return {"quit": True}
            if key == "eof":
                return {"quit": True}
            if key == "quit":
                return {"quit": True}
            if key in ("back", "backspace"):
                return {"back": True}
            if key == "enter":
                return {"index": selected}
            if key == "up":
                number_buffer = ""
                if two_column:
                    selected = grid_move(selected, "up", len(items))
                else:
                    selected = (selected - 1) % len(items)
            elif key == "down":
                number_buffer = ""
                if two_column:
                    selected = grid_move(selected, "down", len(items))
                else:
                    selected = (selected + 1) % len(items)
            elif key == "left" and two_column:
                number_buffer = ""
                selected = grid_move(selected, "left", len(items))
            elif key == "right" and two_column:
                number_buffer = ""
                selected = grid_move(selected, "right", len(items))
            elif key.startswith("digit:"):
                number_buffer += key[len("digit:"):]
                try:
                    value = int(number_buffer)
                except ValueError:
                    value = 0
                if 1 <= value <= len(items):
                    selected = value - 1
                if len(number_buffer) >= 2:
                    number_buffer = ""
            # Other keys (char:*) are ignored; the menu redraws.
    finally:
        if old_winch is not None:
            try:
                signal.signal(signal.SIGWINCH, old_winch)
            except (AttributeError, OSError, ValueError):
                pass
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        except Exception:
            pass
        sys.stdout.write("\n")
        sys.stdout.flush()


# ---------------------------------------------------------------------------
# Prompting for arguments (plain input(), AFTER the menu selection)
# ---------------------------------------------------------------------------

def _prompt(text, default=None):
    """Ask for one value with plain input(); EOF/Ctrl+C -> None (back)."""
    try:
        answer = input(text).strip()
    except (EOFError, KeyboardInterrupt):
        print("")
        return None
    if not answer:
        return default
    return answer


def _prompt_slug(kind="plugin"):
    slug = _prompt("Slug %s (wordpress.org, e.g. akismet): " % kind)
    if slug is None:
        return None
    slug = slug.strip().lower()
    if not slug:
        print(_t("no_slug_given_back_to_menu", "No slug given — back to menu."))
        return None
    return slug


def _prompt_yes_no(text, default=False):
    answer = _prompt("%s [%s]: " % (text, "Y/n" if default else "y/N"))
    if answer is None:
        return None
    if not answer:
        return default
    return answer.strip().lower() in ("y", "yes")


# ---------------------------------------------------------------------------
# Menus (every value maps to a real command — see doctor_cli)
# ---------------------------------------------------------------------------

def build_main_menu():
    """Main menu — the 10-item layout (spec #13 + Web GUI)."""
    return [
        MenuItem("Audit Plugin/Theme", {"menu": "audit"},
                 hint="start a new audit"),
        MenuItem("Hunt Shortlist", action("hunt"),
                 hint="auto-build targets"),
        MenuItem("Queue", action("queue"),
                 hint="run many targets"),
        MenuItem("Results & Ledger", submenu("results"),
                 hint="findings & parked"),
        MenuItem("Lab", submenu("lab"),
                 hint="up / status / doctor"),
        MenuItem("Web GUI", action("gui"),
                 hint="local web UI on 127.0.0.1:8765"),
        MenuItem("Stats Audit", submenu("stats"),
                 hint="audit scoreboard"),
        MenuItem("Settings", submenu("settings"),
                 hint="toggles & language"),
        MenuItem("Help", {"help": True},
                 hint="usage & guides"),
        MenuItem("Quit", quit_action(),
                 hint="exit"),
    ]


def build_lab_menu():
    return [
        MenuItem("Lab up", action("lab", "up"),
                 hint="start MariaDB + PHP + WP"),
        MenuItem("Lab status", action("lab", "status"),
                 hint="check lab health"),
        MenuItem("Lab doctor", action("lab", "doctor"),
                 hint="diagnose the lab"),
        MenuItem("Lab setup", action("lab", "setup"),
                 hint="bootstrap the lab"),
        MenuItem("Snapshot lab", action("lab", "snapshot"),
                 hint="save lab state"),
        MenuItem("Restore lab", action("lab", "restore"),
                 hint="restore a snapshot"),
        MenuItem("Back", back_action()),
    ]


def build_settings_menu():
    """Settings submenu.  Toggle rows show the CURRENT state in the
    hint (best-effort — a missing config just leaves the hint off),
    and each toggle returns the real ``settings set ...`` action.

    The WPScan token is NOT prompted for in the menu (a secret must
    never be typed into a menu prompt): the token row opens
    ``config --show`` (masked) — the token itself is set in the
    config file / via ``wp-audit config --init``.
    """
    focus = {}
    rate_limit = None
    try:
        from . import settings as settings_mod
        focus = settings_mod.load_focus() or {}
        rate_limit = settings_mod.load_rate_limit()
    except Exception:
        focus = {}
        rate_limit = None
    items = []
    for severity in ("low", "medium", "high", "critical", "zero-day"):
        state = focus.get(severity)
        hint = ("ON" if state else "OFF") if state is not None else None
        items.append(MenuItem("Toggle %s severity" % severity,
                              {"command": "settings",
                               "args": ["set", severity, "__toggle__"],
                               "_toggle": severity},
                              hint=hint))
    items.append(MenuItem("Language (en/id)",
                          {"command": "settings",
                           "args": ["set", "language", "__prompt__"],
                           "_prompt_value": "language"}))
    items.append(MenuItem("Rate limit (on/off)",
                          {"command": "settings",
                           "args": ["set", "rate_limit", "__prompt__"],
                           "_prompt_value": "rate_limit"},
                          hint=("ON" if rate_limit else "OFF")
                          if rate_limit is not None else None))
    items.append(MenuItem("Telegram test",
                          action("telegram", "test"),
                          hint="send a test notification"))
    items.append(MenuItem("WPScan token & config",
                          action("config", "--show"),
                          hint="view config (token masked)"))
    items.append(MenuItem("Reset to defaults",
                          action("settings", "reset")))
    items.append(MenuItem("Clean / Backup", submenu("clean"),
                          hint="maintenance"))
    items.append(MenuItem("Back", back_action()))
    return items


def build_results_menu():
    return [
        MenuItem("Results (interesting)", action("results"),
                 hint="triage-ready findings"),
        MenuItem("Results for a target",
                 {"command": "results",
                  "args": ["--slug", "__slug__"],
                  "_prompt_slug": True},
                 hint="one plugin/theme"),
        MenuItem("Ledger", action("ledger"),
                 hint="parked findings"),
        MenuItem("Watchlist", action("watchlist"),
                 hint="weak candidates"),
        MenuItem("Portfolio", action("portfolio"),
                 hint="confirmed findings + credits"),
        MenuItem("Back", back_action()),
    ]


def build_stats_menu():
    return [
        MenuItem("Scoreboard", action("stats"),
                 hint="totals, audit score, streak"),
        MenuItem("Portfolio", action("portfolio"),
                 hint="confirmed findings + credits"),
        MenuItem("Bounty estimator",
                 {"command": "bounty",
                  "args": ["__program__", "__severity__"],
                  "_prompt_bounty": True},
                 hint="estimate a bounty"),
        MenuItem("H1-ready check",
                 {"command": "h1-ready", "args": ["__target__"],
                  "_prompt_h1ready": True},
                 hint="HackerOne readiness"),
        MenuItem("Back", back_action()),
    ]


def build_clean_menu():
    return [
        MenuItem("Clean old audits", action("clean"),
                 hint="remove audits older than 30d"),
        MenuItem("Backup state", action("backup"),
                 hint="tarball of audits + hunt state"),
        MenuItem("Back", back_action()),
    ]


# Registry of every menu, for the self-test and for navigation.
ALL_MENUS = {
    "main": build_main_menu,
    "lab": build_lab_menu,
    "settings": build_settings_menu,
    "results": build_results_menu,
    "stats": build_stats_menu,
    "clean": build_clean_menu,
}


def _submenu_title(name, width, color):
    """Compact banner header for submenus (spec #13/#14: every screen
    keeps the banner in compact form + the footer hints, with the
    same 4-space margins, centred)."""
    from .banner import banner_text
    return banner_text(width, variant="compact", color=color)


def _main_title(width, height, color, lab_status=None):
    """Main-menu title: banner + live info block, sized fresh for the
    current terminal (called on every redraw via the title callable,
    so a resize is picked up — spec #14).

    The title follows the terminal size in BOTH directions: the
    banner already picks its variant by width, and the height
    decides between the full title (~20 lines) and a compact one
    (mini banner + the four info lines that matter for the next
    action).  On a short screen the full title would leave only a
    couple of rows for the menu, so the compact title is used when
    the full one would leave fewer than 5 menu rows.
    """
    from .banner import banner_text
    from .info_block import render_info_block
    full = "%s\n%s" % (banner_text(width, color=color),
                       render_info_block(width, color=color,
                                         lab_status=lab_status))
    if height - len(full.split("\n")) - 6 >= 5:
        return full
    return "%s\n%s" % (banner_text(width, variant="compact", color=color),
                       render_info_block(width, color=color,
                                         lab_status=lab_status,
                                         compact=True))


def _resolve_value(item):
    """Turn a placeholder value into a real action descriptor.

    Placeholders (``_toggle`` / ``_prompt_value`` / ``_prompt_slug`` /
    ``_prompt_bounty``) are resolved by prompting with plain
    ``input()`` AFTER the selection.  Returns the final action dict,
    or None when the user backs out.
    """
    value = dict(item.value)
    if "_toggle" in value:
        severity = value.pop("_toggle")
        try:
            from . import settings as settings_mod
            current = bool((settings_mod.load_focus() or {}).get(severity))
        except Exception:
            current = True
        answer = _prompt("Set %s severity (on/off) [%s]: "
                         % (severity, "off" if current else "on"))
        if answer is None:
            return None
        answer = answer.strip().lower()
        if answer not in ("on", "off"):
            answer = "off" if current else "on"
        return {"command": "settings",
                "args": ["set", severity, answer]}
    if "_prompt_value" in value:
        key = value.pop("_prompt_value")
        answer = _prompt("New value for %s: " % key)
        if answer is None or not answer:
            return None
        args = [answer if a == "__prompt__" else a
                for a in value.get("args", [])]
        return {"command": value.get("command"), "args": args}
    if "_prompt_slug" in value:
        value.pop("_prompt_slug")
        slug = _prompt_slug("plugin")
        if slug is None:
            return None
        args = [slug if a == "__slug__" else a
                for a in value.get("args", [])]
        return {"command": value.get("command"), "args": args}
    if "_prompt_bounty" in value:
        value.pop("_prompt_bounty")
        program = _prompt("Program (e.g. automattic): ")
        if program is None:
            return None
        severity = _prompt("Severity (low/medium/high/critical): ")
        if severity is None:
            return None
        return {"command": "bounty", "args": [program, severity]}
    if "_prompt_h1ready" in value:
        value.pop("_prompt_h1ready")
        target = _prompt("Finding folder (e.g. audits/results-<slug>/low/S1) "
                         "or '<slug> <finding-id>': ")
        if target is None or not target.strip():
            return None
        # "<slug> <finding-id>" (dua token) -> dua argumen.
        expanded = []
        for arg in value.get("args", []):
            if arg == "__target__":
                expanded.extend(target.strip().split())
            else:
                expanded.append(arg)
        return {"command": value.get("command"), "args": expanded}
    return value


def _run_submenu(name):
    """Run a submenu with Ctrl+C = interrupt (back to main menu).

    Returns an action descriptor, or None when the user backed out /
    was interrupted (caller re-shows the main menu).  A submenu item
    that opens ANOTHER submenu (e.g. Clean / Backup inside Settings)
    is followed recursively, so no menu is ever an orphan.
    """
    builder = ALL_MENUS[name]
    color = sys.stdout.isatty()
    # Title as a callable: re-rendered with the fresh terminal size
    # on every redraw (resize support, spec #14).
    title_fn = (lambda width, height, _name=name, _color=color:
                _submenu_title(_name, width, _color))
    try:
        result = run_menu(builder(), title=title_fn, ctrl_c="interrupt")
    except MenuInterrupt:
        return None
    if result.get("quit") or result.get("back"):
        return None
    item = builder()[result["index"]]
    if item.value.get("back"):
        return None
    resolved = _resolve_value(item)
    if resolved is None:
        return None
    if "submenu" in resolved:
        nested = ALL_MENUS.get(resolved["submenu"])
        if nested is None:
            return resolved
        return _run_submenu(resolved["submenu"])
    return resolved


def run_lab_menu():
    return _run_submenu("lab")


def run_settings_menu():
    return _run_submenu("settings")


def run_results_menu():
    return _run_submenu("results")


def run_stats_menu():
    return _run_submenu("stats")


def run_clean_menu():
    return _run_submenu("clean")


_SUBMENU_RUNNERS = {
    "lab": run_lab_menu,
    "settings": run_settings_menu,
    "results": run_results_menu,
    "stats": run_stats_menu,
    "clean": run_clean_menu,
}


# ---------------------------------------------------------------------------
# Audit prompt flow + help screen
# ---------------------------------------------------------------------------

def _prompt_preset():
    """Ask for an audit preset (quick / full / deep) — the LAST
    question of the audit flow. Returns the preset name, or None
    when the user backs out (EOF/Ctrl+C). Empty = full (default).
    Unknown input falls back to full with a printed note.

    The preset replaces the old numeric tactics-budget prompt: no
    number typing in the menu — the preset carries the budget AND
    the vector set (see wpaudit/presets.py).
    """
    from . import presets as presets_mod
    print(_t("audit_preset_tactics_budget_vector_set", "Audit preset (tactics budget + vector set):"))
    for name in presets_mod.preset_names():
        preset = presets_mod.get_preset(name)
        print("  %-5s %s" % (name, preset["summary"]))
    raw = _prompt("Preset (quick/full/deep) [full]: ", default="")
    if raw is None:
        return None
    name = presets_mod.normalize_preset_choice(raw)
    if raw.strip() and raw.strip().lower() != name:
        print(_t("unknown_preset_using_full", "Unknown preset %r — using full.") % raw.strip())
    return name


def run_audit_flow():
    """Prompt for an audit (kind, slug, options) AFTER the selection.

    Returns e.g. ``{"command": "audit", "args": ["akismet"],
    "kwargs": {"static_only": False, "dry_run": False, ...}}`` or
    None when the user backs out (caller re-shows the main menu).
    ``kwargs`` maps to CLI flags: kind -> --kind, static_only ->
    --static-only, dry_run -> --dry-run, tactics -> --tactics N,
    preset -> --preset NAME, severity -> --severity X. The preset
    is asked LAST and carries both the tactics budget (also passed
    as ``tactics`` so the descriptor states the budget explicitly)
    and the vector set (via ``--preset``).
    """
    kind = _prompt("Audit a plugin or a theme? (plugin/theme) "
                   "[plugin]: ", default="plugin")
    if kind is None:
        return None
    kind = kind.strip().lower()
    if kind not in ("plugin", "theme"):
        kind = "plugin"
    slug = _prompt_slug(kind)
    if slug is None:
        return None
    static_only = _prompt_yes_no("Static-only (skip dynamic lab phase)?",
                                 default=False)
    if static_only is None:
        return None
    dry_run = _prompt_yes_no("Dry-run (show the plan, run nothing)?",
                             default=False)
    if dry_run is None:
        return None
    severity = _prompt("Severity override (e.g. medium+, empty = "
                       "settings default): ", default="")
    if severity is None:
        return None
    severity = severity.strip()
    preset = _prompt_preset()
    if preset is None:
        return None
    from . import presets as presets_mod
    kwargs = {"kind": kind, "static_only": bool(static_only),
              "dry_run": bool(dry_run), "preset": preset,
              "tactics": str(presets_mod.preset_tactics(preset))}
    if severity:
        kwargs["severity"] = severity
    command = "audit" if kind == "plugin" else "theme"
    return {"command": command, "args": [slug], "kwargs": kwargs}


def help_screen():
    """Usage text for the Help menu item (+ the README path)."""
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    readme = os.path.join(repo_root, "README.md")
    lines = [
        "wp-audit — deterministic WordPress plugin/theme audit",
        "",
        "Keys:",
        "  Up / Down arrows (or j / k)   Move the selection",
        "  Enter                          Open the selected item",
        "  Number keys (1-10)              Jump to an item",
        "  Esc / Backspace                Go back",
        "  q or Ctrl+C                    Quit",
        "",
        "Usage:",
        "  wp-audit                       Open this interactive menu",
        "  wp-audit <slug>                Audit a plugin",
        "  wp-audit theme <slug>          Audit a theme",
        "  wp-audit hunt                  Build a COLD shortlist",
        "  wp-audit queue plan|run ...    Audit many targets",
        "  wp-audit lab up|status|doctor  Manage the local lab",
        "  wp-audit doctor                CLI self-test (headless)",
        "  wp-audit --help                Full command help",
        "",
        "Full guide: %s" % readme,
        "",
        "Press Enter to go back.",
    ]
    return "\n".join(lines)


def _show_help():
    """Show the help screen (after a full clear) and wait for Enter."""
    clear_screen()
    print(help_screen())
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        print("")
    return None


# ---------------------------------------------------------------------------
# Main menu loop
# ---------------------------------------------------------------------------

def run_main_menu():
    """Run the main menu loop; return ONE action descriptor.

    The title is banner + live info block, rebuilt with the FRESH
    terminal size on every redraw (title callable — a resize is
    picked up on the next redraw, spec #14).  The count cache and
    the lab-status TTL cache make the rebuild cheap: counts are only
    recomputed when a source file changes, the lab is re-probed at
    most every 120s.  Prompts for needed arguments with plain
    ``input()`` AFTER the selection, then returns e.g.
    ``{"command": "audit", "args": ["akismet"], "kwargs": {...}}`` or
    ``{"command": "quit"}``.  NEVER executes a subcommand — the
    coordinator dispatches the descriptor.  Esc / ``q`` / Ctrl+C on
    the main menu returns ``{"command": "quit"}``.
    """
    color = sys.stdout.isatty()
    title_fn = (lambda width, height, _color=color:
                _main_title(width, height, _color))
    while True:
        items = build_main_menu()
        try:
            result = run_menu(items, title=title_fn, ctrl_c="quit")
        except MenuInterrupt:
            return {"command": "quit"}
        if result.get("quit") or result.get("back"):
            return {"command": "quit"}
        item = items[result["index"]]
        value = item.value
        if value.get("quit"):
            return {"command": "quit"}
        if value.get("help"):
            _show_help()
            continue
        if value.get("menu") == "audit":
            resolved = run_audit_flow()
            if resolved is None:
                continue  # back to the main menu
            return resolved
        if "submenu" in value:
            runner = _SUBMENU_RUNNERS.get(value["submenu"])
            if runner is None:
                continue
            resolved = runner()
            if resolved is None:
                continue  # back to the main menu
            return resolved
        command = value.get("command")
        args = list(value.get("args") or [])
        if command == "queue":
            queue_action = _prompt("Queue action (plan/run) [run]: ",
                                   default="run")
            if queue_action is None:
                continue
            queue_action = queue_action.strip().lower()
            if queue_action not in ("plan", "run"):
                queue_action = "run"
            slugs = _prompt("Slugs, comma-separated (empty = from file "
                            "or previous queue): ")
            if slugs is None:
                continue
            queue_args = [queue_action]
            if slugs:
                queue_args.append(slugs)
            if queue_action == "run":
                preset = _prompt_preset()
                if preset is None:
                    continue
                queue_args += ["--preset", preset]
            return {"command": "queue", "args": queue_args}
        if command == "hunt":
            category = _prompt("Category (low/medium/high/critical) "
                               "[skip = auto]: ", default="")
            if category is None:
                continue
            hunt_args = []
            if category:
                hunt_args = ["--category", category.strip().lower()]
            return {"command": "hunt", "args": hunt_args}
        return {"command": command, "args": args}
