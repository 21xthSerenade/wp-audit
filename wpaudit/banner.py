"""wp-audit — banner (spec #12 + #13 + #14).

Port of the Cantarella CLI banner patterns
(``/tmp/cantarella-framework/packages/cli/src/banner.ts``) to Python
3 stdlib.  The art is hand-crafted from FIGlet "Standard"-style block
letters — no pyfiglet dependency, no external assets.

Style choice (spec #13): the banner reads ``WP-AUDIT``.  ``WP-`` is
rendered in TEAL (brand accent) and ``AUDIT`` in WHITE (primary
text).  The art is built from fixed-width letter segments, so the
teal/white boundary sits at a known column and colouring never cuts
a letter in half.

Responsive fonts (spec #14) — the font steps DOWN as the terminal
narrows, never overflowing and never wrapping mid-art:

* LARGE   (>= 120 cols): "WP-AUDIT" on one line, 67 cols wide.
* MEDIUM  (80–119 cols): "WP-" stacked over "AUDIT", 40 cols wide.
* COMPACT (< 80 cols, down to 60): 3-row mini font, 52 cols wide.
* MINI    (< 60 cols, down to 40): 3-row micro font, 31 cols wide.
* PLAIN   (below 40 cols): the text "wp-audit".

Margin rule (spec #14): the banner is ``terminal width MINUS 4
spaces margin on the LEFT edge and 4 spaces on the RIGHT edge``
— the art starts 4 spaces in, ends 4 spaces before the edge,
centred within those margins.  The compact submenu header follows
the same rule.  If even the mini font does not fit inside the
margins, the plain text is used instead.

``banner_text(width, variant="auto", color=False)`` returns PLAIN
text by default so headless rendering and tests stay escape-free;
pass ``color=True`` (only when stdout is a tty) for the coloured
form.  ``select_banner_variant(width)`` reports which font a width
gets — the self-test asserts the band boundaries.
"""

from . import __version__
from .ui import DIM, RESET, TEAL, WHITE

TAGLINE = ("deterministic WordPress plugin/theme audit "
           "(lab-only, no AI)")

# --- Letter segments (FIGlet "Standard"-style, fixed widths) ----------
# "WP-" block: W (12) + " " + P (7) + " " + "-" (5) = 26 columns.
_W = [
    "__        __",
    "\\ \\      / /",
    " \\ \\ /\\ / / ",
    "  \\ V  V /  ",
    "   \\_/\\_/   ",
]
_P = [
    " ____  ",
    "|  _ \\ ",
    "| |_) |",
    "|  __/ ",
    "|_|    ",
]
_HYPHEN = [
    "     ",
    "     ",
    " ___ ",
    "|___|",
    "     ",
]
# "AUDIT" block: A (10) + " " + U (7) + " " + D (7) + " " + I (5)
# + " " + T (7) = 40 columns.
_A = [
    "    _     ",
    "   / \\    ",
    "  / _ \\   ",
    " / ___ \\  ",
    "/_/   \\_\\ ",
]
_U = [
    " _   _ ",
    "| | | |",
    "| | | |",
    "| |_| |",
    " \\___/ ",
]
_D = [
    " ____  ",
    "|  _ \\ ",
    "| | | |",
    "| |_| |",
    "|____/ ",
]
_I = [
    " ___ ",
    "|_ _|",
    " | | ",
    " | | ",
    "|___|",
]
_T = [
    " _____ ",
    "|_   _|",
    "  | |  ",
    "  | |  ",
    "  |_|  ",
]


def _join_segments(*segment_groups):
    """Join letter-segment groups with one space between letters.

    Rows keep their FULL fixed width (no rstrip): the hyphen block is
    blank on some rows, and stripping it would shift the "AUDIT"
    block left on those rows and skew the art — and would move the
    teal/white colour boundary into the middle of a letter.
    """
    rows = []
    for row in range(5):
        parts = []
        for group in segment_groups:
            parts.append(group[row])
        rows.append(" ".join(parts))
    return rows


# "WP-" block lines (26 wide) and "AUDIT" block lines (40 wide).
WP_LINES = _join_segments(_W, _P, _HYPHEN)
AUDIT_LINES = _join_segments(_A, _U, _D, _I, _T)

# LARGE: "WP-" and "AUDIT" side by side (26 + 1 + 40 = 67 cols).
LARGE_LINES = [
    "%s %s" % (wp, audit)
    for wp, audit in zip(WP_LINES, AUDIT_LINES)
]
# Teal covers the "WP-" part plus the gap column (27 columns).
LARGE_WP_PART = len(WP_LINES[0]) + 1  # 27

# MEDIUM: "WP-" stacked over "AUDIT" (max 40 cols, 10 rows).
MEDIUM_LINES = WP_LINES + AUDIT_LINES

# --- COMPACT: 3-row mini font -----------------------------------------
# W (6) + " " + P (6) + " " + "-" (5) + " " + A (6) + " " + U (6)
# + " " + D (6) + " " + I (4) + " " + T (6) = 52 columns.
_CW = ["\\    /", " \\  / ", "  \\/  "]
_CP = [" ___  ", "| _ \\ ", "|__/  "]
_CH = ["     ", " ___ ", "     "]
_CA = ["  _   ", " / \\  ", "/_\\_\\ "]
_CU = ["|    |", "|    |", " \\__/ "]
_CD = [" ___  ", "|   \\ ", "|___/ "]
_CI = [" __ ", "|  |", "|__|"]
_CT = ["_____ ", "  |   ", "  |   "]

COMPACT_LINES = [
    " ".join(segments[row] for segments in
             (_CW, _CP, _CH, _CA, _CU, _CD, _CI, _CT))
    for row in range(3)
]
# Teal covers the "WP-" part plus the gap column (20 columns).
COMPACT_WP_PART = (len(_CW[0]) + 1 + len(_CP[0]) + 1
                   + len(_CH[0]) + 1)  # 20

# --- MINI: 3-row micro font (narrow band, < 60 cols) -------------------
# W (4) + " " + P (3) + " " + "-" (1) + " " + A (4) + " " + U (4)
# + " " + D (3) + " " + I (1) + " " + T (3) = 31 columns, so it fits
# inside the 4-space margins even on a 40-column terminal
# (40 - 8 = 32 usable columns).  The hyphen is a real 1-column "-"
# on the middle row, so the art still reads "WP-AUDIT".
_MW = ["\\/\\/", " \\/ ", " \\/ "]
_MP = ["|\\ ", "|_/ ", "|   "]
_MH = [" ", "-", " "]
_MA = [" /\\ ", "/__\\", "|  |"]
_MU = ["|  |", "|  |", "\\__/"]
_MD = ["|\\ ", "| | ", "|/  "]
_MI = ["|", "|", "|"]
_MT = ["---", " | ", " | "]

MINI_LINES = [
    " ".join(segments[row] for segments in
             (_MW, _MP, _MH, _MA, _MU, _MD, _MI, _MT))
    for row in range(3)
]
# Teal covers the "WP-" part plus the gap column (11 columns).
MINI_WP_PART = (len(_MW[0]) + 1 + len(_MP[0]) + 1
                + len(_MH[0]) + 1)  # 11

PLAIN_BANNER = "wp-audit"

LARGE_BANNER_WIDTH = max(len(line) for line in LARGE_LINES)  # 67
MEDIUM_BANNER_WIDTH = max(len(line) for line in MEDIUM_LINES)  # 40
COMPACT_BANNER_WIDTH = max(len(line) for line in COMPACT_LINES)  # 52
MINI_BANNER_WIDTH = max(len(line.rstrip()) for line in MINI_LINES)  # 31

# Width bands for the font choice (spec #14).
LARGE_BANNER_MIN_COLUMNS = 120
MEDIUM_BANNER_MIN_COLUMNS = 80
COMPACT_BANNER_MIN_COLUMNS = 60
MINI_BANNER_MIN_COLUMNS = 40

# Margin on each side of the banner (spec #14).
BANNER_MARGIN = 4


def select_banner_variant(width):
    """Which font a terminal ``width`` gets: large / medium / compact
    / mini / plain.  The font steps down when the art would not fit
    inside the margins (``width - 2 * BANNER_MARGIN`` usable
    columns).  The mini band covers narrow terminals (40–59 cols);
    below 40 cols even the mini font does not fit, so plain text is
    used."""
    width = max(10, int(width))
    usable = width - 2 * BANNER_MARGIN
    if width >= LARGE_BANNER_MIN_COLUMNS \
            and LARGE_BANNER_WIDTH <= usable:
        return "large"
    if width >= MEDIUM_BANNER_MIN_COLUMNS \
            and MEDIUM_BANNER_WIDTH <= usable:
        return "medium"
    if width >= COMPACT_BANNER_MIN_COLUMNS \
            and COMPACT_BANNER_WIDTH <= usable:
        return "compact"
    if width >= MINI_BANNER_MIN_COLUMNS \
            and MINI_BANNER_WIDTH <= usable:
        return "mini"
    return "plain"


def _variant_lines(variant):
    if variant == "large":
        return LARGE_LINES
    if variant == "medium":
        return MEDIUM_LINES
    if variant == "compact":
        return COMPACT_LINES
    if variant == "mini":
        return MINI_LINES
    return [PLAIN_BANNER]


def _resolve_variant(variant, width):
    """Resolve a requested variant, stepping DOWN while the art does
    not fit inside the margins (never overflow, never wrap mid-art)."""
    order = ["large", "medium", "compact", "mini", "plain"]
    if variant == "auto":
        return select_banner_variant(width)
    if variant not in order:
        return select_banner_variant(width)
    usable = max(10, int(width)) - 2 * BANNER_MARGIN
    index = order.index(variant)
    while index < len(order) - 1:
        lines = _variant_lines(order[index])
        if max((len(line) for line in lines), default=0) <= usable:
            return order[index]
        index += 1
    return "plain"


def select_banner(columns):
    """Pick the largest banner variant that fits ``columns`` (plain)."""
    return "\n".join(_variant_lines(select_banner_variant(columns)))


def center_lines(lines, columns):
    """Center a block of lines inside ``columns`` (legacy helper).

    Every line gets the same padding, computed from the longest line,
    so the internal alignment of the art stays intact.  New code
    should use ``center_lines_margined`` (4-space margins, spec #14).
    """
    width = max((len(line.rstrip()) for line in lines), default=0)
    pad = max(0, (int(columns) - width) // 2)
    return [(" " * pad) + line.rstrip() for line in lines]


def center_lines_margined(lines, width):
    """Center art lines within the 4-space margins (spec #14).

    The art starts ``BANNER_MARGIN`` spaces in and ends
    ``BANNER_MARGIN`` spaces before the right edge, centred in
    between: pad = 4 + (usable - art_width) // 2.
    """
    width = max(10, int(width))
    usable = width - 2 * BANNER_MARGIN
    art_width = max((len(line.rstrip()) for line in lines), default=0)
    pad = BANNER_MARGIN + max(0, (usable - art_width) // 2)
    return [(" " * pad) + line.rstrip() for line in lines]


def _colorize_split_line(line, pad, wp_part):
    """Colour one centred single-row-art line: teal ``WP-`` (plus the
    gap column), white ``AUDIT``.  ``pad`` is the KNOWN margin pad —
    never re-derived with ``lstrip`` (the art starts with spaces on
    some rows; stripping them would shift the colour boundary into
    the middle of the "A").
    """
    art = line[pad:]
    return ("%s%s%s%s%s%s" % (" " * pad, TEAL, art[:wp_part],
                              WHITE, art[wp_part:], RESET))


def _colorize_stacked_lines(lines, wp_rows):
    """Colour stacked art: the first ``wp_rows`` lines (the ``WP-``
    block) teal, the rest (``AUDIT``) white."""
    out = []
    for index, line in enumerate(lines):
        if index < wp_rows:
            out.append("%s%s%s" % (TEAL, line, RESET))
        else:
            out.append("%s%s%s" % (WHITE, line, RESET))
    return out


def banner_text(width=80, variant="auto", color=False):
    """Full banner text for a terminal ``width`` columns wide.

    ``variant``: ``"auto"`` (pick by width band), ``"large"``,
    ``"medium"``, ``"compact"``, ``"mini"`` or ``"plain"`` — an
    explicit variant still steps down when it does not fit inside
    the margins.
    ``color`` adds the teal/white treatment (only when stdout is a
    tty — callers pass ``color=sys.stdout.isatty()``); the default
    plain form has no escape codes and is what headless tests use.

    Art + a version line + the one-line tagline.  The art never
    exceeds ``width - 2 * BANNER_MARGIN``; the tagline is wrapped
    when the terminal is narrow.
    """
    width = max(10, int(width))
    resolved = _resolve_variant(variant, width)
    art_lines = _variant_lines(resolved)
    if resolved == "plain":
        lines = [PLAIN_BANNER]
    else:
        lines = center_lines_margined(art_lines, width)
    if color:
        if resolved == "large":
            # The pad is KNOWN from center_lines_margined: recompute
            # it arithmetically (never from lstrip — see
            # _colorize_split_line).
            usable = width - 2 * BANNER_MARGIN
            pad = BANNER_MARGIN + max(
                0, (usable - LARGE_BANNER_WIDTH) // 2)
            lines = [_colorize_split_line(line, pad, LARGE_WP_PART)
                     for line in lines]
        elif resolved == "medium":
            lines = _colorize_stacked_lines(lines, len(WP_LINES))
        elif resolved == "compact":
            usable = width - 2 * BANNER_MARGIN
            pad = BANNER_MARGIN + max(
                0, (usable - COMPACT_BANNER_WIDTH) // 2)
            lines = [_colorize_split_line(line, pad, COMPACT_WP_PART)
                     for line in lines]
        elif resolved == "mini":
            usable = width - 2 * BANNER_MARGIN
            pad = BANNER_MARGIN + max(
                0, (usable - MINI_BANNER_WIDTH) // 2)
            lines = [_colorize_split_line(line, pad, MINI_WP_PART)
                     for line in lines]
        else:
            lines = ["%s%s%s" % (TEAL, PLAIN_BANNER, RESET)]
    version_line = "wp-audit %s" % __version__
    if len(version_line) > width:
        version_line = version_line[:width]
    lines.append("%s%s%s" % (WHITE, version_line, RESET) if color
                 else version_line)
    tagline = TAGLINE
    if len(tagline) > width:
        # Wrap the tagline instead of truncating it.
        from .ui import wrap_text
        tag_lines = wrap_text(tagline, width)
    else:
        tag_lines = [tagline]
    if color:
        tag_lines = ["%s%s%s" % (DIM, line, RESET) for line in tag_lines]
    lines.extend(tag_lines)
    return "\n".join(lines)
