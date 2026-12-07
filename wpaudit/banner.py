"""wp-audit — banner (spec #12 + #13 + #14).

Port of the Cantarella CLI banner patterns
(``/tmp/cantarella-framework/packages/cli/src/banner.ts``) to Python
3 stdlib.  The art is embedded as string constants — no pyfiglet
dependency, no external assets.

Style (Cantarella 1.23.3): the banner reads ``WP-AUDIT``.  ``WP-``
is rendered in TEAL (brand accent) and ``AUDIT`` in WHITE (primary
text).  Centering is computed from the LONGEST line of the chosen
art (uniform left padding, internal alignment intact).

LARGE — FIGlet "Standard" (generated with pyfiglet 1.0.4,
``Figlet(font='standard').renderText(...)``, then embedded here;
pyfiglet is a build-time tool only, never a runtime dependency).
The ``WP-`` and ``AUDIT`` blocks are rendered SEPARATELY and joined
with one space: FIGlet smushes the hyphen into the ``A`` when the
whole word is rendered at once, so a fixed teal/white split column
would cut a smushed glyph in half on two rows (verified: the
combined render's rows 2-3 match neither the standalone ``WP-``
nor the standalone ``AUDIT`` rows).  Rendered separately, the
teal/white boundary sits at one constant column (the WP- block
width plus the gap) and colouring never cuts a letter in half.
The WP- rows are padded to the block width before joining:
joining the rstripped rows raw would start the AUDIT block at a
different column on every row and shear the letters.  Measured
width: 53 columns, 5 rows.

COMPACT — hand-drawn solid-stroke mini font using ONLY ``| _ / \\``
(no thin/diagonal fragments), so it stays legible in Termux at
default DPI.  Measured width: 43 columns, 3 rows.

Responsive fonts (spec #14) — the font steps DOWN as the terminal
narrows, never overflowing and never wrapping mid-art.  The bands
are computed from the MEASURED art widths plus the 4-space margin
on each side:

* LARGE   (>= 61 cols): FIGlet Standard "WP-AUDIT", 53 cols wide.
* COMPACT (51–58 cols): solid-stroke mini font, 43 cols wide.
* PLAIN   (< 51 cols): the text "WP-AUDIT" (no mangled mini art).

Margin rule (spec #14): the banner is ``terminal width MINUS 4
spaces margin on the LEFT edge and 4 spaces on the RIGHT edge``
— the art starts 4 spaces in, ends 4 spaces before the edge,
centred within those margins.  The compact submenu header follows
the same rule.  If even the compact font does not fit inside the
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

# --- LARGE: FIGlet "Standard" blocks (pyfiglet 1.0.4, embedded) -----
# "WP-" block, rendered on its own (row widths 16/17/22/23/14).
_WP_LINES = [
    "__        ______",
    "\\ \\      / /  _ \\",
    " \\ \\ /\\ / /| |_) |____",
    "  \\ V  V / |  __/_____|",
    "   \\_/\\_/  |_|",
]
# The WP- block's full width: every pyfiglet row is this wide
# (trailing spaces included).  The rows above are stored rstripped,
# so joining them raw would start the AUDIT block at a different
# column on every row and shear the letters (the banner looked
# garbled at every terminal width).  Pad each row back to the block
# width before joining, so the AUDIT block starts at one constant
# column — exactly the combined render pyfiglet produces.
WP_BLOCK_WIDTH = max(len(line) for line in _WP_LINES)  # 23
# "AUDIT" block, rendered on its own (row widths 28/29/27/27/27).
_AUDIT_LINES = [
    "    _   _   _ ____ ___ _____",
    "   / \\ | | | |  _ \\_ _|_   _|",
    "  / _ \\| | | | | | | |  | |",
    " / ___ \\ |_| | |_| | |  | |",
    "/_/   \\_\\___/|____/___| |_|",
]

# LARGE: the two blocks side by side, one space apart.  The WP-
# rows are padded to the block width first (see WP_BLOCK_WIDTH):
# the AUDIT block then starts at the same column (24) on every
# row, exactly as pyfiglet renders the combined word.
# (row widths 52/53/51/51/51 — max 53 columns).
LARGE_LINES = [
    "%s %s" % (wp.ljust(WP_BLOCK_WIDTH), audit)
    for wp, audit in zip(_WP_LINES, _AUDIT_LINES)
]
# Teal covers the "WP-" block (padded to the block width) plus the
# gap column: one constant split column (24) on every row, never
# cutting a letter in half.
LARGE_WP_PARTS = [WP_BLOCK_WIDTH + 1] * len(_WP_LINES)  # [24] * 5

# --- COMPACT: 3-row solid-stroke mini font (| _ / \ only) ------------
# W (6) + " " + P (5) + " " + "-" (3) + " " + A (5) + " " + U (5)
# + " " + D (5) + " " + I (2) + " " + T (5) = 43 columns.
_CW = ["|    |", "| || |", " \\__/ "]
_CP = ["|___ ", "|___|", "|    "]
_CH = ["   ", "___", "   "]
_CA = ["  _  ", " / \\ ", "/___\\"]
_CU = ["|   |", "|   |", " \\_/ "]
_CD = ["|___ ", "|   |", "|___/"]
_CI = ["| ", "| ", "| "]
_CT = ["_____", "  |  ", "  |  "]

COMPACT_LINES = [
    " ".join(segments[row] for segments in
             (_CW, _CP, _CH, _CA, _CU, _CD, _CI, _CT))
    for row in range(3)
]
# Teal covers the "WP-" part plus the gap column (17 columns).
COMPACT_WP_PART = (len(_CW[0]) + 1 + len(_CP[0]) + 1
                   + len(_CH[0]) + 1)  # 17

PLAIN_BANNER = "WP-AUDIT"

LARGE_BANNER_WIDTH = max(len(line) for line in LARGE_LINES)  # 51
COMPACT_BANNER_WIDTH = max(len(line) for line in COMPACT_LINES)  # 43

# Width bands for the font choice (spec #14): measured art width
# plus the 4-space margin on each side.  Below 51 cols even the
# compact font does not fit inside the margins, so plain text is
# used.
LARGE_BANNER_MIN_COLUMNS = LARGE_BANNER_WIDTH + 2 * 4  # 61
COMPACT_BANNER_MIN_COLUMNS = COMPACT_BANNER_WIDTH + 2 * 4  # 51

# Margin on each side of the banner (spec #14).
BANNER_MARGIN = 4


def select_banner_variant(width):
    """Which font a terminal ``width`` gets: large / compact / plain.

    The font steps down when the art would not fit inside the
    margins (``width - 2 * BANNER_MARGIN`` usable columns).  Below
    51 cols even the compact font does not fit, so plain text is
    used."""
    width = max(10, int(width))
    usable = width - 2 * BANNER_MARGIN
    if width >= LARGE_BANNER_MIN_COLUMNS \
            and LARGE_BANNER_WIDTH <= usable:
        return "large"
    if width >= COMPACT_BANNER_MIN_COLUMNS \
            and COMPACT_BANNER_WIDTH <= usable:
        return "compact"
    return "plain"


def _variant_lines(variant):
    if variant == "large":
        return LARGE_LINES
    if variant == "compact":
        return COMPACT_LINES
    return [PLAIN_BANNER]


def _resolve_variant(variant, width):
    """Resolve a requested variant, stepping DOWN while the art does
    not fit inside the margins (never overflow, never wrap mid-art)."""
    order = ["large", "compact", "plain"]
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


def banner_text(width=80, variant="auto", color=False):
    """Full banner text for a terminal ``width`` columns wide.

    ``variant``: ``"auto"`` (pick by width band), ``"large"``,
    ``"compact"`` or ``"plain"`` — an explicit variant still steps
    down when it does not fit inside the margins.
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
            # _colorize_split_line).  The teal/white split is
            # per-row: the Standard rows are ragged.
            usable = width - 2 * BANNER_MARGIN
            pad = BANNER_MARGIN + max(
                0, (usable - LARGE_BANNER_WIDTH) // 2)
            lines = [_colorize_split_line(line, pad, LARGE_WP_PARTS[i])
                     for i, line in enumerate(lines)]
        elif resolved == "compact":
            usable = width - 2 * BANNER_MARGIN
            pad = BANNER_MARGIN + max(
                0, (usable - COMPACT_BANNER_WIDTH) // 2)
            lines = [_colorize_split_line(line, pad, COMPACT_WP_PART)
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
