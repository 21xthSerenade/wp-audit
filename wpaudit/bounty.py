"""bounty.py — bounty estimator (spec #11, P1).

estimate(severity, cvss, program="automattic") -> (low, high, note):
an ESTIMATE of the bounty range for a finding, from the program's
published bounty range. Never a promise — triage decides the real
payout, and the program range itself is a snapshot (2026-12-04,
~/workspace/hackerone/shortlist-starter.md).

Program ranges are read from wpaudit/hackerone.py PROGRAMS when
importable (single source of truth); the built-in table below is the
fallback when that module cannot be imported.

Heuristic (documented, rough on purpose): the severity picks a band
inside the program range, and the CVSS score picks a position inside
that band.

    Low      -> bottom 10%   of the program range
    Medium   -> 10–30%
    High     -> 30–60%
    Critical -> 60–100%
    Zero Day -> 80–100% (zero-days are the top of the range)

CVSS position inside the band: score < 4.0 -> band low end, 4.0–6.9
-> band midpoint, 7.0–8.9 -> 3/4 up the band, >= 9.0 -> band high end.
Without a CVSS score the band midpoint is used.
"""

import re

__all__ = ["estimate", "program_range", "cmd_bounty",
           "build_bounty_parser", "PROGRAM_RANGES"]

# Fallback program ranges (snapshot 2026-12-04, shortlist-starter.md).
# Used only when wpaudit/hackerone.py cannot be imported.
PROGRAM_RANGES = {
    "automattic": (100, 1000),
    "airbnb": (250, 25000),
    "paypal": (50, 30000),
    "shopify": (500, 200000),
    "gitlab": (100, 35000),
}

# severity -> (band_low, band_high) as fractions of the program range.
_SEVERITY_BANDS = {
    "low": (0.0, 0.10),
    "medium": (0.10, 0.30),
    "high": (0.30, 0.60),
    "critical": (0.60, 1.0),
    "zero-day": (0.80, 1.0),
    "zero_day": (0.80, 1.0),
}


def _parse_range(text):
    """Parse "$100-$1,000" -> (100, 1000); None when unparsable."""
    if not text:
        return None
    numbers = re.findall(r"[\d,]+", str(text))
    if len(numbers) < 2:
        return None
    try:
        return (int(numbers[0].replace(",", "")),
                int(numbers[1].replace(",", "")))
    except ValueError:
        return None


def program_range(program):
    """(low, high) bounty range for a program slug.

    Reads wpaudit/hackerone.py PROGRAMS first (single source of
    truth); falls back to the built-in snapshot table. Raises
    KeyError for an unknown program.
    """
    key = str(program or "").strip().lower()
    try:
        from . import hackerone as _h1_mod
        entry = _h1_mod.PROGRAMS.get(key)
        if isinstance(entry, dict):
            parsed = _parse_range(entry.get("bounty_range"))
            if parsed:
                return parsed
    except Exception:
        pass
    if key in PROGRAM_RANGES:
        return PROGRAM_RANGES[key]
    raise KeyError(
        "unknown program %r (known: %s)"
        % (program, ", ".join(sorted(PROGRAM_RANGES))))


def _band_position(cvss):
    """Position inside the severity band from a CVSS score (0..1)."""
    if cvss is None:
        return 0.5
    try:
        score = float(cvss)
    except (TypeError, ValueError):
        return 0.5
    if score < 4.0:
        return 0.0
    if score < 7.0:
        return 0.5
    if score < 9.0:
        return 0.75
    return 1.0


def estimate(severity, cvss=None, program="automattic"):
    """Estimate a bounty range (low, high, note) for one finding.

    ``severity``: low / medium / high / critical / zero-day
    (case-insensitive; "zero_day" also accepted). ``cvss``: optional
    CVSS base score (float) — picks the position inside the band.
    ``program``: HackerOne program slug (default automattic).

    The returned range is a sub-range of the program range: low is
    the band position, high is the band top. Amounts are rounded to
    whole dollars. Raises KeyError (unknown program) or ValueError
    (unknown severity).
    """
    key = str(severity or "").strip().lower().replace(" ", "-")
    if key not in _SEVERITY_BANDS:
        raise ValueError(
            "unknown severity %r (use: low, medium, high, critical, "
            "zero-day)" % severity)
    prog_low, prog_high = program_range(program)
    band_low, band_high = _SEVERITY_BANDS[key]
    span = prog_high - prog_low
    pos = _band_position(cvss)
    low = prog_low + span * (band_low + (band_high - band_low) * pos)
    high = prog_low + span * band_high
    low = int(round(low))
    high = int(round(high))
    if low > high:
        low = high
    note = (
        "ESTIMATE only, never a promise: %s range $%d-$%d; %s takes "
        "the %.0f%%-%.0f%% band, CVSS %s picks the position inside it. "
        "Triage decides the real payout."
        % (str(program).strip().lower(), prog_low, prog_high, key,
           band_low * 100, band_high * 100,
           cvss if cvss is not None else "not given"))
    return low, high, note


def build_bounty_parser():
    """Argparse parser for `wp-audit bounty <program> <severity>`."""
    import argparse
    parser = argparse.ArgumentParser(prog="wp-audit bounty")
    parser.add_argument("program", help="e.g. automattic")
    parser.add_argument("severity",
                        help="low | medium | high | critical | zero-day")
    parser.add_argument("--cvss", default=None, type=float)
    return parser


def cmd_bounty(args):
    """Handler CLI `wp-audit bounty` (return exit code)."""
    if isinstance(args, (list, tuple)):
        args = build_bounty_parser().parse_args(list(args))
    try:
        low, high, note = estimate(
            getattr(args, "severity", None),
            cvss=getattr(args, "cvss", None),
            program=getattr(args, "program", None) or "automattic")
    except (KeyError, ValueError) as exc:
        print("bounty: %s" % exc)
        return 2
    print("Estimated bounty (%s, %s%s): $%d-$%d"
          % (getattr(args, "program", "automattic"),
             getattr(args, "severity", "?"),
             (" CVSS %s" % getattr(args, "cvss", None)
              if getattr(args, "cvss", None) is not None else ""),
             low, high))
    print(note)
    return 0


# ---------------------------------------------------------------------------
# cli.py wiring snippet — bounty command (for the coordinator;
# do NOT paste this module into cli.py, only the snippet):
#
#   def _cmd_bounty(rest, cfg):
#       try:
#           from . import bounty as bounty_mod
#       except ImportError:
#           print("bounty: modul bounty belum tersedia.")
#           return 2
#       parser = bounty_mod.build_bounty_parser()
#       return bounty_mod.cmd_bounty(parser.parse_args(rest))
#
# And in _COMMAND_HANDLERS add:  "bounty": _cmd_bounty,
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    raise SystemExit(cmd_bounty(build_bounty_parser().parse_args()))
