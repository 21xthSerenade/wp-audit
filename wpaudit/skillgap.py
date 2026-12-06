"""skillgap.py — skill-gap analyzer (v1.1 STUB).

STATUS: v1.1 — NOT IMPLEMENTED YET. cmd_skillgap() prints that
message and returns exit code 2. Nothing in this module reads any
audit or recommends anything yet; do not treat it as analysis.

FULL DESIGN (to implement in v1.1):

Goal
----
After an audit, tell the user which skills to read next — not by
guessing, but by comparing the vectors the audit TRIED against the
vectors it MISSED (or never got to).

Inputs (all local files, no network)
------------------------------------
- data/attack_matrix.json — the full vector list (what COULD be tried).
- The audit's probe plan: data/probe-plan.json when the audit saved
  one, else the probe ids in dynamic.json "probes" (what WAS tried).
- static.json findings + verdict.json weak_candidates (what was
  FOUND, and what was left weak — a weak candidate in a vector the
  audit barely probed is a strong "read this skill" signal).
- data/skills/skills_index.json — the skill catalogue (35 skills:
  bug-bounty-hunt-*, attack-vector-thinking, red-team-*, blue-team-*,
  threat-intel-osint, ...), each with the vectors/classes it covers.

Mapping
-------
Each attack vector maps to 1+ skills (kept in a small table in this
module, e.g. "sqli" -> bug-bounty-hunt-sqli + bug-bounty-hunt-web,
"second-order" -> attack-vector-thinking + bug-bounty-hunt-web,
"ssrf" -> bug-bounty-hunt-ssrf, "business-logic" ->
bug-bounty-hunt-business-logic, ...). A vector counts as MISSED when
it is in the matrix priority list for this plugin type but no probe
for it appears in the audit's plan/results, or when its probes all
ended "inconclusive" without a control pair.

Output
------
`wp-audit skillgap <audit-dir>` prints the top 3 skills to read,
each with: the missed vectors behind it, one line on why it matters
for THIS plugin type, and the skill file path
(data/skills/<name>.json). No more than 3 — the point is a short
reading list, not a catalogue dump. Exit 0 with the list, 1 when the
audit dir has no usable plan data.

Why a stub in v1
----------------
The mapping table (vector -> skills) and the "missed" definition need
the probe-plan format to settle (probe-plan.json is written by the
coordinator's audit flow). Shipping a guessed mapping now would give
the user wrong reading advice, so v1 ships the design and the honest
"not implemented yet" message instead.
"""

__all__ = ["cmd_skillgap", "build_skillgap_parser"]


def build_skillgap_parser():
    """Argparse parser for `wp-audit skillgap ...` (stub)."""
    import argparse
    parser = argparse.ArgumentParser(prog="wp-audit skillgap")
    parser.add_argument("audit_dir", nargs="?", default=None)
    return parser


def cmd_skillgap(args):
    """Handler CLI `wp-audit skillgap` (STUB — always returns 2)."""
    print("skillgap: v1.1 — not implemented yet.")
    print("  Design: after an audit, map vectors tried/missed (from")
    print("  matrix.json + probe-plan.json) to skill files in")
    print("  data/skills/ and suggest the top 3 to read.")
    print("  See the module docstring of wpaudit/skillgap.py.")
    return 2


# ---------------------------------------------------------------------------
# cli.py wiring snippet — skillgap command (for the coordinator, v1.1):
#
#   def _cmd_skillgap(rest, cfg):
#       try:
#           from . import skillgap as skillgap_mod
#       except ImportError:
#           print("skillgap: skillgap module not available yet.")
#           return 2
#       parser = skillgap_mod.build_skillgap_parser()
#       return skillgap_mod.cmd_skillgap(parser.parse_args(rest))
#
# And in _COMMAND_HANDLERS add:  "skillgap": _cmd_skillgap,
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    raise SystemExit(cmd_skillgap(build_skillgap_parser().parse_args()))
