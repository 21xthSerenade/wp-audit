"""wp-audit — compare two targets (STUB v1.1).

DESIGN (not implemented yet — v1.1 target):
    `wp-audit compare <slug1> <slug2>` answers: of two plugins/themes,
    which is more "cold" (fewer hunters working on it) and
    more promising to audit first — without running a full
    audit on both.

    Signals used (all from public / local data, no
    guessing):
    - Active install count + last update date (wordpress.org).
    - CVE history: CVE count, age of the latest CVE, and whether the
      latest version has patched all of them (fetch_cve_history).
    - Whether a VDP or Patchstack program exists (fetch_patchstack).
    - "Coldness" score: a big plugin rarely discussed in writeups /
      few public Patchstack reports = colder.
    - Previous local audit results, if any (audits/<slug>-*/).

    Output: comparison table + recommended order ("audit X first,
    because ..."), with a reason for each number — not just a score.

    cmd_compare() below deliberately only prints the v1.1 message and
    returns exit code 2 — DO NOT fake a comparison with
    invented numbers.
"""

# v1.1 — not implemented yet.


def cmd_compare(args):
    """Handler CLI `wp-audit compare <slug1> <slug2>` (stub v1.1)."""
    print("v1.1 — target comparison (wp-audit compare) not "
          "implemented yet")
    return 2


if __name__ == "__main__":
    import sys
    sys.exit(cmd_compare(sys.argv[1:]))
