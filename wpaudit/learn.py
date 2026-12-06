"""wp-audit — learn mode (STUB v1.1).

DESIGN (not implemented yet — v1.1 target):
    `wp-audit learn <slug>` runs an audit as usual, but at
    each step it EXPLAINS in Indonesian what is happening
    and why:

    - Each vector in the attack matrix: what the vulnerability is,
      why that class is dangerous in WordPress, and example code
      patterns to look for.
    - Each dynamic probe: what is tested, what kind of response
      signals vulnerable vs safe, and how to read the result.
    - Each finding: the cause-and-effect chain (root -> guard ->
      missing condition) in plain language, plus what to learn
      next (e.g. "read about capability checks in WP").

    Goal: The user learns tactics while watching the audit log run
    (not just receiving the final report). Explanations use data
    that already exists — attack_matrix.json, probe_library.json, and
    references/audit-checklists.md — no AI and no external API.

    cmd_learn() below deliberately only prints the v1.1 message and
    returns exit code 2 — DO NOT fake running an audit
    while explaining.
"""

# v1.1 — not implemented yet.


def cmd_learn(args):
    """Handler CLI `wp-audit learn <slug>` (stub v1.1)."""
    print("v1.1 — learn mode (wp-audit learn) not implemented yet")
    return 2


if __name__ == "__main__":
    import sys
    sys.exit(cmd_learn(sys.argv[1:]))
