"""depgraph.py — plugin dependency graph (P2 STUB — v1.1, NOT implemented).

This module is an honest stub: `cmd_depgraph()` prints a clear
"v1.1 — not implemented yet" message and returns exit code 2. There
is NO fake functionality here — no graph is built, no score is
computed, nothing is written to disk.

FULL DESIGN (for the v1.1 implementation):

Data sources (all local, from the extracted plugin/theme root):
  1. Plugin readme header "Requires Plugins:" — the WordPress.org
     dependency header (comma-separated slugs, since WP 6.5).
     Also "Requires at least" / "Requires PHP" are version floors,
     not dependencies — do NOT treat them as edges.
  2. composer.json — "require" keys that map to WordPress plugins
     (wpackagist-plugin/*) or libraries; plain PHP libraries count
     as vendored-dependency edges, not plugin edges.
  3. Bundled / vendored libraries — vendor/ and other vendored
     directories, plus well-known bundled JS (jquery, etc.). Each
     vendored library is a node with its version when detectable
     (composer.lock / package.json / version header in the file).

Graph output format (JSON, written next to the audit dir):
  {
    "slug": "example-plugin",
    "nodes": [{"id": "example-plugin", "type": "plugin"},
              {"id": "woocommerce", "type": "plugin"},
              {"id": "guzzlehttp/guzzle", "type": "library",
               "version": "7.5.0"}],
    "edges": [{"from": "example-plugin", "to": "woocommerce",
               "via": "readme Requires Plugins"},
              {"from": "example-plugin", "to": "guzzlehttp/guzzle",
               "via": "composer.json"}],
    "missing": ["woocommerce"]   # declared but not installed in lab
  }

Attack-surface scoring idea (for the audit report, not a verdict):
  - Each declared plugin dependency adds its own attack surface:
    score += 1 per plugin edge, +0.5 per library edge.
  - A MISSING dependency (declared, not installed in the lab) is a
    finding-adjacent warning: the plugin's guarded code paths may
    behave differently without it, and the dependency itself may be
    the softer target ("audit the dependency next").
  - A dependency with a KNOWN CVE in its installed version (from the
    CVE history fetch) raises the plugin's priority in hunt ranking.
  - Cycles (A requires B requires A) are flagged, not scored — they
    usually mean a misread header, not a real cycle.

Planned CLI (v1.1):
  wp-audit depgraph <slug> [--audit-dir DIR] [--out FILE]

Python 3.8+ stdlib only. Comments in simple English.
"""

import argparse

__all__ = ["cmd_depgraph", "build_depgraph_parser"]


def build_depgraph_parser():
    """Argparse parser for `wp-audit depgraph` (v1.1 stub)."""
    parser = argparse.ArgumentParser(prog="wp-audit depgraph")
    parser.add_argument("slug", nargs="?", default=None)
    parser.add_argument("--audit-dir", default=None)
    parser.add_argument("--out", default=None)
    return parser


def cmd_depgraph(args):
    """Handler CLI `wp-audit depgraph` — STUB for v1.1.

    Always prints the not-implemented message and returns exit
    code 2. `args` is an argparse namespace or argv list (ignored
    beyond parsing, so --help still works).
    """
    if isinstance(args, (list, tuple)):
        args = build_depgraph_parser().parse_args(list(args))
    print("depgraph: v1.1 — not implemented yet.")
    print("Planned: dependency graph from readme 'Requires Plugins', "
          "composer.json, and vendored libraries, with an "
          "attack-surface score. See wpaudit/depgraph.py docstring "
          "for the full design.")
    return 2


if __name__ == "__main__":
    import sys
    raise SystemExit(cmd_depgraph(sys.argv[1:]))
