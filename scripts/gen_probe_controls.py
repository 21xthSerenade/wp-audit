#!/usr/bin/env python3
"""Generate data/probe_controls.json — per-probe controls overlay.

Thin wrapper around wpaudit/derive.py build_controls (one
implementation — the derivation pipeline in update-db uses the same
function). Every probe that can carry a control pair gets one,
derived from the probe itself (never invented): a positive control
(the same request as an admin, expected 200) and a negative control
(the same request with benign parameters, expected 200, marker
absent). Probes with placeholder endpoints carry no controls.

Usage: python3 scripts/gen_probe_controls.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from wpaudit.derive import build_controls

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB_PATH = os.path.join(ROOT, "data", "probe_library.json")
OUT_PATH = os.path.join(ROOT, "data", "probe_controls.json")


def main():
    with open(LIB_PATH, "r", encoding="utf-8") as handle:
        library_doc = json.load(handle)
    library = library_doc.get("probes", [])
    overlay, counts = build_controls(library)
    with open(OUT_PATH, "w", encoding="utf-8") as handle:
        json.dump(overlay, handle, indent=1, ensure_ascii=False)
        handle.write("\n")
    print("probes: %d" % len(library))
    print("controls: %s" % counts)
    print("overlay entries: %d" % len(overlay["controls"]))
    print("wrote %s (%d bytes)"
          % (OUT_PATH, os.path.getsize(OUT_PATH)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
