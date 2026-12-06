#!/usr/bin/env python3
"""Tier C promotion pass: mine checklist-only CVE descriptions for
endpoint/param patterns and promote the ones with derivable
endpoints/params into real probe templates (Tier B).

Thin wrapper around wpaudit/derive.py promote_tierc (one
implementation — the derivation pipeline in update-db uses the same
function). Data-driven, regex/pattern-based; never fabricates
endpoints: promote ONLY records where an endpoint and param can be
derived from the description with a clear pattern; everything else
stays Tier C. Updates the corpus tier counts and the probe library.

Usage: python3 scripts/gen_promote_tierc.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from wpaudit.derive import promote_tierc

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(ROOT, "data", "cve_corpus.sqlite3")
LIB_PATH = os.path.join(ROOT, "data", "probe_library.json")


def main():
    with open(LIB_PATH, "r", encoding="utf-8") as handle:
        library_doc = json.load(handle)
    library = library_doc.get("probes", [])
    report = promote_tierc(DB_PATH, library)
    library_doc["probes"] = library
    with open(LIB_PATH, "w", encoding="utf-8") as handle:
        json.dump(library_doc, handle, indent=1, ensure_ascii=False)
        handle.write("\n")
    print("Tier C rows scanned: %d" % report["scanned"])
    print("records that gained endpoint/param info: %d"
          % report["info_gained"])
    print("promoted to Tier B (probe built): %d %s"
          % (report["promoted"], report["by_kind"]))
    print("promotable but unbuildable endpoint kind (stayed C): %d"
          % report["unbuildable"])
    print("promotable but CVE already probed (tier set B, no new probe): %d"
          % report["skipped_already_probed"])
    print("stayed Tier C: %d" % report["stayed_tier_c"])
    print("new tier counts: %s" % report["tiers"])
    print("library total now: %d" % len(library))
    return 0


if __name__ == "__main__":
    sys.exit(main())
