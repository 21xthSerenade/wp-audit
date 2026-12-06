#!/usr/bin/env python3
"""Regenerate the shipped snapshots from the plain data files.

Thin wrapper around wpaudit/derive.py pack_probe_snapshot /
pack_corpus_parts (one implementation — the derivation pipeline in
update-db uses the same functions).

  * data/probe_library.json -> data/probe_library.json.gz.b64
    (gzip + base64, one file)
  * data/cve_corpus.sqlite3 -> data/cve_corpus.sqlite3.gz.b64.partNN
    (gzip + base64, split into ~1.9 MB chunks so no single file
    exceeds the push path limit)

The plain files are generated on first use from these snapshots and
are never committed; the snapshots are the source of truth.

Usage: python3 scripts/regen_snapshots.py [--probes-only | --corpus-only]
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from wpaudit.derive import pack_corpus_parts, pack_probe_snapshot

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(argv):
    probes_only = "--probes-only" in argv
    corpus_only = "--corpus-only" in argv
    if not probes_only:
        gz_len, b64_len, nparts = pack_corpus_parts(
            os.path.join(ROOT, "data", "cve_corpus.sqlite3"),
            os.path.join(ROOT, "data", "cve_corpus.sqlite3.gz.b64"))
        print("corpus: %d gz bytes -> %d b64 chars in %d parts"
              % (gz_len, b64_len, nparts))
    if not corpus_only:
        with open(os.path.join(ROOT, "data", "probe_library.json"),
                  "r", encoding="utf-8") as handle:
            library_doc = json.load(handle)
        gz_len, b64_len = pack_probe_snapshot(
            library_doc,
            os.path.join(ROOT, "data", "probe_library.json.gz.b64"))
        print("probes: %d gz bytes -> %d b64 chars"
              % (gz_len, b64_len))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
