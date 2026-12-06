"""vault.py — evidence vault (spec #11, P1).

Every raw probe response is stored COMPRESSED per finding, so any
confirmed finding can be reproduced exactly from the audit dir alone.

Layout (inside the audit dir)::

    <audit_dir>/vault/<finding_id>/responses.json.gz

One gzip-compressed JSON list; one entry per probe::

    {"probe_id": "P1", "ts": "2026-12-06T10:00:00Z",
     "raw_request": "curl ...", "status": 200,
     "body_hash": "<sha256 of the FULL body>",
     "body_excerpt": "<first 64 KB of the body>",
     "truncated": false}

The full body is never stored — only a 64 KB excerpt plus the SHA-256
of the full body, so a later re-run can prove the excerpt matches the
original response without keeping megabytes of HTML per probe.
``truncated`` is True when the body was longer than the cap.

Pure file I/O, stdlib only. No network, no lab.
"""

import gzip
import hashlib
import json
import os
import re

__all__ = ["store_evidence", "load_evidence", "list_vault",
           "cmd_vault", "build_vault_parser", "MAX_BODY_BYTES"]

# Max stored body per response (64 KiB). Bodies longer than this are
# cut; the hash still covers the FULL body.
MAX_BODY_BYTES = 64 * 1024


def _safe_finding_id(finding_id):
    """Safe folder name: letters/digits/'-'/'_' only, rest '_'."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", str(finding_id or "finding"))
    return cleaned.strip("_") or "finding"


def _body_text(body):
    """Normalise a response body to str (bytes -> utf-8, lossy)."""
    if body is None:
        return ""
    if isinstance(body, bytes):
        return body.decode("utf-8", errors="replace")
    return str(body)


def _entry_for(response):
    """One vault entry from one probe response dict."""
    body = _body_text(response.get("body", response.get("response_body", "")))
    body_bytes = body.encode("utf-8", errors="replace")
    truncated = len(body_bytes) > MAX_BODY_BYTES
    excerpt = body_bytes[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
    return {
        "probe_id": response.get("probe_id") or response.get("id") or "?",
        "ts": response.get("ts") or response.get("timestamp") or "",
        "raw_request": response.get("raw_request", ""),
        "status": response.get("status", response.get("status_code")),
        "body_hash": hashlib.sha256(body_bytes).hexdigest(),
        "body_excerpt": excerpt,
        "truncated": truncated,
    }


def store_evidence(audit_dir, finding_id, responses):
    """Store probe responses for one finding, gzip-compressed.

    ``responses`` is a list of probe result dicts (as produced by
    run_probe / run_plan — keys probe_id/id, ts, raw_request, status /
    status_code, body / response_body). Appends to the existing vault
    file for this finding when one already exists (dedup by probe_id:
    a re-stored probe replaces its old entry). Returns the written
    path.
    """
    audit_dir = os.path.abspath(audit_dir)
    folder = os.path.join(audit_dir, "vault", _safe_finding_id(finding_id))
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "responses.json.gz")
    existing = load_evidence(audit_dir, finding_id)
    by_id = {e.get("probe_id"): e for e in existing
             if isinstance(e, dict)}
    for response in responses or []:
        if not isinstance(response, dict):
            continue
        entry = _entry_for(response)
        by_id[entry["probe_id"]] = entry
    ordered = [by_id[k] for k in sorted(by_id)]
    payload = json.dumps(ordered, indent=2, ensure_ascii=False).encode(
        "utf-8")
    with gzip.open(path, "wb") as handle:
        handle.write(payload)
    return path


def load_evidence(audit_dir, finding_id):
    """Load stored evidence for one finding; [] when nothing stored."""
    path = os.path.join(os.path.abspath(audit_dir), "vault",
                        _safe_finding_id(finding_id), "responses.json.gz")
    if not os.path.isfile(path):
        return []
    try:
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    return data if isinstance(data, list) else []


def list_vault(audit_dir):
    """List stored evidence in one audit dir.

    Returns [{"finding_id": ..., "entries": n, "bytes": size}, ...]
    sorted by finding id. Missing/empty vault -> [].
    """
    vault_dir = os.path.join(os.path.abspath(audit_dir), "vault")
    if not os.path.isdir(vault_dir):
        return []
    out = []
    for name in sorted(os.listdir(vault_dir)):
        path = os.path.join(vault_dir, name, "responses.json.gz")
        if not os.path.isfile(path):
            continue
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        out.append({"finding_id": name,
                    "entries": len(load_evidence(audit_dir, name)),
                    "bytes": size})
    return out


def _resolve_audit_dir(audits_dir, slug, audit_dir=None):
    """Resolve an audit dir: explicit --audit-dir wins, else the
    newest audits/<slug>-*/ dir (sorted, last = newest version)."""
    if audit_dir:
        return audit_dir
    if not slug:
        return None
    candidates = sorted(
        d for d in __import__("glob").glob(
            os.path.join(audits_dir or "audits", "%s-*" % slug))
        if os.path.isdir(d))
    return candidates[-1] if candidates else None


def build_vault_parser():
    """Argparse parser for `wp-audit vault list <slug> [--finding ID]`."""
    import argparse
    parser = argparse.ArgumentParser(prog="wp-audit vault")
    sub = parser.add_subparsers(dest="vault_action")
    listing = sub.add_parser("list", help="list stored evidence")
    listing.add_argument("slug", nargs="?", default=None)
    listing.add_argument("--finding", default=None)
    listing.add_argument("--audits-dir", default="audits")
    listing.add_argument("--audit-dir", default=None)
    return parser


def cmd_vault(args):
    """Handler CLI `wp-audit vault` (return exit code)."""
    if isinstance(args, (list, tuple)):
        args = build_vault_parser().parse_args(list(args))
    if getattr(args, "vault_action", None) != "list":
        print("vault: sub-command needed (list).")
        print("  wp-audit vault list <slug> [--finding ID]")
        return 2
    audit_dir = _resolve_audit_dir(
        getattr(args, "audits_dir", None) or "audits",
        getattr(args, "slug", None),
        getattr(args, "audit_dir", None))
    if not audit_dir or not os.path.isdir(audit_dir):
        print("vault: audit dir not found for slug %r."
              % getattr(args, "slug", None))
        return 1
    finding = getattr(args, "finding", None)
    if finding:
        entries = load_evidence(audit_dir, finding)
        if not entries:
            print("vault: no evidence stored for finding %r in %s."
                  % (finding, audit_dir))
            return 1
        print("Evidence for %s (%s): %d probe(s)"
              % (finding, audit_dir, len(entries)))
        for entry in entries:
            print("  - %s | HTTP %s | sha256 %s%s | %s"
                  % (entry.get("probe_id"), entry.get("status"),
                     (entry.get("body_hash") or "")[:12],
                     " (truncated, 64 KB excerpt kept)"
                     if entry.get("truncated") else "",
                     (entry.get("ts") or "")))
        return 0
    rows = list_vault(audit_dir)
    if not rows:
        print("vault: no evidence stored in %s yet." % audit_dir)
        print("  Evidence is stored when a finding is confirmed "
              "(see vault.py wiring snippet).")
        return 0
    print("Evidence vault (%s):" % audit_dir)
    total_bytes = 0
    for row in rows:
        print("  - %s: %d probe(s), %d bytes (gzip)"
              % (row["finding_id"], row["entries"], row["bytes"]))
        total_bytes += row["bytes"]
    print("  Total: %d bytes compressed." % total_bytes)
    return 0


# ---------------------------------------------------------------------------
# probes.py / cli.py wiring snippet — store evidence after a finding is
# confirmed (for the coordinator; do NOT paste this module into
# probes.py, only the snippet). Place it in run_plan(), right after the
# results loop finishes and BEFORE dynamic.json is written, so the
# vault is filled from the same `results` list:
#
#   # Evidence vault (spec #11, P1): store raw responses per finding.
#   try:
#       from . import vault as _vault_mod
#       confirmed_ids = {r["id"] for r in results
#                        if r.get("verdict") == "CONFIRMED"}
#       for _fid in sorted(confirmed_ids):
#           _related = [r for r in results if r.get("id") == _fid]
#           _vault_mod.store_evidence(audit_dir, _fid, [
#               {"probe_id": r.get("id"), "ts": r.get("ts", ""),
#                "raw_request": r.get("raw_request", ""),
#                "status": r.get("status_code"),
#                "body": r.get("response_body", r.get("evidence", ""))}
#               for r in _related])
#   except Exception:
#       pass  # vault failure must never fail the audit itself
#
# NOTE: run_probe() only keeps body[:500] in result["evidence"] unless
# keep_body=True, so the stored excerpt is at most 500 chars for normal
# probes — the body_hash then covers that stored excerpt, not the full
# live body. For full 64 KB excerpts, pass keep_body=True for probes
# chained to a confirmed finding (see _chaining_sources in probes.py).
#
# cli.py wiring snippet:
#
#   def _cmd_vault(rest, cfg):
#       try:
#           from . import vault as vault_mod
#       except ImportError:
#           print("vault: vault module not available yet.")
#           return 2
#       parser = vault_mod.build_vault_parser()
#       return vault_mod.cmd_vault(parser.parse_args(rest))
#
# And in _COMMAND_HANDLERS add:  "vault": _cmd_vault,
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    raise SystemExit(cmd_vault(build_vault_parser().parse_args()))
