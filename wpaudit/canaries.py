"""canaries.py — second-order canary tracking (spec #10).

Every stored payload gets a UNIQUE canary id, so when a canary shows
up later in a read path (diff, preview, breadcrumb, email, export,
admin list) the tool knows exactly WHICH stored payload fired and
where. Precedent: PRIVATE-CANARY-789 (Duplicate Post W1) and the
display_name shortcode (All in One SEO).

Marker style stays compatible with data/canaries.json: markers are
plain uppercase strings like CANARY-<slug>-<8 hex> or the older
WP-AUDIT-CANARY-* prefixes — check_fired / scan_text_for_canaries
work with any marker string.

JSON file store only, temp files in tests. All comments in simple
English. Python 3.8+ stdlib only.
"""

import json
import os
import re
import uuid
from datetime import datetime, timezone

# Default store, relative to the audit workspace root.
DEFAULT_STORE = os.path.join("audits", "canaries.json")

# A canary id looks like CANARY-<slug>-<8 uppercase hex>.
_CANARY_RE = re.compile(r"^CANARY-[A-Z0-9][A-Z0-9\-]*-[0-9A-F]{8}$")

# A class marker inside a payload, e.g. WP-AUDIT-CANARY-RCE.
# The audit suffix (slug + hex) is appended after the class:
# WP-AUDIT-CANARY-RCE-AMP-A1B2C3D4.
_AUDIT_CANARY_RE = re.compile(r"WP-AUDIT-CANARY-[A-Z0-9][A-Z0-9\-]*")


def _clean_slug(slug):
    """Sanitise a plugin slug for a canary id: uppercase, only
    A-Z, 0-9 and "-", truncated to 24 chars."""
    clean = re.sub(r"[^A-Z0-9]+", "-",
                   str(slug or "plugin").upper()).strip("-")
    return clean[:24] or "PLUGIN"


def new_canary(slug, kind="stored"):
    """Make a unique canary id like CANARY-<slug>-<8 hex>.

    ``slug`` is uppercased and sanitised (only A-Z, 0-9, "-").
    ``kind`` is NOT part of the id — it is recorded by
    register_canary() alongside the payload and sink.
    """
    clean = _clean_slug(slug)
    suffix = uuid.uuid4().hex[:8].upper()
    return "CANARY-%s-%s" % (clean, suffix)


def new_audit_suffix(slug):
    """One suffix for an audit run, like AMP-A1B2C3D4.

    The slug names the plugin being audited; the random 8-hex tail
    makes the suffix unique per run. Class markers become
    WP-AUDIT-CANARY-<CLASS>-<SLUG>-<8 hex>, so a leftover marker
    from an earlier audit (e.g. a stored payload still in the lab
    database) cannot be misread as a new finding, and two findings
    in one audit never share one marker.
    """
    return "%s-%s" % (_clean_slug(slug), uuid.uuid4().hex[:8].upper())


def with_audit_suffix(marker, suffix):
    """Return "MARKER-SUFFIX"; no-op when the suffix is falsy."""
    if not suffix:
        return marker
    return "%s-%s" % (marker, suffix)


def suffix_canaries_in_text(text, suffix):
    """Append "-SUFFIX" to every WP-AUDIT-CANARY-* marker in text.

    No-op when the suffix is falsy. Only the class markers are
    suffixed; other text (including plain CANARY-* ids) is left
    alone.
    """
    if not suffix:
        return text
    return _AUDIT_CANARY_RE.sub(
        lambda match: "%s-%s" % (match.group(0), suffix), str(text))


def is_canary_id(text):
    """True when `text` looks like a canary id from new_canary()."""
    return bool(text) and bool(_CANARY_RE.match(str(text).strip()))


def load_canaries(store_path):
    """Load the canary store (list of dicts). Missing/corrupt file
    returns [] — never raises on a bad store."""
    try:
        with open(store_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        records = data.get("canaries") or []
    elif isinstance(data, list):
        records = data
    else:
        return []
    return [r for r in records if isinstance(r, dict)]


def _save_canaries(store_path, records):
    """Write the store atomically (tmp file + os.replace)."""
    directory = os.path.dirname(os.path.abspath(store_path))
    os.makedirs(directory, exist_ok=True)
    tmp = store_path + ".tmp"
    payload = {"canaries": records}
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    os.replace(tmp, store_path)


def register_canary(store_path, canary, payload, sink, kind="stored"):
    """Record a canary: {id, payload, sink, kind, created_at}.

    Same id twice updates the record instead of duplicating it.
    Returns the record dict.
    """
    records = load_canaries(store_path)
    record = {
        "id": canary,
        "payload": payload,
        "sink": sink,
        "kind": kind,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    for index, existing in enumerate(records):
        if existing.get("id") == canary:
            records[index] = record
            _save_canaries(store_path, records)
            return record
    records.append(record)
    _save_canaries(store_path, records)
    return record


def check_fired(text, canary):
    """True when the canary id appears in `text` (read path output)."""
    if not text or not canary:
        return False
    return str(canary) in str(text)


def scan_text_for_canaries(text, known_canaries):
    """Return the list of known canary ids found in `text`.

    known_canaries may be a list of id strings or a list of record
    dicts with an "id" key (as load_canaries returns). Order follows
    the input order; each id appears at most once.
    """
    if not text:
        return []
    text = str(text)
    fired = []
    for item in known_canaries or []:
        canary = item.get("id") if isinstance(item, dict) else item
        if canary and str(canary) not in fired and str(canary) in text:
            fired.append(str(canary))
    return fired


if __name__ == "__main__":
    canary = new_canary("my-plugin", "stored")
    print("new canary:", canary)
    print("is_canary_id:", is_canary_id(canary))
    print("fired:", check_fired("page shows %s here" % canary, canary))
    print("audit suffix:", new_audit_suffix("my-plugin"))
