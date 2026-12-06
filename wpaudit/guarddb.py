"""guarddb.py — local guard database (P2): the store is REAL, the auto-skip is TODO.

The problem solved: audits often repeat hypotheses ALREADY
proven dead — e.g. the hypothesis "missing-cap-check in AJAX X" turns
out to be guarded by a current_user_can() missed during the static audit.
Without notes, the next audit (re-audit / --recheck) repeats the same
hypothesis and wastes time.

What this module DOES (real, v1.0):
  - record_guard(): append one guard entry to guards.json (local JSON).
  - lookup_guards(): read back all guards for one plugin.
  - is_dead(): True when that vector/hypothesis is already recorded dead.

What this module DOES (spec #9, P1 — promoted from the P2 stub):
  - record_static_guard() / record_false_positive(): record a guard for
    one static finding (kind + file + pattern + reason).
  - matching_guards(): which guards match one finding.
  - apply_guards(): split static findings into (kept, skipped); each
    skipped finding is marked finding["skipped_by_guard"].
  - cmd_guard(): CLI `wp-audit guard learn <slug> <finding-id> <reason>`
    and `wp-audit guard list <slug>`.

What this module DOES (v1.1 — probe-plan auto-skip, real):
  - should_skip_probe() / filter_probes(): probes whose guard
    signature was already confirmed dead are skipped before they
    run. Wired into probes.run_plan() (slug=...) and
    massprobe.run_mass_probes() (slug=...) — skipped probes are
    recorded with verdict "skipped", never deleted silently.

What this module does NOT do (still manual):
  - Automatic learning from audit results (a finding is only
    recorded as a guard when the user runs `guard learn`) — the
    store only learns what a human records.

Format store (guards.json — one JSON file, list of dict):
    [
      {
        "plugin_slug": "example-plugin",
        "hypothesis_id": "H3",
        "vector_id": "ajax-missing-cap-check",
        "guard": "current_user_can('manage_options') in the callback",
        "missing_condition": "none — guard closes all roles below admin",
        "recorded_at": "2026-12-06T...",
        "status": "dead"
      },
      {
        "plugin_slug": "akismet",
        "kind": "sink-sql",
        "file": "class.akismet-admin.php",
        "pattern": "$wpdb->prepare(",
        "reason": "query already prepared — not SQLi",
        "guard": "query already prepared — not SQLi",
        "recorded_at": "2026-12-06T...",
        "status": "dead"
      }
    ]

Storage choice (spec #9): the EXISTING single-file layout is kept
(repo-root guards.json, one JSON list). A per-slug layout
(hunt/guarddb/<slug>.json) was considered, but splitting the store
would break lookup_guards()/is_dead() callers and the existing
guards.json already on disk. New-style entries carry kind/file/
pattern fields inside the same list, so old and new entries coexist.

Default store location: <repo>/guards.json (parent of the wpaudit package).
All functions take an explicit store_path so tests can use a temp file
without dirtying the repo.
"""

import datetime
import json
import os


def _default_store_path():
    """Default guards.json location — repo root (parent of the wpaudit package)."""
    return os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "guards.json")


def _load_store(store_path):
    """Read the store; missing file -> empty list. Broken file -> ValueError."""
    if not os.path.isfile(store_path):
        return []
    with open(store_path, "r", encoding="utf-8") as handle:
        try:
            data = json.load(handle)
        except json.JSONDecodeError as exc:
            raise ValueError(
                "guards.json broken (not valid JSON) in %s: %s — "
                "fix it manually or delete the file (its contents will be lost)"
                % (store_path, exc))
    if not isinstance(data, list):
        raise ValueError(
            "guards.json in %s must contain a JSON list, not %s"
            % (store_path, type(data).__name__))
    return data


def _save_store(store_path, data):
    """Write the store as atomically as possible: write a temp file then rename."""
    directory = os.path.dirname(os.path.abspath(store_path))
    os.makedirs(directory, exist_ok=True)
    tmp_path = store_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
    os.replace(tmp_path, store_path)


def record_guard(plugin_slug, hypothesis_id, guard, missing_condition,
                 vector_id=None, store_path=None,
                 kind=None, file=None, pattern=None, reason=None):
    """Record one guard that kills a hypothesis. Return the entry.

    - plugin_slug: wordpress.org plugin slug (e.g. "hello-dolly").
    - hypothesis_id: hypothesis ID from matrix.py (e.g. "H3").
    - guard: what blocks exploitation (free text, in English).
    - missing_condition: what condition would (not) make it
      exploitable — when the guard closes everything, write "none".
    - vector_id: attack vector ID (e.g. "ajax-missing-cap-check"),
      optional but recommended — this is the key is_dead() uses.
    Old entries with the same (plugin_slug, hypothesis_id) are NOT
    deleted — guard history stays stored; is_dead() only needs one
    matching entry.

    New form (spec #9, keyword-only): record_guard(slug,
    kind="sink-sql", file="a.php", pattern="$wpdb->prepare(",
    reason="...") — same as record_static_guard(), only via the
    old function name. The new form MUST use keywords (kind=/file=/
    pattern=/reason=) because the argument positions are already used
    by the old form; a positional call record_guard(slug, kind, file,
    pattern, reason) will map wrongly — use record_static_guard()
    for positional calls.
    """
    store_path = store_path or _default_store_path()
    if kind is not None:
        return record_static_guard(
            plugin_slug, kind, file, pattern,
            reason if reason is not None else (guard or ""),
            store_path=store_path)
    entry = {
        "plugin_slug": plugin_slug,
        "hypothesis_id": hypothesis_id,
        "vector_id": vector_id,
        "guard": guard,
        "missing_condition": missing_condition,
        "recorded_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "status": "dead",
    }
    data = _load_store(store_path)
    data.append(entry)
    _save_store(store_path, data)
    return entry


def lookup_guards(plugin_slug, store_path=None):
    """Return all guard entries for one plugin (list, may be empty).

    Order: recording order (oldest first).
    """
    store_path = store_path or _default_store_path()
    return [entry for entry in _load_store(store_path)
            if entry.get("plugin_slug") == plugin_slug]


def is_dead(plugin_slug, vector_id, store_path=None):
    """True when this vector/hypothesis is already recorded dead for that plugin.

    Matches when vector_id equals entry.vector_id OR entry
    .hypothesis_id — so the caller can use whichever ID it
    has. False when no entry matches (that does not mean the hypothesis
    is alive — only that it has never been recorded dead).
    """
    store_path = store_path or _default_store_path()
    for entry in _load_store(store_path):
        if entry.get("plugin_slug") != plugin_slug:
            continue
        if entry.get("vector_id") == vector_id:
            return True
        if entry.get("hypothesis_id") == vector_id:
            return True
    return False


# ---------------------------------------------------------------------------
# Spec #9, P1 — guard learning DB for STATIC findings (promoted from P2).
# ---------------------------------------------------------------------------

def record_static_guard(slug, kind, file, pattern, reason,
                        store_path=None):
    """Record one guard for a static finding (new-style entry).

    - slug: plugin slug, e.g. "akismet".
    - kind: finding kind, e.g. "sink-sql" (matches finding["kind"]).
    - file: relative path inside the plugin, e.g.
      "class.akismet-admin.php" (matches finding["file"]).
    - pattern: code substring that proves the guard, e.g.
      "$wpdb->prepare(" — matched as a substring of the finding's
      snippet/title. May be None when the guard is file-wide.
    - reason: why this finding is a false positive / dead, in plain
      English (shown when the finding is skipped).
    Returns the stored entry dict. Same guards.json list store as the
    old record_guard() — old and new entries coexist.
    """
    store_path = store_path or _default_store_path()
    entry = {
        "plugin_slug": slug,
        "kind": kind,
        "file": file,
        "pattern": pattern,
        "reason": reason,
        "guard": reason,
        "hypothesis_id": None,
        "vector_id": kind,
        "missing_condition": "guard recorded — see reason",
        "recorded_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "status": "dead",
    }
    data = _load_store(store_path)
    data.append(entry)
    _save_store(store_path, data)
    return entry


def record_false_positive(slug, finding, reason, store_path=None):
    """Record a guard learned from one audit finding dict.

    Captures file/kind/pattern from the finding automatically:
    file = finding["file"], kind = finding["kind"], pattern = first
    non-empty line of finding["snippet"] (stripped, max 120 chars)
    when it looks like code, else None. Returns the stored entry.
    """
    if not isinstance(finding, dict):
        raise ValueError("finding must be an audit finding dict")
    pattern = None
    snippet = finding.get("snippet") or ""
    for line in str(snippet).splitlines():
        line = line.strip()
        if line:
            pattern = line[:120]
            break
    return record_static_guard(
        slug, finding.get("kind"), finding.get("file"), pattern,
        reason, store_path=store_path)


def _guard_matches(guard, finding):
    """True when one guard entry matches one static finding dict.

    Match rules (either is enough):
      (a) kind matches AND file matches, OR
      (b) the guard's pattern appears as a substring of the
          finding's snippet or title.
    Old-style entries (no kind/file/pattern) match when their
    vector_id equals the finding kind, or their hypothesis_id equals
    the finding id.
    """
    if not isinstance(finding, dict):
        return False
    kind = finding.get("kind")
    file_value = finding.get("file")
    # New-style entries.
    if guard.get("kind") is not None or guard.get("file") is not None \
            or guard.get("pattern"):
        if guard.get("kind") and guard.get("file"):
            if guard.get("kind") == kind \
                    and guard.get("file") == file_value:
                return True
        pattern = guard.get("pattern")
        if pattern:
            haystack = "%s\n%s" % (finding.get("snippet") or "",
                                   finding.get("title") or "")
            if str(pattern) in haystack:
                return True
        return False
    # Old-style entries: match by vector_id (kind) or hypothesis_id.
    if guard.get("vector_id") and guard.get("vector_id") == kind:
        return True
    if guard.get("hypothesis_id") \
            and guard.get("hypothesis_id") == finding.get("id"):
        return True
    return False


def matching_guards(slug, finding, store_path=None):
    """List of guard entries matching one static finding (may be empty)."""
    store_path = store_path or _default_store_path()
    return [entry for entry in _load_store(store_path)
            if entry.get("plugin_slug") == slug
            and _guard_matches(entry, finding)]


def apply_guards(slug, findings, store_path=None):
    """Filter static findings through the guard DB.

    Returns (kept, skipped): two lists of finding dicts. Each skipped
    finding is a COPY of the original with
    finding["skipped_by_guard"] = <reason> added, so the caller can
    still show it as "dead (skipped — guard recorded)" instead of
    deleting it silently. Input dicts are not mutated.
    """
    kept = []
    skipped = []
    for finding in findings or []:
        matches = matching_guards(slug, finding, store_path)
        if not matches:
            kept.append(finding)
            continue
        guard = matches[0]
        reason = (guard.get("reason") or guard.get("guard")
                  or "guard recorded")
        copy = dict(finding) if isinstance(finding, dict) else finding
        if isinstance(copy, dict):
            copy["skipped_by_guard"] = reason
            copy["status"] = "dead"
        skipped.append(copy)
    return kept, skipped


# ---------------------------------------------------------------------------
# Probe-plan auto-skip (v1.1): probes whose guard signature was already
# confirmed dead are skipped before they run — wired into
# probes.run_plan() and massprobe.run_mass_probes().
# ---------------------------------------------------------------------------

def _probe_guard_keys(probe):
    """Guard keys one probe answers to (vector/class/id, lowercased).

    A probe dict can carry "vector_id" (binder output), "class"
    (probe-plan format, e.g. "sqli"), or only its "id" (e.g.
    "sqli-error"). All three are tried, because guard entries were
    recorded under whichever id the auditor had at the time.
    """
    keys = set()
    if not isinstance(probe, dict):
        return keys
    for field in ("vector_id", "vector", "class", "id"):
        value = probe.get(field)
        if value:
            keys.add(str(value).strip().lower())
    # "sqli-error" style ids also answer to their class prefix.
    probe_id = str(probe.get("id") or "")
    if "-" in probe_id:
        keys.add(probe_id.split("-", 1)[0].lower())
    return keys


def should_skip_probe(slug, probe, store_path=None):
    """(skip_bool, reason) — True when a recorded guard kills this probe.

    Matches when any of the probe's guard keys equals a guard entry's
    vector_id or hypothesis_id for this plugin. False when no guard
    matches (that does not mean the probe will succeed — only that
    it was never recorded dead).
    """
    store_path = store_path or _default_store_path()
    keys = _probe_guard_keys(probe)
    if not keys:
        return False, ""
    for entry in _load_store(store_path):
        if entry.get("plugin_slug") != slug:
            continue
        entry_keys = set()
        for field in ("vector_id", "hypothesis_id"):
            value = entry.get(field)
            if value:
                entry_keys.add(str(value).strip().lower())
        hit = keys & entry_keys
        if hit:
            reason = (entry.get("reason") or entry.get("guard")
                      or "guard recorded")
            return True, ("guard recorded for %s: %s"
                          % (sorted(hit)[0], reason))
    return False, ""


def filter_probes(slug, probes, store_path=None):
    """Split a probe plan into (kept, skipped) via the guard DB.

    Each skipped probe is a COPY with probe["skipped_by_guard"] set
    and probe["verdict"] = "skipped", so the runner can record it
    as skipped instead of deleting it silently. Input dicts are not
    mutated.
    """
    kept = []
    skipped = []
    for probe in probes or []:
        skip, reason = should_skip_probe(slug, probe, store_path)
        if not skip:
            kept.append(probe)
            continue
        copy = dict(probe) if isinstance(probe, dict) else probe
        if isinstance(copy, dict):
            copy["skipped_by_guard"] = reason
            copy["verdict"] = "skipped"
        skipped.append(copy)
    return kept, skipped


def _latest_audit_dir(slug, audits_dir):
    """Newest audits/<slug>-*/ dir (by name), or None."""
    try:
        names = sorted(
            d for d in os.listdir(audits_dir)
            if d.startswith(slug + "-")
            and os.path.isdir(os.path.join(audits_dir, d)))
    except OSError:
        return None
    if not names:
        return None
    return os.path.join(audits_dir, names[-1])


def _load_json_file(path):
    """Load JSON; None when missing or broken (never raises)."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _find_static_finding(slug, finding_id, audits_dir):
    """Find one static finding by id in the latest audit dir.

    Returns (finding dict, audit_dir) or (None, audit_dir).
    """
    audit_dir = _latest_audit_dir(slug, audits_dir)
    if not audit_dir:
        return None, None
    static = _load_json_file(os.path.join(audit_dir, "static.json"))
    findings = []
    if isinstance(static, dict):
        findings = static.get("findings") or []
    for finding in findings:
        if isinstance(finding, dict) and finding.get("id") == finding_id:
            return finding, audit_dir
    return None, audit_dir


def build_guard_parser():
    """Argparse parser for `wp-audit guard ...`."""
    import argparse
    parser = argparse.ArgumentParser(prog="wp-audit guard")
    sub = parser.add_subparsers(dest="guard_action")
    learn = sub.add_parser(
        "learn", help="learn a guard from a static finding")
    learn.add_argument("slug")
    learn.add_argument("finding_id",
                       help="finding id in the latest audit, e.g. S1")
    learn.add_argument("reason",
                       help="why this finding is a false positive")
    learn.add_argument("--audits-dir", default="audits")
    learn.add_argument("--store-path", default=None)
    listing = sub.add_parser("list", help="list guards for a plugin")
    listing.add_argument("slug")
    listing.add_argument("--store-path", default=None)
    return parser


def cmd_guard(args):
    """Handler CLI `wp-audit guard` (return exit code).

    `wp-audit guard learn <slug> <finding-id> <reason>` — reads the
    finding from the latest audits/<slug>-*/ dir (static.json) to
    capture file/kind/pattern, then records it as a false positive.
    `wp-audit guard list <slug>` — prints all guards for the plugin.
    `args` is an argparse namespace or a list of argv strings.
    """
    if isinstance(args, (list, tuple)):
        args = build_guard_parser().parse_args(list(args))
    action = getattr(args, "guard_action", None)
    slug = getattr(args, "slug", None)
    store_path = getattr(args, "store_path", None)
    if action == "list":
        if not slug:
            print("guard list: need a plugin slug.")
            return 2
        guards = lookup_guards(slug, store_path)
        if not guards:
            print("guard: no guards recorded for %s." % slug)
            return 0
        print("Guards for %s (%d):" % (slug, len(guards)))
        for entry in guards:
            kind = entry.get("kind") or entry.get("vector_id") or "?"
            file_value = entry.get("file") or "-"
            pattern = entry.get("pattern") or "-"
            reason = entry.get("reason") or entry.get("guard") or "?"
            print("  - [%s] %s | pattern: %s | %s (recorded %s)"
                  % (kind, file_value, pattern, reason,
                     (entry.get("recorded_at") or "?")[:10]))
        return 0
    if action == "learn":
        finding_id = getattr(args, "finding_id", None)
        reason = getattr(args, "reason", None)
        if not slug or not finding_id or not reason:
            print("guard learn: need <slug> <finding-id> <reason>.")
            return 2
        audits_dir = getattr(args, "audits_dir", None) or "audits"
        finding, audit_dir = _find_static_finding(
            slug, finding_id, audits_dir)
        if finding is None:
            print("guard learn: finding %s not found for %s%s"
                  % (finding_id, slug,
                     (" in %s" % audit_dir) if audit_dir
                     else " (no audit dir found)"))
            return 2
        entry = record_false_positive(slug, finding, reason,
                                      store_path=store_path)
        print("guard learned for %s %s (%s in %s): %s"
              % (slug, finding_id, entry.get("kind"),
                 entry.get("file"), reason))
        return 0
    print("guard: sub-command needed (learn/list).")
    print("  wp-audit guard learn <slug> <finding-id> <reason>")
    print("  wp-audit guard list <slug>")
    return 2


# ---------------------------------------------------------------------------
# Stage 1 integration (wired in cli.py run_full_audit, after the static
# phase produces `static_data`): apply_guards() filters static findings
# already marked false-positive / guard, and the audit keeps them visible
# as static_data["guard_skipped"]. Probe-plan auto-skip is wired in
# probes.run_plan() and massprobe.run_mass_probes() via
# filter_probes() / should_skip_probe() (slug=...).
#
#   def _cmd_guard(rest, cfg):
#       try:
#           from . import guarddb as guarddb_mod
#       except ImportError:
#           print("guard: guarddb module not available.")
#           return 2
#       parser = guarddb_mod.build_guard_parser()
#       return guarddb_mod.cmd_guard(parser.parse_args(rest))
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    import sys
    store = sys.argv[1] if len(sys.argv) > 1 else _default_store_path()
    slug = sys.argv[2] if len(sys.argv) > 2 else None
    if slug:
        print(json.dumps(lookup_guards(slug, store), indent=2,
                         ensure_ascii=False))
    else:
        print(json.dumps(_load_store(store), indent=2,
                         ensure_ascii=False))
