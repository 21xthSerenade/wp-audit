"""guarddb.py — database guard lokal (P2): store-nya NYATA, auto-skip-nya TODO.

Masalah yang dipecahkan: audit sering mengulang hipotesis yang SUDAH
terbukti mati — mis. hipotesis "missing-cap-check di AJAX X" ternyata
dijaga oleh current_user_can() yang terlewat saat audit statis. Tanpa
catatan, audit berikutnya (re-audit / --recheck) mengulang hipotesis yang
sama dan membuang waktu.

Yang modul ini LAKUKAN (nyata, v1.0):
  - record_guard(): append satu entri guard ke guards.json (JSON lokal).
  - lookup_guards(): baca kembali semua guard untuk satu plugin.
  - is_dead(): True bila vector/hipotesis itu sudah tercatat mati.

Yang modul ini LAKUKAN (spec #9, P1 — dipromosikan dari stub P2):
  - record_static_guard() / record_false_positive(): catat guard untuk
    satu temuan statis (kind + file + pattern + alasan).
  - matching_guards(): guard mana yang cocok dengan satu temuan.
  - apply_guards(): pisah temuan statis jadi (kept, skipped); tiap
    temuan yang dilewati ditandai finding["skipped_by_guard"].
  - cmd_guard(): CLI `wp-audit guard learn <slug> <finding-id> <reason>`
    dan `wp-audit guard list <slug>`.

Yang modul ini TIDAK lakukan (TODO v1.1 — JANGAN klaim sudah terintegrasi):
  - Pemanggilan apply_guards() dari dalam Stage 1 (cli.py) BELUM ADA —
    lihat snippet wiring di bawah modul ini. Sampai integrasi itu
    ditulis, guarddb hanya alat pencatatan + filter manual.

Format store (guards.json — satu file JSON, list of dict):
    [
      {
        "plugin_slug": "contoh-plugin",
        "hypothesis_id": "H3",
        "vector_id": "ajax-missing-cap-check",
        "guard": "current_user_can('manage_options') di callback",
        "missing_condition": "tidak ada — guard menutup semua peran di bawah admin",
        "recorded_at": "2026-12-06T...",
        "status": "dead"
      },
      {
        "plugin_slug": "akismet",
        "kind": "sink-sql",
        "file": "class.akismet-admin.php",
        "pattern": "$wpdb->prepare(",
        "reason": "query sudah di-prepare — bukan SQLi",
        "guard": "query sudah di-prepare — bukan SQLi",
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

Lokasi default store: <repo>/guards.json (induk paket wpaudit/). Semua
fungsi menerima store_path eksplisit supaya tes bisa memakai file
sementara tanpa mengotori repo.
"""

import datetime
import json
import os


def _default_store_path():
    """Lokasi default guards.json — repo root (induk paket wpaudit/)."""
    return os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "guards.json")


def _load_store(store_path):
    """Baca store; file belum ada -> list kosong. File rusak -> ValueError."""
    if not os.path.isfile(store_path):
        return []
    with open(store_path, "r", encoding="utf-8") as handle:
        try:
            data = json.load(handle)
        except json.JSONDecodeError as exc:
            raise ValueError(
                "guards.json rusak (bukan JSON valid) di %s: %s — "
                "perbaiki manual atau hapus file-nya (isinya akan hilang)"
                % (store_path, exc))
    if not isinstance(data, list):
        raise ValueError(
            "guards.json di %s harus berisi list JSON, bukan %s"
            % (store_path, type(data).__name__))
    return data


def _save_store(store_path, data):
    """Tulis store atomis-sebisanya: tulis file temp lalu ganti nama."""
    directory = os.path.dirname(os.path.abspath(store_path))
    os.makedirs(directory, exist_ok=True)
    tmp_path = store_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
    os.replace(tmp_path, store_path)


def record_guard(plugin_slug, hypothesis_id, guard, missing_condition,
                 vector_id=None, store_path=None,
                 kind=None, file=None, pattern=None, reason=None):
    """Catat satu guard yang membunuh sebuah hipotesis. Kembalikan entri.

    - plugin_slug: slug plugin wordpress.org (mis. "hello-dolly").
    - hypothesis_id: ID hipotesis dari matrix.py (mis. "H3").
    - guard: apa yang menghalangi eksploitasi (teks bebas, Indonesia).
    - missing_condition: kondisi apa yang (tidak) membuatnya bisa
      dieksploitasi — bila guard menutup semuanya, tulis "tidak ada".
    - vector_id: ID vektor serangan (mis. "ajax-missing-cap-check"),
      opsional tapi dianjurkan — inilah kunci yang dipakai is_dead().
    Entri lama dengan (plugin_slug, hypothesis_id) yang sama TIDAK
    dihapus — riwayat guard tetap tersimpan; is_dead() cukup butuh satu
    entri yang cocok.

    Bentuk baru (spec #9, keyword-only): record_guard(slug,
    kind="sink-sql", file="a.php", pattern="$wpdb->prepare(",
    reason="...") — sama dengan record_static_guard(), hanya lewat
    nama fungsi lama. Bentuk baru WAJIB pakai keyword (kind=/file=/
    pattern=/reason=) karena posisi argumennya sudah dipakai bentuk
    lama; pemanggilan posisi record_guard(slug, kind, file, pattern,
    reason) akan salah petakan — pakai record_static_guard() untuk
    pemanggilan posisi.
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
    """Kembalikan semua entri guard untuk satu plugin (list, bisa kosong).

    Urutan: sesuai urutan pencatatan (paling lama dulu).
    """
    store_path = store_path or _default_store_path()
    return [entry for entry in _load_store(store_path)
            if entry.get("plugin_slug") == plugin_slug]


def is_dead(plugin_slug, vector_id, store_path=None):
    """True bila vector/hipotesis ini sudah tercatat mati untuk plugin itu.

    Cocok bila vector_id sama dengan entri.vector_id ATAU entri
    .hypothesis_id — supaya pemanggil bisa memakai ID mana pun yang dia
    punya. False bila tidak ada entri yang cocok (bukan berarti hipotesis
    itu hidup — hanya berarti belum pernah dicatat mati).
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
        raise ValueError("finding harus dict temuan audit")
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
# cli.py wiring snippet — Stage 1 integration (for the coordinator;
# do NOT paste this module into cli.py, only the snippet):
#
#   # In run_full_audit(), right after the static phase produces
#   # `static_data` (dict with a "findings" list), before the probe
#   # plan is built:
#   try:
#       from . import guarddb as _guarddb
#       kept, skipped = _guarddb.apply_guards(slug,
#           static_data.get("findings") or [])
#       if skipped:
#           print("Stage 1: %d static finding(s) skipped by recorded "
#                 "guards: %s"
#                 % (len(skipped),
#                    ", ".join(f.get("id", "?") for f in skipped)))
#           # Keep skipped findings visible as dead, do not delete:
#           static_data["findings"] = kept + skipped
#           # (or store skipped separately and let the report show
#           # them as "dead (skipped — guard recorded)").
#   except Exception:
#       pass  # guard DB must never break an audit
#
# And in _COMMAND_HANDLERS add:  "guard": _cmd_guard,
# with:
#   def _cmd_guard(rest, cfg):
#       try:
#           from . import guarddb as guarddb_mod
#       except ImportError:
#           print("guard: modul guarddb belum tersedia.")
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
