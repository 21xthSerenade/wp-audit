"""portfolio.py — `wp-audit portfolio`: rangkuman temuan + credit.

- `build_portfolio(audits_dir="audits", out=None, credits_file=None)`
  -> path file PORTFOLIO.md yang ditulis.
- `cmd_portfolio(args)` -> panggil build_portfolio, cetak path +
  ringkasan, return 0.

Sumber temuan LAB-CONFIRMED (salah satu cukup):
  1. verdict.json berisi decision SUBMIT-CANDIDATE / DISCLOSE-TO-VENDOR
     (keduanya mensyaratkan lab confirmation), ATAU PARK dengan
     lab_confirmed True secara eksplisit (lab-confirmed tapi diparkir
     karena alasan lain, mis. CVSS di bawah gate).
  2. folder hasil `results-<slug>/` di samping direktori audit —
     TAPI hanya untuk finding yang sama (by id, mis. S1) yang
     lab-confirmed menurut verdict.json audit itu. Folder results
     saja TIDAK membuktikan lab confirmation: folder dibuat untuk
     SEMUA finding, termasuk static-only PARK.

Changelog credits dibaca dari `credits_file` (JSON list {project,
version, credit, date} atau file teks satu credit per baris).

Changelog credits dibaca dari `credits_file` (JSON list {project,
version, credit, date} atau file teks satu credit per baris).

Default output: audits/PORTFOLIO.md — BUKAN di repo root (data personal).
"""

import datetime
import glob
import json
import os

# Decision verdict yang mensyaratkan lab confirmation (PARK TIDAK
# termasuk — PARK berarti static-only / di bawah gate, kecuali bila
# lab_confirmed True secara eksplisit; lihat _is_lab_confirmed).
CONFIRMED_DECISIONS = ("SUBMIT-CANDIDATE", "DISCLOSE-TO-VENDOR")


def _is_lab_confirmed(decision, lab_confirmed):
    """True hanya bila temuan ini terbukti di lab.

    - SUBMIT-CANDIDATE / DISCLOSE-TO-VENDOR: keduanya mensyaratkan
      lab confirmation — cukup lab_confirmed bukan False.
    - PARK: hanya bila lab_confirmed True secara eksplisit
      (lab-confirmed tapi diparkir karena alasan lain).
    - Keputusan lain (SKIP, ...) tidak pernah dihitung.
    """
    decision = str(decision or "").upper()
    if lab_confirmed is True:
        return decision in CONFIRMED_DECISIONS or decision == "PARK"
    if lab_confirmed is False:
        return False
    return decision in CONFIRMED_DECISIONS

# Level severity yang dikenali sebagai nama subfolder results-<slug>/.
SEVERITY_FOLDERS = ("low", "medium", "high", "critical", "zero-day")

# Urutan level untuk tabel/ringkasan (dari yang paling berat).
SEVERITY_ORDER = ("critical", "zero-day", "high", "medium", "low")


def _load_json_file(path):
    """Muat JSON; None bila tidak ada / rusak (bukan exception)."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _slug_and_version(audit_dir):
    """(slug, version) dari fetch.json, fallback nama direktori."""
    slug = None
    version = None
    fetch = _load_json_file(os.path.join(audit_dir, "fetch.json"))
    if isinstance(fetch, dict):
        meta = fetch.get("meta") or fetch
        if isinstance(meta, dict):
            slug = meta.get("slug")
            version = meta.get("version")
    if not slug:
        base = os.path.basename(audit_dir)
        parts = base.split("-")
        while len(parts) > 1 and parts[-1] and parts[-1][0].isdigit():
            parts.pop()
        slug = "-".join(parts) or base
    return slug, version or "?"


def _audit_date(audit_dir):
    """Tanggal audit: dari audit.json/fetch.json bila ada, else mtime."""
    for name in ("audit.json", "fetch.json", "verdict.json"):
        data = _load_json_file(os.path.join(audit_dir, name))
        if isinstance(data, dict):
            for key in ("date", "audited_at", "created_at", "timestamp"):
                if data.get(key):
                    return str(data[key])[:10]
    try:
        mtime = os.path.getmtime(audit_dir)
        return datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")
    except OSError:
        return "?"


def _severity_of(finding):
    """Level severity dari cvss_score / severity / level (best-effort)."""
    for key in ("severity", "level"):
        value = str(finding.get(key) or "").lower()
        if value in SEVERITY_FOLDERS:
            return value
    score = finding.get("cvss_score")
    if isinstance(score, (int, float)):
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0:
            return "low"
    return "low"


def _finding_record(slug, version, date, title, severity, decision,
                    source, cvss=None, finding_id=None):
    """Satu baris temuan untuk portfolio (dict seragam)."""
    return {
        "slug": slug,
        "version": version,
        "date": date,
        "title": title,
        "severity": severity,
        "decision": decision,
        "source": source,
        "cvss": cvss,
        "finding_id": finding_id,
    }


def _find_results_dir(audit_dir, slug):
    """Cari folder results-<slug> di samping direktori audit.

    Dicari di: (a) parent direktori audit (audits/results-<slug>/),
    (b) satu level di atas audits_dir (results-<slug>/ di samping audits/).
    """
    candidates = [
        os.path.join(os.path.dirname(audit_dir), "results-%s" % slug),
        os.path.join(os.path.dirname(os.path.dirname(audit_dir)),
                     "results-%s" % slug),
    ]
    for path in candidates:
        if os.path.isdir(path):
            return path
    return None


def _title_from_finding_dir(finding_dir):
    """Judul temuan dari folder hasil: finding.json / poc.md / nama folder."""
    meta = _load_json_file(os.path.join(finding_dir, "finding.json"))
    if isinstance(meta, dict):
        for key in ("title", "name"):
            if meta.get(key):
                return str(meta[key])
    poc = os.path.join(finding_dir, "poc.md")
    try:
        with open(poc, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if line.startswith("# "):
                    return line[2:].strip()
                if line:
                    return line[:100]
    except OSError:
        pass
    # Fallback: nama folder (ubah '-'/'_' jadi spasi, kapitalisasi awal).
    base = os.path.basename(finding_dir).replace("-", " ").replace("_", " ")
    return base[:1].upper() + base[1:] if base else "temuan"


def _collect_from_results(audit_dir, slug, version, date,
                          confirmed_ids=None):
    """Kumpulkan temuan dari folder results-<slug>/ (bila ada).

    Hanya finding yang lab-confirmed menurut verdict.json audit ini
    (confirmed_ids = set id, mis. {"S1"}) yang masuk. Folder results
    saja tidak membuktikan lab confirmation — folder dibuat untuk
    semua finding, termasuk static-only PARK. Tanpa confirmed_ids
    (verdict tidak ada / tidak ada yang confirmed), kembalikan [].
    """
    findings = []
    if not confirmed_ids:
        return findings
    results_dir = _find_results_dir(audit_dir, slug)
    if not results_dir:
        return findings
    for level in SEVERITY_FOLDERS:
        level_dir = os.path.join(results_dir, level)
        if not os.path.isdir(level_dir):
            continue
        for finding_dir in sorted(glob.glob(os.path.join(level_dir, "*"))):
            if not os.path.isdir(finding_dir):
                continue
            finding_id = os.path.basename(finding_dir)
            if finding_id not in confirmed_ids:
                continue
            meta = _load_json_file(os.path.join(finding_dir, "finding.json"))
            title = _title_from_finding_dir(finding_dir)
            decision = "PARK"
            cvss = None
            if isinstance(meta, dict):
                if meta.get("decision"):
                    decision = str(meta["decision"])
                if isinstance(meta.get("cvss_score"), (int, float)):
                    cvss = meta["cvss_score"]
            findings.append(_finding_record(
                slug, version, date, title, level, decision,
                "results-%s/%s" % (slug, level), cvss=cvss,
                finding_id=finding_id))
    return findings


def _collect_from_verdict(audit_dir, slug, version, date):
    """Kumpulkan temuan lab-confirmed dari verdict.json (bila ada)."""
    findings = []
    verdict = _load_json_file(os.path.join(audit_dir, "verdict.json"))
    if verdict is None:
        return findings
    # Bentuk cli.py: {"decisions": [...]}; bentuk lain: dict verdict
    # tunggal atau list decision.
    decisions = []
    if isinstance(verdict, dict):
        raw = verdict.get("decisions")
        if isinstance(raw, list):
            decisions = raw
        elif verdict.get("decision"):
            decisions = [verdict]
    elif isinstance(verdict, list):
        decisions = verdict
    for item in decisions:
        if not isinstance(item, dict):
            continue
        decision = str(item.get("decision") or "").upper()
        if not _is_lab_confirmed(decision, item.get("lab_confirmed")):
            continue
        finding = item.get("finding")
        if not isinstance(finding, dict):
            finding = item
        title = (finding.get("title") or item.get("title")
                 or finding.get("id") or "temuan")
        cvss = finding.get("cvss_score")
        if not isinstance(cvss, (int, float)):
            cvss = None
        findings.append(_finding_record(
            slug, version, date, str(title), _severity_of(finding),
            decision, "verdict.json", cvss=cvss,
            finding_id=item.get("finding_id") or finding.get("id")))
    return findings


def _collect_audit(audit_dir):
    """Satu direktori audit -> (info audit, list temuan lab-confirmed)."""
    slug, version = _slug_and_version(audit_dir)
    date = _audit_date(audit_dir)
    info = {"slug": slug, "version": version, "date": date,
            "dir": os.path.basename(audit_dir)}
    findings = []
    # Verdict dulu: decision + CVSS-nya lebih lengkap. Lalu folder
    # results hanya menambah temuan yang lab-confirmed menurut verdict
    # dan belum ada (dedup berdasarkan finding_id — S1 dst; judul
    # verdict dan heading poc.md bisa berbeda sehingga dedup by title
    # pernah menggandakan hitungan).
    findings.extend(_collect_from_verdict(audit_dir, slug, version, date))
    confirmed_ids = set(
        f.get("finding_id") for f in findings if f.get("finding_id"))
    seen_ids = set(confirmed_ids)
    for finding in _collect_from_results(audit_dir, slug, version, date,
                                         confirmed_ids=confirmed_ids):
        fid = finding.get("finding_id")
        if fid and fid in seen_ids:
            continue
        if fid:
            seen_ids.add(fid)
        findings.append(finding)
    return info, findings


def _load_credits(credits_file):
    """Muat changelog credits.

    JSON: list [{project, version, credit, date}] atau {"credits": [...]}.
    Skema baru (spec #9): [{plugin, version, date, note, type}] dengan
    type "vendor-disclosure" atau "changelog-credit" — dinormalisasi
    ke kunci lama (project/plugin, credit/note) supaya render lama
    tetap jalan, plus "type" dipertahankan.
    Teks: satu credit per baris ("Proyek versi — credit (tanggal)").
    Kembalikan (list dict, catatan string bila tidak ada file).
    """
    if not credits_file or not os.path.isfile(credits_file):
        return [], ("belum ada file credits (buat file JSON bila ada "
                    "credit baru)")
    try:
        with open(credits_file, "r", encoding="utf-8") as handle:
            raw_text = handle.read()
    except OSError as exc:
        return [], "credits file tidak bisa dibaca: %s" % exc
    try:
        data = json.loads(raw_text)
        if isinstance(data, dict):
            data = data.get("credits") or []
        if isinstance(data, list):
            credits = []
            for item in data:
                if isinstance(item, dict):
                    credits.append({
                        "project": str(item.get("project")
                                       or item.get("plugin") or "?"),
                        "version": str(item.get("version") or "?"),
                        "credit": str(item.get("credit")
                                      or item.get("note") or "?"),
                        "date": str(item.get("date") or "?"),
                        "type": str(item.get("type")
                                    or "changelog-credit"),
                    })
            return credits, ""
    except ValueError:
        pass  # bukan JSON -> coba sebagai teks per baris
    credits = []
    for line in raw_text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            credits.append({"project": line, "version": "?",
                            "credit": line, "date": "?",
                            "type": "changelog-credit"})
    return credits, ""


def build_portfolio(audits_dir="audits", out=None, credits_file=None):
    """Bangun PORTFOLIO.md dari semua audit di `audits_dir`.

    Default out: audits/PORTFOLIO.md (JANGAN di repo root — data personal).
    Default credits_file: audits/credits.json bila file itu ada
    (spec #9 — changelog-credit tracker); bila tidak ada, bagian
    credits menampilkan catatan "belum ada".
    Mengembalikan path file yang ditulis.
    """
    audits_dir = audits_dir or "audits"
    out = out or os.path.join(audits_dir, "PORTFOLIO.md")
    if credits_file is None:
        candidate = os.path.join(audits_dir, "credits.json")
        if os.path.isfile(candidate):
            credits_file = candidate
    audit_dirs = sorted(
        d for d in glob.glob(os.path.join(audits_dir, "*"))
        if os.path.isdir(d)
        and not os.path.basename(d).startswith("results-"))
    audits = []
    findings = []
    for audit_dir in audit_dirs:
        info, found = _collect_audit(audit_dir)
        audits.append(info)
        findings.extend(found)
    credits, credits_note = _load_credits(credits_file)
    # Angka stats (best-effort, jangan crash bila modul tidak ada).
    stats_data = None
    try:
        from . import stats as stats_mod
        stats_data = stats_mod.scoreboard(audits_dir,
                                          credits_file=credits_file)
    except Exception:
        stats_data = None
    # Ringkasan per level.
    by_level = {level: 0 for level in SEVERITY_ORDER}
    for finding in findings:
        level = finding["severity"] if finding["severity"] in by_level \
            else "low"
        by_level[level] += 1
    today = datetime.date.today().isoformat()
    lines = []
    lines.append("# Portfolio wp-audit — 21xthSerenade")
    lines.append("")
    lines.append("Dibuat: %s" % today)
    lines.append("")
    lines.append("## Ringkasan")
    lines.append("")
    lines.append("- Total audit: %d" % len(audits))
    lines.append("- Total temuan lab-confirmed: %d" % len(findings))
    for level in SEVERITY_ORDER:
        lines.append("  - %s: %d" % (level.capitalize(), by_level[level]))
    lines.append("- Total changelog credits: %d" % len(credits))
    lines.append("")
    lines.append("## Temuan lab-confirmed")
    lines.append("")
    if not findings:
        lines.append("Belum ada temuan lab-confirmed. Temuan statis-only "
                     "yang di-park di ledger TIDAK masuk sini — hanya "
                     "temuan yang terbukti di lab (folder results-<slug>/ "
                     "atau verdict lab-confirmed).")
    else:
        lines.append("| Plugin/Tema | Versi | Temuan | Level | CVSS | "
                     "Keputusan | Tanggal |")
        lines.append("|---|---|---|---|---|---|---|")
        order = {level: i for i, level in enumerate(SEVERITY_ORDER)}
        for finding in sorted(
                findings,
                key=lambda f: (order.get(f["severity"], 9), f["date"])):
            lines.append("| %s | %s | %s | %s | %s | %s | %s |" % (
                finding["slug"], finding["version"], finding["title"],
                finding["severity"],
                finding["cvss"] if finding.get("cvss") is not None else "-",
                finding["decision"], finding["date"]))
    lines.append("")
    lines.append("## Changelog credits")
    lines.append("")
    if credits:
        for credit in credits:
            lines.append("- %s %s — %s (%s) [%s]" % (
                credit["project"], credit["version"], credit["credit"],
                credit["date"], credit.get("type") or "changelog-credit"))
    else:
        lines.append("Changelog credits: %s" % credits_note)
    lines.append("")
    lines.append("## Audit yang sudah dijalankan")
    lines.append("")
    if not audits:
        lines.append("Belum ada direktori audit di %s." % audits_dir)
    else:
        for info in audits:
            lines.append("- %s %s (%s)" % (info["slug"], info["version"],
                                           info["date"]))
    lines.append("")
    parent = os.path.dirname(out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    return out


def cmd_portfolio(args):
    """Handler CLI `wp-audit portfolio`.

    `args` punya `audits_dir`, `out`, `credits_file`. Cetak path +
    ringkasan, return 0.
    """
    audits_dir = getattr(args, "audits_dir", None) or "audits"
    out = getattr(args, "out", None)
    credits_file = getattr(args, "credits_file", None)
    path = build_portfolio(audits_dir=audits_dir, out=out,
                           credits_file=credits_file)
    print("Portfolio ditulis: %s" % path)
    # Ringkasan singkat dari file yang baru ditulis.
    try:
        with open(path, "r", encoding="utf-8") as handle:
            content = handle.read()
        total = content.count("\n- Total temuan lab-confirmed: ")
        print(content.split("## Ringkasan")[1].split("##")[0].strip()
              if "## Ringkasan" in content else "")
    except OSError:
        pass
    return 0


# ---------------------------------------------------------------------------
# Spec #9, P1 — changelog-credit tracker.
# ---------------------------------------------------------------------------
# Credits live in audits/credits.json (personal data, never in repo
# root): a JSON list of {plugin, version, date, note, type} where
# type is "vendor-disclosure" (vendor fixed + credited the researcher
# after a direct report — the Zephyr / URE pattern) or
# "changelog-credit" (credited in a public changelog). build_portfolio
# reads the same file, so `wp-audit credit add` + `wp-audit portfolio`
# together keep PORTFOLIO.md honest.

CREDIT_TYPES = ("changelog-credit", "vendor-disclosure")

DEFAULT_CREDITS_FILE = os.path.join("audits", "credits.json")


def _credits_path(credits_file=None):
    """Resolve the credits file path (default audits/credits.json)."""
    return credits_file or DEFAULT_CREDITS_FILE


def _save_credits(credits, credits_file):
    """Write the credits list atomically (.tmp + os.replace)."""
    path = _credits_path(credits_file)
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(credits, handle, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
    return path


def add_credit(plugin, version, note, type="changelog-credit",
               credits_file=None, date=None):
    """Add one credit entry. Returns the stored entry dict.

    - plugin: plugin/theme slug or name, e.g. "zephyr-project-manager".
    - version: version that carries the fix/credit, e.g. "3.3.302".
    - note: what was credited, e.g. "Fixed vulnerability error
      thanks to 21xthSerenade".
    - type: "changelog-credit" (default) or "vendor-disclosure".
    - date: YYYY-MM-DD, default today (UTC).
    Raises ValueError on an unknown type.
    """
    if type not in CREDIT_TYPES:
        raise ValueError(
            "credit type tidak dikenal: %s (pilih: %s)"
            % (type, ", ".join(CREDIT_TYPES)))
    path = _credits_path(credits_file)
    credits, _note = _load_credits(path)
    # _load_credits normalises to the old keys; convert back to the
    # canonical spec #9 schema for storage.
    canonical = [{
        "plugin": c["project"],
        "version": c["version"],
        "date": c["date"],
        "note": c["credit"],
        "type": c.get("type") or "changelog-credit",
    } for c in credits]
    entry = {
        "plugin": str(plugin),
        "version": str(version),
        "date": date or datetime.date.today().isoformat(),
        "note": str(note),
        "type": type,
    }
    canonical.append(entry)
    _save_credits(canonical, path)
    return entry


def list_credits(credits_file=None):
    """Return the credits list (canonical spec #9 schema, may be [])."""
    credits, _note = _load_credits(_credits_path(credits_file))
    return [{
        "plugin": c["project"],
        "version": c["version"],
        "date": c["date"],
        "note": c["credit"],
        "type": c.get("type") or "changelog-credit",
    } for c in credits]


def remove_credit(plugin, version=None, credits_file=None):
    """Remove credit(s) for a plugin (optionally one version).

    Returns how many entries were removed. Used by tests to clean up
    test credits — and by hand when a credit turns out to be wrong.
    """
    path = _credits_path(credits_file)
    credits, _note = _load_credits(path)
    kept = [c for c in credits
            if not (c["project"] == plugin
                    and (version is None or c["version"] == version))]
    removed = len(credits) - len(kept)
    if removed:
        canonical = [{
            "plugin": c["project"],
            "version": c["version"],
            "date": c["date"],
            "note": c["credit"],
            "type": c.get("type") or "changelog-credit",
        } for c in kept]
        _save_credits(canonical, path)
    return removed


def build_credit_parser():
    """Argparse parser for `wp-audit credit ...`."""
    import argparse
    parser = argparse.ArgumentParser(prog="wp-audit credit")
    sub = parser.add_subparsers(dest="credit_action")
    add = sub.add_parser("add", help="record a changelog credit")
    add.add_argument("plugin")
    add.add_argument("version")
    add.add_argument("note")
    add.add_argument("--type", default="changelog-credit",
                     choices=list(CREDIT_TYPES))
    add.add_argument("--credits-file", default=None)
    listing = sub.add_parser("list", help="list recorded credits")
    listing.add_argument("--credits-file", default=None)
    return parser


def cmd_credit(args):
    """Handler CLI `wp-audit credit` (return exit code).

    `wp-audit credit add <plugin> <version> <note> [--type ...]`
    `wp-audit credit list`
    `args` is an argparse namespace or a list of argv strings.
    """
    if isinstance(args, (list, tuple)):
        args = build_credit_parser().parse_args(list(args))
    action = getattr(args, "credit_action", None)
    credits_file = getattr(args, "credits_file", None)
    if action == "list":
        credits = list_credits(credits_file)
        if not credits:
            print("credit: no credits recorded yet.")
            print("Add one: wp-audit credit add <plugin> <version> "
                  "<note>")
            return 0
        print("Changelog credits (%d):" % len(credits))
        for credit in credits:
            print("  - %s %s — %s (%s) [%s]"
                  % (credit["plugin"], credit["version"],
                     credit["note"], credit["date"], credit["type"]))
        return 0
    if action == "add":
        plugin = getattr(args, "plugin", None)
        version = getattr(args, "version", None)
        note = getattr(args, "note", None)
        if not plugin or not version or not note:
            print("credit add: need <plugin> <version> <note>.")
            return 2
        try:
            entry = add_credit(
                plugin, version, note,
                type=getattr(args, "type", None) or "changelog-credit",
                credits_file=credits_file)
        except ValueError as exc:
            print("credit add: %s" % exc)
            return 2
        print("credit recorded: %s %s — %s (%s) [%s]"
              % (entry["plugin"], entry["version"], entry["note"],
                 entry["date"], entry["type"]))
        print("Rebuild the portfolio to show it: wp-audit portfolio")
        return 0
    print("credit: sub-command needed (add/list).")
    print("  wp-audit credit add <plugin> <version> <note> "
          "[--type vendor-disclosure|changelog-credit]")
    print("  wp-audit credit list")
    return 2


# ---------------------------------------------------------------------------
# cli.py wiring snippet — credit command (for the coordinator;
# do NOT paste this module into cli.py, only the snippet):
#
#   def _cmd_credit(rest, cfg):
#       try:
#           from . import portfolio as portfolio_mod
#       except ImportError:
#           print("credit: modul portfolio belum tersedia.")
#           return 2
#       parser = portfolio_mod.build_credit_parser()
#       return portfolio_mod.cmd_credit(parser.parse_args(rest))
#
# And in _COMMAND_HANDLERS add:  "credit": _cmd_credit,
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    # Pemakaian manual: python3 -m wpaudit.portfolio [--audits-dir DIR]
    #   [--out FILE] [--credits-file FILE]
    import argparse

    parser = argparse.ArgumentParser(prog="wp-audit portfolio")
    parser.add_argument("--audits-dir", default="audits")
    parser.add_argument("--out", default=None)
    parser.add_argument("--credits-file", default=None)
    parsed = parser.parse_args()
    raise SystemExit(cmd_portfolio(parsed))
