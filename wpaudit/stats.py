"""wp-audit — scoreboard audit (generic, P1).

Menghitung dari direktori audits/ (hasil audit wp-audit) + ledger
(temuan yang diparkir) + file credits opsional (changelog credit
vendor). Menampilkan: berapa audit sudah jalan, berapa temuan per
severity, rata-rata temuan per audit, audit score (severity-weighted
+ hit rate), audit bersih vs berisi temuan, vektor/kelas terbanyak,
dan streak audit. Semua data generik — tidak ada data pribadi.

File credits (opsional, JSON): list [{"plugin", "version", "date",
"credit": "nama di changelog"}] — mis. Zephyr 3.3.302 dan URE
4.68.1. Bila file tidak ada, credits = 0 + catatan.
"""

import datetime
import glob
import json
import os

try:  # dipakai sebagai paket
    from . import ledger as _ledger_mod
except ImportError:  # dipakai sebagai modul lepas
    _ledger_mod = None

__all__ = ["scoreboard", "render_scoreboard", "cmd_stats",
           "audit_score", "streak", "streak_from_dates"]


# Bobot severity untuk audit score (generik, didokumentasikan):
# low=1, medium=3, high=7, critical=10, zero-day=12, unknown=0.
SEVERITY_WEIGHTS = {"low": 1, "medium": 3, "high": 7,
                    "critical": 10, "zero-day": 12, "unknown": 0}


def audit_score(findings_by_severity):
    """Audit score: jumlah tertimbang temuan per severity.

    ``findings_by_severity``: dict level -> count. Skor = sum(bobot
    x count). Dipakai bersama hit rate (persen audit yang berisi
    temuan) untuk membaca seberapa "produktif" audit-audit sejauh ini
    — tanpa mengaitkan ke target pribadi apa pun.
    """
    total = 0
    for level, count in (findings_by_severity or {}).items():
        total += SEVERITY_WEIGHTS.get(str(level).lower(), 0) * int(count or 0)
    return total


def _load_json_file(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _severity_of(score, finding=None):
    """Level severity dari skor CVSS (tanpa impor cvss — mandiri)."""
    if finding and finding.get("zero_day") is True:
        return "zero-day"
    if score is None:
        return "unknown"
    score = float(score)
    if score == 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def _iter_audit_dirs(audits_dir):
    """Daftar direktori audit (satu level di bawah audits_dir).

    Folder `results-<slug>/` BUKAN direktori audit (itu wadah finding)
    — dilewati supaya scoreboard/streak tidak menghitungnya.
    """
    if not audits_dir or not os.path.isdir(audits_dir):
        return []
    return sorted(
        d for d in glob.glob(os.path.join(audits_dir, "*"))
        if os.path.isdir(d)
        and not os.path.basename(d).startswith("results-"))


def _collect_audit(audit_dir):
    """Ringkasan satu direktori audit dari fetch/static/verdict.json."""
    summary = {"dir": os.path.basename(audit_dir), "slug": None,
               "version": None, "installs": None,
               "findings": [], "verdict": None, "decisions": []}
    fetch_path = os.path.join(audit_dir, "fetch.json")
    if os.path.isfile(fetch_path):
        try:
            fetch = _load_json_file(fetch_path)
            meta = fetch.get("meta") or fetch
            if isinstance(meta, dict):
                summary["slug"] = meta.get("slug")
                summary["version"] = meta.get("version")
                summary["installs"] = meta.get("active_installs")
        except (OSError, ValueError):
            pass
    if not summary["slug"]:
        # Fallback: nama direktori "<slug>-<version>".
        base = os.path.basename(audit_dir)
        parts = base.split("-")
        while len(parts) > 1 and parts[-1] and parts[-1][0].isdigit():
            parts.pop()
        summary["slug"] = "-".join(parts) or base

    static_path = os.path.join(audit_dir, "static.json")
    if os.path.isfile(static_path):
        try:
            static = _load_json_file(static_path)
            for finding in static.get("findings") or []:
                if isinstance(finding, dict):
                    summary["findings"].append(finding)
        except (OSError, ValueError):
            pass

    verdict_path = os.path.join(audit_dir, "verdict.json")
    if os.path.isfile(verdict_path):
        try:
            verdict = _load_json_file(verdict_path)
            # Bentuk cli.py: {"decisions": [...]}; bentuk lain: dict
            # verdict tunggal.
            decisions = verdict.get("decisions")
            if isinstance(decisions, list):
                summary["decisions"] = decisions
            elif verdict.get("decision"):
                summary["decisions"] = [verdict]
            summary["verdict"] = verdict
        except (OSError, ValueError):
            pass
    return summary


def streak_from_dates(dates, today=None):
    """Consecutive days with audit activity, ending today/yesterday.

    ``dates``: date objects or "YYYY-MM-DD" strings. ``today``: date
    object (default: today). Counts back from today when today has
    activity, else from yesterday (a streak ending yesterday is still
    alive); 0 when the latest activity is older than yesterday.
    Pure date logic — unit-testable with fake dates.
    """
    if today is None:
        today = datetime.date.today()
    days = set()
    for value in dates or []:
        if isinstance(value, datetime.datetime):
            days.add(value.date())
        elif isinstance(value, datetime.date):
            days.add(value)
        elif isinstance(value, str):
            try:
                days.add(datetime.date.fromisoformat(value[:10]))
            except ValueError:
                continue
    if not days:
        return 0
    # Streak may end today or yesterday — older than that is broken.
    if today in days:
        cursor = today
    elif (today - datetime.timedelta(days=1)) in days:
        cursor = today - datetime.timedelta(days=1)
    else:
        return 0
    count = 0
    while cursor in days:
        count += 1
        cursor -= datetime.timedelta(days=1)
    return count


def _audit_dates(audit_dir):
    """Dates of one audit dir (audit.json/fetch.json/verdict.json, else mtime)."""
    dates = []
    for name in ("audit.json", "fetch.json", "verdict.json"):
        try:
            data = _load_json_file(os.path.join(audit_dir, name))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            for key in ("date", "audited_at", "created_at", "timestamp",
                        "generated_at"):
                if data.get(key):
                    try:
                        dates.append(datetime.date.fromisoformat(
                            str(data[key])[:10]))
                    except ValueError:
                        pass
    if not dates:
        try:
            mtime = os.path.getmtime(audit_dir)
            dates.append(datetime.datetime.fromtimestamp(mtime).date())
        except OSError:
            pass
    return dates


def streak(audits_dir, today=None):
    """Audit-activity streak (days) for audits/ (see streak_from_dates)."""
    dates = []
    for audit_dir in _iter_audit_dirs(audits_dir):
        dates.extend(_audit_dates(audit_dir))
    return streak_from_dates(dates, today=today)


def scoreboard(audits_dir, ledger_path=None, credits_file=None):
    """Hitung scoreboard; kembalikan dict.

    ``audits_dir`` direktori audits/ (boleh tidak ada -> 0 audit).
    ``ledger_path`` path ledger.md (bila None, pakai default ledger.py
    bila ada). ``credits_file`` path JSON daftar changelog credit
    (bila None/tidak ada -> 0 + catatan).
    """
    audits = [_collect_audit(d) for d in _iter_audit_dirs(audits_dir)]

    findings_by_severity = {"low": 0, "medium": 0, "high": 0,
                            "critical": 0, "zero-day": 0, "unknown": 0}
    findings_total = 0
    decisions_by_type = {}
    for audit in audits:
        for finding in audit["findings"]:
            findings_total += 1
            level = _severity_of(finding.get("cvss_score"), finding)
            if level in findings_by_severity:
                findings_by_severity[level] += 1
            else:
                findings_by_severity["unknown"] += 1
        for decision in audit["decisions"]:
            if isinstance(decision, dict):
                key = decision.get("decision") or "?"
                decisions_by_type[key] = decisions_by_type.get(key, 0) + 1

    # Ledger (parked) — baca bila modul + file tersedia.
    ledger_counts = {}
    ledger_total = 0
    ledger_note = ""
    ledger_path = ledger_path or (
        _ledger_mod.default_ledger_path() if _ledger_mod else None)
    if ledger_path and os.path.isfile(ledger_path) and _ledger_mod:
        try:
            ledger_counts = _ledger_mod.count_by_status(ledger_path)
            ledger_total = sum(ledger_counts.values())
        except (OSError, ValueError) as exc:
            ledger_note = "ledger tidak bisa dibaca: %s" % exc
    elif ledger_path is None:
        ledger_note = "ledger tidak ditemukan (default " \
                      "~/workspace/patchstack/ledger.md tidak ada)"

    # Credits (changelog credit vendor, mis. Zephyr + URE).
    credits = []
    credits_note = ""
    if credits_file and os.path.isfile(credits_file):
        try:
            raw = _load_json_file(credits_file)
            if isinstance(raw, list):
                credits = raw
            elif isinstance(raw, dict):
                credits = raw.get("credits") or []
        except (OSError, ValueError) as exc:
            credits_note = "credits file tidak bisa dibaca: %s" % exc
    else:
        credits_note = ("tidak ada file credits (beri --credits FILE "
                        "JSON daftar changelog credit; bila tidak ada, "
                        "credits dihitung 0)")

    medium_plus = (findings_by_severity["medium"]
                   + findings_by_severity["high"]
                   + findings_by_severity["critical"]
                   + findings_by_severity["zero-day"])
    audits_total = len(audits)
    audits_with_findings = sum(1 for a in audits if a["findings"])
    audits_clean = audits_total - audits_with_findings
    avg_findings = (findings_total / audits_total) if audits_total else 0.0
    hit_rate = ((audits_with_findings / audits_total * 100.0)
                if audits_total else 0.0)
    # Top vektor/kelas temuan (field "kind" dari static.json,
    # mis. sink-sql, sink-phar) — 5 teratas.
    kind_counts = {}
    for audit in audits:
        for finding in audit["findings"]:
            if isinstance(finding, dict):
                kind = finding.get("kind") or finding.get("type") or "?"
                kind_counts[kind] = kind_counts.get(kind, 0) + 1
    top_kinds = sorted(kind_counts.items(),
                       key=lambda item: (-item[1], item[0]))[:5]
    return {
        "audits_total": audits_total,
        "audits": [{"slug": a["slug"], "version": a["version"],
                    "findings": len(a["findings"]),
                    "decisions": [d.get("decision") if isinstance(d, dict)
                                  else str(d)
                                  for d in a["decisions"]]}
                   for a in audits],
        "findings_total": findings_total,
        "findings_by_severity": findings_by_severity,
        "findings_medium_plus": medium_plus,
        "avg_findings_per_audit": avg_findings,
        "audit_score": audit_score(findings_by_severity),
        "hit_rate": hit_rate,
        "audits_with_findings": audits_with_findings,
        "audits_clean": audits_clean,
        "top_kinds": top_kinds,
        "decisions_by_type": decisions_by_type,
        "ledger_total": ledger_total,
        "ledger_by_status": ledger_counts,
        "ledger_note": ledger_note,
        "credits_total": len(credits),
        "credits": credits,
        "credits_note": credits_note,
        "streak": streak(audits_dir),
    }


def render_scoreboard(data):
    """Render scoreboard sebagai tabel teks (generik)."""
    lines = [
        "== wp-audit scoreboard ==",
        "",
        "Audit selesai : %d" % data["audits_total"],
        "Temuan total  : %d (Medium+ : %d)"
        % (data["findings_total"], data["findings_medium_plus"]),
        "Rata-rata     : %.1f temuan per audit"
        % data.get("avg_findings_per_audit", 0.0),
        "Audit score   : %d (severity-weighted: low=1 medium=3 high=7 "
        "critical=10 zero-day=12)"
        % data.get("audit_score", 0),
        "Hit rate      : %.0f%% audit berisi temuan (%d dari %d)"
        % (data.get("hit_rate", 0.0),
           data.get("audits_with_findings", 0), data["audits_total"]),
        "Audit bersih  : %d bersih, %d berisi temuan"
        % (data.get("audits_clean", 0),
           data.get("audits_with_findings", 0)),
        "",
        "Temuan per severity:",
    ]
    by_sev = data["findings_by_severity"]
    for level in ("critical", "high", "medium", "low", "zero-day",
                  "unknown"):
        lines.append("  %-9s: %d" % (level, by_sev.get(level, 0)))
    lines.append("")
    lines.append("Top vektor/kelas temuan:")
    top_kinds = data.get("top_kinds") or []
    if top_kinds:
        for kind, count in top_kinds:
            lines.append("  %-16s: %d" % (kind, count))
    else:
        lines.append("  (belum ada temuan tercatat)")
    lines.append("")
    lines.append("Keputusan verdict:")
    decisions = data["decisions_by_type"]
    if decisions:
        for key in sorted(decisions):
            lines.append("  %-18s: %d" % (key, decisions[key]))
    else:
        lines.append("  (belum ada keputusan verdict tercatat)")
    lines.append("")
    lines.append("Ledger (parked): %d entri %s"
                 % (data["ledger_total"], data["ledger_by_status"] or ""))
    if data.get("ledger_note"):
        lines.append("  Catatan: %s" % data["ledger_note"])
    lines.append("Changelog credits: %d" % data["credits_total"])
    for credit in data.get("credits") or []:
        if isinstance(credit, dict):
            lines.append("  - %s %s (%s)"
                         % (credit.get("plugin") or "?",
                            credit.get("version") or "",
                            credit.get("date") or "?"))
        else:
            lines.append("  - %s" % credit)
    if data.get("credits_note"):
        lines.append("  Catatan: %s" % data["credits_note"])
    lines.append("")
    if data.get("streak"):
        lines.append("Streak: \U0001f525 %d-day streak (consecutive days "
                     "with audit activity)." % data["streak"])
    else:
        lines.append("Streak: no current streak.")
    lines.append("")
    lines.append("Audit per target:")
    if data["audits"]:
        for audit in data["audits"]:
            lines.append("  - %s %s: %d temuan %s"
                         % (audit["slug"], audit["version"] or "?",
                            audit["findings"],
                            audit["decisions"] or ""))
    else:
        lines.append("  (belum ada direktori audit)")
    return "\n".join(lines)


def cmd_stats(args):
    """Handler CLI `wp-audit stats` (return exit code).

    --audits DIR (default audits/ di cwd), --ledger PATH (default
    ledger Arief bila ada), --credits FILE (JSON opsional).
    """
    audits_dir = getattr(args, "audits", None) or "audits"
    data = scoreboard(audits_dir,
                      ledger_path=getattr(args, "ledger", None),
                      credits_file=getattr(args, "credits", None))
    print(render_scoreboard(data))
    return 0


if __name__ == "__main__":
    # Demo pada audits/ repo (bila ada).
    _here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    print(render_scoreboard(
        scoreboard(os.path.join(_here, "audits"))))
