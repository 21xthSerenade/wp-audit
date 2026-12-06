"""Render laporan audit (report.md) dan entri ledger dari data audit.

Gaya laporan mengikuti tiga laporan contoh di ~/workspace/patchstack/:
google-site-kit/audit-report-1.193.0.md, redirection/audit-report-5.10.1.md,
duplicate-post/audit-report-4.7.md — judul + tabel verdict, freshness,
ringkasan statis dengan counts, tabel probe dinamis P1..Pn dengan
Expected/Got/Verdict, weak candidates, cleanup, compliance.

``render_report(audit_dir, data)`` menulis ``<audit_dir>/report.md`` dan
mengembalikan path-nya (sesuai ARCHITECTURE.md). Bila ``audit_dir`` kosong
(None/""), kembalikan string markdown-nya saja (berguna untuk pengujian).
``render_ledger_entry(finding, meta)`` hanya mengembalikan string entri —
penambahan ke ledger.md tetap manual / atas persetujuan Arief.
"""

import os
import re
from datetime import datetime, timezone

try:  # dipakai sebagai paket (wp-audit/wpaudit/...)
    from .cvss import score as cvss_score, severity as cvss_severity
    from .verdict import draft_patchstack_report as _draft_patchstack_report
    from . import __version__ as _TOOL_VERSION
except ImportError:  # dipakai sebagai modul lepas (python3 report.py)
    try:
        from cvss import score as cvss_score, severity as cvss_severity
    except ImportError:
        cvss_score = None
        cvss_severity = None
    try:
        from verdict import draft_patchstack_report as _draft_patchstack_report
    except ImportError:
        _draft_patchstack_report = None
    _TOOL_VERSION = "0.1.0"

__all__ = ["render_report", "render_ledger_entry",
           "render_patchstack_draft", "render_finding_folders",
           "build_audit_json", "write_audit_json"]


def _get(data, *keys, default=None):
    """Ambil nilai bersarang secara aman: _get(d, 'a', 'b')."""
    cur = data
    for key in keys:
        if isinstance(cur, dict):
            cur = cur.get(key)
        else:
            return default
        if cur is None:
            return default
    return cur


def _table(rows, headers):
    """Bangun tabel Markdown dari daftar baris (list of list of str)."""
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        cells = [str(c).replace("\n", "<br>") if c is not None else ""
                 for c in row]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def _verdict_line(verdict):
    """One verdict line for the top table, e.g. NO FINDING / Finding 1."""
    if not isinstance(verdict, dict):
        return "NO FINDING"
    decision = verdict.get("decision") or ""
    if decision == "SUBMIT-CANDIDATE":
        return ("**Finding 1 — SUBMIT-CANDIDATE (DRAFT — waiting for "
                "manual approval).**")
    if decision == "DISCLOSE-TO-VENDOR":
        return ("**Finding 1 — lab-CONFIRMED, vendor disclosure path. "
                "Not a Patchstack candidate.**")
    if decision == "PARK":
        return "**NO FINDING for the strict gate — finding parked in ledger.**"
    if decision == "SKIP":
        return "**NO FINDING — finding discarded (duplicate / dead).**"
    return "**NO FINDING.**"


def _render_freshness(fetch, ps):
    """Bagian 1: freshness / duplicate check."""
    lines = ["## 1. Freshness / duplicate check (strict mode, done first)", ""]
    meta = fetch if isinstance(fetch, dict) else {}
    name = meta.get("name") or meta.get("slug") or "plugin"
    version = meta.get("version") or "?"
    lines.append("- %s %s — version %s."
                 % (name, "still the latest version" if meta.get("is_latest")
                    else "NOT the latest version", version))
    installs = meta.get("active_installs")
    if installs is not None:
        lines.append("- Active installs: %s." % installs)
    if isinstance(ps, dict):
        lines.append("- Patchstack: %s present / %s patched."
                     % (ps.get("present", "?"), ps.get("patched", "?")))
        vdp = ps.get("vdp")
        if vdp:
            lines.append("- VDP: %s." % vdp)
        entries = ps.get("entries") or []
        for entry in entries[:5]:
            if isinstance(entry, dict):
                lines.append("- %s" % (entry.get("title") or entry))
            else:
                lines.append("- %s" % entry)
    warnings = []
    for src in (ps, fetch):
        if isinstance(src, dict):
            warnings.extend(src.get("freshness_warnings") or [])
    for warning in warnings:
        lines.append("- **Freshness warning:** %s" % warning)
    lines.append("")
    return "\n".join(lines)


def _render_static(static):
    """Bagian 2: ringkasan statis dengan counts."""
    lines = ["## 2. Static audit", ""]
    if not isinstance(static, dict) or not static:
        lines.append("Static audit not run / no data.")
        lines.append("")
        return "\n".join(lines)
    files = static.get("files")
    php_lines = static.get("lines")
    if files is not None or php_lines is not None:
        lines.append("**Codebase:** %s PHP files / %s lines."
                     % (files if files is not None else "?",
                        php_lines if php_lines is not None else "?"))
        lines.append("")
    entry_points = static.get("entry_points") or []
    if entry_points:
        rows = []
        for ep in entry_points:
            if isinstance(ep, dict):
                rows.append([ep.get("surface", ""), ep.get("count", ""),
                             ep.get("guard", "")])
        if rows:
            lines.append("### Entry-point inventory")
            lines.append("")
            lines.append(_table(rows, ["Surface", "Count", "Guard"]))
            lines.append("")
    findings = static.get("findings") or []
    if findings:
        lines.append("### Static findings")
        lines.append("")
        for f in findings:
            if isinstance(f, dict):
                lines.append("- **%s** — %s (`%s:%s`, role %s, status %s)"
                             % (f.get("id", "?"), f.get("title", "?"),
                                f.get("file", "?"), f.get("line", "?"),
                                f.get("role", "?"), f.get("status", "?")))
        lines.append("")
    cves = static.get("historical_cves") or []
    if cves:
        lines.append("### Historical CVE — verified fixed")
        lines.append("")
        rows = []
        for cve in cves:
            if isinstance(cve, dict):
                rows.append([cve.get("id", ""), cve.get("class", ""),
                             cve.get("verdict", "")])
        if rows:
            lines.append(_table(rows, ["CVE / entry", "Class",
                                       "Fix verified"]))
            lines.append("")
    return "\n".join(lines)


def _render_dynamic(dynamic):
    """Bagian 3: tabel probe dinamis P1..Pn dengan Expected/Got/Verdict."""
    lines = ["## 3. Dynamic probes (phone lab, single curl, one at a time)",
             ""]
    if not isinstance(dynamic, dict) or not dynamic:
        lines.append("Dynamic probes not run (static-only).")
        lines.append("")
        return "\n".join(lines)
    lab_url = dynamic.get("lab_url")
    if lab_url:
        lines.append("Lab: %s" % lab_url)
        lines.append("")
    probes = dynamic.get("probes") or []
    if not probes:
        lines.append("No probes run.")
        lines.append("")
        return "\n".join(lines)
    rows = []
    closed = 0
    total = 0
    for probe in probes:
        if not isinstance(probe, dict):
            continue
        total += 1
        verdict = str(probe.get("verdict", "")).strip().upper()
        if verdict in ("CLOSED", "PASS"):
            closed += 1
        rows.append([probe.get("id", "P%d" % total),
                     probe.get("probe", probe.get("title", "")),
                     probe.get("expected", ""),
                     probe.get("got", ""),
                     verdict])
    lines.append(_table(rows, ["#", "Probe", "Expected", "Got", "Verdict"]))
    lines.append("")
    lines.append("**%d/%d probes closed.**" % (closed, total))
    lines.append("")
    notes = dynamic.get("notes") or []
    for note in notes:
        lines.append("- %s" % note)
    if notes:
        lines.append("")
    return "\n".join(lines)


def _render_weak(verdict, static, dynamic):
    """Bagian 4: weak candidates (bukan findings — jangan dilaporkan)."""
    weak = []
    for src in (static, dynamic, verdict):
        if isinstance(src, dict):
            weak.extend(src.get("weak_candidates") or [])
    lines = ["## 4. Weak candidates (NOT findings — do not report, "
             "do not park)", ""]
    if not weak:
        lines.append("No weak candidates recorded.")
        lines.append("")
        return "\n".join(lines)
    for w in weak:
        if isinstance(w, dict):
            lines.append("- **%s** — %s (CVSS ~%s). Reason: %s"
                         % (w.get("id", "?"), w.get("title", "?"),
                            w.get("cvss_score", "?"),
                            w.get("reason", "")))
        else:
            lines.append("- %s" % w)
    lines.append("")
    return "\n".join(lines)


def render_patchstack_draft(finding, meta):
    """Draf laporan Patchstack per finding (Bahasa Inggris), DRAFT saja.

    Mengikuti references/report-templates.md (judul, summary, affected,
    preconditions, steps, PoC, impact + CVSS, remediation). Ini HANYA
    draf — persetujuan manual Arief wajib, dan tool TIDAK PERNAH submit.
    Dipakai untuk ``patchstack-draft.md`` di tiap folder finding.
    """
    finding = finding or {}
    meta = meta or {}
    ps = meta.get("patchstack") or finding.get("ps") or {}
    cvss = finding.get("cvss_score")
    vector = finding.get("cvss_vector")
    evidence = finding.get("dynamic_evidence") or finding.get("evidence")
    if _draft_patchstack_report is not None:
        return _draft_patchstack_report(finding, meta, ps, cvss, vector,
                                        evidence)
    # Fallback bila verdict.py tidak bisa diimpor: draf minimal mandiri.
    name = meta.get("name") or meta.get("slug") or "Plugin"
    version = meta.get("version") or "?"
    lines = [
        "> **DRAFT — DO NOT SUBMIT.** Draf ini dibuat oleh wp-audit dan "
        "WAJIB disetujui Arief secara manual sebelum dikirim ke "
        "Patchstack. Tool ini tidak pernah submit sendiri.",
        "",
        "# [%s %s] %s" % (name, version,
                          finding.get("title") or "Vulnerability"),
        "",
        "## Summary",
        "",
        finding.get("impact") or finding.get("description") or "",
        "",
        "## Affected",
        "",
        "- Plugin: %s (slug: `%s`), version %s"
        % (name, meta.get("slug") or "?", version),
        "- File/line: `%s:%s`" % (finding.get("file") or "?",
                                  finding.get("line") or "?"),
        "- CVSS v3.1: %s (`%s`)"
        % (cvss if cvss is not None else "belum dinilai", vector or ""),
        "",
        "## Preconditions",
        "",
        "- Attacker role: %s." % (finding.get("role") or "?"),
        "",
        "## Steps to reproduce",
        "",
        "[ISI LANGKAH REPRODUKSI DARI PoC LAB]",
        "",
        "## Impact",
        "",
        finding.get("impact") or "",
        "",
        "## Remediation",
        "",
        finding.get("suggested_fix") or "",
        "",
    ]
    return "\n".join(lines)


def build_audit_json(data):
    """Bangun ringkasan lengkap audit sebagai dict (untuk audit.json).

    Dipakai CLI untuk menulis ``audit.json`` di samping ``report.md``;
    ``render_report()`` juga memanggilnya otomatis. Struktur: identitas
    tool + plugin, ringkasan statis/dinamis, verdict (termasuk gate,
    warnings, duplicate check), daftar findings, dan compliance.
    """
    data = data or {}
    fetch = data.get("fetch") or data.get("meta") or {}
    static = data.get("static") or {}
    dynamic = data.get("dynamic") or {}
    verdict = data.get("verdict") or {}
    ps = _get(fetch, "patchstack", default={}) or data.get("ps") or {}
    findings = (data.get("findings") or static.get("findings")
                or verdict.get("findings") or [])
    probes = dynamic.get("probes") or []
    closed = sum(1 for p in probes
                 if isinstance(p, dict)
                 and str(p.get("verdict", "")).strip().upper()
                 in ("CLOSED", "PASS"))
    return {
        "tool": "wp-audit",
        "version": _TOOL_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "plugin": {
            "name": fetch.get("name"),
            "slug": fetch.get("slug"),
            "version": fetch.get("version"),
            "active_installs": fetch.get("active_installs"),
            "is_latest": fetch.get("is_latest"),
        },
        "patchstack": {
            "present": ps.get("present"),
            "patched": ps.get("patched"),
            "vdp": ps.get("vdp"),
            "mvdp": ps.get("mvdp"),
        },
        "static_summary": {
            "files": static.get("files"),
            "lines": static.get("lines"),
            "entry_points": len(static.get("entry_points") or []),
            "findings": len(static.get("findings") or []),
        },
        "dynamic_summary": {
            "lab_url": dynamic.get("lab_url"),
            "probes_total": len(probes),
            "probes_closed": closed,
        },
        "verdict": {
            "decision": verdict.get("decision"),
            "rationale": verdict.get("rationale"),
            "cvss_score": verdict.get("cvss_score"),
            "severity": verdict.get("severity"),
            "checks_passed": verdict.get("checks_passed"),
            "checks_failed": verdict.get("checks_failed"),
            "gate": verdict.get("gate"),
            "warnings": verdict.get("warnings"),
            "duplicate_check": verdict.get("duplicate_check"),
        },
        "findings": findings,
        "compliance": {
            "submitted_to_patchstack": False,
            "vendor_contacted": False,
            "lab_only": True,
        },
    }


def write_audit_json(audit_dir, data):
    """Tulis audit.json (dari build_audit_json) di samping report.md.

    Mengembalikan path file, atau None bila audit_dir kosong.
    """
    if not audit_dir:
        return None
    import json
    os.makedirs(audit_dir, exist_ok=True)
    path = os.path.join(audit_dir, "audit.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(build_audit_json(data), fh, indent=2,
                  ensure_ascii=False)
        fh.write("\n")
    return path


def _severity_folder(finding):
    """Nama folder level severity untuk satu finding.

    Zero-day = flag ``zero_day=True`` (bukan dari skor). Selain itu dari
    skor CVSS lewat cvss.severity(): None/Low -> low, Medium -> medium,
    High -> high, Critical -> critical.
    """
    if finding.get("zero_day") is True:
        return "zero-day"
    score = finding.get("cvss_score")
    if score is None and finding.get("cvss_vector") and cvss_score:
        try:
            score = cvss_score(finding["cvss_vector"])
        except ValueError:
            score = None
    if score is None or cvss_severity is None:
        return "low"
    sev = cvss_severity(float(score))
    return {"None": "low", "Low": "low", "Medium": "medium",
            "High": "high", "Critical": "critical"}.get(sev, "low")


def _slug_from_audit_dir(audit_dir):
    """Ambil slug dari nama direktori audit ``<slug>-<version>``."""
    base = os.path.basename(os.path.abspath(audit_dir))
    parts = base.split("-")
    # Buang segmen versi di ujung (segmen yang diawali angka: 5.10.1).
    while len(parts) > 1 and parts[-1] and parts[-1][0].isdigit():
        parts.pop()
    return "-".join(parts) or base


def _safe_folder_name(text):
    """Nama folder aman: hanya huruf/angka/'-'/'_', sisanya '_'."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", str(text or "finding"))
    return cleaned.strip("_") or "finding"


def _write_text(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


def _finding_steps(finding):
    """Langkah PoC (list string) dari berbagai kunci yang mungkin ada."""
    steps = (finding.get("steps") or finding.get("poc_steps")
             or (finding.get("dynamic_evidence") or {}).get("steps")
             or (finding.get("evidence") or {}).get("steps")
             or finding.get("reproduce_steps") or [])
    if isinstance(steps, str):
        steps = [steps]
    return [str(s) for s in steps]


def _render_poc_md(finding, meta):
    """poc.md — executable PoC, single-curl steps one at a time."""
    name = meta.get("name") or meta.get("slug") or "Plugin"
    version = meta.get("version") or finding.get("version") or "?"
    steps = _finding_steps(finding)
    lines = [
        "# PoC — %s" % (finding.get("title") or "Finding"),
        "",
        "- Plugin: %s %s (slug: `%s`)" % (name, version,
                                          meta.get("slug") or "?"),
        "- Attacker role: %s" % (finding.get("role") or "?"),
        "- CVSS: %s (`%s`)" % (finding.get("cvss_score") or "?",
                               finding.get("cvss_vector") or ""),
        "- Lab: %s (lab-only — NEVER run against a live site)"
        % (finding.get("lab_url") or "http://127.0.0.1:8080"),
        "",
        "## Prerequisites",
        "",
        "- Lab WordPress running (`wp-audit lab up`).",
        "- Dummy account for the attacker role created "
        "(`lab.py ensure_user`).",
        "- Needed fixtures created (`ensure_fixtures`).",
        "",
        "## Steps (one curl per command, one at a time)",
        "",
    ]
    if steps:
        for n, step in enumerate(steps, 1):
            lines.append("%d. `%s`" % (n, step))
    else:
        lines.append("1. [FILL IN STEP 1 FROM THE LAB POC — one curl "
                     "command, with the cookie/nonce used]")
        lines.append("2. [FILL IN STEP 2 — etc.]")
    lines.append("")
    lines.append("## Expected result")
    lines.append("")
    lines.append(finding.get("expected_result")
                 or "[FILL IN — the response/evidence showing impact, "
                    "with a unique marker visible]")
    lines.append("")
    lines.append("## Negative controls (must run)")
    lines.append("")
    lines.append("- Clean control: the same request with clean input "
                 "does not trigger impact.")
    lines.append("- Role control: a lower role / logged-out user gets "
                 "401/403.")
    lines.append("- Positive control: admin can do the same action via "
                 "the official path (proves the fixtures are not broken).")
    lines.append("")
    lines.append("## Cleanup")
    lines.append("")
    lines.append("Restore all fixtures to their original state (delete "
                 "test data, restore display_name/content, delete dummy "
                 "accounts if needed).")
    lines.append("")
    return "\n".join(lines)


def _render_documentation_md(finding, meta):
    """documentation.md — description, root cause, impact, affected code."""
    lines = [
        "# Documentation — %s" % (finding.get("title") or "Finding"),
        "",
        "## Description",
        "",
        finding.get("description") or finding.get("impact") or "",
        "",
        "## Root cause",
        "",
        "- Hypothesis: %s" % (finding.get("hypothesis") or "-"),
        "- Existing guard: %s" % (finding.get("guard") or "-"),
        "- Missing condition: %s"
        % (finding.get("missing_condition") or "-"),
        "",
        "## Affected code",
        "",
        "- File: `%s:%s`" % (finding.get("file") or "?",
                             finding.get("line") or "?"),
    ]
    snippet = finding.get("snippet")
    if snippet:
        lines.append("")
        lines.append("```php")
        lines.append(snippet)
        lines.append("```")
    lines.append("")
    lines.append("## Impact")
    lines.append("")
    lines.append(finding.get("impact") or "-")
    lines.append("")
    # Attack narrative (spec #10): the chain as a story — tactic ->
    # probe -> exploit -> impact — built by wpaudit/narrative.py from
    # the finding's provenance (only when present).
    narrative = finding.get("narrative")
    if narrative:
        lines.append("## Attack narrative")
        lines.append("")
        lines.append(str(narrative).strip())
        lines.append("")
    lines.append("## CVSS")
    lines.append("")
    lines.append("- Score: %s" % (finding.get("cvss_score") or "?"))
    lines.append("- Vector: `%s`" % (finding.get("cvss_vector") or ""))
    lines.append("- Zero Day: %s"
                 % ("yes" if finding.get("zero_day") else "no"))
    if finding.get("confidence"):
        lines.append("- Confidence: %s" % finding.get("confidence"))
    lines.append("")
    lines.append("## Scope")
    lines.append("")
    lines.append("- Attacker role: %s" % (finding.get("role") or "?"))
    lines.append("- Nonce: %s" % (finding.get("nonce") or "n/a"))
    lines.append("- VDP/mVDP: %s"
                 % (meta.get("vdp") or meta.get("patchstack", {}).get("vdp")
                    or "?"))
    lines.append("")
    lines.append("## Suggested fix")
    lines.append("")
    lines.append(finding.get("suggested_fix")
                 or "Add a capability check (current_user_can) + nonce "
                    "check to the affected handler, and escape output "
                    "when rendering.")
    lines.append("")
    # Verbose log excerpt (spec update #3): bukti kontekstual supaya
    # folder level ini self-contained — kutipan log yang relevan dengan
    # finding ini, diisi koordinator dari progress.log saat render.
    excerpt = finding.get("log_excerpt")
    if excerpt:
        lines.append("## Verbose log (excerpt)")
        lines.append("")
        lines.append("```")
        lines.append(str(excerpt)[:3000])
        lines.append("```")
        lines.append("")
    return "\n".join(lines)


def _render_manual_test_md(finding, meta, lang="en"):
    """manual-test.md — manual test guide.

    Language split (spec #9): `en` (default) = English; `id` =
    Indonesian. This is one of only three things the `id` setting
    switches (verbose log, menu, manual-test.md) — everything else
    stays English.
    """
    name = meta.get("name") or meta.get("slug") or "Plugin"
    version = meta.get("version") or finding.get("version") or "?"
    steps = _finding_steps(finding)
    if str(lang or "en").lower().startswith("id"):
        return _render_manual_test_md_id(finding, meta, name, version,
                                         steps)
    lines = [
        "# Manual Test — %s" % (finding.get("title") or "Finding"),
        "",
        "Run this yourself in the phone lab when the automated PoC was "
        "blocked or has not run yet.",
        "",
        "## Preparation",
        "",
        "- Lab running: `wp-audit lab up` (check `wp-audit lab status`).",
        "- Plugin %s %s active in the lab." % (name, version),
        "- Dummy account: log in as `%s` (role %s)."
        % (finding.get("test_user") or "<test user>",
           finding.get("role") or "?"),
        "",
        "## Steps",
        "",
    ]
    if steps:
        for n, step in enumerate(steps, 1):
            lines.append("%d. Run this one command in Termux, wait for "
                         "the result, then continue:" % n)
            lines.append("")
            lines.append("   ```sh")
            lines.append("   %s" % step)
            lines.append("   ```")
            lines.append("")
    else:
        lines.append("1. [FILL IN STEP 1 — one curl command, wait for "
                     "the result, then continue to the next step]")
        lines.append("")
    lines.extend([
        "## Expected result",
        "",
        finding.get("expected_result")
        or "[FILL IN — what should be visible if this finding is real]",
        "",
        "## Negative controls",
        "",
        "- Repeat the steps above as a logged-out user → must fail "
        "(401/403).",
        "- Repeat with clean input (no payload) → no impact.",
        "",
        "## Cleanup",
        "",
        "Restore fixtures to their original state after the test.",
        "",
        "## Notes (common misreads)",
        "",
        "- A 302 from `wp-login.php` = SUCCESSFUL login (redirect), "
        "not a failure.",
        "- The cookie file is named `cookies-<user>.txt` — digit `1`, "
        "not letter `l`.",
        "- The nonce for WP forms is the `wp_nonce` parameter (not "
        "`ure_nonce`).",
        "- If the admin bar is missing from the curl HTML, suspect a "
        "LiteSpeed Cache ESI artifact: disable LiteSpeed Cache first, "
        "then repeat.",
        "",
    ])
    return "\n".join(lines)


def _render_manual_test_md_id(finding, meta, name, version, steps):
    """manual-test.md versi Bahasa Indonesia (setting language=id)."""
    lines = [
        "# Tes Manual — %s" % (finding.get("title") or "Finding"),
        "",
        "Panduan ini untuk Arief: jalankan sendiri di lab HP (Termux) "
        "bila PoC otomatis terblokir atau belum sempat dijalankan.",
        "",
        "## Persiapan",
        "",
        "- Lab jalan: `wp-audit lab up` (cek `wp-audit lab status`).",
        "- Plugin %s %s aktif di lab." % (name, version),
        "- Akun dummy: login sebagai `%s` (role %s)."
        % (finding.get("test_user") or "<user uji>",
           finding.get("role") or "?"),
        "",
        "## Langkah",
        "",
    ]
    if steps:
        for n, step in enumerate(steps, 1):
            lines.append("%d. Jalankan satu perintah ini di Termux, "
                         "tunggu hasilnya, baru lanjut:" % n)
            lines.append("")
            lines.append("   ```sh")
            lines.append("   %s" % step)
            lines.append("   ```")
            lines.append("")
    else:
        lines.append("1. [ISI LANGKAH 1 — satu perintah curl, tunggu "
                     "hasilnya, baru lanjut ke langkah berikut]")
        lines.append("")
    lines.extend([
        "## Hasil yang diharapkan",
        "",
        finding.get("expected_result")
        or "[ISI — apa yang harus terlihat bila temuan ini nyata]",
        "",
        "## Kontrol negatif",
        "",
        "- Ulangi langkah di atas sebagai pengguna logged-out → harus "
        "gagal (401/403).",
        "- Ulangi dengan input bersih (tanpa payload) → tidak ada dampak.",
        "",
        "## Cleanup",
        "",
        "Kembalikan fixture ke keadaan semula setelah tes selesai.",
        "",
        "## Catatan (sering bikin salah baca)",
        "",
        "- 302 dari `wp-login.php` = login BERHASIL (redirect), bukan gagal.",
        "- File cookie bernama `cookies-<user>.txt` — huruf `1` (angka), "
        "bukan huruf `l`.",
        "- Nonce untuk form WP adalah parameter `wp_nonce` (bukan "
        "`ure_nonce`).",
        "- Bila admin bar tidak muncul di HTML hasil curl, curigai ESI "
        "LiteSpeed Cache: nonaktifkan dulu LiteSpeed Cache, lalu ulangi.",
        "",
    ])
    return "\n".join(lines)


def _render_technique_md(finding, meta):
    """technique.md — provenance: vector/probe/technique/tool that found it."""
    lines = [
        "# Technique — %s" % (finding.get("title") or "Finding"),
        "",
        "Provenance notes so this technique is reusable in the next "
        "audit — not just one-off evidence.",
        "",
        "## How this finding was found",
        "",
        "- Attack-vector id: `%s`"
        % (finding.get("vector_id") or finding.get("attack_vector") or "-"),
        "- Probe template: `%s`"
        % (finding.get("probe_template") or finding.get("probe_id") or "-"),
        "- Technique: %s" % (finding.get("technique") or "-"),
        "- Tools: %s"
        % (finding.get("tools") or "wp-audit (fetch + static + probes), "
                                  "curl (single-curl, lab-only)"),
        "",
        "## Attack pattern",
        "",
        "- Hypothesis: %s" % (finding.get("hypothesis") or "-"),
        "- Guard looked for: %s" % (finding.get("guard") or "-"),
        "- Missing condition: %s"
        % (finding.get("missing_condition") or "-"),
        "",
        "## Reuse (next audit)",
        "",
        "- Worth trying as variants: other endpoints/parameters/fields "
        "with the same guard (sibling pattern).",
        "- If this pattern shows up again, add the probe template to "
        "`data/probe_library.json` and the vector to "
        "`data/attack_matrix.json` so the next audit finds it "
        "automatically.",
        "- Guard database: record this guard so variants still blocked "
        "by the same guard are not re-tested blindly.",
        "",
    ]
    # Dedup info (spec update #3): bila finding ini hasil gabungan
    # beberapa vector/temuan sejenis, catat semuanya di sini.
    vectors = finding.get("vectors")
    merged = finding.get("merged_from")
    if vectors or merged:
        lines.append("## Merged vectors / findings (dedup)")
        lines.append("")
        if vectors:
            lines.append("- Vectors: %s" % ", ".join(
                str(v) for v in vectors))
        if merged:
            lines.append("- Merged from: %s" % ", ".join(
                str(m) for m in merged))
        lines.append("")
    excerpt = finding.get("log_excerpt")
    if excerpt:
        lines.append("## Verbose log (excerpt)")
        lines.append("")
        lines.append("```")
        lines.append(str(excerpt)[:3000])
        lines.append("```")
        lines.append("")
    return "\n".join(lines)


def render_finding_folders(audit_dir, findings, meta=None, lang="en"):
    """Bangun struktur folder hasil per target di samping direktori audit.

    ``results-<slug>/`` dibuat di samping (sibling) ``audit_dir``,
    berisi subfolder per severity (``low/``, ``medium/``, ``high/``,
    ``critical/``, ``zero-day/``) — folder level HANYA dibuat bila ada
    finding di level itu. Bila tidak ada finding sama sekali, TIDAK ADA
    folder yang dibuat (laporan audit tetap dibuat di direktori audit).

    Tiap finding mendapat satu folder ``<finding-id>/`` berisi 5 file:
    ``poc.md``, ``documentation.md``, ``manual-test.md``,
    ``technique.md``, dan ``patchstack-draft.md`` (draf SAJA — tool
    tidak pernah submit).

    Severity dari skor CVSS (``cvss.severity``); zero-day = flag
    ``zero_day=True`` (bukan dari skor). Slug diambil dari ``meta``,
    lalu dari finding, lalu dari nama ``audit_dir`` (``<slug>-<version>``).

    ``lang`` mengatur bahasa manual-test.md saja (spec #9): "en"
    (default) atau "id". File lain selalu English.

    Mengembalikan list path folder finding yang dibuat (kosong bila
    tidak ada finding).
    """
    findings = [f for f in (findings or []) if isinstance(f, dict)]
    if not findings:
        return []
    meta = dict(meta or {})
    slug = (meta.get("slug")
            or next((f.get("slug") or f.get("plugin_slug")
                     for f in findings
                     if f.get("slug") or f.get("plugin_slug")), None)
            or (os.path.basename(os.path.abspath(audit_dir))
                and _slug_from_audit_dir(audit_dir)))
    if meta.get("version") is None:
        meta["version"] = next(
            (f.get("version") for f in findings if f.get("version")),
            None)
    parent = os.path.dirname(os.path.abspath(audit_dir))
    results_root = os.path.join(parent, "results-" + slug)
    created = []
    for finding in findings:
        level = _severity_folder(finding)
        folder_id = _safe_folder_name(finding.get("id") or "finding")
        folder = os.path.join(results_root, level, folder_id)
        # Attack narrative (spec #10): cerita rantai tactic -> probe
        # -> exploit -> impact, ditulis ke documentation.md.
        if not finding.get("narrative"):
            try:
                from . import narrative as _narr_mod
                finding["narrative"] = _narr_mod.build_narrative(finding)
            except Exception:
                pass
        _write_text(os.path.join(folder, "poc.md"),
                    _render_poc_md(finding, meta))
        _write_text(os.path.join(folder, "documentation.md"),
                    _render_documentation_md(finding, meta))
        _write_text(os.path.join(folder, "manual-test.md"),
                    _render_manual_test_md(finding, meta, lang=lang))
        _write_text(os.path.join(folder, "technique.md"),
                    _render_technique_md(finding, meta))
        _write_text(os.path.join(folder, "patchstack-draft.md"),
                    render_patchstack_draft(finding, meta))
        created.append(folder)
    return created


def render_report(audit_dir, data):
    """Gabung fetch + static + dynamic + verdict menjadi report.md.

    ``data`` boleh berisi kunci ``fetch`` / ``static`` / ``dynamic`` /
    ``verdict`` (masing-masing dict hasil load JSON), atau kunci datar
    (``meta``, ``ps``, ...). Menulis ``<audit_dir>/report.md`` dan
    ``<audit_dir>/audit.json`` (ringkasan lengkap via
    ``build_audit_json``) dan mengembalikan path report.md; bila
    ``audit_dir`` kosong, kembalikan string markdown.
    """
    data = data or {}
    fetch = data.get("fetch") or data.get("meta") or {}
    static = data.get("static") or {}
    dynamic = data.get("dynamic") or {}
    verdict = data.get("verdict") or {}
    ps = _get(fetch, "patchstack", default={}) or data.get("ps") or {}

    name = fetch.get("name") or fetch.get("slug") or "Plugin"
    version = fetch.get("version") or "?"
    slug = fetch.get("slug") or "?"
    audit_date = data.get("audit_date") or fetch.get("audit_date") or "?"

    lines = []
    lines.append("# Audit Report — %s %s" % (name, version))
    lines.append("")
    info_rows = [
        ["Plugin", "%s (slug: `%s`)" % (name, slug)],
        ["Version audited", str(version)],
        ["Active installs", str(fetch.get("active_installs") or "?")],
        ["Patchstack", "%s present / %s patched"
         % (ps.get("present", "?"), ps.get("patched", "?"))],
        ["VDP", str(ps.get("vdp") or fetch.get("vdp") or "?")],
        ["Zip SHA-256", "`%s`" % fetch.get("sha256", "?")],
        ["Code size", "%s PHP files / %s lines"
         % (static.get("files", "?"), static.get("lines", "?"))],
        ["Audit date", str(audit_date)],
        ["Lab", str(dynamic.get("lab_url")
                     or "http://127.0.0.1:8080/ (lab-only)")],
        ["Verdict", _verdict_line(verdict)],
    ]
    lines.append(_table(info_rows, ["Field", "Value"]))
    lines.append("")
    if isinstance(verdict, dict) and verdict.get("rationale"):
        lines.append("> %s" % verdict["rationale"])
        lines.append("")
    lines.append(_render_freshness(fetch, ps))
    lines.append(_render_static(static))
    lines.append(_render_dynamic(dynamic))
    lines.append(_render_weak(verdict, static, dynamic))

    # Bagian 5: cleanup / lab state.
    lines.append("## 5. Lab state after audit")
    lines.append("")
    cleanup = dynamic.get("cleanup") or data.get("cleanup")
    if cleanup:
        if isinstance(cleanup, list):
            for item in cleanup:
                lines.append("- %s" % item)
        else:
            lines.append(str(cleanup))
    else:
        lines.append("Fixtures and dummy accounts cleaned up; the plugin "
                     "stays installed in the lab unless stated otherwise.")
    lines.append("")

    # Bagian 6: scope / VDP note.
    lines.append("## 6. Scope / VDP note")
    lines.append("")
    vdp = str(ps.get("vdp") or fetch.get("vdp") or "not indicated")
    if "no vdp" in vdp.lower() or vdp.lower() == "not indicated":
        lines.append("Patchstack shows **No VDP** for %s. If a finding "
                     "appears on a No-VDP plugin, the path is direct "
                     "vendor disclosure, not Patchstack." % name)
    else:
        lines.append("VDP: %s." % vdp)
    lines.append("")

    # Bagian 7: compliance — yang TIDAK dilakukan.
    lines.append("## 7. Compliance")
    lines.append("")
    lines.append("- Nothing submitted to Patchstack (the tool never "
                 "submits; a draft needs manual approval from Arief).")
    lines.append("- No vendor contacted.")
    lines.append("- Lab-only: all dynamic probes ran on the local lab "
                 "(localhost), never on live sites, never on real data.")
    lines.append("- One finding per plugin: the audit stops at the first "
                 "genuine finding that passes triage.")
    lines.append("")

    # Bagian 8: evidence.
    lines.append("## 8. Evidence")
    lines.append("")
    lines.append("- `fetch.json`, `static.json`, `dynamic.json`, "
                 "`verdict.json` in this audit directory.")
    lines.append("- This `report.md` (generated by `wpaudit/report.py`).")
    lines.append("")

    markdown = "\n".join(lines)
    if not audit_dir:
        return markdown
    os.makedirs(audit_dir, exist_ok=True)
    path = os.path.join(audit_dir, "report.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(markdown)
    # audit.json selalu ditulis di samping report.md (ringkasan lengkap).
    write_audit_json(audit_dir, data)
    return path


def render_ledger_entry(finding, meta):
    """Satu entri ledger bernomor, mengikuti format ledger.md.

    Mengembalikan string saja — penambahan ke ledger.md tetap manual /
    atas persetujuan Arief. Nomor entri dari ``meta["ledger_entry_number"]``
    atau ``finding["ledger_number"]`` (default "N").
    """
    finding = finding or {}
    meta = meta or {}
    number = (meta.get("ledger_entry_number")
              or finding.get("ledger_number") or "N")
    name = meta.get("name") or meta.get("slug") or "Plugin"
    version = meta.get("version") or "?"
    title = finding.get("title") or "Finding"
    status = finding.get("ledger_status") or (
        "lab-CONFIRMED, below strict gate" if
        (finding.get("status") == "confirmed") else
        "Static-only, NOT CONFIRMED dynamically, NOT disproven")
    vector = finding.get("cvss_vector") or ""
    cvss_score = finding.get("cvss_score")
    if cvss_score is not None and vector:
        severity_text = "CVSS %.1f (`%s`)" % (float(cvss_score), vector)
    elif cvss_score is not None:
        severity_text = "CVSS %.1f" % float(cvss_score)
    else:
        severity_text = "CVSS belum dinilai"
    lines = [
        "## %s. %s %s — %s — PARKED" % (number, name, version, title),
        "",
        "- **Date parked:** %s" % (meta.get("date_parked")
                                    or finding.get("date_parked")
                                    or "isi tanggal parkir"),
        "- **Status:** %s." % status,
        "- **Severity:** %s." % severity_text,
        "- **Installs / VDP:** %s installs, Patchstack %s."
        % (meta.get("active_installs") or "?",
           meta.get("vdp") or "VDP tidak dicatat"),
    ]
    chain = finding.get("chain") or []
    if chain:
        lines.append("- **Chain:**")
        if isinstance(chain, str):
            lines.append("  - %s" % chain)
        else:
            for step in chain:
                lines.append("  - %s" % step)
    elif finding.get("file"):
        lines.append("- **Chain:** `%s:%s` — %s"
                     % (finding.get("file"), finding.get("line", "?"),
                        finding.get("hypothesis") or ""))
    attack = finding.get("attack") or finding.get("impact")
    if attack:
        lines.append("- **Attack:** %s" % attack)
    scope = finding.get("scope_problem")
    if scope:
        lines.append("- **Scope problem:** %s" % scope)
    poc = finding.get("lab_poc")
    if poc:
        lines.append("- **Lab PoC:** %s" % poc)
    fix = finding.get("suggested_fix")
    if fix:
        lines.append("- **Suggested fix:** %s" % fix)
    reports = meta.get("audit_report") or finding.get("audit_report")
    if reports:
        lines.append("- **Reports:**")
        if isinstance(reports, str):
            reports = [reports]
        for rep in reports:
            lines.append("  - Audit: `%s`" % rep)
    lines.append("- **Next options when revisited:**")
    options = finding.get("next_options") or [
        "Disclose directly to the vendor on the chain for changelog "
        "credit (Zephyr path), OR",
        "Submit to Patchstack only if the strict gate passes on "
        "re-check (lab CONFIRMED + CVSS >= 6.5 AC:L + role/VDP + "
        "duplicate check + approval), OR",
        "Skip.",
    ]
    for option in options:
        lines.append("  - %s" % option)
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    # Demo cepat: render laporan contoh Redirection + entri W1 Duplicate Post.
    _data = {
        "fetch": {"name": "Redirection", "slug": "redirection",
                  "version": "5.10.1", "active_installs": "2,000,000+",
                  "is_latest": True,
                  "sha256": "f68a4be447ecba00c64e8a39d7517807ed49cc18e77b7a"
                            "364c20cb31848235b7",
                  "patchstack": {"present": 0, "patched": 5,
                                 "vdp": "not indicated"}},
        "static": {"files": 188, "lines": 37111,
                   "entry_points": [
                       {"surface": "REST routes (redirection/v1)",
                        "count": 8,
                        "guard": "permission_callback -> manage_options"},
                       {"surface": "wp_ajax_nopriv_", "count": 0,
                        "guard": "-"}]},
        "dynamic": {"lab_url": "http://127.0.0.1:8080/",
                    "probes": [
                        {"id": "P1",
                         "probe": "Unauth GET /redirection/v1/redirect",
                         "expected": "401", "got": "401",
                         "verdict": "CLOSED"},
                        {"id": "P2",
                         "probe": "sub1 GET /redirect (valid nonce)",
                         "expected": "403", "got": "403 rest_forbidden",
                         "verdict": "CLOSED"}]},
        "verdict": {"decision": "PARK",
                    "rationale": "NO FINDING untuk strict gate."},
        "audit_date": "2026-12-06",
    }
    print(render_report(None, _data))
