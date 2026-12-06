"""wp-audit — bilingual messages for the CLI (spec update #9).

Flag `--lang id|en` (or the `language` key in config) sets the
language of verbose messages + CLI summaries. Default: en.

Language split (spec #9):
- `en`: EVERYTHING the tool outputs/runs is in English.
- `id`: ONLY these switch to Indonesian — verbose log language,
  menu language, and the manual-test report (`manual-test.md`).
  Everything else (audit report, documentation, PoC, technique,
  finding messages) stays in English.

Scope: main audit messages (stages, verdict, summary), hunt, queue,
and settings. Other modules' internal logs stay simple English
(spec #3) — those modules do not use this catalog. When a key is
missing in the requested language, fall back to English, then to the
key itself (never crash because of language).
"""

_LANG = "en"

STRINGS = {
    "audit_done": {
        "id": "Audit selesai: {slug} {version} — {verdict}. Report: {path}",
        "en": "Audit done: {slug} {version} — {verdict}. Report: {path}",
    },
    "no_findings": {
        "id": "No findings — no results folder created "
              "(no results folder = clean).",
        "en": "No findings — no results folder created "
              "(no results folder = clean).",
    },
    "findings_in": {
        "id": "Findings: {n} di {path}",
        "en": "Findings: {n} in {path}",
    },
    "stage_fetch_done": {
        "id": "Stage 0 (fetch) selesai: {detail}",
        "en": "Stage 0 (fetch) done: {detail}",
    },
    "stage_static_done": {
        "id": "Stage 1 selesai: {files} file / {lines} baris, "
              "{findings} temuan statis, tipe={ptype}, {probes} probe "
              "direncanakan.",
        "en": "Stage 1 done: {files} files / {lines} lines, {findings} "
              "static findings, type={ptype}, {probes} probes planned.",
    },
    "stage_dynamic_done": {
        "id": "Stage 2 selesai: {run} probe dijalankan, {confirmed} "
              "CONFIRMED, {closed} closed, {inconclusive} inconclusive.",
        "en": "Stage 2 done: {run} probes run, {confirmed} CONFIRMED, "
              "{closed} closed, {inconclusive} inconclusive.",
    },
    "stage3_done": {
        "id": "Stage 3 selesai: {tools} tool tersedia, {leads} leads "
              "(leads BUKAN findings).",
        "en": "Stage 3 done: {tools} tools available, {leads} leads "
              "(leads are NOT findings).",
    },
    "stage4_done": {
        "id": "Stage 4 (retest) selesai: {confirmed} finding "
              "dikonfirmasi ulang.",
        "en": "Stage 4 (retest) done: {confirmed} findings re-confirmed.",
    },
    "stage4_skipped": {
        "id": "Stage 4 dilewati: tidak ada finding CONFIRMED.",
        "en": "Stage 4 skipped: no CONFIRMED findings.",
    },
    "verdict_done": {
        "id": "Verdict selesai: {verdict} ({n} findings, {folders} "
              "masuk folder hasil). Fokus: {focus}.",
        "en": "Verdict done: {verdict} ({n} findings, {folders} in "
              "result folders). Focus: {focus}.",
    },
    "focus_summary": {
        "id": "Fokus severity: {in_focus} in-focus, {parked} parked "
              "(di luar fokus severity).",
        "en": "Severity focus: {in_focus} in focus, {parked} parked "
              "(outside severity focus).",
    },
    "dry_run": {
        "id": "DRY-RUN — rencana audit (tidak ada yang dieksekusi):",
        "en": "DRY-RUN — audit plan (nothing executed):",
    },
    "wpscan_skipped": {
        "id": "WPScan skipped — no API token configured "
              "(free tier is 25/day)",
        "en": "WPScan skipped — no API token configured "
              "(free tier is 25/day)",
    },
    "disk_low_warn": {
        "id": "PERINGATAN: ruang disk tersisa {free} MB di {path} "
              "(di bawah {min} MB) — audit lanjut, tapi bersihkan dulu "
              "bila bisa (`wp-audit clean`).",
        "en": "WARNING: only {free} MB disk free at {path} (below "
              "{min} MB) — continuing, but free space first if you can "
              "(`wp-audit clean`).",
    },
    "disk_low_stop": {
        "id": "BERHENTI: ruang disk tersisa {free} MB di {path} "
              "(di bawah {min} MB) — unduhan/ekstrak dibatalkan. "
              "Jalankan `wp-audit clean` dulu.",
        "en": "STOP: only {free} MB disk free at {path} (below {min} MB) "
              "— download/extract cancelled. Run `wp-audit clean` first.",
    },
    "hunt_exhausted": {
        "id": "has been audit all — sudah di audit semua",
        "en": "all targets have been audited",
    },
    "hunt_cold_label": {
        "id": "SEPI",
        "en": "COLD",
    },
    "cookie_jar_not_available": {
        "id": "cookie jar tidak tersedia",
        "en": "cookie jar not available",
    },
    "cookie_jar_role_not_available": {
        "id": "cookie jar untuk role {role} tidak tersedia",
        "en": "cookie jar for role {role} not available",
    },
    "confirm_yes_prompt": {
        "id": "Ketik YA untuk lanjut: ",
        "en": "Type YES to continue: ",
    },
    "below_100k": {
        "id": "DI BAWAH 100K",
        "en": "BELOW 100K",
    },
    "without_control_pair": {
        "id": "tanpa control pair",
        "en": "without control pair",
    },
    "control_pair_failed": {
        "id": "control pair gagal — jangan klaim finding",
        "en": "control pair failed — do not claim finding",
    },
    "rate_limit_forced": {
        "id": "Rate limiting dipaksa ON (--allow-remote-lab mengabaikan "
              "pengaturan no_rate_limit).",
        "en": "Rate limiting forced ON (--allow-remote-lab overrides the "
              "no_rate_limit setting).",
    },
    "offline_mode": {
        "id": "Mode OFFLINE — hanya memakai data cache, tanpa fetch "
              "jaringan.",
        "en": "OFFLINE mode — using cached data only, no network fetch.",
    },
    "offline_no_cache": {
        "id": "Mode OFFLINE: tidak ada data cache untuk {slug} — jalankan "
              "audit online dulu.",
        "en": "OFFLINE mode: no cached data for {slug} — run an online "
              "audit first.",
    },
}


def set_lang(lang):
    """Set active language ('id' or 'en'); anything else -> 'en'."""
    global _LANG
    _LANG = "id" if str(lang or "").strip().lower().startswith("id") \
        else "en"
    return _LANG


def get_lang():
    """Current active language."""
    return _LANG


def t(key, lang=None, **kwargs):
    """Fetch a catalog string (format with kwargs when given).

    ``lang`` None -> active language. Missing key -> fall back to
    English, then to the key itself. A failed format returns the
    raw string.
    """
    lang = lang or _LANG
    entry = STRINGS.get(key)
    if not isinstance(entry, dict):
        return key
    text = entry.get(lang) or entry.get("en") or key
    if kwargs:
        try:
            return text.format(**kwargs)
        except (KeyError, IndexError, ValueError):
            return text
    return text
