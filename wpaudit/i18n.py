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
and settings, plus the user-facing strings of the CLI flows and the
probes/verdict/stage3/sessions/lab/notify modules (each wired through a
local ``_t(key, default)`` helper that falls back to the English text).
Deep internals, debug logs, report files and test/demo code stay in
simple English (spec #3) — those do not use this catalog. When a key is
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
        "id": "No findings — tidak ada folder hasil dibuat "
              "(tidak ada folder hasil = bersih).",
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
        "id": "WPScan dilewati — tidak ada API token terkonfigurasi "
              "(free tier 25/hari)",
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
        "id": "semua target sudah diaudit",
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
    "below_min_installs": {
        "id": "DI BAWAH MINIMUM",
        "en": "BELOW MINIMUM",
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
    },    "active_installs_unknown": {
        "id": "active_installs tidak diketahui",
        "en": "active_installs unknown",
    },
    "admin_cookies_must_jar_or_dict": {
        "id": "admin_cookies harus path file jar atau dict role->jar",
        "en": "admin_cookies must path file jar or dict role->jar",
    },
    "all_gates_passed_submit_candidate": {
        "id": "Semua gate teknis lolos — temuan ini kandidat submit. Draf di bawah masih DRAF: JANGAN submit sebelum pengguna menyetujuinya secara manual. Tool ini tidak pernah submit sendiri.",
        "en": "All technical gates passed — this finding is a submit candidate submit. The draft below is still a DRAFT: DO NOT submit before the user approves it manually. Tool this never submit own.",
    },
    "all_gates_passed_user_approved": {
        "id": "Semua item strict gate lolos dan pengguna sudah menyetujui submission ini — draf di bawah siap dikirim manual ke Patchstack.",
        "en": "All strict-gate items passed and the user already approved this submission — the draft below is ready sent manual to Patchstack.",
    },
    "allow_remote_lab_help": {
        "id": "izinkan lab non-localhost (butuh konfirmasi)",
        "en": "allow lab non-localhost (need confirmation)",
    },
    "already_shortlisted_note": {
        "id": "sudah di-shortlist sebelumnya, belum diaudit",
        "en": "already in-shortlist previously, not yet being audited",
    },
    "attack_complexity_high_warning": {
        "id": "Attack Complexity High — gate butuh AC Low.",
        "en": "Attack Complexity High — gate need AC Low.",
    },
    "audit_history_header_fmt": {
        "id": "%-12s %-20s %-10s %s",
        "en": "%-12s %-20s %-10s %s",
    },
    "audit_list_header_fmt": {
        "id": "%-28s %-12s %-20s %s",
        "en": "%-28s %-12s %-20s %s",
    },
    "audits_dir_help": {
        "id": "direktori riwayat audit",
        "en": "directory history audit",
    },
    "auto_resume_continue_interrupted": {
        "id": "Auto-resume: melanjutkan audit %s yang terputus di stage %s.",
        "en": "Auto-resume: continue the audit %s interrupted in stage %s.",
    },
    "backup_module_not_available": {
        "id": "backup: modul maintenance belum tersedia.",
        "en": "backup: module maintenance not yet available.",
    },
    "below_min_installs_choose_deliberately": {
        "id": "⚠ DI BAWAH MINIMUM INSTALLS — pilih dengan sengaja",
        "en": "⚠ Below your minimum installs — choose deliberately",
    },
    "cancelled_by_user": {
        "id": "\nDibatalkan oleh pengguna.",
        "en": "\nCancelled by user.",
    },
    "category_not_known_s": {
        "id": "kategori tidak dikenal: %s",
        "en": "category not known: %s",
    },
    "category_not_known_s_choose_s": {
        "id": "kategori tidak dikenal: %s (pilih: %s)",
        "en": "category not known: %s (choose: %s)",
    },
    "chain_proven_dead_in_lab_not_finding": {
        "id": "Rantai terbukti mati di lab — bukan temuan.",
        "en": "Chain proven dead in lab — not finding.",
    },
    "changelog_mention_security_s_but_release": {
        "id": "changelog menyebut keamanan (%s), tapi rilis terakhir %s (lebih dari %d hari lalu)",
        "en": "changelog mention security (%s), but release last %s (more than %d days ago)",
    },
    "choice_not_known": {
        "id": "Pilihan tidak dikenal — ketik 1-4 atau nama kategori.",
        "en": "Choice not known — type 1-4 or name category.",
    },
    "choose_category_prompt": {
        "id": "Pilih kategori (berdasarkan active installs):",
        "en": "Choose a category (based on active installs):",
    },
    "clean_module_not_available": {
        "id": "clean: modul maintenance belum tersedia.",
        "en": "clean: module maintenance not yet available.",
    },
    "clone_from_github_first": {
        "id": "Clone dari GitHub dulu: git clone https://github.com/21xthSerenade/wp-audit.git",
        "en": "Clone from GitHub first: git clone https://github.com/21xthSerenade/wp-audit.git",
    },
    "cold_without_disclosure_for_30_days_with": {
        "id": "SEPI: tanpa disclosure 30+ hari, tanpa rilis security-fix 30 hari",
        "en": "COLD: without disclosure for 30+ days, without security-fix release 30 day",
    },
    "collection_notes": {
        "id": "## Catatan pengumpulan",
        "en": "## Collection notes",
    },
    "collection_pages_read": {
        "id": "- Halaman populer wordpress.org yang dibaca: %d; kandidat yang dievaluasi pada run ini: %d.",
        "en": "- Page popular wordpress.org that read: %d; candidate evaluated run this: %d.",
    },
    "command_not_known": {
        "id": "Perintah tidak dikenal: %s",
        "en": "Command not known: %s",
    },
    "completions_file_not_found_s_s": {
        "id": "completions: file tidak ditemukan: %s (%s)",
        "en": "completions: file not found: %s (%s)",
    },
    "config_module_not_available": {
        "id": "config: modul toolconfig belum tersedia.",
        "en": "config: module toolconfig not yet available.",
    },
    "contributor_without_mvdp_warning": {
        "id": "Contributor+ tanpa mVDP — role di luar scope program standar Patchstack.",
        "en": "Contributor+ without mVDP — role out of scope program standard Patchstack.",
    },
    "count_installs_unknown": {
        "id": "jumlah installs tidak diketahui",
        "en": "count installs unknown",
    },
    "count_must_be_at_least_1": {
        "id": "count harus >= 1",
        "en": "count must >= 1",
    },
    "count_prompt": {
        "id": "Jumlah [5]: ",
        "en": "Count [5]: ",
    },
    "cve_retest_module_not_available": {
        "id": "cve-retest: modul retest belum tersedia.",
        "en": "cve-retest: module retest not yet available.",
    },
    "cvss_below_threshold": {
        "id": "CVSS %.1f di bawah threshold %.1f.",
        "en": "CVSS %.1f below threshold %.1f.",
    },
    "cvss_module_not_available": {
        "id": "cvss: modul cvss_builder belum tersedia.",
        "en": "cvss: module cvss_builder not yet available.",
    },
    "diff_module_diff_not_yet_available": {
        "id": "diff: modul diff belum tersedia.",
        "en": "diff: module diff not yet available.",
    },
    "disclose_module_not_available": {
        "id": "disclose: modul disclosure belum tersedia.",
        "en": "disclose: module disclosure not yet available.",
    },
    "disclosure_cluster_in_the_last_d_days_s": {
        "id": "klaster disclosure %d hari terakhir: %s",
        "en": "disclosure cluster in the last %d days: %s",
    },
    "doctor_module_not_available": {
        "id": "doctor: modul doctor_cli belum tersedia.",
        "en": "doctor: module doctor_cli not yet available.",
    },
    "draft_check_module_not_available": {
        "id": "draft-check: modul draftcheck belum tersedia.",
        "en": "draft-check: module draftcheck not yet available.",
    },
    "dry_run_help": {
        "id": "tampilkan rencana audit tanpa eksekusi",
        "en": "show the audit plan without execution",
    },
    "dynamic_probes_will_be_sent_to_that_host": {
        "id": "Probe dinamis akan dikirim ke host itu. Pastikan ini lab kamu sendiri, BUKAN situs live.",
        "en": "Dynamic probes will be sent to that host. Make sure this is your own lab, NOT a live site.",
    },
    "enter_a_number": {
        "id": "Masukkan angka >= 1 (mis. 5, 10, 15, 20, atau 7).",
        "en": "Enter a number >= 1 (e.g. 5, 10, 15, 20, or 7).",
    },
    "evaluation_each_seed": {
        "id": "## Evaluasi tiap seed (termasuk yang gagal filter)",
        "en": "## Evaluation each seed (including that failed filter)",
    },
    "exit_with_code": {
        "id": "keluar dengan kode %d",
        "en": "exit with code %d",
    },
    "failed_delete_jar_r_s": {
        "id": "gagal menghapus jar %r: %s",
        "en": "failed delete jar %r: %s",
    },
    "failed_run_tool": {
        "id": "gagal menjalankan %s: %s",
        "en": "failed run %s: %s",
    },
    "failed_to_create_user": {
        "id": "gagal membuat user %r (role %s): %s",
        "en": "failed to create user %r (role %s): %s",
    },
    "fallback_pool_used_primary_pool_not": {
        "id": "> ⚠ **Fallback pool dipakai:** primary pool tidak cukup untuk mengisi shortlist — entri fallback ditandai di bawah beserta alasan filternya.",
        "en": "> ⚠ **Fallback pool used:** primary pool not enough to fill shortlist — entry fallback marked below along with its filter reason.",
    },
    "fallback_reasons": {
        "id": "## Alasan fallback",
        "en": "## Fallback reasons",
    },
    "fetch_failed_s": {
        "id": "Fetch gagal: %s",
        "en": "Fetch failed: %s",
    },
    "fetch_not_available_provide_fetch_fn": {
        "id": "wpaudit.fetch tidak tersedia — beri fetch_fn sendiri ke build_shortlist().",
        "en": "wpaudit.fetch not available — provide fetch_fn own to build_shortlist().",
    },
    "fetch_not_available_provide_query_fn": {
        "id": "wpaudit.fetch tidak tersedia — beri query_fn sendiri.",
        "en": "wpaudit.fetch not available — provide query_fn own.",
    },
    "field_source_not_known": {
        "id": "field sumber %r tidak dikenal (pakai body/headers)",
        "en": "field source %r not known (use body/headers)",
    },
    "finding_not_yet_passed_strict_gate": {
        "id": "Temuan belum lolos strict gate (%s) dan belum terbukti penuh di lab. Parkir di ledger sebagai static-only — belum terbukti, belum terbantahkan — untuk dibahas lagi nanti.",
        "en": "Finding has not yet passed the strict gate (%s) and not yet proven full in lab. Park in ledger as static-only — not proven, not refuted — for discussed again later.",
    },
    "finding_parked_static_only": {
        "id": "Temuan diparkir di ledger sebagai static-only / di bawah gate — bukan untuk submit.",
        "en": "Finding parked in the ledger as static-only / below gate — not for submit.",
    },
    "fixtures_failed_s": {
        "id": "Fixtures gagal: %s",
        "en": "Fixtures failed: %s",
    },
    "fresh_last_updated_s_30_days": {
        "id": "FRESH: terakhir diupdate %s (<30 hari, non-security) — belum sepi",
        "en": "FRESH: last updated %s (<30 days, non-security) — not cold yet",
    },
    "hackerone_module_not_available": {
        "id": "hackerone: modul hackerone belum tersedia.",
        "en": "hackerone: module hackerone not yet available.",
    },
    "header_response_probe_not_recorded": {
        "id": "header respons probe %r tidak direkam — pastikan probe sumber dijalankan dengan capture_headers",
        "en": "header response probe %r not recorded — make sure the probe source runs with capture_headers",
    },
    "history_audit": {
        "id": "Riwayat audit %s:",
        "en": "History audit %s:",
    },
    "history_cve_incomplete": {
        "id": "riwayat CVE tidak lengkap (satu sumber gagal) — klaster disclosure 30 hari terakhir 'tidak terkonfirmasi', cek manual sebelum audit",
        "en": "history CVE not complete (one source failed) — disclosure cluster last 30 days 'not confirmed', check manual before audit",
    },
    "how_many_targets_prompt": {
        "id": "Berapa target dalam shortlist ini? (TOTAL plugin/tema, bukan jumlah list)",
        "en": "How many targets in this shortlist? (TOTAL plugin/themes, not count list)",
    },
    "http_unreachable_lab_not_running": {
        "id": "  http      : tidak terjangkau (lab VM tidak jalan)",
        "en": "  http      : unreachable (lab VM not running)",
    },
    "hunt_cannot_read_s_s": {
        "id": "hunt: tidak bisa membaca %s: %s",
        "en": "hunt: cannot read %s: %s",
    },
    "hunt_category_not_known_s_choose_s": {
        "id": "hunt: kategori tidak dikenal: %s (pilih: %s)",
        "en": "hunt: category not known: %s (choose: %s)",
    },
    "hunt_count_must_be_a_number_1": {
        "id": "hunt: count harus angka >= 1.",
        "en": "hunt: count must be a number >= 1.",
    },
    "hunt_evaluating_seeds": {
        "id": "hunt: mengevaluasi %d seed (filter SEPI) ...",
        "en": "hunt: evaluating %d seeds (COLD filter) ...",
    },
    "hunt_example": {
        "id": "Contoh: wp-audit hunt --category high --count 5",
        "en": "Example: wp-audit hunt --category high --count 5",
    },
    "hunt_failed_s": {
        "id": "hunt gagal: %s",
        "en": "hunt failed: %s",
    },
    "hunt_kind_not_known_s_plugin_theme": {
        "id": "hunt: kind tidak dikenal: %s (plugin/theme)",
        "en": "hunt: kind not known: %s (plugin/theme)",
    },
    "hunt_mark_not_recorded": {
        "id": "hunt mark: `%s` belum tercatat di hunt state.",
        "en": "hunt mark: `%s` not yet recorded in hunt state.",
    },
    "hunt_mark_usage": {
        "id": "hunt mark: pakai `wp-audit hunt mark <slug> <candidate|shortlisted|queued|audited|clean|finding> [--severity low|medium|high|critical|zero-day]`",
        "en": "hunt mark: use `wp-audit hunt mark <slug> <candidate|shortlisted|queued|audited|clean|finding> [--severity low|medium|high|critical|zero-day]`",
    },
    "hunt_module_hunt_not_yet_available": {
        "id": "hunt: modul hunt belum tersedia.",
        "en": "hunt: module hunt not yet available.",
    },
    "hunt_need_category_count": {
        "id": "hunt: butuh --category dan --count (mode non-interaktif).",
        "en": "hunt: need --category and --count (mode non-interactive).",
    },
    "hunt_pool_stats_fmt": {
        "id": "%s (%s): %d tercatat | primary tersedia: %d | fallback tersedia: %d | queue: %d | sudah diaudit: %d",
        "en": "%s (%s): %d recorded | primary available: %d | fallback available: %d | queue: %d | already audited: %d",
    },
    "hunt_target_counts": {
        "id": "Target: %d / %d diminta (halaman populer dibaca: %d, kandidat dievaluasi: %d)",
        "en": "Target: %d / %d requested (page popular read: %d, candidate evaluated: %d)",
    },
    "init_module_not_available": {
        "id": "init: modul init_wizard belum tersedia.",
        "en": "init: module init_wizard not yet available.",
    },
    "install_plugin_failed_activation_http": {
        "id": "install_plugin gagal di langkah aktivasi (HTTP %s).",
        "en": "install_plugin failed in the activation step (HTTP %s).",
    },
    "install_plugin_failed_cannot_read_s_s": {
        "id": "install_plugin gagal: tidak bisa membaca %s (%s)",
        "en": "install_plugin failed: cannot read %s (%s)",
    },
    "install_plugin_failed_log": {
        "id": "Install plugin gagal: %s",
        "en": "Install plugin failed: %s",
    },
    "install_plugin_failed_nonce_upload_missing": {
        "id": "install_plugin gagal: nonce upload tidak ditemukan.",
        "en": "install_plugin failed: nonce upload not found.",
    },
    "install_plugin_failed_s": {
        "id": "install_plugin gagal: %s",
        "en": "install_plugin failed: %s",
    },
    "install_plugin_failed_upload_http": {
        "id": "install_plugin gagal di langkah upload (HTTP %s).",
        "en": "install_plugin failed in step upload (HTTP %s).",
    },
    "install_plugin_folder_exists": {
        "id": "install_plugin: folder plugin sudah ada di lab -- lanjut ke aktivasi.",
        "en": "install_plugin: plugin folder already exists in the lab -- continuing to activation.",
    },
    "install_plugin_upload_ok_activation_nonce_missing": {
        "id": "install_plugin: upload OK tapi nonce aktivasi tidak ditemukan — aktivasi manual.",
        "en": "install_plugin: upload OK but the activation nonce was not found — activation manual.",
    },
    "install_plugin_upload_ok_main_file_missing": {
        "id": "install_plugin: upload OK tapi file utama %s tidak ditemukan di plugins.php — aktivasi manual.",
        "en": "install_plugin: upload OK but the main file %s was not found in plugins.php — manual activation.",
    },
    "installs_below_minimum": {
        "id": "installs %d di bawah minimum kamu %d — info saja, bukan blokir",
        "en": "installs %d below your minimum %d — info only, not a block",
    },
    "installs_outside_band": {
        "id": "installs %d di luar band %s",
        "en": "installs %d outside the band %s",
    },
    "keep_zip_help": {
        "id": "jangan hapus zip plugin setelah audit",
        "en": "do not delete zip plugin after audit",
    },
    "lab_confirmed_finding_freshness_warning": {
        "id": "Temuan lab-CONFIRMED dan berdampak nyata, tapi ada peringatan freshness (mis. klaster disclosure baru / rilis security-fix masih segar). Parkir di ledger dan kunjungi lagi setelah window duplicate cold.",
        "en": "Lab-CONFIRMED finding with real impact, but there is warning freshness (e.g. disclosure cluster new / release security-fix fresh). Park in ledger and revisit again after window duplicate cold.",
    },
    "lab_confirmed_finding_patchstack_blocked": {
        "id": "Ada temuan lab-CONFIRMED tapi jalur Patchstack tertutup — pertimbangkan disclosure ke vendor.",
        "en": "There is a lab-CONFIRMED finding but path Patchstack closed — consider disclosure to vendor.",
    },
    "lab_confirmed_finding_vendor_disclosure": {
        "id": "Temuan lab-CONFIRMED dan berdampak nyata, tapi jalur Patchstack tertutup (%s). Disclosure langsung ke vendor %s untuk changelog credit — bukan submit ke Patchstack. Pengguna yang memutuskan akhirnya disclose atau sekadar memarkirnya di ledger.",
        "en": "Lab-CONFIRMED finding with real impact, but path Patchstack closed (%s). Direct vendor disclosure to vendor %s for changelog credit — not submit to Patchstack. The user decides finally disclose or just park it in the ledger.",
    },
    "lab_doctor_module_not_available": {
        "id": "lab doctor: modul doctor belum tersedia.",
        "en": "lab doctor: module doctor not yet available.",
    },
    "lab_ensure_user_not_available": {
        "id": "lab.ensure_user tidak tersedia",
        "en": "lab.ensure_user not available",
    },
    "lab_restore_module_not_available": {
        "id": "lab restore: modul snapshot belum tersedia.",
        "en": "lab restore: module snapshot not yet available.",
    },
    "lab_script_missing": {
        "id": "lab %s: script %s belum ada.",
        "en": "lab %s: script %s does not exist yet.",
    },
    "lab_script_timeout": {
        "id": "lab %s: timeout — script tidak selesai dalam 10 menit.",
        "en": "lab %s: timeout — the script did not finish within 10 minutes.",
    },
    "lab_snapshot_module_not_available": {
        "id": "lab snapshot: modul snapshot belum tersedia.",
        "en": "lab snapshot: module snapshot not yet available.",
    },
    "lab_status_check_failed": {
        "id": "lab status: modul lab gagal memeriksa: %s",
        "en": "lab status: the lab module failed to check: %s",
    },
    "lab_status_line_fmt": {
        "id": "  %-10s: %s",
        "en": "  %-10s: %s",
    },
    "lab_status_module_lab_script_missing": {
        "id": "lab status: modul lab & script lab-up.sh belum tersedia — probe HTTP minimal ke %s",
        "en": "lab status: module lab & script lab-up.sh not yet available — minimal HTTP probe to %s",
    },
    "lab_status_script_failed": {
        "id": "lab status: script gagal: %s",
        "en": "lab status: script failed: %s",
    },
    "lab_up_script_missing": {
        "id": "lab up: script %s belum ada (modul lab belum ditulis) — lab tidak bisa dihidupkan dari sini.",
        "en": "lab up: script %s does not exist yet (the lab module is not yet written) — the lab cannot be started from here.",
    },
    "lab_up_timeout": {
        "id": "lab up: timeout — script lab-up.sh tidak selesai dalam 5 menit.",
        "en": "lab up: timeout — the lab-up.sh script did not finish within 5 minutes.",
    },
    "lab_url_help": {
        "id": "URL lab WordPress lokal (default: %(default)s)",
        "en": "URL lab WordPress local (default: %(default)s)",
    },
    "lab_url_must_http": {
        "id": "lab_url harus http(s), bukan %r",
        "en": "lab_url must http(s), not %r",
    },
    "lab_url_must_localhost": {
        "id": "lab_url harus localhost, bukan %r",
        "en": "lab_url must localhost, not %r",
    },
    "lab_url_rejected_scheme_r_not_supported": {
        "id": "lab-url ditolak: skema %r tidak didukung (pakai http://...)",
        "en": "lab-url rejected: scheme %r not supported (use http://...)",
    },
    "lab_wp_login_not_available": {
        "id": "lab.wp_login tidak tersedia",
        "en": "lab.wp_login not available",
    },
    "label_date": {
        "id": "Tanggal",
        "en": "Date",
    },
    "label_findings": {
        "id": "Findings",
        "en": "Findings",
    },
    "label_target": {
        "id": "Target",
        "en": "Target",
    },
    "label_verdict": {
        "id": "Verdict",
        "en": "Verdict",
    },
    "label_version": {
        "id": "Versi",
        "en": "Version",
    },
    "lang_help": {
        "id": "bahasa verbose (default: dari config)",
        "en": "verbose language (default: from config)",
    },
    "last_updated_date_not_available": {
        "id": "tanggal last_updated tidak tersedia",
        "en": "last_updated date not available",
    },
    "last_updated_over_3_years": {
        "id": "terakhir diupdate %s (> 3 tahun)",
        "en": "last updated %s (> 3 year)",
    },
    "last_updated_unreadable": {
        "id": "tanggal last_updated tidak bisa dibaca: %s",
        "en": "date last_updated cannot read: %s",
    },
    "latest_changelog_mentions_security": {
        "id": "changelog rilis terbaru menyebut keamanan (%s) dan rilis %s — rilis security-fix masih segar",
        "en": "the latest release changelog mentions security (%s) and release %s — release security-fix fresh",
    },
    "ledger_module_ledger_not_yet_available": {
        "id": "ledger: modul ledger belum tersedia.",
        "en": "ledger: module ledger not yet available.",
    },
    "likely_duplicate_existing_report": {
        "id": "Kemungkinan duplikat dari laporan yang sudah ada — submit hanya membuang kuota dan waktu. Buang.",
        "en": "Likely duplicate of a report that already exists — submit only waste quota and time. Discard.",
    },
    "likely_running": {
        "id": "kemungkinan jalan",
        "en": "likely running",
    },
    "login_appears_succeeded_but_cookie": {
        "id": "login tampak berhasil tapi cookie wordpress_logged_in tidak ditemukan di jar %r",
        "en": "login appears succeeded but cookie wordpress_logged_in not found in jar %r",
    },
    "login_failed_for_user_r_s": {
        "id": "login gagal untuk user %r: %s",
        "en": "login failed for user %r: %s",
    },
    "login_still_failed_after_create": {
        "id": "login tetap gagal setelah user %r dibuat",
        "en": "login still failed after user %r created",
    },
    "mariadb_unknown": {
        "id": "  mariadb   : tidak diketahui",
        "en": "  mariadb   : unknown",
    },
    "mariadb_unknown_module_lab_missing": {
        "id": "  mariadb   : tidak diketahui (modul lab belum tersedia)",
        "en": "  mariadb   : unknown (module lab not yet available)",
    },
    "max_time_help": {
        "id": "batas waktu audit, mis. 30m, 2h, 90s — bila habis, checkpoint + berhenti bersih (bisa dilanjutkan)",
        "en": "bound time audit, e.g. 30m, 2h, 90s — if it expires, checkpoint + clean stop (resumable)",
    },
    "max_time_must_be_positive": {
        "id": "--max-time harus > 0",
        "en": "--max-time must > 0",
    },
    "multisite_module_not_available": {
        "id": "multisite: modul multisite belum tersedia.",
        "en": "multisite: module multisite not yet available.",
    },
    "mvdp_confirmed_in_scope": {
        "id": "mVDP terkonfirmasi — dalam scope",
        "en": "mVDP confirmed — in scope",
    },
    "no_audit_for_yet": {
        "id": "Belum ada audit untuk %s di %s.",
        "en": "No audit for %s in %s yet.",
    },
    "no_audit_in_yet": {
        "id": "Belum ada audit di %s.",
        "en": "No audit in %s yet.",
    },
    "no_candidates_passed_cold_filter": {
        "id": "Tidak ada kandidat yang lolos filter SEPI dari seed yang diberikan — lihat tabel evaluasi di bawah untuk alasannya.",
        "en": "No candidates passed the COLD filter from the given seed — see the evaluation table in below for its reason.",
    },
    "no_color_help": {
        "id": "matikan warna ANSI di output",
        "en": "turn off color ANSI in output",
    },
    "no_fallback_entry_in_this_category": {
        "id": "(tidak ada entri fallback di kategori ini)",
        "en": "(no fallback entry in this category)",
    },
    "no_finding_static_none_passed": {
        "id": "No finding: tidak ada temuan statis yang lolos sebagai temuan.",
        "en": "No finding: no static finding that passed as finding.",
    },
    "no_results_folder_clean_note": {
        "id": "_No results folder = clean: bila tidak ada folder `results-<slug>/`, audit ini menemukan 0 temuan._",
        "en": "_No results folder = clean: if there is none folder `results-<slug>/`, audit this find 0 finding._",
    },
    "note_fallback_pool_used": {
        "id": "Catatan: fallback pool dipakai (primary tidak cukup) — lihat alasan tiap entri di file shortlist.",
        "en": "Note: fallback pool used (primary not enough) — see the reason for each entry in the shortlist file.",
    },
    "notify_module_not_available": {
        "id": "notify: modul telegram belum tersedia.",
        "en": "notify: module telegram not yet available.",
    },
    "notify_sent_s": {
        "id": "notify: terkirim — %s",
        "en": "notify: sent — %s",
    },
    "notify_telegram_module_not_available": {
        "id": "notify: modul telegram tidak tersedia",
        "en": "notify: telegram module not available",
    },
    "offline_help": {
        "id": "mode offline: hanya memakai data cache, tanpa fetch wordpress.org/Patchstack",
        "en": "offline mode: only uses cached data, without fetch wordpress.org/Patchstack",
    },
    "or_one_by_one_one_plugin_per_run": {
        "id": "Atau satu-per-satu (one-plugin-per-run):",
        "en": "Or one-by-one (one-plugin-per-run):",
    },
    "out_of_scope": {
        "id": "Contributor+ tanpa mVDP",
        "en": "Contributor+ without mVDP",
    },
    "passed_seeds_count": {
        "id": "Lolos: %d / %d seed",
        "en": "Passed: %d / %d seed",
    },
    "patched_count_patchstack_not_confirmed": {
        "id": "patched count Patchstack tidak terkonfirmasi (scrape gagal) — anggap tidak lolos filter SEPI sampai dicek manual",
        "en": "patched count Patchstack not confirmed (scrape failed) — assume it does not pass the COLD filter until checked manually",
    },
    "patched_not_confirmed": {
        "id": "patched tidak terkonfirmasi",
        "en": "patched not confirmed",
    },
    "payment_bypass_outside_mvdp": {
        "id": "Payment bypass di luar mVDP — Patchstack tidak memproses class ini di luar mVDP.",
        "en": "Payment bypass outside mVDP — Patchstack not process class this outside mVDP.",
    },
    "pending_used_note": {
        "id": "> ℹ **Pending dipakai:** ada target yang sudah masuk shortlist/queue sebelumnya tapi belum diaudit — mereka dimasukkan lagi agar tidak terlupakan.",
        "en": "> ℹ **Pending used:** exists target that already entered the shortlist/queue before but not yet being audited — they inserted again so that not forgotten.",
    },
    "php_unknown": {
        "id": "  php       : tidak diketahui",
        "en": "  php       : unknown",
    },
    "php_unknown_module_lab_not_yet_available": {
        "id": "  php       : tidak diketahui (modul lab belum tersedia)",
        "en": "  php       : unknown (module lab not yet available)",
    },
    "portfolio_module_not_available": {
        "id": "portfolio: modul portfolio belum tersedia.",
        "en": "portfolio: module portfolio not yet available.",
    },
    "possible_duplicate_same_day_check_s": {
        "id": "Kemungkinan duplikat (cek same-day %s) — keputusan diturunkan ke PARK.",
        "en": "Possible duplicate (same-day check %s) — decision lowered to PARK.",
    },
    "private_post_disclosure_outside_mvdp": {
        "id": "Private-post / draft-post disclosure di luar mVDP — Patchstack tidak memproses class ini di luar mVDP.",
        "en": "Private-post / draft-post disclosure outside mVDP — Patchstack not process class this outside mVDP.",
    },
    "probe_source_not_yet_run": {
        "id": "probe sumber %r belum dijalankan",
        "en": "probe source %r not yet run",
    },
    "probe_source_skipped": {
        "id": "probe sumber %r dilewati (skipped)",
        "en": "probe source %r skipped (skipped)",
    },
    "queue_for_audit": {
        "id": "Queue untuk audit:",
        "en": "Queue for audit:",
    },
    "queue_module_queue_not_yet_available": {
        "id": "queue: modul queue belum tersedia.",
        "en": "queue: module queue not yet available.",
    },
    "queue_run_audit_one_per_one": {
        "id": "## Queue — jalankan audit satu-per-satu",
        "en": "## Queue — run audit one-per-one",
    },
    "quiet_help": {
        "id": "log verbose ke file saja",
        "en": "log verbose to file just",
    },
    "re_audit_already_audited_s_s": {
        "id": "RE-AUDIT — sudah diaudit %s (%s)",
        "en": "RE-AUDIT — already audited %s (%s)",
    },
    "recheck_done_s": {
        "id": "recheck selesai: %s",
        "en": "recheck done: %s",
    },
    "recheck_failed_s": {
        "id": "recheck gagal: %s",
        "en": "recheck failed: %s",
    },
    "recheck_help": {
        "id": "cek ulang freshness + probe pasca version bump",
        "en": "re-check freshness + probes after a version bump",
    },
    "recheck_metadata_failed": {
        "id": "recheck gagal: metadata tidak bisa diambil: %s",
        "en": "recheck failed: metadata cannot be retrieved: %s",
    },
    "recheck_module_retest_not_yet_available": {
        "id": "recheck: modul retest belum tersedia.",
        "en": "recheck: module retest not yet available.",
    },
    "recheck_no_audit_yet": {
        "id": "recheck: belum ada audit untuk %s — jalankan audit penuh dulu: wp-audit %s",
        "en": "recheck: no audit yet for %s — run the full audit first: wp-audit %s",
    },
    "recheck_version_audit_last": {
        "id": "recheck %s: versi audit terakhir %s",
        "en": "recheck %s: version audit last %s",
    },
    "regex_extract_no_capture_group": {
        "id": "regex extract %r tidak punya grup tangkap — tulis satu grup, mis. nonce=([a-z0-9]+)",
        "en": "regex extract %r not has group capture — write one group, e.g. nonce=([a-z0-9]+)",
    },
    "regex_extract_not_valid": {
        "id": "regex extract tidak valid %r: %s",
        "en": "regex extract not valid %r: %s",
    },
    "regex_not_match_in_probe": {
        "id": "regex %r tidak cocok di %s probe %r — variabel tidak bisa diekstrak",
        "en": "regex %r not match in %s probe %r — variable cannot extracted",
    },
    "replay_module_not_available": {
        "id": "replay: modul replay belum tersedia (spec update #6).",
        "en": "replay: module replay not yet available (spec update #6).",
    },
    "resume_audit_already_done": {
        "id": "resume: audit %s sudah selesai (stage done) — jalankan audit baru bila ingin mengulang.",
        "en": "resume: audit %s already done (stage done) — run new audit if you want to repeat.",
    },
    "resume_continue_from_stage": {
        "id": "resume: melanjutkan audit %s dari stage %s.",
        "en": "resume: continue audit %s from stage %s.",
    },
    "resume_no_audit": {
        "id": "resume: tidak ada audit untuk %s di %s.",
        "en": "resume: no audit for %s in %s.",
    },
    "resume_no_checkpoint": {
        "id": "resume: tidak ada checkpoint di %s.",
        "en": "resume: no checkpoint in %s.",
    },
    "retest_module_retest_not_yet_available": {
        "id": "retest: modul retest belum tersedia.",
        "en": "retest: module retest not yet available.",
    },
    "role_out_of_scope_warning": {
        "id": "Role %s di luar scope — butuh role Admin/Author/Editor.",
        "en": "Role %s out of scope — need role Admin/Author/Editor.",
    },
    "run_audit_hint": {
        "id": "Jalankan: wp-audit <slug-plugin>",
        "en": "Run: wp-audit <slug-plugin>",
    },
    "run_help_hint": {
        "id": "Jalankan `wp-audit --help` untuk daftar perintah.",
        "en": "Run `wp-audit --help` for the list of commands.",
    },
    "running_script": {
        "id": "Menjalankan %s ...",
        "en": "Running %s ...",
    },
    "same_day_duplicate_possible": {
        "id": "Same-day duplicate check menemukan kemungkinan duplikat (%s) — keputusan diturunkan ke PARK. Jangan submit sebelum kecocokan ini dicek manual di Patchstack/WPScan/NVD.",
        "en": "Same-day duplicate check finds a possible duplicate (%s) — decision lowered to PARK. Do not submit before match this checked manual in Patchstack/WPScan/NVD.",
    },
    "same_version_rerun_probes": {
        "id": "Versi sama (%s). Menjalankan ulang probe audit lama...",
        "en": "Same version (%s). Re-running the old audit probes...",
    },
    "scope_note_standard_roles": {
        "id": "peran Unauthenticated/Subscriber/Customer",
        "en": "role Unauthenticated/Subscriber/Customer",
    },
    "seed_table_header": {
        "id": "| Slug | Installs | Patched | VDP | Lolos? | Alasan |",
        "en": "| Slug | Installs | Patched | VDP | Passed? | Reason |",
    },
    "selftest_module_not_available": {
        "id": "selftest: modul selftest belum tersedia.",
        "en": "selftest: module selftest not yet available.",
    },
    "settings_module_not_available": {
        "id": "settings: modul settings belum tersedia.",
        "en": "settings: module settings not yet available.",
    },
    "severity_help": {
        "id": "override fokus severity per-run, mis. 'medium+' (default: dari settings)",
        "en": "override focus severity per-run, e.g. 'medium+' (default: from settings)",
    },
    "shortlist_written_to_s": {
        "id": "Shortlist ditulis ke %s",
        "en": "Shortlist written to %s",
    },
    "slug_help": {
        "id": "slug plugin/tema wordpress.org, atau path ke file .zip lokal",
        "en": "slug plugin/themes wordpress.org, or a path to a local .zip file",
    },
    "stage3_done_tools_leads": {
        "id": "Stage 3 selesai: %d tools tersedia, %d leads (leads BUKAN findings — konfirmasi dulu dengan probe Stage 2).",
        "en": "Stage 3 done: %d tools available, %d leads (leads are NOT findings — confirm with Stage 2 probe).",
    },
    "stage3_module_stage3_not_yet_available": {
        "id": "stage3: modul stage3 belum tersedia.",
        "en": "stage3: module stage3 not yet available.",
    },
    "stage3_result_written": {
        "id": "Hasil ditulis ke %s/stage3.json",
        "en": "Result written to %s/stage3.json",
    },
    "static_only_help": {
        "id": "tanpa fase dinamis (tanpa lab)",
        "en": "without the dynamic phase (without a lab)",
    },
    "stats_module_stats_not_yet_available": {
        "id": "stats: modul stats belum tersedia.",
        "en": "stats: module stats not yet available.",
    },
    "status_latest_version_not_confirmed": {
        "id": "status versi terbaru tidak terkonfirmasi",
        "en": "status latest version not confirmed",
    },
    "submissions_module_not_available": {
        "id": "submissions: modul submissions belum tersedia.",
        "en": "submissions: module submissions not yet available.",
    },
    "submit_candidate_finding": {
        "id": "Ada temuan kandidat submit (strict gate lolos) — masih butuh persetujuan manual pengguna sebelum submit.",
        "en": "There is a submit-candidate finding (strict gate passed) — still need approval manual The user before submit.",
    },
    "telegram_module_not_available": {
        "id": "telegram: modul telegram belum tersedia.",
        "en": "telegram: module telegram not yet available.",
    },
    "tool_not_found_in_path": {
        "id": "%s tidak ditemukan di PATH",
        "en": "%s not found in PATH",
    },
    "tool_run_timeout": {
        "id": "timeout: %s tidak selesai dalam %d detik",
        "en": "timeout: %s did not finish in %d seconds",
    },
    "unknown": {
        "id": "tidak diketahui",
        "en": "unknown",
    },
    "unknown_duration_format": {
        "id": "format tidak dikenal: %r (contoh: 30m, 2h, 90s)",
        "en": "unknown format: %r (example: 30m, 2h, 90s)",
    },
    "update_done": {
        "id": "update: selesai (kode + data terbaru).",
        "en": "update: done (latest code + data).",
    },
    "update_git_pull_failed": {
        "id": "update: git pull gagal — selesaikan konflik manual dulu.",
        "en": "update: git pull failed — resolve conflict manual first.",
    },
    "update_not_a_git_clone": {
        "id": "update: repo ini bukan git clone (tidak ada .git).",
        "en": "update: this repo is not a git clone (no .git).",
    },
    "update_refresh_data_failed_s": {
        "id": "update: refresh data gagal: %s",
        "en": "update: refresh data failed: %s",
    },
    "updatedb_module_not_available": {
        "id": "updatedb: modul updatedb belum tersedia.",
        "en": "updatedb: module updatedb not yet available.",
    },
    "user_does_not_exist_login_failed": {
        "id": "user %r belum ada / login gagal dan admin jar belum diset — panggil set_admin_jar dulu agar user bisa dibuat",
        "en": "user %r does not exist yet / login failed and admin jar not set yet — call set_admin_jar first so that user can created",
    },
    "variable_failed": {
        "id": "variabel %r gagal: %s",
        "en": "variable %r failed: %s",
    },
    "variable_spec_not_dict": {
        "id": "spesifikasi variabel bukan dict",
        "en": "variable specification is not a dict",
    },
    "variable_without_pattern_extract": {
        "id": "variabel tanpa pola extract",
        "en": "variable without pattern extract",
    },
    "verdict_evaluation_failed_rationale": {
        "id": "Evaluasi verdict gagal (%s) — parkir sebagai static-only.",
        "en": "Verdict evaluation failed (%s) — park as static-only.",
    },
    "verdict_fail_attack_complexity_unknown_vector": {
        "id": "Attack Complexity tidak diketahui (vektor tidak disertakan) — tidak bisa lolos gate.",
        "en": "Attack Complexity unknown (vector not included) — cannot passed gate.",
    },
    "verdict_fail_chain_proven_dead": {
        "id": "Rantai terbukti mati di lab (dead).",
        "en": "Chain proven dead in lab (dead).",
    },
    "verdict_fail_cvss_below_threshold": {
        "id": "CVSS %.1f / AC %s — butuh >= %.1f dengan AC %s.",
        "en": "CVSS %.1f / AC %s — need >= %.1f with AC %s.",
    },
    "verdict_fail_cvss_vector_not_valid": {
        "id": "Vektor CVSS tidak valid: %s",
        "en": "CVSS vector not valid: %s",
    },
    "verdict_fail_duplicate_check_not_convincing": {
        "id": "Duplicate check tidak meyakinkan: %s",
        "en": "Duplicate check not convincing: %s",
    },
    "verdict_fail_duplicate_check_not_done": {
        "id": "Duplicate check belum selesai (checked=false).",
        "en": "Duplicate check not yet done (checked=false).",
    },
    "verdict_fail_duplicate_check_not_run": {
        "id": "Duplicate check belum dijalankan — wajib di hari yang sama dengan keputusan submit.",
        "en": "Duplicate check not yet run — required in day on the same day as the submit decision.",
    },
    "verdict_fail_dynamic_evidence_blocked_finding": {
        "id": "Bukti dinamis BLOCKED — temuan belum terbukti atau terbantahkan; parkir sebagai static-only.",
        "en": "Dynamic evidence BLOCKED — finding not yet proven or refuted; park as static-only.",
    },
    "verdict_fail_eligibility_failed": {
        "id": "Eligibility gagal: ",
        "en": "Eligibility failed: ",
    },
    "verdict_fail_impact_declared_not_substantive": {
        "id": "Dampak dinyatakan tidak substantif.",
        "en": "Impact declared not substantive.",
    },
    "verdict_fail_match_pattern_never_submit": {
        "id": "Cocok pola never-submit %s: %s (%s).",
        "en": "Match pattern never-submit %s: %s (%s).",
    },
    "verdict_fail_not_yet_confirmed": {
        "id": "Belum CONFIRMED di lab (status: %s) — static-only.",
        "en": "Not yet CONFIRMED in the lab (status: %s) — static-only.",
    },
    "verdict_fail_possible_duplicate": {
        "id": "Kemungkinan duplikat: %s",
        "en": "Possible duplicate: %s",
    },
    "verdict_fail_role_attacker_not_declared": {
        "id": "Role penyerang tidak dinyatakan pada temuan.",
        "en": "Role attacker not declared on finding.",
    },
    "verdict_fail_role_only_if_mvdp": {
        "id": "Role %s hanya dalam scope bila plugin mVDP — mVDP tidak terkonfirmasi.",
        "en": "Role %s is only in scope if the plugin is mVDP — mVDP not confirmed.",
    },
    "verdict_fail_role_out_of_scope": {
        "id": "Role %s di luar scope (butuh Admin/Author/Editor atau lebih tinggi).",
        "en": "Role %s out of scope (need Admin/Author/Editor or higher).",
    },
    "verdict_fail_score_cvss_not_yet": {
        "id": "Skor CVSS belum dihitung.",
        "en": "Score CVSS not yet counted.",
    },
    "verdict_fail_substantive_impact_not_yet": {
        "id": "Dampak substantif belum dinyatakan/dibuktikan — lihat isi substantive_impact pada bukti dinamis.",
        "en": "Substantive impact not yet declared/proven — the substantive_impact contents on the dynamic evidence.",
    },
    "verdict_fail_user_approval_missing": {
        "id": "Persetujuan manual pengguna untuk draf ini belum ada — wajib sebelum submit apa pun.",
        "en": "The user's manual approval for this draft is not yet present — required before submit whatever.",
    },
    "verdict_pass_cvss_above_threshold": {
        "id": "CVSS %.1f >= %.1f dengan AC %s.",
        "en": "CVSS %.1f >= %.1f with AC %s.",
    },
    "verdict_pass_duplicate_check_no_entry": {
        "id": "Duplicate check %s: tidak ada entri dengan class + version range yang sama.",
        "en": "Duplicate check %s: no entry with the same class + version range.",
    },
    "verdict_pass_evidence_shows_real_impact": {
        "id": "Bukti menunjukkan dampak nyata.",
        "en": "Evidence shows real impact.",
    },
    "verdict_pass_latest_version_installs": {
        "id": "Versi terbaru, %s installs, diupdate %s.%s",
        "en": "Latest version, %s installs, updated %s.%s",
    },
    "verdict_pass_latest_version_without_disclosure": {
        "id": "Versi terbaru, tanpa klaster disclosure 30 hari terakhir.",
        "en": "Latest version, without disclosure cluster last 30 days.",
    },
    "verdict_pass_no_never_submit_pattern": {
        "id": "Tidak cocok dengan pola never-submit.",
        "en": "Does not match a never-submit pattern.",
    },
    "verdict_pass_proven_in_lab_confirmed": {
        "id": "Terbukti di lab (CONFIRMED).",
        "en": "Proven in lab (CONFIRMED).",
    },
    "verdict_pass_role_in_scope_mvdp": {
        "id": "Role %s dalam scope karena plugin mVDP.",
        "en": "Role %s in scope because plugin mVDP.",
    },
    "verdict_pass_role_in_scope_standard": {
        "id": "Role %s dalam scope standar.",
        "en": "Role %s in scope standard.",
    },
    "verdict_pass_user_approved_submission": {
        "id": "Pengguna menyetujui submission ini.",
        "en": "The user approved this submission.",
    },
    "version_bump_run_full_audit": {
        "id": "Version bump: %s -> %s. Menjalankan audit penuh ke direktori baru.",
        "en": "Version bump: %s -> %s. Run audit full to directory new.",
    },
    "version_not_latest": {
        "id": "versi %s bukan terbaru (%s)",
        "en": "version %s is not the latest (%s)",
    },
    "warning_lab_url_r_is_not_localhost": {
        "id": "PERINGATAN: lab-url %r bukan localhost.",
        "en": "WARNING: lab-url %r is not localhost.",
    },
    "watch_module_watch_not_yet_available": {
        "id": "watch: modul watch belum tersedia.",
        "en": "watch: module watch not yet available.",
    },
    "watchlist_module_not_available": {
        "id": "watchlist: modul watchlist belum tersedia.",
        "en": "watchlist: module watchlist not yet available.",
    },
    "wordpress_not_running": {
        "id": "  wordpress : tidak jalan",
        "en": "  wordpress : not running",
    },
    "wordpress_status": {
        "id": "  wordpress : %s",
        "en": "  wordpress : %s",
    },
    "wpcore_module_wpcore_not_yet_available": {
        "id": "wpcore: modul wpcore belum tersedia.",
        "en": "wpcore: module wpcore not yet available.",
    },
    "0_save_exit": {
        "id": "  0. Simpan & keluar",
        "en": "  0. Save & exit",
    },
    "5_10_15_20_custom_free_form_number": {
        "id": "  5 / 10 / 15 / 20 / Kustom (angka bebas)",
        "en": "  5 / 10 / 15 / 20 / Custom (free-form number)",
    },
    "6_language_en_everything_english_id_verb": {
        "id": "  6. Bahasa [%s] (en = semua English; id = verbose log + menu + manual-test.md dalam Bahasa Indonesia)",
        "en": "  6. Language [%s] (en = everything English; id = verbose log + menu + manual-test.md in Indonesian)",
    },
    "7_rate_limit_on_throttling_active_forced": {
        "id": "  7. Rate limit [%s] (ON = throttling aktif; dipaksa ON dengan --allow-remote-lab)",
        "en": "  7. Rate limit [%s] (ON = throttling active; forced ON with --allow-remote-lab)",
    },
    "8_telegram_auto_delete_non_finding_secon": {
        "id": "  8. Auto-hapus Telegram (non-finding) [%d detik; 0 = tidak pernah]",
        "en": "  8. Telegram auto-delete (non-finding) [%d seconds; 0 = never]",
    },
    "action_lab": {
        "id": "aksi lab",
        "en": "action lab",
    },
    "add_a_record_list_records_update_one_rec": {
        "id": "tambah record, list record, update satu record, atau tampilkan ringkasan",
        "en": "add a record, list records, update one record, or show a summary",
    },
    "added_submission_to": {
        "id": "Submission #%d ditambahkan ke %s",
        "en": "Added submission #%d to %s",
    },
    "allow_probe_destructive_delete_overwrite": {
        "id": "izinkan probe destruktif (hapus/timpa) — lab-only; default: probe read-only saja (spec #11)",
        "en": "allow probe destructive (delete/overwrite) — lab-only; default: probe read-only just (spec #11)",
    },
    "audit_a_local_plugin_theme_zip_file_inst": {
        "id": "audit file zip plugin/tema lokal, bukan slug wordpress.org",
        "en": "audit a local plugin/theme zip file instead of a wordpress.org slug",
    },
    "audit_a_plugin_theme_zip_from_a_direct_d": {
        "id": "audit zip plugin/tema dari URL unduhan langsung (link share Google Drive dikonversi otomatis)",
        "en": "audit a plugin/theme zip from a direct download URL (Google Drive share links are converted automatically)",
    },
    "audit_preset": {
        "id": "  Preset audit: %s",
        "en": "  Audit preset: %s",
    },
    "audit_preset_quick_10_000_tactics_core_v": {
        "id": "preset audit: quick (10.000 taktik, vektor core), full (50.000 taktik, vektor default), deep (132.125 taktik, semua vektor); meng-override --tactics untuk budget",
        "en": "audit preset: quick (10,000 tactics, core vectors), full (50,000 tactics, default vectors), deep (181,731 tactics, all vectors); overrides --tactics for the budget",
    },
    "audit_preset_tactics_budget_vector_set": {
        "id": "Preset audit (budget taktik + set vektor):",
        "en": "Audit preset (tactics budget + vector set):",
    },
    "audited_version_add_named_plugin_version": {
        "id": "versi yang diaudit (add; dinamai --plugin-version karena --version mencetak versi tool)",
        "en": "audited version (add; named --plugin-version because --version prints the tool version)",
    },
    "audits_directory_default_audits_or_a_rou": {
        "id": "direktori audits (default: audits), atau nama round (dicari sebagai audits/<name>)",
        "en": "audits directory (default: audits), or a round name (looked up as audits/<name>)",
    },
    "auto_delete_seconds": {
        "id": "Auto-hapus -> %d detik",
        "en": "Auto-delete -> %d seconds",
    },
    "auto_delete_seconds_0_never": {
        "id": "Detik auto-hapus (0 = tidak pernah): ",
        "en": "Auto-delete seconds (0 = never): ",
    },
    "autopilot_module_autopilot_not_available": {
        "id": "autopilot: modul autopilot belum tersedia.",
        "en": "autopilot: module autopilot not available yet.",
    },
    "binder_done_bindings_screen_probes_confi": {
        "id": "Binder selesai: %s — %d binding, %d screen probe, %d terkonfirmasi dengan control pair, budget terpakai %d/%d.",
        "en": "Binder done: %s — %d bindings, %d screen probes, %d confirmed with control pair, budget used %d/%d.",
    },
    "binder_mass_tactics_bound_to_endpoints_b": {
        "id": "  Binder (mass tactics terikat ke endpoint): %d binding di %d target — %d screen probe direncanakan, %d ditunda, %d sink tak terikat, %d entry point dilewati",
        "en": "  Binder (mass tactics bound to endpoints): %d bindings across %d targets — %d screen probes planned, %d deferred, %d unbound sinks, %d skipped entry points",
    },
    "binder_screen_probes_done": {
        "id": "Binder screen: %d probe selesai%s.",
        "en": "Binder screen: %d probes done%s.",
    },
    "binder_skipped": {
        "id": "Binder dilewati: %s",
        "en": "Binder skipped: %s",
    },
    "binder_skipped_no_tactics_budget_left_af": {
        "id": "Binder dilewati: tidak ada budget taktik tersisa setelah probe library.",
        "en": "Binder skipped: no tactics budget left after the library probes.",
    },
    "binder_skipped_time_box_already_exceeded": {
        "id": "Binder dilewati: time-box sudah terlampaui.",
        "en": "Binder skipped: time-box already exceeded.",
    },
    "bisect_module_bisect_not_available_yet": {
        "id": "bisect: modul bisect belum tersedia.",
        "en": "bisect: module bisect not available yet.",
    },
    "bounty_module_bounty_not_available_yet": {
        "id": "bounty: modul bounty belum tersedia.",
        "en": "bounty: module bounty not available yet.",
    },
    "budget_tactics_mutation_engine_per_audit": {
        "id": "budget taktik mutation engine per audit (1..181731 atau 'max'; default dari settings, 50000)",
        "en": "budget tactics mutation engine per audit (1..181731 or 'max'; default from settings, 50000)",
    },
    "built_research_only_no_downloads_no_audi": {
        "id": "Dibangun: %s. Hanya riset — tanpa unduhan, tanpa audit, tanpa submission, tanpa kontak vendor.",
        "en": "Built: %s. Research only — no downloads, no audits, no submissions, no vendor contact.",
    },
    "cancelled_remote_lab_not_confirmed": {
        "id": "Dibatalkan: lab remote tidak dikonfirmasi.",
        "en": "Cancelled: remote lab not confirmed.",
    },
    "cancelled_slug_mismatch_not_confirmed_re": {
        "id": "Dibatalkan: slug mismatch tidak dikonfirmasi — menolak mengaudit kode yang foldernya %r tidak cocok dengan %s.",
        "en": "Cancelled: slug mismatch not confirmed — refusing to audit code whose folder %r does not match %s.",
    },
    "cannot_build_integrity_manifest": {
        "id": "tidak bisa membangun integrity manifest: %s",
        "en": "cannot build integrity manifest: %s",
    },
    "category_1_4": {
        "id": "Kategori [1-4]: ",
        "en": "Category [1-4]: ",
    },
    "changelog_module_changelog_mine_not_avai": {
        "id": "changelog: modul changelog_mine belum tersedia.",
        "en": "changelog: module changelog_mine not available yet.",
    },
    "checked_file_s": {
        "id": "  Diperiksa     : %d file",
        "en": "  Checked       : %d file(s)",
    },
    "checks_closed_confirmed_inconclusive": {
        "id": "  %s: %d check, %d closed, %d CONFIRMED, %d inconclusive",
        "en": "  %s: %d checks, %d closed, %d CONFIRMED, %d inconclusive",
    },
    "cli_self_test_checks_passed": {
        "id": "Self-test CLI: %s (%d/%d checks lolos)",
        "en": "CLI self-test: %s (%d/%d checks passed)",
    },
    "comma_separated_categories_to_run_networ": {
        "id": "kategori dipisah koma untuk dijalankan: network-admin,subsite-isolation,cross-subsite,tenant-isolation (default: semua)",
        "en": "comma-separated categories to run: network-admin,subsite-isolation,cross-subsite,tenant-isolation (default: all)",
    },
    "compare_module_compare_not_available": {
        "id": "compare: modul compare belum tersedia.",
        "en": "compare: module compare not available.",
    },
    "compat_pre_check_failed_to_run_requireme": {
        "id": "Pre-check compat gagal jalan (%s) — kebutuhan tidak terverifikasi; audit lanjut.",
        "en": "Compat pre-check failed to run (%s) — requirements were not verified; audit continues.",
    },
    "compat_pre_check_loaded_from_a_previous": {
        "id": "Pre-check compat dimuat dari run sebelumnya (%d item belum selesai).",
        "en": "Compat pre-check loaded from a previous run (%d unresolved item(s)).",
    },
    "compat_pre_check_runs_after_stage_1_targ": {
        "id": "  Pre-check compat: jalan setelah Stage 1 (kebutuhan target vs WordPress/PHP/plugin lab); dependensi yang hilang diinstal otomatis di lab, tidak pernah jadi alasan batal — yang tidak bisa diinstal dicatat di coverage statement. --skip-compat-check mematikannya.",
        "en": "  Compat pre-check: runs after Stage 1 (target requirements vs lab WordPress/PHP/plugins); missing dependencies are auto-installed in the lab, never a reason to abort — anything that cannot be installed is noted in the coverage statement. --skip-compat-check turns it off.",
    },
    "compat_retry_skipped": {
        "id": "Percobaan ulang compat dilewati: %s",
        "en": "Compat retry skipped: %s",
    },
    "config": {
        "id": "Config: %s",
        "en": "Config: %s",
    },
    "control_unavailable_verdict_not_checked": {
        "id": "control tidak tersedia (%s) — verdict tidak dicek terhadapnya",
        "en": "control unavailable (%s) — verdict not checked against it",
    },
    "cookie_jar_for_role_not_available_contro": {
        "id": "cookie jar untuk role %r tidak tersedia — control tidak bisa jalan",
        "en": "cookie jar for role %r not available — control cannot run",
    },
    "cookie_jar_for_role_not_available_differ": {
        "id": "cookie jar untuk role %r tidak tersedia — differential tidak bisa jalan",
        "en": "cookie jar for role %r not available — differential cannot run",
    },
    "core_integrity_check_failed_to_run_the_l": {
        "id": "Pemeriksaan integritas core gagal jalan (%s) — core lab TIDAK bisa diverifikasi; audit lanjut.",
        "en": "Core integrity check failed to run (%s) — the lab core could NOT be verified; audit continues.",
    },
    "could_not_download_a_plugin_theme_zip_fr": {
        "id": "tidak bisa mengunduh zip plugin/tema dari %s: %s",
        "en": "could not download a plugin/theme zip from %s: %s",
    },
    "credit_module_portfolio_not_available_ye": {
        "id": "credit: modul portfolio belum tersedia.",
        "en": "credit: module portfolio not available yet.",
    },
    "cve_corpus_snapshot_is_missing_chunk_s": {
        "id": "Snapshot CVE corpus kehilangan chunk: %s",
        "en": "CVE corpus snapshot is missing chunk(s): %s",
    },
    "cve_probes_module_cve_probe_not_availabl": {
        "id": "cve-probes: modul cve_probe belum tersedia.",
        "en": "cve-probes: module cve_probe not available yet.",
    },
    "cve_re_test_done": {
        "id": "CVE re-test selesai.",
        "en": "CVE re-test done.",
    },
    "cve_re_test_skipped": {
        "id": "CVE re-test dilewati: %s",
        "en": "CVE re-test skipped: %s",
    },
    "cve_records_cve_ids": {
        "id": "  Catatan CVE: %d (%d id CVE)",
        "en": "  CVE records: %d (%d CVE ids)",
    },
    "cve_to_probe_probe_s_added_from_historic": {
        "id": "CVE-to-probe: %d probe ditambahkan dari CVE historis.",
        "en": "CVE-to-probe: %d probe(s) added from historical CVEs.",
    },
    "cvss_must_be_a_number_0_0_10_0_not": {
        "id": "cvss harus angka 0.0-10.0, bukan %r.",
        "en": "cvss must be a number 0.0-10.0, not %r.",
    },
    "cvss_must_be_between_0_0_and_10_0_not": {
        "id": "cvss harus di antara 0.0 dan 10.0, bukan %s.",
        "en": "cvss must be between 0.0 and 10.0, not %s.",
    },
    "cvss_score_0_0_10_0_add_update": {
        "id": "skor CVSS 0.0-10.0 (add/update)",
        "en": "CVSS score 0.0-10.0 (add/update)",
    },
    "decided_accepted_rejected_duplicates_exc": {
        "id": "Diputuskan (accepted + rejected): %d (duplikat dikecualikan: %d)",
        "en": "Decided (accepted + rejected): %d (duplicates excluded: %d)",
    },
    "dedupe_already_audited_at_the_latest_ver": {
        "id": "Dedupe: %d sudah diaudit di versi terbaru — dilewati (lihat file shortlist); pakai --re-audit untuk menyertakannya.",
        "en": "Dedupe: %d already audited at the latest version — skipped (see the shortlist file); use --re-audit to include them anyway.",
    },
    "dedupe_candidate_s_included_with_unknown": {
        "id": "Dedupe: %d kandidat disertakan dengan versi terbaru yang tidak diketahui (fetch gagal) — verifikasi saat audit.",
        "en": "Dedupe: %d candidate(s) included with unknown latest version (fetch failed) — verify at audit time.",
    },
    "dedupe_re_audit_candidate_s_with_a_new_v": {
        "id": "Dedupe: %d kandidat re-audit dengan versi baru sejak audit terakhir.",
        "en": "Dedupe: %d re-audit candidate(s) with a new version since the last audit.",
    },
    "depgraph_module_depgraph_not_available_y": {
        "id": "depgraph: modul depgraph belum tersedia (v1.1).",
        "en": "depgraph: module depgraph not available yet (v1.1).",
    },
    "destructive_guard_probe_s_blocked_read_o": {
        "id": "Destructive guard: %d probe diblokir (default read-only; pakai --allow-destructive untuk menjalankannya di lab).",
        "en": "Destructive guard: %d probe(s) blocked (read-only default; use --allow-destructive to run them in the lab).",
    },
    "detected_from_the_zip_overrides_kind": {
        "id": "Terdeteksi %s %s dari zip (meng-override --kind %s).",
        "en": "Detected %s %s from the zip (overrides --kind %s).",
    },
    "diff_audit_module_audit_diff_not_availab": {
        "id": "diff-audit: modul audit_diff belum tersedia.",
        "en": "diff-audit: module audit_diff not available yet.",
    },
    "digest_module_digest_not_available_yet": {
        "id": "digest: modul digest belum tersedia.",
        "en": "digest: module digest not available yet.",
    },
    "directory_audit_default_audits_slug_ver": {
        "id": "direktori audit (default: audits/<slug>-<ver>)",
        "en": "directory audit (default: audits/<slug>-<ver>)",
    },
    "directory_with_nvd_wordpress_wpvuln_fetc": {
        "id": "direktori berisi file fetch nvd_wordpress/ + wpvuln/ untuk rebuild",
        "en": "directory with nvd_wordpress/ + wpvuln/ fetch files to rebuild from",
    },
    "dna_module_dna_not_available_yet": {
        "id": "dna: modul dna belum tersedia.",
        "en": "dna: module dna not available yet.",
    },
    "do_not_submit_until_every_field_above_is": {
        "id": "Jangan submit sampai semua field di atas terisi.",
        "en": "Do not submit until every field above is filled in.",
    },
    "doctor_update_manifest_failed": {
        "id": "doctor --update-manifest GAGAL: %s",
        "en": "doctor --update-manifest FAILED: %s",
    },
    "download_url_must_start_with_http_or_htt": {
        "id": "URL unduhan harus diawali http:// atau https://: %s",
        "en": "download URL must start with http:// or https://: %s",
    },
    "downloaded": {
        "id": "Terunduh %s %s (%s).",
        "en": "Downloaded %s %s (%s).",
    },
    "downloaded_file_from_is": {
        "id": "file unduhan dari %s adalah %s",
        "en": "downloaded file from %s is %s",
    },
    "downloaded_zip_cleaned_up_use_keep_zip_t": {
        "id": "Zip unduhan dibersihkan (pakai --keep-zip untuk menyimpan).",
        "en": "Downloaded zip cleaned up (use --keep-zip to retain).",
    },
    "downloading": {
        "id": "Mengunduh %s ... ",
        "en": "Downloading %s ... ",
    },
    "draft": {
        "id": "Draf: %s",
        "en": "Draft: %s",
    },
    "draft_check": {
        "id": "draft-check: %s",
        "en": "draft-check: %s",
    },
    "draft_incomplete_of_required_fields_miss": {
        "id": "Draf TIDAK LENGKAP — %d dari %d field wajib hilang/tidak lengkap:",
        "en": "Draft INCOMPLETE — %d of %d required fields missing/incomplete:",
    },
    "draft_ok_all_required_fields_present_and": {
        "id": "Draf OK: semua %d field wajib ada dan substantif.",
        "en": "Draft OK: all %d required fields present and substantive.",
    },
    "dry_run_cannot_plan_a_url_audit_without": {
        "id": "--dry-run tidak bisa merencanakan audit --url tanpa mengunduh file dulu — unduh dulu lalu pakai --zip, atau jalankan audit tanpa --dry-run",
        "en": "--dry-run cannot plan a --url audit without downloading the file first — download it and use --zip, or run the audit without --dry-run",
    },
    "effective_config_file_token_masked": {
        "id": "File config efektif (token disamarkan):",
        "en": "Effective config file (token masked):",
    },
    "empty_download_url_give_a_direct_zip_lin": {
        "id": "URL unduhan kosong — beri link .zip langsung atau link share Google Drive",
        "en": "empty download URL — give a direct .zip link or a Google Drive share link",
    },
    "empty_max_time": {
        "id": "--max-time kosong",
        "en": "empty --max-time",
    },
    "error": {
        "id": "Error: %s",
        "en": "Error: %s",
    },
    "exclusions_audited_reported_or_ruled_out": {
        "id": "## Pengecualian (sudah diaudit, dilaporkan, atau dikesampingkan)",
        "en": "## Exclusions (audited, reported, or ruled out)",
    },
    "exploits_template_library": {
        "id": "  Exploit (template library): %d",
        "en": "  Exploits (template library): %d",
    },
    "fail": {
        "id": "  GAGAL: %s",
        "en": "  FAIL: %s",
    },
    "fail_2": {
        "id": "GAGAL: %s",
        "en": "FAIL: %s",
    },
    "fetching_plugin_info_for": {
        "id": "Mengambil info plugin untuk %s ... ",
        "en": "Fetching plugin info for %s ... ",
    },
    "files": {
        "id": "  file: %s",
        "en": "  files: %s",
    },
    "finding_folder_holding_patchstack_draft": {
        "id": "folder finding berisi patchstack-draft.md (atau file draf itu sendiri)",
        "en": "finding folder holding patchstack-draft.md (or the draft file itself)",
    },
    "fixture_page_id_that_exists_only_on_the": {
        "id": "id page fixture yang hanya ada di situs utama (default: 1)",
        "en": "fixture page id that exists only on the main site (default: 1)",
    },
    "fixture_post_id_that_exists_only_on_the": {
        "id": "id post fixture yang hanya ada di situs utama (default: 1)",
        "en": "fixture post id that exists only on the main site (default: 1)",
    },
    "fixture_user_id_that_exists_only_on_the": {
        "id": "id user fixture yang hanya ada di situs utama (default: 1)",
        "en": "fixture user id that exists only on the main site (default: 1)",
    },
    "focus_drives_hunt_ranking_probe_order_an": {
        "id": "(Fokus menggerakkan ranking hunt, urutan probe, dan label in-focus vs parked. Bukan blok — finding tetap dicatat.)",
        "en": "(Focus drives hunt ranking, probe order, and in-focus vs parked labels. Not a block — findings are still recorded.)",
    },
    "free_text_notes_add_update": {
        "id": "catatan bebas (add/update)",
        "en": "free-text notes (add/update)",
    },
    "freshness_warning": {
        "id": "Peringatan freshness: %s",
        "en": "Freshness warning: %s",
    },
    "fuzz_module_fuzz_not_available_yet": {
        "id": "fuzz: modul fuzz belum tersedia.",
        "en": "fuzz: module fuzz not available yet.",
    },
    "give_either_a_slug_or_zip_url_not_both_g": {
        "id": "beri slug atau --zip/--url, bukan keduanya (dapat slug %r dengan %s)",
        "en": "give either a slug or --zip/--url, not both (got slug %r with %s)",
    },
    "google_drive_link_not_recognized_open_th": {
        "id": "Link Google Drive tidak dikenali — buka file di Drive dan salin link share (…/file/d/<ID>/view): %s",
        "en": "Google Drive link not recognized — open the file in Drive and copy the share link (…/file/d/<ID>/view): %s",
    },
    "guard_db_static_finding_s_skipped_known": {
        "id": "Guard DB: %d temuan statis dilewati (false-positive/guard yang dikenal).",
        "en": "Guard DB: %d static finding(s) skipped (known false-positive/guard).",
    },
    "guard_module_guarddb_not_available_yet": {
        "id": "guard: modul guarddb belum tersedia.",
        "en": "guard: module guarddb not available yet.",
    },
    "h1_ready_module_h1ready_not_available_ye": {
        "id": "h1-ready: modul h1ready belum tersedia.",
        "en": "h1-ready: module h1ready not available yet.",
    },
    "hotspot_score": {
        "id": "Hotspot: %s:%s (skor %s) — %s",
        "en": "Hotspot: %s:%s (score %s) — %s",
    },
    "hotspots_module_hotspots_not_available_y": {
        "id": "hotspots: modul hotspots belum tersedia.",
        "en": "hotspots: module hotspots not available yet.",
    },
    "html_export_skipped": {
        "id": "HTML export dilewati: %s",
        "en": "HTML export skipped: %s",
    },
    "html_report": {
        "id": "HTML report: %s",
        "en": "HTML report: %s",
    },
    "hunt_category_target_kind": {
        "id": "hunt: kategori %s (%s), %d target, kind=%s ...",
        "en": "hunt: category %s (%s), %d target, kind=%s ...",
    },
    "hunt_mark": {
        "id": "hunt mark: `%s` -> %s%s",
        "en": "hunt mark: `%s` -> %s%s",
    },
    "include_slugs_already_audited_at_the_lat": {
        "id": "sertakan slug yang sudah diaudit di versi terbaru (default: hunt dedupe melewatinya)",
        "en": "include slugs already audited at the latest version (default: hunt dedupe skips them)",
    },
    "integrity_manifest_has_an_unexpected_sha": {
        "id": "integrity manifest %s bentuknya tidak sesuai (versi %r) — generate ulang dengan: wp-audit doctor --update-manifest",
        "en": "integrity manifest %s has an unexpected shape (version %r) — regenerate it with: wp-audit doctor --update-manifest",
    },
    "integrity_manifest_is_not_valid_json": {
        "id": "integrity manifest %s bukan JSON valid: %s",
        "en": "integrity manifest %s is not valid JSON: %s",
    },
    "integrity_manifest_written": {
        "id": "integrity manifest ditulis: %s",
        "en": "integrity manifest written: %s",
    },
    "interactive_menu_needs_a_terminal_stdin": {
        "id": "Menu interaktif butuh terminal (stdin/stdout bukan tty). Pakai subcommand saja, mis. `wp-audit <slug>` atau `wp-audit --help`.",
        "en": "Interactive menu needs a terminal (stdin/stdout is not a tty). Use subcommands instead, e.g. `wp-audit <slug>` or `wp-audit --help`.",
    },
    "lab_not_touched_in_dry_run": {
        "id": "  Lab: %s (tidak disentuh di dry-run)",
        "en": "  Lab: %s (not touched in dry-run)",
    },
    "lab_profile": {
        "id": "Profil lab %s:",
        "en": "Lab profile %s:",
    },
    "lab_profile_to_pre_install_after_up_setu": {
        "id": "lab profile untuk di-pre-install setelah up/setup (%s); lihat wpaudit/lab_profiles.py",
        "en": "lab profile to pre-install after up/setup (%s); see wpaudit/lab_profiles.py",
    },
    "lab_up_profile_lab_admin_login_failed_pl": {
        "id": "lab up --profile: login admin lab gagal — instalasi plugin yang butuh jalur upload wp-admin tidak bisa jalan (instalasi wp-cli tetap bisa).",
        "en": "lab up --profile: lab admin login failed — plugin installs that need the wp-admin upload path cannot run (wp-cli installs still work).",
    },
    "lab_up_profile_profile_installed_ok": {
        "id": "lab up --profile: profile %s terinstal OK.",
        "en": "lab up --profile: profile %s installed OK.",
    },
    "lab_up_profile_profile_not_fully_install": {
        "id": "lab up --profile: profile %s TIDAK terinstal penuh — lihat baris GAGAL di atas.",
        "en": "lab up --profile: profile %s NOT fully installed — see the FAILED lines above.",
    },
    "lab_url_rejected_host_not_localhost_dyna": {
        "id": "lab-url ditolak: host %r bukan localhost. Audit dinamis hanya boleh ke lab lokal (%s). Bila ini memang lab remote kamu sendiri, jalankan lagi dengan --allow-remote-lab dan prompt konfirmasinya. Jangan pernah mengarahkan probe ke situs live.",
        "en": "lab-url rejected: host %r not localhost. Dynamic audits may only go to the local lab (%s). If this is really your own remote lab, run again with --allow-remote-lab and its confirmation prompt. Never point probes at a live site.",
    },
    "lab_version": {
        "id": "  Versi lab     : %s",
        "en": "  Lab version   : %s",
    },
    "lab_wordpress": {
        "id": "Lab WordPress: %s",
        "en": "Lab WordPress: %s",
    },
    "lab_wordpress_directory_default_wordpres": {
        "id": "direktori WordPress lab (default: ~/wordpress)",
        "en": "lab WordPress directory (default: ~/wordpress)",
    },
    "lab_wordpress_directory_for_the_pre_audi": {
        "id": "direktori WordPress lab untuk pemeriksaan integritas core pra-audit (default: ~/wordpress)",
        "en": "lab WordPress directory for the pre-audit core integrity check (default: ~/wordpress)",
    },
    "language": {
        "id": "Bahasa -> %s",
        "en": "Language -> %s",
    },
    "learn_module_learn_not_available": {
        "id": "learn: modul learn belum tersedia.",
        "en": "learn: module learn not available.",
    },
    "ledger_file_for_parked_entry_matching_de": {
        "id": "file ledger untuk pencocokan entri parkir (default: ~/workspace/patchstack/ledger.md bila ada)",
        "en": "ledger file for parked-entry matching (default: ~/workspace/patchstack/ledger.md when it exists)",
    },
    "local_zip_for_is_no_longer_available_mod": {
        "id": "zip lokal untuk %s sudah tidak tersedia (mode %s) — jalankan ulang audit dengan --zip/--url",
        "en": "local zip for %s is no longer available (mode %s) — re-run the audit with --zip/--url",
    },
    "locale_for_the_official_checksums_defaul": {
        "id": "locale untuk checksum resmi (default: en_US)",
        "en": "locale for the official checksums (default: en_US)",
    },
    "max_time": {
        "id": "--max-time: %s",
        "en": "--max-time: %s",
    },
    "max_time_seconds": {
        "id": "  Waktu maks: %d detik",
        "en": "  Max time: %d seconds",
    },
    "multisite_could_not_prepare_user": {
        "id": "multisite: tidak bisa menyiapkan user %s %s: %s",
        "en": "multisite: could not prepare %s user %s: %s",
    },
    "multisite_done_checks_closed_confirmed_i": {
        "id": "multisite selesai: %d check, %d closed, %d CONFIRMED, %d inconclusive.",
        "en": "multisite done: %d checks, %d closed, %d CONFIRMED, %d inconclusive.",
    },
    "multisite_dry_run_checks_planned_no_requ": {
        "id": "multisite dry-run: %d check direncanakan (tidak ada request dikirim):",
        "en": "multisite dry-run: %d checks planned (no request sent):",
    },
    "multisite_http": {
        "id": "multisite [%s] %s: %s (HTTP %s)",
        "en": "multisite [%s] %s: %s (HTTP %s)",
    },
    "multisite_lab_admin_login_failed": {
        "id": "multisite: login admin lab gagal: %s",
        "en": "multisite: lab admin login failed: %s",
    },
    "multisite_lab_admin_login_failed_check_w": {
        "id": "multisite: login admin lab gagal — cek WP_AUDIT_LAB_ADMIN_USER / WP_AUDIT_LAB_ADMIN_PASS atau password admin lab.",
        "en": "multisite: lab admin login failed — check WP_AUDIT_LAB_ADMIN_USER / WP_AUDIT_LAB_ADMIN_PASS or the lab admin password.",
    },
    "multisite_unknown_categor_valid": {
        "id": "multisite: unknown categor%s: %s (valid: %s)",
        "en": "multisite: unknown categor%s: %s (valid: %s)",
    },
    "newest_version": {
        "id": "  Versi terbaru : %s",
        "en": "  Newest version: %s",
    },
    "no_cooldown_rejection_rate_is_below_50": {
        "id": "Tidak ada cooldown: rejection rate di bawah 50%.",
        "en": "No cooldown: rejection rate is below 50%.",
    },
    "no_slug_given_back_to_menu": {
        "id": "Tidak ada slug — kembali ke menu.",
        "en": "No slug given — back to menu.",
    },
    "no_submissions_match_the_filter": {
        "id": "Tidak ada submission yang cocok dengan filter.",
        "en": "No submissions match the filter.",
    },
    "no_submissions_recorded_yet_the_tracker": {
        "id": "Belum ada submission tercatat. Tracker dikirim kosong — tambah record sendiri dengan `wp-audit submissions add --slug <slug> ...`. Record hanya hidup di %s.",
        "en": "No submissions recorded yet. The tracker ships empty — add your own records with `wp-audit submissions add --slug <slug> ...`. Records live only in %s.",
    },
    "no_target_give_a_slug_wp_audit_slug_a_pa": {
        "id": "tidak ada target — beri slug (wp-audit <slug>), path ke file .zip, --zip <path>, atau --url <url>",
        "en": "no target — give a slug (wp-audit <slug>), a path to a .zip file, --zip <path>, or --url <url>",
    },
    "not_a_number_0_unchanged": {
        "id": "Bukan angka >= 0 — tidak berubah.",
        "en": "Not a number >= 0 — unchanged.",
    },
    "not_a_valid_zip_file": {
        "id": "bukan file zip valid: %s",
        "en": "not a valid zip file: %s",
    },
    "not_a_wordpress_plugin_theme_zip_no_file": {
        "id": "bukan zip plugin/tema WordPress: %s — tidak ada file yang membawa header \"Plugin Name:\" dan tidak ada style.css yang membawa header \"Theme Name:\"",
        "en": "not a WordPress plugin/theme zip: %s — no file carries a \"Plugin Name:\" header and no style.css carries a \"Theme Name:\" header",
    },
    "note_binder_mass_probes_run_in_stage_2_w": {
        "id": "  CATATAN: binder mass probe jalan di Stage 2 dalam budget taktik (probe library dulu, lalu binder screen probe; screen hit dikonfirmasi dengan control pair sebelum dihitung sebagai finding).",
        "en": "  NOTE: binder mass probes run in Stage 2 within the tactics budget (library probes first, then binder screen probes; screen hits are confirmed with a control pair before they count as findings).",
    },
    "note_module_audit_sessions_not_available": {
        "id": "note: modul audit_sessions belum tersedia.",
        "en": "note: module audit_sessions not available yet.",
    },
    "note_shortlist_this_re_audit": {
        "id": "Catatan: %s (shortlist ini RE-AUDIT).",
        "en": "Note: %s (shortlist this RE-AUDIT).",
    },
    "nothing_executed_plan_only": {
        "id": "  (Tidak ada yang dieksekusi — hanya rencana.)",
        "en": "  (Nothing executed — plan only.)",
    },
    "nothing_new_to_audit_in_this_category_ev": {
        "id": "Tidak ada yang baru untuk diaudit di kategori ini — semua kandidat sudah diaudit di versi terbaru.",
        "en": "Nothing new to audit in this category — every candidate was already audited at the latest version.",
    },
    "notification_sent_via_for": {
        "id": "Notifikasi terkirim via %s untuk %s.",
        "en": "Notification sent via %s for %s.",
    },
    "notify_system_notification_command_not_a": {
        "id": "notify: perintah system-notification tidak tersedia — dilewati",
        "en": "notify: system-notification command not available — skipped",
    },
    "object_factory_skipped": {
        "id": "Object factory dilewati: %s",
        "en": "Object factory skipped: %s",
    },
    "output_directory_for_multisite_json_defa": {
        "id": "direktori output untuk multisite.json (default: audits/multisite-<slug>)",
        "en": "output directory for multisite.json (default: audits/multisite-<slug>)",
    },
    "pass": {
        "id": "LOLOS: %s — %s",
        "en": "PASS: %s — %s",
    },
    "patchstack_report_id_add_update": {
        "id": "ID laporan Patchstack (add/update)",
        "en": "Patchstack report ID (add/update)",
    },
    "paused_low_ram_disk_checkpoint_saved_fre": {
        "id": "Dijeda: RAM/disk rendah — checkpoint tersimpan. Kosongkan ruang (`wp-audit clean`) lalu `wp-audit resume %s`.",
        "en": "Paused: low RAM/disk — checkpoint saved. Free space (`wp-audit clean`) then `wp-audit resume %s`.",
    },
    "pdf_module_pdf_export_not_available_yet": {
        "id": "pdf: modul pdf_export belum tersedia (v1.1).",
        "en": "pdf: module pdf_export not available yet (v1.1).",
    },
    "plugin_install_in_lab": {
        "id": "Instalasi plugin di lab: %s",
        "en": "Plugin install in lab: %s",
    },
    "plugin_theme_slug_add_or_filter_for_list": {
        "id": "slug plugin/tema (add, atau filter untuk list)",
        "en": "plugin/theme slug (add, or filter for list)",
    },
    "plugin_theme_slug_under_audit_recorded_i": {
        "id": "slug plugin/tema yang diaudit (dicatat di report; opsional)",
        "en": "plugin/theme slug under audit (recorded in the report; optional)",
    },
    "plugin_type": {
        "id": "  Tipe plugin: %s",
        "en": "  Plugin type: %s",
    },
    "plugin_zip_has_no_usable_slug_no_top_lev": {
        "id": "zip plugin tidak punya slug yang bisa dipakai (tidak ada direktori top-level, tidak ada nama file utama): %s",
        "en": "plugin zip has no usable slug (no top-level directory, no main file name): %s",
    },
    "priority_vectors": {
        "id": "  Vektor prioritas: %s",
        "en": "  Priority vectors: %s",
    },
    "probes": {
        "id": "  probe: %d",
        "en": "  probes: %d",
    },
    "profile_failed": {
        "id": "  profile: %s ... GAGAL (%s)",
        "en": "  profile: %s ... FAILED (%s)",
    },
    "profile_ok": {
        "id": "  profile: %s ... OK",
        "en": "  profile: %s ... OK",
    },
    "profile_skipped": {
        "id": "  profile: %s ... dilewati (%s)",
        "en": "  profile: %s ... skipped (%s)",
    },
    "press_enter_to_return_to_menu": {
        "id": "Tekan Enter untuk kembali ke menu...",
        "en": "Press Enter to return to the menu...",
    },
    "ranked_list": {
        "id": "## Daftar ranking",
        "en": "## Ranked list",
    },
    "rate_limit": {
        "id": "Rate limit -> %s",
        "en": "Rate limit -> %s",
    },
    "reachable": {
        "id": "  Terjangkau    : %s",
        "en": "  Reachable     : %s",
    },
    "record_id_for_update": {
        "id": "id record untuk `update`",
        "en": "record id for `update`",
    },
    "regenerate_data_integrity_json_from_the": {
        "id": "generate ulang data/integrity.json dari snapshot saat ini lalu keluar (jalankan ini setelah update probe-library atau CVE-corpus)",
        "en": "regenerate data/integrity.json from the current snapshots and exit (run this after any probe-library or CVE-corpus update)",
    },
    "rejected_this_round": {
        "id": "## Ditolak ronde ini",
        "en": "## Rejected this round",
    },
    "rejection_rate_not_enough_decided_report": {
        "id": "Rejection rate: belum cukup laporan diputuskan (%d dari %d dibutuhkan untuk aturan cooldown).",
        "en": "Rejection rate: not enough decided reports yet (%d of %d needed for the cooldown rule).",
    },
    "rejection_rate_rejected_of_decided": {
        "id": "Rejection rate: %.1f%% (%d rejected dari %d diputuskan)",
        "en": "Rejection rate: %.1f%% (%d rejected of %d decided)",
    },
    "report_title_default_round_report_today": {
        "id": "judul laporan (default: 'Round report — <today>')",
        "en": "report title (default: 'Round report — <today>')",
    },
    "resource_guard_low_resources_pausing_che": {
        "id": "Resource guard: resource rendah (%s) — jeda, checkpoint tersimpan.",
        "en": "Resource guard: low resources (%s) — pausing, checkpoint saved.",
    },
    "result_written_to": {
        "id": "Hasil ditulis ke %s",
        "en": "Result written to %s",
    },
    "results_module_results_db_not_available": {
        "id": "results: modul results_db belum tersedia.",
        "en": "results: module results_db not available yet.",
    },
    "round_report_audits_directory_not_found": {
        "id": "round-report: direktori audits tidak ditemukan: %s (juga mencoba audits/%s)",
        "en": "round-report: audits directory not found: %s (also tried audits/%s)",
    },
    "round_report_cannot_write": {
        "id": "round-report: tidak bisa menulis %s: %s",
        "en": "round-report: cannot write %s: %s",
    },
    "round_report_module_round_report_not_ava": {
        "id": "round-report: modul round_report belum tersedia.",
        "en": "round-report: module round_report not available yet.",
    },
    "round_report_written_to": {
        "id": "Round report ditulis ke %s",
        "en": "Round report written to %s",
    },
    "rules_min_installs_gate": {
        "id": "Aturan: **minimum %d+ active installs** (setting hunt.min_installs kamu), strict gate: CVSS >= %.1f%s (atau Zero Day), lab saja, role Unauthenticated / Subscriber / Customer saja. Strict mode berlaku.",
        "en": "Rules: **%d+ active installs minimum** (your hunt.min_installs setting), strict gate: CVSS >= %.1f%s (or Zero Day), lab only, Unauthenticated / Subscriber / Customer roles only. Strict mode applies.",
    },
    "run_wp_audit_doctor_again_to_verify_the": {
        "id": "Jalankan `wp-audit doctor` lagi untuk memverifikasi manifest baru.",
        "en": "Run `wp-audit doctor` again to verify the new manifest.",
    },
    "runnable_probes_planned_library_cve_deri": {
        "id": "  Probe yang bisa dijalankan direncanakan (library): %d (+ %d turunan CVE)",
        "en": "  Runnable probes planned (library): %d (+ %d CVE-derived)",
    },
    "saved_to_focus_language_rate_limit_autod": {
        "id": "Tersimpan ke %s — fokus: %s; bahasa %s; rate limit %s; autodelete %ds",
        "en": "Saved to %s — focus: %s; language %s; rate limit %s; autodelete %ds",
    },
    "session_module_audit_sessions_not_availa": {
        "id": "session: modul audit_sessions belum tersedia.",
        "en": "session: module audit_sessions not available yet.",
    },
    "settings_focus": {
        "id": "settings: %s -> %s (fokus: %s)",
        "en": "settings: %s -> %s (focus: %s)",
    },
    "settings_language": {
        "id": "settings: language -> %s",
        "en": "settings: language -> %s",
    },
    "settings_rate_limit": {
        "id": "settings: rate_limit -> %s",
        "en": "settings: rate_limit -> %s",
    },
    "settings_reset_to_repo_defaults_language": {
        "id": "settings direset ke default repo: %s; bahasa %s; rate limit %s; autodelete %ds; budget taktik %d",
        "en": "settings reset to repo defaults: %s; language %s; rate limit %s; autodelete %ds; tactics budget %d",
    },
    "settings_set": {
        "id": "settings set: %s",
        "en": "settings set: %s",
    },
    "settings_set_autodelete_needs_seconds_0": {
        "id": "settings set: autodelete butuh detik >= 0 (0 = tidak pernah hapus).",
        "en": "settings set: autodelete needs seconds >= 0 (0 = never delete).",
    },
    "settings_set_language_must_be_en_or_id": {
        "id": "settings set: language harus en atau id.",
        "en": "settings set: language must be en or id.",
    },
    "settings_set_unknown_key_severity_or_rat": {
        "id": "settings set: key tidak dikenal: %s (severity: %s; atau rate_limit, language, autodelete)",
        "en": "settings set: unknown key: %s (severity: %s; or rate_limit, language, autodelete)",
    },
    "settings_set_value_must_be_on_off": {
        "id": "settings set: value harus on/off.",
        "en": "settings set: value must be on/off.",
    },
    "settings_tactics_budget": {
        "id": "settings: tactics_budget -> %d",
        "en": "settings: tactics_budget -> %d",
    },
    "settings_hunt_min_installs": {
        "id": "settings: hunt.min_installs -> %d",
        "en": "settings: hunt.min_installs -> %d",
    },
    "settings_set_min_installs_needs_number": {
        "id": "settings set: min_installs butuh angka >= 0 (0 = tanpa minimum).",
        "en": "settings set: min_installs needs a number >= 0 (0 = no minimum).",
    },
    "9_hunt_thresholds": {
        "id": "  9. Threshold hunt [min installs %d, max patched %d, "
              "quiet days %d]",
        "en": "  9. Hunt thresholds [min installs %d, max patched %d, "
              "quiet days %d]",
    },
    "10_gate_thresholds": {
        "id": " 10. Threshold gate [min CVSS %.1f, min AC %s]",
        "en": " 10. Gate thresholds [min CVSS %.1f, min AC %s]",
    },
    "hunt_min_installs_0_no_minimum_enter_ke": {
        "id": "Min installs (0 = tanpa minimum) [Enter tetap %d]: ",
        "en": "Min installs (0 = no minimum) [Enter keeps %d]: ",
    },
    "hunt_max_patched_cold_enter_keeps": {
        "id": "Max patched untuk COLD [Enter tetap %d]: ",
        "en": "Max patched for COLD [Enter keeps %d]: ",
    },
    "hunt_quiet_days_cold_enter_keeps": {
        "id": "Quiet days untuk COLD [Enter tetap %d]: ",
        "en": "Quiet days for COLD [Enter keeps %d]: ",
    },
    "hunt_thresholds": {
        "id": "Threshold hunt -> min installs %d, max patched %d, "
              "quiet days %d",
        "en": "Hunt thresholds -> min installs %d, max patched %d, "
              "quiet days %d",
    },
    "gate_min_cvss_patchstack_floor_2_0_enter": {
        "id": "Gate min CVSS (floor Patchstack 2.0) [Enter tetap %.1f]: ",
        "en": "Gate min CVSS (Patchstack floor 2.0) [Enter keeps %.1f]: ",
    },
    "gate_min_ac_l_h_any_enter_keeps": {
        "id": "Gate min AC (L / H / any) [Enter tetap %s]: ",
        "en": "Gate min AC (L / H / any) [Enter keeps %s]: ",
    },
    "gate_thresholds": {
        "id": "Threshold gate -> min CVSS %.1f, min AC %s",
        "en": "Gate thresholds -> min CVSS %.1f, min AC %s",
    },
    "gate_min_ac_must_be_l_h_any_unchanged": {
        "id": "Harus L, H atau any — tidak berubah.",
        "en": "Must be L, H or any — unchanged.",
    },
    "unknown_choice_type_1_10_or_0": {
        "id": "Pilihan tidak dikenal — ketik 1-10 atau 0.",
        "en": "Unknown choice — type 1-10 or 0.",
    },
    "settings_set_max_patched_needs_number": {
        "id": "settings set: max_patched butuh angka >= 0.",
        "en": "settings set: max_patched needs a number >= 0.",
    },
    "settings_hunt_max_patched": {
        "id": "settings: hunt.max_patched -> %d",
        "en": "settings: hunt.max_patched -> %d",
    },
    "settings_set_quiet_days_needs_number": {
        "id": "settings set: quiet_days butuh angka >= 0.",
        "en": "settings set: quiet_days needs a number >= 0.",
    },
    "settings_hunt_quiet_days": {
        "id": "settings: hunt.quiet_days -> %d",
        "en": "settings: hunt.quiet_days -> %d",
    },
    "settings_set_gate_min_cvss_needs_number": {
        "id": "settings set: gate.min_cvss butuh angka >= 0.",
        "en": "settings set: gate.min_cvss needs a number >= 0.",
    },
    "settings_gate_min_cvss": {
        "id": "settings: gate.min_cvss -> %.1f",
        "en": "settings: gate.min_cvss -> %.1f",
    },
    "settings_set_gate_min_ac_needs_l_h_any": {
        "id": "settings set: gate.min_ac harus L, H atau any.",
        "en": "settings set: gate.min_ac must be L, H or any.",
    },
    "settings_gate_min_ac": {
        "id": "settings: gate.min_ac -> %s",
        "en": "settings: gate.min_ac -> %s",
    },
    "settings_telegram_autodelete_seconds": {
        "id": "settings: telegram_autodelete_seconds -> %d",
        "en": "settings: telegram_autodelete_seconds -> %d",
    },
    "show_the_check_plan_without_sending_any": {
        "id": "tampilkan rencana check tanpa mengirim request apa pun",
        "en": "show the check plan without sending any request",
    },
    "skillgap_module_skillgap_not_available_y": {
        "id": "skillgap: modul skillgap belum tersedia (v1.1).",
        "en": "skillgap: module skillgap not available yet (v1.1).",
    },
    "skip_the_lab_compatibility_pre_check_req": {
        "id": "lewati pre-check kompatibilitas lab (kebutuhan vs lab, dengan auto-install dependensi yang hilang)",
        "en": "skip the lab compatibility pre-check (requirements vs lab, with auto-install of missing dependencies)",
    },
    "skip_the_pre_audit_wordpress_core_integr": {
        "id": "lewati pemeriksaan integritas core WordPress pra-audit (tidak disarankan)",
        "en": "skip the pre-audit WordPress core integrity check (not recommended)",
    },
    "skipped_by_hunt_dedupe": {
        "id": "## Dilewati hunt dedupe",
        "en": "## Skipped by hunt dedupe",
    },
    "skipped_by_hunt_dedupe_2": {
        "id": "## Dilewati hunt dedupe (%d)",
        "en": "## Skipped by hunt dedupe (%d)",
    },
    "slug_mismatch_check_skipped_continuing_w": {
        "id": "Pemeriksaan slug-mismatch dilewati (%s) — lanjut dengan unduhan normal.",
        "en": "Slug-mismatch check skipped (%s) — continuing with the normal download.",
    },
    "source": {
        "id": "  Sumber: %s",
        "en": "  Source: %s",
    },
    "stage_0_done_installs_patchstack_present": {
        "id": "Stage 0 selesai: %s %s, %s installs, Patchstack %s ada / %s patched, %d entri CVE, %d peringatan freshness.",
        "en": "Stage 0 done: %s %s, %s installs, Patchstack %s present / %s patched, %d CVE entries, %d freshness warnings.",
    },
    "stage_1_done_files_lines_static_findings": {
        "id": "Stage 1 selesai: %s file / %s baris, %d lead statis, tipe=%s, %d probe direncanakan.",
        "en": "Stage 1 done: %s files / %s lines, %d static leads, type=%s, %d probes planned.",
    },
    "stage_2_done_probes_closed_confirmed_inc": {
        "id": "Stage 2 selesai: %d probe — %d closed, %d CONFIRMED, %d inconclusive, %d dilewati.",
        "en": "Stage 2 done: %d probes — %d closed, %d CONFIRMED, %d inconclusive, %d skipped.",
    },
    "stage_2_done_resumed_probes_confirmed": {
        "id": "Stage 2 selesai (lanjutan): %s probe, %s terkonfirmasi.",
        "en": "Stage 2 done (resumed): %s probes, %s confirmed.",
    },
    "stage_2_skipped_admin_login_failed": {
        "id": "Stage 2 dilewati: login admin gagal.",
        "en": "Stage 2 skipped: admin login failed.",
    },
    "stage_2_skipped_lab_down": {
        "id": "Stage 2 dilewati: lab mati.",
        "en": "Stage 2 skipped: lab down.",
    },
    "stage_2_skipped_static_only": {
        "id": "Stage 2 dilewati: --static-only.",
        "en": "Stage 2 skipped: --static-only.",
    },
    "stage_3_done_tools_available_leads_leads": {
        "id": "Stage 3 selesai: %d tools tersedia, %d leads (leads BUKAN findings).",
        "en": "Stage 3 done: %d tools available, %d leads (leads are NOT findings).",
    },
    "stage_3_error": {
        "id": "Stage 3 error: %s",
        "en": "Stage 3 error: %s",
    },
    "stage_3_skipped_module_missing": {
        "id": "Stage 3 dilewati: modul hilang.",
        "en": "Stage 3 skipped: module missing.",
    },
    "stage_3_skipped_no_dynamic_phase": {
        "id": "Stage 3 dilewati: tidak ada fase dinamis.",
        "en": "Stage 3 skipped: no dynamic phase.",
    },
    "stage_3_skipped_static_only": {
        "id": "Stage 3 dilewati: --static-only.",
        "en": "Stage 3 skipped: --static-only.",
    },
    "stage_4_done_retest_finished": {
        "id": "Stage 4 selesai: retest selesai.",
        "en": "Stage 4 done: retest finished.",
    },
    "stage_4_error": {
        "id": "Stage 4 error: %s",
        "en": "Stage 4 error: %s",
    },
    "state_file_path_default_config_wp_audit": {
        "id": "path file state (default: ~/.config/wp-audit/submissions.json)",
        "en": "state file path (default: ~/.config/wp-audit/submissions.json)",
    },
    "static_findings_cached": {
        "id": "  Temuan statis (cache): %d",
        "en": "  Static findings (cached): %d",
    },
    "status_add_update_or_filter_for_list": {
        "id": "status (add/update, atau filter untuk list)",
        "en": "status (add/update, or filter for list)",
    },
    "status_behind": {
        "id": "  Status        : tertinggal (%s)",
        "en": "  Status        : behind (%s)",
    },
    "status_up_to_date": {
        "id": "  Status        : terbaru",
        "en": "  Status        : up to date",
    },
    "submission_date_yyyy_mm_dd_add_default_t": {
        "id": "tanggal submission YYYY-MM-DD (add; default: hari ini)",
        "en": "submission date YYYY-MM-DD (add; default: today)",
    },
    "submission_needs_a_plugin_slug_slug": {
        "id": "submission butuh slug plugin (--slug).",
        "en": "submission needs a plugin slug (--slug).",
    },
    "submissions_record": {
        "id": "Submission: %s (%d record%s)",
        "en": "Submissions: %s (%d record%s)",
    },
    "submissions_summary_record": {
        "id": "Ringkasan submission: %s (%d record%s)",
        "en": "Submissions summary: %s (%d record%s)",
    },
    "submissions_update_needs_a_record_id_wp": {
        "id": "submissions: update butuh id record: `wp-audit submissions update <id> --status <status>`.",
        "en": "submissions: update needs a record id: `wp-audit submissions update <id> --status <status>`.",
    },
    "suppress_per_check_progress_lines": {
        "id": "sembunyikan baris progres per-check",
        "en": "suppress per-check progress lines",
    },
    "sync_module_sync_not_available_yet_v1_1": {
        "id": "sync: modul sync belum tersedia (v1.1).",
        "en": "sync: module sync not available yet (v1.1).",
    },
    "system_notification_sent_for": {
        "id": "Notifikasi sistem terkirim untuk %s.",
        "en": "System notification sent for %s.",
    },
    "tactics_mutation_engine_budget": {
        "id": "  Taktik (mutation engine): %d (budget: %d)",
        "en": "  Tactics (mutation engine): %d (budget: %d)",
    },
    "tactics_number_range_or_max": {
        "id": "--tactics: %r (angka 1..181731 atau 'max')",
        "en": "--tactics: %r (number 1..181731 or 'max')",
    },
    "tactics_out_of_range_1": {
        "id": "--tactics: %d di luar range 1..%d",
        "en": "--tactics: %d out of range 1..%d",
    },
    "targets": {
        "id": "## Target (%d)",
        "en": "## Targets (%d)",
    },
    "theme_cold_quiet_target_with_history_pat": {
        "id": "**Tema: SEPI (quiet).** Target dengan riwayat Patchstack tipis (patched < %d), tanpa rilis security-fix dan tanpa klaster disclosure dalam %d hari terakhir. Verifikasi ulang saat audit — versi bergerak cepat.",
        "en": "**Theme: COLD (quiet).** Target with history Patchstack thin (patched < %d), without security-fix release and without disclosure cluster in the last %d days. Re-verify fresh at audit time — versions move fast.",
    },
    "theme_zip_has_no_usable_slug_no_top_leve": {
        "id": "zip tema tidak punya slug yang bisa dipakai (tidak ada direktori top-level, tidak ada nama file): %s",
        "en": "theme zip has no usable slug (no top-level directory, no file name): %s",
    },
    "threatmodel_module_threatmodel_not_avail": {
        "id": "threatmodel: modul threatmodel belum tersedia.",
        "en": "threatmodel: module threatmodel not available yet.",
    },
    "time_box_hit_max_time_audit_paused_at_st": {
        "id": "Time-box kena (--max-time): audit dijeda di stage %s — checkpoint tersimpan, lanjutkan dengan `wp-audit resume %s`.",
        "en": "Time-box hit (--max-time): audit paused at stage %s — checkpoint saved, resume with `wp-audit resume %s`.",
    },
    "todo_module_todo_not_available_yet_v1_1": {
        "id": "todo: modul todo belum tersedia (v1.1).",
        "en": "todo: module todo not available yet (v1.1).",
    },
    "toggle_number_0_to_finish": {
        "id": "Nomor toggle (0 untuk selesai): ",
        "en": "Toggle number (0 to finish): ",
    },
    "total_audit": {
        "id": "Total: %d audit.",
        "en": "Total: %d audit.",
    },
    "total_probe_runs_in_plan_one_run_per_tac": {
        "id": "  TOTAL run probe dalam rencana: %d (satu run per taktik; probe library termasuk)",
        "en": "  TOTAL probe runs in plan: %d (one run per tactic; library probes included)",
    },
    "type_target": {
        "id": "tipe target",
        "en": "type target",
    },
    "unknown_lab_profile_available": {
        "id": "lab profile tidak dikenal %r (tersedia: %s)",
        "en": "unknown lab profile %r (available: %s)",
    },
    "unknown_preset_quick_full_deep": {
        "id": "preset tidak dikenal: %s (quick/full/deep)",
        "en": "unknown preset: %s (quick/full/deep)",
    },
    "unknown_preset_using_full": {
        "id": "Preset tidak dikenal %r — memakai full.",
        "en": "Unknown preset %r — using full.",
    },
    "unknown_severity": {
        "id": "severity tidak dikenal: %s",
        "en": "unknown severity: %s",
    },
    "unknown_status_expected_one_of": {
        "id": "status tidak dikenal %r (yang diharapkan salah satu dari: %s).",
        "en": "unknown status %r (expected one of: %s).",
    },
    "updated_submission": {
        "id": "Submission #%d diperbarui",
        "en": "Updated submission #%d",
    },
    "url_of_the_local_multisite_lab_default": {
        "id": "URL lab multisite lokal (default: %(default)s)",
        "en": "URL of the local multisite lab (default: %(default)s)",
    },
    "url_of_the_second_subsite_default_lab_ur": {
        "id": "URL subsite kedua (default: <lab-url>/site2, instalasi subdirectory)",
        "en": "URL of the second subsite (default: <lab-url>/site2, subdirectory install)",
    },
    "use_only_one_of_zip_and_url_not_both": {
        "id": "pakai hanya salah satu dari --zip dan --url, bukan keduanya",
        "en": "use only one of --zip and --url, not both",
    },
    "use_wp_audit_settings_show_wp_audit_sett": {
        "id": "Pakai: wp-audit settings show | wp-audit settings reset | wp-audit settings set <key> <value>",
        "en": "Use: wp-audit settings show | wp-audit settings reset | wp-audit settings set <key> <value>",
    },
    "user_failed_prepared": {
        "id": "User %s (%s) gagal disiapkan: %s",
        "en": "User %s (%s) failed prepared: %s",
    },
    "username_slug_of_a_main_site_only_admin": {
        "id": "username slug admin yang hanya ada di situs utama (default: admin)",
        "en": "username slug of a main-site-only admin (default: admin)",
    },
    "variant_hunter_skipped": {
        "id": "Variant hunter dilewati: %s",
        "en": "Variant hunter skipped: %s",
    },
    "vault_module_vault_not_available_yet": {
        "id": "vault: modul vault belum tersedia.",
        "en": "vault: module vault not available yet.",
    },
    "verdict_done_findings_enter_folder_resul": {
        "id": "Verdict selesai: %s (%d findings, %d masuk folder hasil).",
        "en": "Verdict done: %s (%d findings, %d enter folder result).",
    },
    "vulnerability_class_e_g_bac_xss_sqli_add": {
        "id": "class kerentanan, mis. BAC, XSS, SQLi (add)",
        "en": "vulnerability class, e.g. BAC, XSS, SQLi (add)",
    },
    "warning": {
        "id": "  PERINGATAN: %s",
        "en": "  WARNING: %s",
    },
    "warning_multisite_check_s_confirmed_read": {
        "id": "PERINGATAN: %d check multisite CONFIRMED — baca multisite.json sebelum menganggapnya finding; konfirmasi dampak dan scope dulu.",
        "en": "WARNING: %d multisite check(s) CONFIRMED — read multisite.json before treating any of them as a finding; confirm impact and scope first.",
    },
    "warning_rejection_rate_is_50_r_more_with": {
        "id": "PERINGATAN: rejection rate 50% atau lebih dengan %d laporan diputuskan — Patchstack memberlakukan cooldown satu bulan.",
        "en": "WARNING: rejection rate is 50% or more with %d decided reports — Patchstack applies a one-month cooldown.",
    },
    "with_refresh_verify_report_the_shipped_c": {
        "id": "dengan --refresh: verifikasi/laporkan corpus bawaan, tanpa network",
        "en": "with --refresh: verify/report the shipped corpus, no network",
    },
    "wordpress_version_to_verify_against_defa": {
        "id": "versi WordPress untuk diverifikasi (default: dibaca dari lab)",
        "en": "WordPress version to verify against (default: read from the lab)",
    },
    "workflow_reminder_one_plugin_per_run": {
        "id": "## Pengingat workflow (satu-plugin-per-run)",
        "en": "## Workflow reminder (one-plugin-per-run)",
    },
    "wp_audit_doctor_cli_self_test_headless_n": {
        "id": "wp-audit doctor — self-test CLI (headless, tanpa lab, tanpa audit)",
        "en": "wp-audit doctor — CLI self-test (headless, no lab, no audit)",
    },
    "wp_audit_settings_interactive_mode_needs": {
        "id": "wp-audit settings: mode interaktif butuh terminal.",
        "en": "wp-audit settings: interactive mode needs a terminal.",
    },
    "wp_audit_settings_severity_focus": {
        "id": "wp-audit settings — fokus severity",
        "en": "wp-audit settings — severity focus",
    },
    "wp_audit_settings_severity_focus_repo_de": {
        "id": "wp-audit settings — fokus severity (default repo: SEMUA ON):",
        "en": "wp-audit settings — severity focus (repo default: ALL ON):",
    },
    "write_the_markdown_to_file_instead_of_pr": {
        "id": "tulis markdown ke FILE, bukan mencetaknya",
        "en": "write the markdown to FILE instead of printing it",
    },
    "zip_file_not_found": {
        "id": "file zip tidak ditemukan: %s",
        "en": "zip file not found: %s",
    },
    "zip_file_not_found_a_positional_argument": {
        "id": "file zip tidak ditemukan: %s (argumen posisi yang berakhiran .zip dibaca sebagai file lokal, bukan slug)",
        "en": "zip file not found: %s (a positional argument ending in .zip is read as a local file, not a slug)",
    },
    "zip_is_empty_no_files_inside": {
        "id": "zip kosong (tidak ada file di dalam): %s",
        "en": "zip is empty (no files inside): %s",
    },
    "unknown_severity_choose_from": {
        "id": "severity tidak dikenal: %s (pilih dari %s)",
        "en": "unknown severity: %s (choose from %s)",
    },
    "settings_rate_limit_legacy_no_rate_limit": {
        "id": "settings: rate_limit -> %s (diset via key lama no_rate_limit)",
        "en": "settings: rate_limit -> %s (set via the legacy no_rate_limit key)",
    },
    "suffix_without_control_pair": {
        "id": "; tanpa control pair",
        "en": "; without control pair",
    },
    "yes": {
        "id": "YA",
        "en": "YES",
    },
    "no": {
        "id": "TIDAK",
        "en": "NO",
    },
    "multisite_checks_file_not_found": {
        "id": "file checks multisite tidak ditemukan: %s",
        "en": "multisite checks file not found: %s",
    },
    "multisite_checks_file_has_no_checks": {
        "id": "file checks multisite %s tidak punya checks",
        "en": "multisite checks file %s has no checks",
    },
    "multisite_check_is_missing_field": {
        "id": "check multisite %s kehilangan field %r",
        "en": "multisite check %s is missing field %r",
    },
    "multisite_check_has_unknown_category": {
        "id": "check multisite %s kategorinya tidak dikenal %r",
        "en": "multisite check %s has unknown category %r",
    },
    "multisite_check_has_unknown_role": {
        "id": "check multisite %s role-nya tidak dikenal %r",
        "en": "multisite check %s has unknown role %r",
    },
    "duplicate_multisite_check_id": {
        "id": "id check multisite duplikat %r",
        "en": "duplicate multisite check id %r",
    },
    "pass_word": {
        "id": "LOLOS",
        "en": "PASS",
    },
    "fail_word": {
        "id": "GAGAL",
        "en": "FAIL",
    },
    # v1.2 workstream anchors — each workstream appends its keys after its
    # own anchor only, so parallel work does not collide in this file.
    # --- v1.2 auto-lab-profiles keys below ---
    "11_lab_auto_profiles": {
        "id": " 11. Profil lab otomatis [%s] (deteksi + terapkan profil "
              "yang dibutuhkan target sebelum probe dinamis)",
        "en": " 11. Lab auto profiles [%s] (detect + apply the profile a target "
              "needs before dynamic probes)",
    },
    "12_lab_allow_multisite_auto": {
        "id": " 12. Izinkan multisite otomatis [%s] (ON = kebutuhan multisite "
              "yang terdeteksi mengubah lab tanpa prompt; OFF = prompt "
              "bertanya dulu)",
        "en": " 12. Lab allow multisite auto [%s] (ON = a detected multisite "
              "need converts the lab with no prompt; OFF = prompt asks first)",
    },
    "lab_auto_profiles": {
        "id": "Profil lab otomatis -> %s",
        "en": "Lab auto profiles -> %s",
    },
    "lab_allow_multisite_auto": {
        "id": "Izinkan multisite otomatis -> %s",
        "en": "Lab allow multisite auto -> %s",
    },
    "settings_lab_auto_profiles": {
        "id": "settings: lab.auto_profiles -> %s",
        "en": "settings: lab.auto_profiles -> %s",
    },
    "settings_lab_allow_multisite_auto": {
        "id": "settings: lab.allow_multisite_auto -> %s",
        "en": "settings: lab.allow_multisite_auto -> %s",
    },
    "unknown_choice_type_1_12_or_0": {
        "id": "Pilihan tidak dikenal — ketik 1-12 atau 0.",
        "en": "Unknown choice — type 1-12 or 0.",
    },
    "multisite_convert_prompt": {
        "id": "Target ini butuh profil multisite: mengubah lab menjadi "
              "network bersifat semi-permanen (kembali butuh restore "
              "snapshot) dan mengubah penanganan role/user serta scope "
              "aktivasi. Snapshot diambil sebelum konversi.",
        "en": "This target needs the multisite profile: converting the "
              "lab into a network is semi-permanent (going back needs "
              "a snapshot restore) and changes role/user handling and "
              "activation scope. A snapshot is taken before converting.",
    },
    "convert_lab_to_multisite_y_n": {
        "id": "Ubah lab menjadi network multisite? [y/N]: ",
        "en": "Convert the lab to a multisite network? [y/N]: ",
    },
    "lab_profile_detected": {
        "id": "Profil lab terdeteksi: %s",
        "en": "Lab profile detected: %s",
    },
    "lab_profile_applied": {
        "id": "Profil lab diterapkan: %s",
        "en": "Lab profile applied: %s",
    },
    "lab_profile_skipped": {
        "id": "Profil lab dilewati: %s (%s)",
        "en": "Lab profile skipped: %s (%s)",
    },
    "lab_profile_failed": {
        "id": "Profil lab gagal: %s (%s)",
        "en": "Lab profile failed: %s (%s)",
    },
    "lab_profile_auto_off": {
        "id": "Profil lab otomatis OFF — deteksi dilewati; compat pre-check "
              "tetap berjalan.",
        "en": "Lab auto profiles OFF — detection skipped; compat pre-check "
              "still runs.",
    },
    "lab_profile_network_results": {
        "id": "Lab adalah network multisite — hasil dibaca sebagai hasil "
              "network, bukan single-site.",
        "en": "Lab is a multisite network — results are read as network "
              "results, not single-site results.",
    },
    "skip_auto_lab_profiles_help": {
        "id": "lewati profil lab otomatis (tanpa deteksi / penerapan "
              "otomatis profil lab yang dibutuhkan target; compat "
              "pre-check tetap berjalan)",
        "en": "skip auto lab profiles (no detection / auto-apply of the "
              "lab profile a target needs; the compat pre-check still runs)",
    },
    "allow_multisite_auto_help": {
        "id": "izinkan konversi multisite otomatis saat target butuh "
              "profil multisite (tanpa prompt; default: prompt bertanya "
              "dulu, sekali per konversi lab)",
        "en": "allow automatic multisite conversion when a target needs "
              "the multisite profile (no prompt; default: prompt asks "
              "first, once per lab conversion)",
    },
    # --- v1.2 web-gui keys below ---
    "gui_title": {
        "id": "wp-audit — GUI web lokal",
        "en": "wp-audit — local web GUI",
    },
    "gui_dashboard": {
        "id": "Dasbor",
        "en": "Dashboard",
    },
    "gui_audit_runner": {
        "id": "Jalankan audit",
        "en": "Audit runner",
    },
    "gui_results": {
        "id": "Hasil",
        "en": "Results",
    },
    "gui_ledger": {
        "id": "Ledger",
        "en": "Ledger",
    },
    "gui_hunt_queue": {
        "id": "Antrean hunt",
        "en": "Hunt queue",
    },
    "gui_lab": {
        "id": "Lab",
        "en": "Lab",
    },
    "gui_corpus": {
        "id": "Korpus",
        "en": "Corpus",
    },
    "gui_settings": {
        "id": "Pengaturan",
        "en": "Settings",
    },
    "gui_server_started": {
        "id": "GUI berjalan di %s (hanya localhost)",
        "en": "GUI running at %s (localhost only)",
    },
    "gui_host_refused": {
        "id": "host %r ditolak: GUI hanya mengikat localhost. Gunakan --allow-remote-host untuk menimpa (tidak aman di jaringan bersama).",
        "en": "host %r refused: the GUI binds localhost only. Pass --allow-remote-host to override (unsafe on shared networks).",
    },
    "gui_lab_url_rejected": {
        "id": "lab-url ditolak: audit GUI hanya boleh ke lab localhost.",
        "en": "lab-url rejected: GUI audits may only target the localhost lab.",
    },
    "gui_module_not_available": {
        "id": "gui: modul gui belum tersedia.",
        "en": "gui: module gui not yet available.",
    },
    "gui_no_finding_coverage": {
        "id": "Tidak ada temuan bukan berarti 100%% aman: hanya permukaan yang diuji pada audit ini yang tercakup; lihat laporan untuk cakupan lengkap.",
        "en": "No finding does not mean 100% safe: only the surface tested in this audit is covered; see the report for full coverage.",
    },
    # --- v1.2 vectors-watch keys below ---
    "watch_not_in_watchlist": {
        "id": "watch: %s tidak ada di watchlist — tambahkan dulu dengan `watch add %s`.",
        "en": "watch: %s is not in the watchlist — add it first with `watch add %s`.",
    },
    "watch_message_header": {
        "id": "wp-audit watch: %d target berubah",
        "en": "wp-audit watch: %d target(s) changed",
    },
    "watch_message_new_version": {
        "id": "- %s: versi baru %s (sebelumnya %s)",
        "en": "- %s: new version %s (was %s)",
    },
    "watch_message_new_disclosures": {
        "id": "- %s: %d disclosure baru",
        "en": "- %s: %d new disclosure(s)",
    },
    "watch_disclosure_line": {
        "id": "  - [%s] %s (%s)",
        "en": "  - [%s] %s (%s)",
    },
    "watch_message_more_disclosures": {
        "id": "  - ... dan %d lagi",
        "en": "  - ... and %d more",
    },
    "watch_message_footer": {
        "id": "Audit ulang target ini / periksa temuan yang diparkir.",
        "en": "Re-audit these targets / check parked findings.",
    },
    "watch_check_error": {
        "id": "watch: pemeriksaan %s gagal: %s",
        "en": "watch: %s check failed: %s",
    },
    "watch_check_new_version": {
        "id": "watch: %s ada versi baru: %s (sebelumnya %s)",
        "en": "watch: %s has a new version: %s (was %s)",
    },
    "watch_check_new_disclosures": {
        "id": "watch: %s ada %d disclosure baru",
        "en": "watch: %s has %d new disclosure(s)",
    },
    "watch_check_no_change": {
        "id": "watch: %s — tidak ada perubahan (v%s, diperiksa %s)",
        "en": "watch: %s — no change (v%s, checked %s)",
    },
    "watch_check_empty": {
        "id": "watch check: watchlist kosong — tidak ada yang diperiksa.",
        "en": "watch check: watchlist is empty — nothing to check.",
    },
    "watch_check_summary": {
        "id": "watch check: %d target, %d berubah, %d gagal",
        "en": "watch check: %d target(s), %d changed, %d failed",
    },
    "watch_notify_sent_telegram": {
        "id": "watch: notifikasi terkirim via Telegram.",
        "en": "watch: notification sent via Telegram.",
    },
    "watch_notify_sent_termux": {
        "id": "watch: Telegram tidak terkonfigurasi — notifikasi terkirim via system notification.",
        "en": "watch: Telegram not configured — notification sent via system notification.",
    },
    "watch_notify_not_sent": {
        "id": "watch: notifikasi tidak terkirim (Telegram tidak terkonfigurasi, tidak ada system notification).",
        "en": "watch: notification not sent (Telegram not configured, no system notification available).",
    },
    # --- v1.2 sync keys below ---
    "sync_file_not_found": {
        "id": "sync: file tidak ditemukan: %s",
        "en": "sync: file not found: %s",
    },
    "sync_status_file_based": {
        "id": "sync: hanya export/import berbasis file — tanpa server, tanpa jaringan.",
        "en": "sync: file-based export/import only — no server, no network.",
    },
    "sync_export_failed": {
        "id": "sync export gagal: %s",
        "en": "sync export failed: %s",
    },
    "sync_export_created": {
        "id": "sync export: dibuat %s (%d file).",
        "en": "sync export: created %s (%d files).",
    },
    "sync_export_secrets_excluded": {
        "id": "Rahasia dikecualikan dari export: %s (tidak pernah diekspor).",
        "en": "Secrets excluded from the export: %s (never exported).",
    },
    "sync_export_no_secrets": {
        "id": "Tidak ada rahasia di config — tidak ada yang dihapus.",
        "en": "No secrets found in the config — nothing stripped.",
    },
    "sync_usage_import_needs_file": {
        "id": "sync import: file bundle wajib diisi (wp-audit sync import <file>).",
        "en": "sync import: a bundle file is required (wp-audit sync import <file>).",
    },
    "sync_invalid_bundle": {
        "id": "sync import: bundle tidak valid: %s",
        "en": "sync import: invalid bundle: %s",
    },
    "sync_import_failed": {
        "id": "sync import gagal: %s",
        "en": "sync import failed: %s",
    },
    "sync_import_summary": {
        "id": "sync import: %d disalin, %d digabung, %d dipertahankan, %d tidak berubah, %d dilewati, %d konflik.",
        "en": "sync import: %d copied, %d merged, %d kept, %d unchanged, %d skipped, %d conflicts.",
    },
    "sync_import_conflicts_need_manual": {
        "id": "sync import: %d konflik perlu penyelesaian manual — salinan impor disimpan sebagai *.imported-*.",
        "en": "sync import: %d conflict(s) need manual resolution — imported copies are saved as *.imported-*.",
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
