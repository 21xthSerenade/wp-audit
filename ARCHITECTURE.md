# wp-audit — Arsitektur (kontrak antar modul)

Tool audit WordPress plugin/tema yang deterministik, tanpa AI.
Bahasa: **Python 3.8+ stdlib saja** (tanpa dependensi eksternal — jalan di
proot Ubuntu Python 3.14 maupun VM Python 3.12). Komentar kode simple
English (log verbose) + Bahasa Indonesia di bagian yang menjelaskan
taktik, supaya Arief bisa belajar dari kode. `lab/lab-up.sh` dan
`scripts/install-tools.sh` ditulis Bash.

> **Catatan:** dokumen ini diperbarui 2026-12-06 agar cocok dengan
> implementasi yang sebenarnya (bukan rencana awal). Bila ada yang
> berbeda antara dokumen ini dan kode, **kode yang benar** — perbarui
> dokumen ini saat mengubah tanda tangan fungsi.

## Perintah CLI

```
wp-audit                          # menu interaktif (default; gaya Cantarella)
wp-audit <slug>                   # audit plugin penuh 4 tahap
wp-audit theme <slug>             # audit tema (alur sama, sumber data tema)
wp-audit --static-only <slug>     # tanpa fase dinamis (tanpa lab)
wp-audit --dry-run <slug>         # rencana saja — tanpa fetch/download/lab
wp-audit --offline <slug>         # hanya data cache, tanpa jaringan
wp-audit --max-time 30m <slug>    # cap waktu; habis -> checkpoint + berhenti bersih
wp-audit --tactics 20000 <slug>   # budget taktik mutation engine (1..99999 / max)
wp-audit --allow-destructive <slug>  # izinkan probe delete/overwrite (lab-only)
wp-audit lab up|setup|status|check|doctor|snapshot|restore
wp-audit list | history <slug> | resume <slug> | recheck <slug>
wp-audit queue <slug...> | queue plan|run|resume
wp-audit diff <slug> <v1> <v2> | diff-audit <slug> <v1> <v2>
wp-audit cvss | bisect <slug> <finding> | cve-probes <slug>
wp-audit retest <slug> <report> | cve-retest <slug>
wp-audit replay <finding-folder>
wp-audit ledger [show <id>] | hunt [--category X --count N] | stats
wp-audit disclose <slug> <finding> | portfolio | credit add|list
wp-audit settings [show|reset|set ...] | init | update | completions <bash|zsh>
wp-audit clean | backup | watchlist add|list|remove|check
wp-audit guard learn|list | autopilot | digest | results [--show interesting|all]
wp-audit hotspots <slug> | vault list <slug> | h1-ready <finding> | bounty <program> <severity>
wp-audit doctor                   # CLI self-test (headless: render semua menu 80x24/120x40)
wp-audit notify test | telegram test | stage3 | selftest | config
wp-audit --version | --help
```

Opsi umum: `--out DIR` (default `audits/<slug>-<version>/` di cwd),
`--lab-url URL` (default `http://127.0.0.1:8080`, HARUS localhost —
selain itu ditolak kecuali `--allow-remote-lab` + konfirmasi YA),
`--severity medium+` (per-run override), `--lang en|id`, `--quiet`,
`--keep-zip`, `--no-color`, `--wpscan-token TOKEN` atau env `WPSCAN_TOKEN`.

## Empat tahap audit (urutan eksekusi inti)

1. **Stage 1 — Static:** fetch (wordpress.org + Patchstack + CVE) →
   download zip (retry + resume Range + validasi) → static audit →
   hotspot map → variant hunter → profiler + attack-vector matrix →
   hipotesis → probe plan (+ CVE-to-probe, guard-DB filter).
2. **Stage 2 — Dynamic:** lab login → ensure users/fixtures → install
   plugin → run probe plan (satu curl per probe, chaining DSL,
   control-pair, differential probing) → mass-probe (streaming,
   paralel 10, checkpoint tiap N) → probe recorder.
3. **Stage 3 — External tools:** wpscan (auto-skip bila tanpa token),
   nuclei WP templates, semgrep, ffuf, sqlmap (bila dicurigai) —
   output = **leads only**, bukan findings; tiap lead harus
   dikonfirmasi probe Stage 2 sebelum jadi finding.
4. **Stage 4 — Retest:** hanya bila ada finding — jalankan ulang probe
   finding untuk konfirmasi reproduksibilitas, lalu verdict akhir +
   draf Patchstack + notifikasi Telegram.

Tiap tahap mencatat waktu + hitungan; laporan akhir berisi ringkasan
per-stage + versi tool. Checkpoint ditulis setelah tiap tahap
(`checkpoint.json`); `wp-audit resume <slug>` melanjutkan dari
checkpoint terakhir.

## Alur & file antar-tahap (di dalam direktori audit)

```
audits/<slug>-<version>/
  fetch.json      # metadata wordpress.org + Patchstack + CVE (fetch.py)
  static.json     # temuan statis (static.py)
  hotspots.json   # hotspot map (hotspots.py)
  matrix.json     # tipe plugin + vektor prioritas (matrix.py)
  probe-plan.json # rencana probe + CVE-derived + blocked_destructive
  dynamic.json    # hasil probe (probes.py) + ringkasan
  stage3.json     # leads tool eksternal (stage3.py)
  verdict.json    # evaluasi strict gate per finding (verdict.py)
  audit.json      # ringkasan audit (report.py) — struktur NESTED:
                  #   plugin{slug,version,...}, verdict{decision,...}
  report.md       # laporan akhir (report.py)
  report.html     # export HTML self-contained (html_report.py)
  progress.log    # log verbose langkah demi langkah (simple English)
  checkpoint.json # state resume (checkpoint.py)
  vault/<id>/responses.json.gz   # bukti mentah per finding (vault.py)
  diff-audit.md   # bila perintah diff-audit dijalankan
audits/results-<slug>/            # dibuat HANYA bila >=1 finding ada,
  <severity>/<finding-id>/        #   setelah audit selesai. Tanpa folder
    poc.md  documentation.md  manual-test.md  technique.md
    patchstack-draft.md           #   ini = 0 finding (clean).
```

## Skema temuan (dipakai statis + dinamis + vonis)

```python
{
  "id": "S1",                  # S=statis, P=probe, H=hipotesis
  "kind": "missing-cap-check", # missing-cap-check, missing-nonce,
                               #   sink-echo, sink-unserialize, sink-sql,
                               #   sink-upload, rest-no-perm, ...
  "title": "...",              # judul singkat (English di laporan)
  "file": "includes/foo.php",  # path relatif dari root plugin
  "line": 123,
  "snippet": "...",            # kutipan kode (maks 5 baris)
  "role": "unauthenticated",   # unauthenticated | subscriber | customer |
                               #   contributor | author | editor | admin
  "nonce": "obtainable",       # obtainable | admin-only | none | n/a
  "hypothesis": "...",         # attack-vector-thinking: akar masalah
  "guard": "...",              # apa yang menghalangi (bila ada)
  "missing_condition": "...",  # kondisi apa yang membuatnya bisa dieksploitasi
  "status": "candidate",       # candidate | confirmed | dead | weak
  "confidence": "confirmed|probable|possible",  # dari kekuatan bukti
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "cvss_score": 9.8,
  "narrative": "...",          # rantai taktik -> probe -> exploit -> dampak
  "log_excerpt": "...",        # kutipan progress.log yang relevan
}
```

Keputusan verdict: `SUBMIT-CANDIDATE` | `PARK` (static-only / di bawah
gate) | `DISCLOSE-TO-VENDOR` (lab-CONFIRMED tapi di luar scope Patchstack)
| `SKIP`.

## Pemilik file (satu pemilik per file — jangan tulis file orang lain)

| Area | File |
|---|---|
| CLI / entry | `wp-audit` (entry), `wpaudit/cli.py`, `wpaudit/config.py`, `wpaudit/utils.py` |
| Fetch / freshness | `wpaudit/fetch.py` (`query_popular`, `fetch_plugin`, `fetch_theme`, `fetch_patchstack`, `fetch_cve_history`, `freshness_gate`) |
| Static / diff / varian | `wpaudit/static.py`, `wpaudit/diff.py`, `wpaudit/variants.py`, `data/patterns.json` |
| Matrix / profiler / enum | `data/attack_matrix.json` (74 vektor, 17 kategori), `data/plugin_profiles.json`, `wpaudit/profiler.py`, `wpaudit/matrix.py`, `wpaudit/enum.py`, `wpaudit/second_order.py`, `wpaudit/collaborator.py`, `data/canaries.json`, `data/probe_chains.json`, `data/probe-dsl.md` |
| Dynamic / lab | `lab/lab-up.sh`, `wpaudit/lab.py`, `wpaudit/probes.py`, `wpaudit/sessions.py`, `wpaudit/replay.py`, `wpaudit/chains.py`, `data/probe_library.json` (39 probe, semua punya `vector_id`) |
| Stage 3 | `wpaudit/stage3.py`, `wpaudit/wordlists.py`, `wpaudit/deps.py`, `data/semgrep-wp.yml`, `data/tools.json` (36 tool) |
| Verdict / report | `wpaudit/cvss.py`, `wpaudit/cvss_builder.py`, `wpaudit/verdict.py`, `wpaudit/report.py`, `wpaudit/html_report.py`, `data/strict_gate.json` |
| Generasi masif | `wpaudit/mutations.py`, `wpaudit/massprobe.py`, `wpaudit/exploits.py`, `wpaudit/timebox.py`, `wpaudit/resources.py`, `wpaudit/results_db.py`, `wpaudit/canaries.py`, `wpaudit/oob.py`, `wpaudit/narrative.py` |
| Hunt / queue / resume | `wpaudit/hunt.py`, `wpaudit/queue.py`, `wpaudit/checkpoint.py`, `wpaudit/watchlist.py`, `wpaudit/watch.py`, `wpaudit/updatedb.py` |
| Notifikasi | `wpaudit/telegram.py` (utama), `wpaudit/notify.py` (termux fallback) |
| Config / lab ops | `wpaudit/toolconfig.py`, `wpaudit/doctor.py`, `wpaudit/selftest.py`, `wpaudit/snapshot.py`, `wpaudit/wpcore.py`, `wpaudit/maintenance.py`, `wpaudit/init_wizard.py` |
| Settings / i18n | `wpaudit/settings.py`, `wpaudit/i18n.py` |
| Ledger / stats / portfolio | `wpaudit/ledger.py`, `wpaudit/stats.py`, `wpaudit/portfolio.py`, `wpaudit/disclosure.py`, `wpaudit/hackerone.py` |
| Spec #9 | `wpaudit/bisect.py`, `wpaudit/cve_probe.py`, `wpaudit/autopilot.py`, `wpaudit/digest.py`, `wpaudit/events.py`, `wpaudit/guarddb.py`, `wpaudit/depgraph.py` (stub v1.1) |
| Spec #11 | `wpaudit/hotspots.py`, `wpaudit/audit_diff.py`, `wpaudit/vault.py`, `wpaudit/timeline.py`, `wpaudit/h1ready.py`, `wpaudit/bounty.py`, `wpaudit/destructive.py`, `wpaudit/changelog_mine.py`, `wpaudit/dna.py`, `wpaudit/audit_sessions.py`, `wpaudit/todo.py`/`sync.py`/`skillgap.py`/`pdf_export.py` (stub v1.1) |
| Spec #12 (CLI) | `wpaudit/ui.py`, `wpaudit/menu.py`, `wpaudit/banner.py`, `wpaudit/doctor_cli.py` |
| Skills | `wpaudit/skills.py`, `data/skills/` (35 skill sebagai JSON) |
| Data | `data/attack_matrix.json`, `data/probe_library.json`, `data/patterns.json`, `data/plugin_profiles.json`, `data/scope_rules.json`, `data/strict_gate.json`, `data/tools.json`, `data/canaries.json`, `data/probe_chains.json`, `data/semgrep-wp.yml` |
| Skrip | `lab/lab-up.sh`, `scripts/install-tools.sh`, `scripts/install.sh`, `scripts/completions/wp-audit.bash|zsh` |

## Aturan bersama

- **Tanpa AI / tanpa API key wajib.** Semua pengetahuan = file data lokal + kode.
- **Lab-only untuk dinamis.** `probes.py`, `lab.py`, `stage3.py`
  menolak host apa pun selain `127.0.0.1`, `localhost`, `::1`
  (kecuali `--allow-remote-lab` + konfirmasi YA, dan itu memaksa
  throttling). Jangan pernah sentuh situs live.
- **Probe = satu curl per panggilan**, dieksekusi via `subprocess`
  (daftar argumen, BUKAN file script berisi banyak payload). Lihat
  `utils.run_curl()`.
- **Peran probe: Unauthenticated / Subscriber / Customer saja.**
  Jalur Contributor+ tidak pernah jadi finding submittable otomatis
  (dilabel OUT-OF-SCOPE kecuali mVDP terkonfirmasi). Lihat
  `wpaudit/scope.py` + `data/scope_rules.json`.
- **Scanner leads bukan findings.** Output Stage 3 harus dikonfirmasi
  probe Stage 2 sebelum jadi finding.
- **Data file: JSON** (stdlib `json` saja). Boleh pakai field
  `"_notes"` untuk komentar.
- **Komentar simple English** untuk log/penjelasan; Bahasa Indonesia
  di bagian yang menjelaskan taktik, supaya Arief bisa belajar dari kode.
- **Tanpa secret di repo.** Password dummy lab hanya di `config.py`
  dengan komentar jelas LAB-ONLY, dan tidak pernah dipakai ke host
  non-lokal. Token Telegram/WPScan hanya di config 0600 / env.
- Setiap modul harus bisa diimpor tanpa efek samping (guard
  `if __name__ == "__main__"`).
- **Semua handler `cmd_*` menerima argparse Namespace** (bukan daftar
  argv) — kecuali modul yang menyediakan parser-nya sendiri
  (`build_*_parser()`), yang tetap menerima Namespace dari parser itu.
  Handler di `cli.py` yang mem-parse argumen sendiri lalu memanggil
  `cmd_*` harus memakai nama atribut yang sama dengan yang dibaca
  modul itu via `getattr(args, ...)`.
- **Jangan pernah mengandalkan `/tmp`.** VM restart menghapus `/tmp`
  (pernah terjadi 2026-12-06 ~03:12 WIB); helper dicadangkan di
  `~/workspace/` dan checkpoint membuat audit resumable.

## Fungsi kunci yang harus ada (tanda tangan — yang benar di kode)

```python
# utils.py
def http_get(url, timeout=20, headers=None) -> tuple[int, str]  # (status, body); 0 bila gagal
def run_curl(args: list[str], timeout=30) -> tuple[int, str, str]  # (returncode, stdout, stderr)
def download_binary(url, dest, retries=5) -> str  # retry + resume Range + validasi zip
def sha256_file(path) -> str
def log_step(log_path, text, quiet=False)  # append "[HH:MM:SS] text" + print (kecuali quiet)
def color_text(text, *styles) -> str       # warna bila tty (NO_COLOR dihormati)
def check_disk_space(path, min_free_mb=200, hard_min_mb=50) -> tuple[bool, int, str|None]

# config.py
LAB_URL = "http://127.0.0.1:8080"
DUMMY_USERS = {...}   # username -> (role, password) LAB-ONLY
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

# fetch.py
def fetch_plugin(slug) -> dict        # wordpress.org API + download link + changelog
def fetch_theme(slug) -> dict
def fetch_patchstack(slug, kind="plugin") -> dict  # scrape DB, catat bila gagal
def fetch_cve_history(slug, token=None) -> list    # NVD (+WPScan bila token ada)
def freshness_gate(meta, ps) -> list[str]          # daftar peringatan (versi/changelog)
def query_popular(kind, page, per_page, browse="popular") -> list[dict]

# static.py
def download_and_extract(slug, url, sha256_expected, dest) -> str  # return root dir
def analyze(root_dir) -> dict   # {"files": n, "lines": n, "entry_points": [...], "sinks": [...], "findings": [...]}

# profiler.py / matrix.py — PERHATIAN: profile_plugin mengembalikan DICT, bukan str
def profile_plugin(meta, static_summary) -> dict   # {"type": "...", ...}
def priority_vectors(plugin_type) -> list[str]     # vector id terurut
def new_hypothesis(audit_dir, record) -> dict      # rekam hipotesis (root→guard→missing→varian)
def mark_dead(audit_dir, hyp_id) -> dict

# lab.py
def lab_status(lab_url) -> dict      # {"mariadb": bool, "php": bool, "wordpress": bool, "http": int}
def ensure_user(lab_url, username, role, password) -> dict  # reuse bila ada
def ensure_fixtures(lab_url) -> dict # post public/private/draft + page
def install_plugin(lab_url, zip_path) -> bool
def wp_login(lab_url, username, password) -> str  # cookie jar path

# probes.py
def load_library() -> dict
def build_plan(plugin_type, static_findings, matrix_data, focus=None) -> list[dict]
def run_plan(lab_url, plan, static_findings, audit_dir, cookies=None,
             context=None, mvdp_confirmed=False, lang="en") -> dict
def run_differential(lab_url, probe, cookies_by_role) -> dict
def render_manual_test(audit_dir, results, lang="en") -> str  # dari perintah yang benar-benar jalan

# cvss.py — PERHATIAN: Impact = 6.42*ISS (rumus resmi FIRST), bukan varian di brief awal
def score(vector: str) -> float       # CVSS 3.1 base score (Roundup 1 desimal)
def severity(score: float) -> str     # None/Low/Medium/High/Critical

# verdict.py
def evaluate(finding, meta, ps, cvss_score, cvss_vector=None,
             dynamic_evidence=None, duplicate_notes=None,
             duplicate_check_result=None) -> dict  # strict gate + confidence
def confidence_for(finding, dynamic_evidence=None, static_signals=1) -> str
def duplicate_check(slug, version) -> dict

# report.py
def render_report(audit_dir, data: dict) -> str   # tulis report.md + audit.json, return path
def render_finding_folders(audit_dir, findings, lang="en") -> str  # results-<slug>/, hanya bila ada finding
def render_patchstack_draft(finding, meta) -> str
def render_ledger_entry(finding, meta) -> str     # format ledger.md

# mutations.py / massprobe.py / exploits.py (spec #10 + #11)
def generate_tactics(bug_class, base_value=None, limit=None,
                     plugin_type="general", history=None)  # GENERATOR (streaming)
def count_tactics(bug_class) -> int   # exact; "all" = 132125 (rantai s.d. kedalaman 3)
def generate_stream(bug_classes, budget=None, plugin_type="general", history=None)  # GENERATOR
def estimate_counts(plugin_type, static_findings=None, cves=None, budget=None) -> dict
def run_mass_probes(plan, lab_url, cookies=None, context=None, audit_dir=None,
                    checkpoint_every=100, timeout=10, workers=10, ...) -> dict

# settings.py
DEFAULT_FOCUS = {"low": True, "medium": True, "high": True, "critical": True, "zero-day": True}
DEFAULT_TACTICS_BUDGET = 50000   # range 10000..99999 (TACTICS_BUDGET_MAX = 99999)
def load_focus(config=None) -> dict
def load_tactics_budget(config=None) -> int
def parse_tactics_flag(spec, default=None) -> int
def load_language(config=None) -> str   # "en" default; "id" hanya verbose+menu+manual-test
def load_no_rate_limit(config=None) -> bool
def load_autodelete_seconds(config=None) -> int  # default 60; 0 = jangan hapus
```

## Pengujian — larangan VM (aturan keras, spec #10)

**JANGAN PERNAH** menjalankan audit, probe, exploit, atau external
audit tool di VM. Verifikasi VM hanya: `bash -n`,
`python3 -m py_compile`, unit test fungsi murni dengan dummy data,
inspeksi output `--help` / `--version` / `--dry-run` (plan only),
parsing config. End-to-end testing terjadi di HP Arief, oleh Arief.
Pengujian pipeline VM yang tercatat di BUILD-REPORT.md sebelum
larangan ini terjadi sebelum larangan — dan sudah dihentikan.

## Referensi yang wajib dibaca tiap pemilik (sebelum menulis kode)

- Semua: `~/workspace/custom-skills/patchstack-bug-bounty/SKILL.md`
- fetch/cli: `references/strict-mode.md`, `references/patchstack-scope-2026.md`
- static: `references/audit-checklists.md`, `references/lessons-learned.md`
- matrix: `~/workspace/custom-skills/attack-vector-thinking/SKILL.md`
  (543 baris) + bagian "Matriks attack vector" di SKILL.md patchstack
- dynamic/lab: `references/lessons-learned.md`, `~/workspace/patchstack/*/lab/poc-manual-*.md`
  (contoh pola login cookie + single curl)
- verdict/report: `references/strict-mode.md`, `references/report-templates.md`,
  `~/workspace/patchstack/ledger.md`,
  `~/workspace/patchstack/google-site-kit/audit-report-1.193.0.md`,
  `~/workspace/patchstack/redirection/audit-report-5.10.1.md`,
  `~/workspace/patchstack/duplicate-post/audit-report-4.7.md`
- CLI (spec #12): `/tmp/cantarella-framework/packages/cli/src/menu.ts`,
  `ui.ts`, `uicache.ts`, `banner.ts`, `doctor.ts` (repo publik
  21xthSerenade/cantarella-framework — pola menu interaktif).
