# wp-audit — Architecture (inter-module contract)

A deterministic WordPress plugin/theme audit tool, without AI.
Language: **Python 3.8+ stdlib only** (no external dependencies — runs on
any Linux with Python 3.8+, tested with Python 3.12 and 3.14). Code comments are in English, including in sections that explain
tactics, so you can learn from the code. `lab/lab-up.sh` and
`scripts/install-tools.sh` are written in Bash.

> **Note:** this document was updated 2026-12-06 to match the
> actual implementation (not the original plan). If anything
> differs between this document and the code, **the code is correct**
> — update this document when changing a function signature.

## CLI Commands

```
wp-audit                          # interactive menu (default; Cantarella style)
wp-audit <slug>                   # full 4-stage plugin audit
wp-audit theme <slug>             # audit theme (same flow, theme data sources)
wp-audit --static-only <slug>     # without the dynamic phase (no lab)
wp-audit --dry-run <slug>         # plan only — no fetch/download/lab
wp-audit --offline <slug>         # cached data only, no network
wp-audit --max-time 30m <slug>    # time cap; on expiry -> checkpoint + clean stop
wp-audit --tactics 20000 <slug>   # mutation-engine tactic budget (1..181731 / max)
wp-audit --allow-destructive <slug>  # allow delete/overwrite probes (lab-only)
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
wp-audit doctor                   # CLI self-test (headless: renders all menus at 80x24/120x40)
wp-audit notify test | telegram test | stage3 | selftest | config
wp-audit --version | --help
```

Common options: `--out DIR` (default `audits/<slug>-<version>/` in cwd),
`--lab-url URL` (default `http://127.0.0.1:8080`, MUST be localhost —
anything else is rejected unless `--allow-remote-lab` + YES confirmation),
`--severity medium+` (per-run override), `--lang en|id`, `--quiet`,
`--keep-zip`, `--no-color`, `--wpscan-token TOKEN` or env `WPSCAN_TOKEN`.

## Four audit stages (core execution order)

1. **Stage 1 — Static:** fetch (wordpress.org + Patchstack + CVE) →
   download zip (retry + resume Range + validation) → static audit →
   hotspot map → variant hunter → profiler + attack-vector matrix →
   hypothesis → probe plan (+ CVE-to-probe, guard-DB filter).
2. **Stage 2 — Dynamic:** lab login → ensure users/fixtures → install
   plugin → run probe plan (one curl per probe, chaining DSL,
   control-pair, differential probing) → mass-probe (streaming,
   parallel 10, checkpoint every N) → probe recorder.
3. **Stage 3 — External tools:** wpscan (auto-skip if no token),
   nuclei WP templates, semgrep, ffuf, sqlmap (if suspected) —
   output = **leads only**, not findings; each lead must
   be confirmed by a Stage 2 probe before becoming a finding.
4. **Stage 4 — Retest:** only if there is a finding — re-run the
   finding's probes to confirm reproducibility, then final verdict +
   Patchstack draft + Telegram notification.

Each stage records time + counts; the final report contains a
per-stage summary + tool versions. A checkpoint is written after each
stage (`checkpoint.json`); `wp-audit resume <slug>` continues from the
last checkpoint.

## Inter-stage flow & files (inside the audit directory)

```
audits/<slug>-<version>/
  fetch.json      # metadata wordpress.org + Patchstack + CVE (fetch.py)
  static.json     # static findings (static.py)
  hotspots.json   # hotspot map (hotspots.py)
  matrix.json     # plugin type + priority vectors (matrix.py)
  probe-plan.json # probe plan + CVE-derived + blocked_destructive
  dynamic.json    # probe results (probes.py) + summary
  stage3.json     # external-tool leads (stage3.py)
  verdict.json    # strict-gate evaluation per finding (verdict.py)
  audit.json      # audit summary (report.py) — NESTED structure:
                  #   plugin{slug,version,...}, verdict{decision,...}
  report.md       # final report (report.py)
  report.html     # self-contained HTML export (html_report.py)
  progress.log    # step-by-step verbose log (simple English)
  checkpoint.json # resume state (checkpoint.py)
  vault/<id>/responses.json.gz   # raw evidence per finding (vault.py)
  diff-audit.md   # when the diff-audit command is run
audits/results-<slug>/            # created ONLY when >=1 finding exists,
  <severity>/<finding-id>/        #   after the audit finishes. No folder
    poc.md  documentation.md  manual-test.md  technique.md
    patchstack-draft.md           #   this = 0 findings (clean).
```

## Finding schema (used by static + dynamic + verdict)

```python
{
  "id": "S1",                  # S=static, P=probe, H=hypothesis
  "kind": "missing-cap-check", # missing-cap-check, missing-nonce,
                               #   sink-echo, sink-unserialize, sink-sql,
                               #   sink-upload, rest-no-perm, ...
  "title": "...",              # short title (English in the report)
  "file": "includes/foo.php",  # path relative to the plugin root
  "line": 123,
  "snippet": "...",            # code excerpt (max 5 lines)
  "role": "unauthenticated",   # unauthenticated | subscriber | customer |
                               #   contributor | author | editor | admin
  "nonce": "obtainable",       # obtainable | admin-only | none | n/a
  "hypothesis": "...",         # attack-vector-thinking: root cause
  "guard": "...",              # what blocks it (if any)
  "missing_condition": "...",  # what condition would make it exploitable
  "status": "candidate",       # candidate | confirmed | dead | weak
  "confidence": "confirmed|probable|possible",  # from the strength of the evidence
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "cvss_score": 9.8,
  "narrative": "...",          # tactic -> probe -> exploit -> impact chain
  "log_excerpt": "...",        # relevant progress.log excerpt
}
```

Verdict decisions: `SUBMIT-CANDIDATE` | `PARK` (static-only / below
the gate) | `DISCLOSE-TO-VENDOR` (lab-CONFIRMED but outside Patchstack scope)
| `SKIP`.

## File owners (one owner per file — do not write someone else's file)

| Area | File |
|---|---|
| CLI / entry | `wp-audit` (entry), `wpaudit/cli.py`, `wpaudit/config.py`, `wpaudit/utils.py` |
| Fetch / freshness | `wpaudit/fetch.py` (`query_popular`, `fetch_plugin`, `fetch_theme`, `fetch_patchstack`, `fetch_cve_history`, `freshness_gate`) |
| Static / diff / variants | `wpaudit/static.py`, `wpaudit/diff.py`, `wpaudit/variants.py`, `data/patterns.json` |
| Matrix / profiler / enum | `data/attack_matrix.json` (77 vectors, 17 categories), `data/plugin_profiles.json`, `wpaudit/profiler.py`, `wpaudit/matrix.py`, `wpaudit/enum.py`, `wpaudit/second_order.py`, `wpaudit/collaborator.py`, `data/canaries.json`, `data/probe_chains.json`, `data/probe-dsl.md` |
| Dynamic / lab | `lab/lab-up.sh`, `wpaudit/lab.py`, `wpaudit/probes.py`, `wpaudit/sessions.py`, `wpaudit/replay.py`, `wpaudit/chains.py`, `data/probe_library.json` (39 probes, all have `vector_id`) |
| Stage 3 | `wpaudit/stage3.py`, `wpaudit/wordlists.py`, `wpaudit/deps.py`, `data/semgrep-wp.yml`, `data/tools.json` (36 tools) |
| Verdict / report | `wpaudit/cvss.py`, `wpaudit/cvss_builder.py`, `wpaudit/verdict.py`, `wpaudit/report.py`, `wpaudit/html_report.py`, `data/strict_gate.json` |
| Massive generation | `wpaudit/mutations.py`, `wpaudit/massprobe.py`, `wpaudit/exploits.py`, `wpaudit/timebox.py`, `wpaudit/resources.py`, `wpaudit/results_db.py`, `wpaudit/canaries.py`, `wpaudit/oob.py`, `wpaudit/narrative.py` |
| Hunt / queue / resume | `wpaudit/hunt.py`, `wpaudit/queue.py`, `wpaudit/checkpoint.py`, `wpaudit/watchlist.py`, `wpaudit/watch.py`, `wpaudit/updatedb.py` |
| Notifications | `wpaudit/telegram.py` (primary), `wpaudit/notify.py` (system-notification fallback) |
| Config / lab ops | `wpaudit/toolconfig.py`, `wpaudit/doctor.py`, `wpaudit/selftest.py`, `wpaudit/snapshot.py`, `wpaudit/wpcore.py`, `wpaudit/maintenance.py`, `wpaudit/init_wizard.py` |
| Settings / i18n | `wpaudit/settings.py`, `wpaudit/i18n.py` |
| Ledger / stats / portfolio | `wpaudit/ledger.py`, `wpaudit/stats.py`, `wpaudit/portfolio.py`, `wpaudit/disclosure.py`, `wpaudit/hackerone.py` |
| Spec #9 | `wpaudit/bisect.py`, `wpaudit/cve_probe.py`, `wpaudit/autopilot.py`, `wpaudit/digest.py`, `wpaudit/events.py`, `wpaudit/guarddb.py`, `wpaudit/depgraph.py` (real in v1.1) |
| Spec #11 | `wpaudit/hotspots.py`, `wpaudit/audit_diff.py`, `wpaudit/vault.py`, `wpaudit/timeline.py`, `wpaudit/h1ready.py`, `wpaudit/bounty.py`, `wpaudit/destructive.py`, `wpaudit/changelog_mine.py`, `wpaudit/dna.py`, `wpaudit/audit_sessions.py`, `wpaudit/todo.py`/`skillgap.py`/`pdf_export.py` (real in v1.1), `wpaudit/sync.py` (honest stub — needs a server) |
| Spec #12 (CLI) | `wpaudit/ui.py`, `wpaudit/menu.py`, `wpaudit/banner.py`, `wpaudit/doctor_cli.py` |
| Skills | `wpaudit/skills.py`, `data/skills/` (35 skills as JSON) |
| Data | `data/attack_matrix.json`, `data/probe_library.json`, `data/patterns.json`, `data/plugin_profiles.json`, `data/scope_rules.json`, `data/strict_gate.json`, `data/tools.json`, `data/canaries.json`, `data/probe_chains.json`, `data/semgrep-wp.yml` |
| Scripts | `lab/lab-up.sh`, `scripts/install-tools.sh`, `scripts/install.sh`, `scripts/completions/wp-audit.bash|zsh` |

## Shared rules

- **No AI / no mandatory API key.** All knowledge = local data files + code.
- **Lab-only for dynamic work.** `probes.py`, `lab.py`, `stage3.py`
  reject any host other than `127.0.0.1`, `localhost`, `::1`
  (except `--allow-remote-lab` + YES confirmation, and that forces
  throttling). Never touch live sites.
- **Probe = one curl per call**, executed via `subprocess`
  (argument list, NOT a script file containing many payloads). See
  `utils.run_curl()`.
- **Probe roles: Unauthenticated / Subscriber / Customer only.**
  Contributor+ paths never become automatically submittable findings
  (labeled OUT-OF-SCOPE unless an mVDP is confirmed). See
  `wpaudit/scope.py` + `data/scope_rules.json`.
- **Scanner leads are not findings.** Stage 3 output must be confirmed
  by a Stage 2 probe before becoming a finding.
- **Data files: JSON** (stdlib `json` only). The `"_notes"` field may
  be used for comments.
- **English comments** for logs/explanations and in sections that explain
  tactics, so you can learn from the code.
- **No secrets in the repo.** Lab dummy passwords only in `config.py`
  with a clear LAB-ONLY comment, and never used against a non-local
  host. Telegram/WPScan tokens only in 0600 config / env.
- Every module must be importable without side effects (guard
  `if __name__ == "__main__"`).
- **All `cmd_*` handlers receive an argparse Namespace** (not an argv
  list) — except modules that provide their own parser
  (`build_*_parser()`), which still receive a Namespace from that parser.
  Handlers in `cli.py` that parse arguments themselves and then call
  `cmd_*` must use the same attribute names that the module reads
  via `getattr(args, ...)`.
- **Never rely on `/tmp`.** A VM restart wipes `/tmp`
  (happened 2026-12-06 ~03:12 WIB); helpers are backed up in
  `~/workspace/` and checkpoints make audits resumable.

## Key functions that must exist (signatures — as in the code)

```python
# utils.py
def http_get(url, timeout=20, headers=None) -> tuple[int, str]  # (status, body); 0 on failure
def run_curl(args: list[str], timeout=30) -> tuple[int, str, str]  # (returncode, stdout, stderr)
def download_binary(url, dest, retries=5) -> str  # retry + resume Range + validasi zip
def sha256_file(path) -> str
def log_step(log_path, text, quiet=False)  # append "[HH:MM:SS] text" + print (unless quiet)
def color_text(text, *styles) -> str       # color when tty (NO_COLOR respected)
def check_disk_space(path, min_free_mb=200, hard_min_mb=50) -> tuple[bool, int, str|None]

# config.py
LAB_URL = "http://127.0.0.1:8080"
DUMMY_USERS = {...}   # username -> (role, password) LAB-ONLY
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

# fetch.py
def fetch_plugin(slug) -> dict        # wordpress.org API + download link + changelog
def fetch_theme(slug) -> dict
def fetch_patchstack(slug, kind="plugin") -> dict  # scrape DB, record on failure
def fetch_cve_history(slug, token=None) -> list    # NVD (+WPScan when a token exists)
def freshness_gate(meta, ps) -> list[str]          # list of warnings (version/changelog)
def query_popular(kind, page, per_page, browse="popular") -> list[dict]

# static.py
def download_and_extract(slug, url, sha256_expected, dest) -> str  # return root dir
def analyze(root_dir) -> dict   # {"files": n, "lines": n, "entry_points": [...], "sinks": [...], "findings": [...]}

# profiler.py / matrix.py — NOTE: profile_plugin returns a DICT, not a str
def profile_plugin(meta, static_summary) -> dict   # {"type": "...", ...}
def priority_vectors(plugin_type) -> list[str]     # vector id terurut
def new_hypothesis(audit_dir, record) -> dict      # record a hypothesis (root→guard→missing→variant)
def mark_dead(audit_dir, hyp_id) -> dict

# lab.py
def lab_status(lab_url) -> dict      # {"mariadb": bool, "php": bool, "wordpress": bool, "http": int}
def ensure_user(lab_url, username, role, password) -> dict  # reuse if present
def ensure_fixtures(lab_url) -> dict # post public/private/draft + page
def install_plugin(lab_url, zip_path) -> bool
def wp_login(lab_url, username, password) -> str  # cookie jar path

# probes.py
def load_library() -> dict
def build_plan(plugin_type, static_findings, matrix_data, focus=None) -> list[dict]
def run_plan(lab_url, plan, static_findings, audit_dir, cookies=None,
             context=None, mvdp_confirmed=False, lang="en") -> dict
def run_differential(lab_url, probe, cookies_by_role) -> dict
def render_manual_test(audit_dir, results, lang="en") -> str  # from commands that actually ran

# cvss.py — NOTE: Impact = 6.42*ISS (official FIRST formula), not the variant from the early brief
def score(vector: str) -> float       # CVSS 3.1 base score (Roundup 1 desimal)
def severity(score: float) -> str     # None/Low/Medium/High/Critical

# verdict.py
def evaluate(finding, meta, ps, cvss_score, cvss_vector=None,
             dynamic_evidence=None, duplicate_notes=None,
             duplicate_check_result=None) -> dict  # strict gate + confidence
def confidence_for(finding, dynamic_evidence=None, static_signals=1) -> str
def duplicate_check(slug, finding, fetch_fn, corpus_records=None) -> dict  # same-day duplicate check (REQUIRED before finalizing a finding); cross_check_corpus(slug, entries, version, corpus_records=None) -> list matches Patchstack entries against local CVE corpus records

# report.py
def render_report(audit_dir, data: dict) -> str   # write report.md + audit.json, return path
def render_finding_folders(audit_dir, findings, lang="en") -> str  # results-<slug>/, only when findings exist
def render_patchstack_draft(finding, meta) -> str
def render_ledger_entry(finding, meta) -> str     # format ledger.md

# mutations.py / massprobe.py / exploits.py (spec #10 + #11)
def generate_tactics(bug_class, base_value=None, limit=None,
                     plugin_type="general", history=None)  # GENERATOR (streaming)
def count_tactics(bug_class) -> int   # exact; "all" = 181731 (chains up to depth 3)
def generate_stream(bug_classes, budget=None, plugin_type="general", history=None)  # GENERATOR
def estimate_counts(plugin_type, static_findings=None, cves=None, budget=None) -> dict
def run_mass_probes(plan, lab_url, cookies=None, context=None, audit_dir=None,
                    checkpoint_every=100, timeout=10, workers=10, ...) -> dict

# settings.py
DEFAULT_FOCUS = {"low": True, "medium": True, "high": True, "critical": True, "zero-day": True}
DEFAULT_TACTICS_BUDGET = 50000   # range 10000..181731 (TACTICS_BUDGET_MAX = 181731)
def load_focus(config=None) -> dict
def load_tactics_budget(config=None) -> int
def parse_tactics_flag(spec, default=None) -> int
def load_language(config=None) -> str   # "en" default; "id" only verbose+menu+manual-test
def load_no_rate_limit(config=None) -> bool
def load_autodelete_seconds(config=None) -> int  # default 60; 0 = don't delete
```

## Testing — VM ban (hard rule, spec #10)

**NEVER** run an audit, probe, exploit, or external
audit tool on the VM. VM verification only: `bash -n`,
`python3 -m py_compile`, unit tests of pure functions with dummy data,
inspecting `--help` / `--version` / `--dry-run` output (plan only),
config parsing. End-to-end testing happens in the maintainer's own local lab.
The VM pipeline testing recorded in BUILD-REPORT.md before
this ban happened before the ban — and has been stopped.

## Required reading for every owner (before writing code)

- Everyone: `~/workspace/custom-skills/patchstack-bug-bounty/SKILL.md`
- fetch/cli: `references/strict-mode.md`, `references/patchstack-scope-2026.md`
- static: `references/audit-checklists.md`, `references/lessons-learned.md`
- matrix: `~/workspace/custom-skills/attack-vector-thinking/SKILL.md`
  (543 lines) + the "attack-vector matrix" section in the patchstack SKILL.md
- dynamic/lab: `references/lessons-learned.md`, `~/workspace/patchstack/*/lab/poc-manual-*.md`
  (example cookie-login + single curl pattern)
- verdict/report: `references/strict-mode.md`, `references/report-templates.md`,
  `~/workspace/patchstack/ledger.md`,
  `~/workspace/patchstack/google-site-kit/audit-report-1.193.0.md`,
  `~/workspace/patchstack/redirection/audit-report-5.10.1.md`,
  `~/workspace/patchstack/duplicate-post/audit-report-4.7.md`
- CLI (spec #12): `/tmp/cantarella-framework/packages/cli/src/menu.ts`,
  `ui.ts`, `uicache.ts`, `banner.ts`, `doctor.ts` (public repo
  21xthSerenade/cantarella-framework — interactive menu pattern).
