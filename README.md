# wp-audit

[![Version](https://img.shields.io/badge/version-1.1.0-blue)](https://github.com/21xthSerenade/wp-audit/releases)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux-lightgrey)](https://github.com/21xthSerenade/wp-audit)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-yellow)](https://www.python.org/)
[![No dependencies](https://img.shields.io/badge/deps-stdlib%20only-brightgreen)](https://github.com/21xthSerenade/wp-audit)

**Deterministic WordPress plugin & theme security auditing — no AI, no mandatory API key, no guesswork.**

`wp-audit <slug>` runs the full flow — **fetch → static → dynamic (lab) → verdict → report** — with every piece of audit knowledge embedded as code + local data files. It runs any time, on any Linux machine, without depending on an AI assistant. A finding only becomes a submission candidate when it is **lab-confirmed, substantive, and passes a strict gate** — the tool never submits anything on its own, never contacts vendors, and never touches a live site.

```
wp-audit redirection
```

The result: `fetch.json`, `static.json`, `dynamic.json`, `verdict.json`, `report.md`, and `audit.json` in `audits/<slug>-<version>/`. When there are findings, per-finding evidence lands in `results-<slug>/` (see [Result folder structure](#result-folder-structure)). Findings that pass the strict gate get a **draft** Patchstack report — a draft only. Submission stays manual and must be approved by a human.

> **Scope:** this tool audits **your own local WordPress lab only**. Probes run against `localhost` and are rejected anywhere else unless you explicitly opt in with `--allow-remote-lab`. There is no support for auditing live sites, and there must not be.

---

## Quickstart

Three commands from a fresh machine to your first audit:

```sh
# 1. Install (detects your distro, clones the repo, links wp-audit into ~/bin)
curl -fsSL https://raw.githubusercontent.com/21xthSerenade/wp-audit/master/scripts/install.sh | bash

# 2. First-time setup wizard (lab, notifications, severity focus, WPScan token)
wp-audit init

# 3. Start the lab, then audit
wp-audit lab up          # check → install → verify → start; prints OK! if already running
wp-audit redirection     # full audit: fetch → static → dynamic → verdict → report
```

Prefer manual setup? See [Installation](#installation). No lab yet? `--static-only`, `--dry-run`, `doctor`, and `settings` all work without one.

---

## What makes it different

| | wp-audit | A scanner |
|---|---|---|
| **Brain** | 35 bug-bounty skills codified as data (1,941 checklist items) + 77 hypothesis-first attack vectors | Signature list |
| **Proof** | One curl per probe, control pairs, lab-confirmed findings only | Scanner output |
| **Scale** | 132,125 unique tactics from a mutation engine, 134,400 exploits, 1,517 payloads, 4,393 probes, 23,287 CVEs mined | Fixed probe set |
| **Verdict** | Strict gate (CVSS ≥ 2.0, role check, same-day duplicate check) before anything is a candidate | Raw severity |
| **Honesty** | Scanner leads are **leads, not findings** — every lead must be probe-confirmed | — |
| **Footprint** | Python 3.8+ stdlib only. No dependencies to install, no API key required | — |

**Live counts** (computed from the data files at startup, never hardcoded — `wp-audit doctor` verifies them):

| Knowledge | Count |
|---|---|
| External tools (Stage 3) | 36 |
| Dynamic probes (one curl each) | 4,393 |
| Exploit templates | 134,400 |
| Distinct payloads | 1,517 |
| Unique tactics (mutation engine) | 132,125 |
| Attack vectors | 77 |
| Skills codified as data | 35 (1,941 checklist items) |
| CVEs mined into the repo | 23,287 |

---

## Feature highlights

- **4-stage audit** — static analysis, lab probes, external-tool leads, retest. Each stage records its own time and counts; the report carries a per-stage summary.
- **Hypothesis-first attack vectors** — every vector is *hypothesis → guard → missing condition → variant*, ordered per plugin type by the attack-vector matrix (`data/attack_matrix.json`).
- **JS bundle mining** (`wpaudit/jsmine.py`, part of Stage 1 static) — mines ALL JavaScript in the target: every `.js` asset including minified bundles, inline `<script>` blocks in PHP templates, and `.map` source maps (embedded original sources are mined too). Extracts AJAX actions, REST routes, fetch/XHR URLs, nonces, DOM XSS sinks, postMessage listeners + origin checks, prototype pollution sinks, client-side redirects, hardcoded secrets (high/low confidence split — a random-looking string is never reported as a leaked key), client-side logic flaws, third-party scripts/CDNs + missing SRI, `wp_localize_script` / PII data, browser-storage secrets, and vulnerable JS library versions. Discovered endpoints join `static.json` entry points in the same format the probe plan and fuzz plan already read; DOM findings (`sink-dom`) are picked up by the probe plan with no other change. See [JS bundle mining](#js-bundle-mining).
- **Mutation engine** (`wpaudit/mutations.py`) — base tactic templates per CWE × mutation operators (case flip, single/double URL-encoding, Unicode, null byte, whitespace/separator variants, numeric ID shifts, param-name variants, order permutations, quote variants), chained to depth 3. Total unique tactic space: **132,125**; per-run budget `--tactics N` / `--tactics max` (1–132,125, default 50,000). Streaming generation — never all in RAM.
- **Mass probing** (`wpaudit/massprobe.py`) — thousands of probes per audit with progress + ETA, checkpoints, per-probe timeouts, parallel execution on localhost, and triage that condenses thousands of responses into an "interesting" list via canaries + anomaly detection.
- **Mass-tactic binder** (`wpaudit/binder.py`, wired into Stage 2) — binds generated tactics to the target's real endpoints instead of firing them blindly: tactic families are matched to discovered routes/params, screen probes confirm reachability, and only bound tactics run in full.
- **Per-type object factory** (`wpaudit/factory.py`, wired into Stage 2) — builds the plugin-specific objects a probe needs (forms, products, courses, …) from the plugin-type profile, so dynamic probes don't fail for lack of a fixture.
- **Context-aware exploits** (`wpaudit/exploits.py`) — exploit template library parameterized by target context (endpoint, param, role, sink). Payloads differ by sink context: HTML attribute, JS string, SQL, shell, and header contexts each get their own payload set.
- **Second-order canary tracking** — every stored payload gets a unique canary ID, so the tool knows exactly which payload fired and where.
- **Lab-local OOB detection** — a listener on 127.0.0.1 only, for blind SSRF/XSS/XXE.
- **Strict gate** — lab CONFIRMED + substantive impact + CVSS ≥ 2.0 (or Zero Day) + in-scope role + latest version + same-day duplicate check + not a never-submit pattern + manual approval. One failure = no submission. The CVSS threshold is the user's `gate.min_cvss` setting (default 2.0 = Patchstack's published floor) and the Attack Complexity requirement is `gate.min_ac` (default "any"). Decisions: `SUBMIT-CANDIDATE`, `PARK`, `DISCLOSE-TO-VENDOR`, `SKIP`.
- **Patch-diff & variant hunter** — compare two versions to spotlight security changes, then hunt the same pattern across every endpoint.
- **CVE re-test** — verify historical CVE fixes in code and re-probe them.
- **Resume & checkpoints** — a checkpoint is written at every stage/step inside the audit folder, so an interrupted audit continues with `wp-audit resume <slug>` instead of restarting.
- **Hunt shortlist** — `wp-audit hunt` builds COLD targets (no disclosure in 30+ days, no security-fix release in 30 days) ranked by installs, CVE history, changelog traps, and VDP status.
- **HackerOne readiness** — trial-report tracker (3 pooled trial reports, refill on Triaged/Resolved, 90-day pause) and `h1-ready` checks before a draft is written. HackerOne mode in wp-audit covers WordPress plugins that run in the local lab only (example: Automattic). Other programs (Airbnb, PayPal, Shopify, GitLab, and any non-WordPress target) are automatically rejected.
- **Telegram notifications** — every lab-confirmed finding arrives with its evidence files; test and summary messages auto-delete after a configurable delay. A notification failure never fails an audit.
- **Terminal-friendly CLI** — interactive menu with an adaptive banner (large/medium/compact by width, mini banner + ellipsis truncation on narrow terminals), live info block, color-coded output, and `wp-audit doctor` — a 9-check headless self-test that renders every menu at 80×24, 120×40, and narrow widths, and verifies the probe-library + CVE-corpus snapshots against `data/integrity.json`, without executing anything.
- **Settings & severity focus** — toggle Low/Medium/High/Critical/Zero Day, language (`en`/`id`), rate limit, and auto-delete from `wp-audit settings`. See [Settings](#settings).

---

## Architecture: the 4-stage audit

```mermaid
flowchart LR
    A["fetch\nwordpress.org\n+ Patchstack\n+ CVE metadata"] --> B["Stage 1 — Static\npatch-diff · code audit\nattack-vector matrix\nexploit hypotheses · probe plan"]
    B --> C["Stage 2 — Dynamic\nlab probes · one curl each\nbinder + factory\nmutation engine · massprobe"]
    C --> D["Stage 3 — External tools\nwpscan · nuclei · ffuf\nsqlmap · semgrep\nLEADS ONLY, never findings"]
    D --> E["Stage 4 — Retest\nonly if findings exist\nre-run finding probes\nconfirm reproducibility"]
    E --> F["Verdict\nstrict gate\nduplicate check\nPatchstack draft"]
    F --> G["Report\nreport.md · audit.json\nresults-<slug>/"]
```

Every audit runs the four stages in order; each stage records its own time + counts, and the final report has a per-stage summary. Stage 3 results are **leads, not findings** — every lead must be confirmed with a Stage 2-style probe before it can become a finding (Patchstack rejects scanner-only reports). Stage 4 runs only when there are findings.

### Flow & files between stages

```
audits/<slug>-<version>/
  fetch.json      # wordpress.org + Patchstack + CVE metadata
  static.json     # static findings + js_discovered (JS bundle mining)
  dynamic.json    # probe results (one curl per probe, lab-only)
  stage3.json     # external-tool leads (NOT findings)
  verdict.json    # strict gate evaluation (+ warnings + duplicate check)
  report.md       # final report
  audit-report-<version>.md  # version-named copy of the report
  audit.json      # complete audit summary (built by render_report)
  checkpoint.json # resume checkpoint (written at every stage/step)
  probes.log      # probe commands exactly as executed
  progress.log    # step-by-step verbose log (simple English)
```

### Result folder structure

**`results-<slug>/` is NOT created when an audit starts.** It is created ONLY after the audit finishes AND only when there is at least one finding — so **no folder means 0 findings (clean)**. The audit report itself ALWAYS exists in the audit directory (`audits/<slug>-<version>/`), whether or not there are findings.

```
results-duplicate-post/
  low/
    W1/
      poc.md              # executable PoC, single-curl steps
      documentation.md    # description, root cause, impact, file:line
      manual-test.md      # manual test guide
      technique.md        # provenance: vector/probe/technique/finding tool
      patchstack-draft.md # draft ONLY — the tool never submits
  critical/
    S1/
      poc.md
      documentation.md
      manual-test.md
      technique.md
      patchstack-draft.md
```

Severity levels: `low/`, `medium/`, `high/`, `critical/` from the CVSS score, and `zero-day/` for findings with the Zero Day flag (not from the score). Each deduped finding (the same bug class from several vectors merged into ONE finding) records all its vectors in `technique.md`. Relevant verbose-log excerpts are embedded in `documentation.md` / `technique.md`, so each level folder is self-contained evidence.

---

## CVE mining & `update-db`

**Status: live — the pipeline is built and the corpus is merged.**

The goal is to mine **every public WordPress CVE** and encode each one as probes + payloads + exploits, with the CVE ID kept as provenance, so audits test real historical bug classes instead of only hand-written patterns:

- **Sources merged:** NVD API 2.0 (keywordSearch=wordpress, 23,528 records) and WPVulnerability (1,541 records across 28 audited-target slugs), deduplicated by CVE ID into the shipped snapshot `data/cve_corpus.sqlite3.gz.b64` (4 chunk files `.part00`–`.part03`, decoded + unpacked automatically on first use) — **23,612 records, 23,287 real CVE IDs**. WPScan, Patchstack DB, Wordfence, ExploitDB and GitHub Advisory DB are recorded as sources on the merged rows; see `data/cve_sources.json`.
- **Tiered by detail quality:** Tier A (857 — a public proof of concept exists) become full probes; Tier B (1,741 — bug class + endpoint/parameter known) become template probes; Tier C (21,014 — minimal description only) are checklist entries, never fabricated probes.
- **Refresh:** `wp-audit update-db --refresh` is real — it fetches fresh NVD pages (API key from env `NVD_API_KEY` raises the rate limit), rebuilds the corpus in a temp file, carries over WPVuln rows, and swaps it in only on success. `wp-audit update-db` without flags reports data-file ages + corpus counts; `--refresh --offline` verifies the shipped snapshot with no network.
- **Scale reached:** the corpus is stored in SQLite and streamed (never all in RAM), so a low-memory machine can still run it. The merged libraries are **4,393 probes, 1,517 distinct payloads, 134,400 exploits** (see the counts table above — all computed live from the data files).

The live counts in the table above are the honest numbers, computed from the repo's data files at render time.

---

## Installation

### One-line installer (fastest)

```sh
curl -fsSL https://raw.githubusercontent.com/21xthSerenade/wp-audit/master/scripts/install.sh | bash
```

The installer (`scripts/install.sh`) detects the Linux distribution, checks python3 + git, clones (or updates) the repo to `~/wp-audit`, symlinks `wp-audit` to `~/bin`, then runs `scripts/install-tools.sh --check` (check only — tools are not installed automatically; add `--with-tools` for a full install). Safe: no hardcoded tokens, `set -euo pipefail`, and asks for confirmation before overwriting an old installation. After that:

```sh
wp-audit init     # first-time setup wizard (lab, Telegram, severity, WPScan)
wp-audit lab up   # start the lab (OK! if already running)
```

### Manual install (any Linux)

```sh
# 1. Base packages (Debian/Ubuntu/Kali)
sudo apt update && sudo apt install -y python3 git curl unzip

# 2. Clone the repo
git clone https://github.com/21xthSerenade/wp-audit.git ~/wp-audit
cd ~/wp-audit

# 3. Make executable
chmod +x wp-audit lab/lab-up.sh scripts/install-tools.sh

# 4. Symlink so it can be called from anywhere
mkdir -p ~/bin
ln -sf ~/wp-audit/wp-audit ~/bin/wp-audit

# 5. Start the local WordPress lab (MariaDB + PHP server).
#    Idempotent: if the lab is already running, it just prints OK!
bash lab/lab-up.sh
#    or, once the symlink is active:
wp-audit lab up
```

wp-audit is a **regular Linux CLI** — any Linux machine works: Ubuntu, Debian, Kali, a VM, or a server. Requirements: **Python 3.8+ (stdlib only, no external dependencies)**, MariaDB/MySQL + PHP for the local WordPress lab, and `git` + `curl` for setup. The lab lives at `~/wordpress` (or `/var/www/html` if you prefer), and the stack runs with `mysqld_safe` + `php -S 127.0.0.1:8080` — systemd is optional, not required. The scripts detect the Linux distribution and adjust paths/commands automatically.

On a Linux machine without a local lab, run only commands that don't need a lab (`--help`, `--version`, `--dry-run`, `doctor`, `settings`). Dynamic audits need a local WordPress lab — run `lab/lab-up.sh` or `wp-audit lab up` on the same machine as the lab.

### External tools (optional, Stage 3)

```sh
bash scripts/install-tools.sh
```

Installs Kali-style tools that support WP hunting: ffuf, sqlmap, wpscan, nuclei (+ templates), nikto, dirsearch, nmap, whatweb, wafw00f, gobuster, and more. The script detects the Linux distribution, uses apt on Debian/Ubuntu, is idempotent (skips tools already present, prints `OK!` per tool), and summarizes what was installed / skipped / failed. **No Kali repos are added to Ubuntu** (that breaks dependencies) — tools only available in Kali are skipped with the reason noted. All tools are lab-only.

---

## Lab: check → install → verify → start

`lab/lab-up.sh` (also `wp-audit lab up` / `wp-audit lab setup`) is a full bootstrap, not just a starter:

1. **CHECK** — check each component and print its status: PHP (version + curl, mysqli, zip, mbstring, xml, gd extensions), MariaDB/MySQL server, WordPress (`~/wordpress` exists + `wp-config.php` + HTTP 200), wp-cli (optional). A missing component is printed as `Not installed` — **never** printed as OK!.
2. **INSTALL** — install everything missing (apt per distribution: php + extensions, mariadb-server, wp-cli phar, then WordPress itself — download the latest WP, create the database + DB user, write `wp-config.php`, run core install with dummy admin credentials clearly marked lab-only). Idempotent: what's already there is skipped.
3. **VERIFY** — re-check all components after installation; only when EVERYTHING is installed AND running, print `OK!` per component and `Lab ready OK!`. If anything still fails, print exactly which component failed and which command/log to check — never print OK! for a failed component.
4. **START** — run the stack (`mysqld_safe` + `php -S 127.0.0.1:8080` — works with or without systemd), with `OK!` per service if already running.

```sh
wp-audit lab up        # check → install → verify → start
wp-audit lab setup     # same as lab up
wp-audit lab status    # check only, without starting anything
bash lab/lab-up.sh check    # only the CHECK step
bash lab/lab-up.sh --dry-run  # see the plan without executing
wp-audit lab doctor    # lab diagnosis + fix-it list
wp-audit lab snapshot  # snapshot lab DB + uploads before an audit
wp-audit lab restore   # restore the lab to the snapshot (lab stays clean)
```

### Lab profiles (`lab up --profile NAME`)

A bare lab is often not enough: a WooCommerce target needs a store, an LMS target needs courses, and multisite checks need a network. A profile pre-installs the common dependencies for one class of targets, right after the lab is up:

```sh
wp-audit lab up --profile woocommerce   # store + payment gateways
wp-audit lab up --profile multisite     # convert the lab into a network
wp-audit lab up --profile lms           # LearnPress + Course Review
bash lab/lab-up.sh up --profile woocommerce   # same, standalone (wp-cli only)
```

| Profile | Installs | Why |
|---|---|---|
| `woocommerce` | `woocommerce`, `woocommerce-gateway-stripe`, `woocommerce-paypal-payments` | The store itself (products, cart, checkout, orders, Customer role) plus the two official payment gateways, so checkout, order, and payment-gateway code paths exist in the lab. Gateways stay in test/sandbox mode — no live keys are ever entered. |
| `multisite` | No plugins — runs `wp core multisite-convert --title="Lab Network" --base=/` | Converts the single-site lab into a network (subdirectory mode, subsites at `<lab-url>/site2/`, no DNS needed), so network-admin, subsite-isolation, and cross-subsite checks have a real network. Skipped when the lab is already a network. Needs wp-cli; without it the step reports manual steps (Tools → Network Setup). |
| `lms` | `learnpress`, `learnpress-course-review` | The LMS itself (courses, lessons, quizzes, enrollments) plus its official review add-on. Only one LMS is installed — running two at once registers overlapping course types and roles. |

Installs go through the existing lab installer (wp-cli `wp plugin install <slug> --activate` when wp-cli is present, otherwise the wp-admin upload path with the lab admin session). A plugin that fails is reported and does not stop the rest; the profile reports NOT fully installed in that case. Products, courses, and subsites are not created by a profile — create them in the lab admin before auditing a target that needs them. Profile contents live in `wpaudit/lab_profiles.py` (the shell script mirrors the list for standalone use).

### Core integrity check (WordPress core vs the official checksums)

Before any dynamic probing, the tool verifies the lab's WordPress core files against the official checksums published by wordpress.org — so a tampered core is caught before it can make audit results misleading:

```sh
wp-audit wpcore verify              # check ~/wordpress against the official checksums
wp-audit wpcore verify --wp-dir /var/www/html --version 6.8.1 --locale en_US
```

What it does: reads the lab version from `wp-includes/version.php`, fetches the official MD5 checksum list for that version from `https://api.wordpress.org/core/checksums/1.0/` (only the version + locale are sent; no file contents ever leave the lab), hashes the lab's core files locally, and reports **modified** files, **missing** files, and **extra** files in the core directories (`wp-admin`, `wp-includes`). Files under `wp-content` and site files at the install root (`wp-config.php`, `.htaccess`) are not core files and are not flagged.

When it runs: automatically, as a pre-audit check at the start of every audit (`--skip-core-check` turns it off; `--wp-dir` points it at a non-default lab directory). The full result is saved as `core-check.json` in the audit folder and its warnings are added to the report.

What a mismatch means: one or more core files differ from the official release — the lab was edited, patched, or tampered with, so dynamic results may not represent a clean install. Inspect the listed files, restore the lab (`wp-audit lab restore`, or reinstall the core), then re-run the audit.

**Warn, not block (deliberate):** a mismatch prints a loud warning banner and is recorded in the report, but the audit continues. The lab is the operator's own machine — modified core files are often deliberate (a local debug patch, a core fix being tested) — and static analysis never touches the lab at all, so a tampered core cannot affect it. Blocking on an unreachable checksums endpoint would also make offline audits impossible. What the check never does is stay silent: if the checksums cannot be fetched, or the version cannot be read, the result is "could not verify" — never a false "clean".

One honest limit: the official API publishes MD5 hashes only, and MD5 is not collision-resistant. The check reliably detects accidental edits and ordinary tampering; it is a tamper signal, not a forensic guarantee.

### Lab compatibility pre-check (requirements vs lab, with auto-install)

After Stage 1 (static) and before any dynamic probing, the tool checks whether the lab can actually run the target as its author intended — and fixes what it can, instead of failing:

- **What it reads:** the target's `Requires at least:` / `Requires PHP:` / `Requires Plugins:` headers from the extracted readme (readme wins over the wordpress.org metadata, which only carries the first two; themes use the same headers in `style.css`).
- **What it compares:** the lab's WordPress version, PHP version, and installed plugins — from wp-cli when present (`wp core version`, `wp plugin list`, `php -r`), with local-file fallbacks (`wp-includes/version.php`, the `wp-content/plugins` directory). A version that cannot be determined is reported as **unknown**, never as a match.
- **What it auto-installs (lab-only):** a missing required plugin via `wp plugin install <slug> --activate`, or — after the lab admin login, when wp-cli is not available — via the wp-admin upload path; a lab WordPress below the required floor via `wp core update`. PHP itself cannot be auto-installed (it is a system package).
- **What it never does:** abort the audit. A dependency that cannot be installed produces a loud warning, stays recorded in `compat.json` in the audit folder, and lands in the report's **coverage statement** (section 5) as an untested area — e.g. "code paths guarded by this dependency were not tested as the author intended — install it in the lab and re-run for full coverage". The audit continues with what is available.
- **Control:** `--skip-compat-check` turns the check off; `--wp-dir` points it at a non-default lab directory. The check is re-run from scratch on a fresh audit and loaded from `compat.json` on resume.

```sh
wp-audit example-plugin          # compat pre-check runs automatically
wp-audit example-plugin --skip-compat-check   # run without it
```

---

## Usage

### Interactive menu (no arguments)

Run `wp-audit` with no arguments in an interactive terminal to open the menu (ASCII-art "WP-AUDIT" banner + info block + 9-item menu):

```
>  1) Audit Plugin/Theme       [start a new audit]
   2) Hunt Shortlist           [auto-build targets]
   3) Queue                    [run many targets]
   4) Results & Ledger         [findings & parked]
   5) Lab                      [up / status / doctor]
   6) Stats Audit              [audit scoreboard]
   7) Settings                 [toggles & language]
   8) Help                     [usage & guides]
   9) Quit                     [exit]
```

- Navigation: `↑`/`↓` to move, `Enter` to select, `←`/`Backspace`/`Esc` to go back, `q` to quit, number keys 1–9 as shortcuts.
- **Audit presets:** choosing Audit Plugin/Theme asks a few questions (kind, slug, static-only, dry-run, severity) and ends with an **audit preset** — `quick` (light: 10,000 tactics, core vectors only), `full` (default: 50,000 tactics, default vectors), or `deep` (maximum: 132,125 tactics, all vectors). The menu never asks for a tactics number; the preset carries the budget and the vector set. The same presets work on the command line as `--preset quick|full|deep` (overrides `--tactics` for the budget).
- The terminal is fully cleared (screen + scrollback) on every menu change. The banner adapts to terminal width (large font ≥120 columns, medium 80–119, compact <80) with a 4-space margin on the left and right. On narrow terminals a mini banner + ellipsis truncation keeps everything fitting.
- **Info block** below the banner shows complete tool info (version, tool/probe/exploit/payload/tactic/vector counts, author, repo, lab status, audits + findings, settings, Telegram status, active session) — all numbers computed LIVE from the data files at startup (not hardcoded), single column, `Key : Value` with all `:` vertically aligned.
- Color palette: white (text), green (OK!/clean), yellow (warnings), red (errors/High–Critical), teal (accents + selected-item highlight).
- Not a tty (piped/scripted)? The menu refuses with a message — use the subcommands below. Headless CLI self-test (renders all menus at 80×24 + 120×40, without executing): `wp-audit doctor`.

### Audits

```sh
# Full plugin audit (fetch + static + dynamic + verdict + report)
wp-audit redirection

# Theme audit (same flow, theme data sources)
wp-audit theme twentytwentyfive

# Audit a local zip instead of a wordpress.org slug (beta build,
# premium plugin, or any zip on disk) — same 4-stage flow
wp-audit ./my-plugin-1.0-beta.zip
wp-audit --zip ~/downloads/my-plugin.zip

# Audit a zip from a direct download URL (Google Drive share links
# are converted to direct download automatically)
wp-audit --url https://example.com/builds/my-plugin-1.0-beta.zip
wp-audit --url "https://drive.google.com/file/d/<ID>/view?usp=sharing"

# Static-only — no dynamic phase, no lab
wp-audit --static-only redirection

# Audit plan without executing anything (for learning / review)
wp-audit --dry-run redirection

# Quiet mode (log to file only, not to screen)
wp-audit --quiet redirection

# See all audits ever run / all past audits for one plugin
wp-audit list
wp-audit history redirection

# Re-check a past audit: freshness + duplicate check, then update the verdict
wp-audit --recheck redirection

# Resume an interrupted audit (machine restarted / lab stopped)
wp-audit resume redirection

# Queue: many targets, still one-by-one in order, resumable
wp-audit queue redirection,tablepress,duplicate-post --static-only
wp-audit queue plan redirection,tablepress   # see the plan only

# Offline mode (cached data only, no network) + time limit
wp-audit --offline akismet
wp-audit --max-time 30m akismet

# Tactic budget (mutation engine, range 1-132,125; default 50,000)
wp-audit --tactics 20000 akismet
wp-audit --tactics max akismet

# Audit preset (budget + vector set in one choice; overrides --tactics)
wp-audit --preset quick akismet   # 10,000 tactics, core vectors only
wp-audit --preset full akismet    # 50,000 tactics, default vectors
wp-audit --preset deep akismet    # 132,125 tactics, all vectors

# Destructive probes (delete/overwrite) are blocked by default;
# they only run in the lab with an explicit flag:
wp-audit --allow-destructive akismet

# Common options
wp-audit redirection --out audits/redirection-5.10.1/
wp-audit redirection --lab-url http://127.0.0.1:8080
wp-audit redirection --severity medium+
wp-audit redirection --lang id
wp-audit --version
wp-audit --help
```

`--lab-url` **must be localhost** (`127.0.0.1`, `localhost`, `::1`) — other URLs are rejected by default. A non-localhost host needs the explicit `--allow-remote-lab` flag **and** interactive confirmation — a safety lock so no probe ever strays to a live site.

### Local zip / direct URL as the audit source

A zip audit runs the same 4-stage flow as a slug audit (static +
lab probes + verdict + report). The slug, kind (plugin/theme) and
version are read from the plugin/theme header inside the zip, and the
file is validated first — a zip with no `Plugin Name:` header and no
`style.css` with a `Theme Name:` header is rejected with a clear
message, as is a download that turns out not to be a zip (e.g. an
HTML share page). The zip is copied into
`audits/<slug>-<version>/source/` and follows the normal `--keep-zip`
rules (deleted after the audit unless `--keep-zip` is given); the
original file is never moved or deleted. A `--url` download goes to a
temporary directory first and is removed once staged in the audit
dir. `--dry-run` works with `--zip` (plan from the zip headers) but
not with `--url`, because planning a URL audit would require
downloading the file first.

**Slug-mismatch warning.** Before any audit work starts, the tool
checks that the code in the zip is the code that was asked for: the
zip's top-level folder is compared against the requested slug (slug
audits) and against the slug derived from the `Plugin Name:` /
`Theme Name:` header inside the zip (zip/URL audits, where there is
no requested slug — a renamed folder, or a zip holding a different
plugin than its folder suggests, is caught here). The folder-vs-name
comparison is deliberately lenient: the two only have to share one
word ("akismet" vs "Akismet Anti-Spam" agrees; "hello-dolly" vs
"Contact Form 7" does not), because folders are often a short form
of the display name. On a mismatch a loud banner names both sides —
requested slug, folder in the zip, name from the header — and the
audit stops until the user types YES to continue, exactly like the
`--allow-remote-lab` confirmation. Anything else, Ctrl-C, or a
non-interactive run (piped stdin, scripts) aborts with a clear
"Cancelled: slug mismatch not confirmed" error instead of auditing
the wrong code. A confirmed mismatch is recorded in `fetch.json`
(`slug_mismatch_confirmed`) so resuming the audit does not ask
again. The banner is always printed, even with `--quiet`.

Two honest limits: wordpress.org metadata (install counts,
last-updated date, latest-version check) does not exist for these
sources, so the freshness warnings are replaced by a note that scope
checks must be done manually before any submission; Patchstack and
CVE history are still looked up best-effort by the derived slug and
recorded as "not confirmed" when they fail. The code inside the zip
is only ever executed in the lab, under the same localhost safety
lock as every other audit.

### Golden target (detection proof)

`data/golden-target/` ships a deliberately vulnerable fixture plugin
(lab-only — never install it on a real site) with 8 planted bugs, one
per file. It proves the static engine catches known bug classes:

```sh
python3 -m wpaudit.static data/golden-target   # expect 9 findings
python3 -m unittest tests.test_golden_target -v
```

Full lab proof (install the zip in the lab, curl spot-checks per bug,
then delete it) is documented in
[`data/golden-target/README.md`](data/golden-target/README.md).

### Multisite

For targets that behave differently on a network, run the multisite checks against a local multisite lab (see [Lab setup](Lab-setup.md#multisite-lab) for the network setup steps):

```sh
wp-audit multisite --dry-run                 # see the 21-check plan, no request sent
wp-audit multisite redirection               # all three categories
wp-audit multisite redirection --categories network-admin
wp-audit multisite redirection --site2 http://127.0.0.1:8080/site2
```

Three categories, 21 checks total, all lab-only and sent through the same single-curl lab transport as the main probe library:

- **network-admin** (7) — subsite admins reaching `/wp-admin/network/*`, network settings, site/user management, and site creation.
- **subsite-isolation** (7) — one subsite's posts, settings, comments, users, and media leaking to another subsite's subscribers via REST, AJAX, or admin screens.
- **cross-subsite** (7) — leaks through shared tables/options: the global users table, network capabilities in `users/me`, main-site posts/pages readable through subsite endpoints, other subsites' uploads paths, and network REST namespaces advertised on a subsite.

Results go to `audits/multisite-<slug>/multisite.json`. A CONFIRMED result is a lead, not a finding — confirm impact and scope first. Subsite-admin checks are out-of-scope-mvdp-only (they only count when the target has a confirmed managed VDP).

### JS bundle mining

```sh
# Mine all JavaScript in an extracted plugin dir (manual use)
python3 -m wpaudit.jsmine data/golden-target
```

Stage 1 static analysis mines the whole client-side attack surface, not just PHP. `wpaudit/jsmine.py` (stdlib only, reads files, never executes code or sends requests) covers 11 categories:

1. **Endpoints** — AJAX actions (`wp_ajax_` / `admin-ajax.php`), REST routes (`/wp-json/`), `fetch`/`XMLHttpRequest`/axios URLs, `admin-post.php` actions, form submissions, WebSocket endpoints.
2. **DOM XSS sinks** — `innerHTML`, `outerHTML`, `document.write`, `eval`, `insertAdjacentHTML`, jQuery `.html()`, `location.hash` / `location.search` usage, and other sinks. These become DOM-probe targets.
3. **postMessage** — message event listeners + origin checks (a listener without an origin check is a finding/lead).
4. **Secrets** — API keys, tokens, nonces, passwords hardcoded in JS.
5. **Client-side logic flaws** — client-side validation bypass, client-side role/auth checks, hidden admin functions in JS, debug endpoints.
6. **Prototype pollution sinks** — `Object.assign` / `_.extend` / `jQuery.extend` with user-controlled input.
7. **Client-side redirects** — `location.href` assignments with user input (open redirect).
8. **Third-party scripts/CDNs** — external script includes, missing SRI (supply-chain surface).
9. **Source maps** — `.map` files exposing original source (embedded `sourcesContent` is mined too).
10. **Sensitive data** — `wp_localize_script` data, user data/PII rendered into JS variables, `localStorage`/`sessionStorage` usage with sensitive data.
11. **Vulnerable JS libraries** — known-vulnerable JS lib versions shipped with the plugin (e.g. old jQuery below the safe floor; the live OSV lookup in Stage 3, `wpaudit/deps.py`, is the authoritative version check).

Results land in `static.json` as `js_discovered` (endpoints, actions, nonces, secrets, sinks, libraries) plus `counts.js_files` / `js_endpoints` / `js_findings`. Discovered AJAX/REST/admin-post endpoints join the static entry points in the same format the PHP scan writes, so the fuzz plan (`wpaudit/fuzz.py`) and the binder/factory target them with no other change — endpoints the PHP scan already found are not duplicated. DOM findings use kind `sink-dom`, which the probe-plan builder (`wpaudit/probes.py` `build_plan` via `_KIND_TO_PROBES`) already maps to `dom-post-param`, `dom-postmessage-origin`, and `dom-prototype-pollution` (plus CVE-anchored DOM probes).

Honesty rules: secrets are split by confidence — HIGH needs a known key format (Stripe `sk_live_`, AWS `AKIA`, GitHub `ghp_`, Slack `xox-`, Google `AIza`, PEM private key, JWT) or a secret-looking name plus a random-looking value; LOW-confidence strings stay as leads in `js_discovered` and never become findings; placeholders (`xxx`, `your-api-key`, `changeme`) are dropped entirely. A DOM sink is HIGH confidence only when a user-controlled source appears near it; a sink without a traced source stays a lead, and its finding says so in `missing_condition`. Secret values are redacted in finding titles and snippets.

Findings with kinds the probe library does not map yet (`js-secret`, `js-logic-flaw`, `js-open-redirect`, `js-sourcemap`, `js-sensitive-data`, `js-vuln-lib`) are recorded in `static.json` for manual verification. Integration points for the probes owner: add `dom-xss-hash` to the `sink-dom` mapping for hash-fed sinks, and map the `js-*` kinds to probes (`js-secret` → a secret-exposure/manual-verification probe, `js-open-redirect` → a generic open-redirect probe — the library currently only has plugin-type-specific `open-redirect-*-ajax-nopriv` probes, `js-vuln-lib` → the Stage 3 OSV result in `deps.py`).

### Analysis & re-testing

```sh
# Patch-diff: compare two versions, highlight security changes
wp-audit diff hello-dolly 1.6 1.7.2

# CVSS builder: pick metrics, get vector + score + strict gate result
wp-audit cvss --vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
wp-audit cvss   # interactive

# Retest: re-run a past audit's probes against a new version
wp-audit retest redirection audits/redirection-5.10.1

# CVE re-test: verify historical CVE fixes in code + re-probe
wp-audit cve-retest redirection

# CVE-to-probe: probes derived from historical CVEs
wp-audit cve-probes akismet

# Replay: re-run the PoC commands from a finding folder
wp-audit replay audits/results-akismet/low/S1

# Bisection: find the version where a bug was introduced
wp-audit bisect akismet S3

# Hotspot map (riskiest files/functions, hottest first)
wp-audit hotspots akismet

# Audit-diff: compare two audits of the same plugin (what's fixed/new)
wp-audit diff-audit akismet 5.7.2 5.7.3

# Changelog mining + silent-fix hunter
wp-audit changelog akismet

# Cross-plugin learning: plugin DNA profile + priority tactic families
wp-audit dna akismet

# Evidence vault: raw evidence (raw probe response, gzip) per finding
wp-audit vault list akismet
wp-audit vault list akismet --finding S1

# Massive results (SQLite): only "interesting" responses are stored
wp-audit results --show interesting
wp-audit results --show interesting --slug akismet
```

### Ledger, hunt & scoreboard

```sh
# Ledger (parked findings)
wp-audit ledger
wp-audit ledger show 6

# Ledger rule: the ledger is a parking lot, not a retest queue —
# retesting parked findings is the hunter's own job during a hunt.
# The ledger starts EMPTY before a hunt.

# Submission tracker (Patchstack reports you submitted)
# The tracker ships EMPTY — no records are bundled with the tool.
# Records live only in your own local state file
# (~/.config/wp-audit/submissions.json); add them yourself.
wp-audit submissions add --slug example-plugin --plugin-version 1.2.3 --class BAC --cvss 7.5
wp-audit submissions list
wp-audit submissions list --status rejected
wp-audit submissions update 1 --status submitted --report-id PS-2026-000000
wp-audit submissions summary

# Hunt shortlist COLD (installs, Patchstack count, changelog traps)
wp-audit hunt

# Personal scoreboard (audits, findings per severity, parked, changelog credits)
wp-audit stats

# Portfolio: all lab-confirmed findings + changelog credits in one file
wp-audit portfolio

# Vendor disclosure draft (email, fix suggestion, 90 days, credit)
wp-audit disclose redirection audits/redirection-5.10.1

# Changelog credit (vendor disclosure / changelog credit)
wp-audit credit add user-role-editor 4.68.1 "B-5 fixed, credited 21xthSerenade"
wp-audit credit list

# Watchlist of weak candidates (re-test when a new version is released)
wp-audit watchlist add duplicate-post "W1: check-changes diff"
wp-audit watchlist check
wp-audit watchlist list

# Guard DB: mark false positives so re-audits skip them
wp-audit guard learn akismet S1 "false positive: $wpdb->prepare() is safe"
wp-audit guard list akismet

# Named audit sessions (group many targets + notes, resumable)
wp-audit session start round-7 google-site-kit duplicate-post
wp-audit session list
wp-audit session resume round-7
wp-audit note akismet "W1 weak, re-test when 5.7.3 is released"
wp-audit note --list

# Autopilot: hunt -> queue -> 4-stage audit -> retest -> notify
wp-audit autopilot --category high --count 5

# Daily digest (hunt summary — can be scheduled via cron)
wp-audit digest

# Round report: one summary markdown for a whole round of audits
wp-audit round-report
wp-audit round-report audits --out round-report-2026-12-06.md --title "Round 6 report"
```

### HackerOne & bounty helpers

```sh
# HackerOne readiness: check readiness before drafting an H1 report
wp-audit h1-ready audits/results-akismet/low/S1
wp-audit h1-ready akismet S1 --program automattic

# Bounty estimator (ESTIMATE only, not a payout promise)
wp-audit bounty automattic medium
wp-audit bounty automattic critical --cvss 9.8
```

HackerOne mode in wp-audit covers WordPress plugins that run in the local lab only (example: Automattic). Other programs (Airbnb, PayPal, Shopify, GitLab, and any non-WordPress target) are automatically rejected.

### Maintenance

```sh
# Self-check: installation, dependencies, tools, lab, telegram
wp-audit selftest

# Notifications: test sending a Telegram message (test message auto-deletes)
wp-audit telegram test

# First-time setup (interactive wizard)
wp-audit init

# Self-update from GitHub + data refresh
wp-audit update

# Shell completions
wp-audit completions bash
wp-audit completions zsh

# Clean old artifacts / back up state
wp-audit clean --dry-run
wp-audit clean --older-than 30
wp-audit backup

# P2 (real in v1.1 — except `sync`, which stays an honest stub):
wp-audit todo
wp-audit sync export wp-audit-state.tar.gz
wp-audit skillgap akismet
wp-audit pdf report audits/results-akismet/low/S1
```

The full command reference lives in the [wiki](docs/wiki/Commands.md).

---

## Role-scope enforcement

The role rules are enforced in three places, not just in documentation:

- **Dynamic probes** only use the **Unauthenticated, Subscriber, and Customer** roles. The Contributor role is only tested when the plugin is confirmed mVDP; Author / Editor / Admin are never used as attackers.
- **Verdict** (`verdict.evaluate`) checks each finding's role against `data/strict_gate.json` and adds automatic out-of-scope warnings: payment bypass, private-post disclosure, Contributor+ without mVDP, and CVSS below threshold.
- **Same-day duplicate check** (`verdict.duplicate_check`) re-queries the Patchstack DB + CVE feed on the finalization date; if the result is `possible-duplicate`, the decision **must drop to PARK** + a warning.

Beyond that: lab-only (localhost only), one curl per probe, one finding per plugin, and no submission without manual approval.

---

## Telegram notifications

Telegram is the reliable notification channel; a system notification is only a best-effort fallback (it may fail silently and never blocks an audit).

**Setup (optional, once only):**

1. Open Telegram, find **@BotFather**, send `/newbot`, follow the steps until you get the bot **token**. Keep that token safe.
2. Find your new bot on Telegram, send it any message (e.g. `hi`).
3. Get the chat ID via `getUpdates` (replace TOKEN with your token):
   ```sh
   curl -s "https://api.telegram.org/botTOKEN/getUpdates" | python3 -m json.tool
   ```
   Look for `"chat": {"id": 123456789, ...}` — that number is your chat ID.
4. Write the config (mode 0600 — only you can read it):
   ```sh
   mkdir -p ~/.config/wp-audit
   cat > ~/.config/wp-audit/telegram.conf <<'EOF'
   WP_AUDIT_TG_TOKEN=<your-bot-token-here>
   WP_AUDIT_TG_CHAT_ID=<your-chat-id-here>
   EOF
   chmod 600 ~/.config/wp-audit/telegram.conf
   ```
   You can also use the environment variables `WP_AUDIT_TG_TOKEN` / `WP_AUDIT_TG_CHAT_ID`. **Never** hardcode a token, commit it to the repo, or print it in logs.
5. Test: `wp-audit notify test` — a test message should arrive on Telegram.

**What's sent:** every lab-CONFIRMED finding → a message with a fixed neat template (target, version, finding title, severity + CVSS, one impact line, strict-gate decision, confidence, file list) + the finding files (`poc.md`, `documentation.md`, `manual-test.md`, `technique.md`) as documents via sendDocument + verbose log excerpts. Queue completion → a summary (audited targets, findings per level, clean targets). Bot API limits are respected (4096 message length, 50 MB max file, rate limit); a failed send is retried once, then logged and the audit continues — **a notification failure never fails an audit**.

**Message lifecycle:**

- **Findings + their files are PERMANENT** — never deleted.
- **Test messages + all non-finding notifications** (queue summary, digest, "audit all" notice) **auto-disappear**: the tool deletes them via the Bot API `deleteMessage` after a configurable delay (`telegram_autodelete_seconds`, default 60 seconds; 0 = don't delete). Deletion runs in a background process — the sender is not blocked during the delay. If deletion fails, it's logged and the audit continues.

---

## Settings (`wp-audit settings`)

`wp-audit settings` (interactive menu), `settings show`, `settings reset`, `settings set <key> <value>`. Settings live in `~/.config/wp-audit/config.yaml`.

```sh
wp-audit settings            # interactive menu
wp-audit settings show       # view active settings
wp-audit settings set low off
wp-audit settings set language id
wp-audit settings set rate_limit on
wp-audit settings set autodelete 60
wp-audit settings reset      # back to repo defaults (all severities ON)
```

**Severity focus (Low/Medium/High/Critical/Zero Day):** repo default is **ALL ON**. This repo is public — the default must make sense for everyone. Set your own focus in your config file (not in the repo). Focus controls hunt ranking, probe order, and in-focus vs parked labels — **not blocking**: findings are still recorded and strict-gate evaluated as usual. Per-run override: `--severity medium+` (or `low,high`, `all`).

**Rate limit:** default **OFF** = no throttling, because the default lab is localhost. **ON = rate limiting on (throttling active).** **Safety override:** with `--allow-remote-lab`, rate limiting is **forced ON** whatever the settings say, with a printed note. The setting is stored in the config file as `no_rate_limit` (`true` = OFF, `false` = ON); use `settings set rate_limit on|off` or the settings menu — both use the positive form, ON means throttling.

**Language (`language`):** default **`en`**. `en` = everything in English. `id` = **ONLY** three things become Indonesian: the verbose log language, the menu language, and `manual-test.md`. Everything else (audit report, documentation, PoC, technique, Telegram finding messages) stays English. The `--lang id|en` flag overrides per run.

**Telegram auto-delete (`telegram_autodelete_seconds`):** default **60** seconds for non-finding notifications (see the lifecycle above).

**Tactic budget (`tactics_budget`):** default **50,000** (range 1–132,125; `--tactics max` = 132,125).

**Audit presets (`quick` / `full` / `deep`):** one choice that bundles a tactics budget with a vector set. `quick` is light — **10,000** tactics and only the **core vectors** (the attack-vector matrix's top-priority tier, priority 5); `full` is the default — **50,000** tactics and the **default vectors** (the per-type priority vectors from the matrix, the audit's normal behaviour); `deep` is maximum — **132,125** tactics (the whole tactic space) and **all vectors** in the matrix. The interactive menu asks for a preset at the end of the audit flow instead of a tactics number; on the command line use `--preset quick|full|deep` (it overrides `--tactics` for the budget, while `--tactics N|max` itself is unchanged). The preset used is recorded in the audit's `matrix.json`.

### Tool configuration file

`~/.config/wp-audit/config.yaml` (created automatically with `wp-audit config`, mode 0600 when it contains a token):

```yaml
lab_url: http://127.0.0.1:8080
default_roles: [unauthenticated, subscriber, customer]
notifications:
  telegram: true
wpscan_token: ""
severity_focus:
  low: true
  medium: true
  high: true
  critical: true
  zero-day: true
language: en
# rate limit OFF (stored as no_rate_limit: true = no throttling)
no_rate_limit: true
telegram_autodelete_seconds: 60
tactics_budget: 50000
queue:
  static_only: false
```

CLI flags always win over the config file; environment variables win over both for tokens (`WPSCAN_TOKEN`, `WP_AUDIT_TG_TOKEN`, `WP_AUDIT_TG_CHAT_ID`).

---

## Hunt: automatic shortlist (`wp-audit hunt`)

`wp-audit hunt` (interactive) or `wp-audit hunt --category <low|medium|high|critical> --count <n>`. Categories are based on active installs: **Low 1K–10K, Medium 10K–50K, High 50K–500K, Critical 500K+**. The chosen count (5/10/15/20/Custom) = **total targets in the shortlist**, not the number of shortlists.

Each candidate is filtered **before** entering the shortlist: CVE history + count, last disclosure date, total historical bugs, patched count, last updated, changelog check (a security-fix release <30 days = HOT → dropped to fallback), VDP status, and fresh/hot/cold classification — **COLD** (no disclosure in 30+ days, no security-fix release in 30 days, low patched count) ranks best.

**Two pools per category:** primary (passed the filter) and fallback (dropped, with the reason listed). When the primary is exhausted, the next shortlist is built from the fallback (clearly marked + reason). When both pools have been fully audited → the `all targets have been audited` notification (print + Telegram) — informative only, not a block; the user may still generate again.

**Hunt dedupe:** a shortlist never repeats a target for no reason. Before a pick enters the shortlist, `wp-audit hunt` checks the audit history (`audits/<slug>-<version>/audit.json` — the same source as `wp-audit list` / `wp-audit history`) and fetches the latest released version from wordpress.org: already audited at the latest version → skipped, with the reason listed in the shortlist file under "Skipped by hunt dedupe", and the freed slot is backfilled from the pool so the shortlist still fills up; a newer version released since the last audit → included as a re-audit candidate; never audited → included. `--re-audit` forces already-audited slugs back in. If the version fetch fails, the candidate is **included** with a note ("latest version unknown") — a failed fetch never silently hides a target.

**Tracking:** every slug is recorded with category + status (queued / shortlisted / audited / clean / finding + severity) in per-category folders (`hunt/low/`, `hunt/medium/`, `hunt/high/`, `hunt/critical/` — shortlist files + status ledger) and the state file `hunt/state.json` (machine-readable mirror). Targets below the configured minimum installs (`hunt.min_installs`, default 0 = no minimum) are clearly flagged in the shortlist — the threshold is a user setting, never a block in the tool (rules relaxed, see "Strict gate"). The install band itself is chosen by category when the shortlist is built; the Patchstack ≥100 floor is enforced by the submission gate, not here.

---

## Strict gate (summary)

A new finding may become a Patchstack submission candidate only when **all** of these are true: lab **CONFIRMED** (not static-only), **substantive** impact, **CVSS ≥ 2.0** (or Zero Day), role **Unauthenticated / Subscriber / Customer** (Contributor only when the plugin is mVDP), plugin on the **latest version, ≥100 installs** (Patchstack minimum), **same-day duplicate check passed**, **not a never-submit pattern**, **clean freshness**, and **manual approval of the draft**. One failure = no submission. The CVSS threshold (`gate.min_cvss`, default 2.0 = Patchstack's published floor) and the Attack Complexity requirement (`gate.min_ac`, default "any") are user settings — set stricter values in your own config if you want fewer rejections. Verdict decisions:

- `SUBMIT-CANDIDATE` — all technical gates passed (the draft stays a DRAFT).
- `PARK` — parked in the ledger, to be discussed again later.
- `DISCLOSE-TO-VENDOR` — genuine + lab-CONFIRMED, but the Patchstack path is closed; the direct vendor disclosure path.
- `SKIP` — duplicate / dead chain.

Full details: `data/strict_gate.json`.

---

## Architecture overview

| Module | Task |
|---|---|
| `wpaudit/cli.py`, `wpaudit/config.py`, `wpaudit/utils.py` | Entry point, lab configuration, HTTP/curl helpers (download retry + resume Range) |
| `wpaudit/fetch.py` | wordpress.org metadata, Patchstack DB scrape, CVE (NVD, +WPScan when a token exists), freshness gate |
| `wpaudit/static.py`, `wpaudit/jsmine.py` | Download + extract zip, sweep sinks & entry points, static findings; JS bundle mining (all `.js` incl. minified, inline scripts, source maps → endpoints/nonces/secrets into `static.json` as `js_discovered`) |
| `wpaudit/diff.py`, `wpaudit/variants.py` | Patch-diff between versions, variant hunter (same pattern across all endpoints) |
| `wpaudit/profiler.py`, `wpaudit/matrix.py` | Plugin type → priority attack vectors (attack-vector matrix) |
| `wpaudit/enum.py`, `wpaudit/second_order.py`, `wpaudit/collaborator.py` | Nonce harvest, REST method×role matrix, AJAX enumeration, mass assignment, second-order tracker, SSRF collaborator |
| `wpaudit/lab.py`, `wpaudit/probes.py` | Local lab, dummy users/fixtures, single-curl probes (chaining DSL, control-pair, differential probing, probe recorder) |
| `wpaudit/binder.py`, `wpaudit/factory.py` | Mass-tactic binder (tactics → real endpoints, Stage 2), per-type object factory (fixtures per plugin type, Stage 2) |
| `wpaudit/sessions.py`, `wpaudit/replay.py`, `wpaudit/chains.py` | Per-role cookie jar + auto re-login, replay PoC from a finding folder, exploit-chain builder + impact prover |
| `wpaudit/stage3.py`, `wpaudit/wordlists.py`, `wpaudit/deps.py` | External-tool runner (leads only), wordlist harvesting from plugin code, JS dep audit via OSV API |
| `wpaudit/cvss.py`, `wpaudit/cvss_builder.py` | CVSS 3.1 base score calculator (Decimal, Roundup spec FIRST), interactive CVSS builder |
| `wpaudit/retest.py` | CVE re-test + retest mode |
| `wpaudit/verdict.py` | Per-item strict gate + decision + Patchstack draft + same-day `duplicate_check()` + automatic out-of-scope warnings |
| `wpaudit/report.py` | `report.md` + `audit.json` + ledger entry + `render_finding_folders()` (`results-<slug>/` structure) + `render_patchstack_draft()` per finding |
| `wpaudit/checkpoint.py`, `wpaudit/queue.py` | Checkpoint/resume per stage, one-by-one queue + resumable |
| `wpaudit/telegram.py`, `wpaudit/notify.py` | Telegram notifications (primary) + system-notification fallback |
| `wpaudit/toolconfig.py`, `wpaudit/doctor.py`, `wpaudit/selftest.py` | Config file, lab diagnosis, installation selftest |
| `wpaudit/ledger.py`, `wpaudit/hunt.py`, `wpaudit/stats.py`, `wpaudit/portfolio.py` | Ledger commands, COLD shortlist, scoreboard, portfolio export |
| `wpaudit/disclosure.py`, `wpaudit/hackerone.py`, `wpaudit/snapshot.py`, `wpaudit/wpcore.py` | Vendor disclosure draft, HackerOne trial-report tracker + WP-plugin-only scope gate (Automattic; other programs auto-rejected), lab snapshot/restore, lab WP version check + core checksum verification (`wpcore verify`, pre-audit check) |
| `wpaudit/settings.py`, `wpaudit/i18n.py`, `wpaudit/watchlist.py`, `wpaudit/init_wizard.py`, `wpaudit/maintenance.py` | Settings (severity focus, language, no_rate_limit, autodelete, tactics_budget), id/en message catalog, weak-candidate watchlist, `init` wizard, `clean`/`backup` |
| `wpaudit/bisect.py`, `wpaudit/cve_probe.py`, `wpaudit/html_report.py` | Version bisection, CVE-to-probe auto-mapping, `report.html` export (self-contained; contains hotspot heatmap + timeline) |
| `wpaudit/autopilot.py`, `wpaudit/digest.py`, `wpaudit/events.py` | Autopilot (hunt → queue → audit → retest → notify), daily digest, JSONL event log (`audits/events.jsonl`) |
| `wpaudit/round_report.py` | Round report: aggregates one audits directory into a summary markdown (per-target verdict, confirmed findings by severity, parked in ledger with ledger entry numbers, clean targets, unknown/unreadable audits) |
| `wpaudit/mutations.py`, `wpaudit/massprobe.py`, `wpaudit/exploits.py` | Mutation engine (chains to depth 3, streaming, Bloom dedup, 10k–132k budget), parallel mass-probing + triage, context-aware exploit template library |
| `wpaudit/timebox.py`, `wpaudit/resources.py`, `wpaudit/results_db.py`, `wpaudit/canaries.py`, `wpaudit/oob.py`, `wpaudit/narrative.py` | `--max-time`, low-RAM resource guard (3584 MB RAM), SQLite results, second-order canaries, lab-local OOB listener, attack narrative in reports |
| `wpaudit/hotspots.py`, `wpaudit/audit_diff.py`, `wpaudit/vault.py`, `wpaudit/timeline.py` | Hotspot map + HTML heatmap, two-audit diff, evidence vault (gzip), chronological timeline for the HTML report |
| `wpaudit/h1ready.py`, `wpaudit/bounty.py`, `wpaudit/destructive.py` | HackerOne readiness checker (program scope gate fires first: WP-plugin programs only), bounty estimator, destructive-probe guard (read-only by default, `--allow-destructive` lab-only) |
| `wpaudit/depgraph.py`, `wpaudit/fuzz.py`, `wpaudit/threatmodel.py`, `wpaudit/learn.py`, `wpaudit/compare.py`, `wpaudit/todo.py`, `wpaudit/skillgap.py`, `wpaudit/pdf_export.py` | Real in v1.1 (dependency graph, fuzzing, threat-model card, learn/compare, TODO queue, skill-gap analyzer, PDF export + finding card) |
| `data/*.json`, `data/*.yml`, `data/*.md` | Audit knowledge as data: patterns, matrices, probes, strict gate, canaries, semgrep ruleset, probe-chains, skills (35) |

Python **3.8+ stdlib only** — no external dependencies, runs on any Linux with Python 3.8+ (tested with Python 3.12 and 3.14). Code comments are in English so the tactics can be learned from the code. The verbose log uses **simple English** (short sentences, no unexplained jargon) so it's easy to follow while watching live.

---

## Data file guide

All audit knowledge lives in `data/` as JSON — add knowledge without changing code:

- **`data/patterns.json`** — static patterns: sinks, entry points, and hints about their guards. Adding one pattern = adding one JSON object with `id`, `kind`, `regex`/`grep`, and guard notes.
- **`data/attack_matrix.json`** — attack-vector matrix (77 vectors, 17 categories): each vector holds a hypothesis, the guard to look for, and the missing condition (hypothesis → guard → missing condition → variant). Used by `matrix.py` to order vectors per plugin type. Three vectors are still design-only, marked `"status": "planned"` (`abilities-mcp`, `multisite-tenant-isolation`, `business-logic-workflow` — no probes yet).
- **`data/plugin_profiles.json`** — plugin-type profiles (e.g. form, SEO, e-commerce) → priority vectors.
- **`data/probe_library.json`** — dynamic probe templates (4,393 probes): one probe = one curl (method, path, role, expected, control). Probes can declare `depends_on` (chaining DSL: nonce from step 1 → step 2), `positive_control` + `negative_control` (control-pair enforcement — a finding is not CONFIRMED if either control fails), and `extract` (grab variables from a response for the next step). Add a new probe by filling in the same fields; don't write multi-payload scripts.
- **`data/canaries.json`** — payload/canary library: curated payloads per class with lab-safe markers for reliable detection.
- **`data/probe_chains.json`** — probe chains (exploit-chain builder): two weak findings that chain into one bigger impact.
- **`data/semgrep-wp.yml`** — custom PHP/WP semgrep ruleset (missing cap check, missing nonce, echo superglobal, unserialize without allowed_classes, etc.) for Stage 3.
- **`data/strict_gate.json`** — the gate item list, the never-submit list, rejected CVSS patterns, in-scope roles, and the neutral thresholds (CVSS 2.0, AC any, 100 installs). Change the thresholds in `settings` (`gate.min_cvss` / `gate.min_ac`), not in `verdict.py` code; a setting you changed overrides this file.
- **`data/skills/`** — all 35 bug bounty/hunting skills codified as JSON (1,941 checklist items) + `skills_index.json`. Used by `skills.py` to map bug classes / vectors to the relevant skill.

Rules: data files may use a `"_notes"` field for comments. Never put any secret in the repo — the dummy lab password only exists in `config.py` with a clear LAB-ONLY comment, and is never used against a non-local host.

---

## Roadmap

### v1.1 — done in this round

- [x] **Tactics max is the true total** — `--tactics max` = **132,125** (72 templates × 12 operators, chained to depth 3); the old 99,999 cap is gone everywhere, including the test bound.
- [x] **P2 modules are real, not stubs** — fuzz execution (lab-only), threat-model card, learn mode, target comparison, dependency graph, skill-gap analyzer, TODO queue, PDF export (pure-stdlib PDF writer), guard-database auto-skip, wordlist persistence (`wpaudit/fuzz.py`, `threatmodel.py`, `learn.py`, `compare.py`, `depgraph.py`, `skillgap.py`, `todo.py`, `pdf_export.py`, `guarddb.py`, `wordlists.py`). The only remaining stub is **`sync`** (multi-device sync genuinely needs a server, and none exists — it answers with a clear message, exit 2, not fake results).
- [x] **Mass-tactic binder** (`wpaudit/binder.py`) wired into Stage 2 — tactics bind to real endpoints before running; multipart file-upload runner, `sink-unserialize` + `sink-csv` coverage, improved same-file heuristic, SSRF out-of-band listener, shortcode seeded fixtures.
- [x] **Per-type object factory** (`wpaudit/factory.py`) wired into Stage 2 — plugin-specific fixtures for dynamic probes.
- [x] **Plugin-type finder, no cap** — 16 types → **480 types** (402 plugin: 70 archetypes + 332 niches; 78 theme: 19 archetypes + 59 niches), two-level taxonomy (broad archetype + niche label), data-driven from WordPress.org categories/tags and CVE-corpus slugs. Every type has profiler keywords, a factory spec, and a bug-class mapping. This round finishes the finder — there is no planned expansion left.
- [x] **HackerOne mode is WordPress-plugin programs only** — the scope gate in `wpaudit/hackerone.py` / `h1ready.py` / `bounty.py` auto-rejects non-WordPress-plugin programs (Airbnb, PayPal, Shopify, GitLab are out of scope for this tool; only WP-plugin programs like Automattic are allowed). The trial-report tracker is unchanged: 3 pooled trial reports, refill on Triaged/Resolved, 90-day pause if all 3 are spent with no triage.
- [x] **Locale hooks wired** — user-facing strings go through `wpaudit/i18n.py`; English is the default, Indonesian renders only with `lang=id`. No Indonesian text in the public repo outside the locale data.
- [x] **Per-probe controls** — `data/probe_controls.json` (4,090 entries): `positive_control` / `negative_control` / `depends_on` on the probe data; a finding is not CONFIRMED if a control that ran failed.
- [x] **Real duplicate check** — the pre-submit check parses the actual Patchstack DB entry list (title, affected versions, entry link) and cross-checks matches against the local CVE corpus (23,287 CVEs). It still cannot see private or unpublished reports — a `possible-duplicate` match needs a human to open the linked entry.
- [x] **New attack vectors, all CVE-provenanced** — AI endpoints (17 probes), webhooks as their own vector class (incoming-auth + outgoing-SSRF, 9 probes), DOM/postMessage + timing (16 probes), email/session vectors (12 probes), multisite mode (21 checks: network-admin, subsite isolation, cross-subsite). Matrix is now **77 vectors**; 3 vectors remain design-only (`abilities-mcp`, `multisite-tenant-isolation`, `business-logic-workflow`).
- [x] **Audit from local ZIP / direct URL** — `wp-audit <path-to-zip>` / `--zip` / `--url` (including beta builds such as a Drive link), with a loud slug-mismatch warning when the extracted folder does not match the requested slug.
- [x] **Golden fixtures** — `data/golden-target/` (deliberately vulnerable sample plugin, 28 planted bugs with a manifest so the catch rate is measurable) and `data/golden-clean/` (deliberately clean sample plugin, for the false-positive rate). Lab-only, clearly marked as intentionally vulnerable/clean, never to be installed outside the local lab.
- [x] **Tier C promotion pass** — 21,014 checklist-only CVE descriptions mined for endpoint/param patterns; 176 promoted to Tier B probes. Tiers now A 857 / B 1,918 / C 20,837.
- [x] **Small correctness fixes** — doctor's MariaDB check now does a real MySQL-protocol handshake (no false-positive on a plain TCP listener); hotspot function column no longer shows `file:line` twice; dry-run probe labels disambiguated.
- [x] **Patchstack draft validator** — `wp-audit draft-check` validates a generated draft against Patchstack's required fields (title, description, PoC, impact, CVSS, affected versions, fixed version) and reports exactly which are missing.
- [x] **Coverage statement per audit** — every report states what was NOT tested and why; a "NO FINDING" never reads as "100% safe".
- [x] **WordPress core checksum verification** — `wp-audit wpcore verify` checks lab core files against wordpress.org checksums; warns, never blocks.
- [x] **Patchstack submission tracker** (`wpaudit/submissions.py`) — ships EMPTY by default; records live only in the user's local state dir (`~/.config/wp-audit/submissions.json`), never in the repo.
- [x] **Lab compatibility pre-check** (`wpaudit/compat.py`) — warns about missing WP/PHP versions or dependencies and auto-installs what it can (lab-only), then continues the audit; unresolvable gaps go into the coverage statement.
- [x] **Audit presets** — `quick` (10,000 tactics, core vectors) / `full` (default 50,000) / `deep` (132,125, all vectors), chosen at the end of the menu-driven audit flow, replacing the old numeric tactics prompt. CLI `--tactics N|max` is unchanged.
- [x] **update-db regenerates all four derived artifacts** — after a corpus refresh, probes, payloads, exploits, AND vectors are re-derived atomically (rebuild in temp, swap only on success, rollback on failure); `update-db --refresh` prints before → after counts for all four. Live counts: **4,393 probes, 1,517 payloads, 134,400 exploits, 77 vectors**.
- [x] **Lab profiles** — `lab up --profile woocommerce/multisite/lms` pre-installs the common dependencies for that profile.
- [x] **Full JS bundle mining** (`wpaudit/jsmine.py`, part of Stage 1 static) — mines ALL JavaScript in the target: every `.js` asset including minified bundles, inline `<script>` blocks in PHP templates, and `.map` source maps. Extracts AJAX actions, REST routes, fetch/XHR URLs, nonces, DOM XSS sinks, postMessage listeners + origin checks, prototype pollution sinks, client-side redirects, hardcoded secrets, client-side logic flaws, third-party scripts/CDNs + missing SRI, `wp_localize_script` / PII data, browser-storage secrets, and vulnerable JS library versions. Findings feed the static summary AND the probe plan.
- [x] **Hunt dedupe** — `wp-audit hunt` skips slugs already audited unless a new version was released since the last audit (`--re-audit` overrides).
- [x] **Round report generator** (`wpaudit/round_report.py`) — `wp-audit round-report [audits-dir]` aggregates a whole round into one summary markdown (per-target verdict, confirmed findings by severity, parked in ledger with ledger entry numbers, clean targets, unknown/unreadable audits).
- [x] **Doctor corpus-integrity check** — `wp-audit doctor` now runs **9 checks** (banner, menus, info-block counts, info-block format, narrow widths, key parser, ui helpers, windowing, corpus integrity); a corrupt or truncated probe library / CVE corpus fails loudly.
- [x] **CVE mining** — mine every public WordPress CVE (NVD, WPScan, Patchstack, ExploitDB, Wordfence, WPVulnerability) into probes + payloads + exploits, CVE ID kept as provenance. Corpus merged: 23,612 records / 23,287 real CVE IDs in the shipped snapshot `data/cve_corpus.sqlite3.gz.b64` (4 chunk files); real `wp-audit update-db` command built.
- [x] **Thousands-scale probe/payload/exploit libraries** — the CVE corpus merged into `data/`, stored in SQLite and streamed: 4,393 probes, 1,517 distinct payloads, 134,400 exploits.
- [x] **Systematic fuzzing** (`wpaudit/fuzz.py`) — real execution on top of the mutation engine + massprobe: `plan_fuzz` builds the plan, `run_fuzz` executes it against the local lab only (one curl per request, 60/min cap, checkpointing, triage of interesting responses).
- [x] **Guard database auto-skip** — probes whose guard signature was already confirmed dead are skipped before they run (`guarddb.should_skip_probe` / `filter_probes`, wired into `probes.run_plan` and `massprobe.run_mass_probes`); learning a guard from audit results is still manual via `guard learn`.
- [x] **Threat-model card, learn mode, target comparison, dependency graph, skill-gap analyzer, TODO queue, PDF export** — all real (`wpaudit/threatmodel.py`, `learn.py`, `compare.py`, `depgraph.py`, `skillgap.py`, `todo.py`, `pdf_export.py` — the PDF writer is pure stdlib, hand-built PDF objects).
- [x] **License: Apache 2.0 from v1.1 onward** — v0.1.0 was MIT; from v1.1 the project is Apache License 2.0 (forward-only — already-published MIT versions stay MIT).

### v1.2 — planned

- [ ] **Auto lab profiles (P0)** — the lab shapes itself to the target instead of the operator picking a profile by hand.
  - **Detection (at hunt/shortlist time, confirmed at Stage 1; no lab needed):** the metadata the hunt already fetches — wordpress.org tags/categories + plugin-type profiler (480 types) — classifies the target and its profile need before any audit runs, so the shortlist itself shows the needed profile (`woocommerce` in tags/categories → `woocommerce` profile; `learnpress` / `lifterlms` / `tutor` → `lms` profile; multisite plugins → `multisite` profile). Stage 1 confirms it from the target's actual `Requires Plugins:` header.
  - **Selective auto-apply (before dynamic probes):** reuses the compat pre-check installer (wp-cli, lab-only). Only the detected profile(s) are applied, never all of them: a kitchen-sink lab wastes setup time on every audit and changes what the probes measure. The lab is stateful — once a profile is installed it stays for the next target that needs it.
  - **Bulk hunts / queue:** targets are grouped by detected profile so the lab is set up once per group instead of once per target.
  - **Multisite is gated, never silent:** converting the lab into a network is semi-permanent (going back needs a snapshot restore) and changes role/user handling and activation scope, so it applies only when the target genuinely needs it. Detection always runs first (profiler + `Requires Plugins` + tags): if the target is a multisite plugin, a confirmation prompt appears — once per lab conversion, not once per audit. The GUI has an **"Allow multisite auto"** checkbox (setting `lab.allow_multisite_auto`, CLI `--allow-multisite-auto`): when ON, detection still runs but a multisite result converts the lab automatically with no prompt; when OFF (default), the prompt asks first. A snapshot is taken before converting.
  - **Profile interaction rules:** WooCommerce + LMS coexist (only two LMS plugins conflict with each other — overlapping course types and roles). Multisite + WooCommerce/LMS still runs, but on a network: per-site roles and activation scope differ from single-site, so results are read as network results, not single-site results.
  - **Off switch:** `lab.auto_profiles` setting (default ON) + `--skip-profile-auto` per run. Detection misses (undeclared dependencies) are still caught by the compat pre-check and recorded in the coverage statement — never silently skipped.
  - **GUI surfacing:** the Lab screen shows "Detected profile: WooCommerce (auto)" with the auto-apply toggle, and queue runs show an "Applying <profile> profile…" step.
- [ ] **Web GUI implementation (P0)** — the local-only GUI from the concept (dashboard, audit runner with live log, results browser, ledger, hunt queue, lab, corpus, settings), stdlib-only server on `127.0.0.1`, CLI stays the brain and source of truth. Includes the **Shortlist builder** (Hunt screen): install-category picker, cold/type/severity filters, per-candidate profile chips, add to queue grouped by detected profile — the same hunt engine as the CLI. Milestones M1 prototype → M2 full → M3 polish.
- [ ] **v1.2 candidates (P1)** — the three design-only vectors (`abilities-mcp`, `multisite-tenant-isolation`, `business-logic-workflow`) and watch mode. Multi-device sync stays out of scope: it genuinely needs a server, and none exists.

### Honestly still stub / planned (not done)

- [ ] **Multi-device sync** (`wpaudit/sync.py`) — honest stub: it genuinely needs a server, and none exists. Answers with a clear message, exit 2, never fake results.
- [ ] **Three planned vectors** (design only, no probes yet) — `abilities-mcp`, `multisite-tenant-isolation`, `business-logic-workflow`, marked `"status": "planned"` in `data/attack_matrix.json`.
- [ ] **Watch mode** — design exists; not implemented in this round.

### Design rule (not a feature)

- **The ledger is a parking lot, not a retest queue.** There is no ledger-retest feature by design: the hunter re-tests parked ledger findings himself during a hunt, and the ledger starts EMPTY before a hunt.

---

## Testing

Test this tool **only in your own local lab** (local WordPress with dummy data). Never point probes at live sites or other people's sites — the dynamic phase rejects non-localhost hosts unless `--allow-remote-lab` is used explicitly.

Safe checks you can run any time (no lab, no execution):

- Syntax check: `bash -n`, `python3 -m py_compile`.
- Pure-function unit tests with dummy data (CVSS calculation, parser, template rendering): `python3 -m unittest discover -s tests`.
- Inspect `--help` / `--version` / `--dry-run` output (dry-run only prints the plan — it executes nothing).
- Config parsing (`wp-audit config`).
- Headless CLI self-test: `wp-audit doctor` (renders all menus at 80×24 + 120×40, without executing probes).

**How to test end-to-end (needs a local lab):**

```sh
cd ~/wp-audit
./wp-audit --version
./wp-audit --dry-run hello-dolly   # plan only, no execution
wp-audit lab up                    # start the lab (OK! if already running)
./wp-audit --static-only hello-dolly
./wp-audit hello-dolly             # first full audit (lab-only)
```

---

## Limitations

- **The Patchstack scraper is fragile.** The Patchstack DB page can change shape at any time. The scraper now parses the actual vulnerability-history entry list (title, affected versions, entry link) and cross-checks matches against the local CVE corpus — but if the entry list cannot be parsed, the duplicate check falls back to counts only and records that in `verdict.json` (`entries_error` / `entries_partial`); if the whole scrape fails, `fetch.py` records the failure in `fetch.json` and the audit continues with the data it has. A failed or partial scrape means a manual look at Patchstack is needed before a submission decision.
- **Dynamic is lab-only.** Probes only run against localhost. There is no support for auditing live sites, and there must not be.
- **Manual approval for submission.** The tool only creates drafts. Submission, vendor disclosure, and adding entries to the ledger remain your decisions.
- **Automatic `install_plugin` is still experimental.** Installing plugins into the lab via the tool is not yet stable across all WP versions; if it fails, install manually from the zip then re-run the dynamic phase.
- **Systematic fuzzing = massprobe + fuzz execution.** `wpaudit/fuzz.py` now executes its plan against the local lab only (one curl per request, 60/min cap, checkpointing, triage); systematic fuzzing also lives via the mutation engine + massprobe (thousands of parallel probes + triage). ffuf + wordlists enter Stage 3 gradually, and per-target wordlists persist in `hunt/wordlists/<slug>.txt`. The probe library holds hand-written probes per pattern.
- **The guard database is already real.** `wpaudit/guarddb.py` stores guards/false positives per plugin and Stage 1 skips static findings already marked (`guard learn` / `guard list`); what's not there yet: automatic learning from audit results (still manual via `guard learn`).
- **HackerOne mode is WordPress-plugin programs only, and it is real.** The scope gate auto-rejects non-WordPress-plugin programs; the trial-report tracker (`wpaudit/hackerone.py`) is real: 3 allowance, refill on Triaged/Resolved, 90-day pause — but the initial state must be verified against the HackerOne banner. `h1-ready` checks H1 draft readiness (trial budget, scope, duplicates, evidence) — PARK findings (static-only) do NOT count as lab-confirmed. Multi-device sync stays an honest stub because it needs a server, and watch mode is design-only.
- **The duplicate check cannot prove there are no private duplicates.** It checks the actual published Patchstack entries (plus the local CVE corpus and the NVD/WPScan feed) and reports matched entries with links — but it cannot see private or unpublished reports, entries the DB page does not expose (a partial/truncated list), or a same-day report filed after the check ran. A `possible-duplicate` match still needs a human to open the linked entry and confirm it. Speed (proof → draft in the same session) remains the main defense against a same-day duplicate.
- **Downloads through the proxy sometimes get cut off.** `download_binary()` uses retry (5x) + resume Range + Content-Length verification + zip validation; if the proxy keeps cutting off, try again later.
- **The dynamic phase has only been tested against the local lab.** Snapshot/restore has not been tested against a real MariaDB in all environments.
- **Resilient to restarts.** The tool never relies on `/tmp` for state — checkpoints are written inside the audit folder, so an interrupted audit is continued via `wp-audit resume <slug>`, not restarted from scratch.
---

## Contributing

The most valuable contribution is **new audit knowledge as data files** — you don't need to know Python to add a vector, probe, or plugin profile. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [wiki Contributing page](docs/wiki/Contributing.md).

Quick rules:

- One vector = one JSON object in `data/attack_matrix.json` (unique kebab-case `id`, in-scope roles only, `never_submit: true` for always-rejected classes, `"status": "planned"` for designs not yet implemented).
- One probe = one curl in `data/probe_library.json` (method, path, role, expected, control). Don't write multi-payload scripts.
- Never put a secret in the repo. Never claim a stub is done — stubs return a v1.1 message, not fake results.

---

## FAQ

**Do I need an API key?**
No. Everything works without one. A WPScan token is optional (Stage 3 CVE enrichment); without it, WPScan is auto-skipped with a one-line note, never an error.

**Does it submit findings to Patchstack or HackerOne?**
Never. It writes a draft Patchstack report per finding that passes the strict gate. Submission, vendor disclosure, and ledger entries are your decisions. HackerOne mode in wp-audit covers WordPress plugins that run in the local lab only (example: Automattic). Other programs (Airbnb, PayPal, Shopify, GitLab, and any non-WordPress target) are automatically rejected.

**Can I audit a live site?**
No. Probes run against localhost only. `--allow-remote-lab` exists for a remote lab you own, and it forces rate limiting ON and asks for interactive confirmation.

**Why did my audit find nothing?**
No `results-<slug>/` folder means 0 findings — the audit was clean for the strict gate. The report in `audits/<slug>-<version>/` still explains what was checked. Weak signals are parked in the ledger, not inflated into findings.

**How long does an audit take?**
As long as it takes — the mutation engine can run thousands of tactics and probes per audit, with checkpoints so you can resume. Use `--max-time 30m` to time-box, or `--tactics 20000` for a smaller budget.

**What is `wp-audit update-db`?**
The CVE-corpus refresh command. `wp-audit update-db` reports data-file ages + corpus counts; `--refresh` fetches fresh NVD data and rebuilds the corpus; `--refresh --offline` verifies the shipped snapshot with no network. See [CVE mining & `update-db`](#cve-mining--update-db).

**Where do I learn more?**
The [wiki](docs/wiki/Home.md) has a quickstart, a full command reference, and per-stage guides. The verbose log (`progress.log` in each audit folder) is written in simple English so you can follow an audit live.

---

## License

Apache License 2.0 — see `LICENSE`. Copyright 2026 21xthSerenade.

Note: v0.1.0 was released under the MIT License; from v1.1 onward the project is licensed under Apache License 2.0. The change is forward-only — already-published MIT versions stay MIT.
