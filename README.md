# wp-audit

[![Version](https://img.shields.io/badge/version-0.1.0-blue)](https://github.com/21xthSerenade/wp-audit/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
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
| **Brain** | 35 bug-bounty skills codified as data (1,941 checklist items) + 74 hypothesis-first attack vectors | Signature list |
| **Proof** | One curl per probe, control pairs, lab-confirmed findings only | Scanner output |
| **Scale** | 132,125 unique tactics from a mutation engine, 50,400 exploits, 1,517 payloads, 4,163 probes, 23,287 CVEs mined | Fixed probe set |
| **Verdict** | Strict gate (CVSS ≥ 6.5, role check, same-day duplicate check) before anything is a candidate | Raw severity |
| **Honesty** | Scanner leads are **leads, not findings** — every lead must be probe-confirmed | — |
| **Footprint** | Python 3.8+ stdlib only. No dependencies to install, no API key required | — |

**Live counts** (computed from the data files at startup, never hardcoded — `wp-audit doctor` verifies them):

| Knowledge | Count |
|---|---|
| External tools (Stage 3) | 36 |
| Dynamic probes (one curl each) | 4,163 |
| Exploit templates | 50,400 |
| Distinct payloads | 1,517 |
| Unique tactics (mutation engine) | 132,125 |
| Attack vectors | 74 |
| Skills codified as data | 35 (1,941 checklist items) |
| CVEs mined into the repo | 23,287 |

---

## Feature highlights

- **4-stage audit** — static analysis, lab probes, external-tool leads, retest. Each stage records its own time and counts; the report carries a per-stage summary.
- **Hypothesis-first attack vectors** — every vector is *hypothesis → guard → missing condition → variant*, ordered per plugin type by the attack-vector matrix (`data/attack_matrix.json`).
- **Mutation engine** (`wpaudit/mutations.py`) — base tactic templates per CWE × mutation operators (case flip, single/double URL-encoding, Unicode, null byte, whitespace/separator variants, numeric ID shifts, param-name variants, order permutations, quote variants), chained to depth 3. Total unique tactic space: **132,125**; per-run budget `--tactics N` / `--tactics max` (1–99,999, default 50,000). Streaming generation — never all in RAM.
- **Mass probing** (`wpaudit/massprobe.py`) — thousands of probes per audit with progress + ETA, checkpoints, per-probe timeouts, parallel execution on localhost, and triage that condenses thousands of responses into an "interesting" list via canaries + anomaly detection.
- **Mass-tactic binder** (`wpaudit/binder.py`, wired into Stage 2) — binds generated tactics to the target's real endpoints instead of firing them blindly: tactic families are matched to discovered routes/params, screen probes confirm reachability, and only bound tactics run in full.
- **Per-type object factory** (`wpaudit/factory.py`, wired into Stage 2) — builds the plugin-specific objects a probe needs (forms, products, courses, …) from the plugin-type profile, so dynamic probes don't fail for lack of a fixture.
- **Context-aware exploits** (`wpaudit/exploits.py`) — exploit template library parameterized by target context (endpoint, param, role, sink). Payloads differ by sink context: HTML attribute, JS string, SQL, shell, and header contexts each get their own payload set.
- **Second-order canary tracking** — every stored payload gets a unique canary ID, so the tool knows exactly which payload fired and where.
- **Lab-local OOB detection** — a listener on 127.0.0.1 only, for blind SSRF/XSS/XXE.
- **Strict gate** — lab CONFIRMED + substantive impact + CVSS ≥ 6.5 with AC:L (or Zero Day) + in-scope role + latest version + same-day duplicate check + not a never-submit pattern + manual approval. One failure = no submission. Decisions: `SUBMIT-CANDIDATE`, `PARK`, `DISCLOSE-TO-VENDOR`, `SKIP`.
- **Patch-diff & variant hunter** — compare two versions to spotlight security changes, then hunt the same pattern across every endpoint.
- **CVE re-test** — verify historical CVE fixes in code and re-probe them.
- **Resume & checkpoints** — a checkpoint is written at every stage/step inside the audit folder, so an interrupted audit continues with `wp-audit resume <slug>` instead of restarting.
- **Hunt shortlist** — `wp-audit hunt` builds COLD targets (no disclosure in 30+ days, no security-fix release in 30 days) ranked by installs, CVE history, changelog traps, and VDP status.
- **HackerOne readiness** — trial-report tracker (3 pooled trial reports, refill on Triaged/Resolved, 90-day pause) and `h1-ready` checks before a draft is written.
- **Telegram notifications** — every lab-confirmed finding arrives with its evidence files; test and summary messages auto-delete after a configurable delay. A notification failure never fails an audit.
- **Terminal-friendly CLI** — interactive menu with an adaptive banner (large/medium/compact by width, mini banner + ellipsis truncation on narrow terminals), live info block, color-coded output, and `wp-audit doctor` — an 8-check headless self-test that renders every menu at 80×24, 120×40, and narrow widths without executing anything.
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
  static.json     # static findings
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
- **Scale reached:** the corpus is stored in SQLite and streamed (never all in RAM), so a low-memory machine can still run it. The merged libraries are **4,163 probes, 1,517 distinct payloads, 50,400 exploits** (see the counts table above — all computed live from the data files).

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

# Tactic budget (mutation engine, range 1-99,999; default 50,000)
wp-audit --tactics 20000 akismet
wp-audit --tactics max akismet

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
```

### HackerOne & bounty helpers

```sh
# HackerOne readiness: check readiness before drafting an H1 report
wp-audit h1-ready audits/results-akismet/low/S1
wp-audit h1-ready akismet S1 --program automattic

# Bounty estimator (ESTIMATE only, not a payout promise)
wp-audit bounty automattic medium
wp-audit bounty gitlab critical --cvss 9.8
```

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

# P2 (v1.1 stubs — commands answer with the design, not fake results):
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

**Severity focus (Low/Medium/High/Critical/Zero Day):** repo default is **ALL ON**. This repo is public — the default must make sense for everyone. Example personal setup: **Low OFF, Medium+ ON** — set it in your own config file (not in the repo). Focus controls hunt ranking, probe order, and in-focus vs parked labels — **not blocking**: findings are still recorded and strict-gate evaluated as usual. Per-run override: `--severity medium+` (or `low,high`, `all`).

**Rate limit:** default **OFF** = no throttling, because the default lab is localhost. **ON = rate limiting on (throttling active).** **Safety override:** with `--allow-remote-lab`, rate limiting is **forced ON** whatever the settings say, with a printed note. The setting is stored in the config file as `no_rate_limit` (`true` = OFF, `false` = ON); use `settings set rate_limit on|off` or the settings menu — both use the positive form, ON means throttling.

**Language (`language`):** default **`en`**. `en` = everything in English. `id` = **ONLY** three things become Indonesian: the verbose log language, the menu language, and `manual-test.md`. Everything else (audit report, documentation, PoC, technique, Telegram finding messages) stays English. The `--lang id|en` flag overrides per run.

**Telegram auto-delete (`telegram_autodelete_seconds`):** default **60** seconds for non-finding notifications (see the lifecycle above).

**Tactic budget (`tactics_budget`):** default **50,000** (range 1–99,999; `--tactics max` = 99,999).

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

**Tracking:** every slug is recorded with category + status (queued / shortlisted / audited / clean / finding + severity) in per-category folders (`hunt/low/`, `hunt/medium/`, `hunt/high/`, `hunt/critical/` — shortlist files + status ledger) and the state file `hunt/state.json` (machine-readable mirror). Targets below 100K installs are clearly marked in the shortlist — the 100K+ audit preference applies as guidance only, not a block in the tool (rules relaxed, see "Strict gate").

---

## Strict gate (summary)

A new finding may become a Patchstack submission candidate only when **all** of these are true: lab **CONFIRMED** (not static-only), **substantive** impact, **CVSS ≥ 6.5 with AC:L** (or Zero Day), role **Unauthenticated / Subscriber / Customer** (Contributor only when the plugin is mVDP), plugin on the **latest version, ≥100 installs** (Patchstack minimum — the tool rule has been RELAXED: the 100K+ preference is info only, not a block), **same-day duplicate check passed**, **not a never-submit pattern**, **clean freshness**, and **manual approval of the draft**. One failure = no submission. Verdict decisions:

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
| `wpaudit/static.py` | Download + extract zip, sweep sinks & entry points, static findings |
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
| `wpaudit/disclosure.py`, `wpaudit/hackerone.py`, `wpaudit/snapshot.py`, `wpaudit/wpcore.py` | Vendor disclosure draft, HackerOne trial-report tracker, lab snapshot/restore, lab WP version check |
| `wpaudit/settings.py`, `wpaudit/i18n.py`, `wpaudit/watchlist.py`, `wpaudit/init_wizard.py`, `wpaudit/maintenance.py` | Settings (severity focus, language, no_rate_limit, autodelete, tactics_budget), id/en message catalog, weak-candidate watchlist, `init` wizard, `clean`/`backup` |
| `wpaudit/bisect.py`, `wpaudit/cve_probe.py`, `wpaudit/html_report.py` | Version bisection, CVE-to-probe auto-mapping, `report.html` export (self-contained; contains hotspot heatmap + timeline) |
| `wpaudit/autopilot.py`, `wpaudit/digest.py`, `wpaudit/events.py` | Autopilot (hunt → queue → audit → retest → notify), daily digest, JSONL event log (`audits/events.jsonl`) |
| `wpaudit/mutations.py`, `wpaudit/massprobe.py`, `wpaudit/exploits.py` | Mutation engine (chains to depth 3, streaming, Bloom dedup, 10k–99k budget), parallel mass-probing + triage, context-aware exploit template library |
| `wpaudit/timebox.py`, `wpaudit/resources.py`, `wpaudit/results_db.py`, `wpaudit/canaries.py`, `wpaudit/oob.py`, `wpaudit/narrative.py` | `--max-time`, low-RAM resource guard (3584 MB RAM), SQLite results, second-order canaries, lab-local OOB listener, attack narrative in reports |
| `wpaudit/hotspots.py`, `wpaudit/audit_diff.py`, `wpaudit/vault.py`, `wpaudit/timeline.py` | Hotspot map + HTML heatmap, two-audit diff, evidence vault (gzip), chronological timeline for the HTML report |
| `wpaudit/h1ready.py`, `wpaudit/bounty.py`, `wpaudit/destructive.py` | HackerOne readiness checker, bounty estimator, destructive-probe guard (read-only by default, `--allow-destructive` lab-only) |
| `wpaudit/depgraph.py`, `wpaudit/fuzz.py`, `wpaudit/threatmodel.py`, `wpaudit/learn.py`, `wpaudit/compare.py`, `wpaudit/todo.py`, `wpaudit/sync.py`, `wpaudit/skillgap.py`, `wpaudit/pdf_export.py` | Honest v1.1 stubs (dependency graph, fuzzing, threat-model card, learn/compare, TODO queue, multi-device sync, skill-gap analyzer, PDF export + finding card) — commands return a v1.1 message, not fake results |
| `data/*.json`, `data/*.yml`, `data/*.md` | Audit knowledge as data: patterns, matrices, probes, strict gate, canaries, semgrep ruleset, probe-chains, skills (35) |

Python **3.8+ stdlib only** — no external dependencies, runs on any Linux with Python 3.8+ (tested with Python 3.12 and 3.14). Code comments are in English so the tactics can be learned from the code. The verbose log uses **simple English** (short sentences, no unexplained jargon) so it's easy to follow while watching live.

---

## Data file guide

All audit knowledge lives in `data/` as JSON — add knowledge without changing code:

- **`data/patterns.json`** — static patterns: sinks, entry points, and hints about their guards. Adding one pattern = adding one JSON object with `id`, `kind`, `regex`/`grep`, and guard notes.
- **`data/attack_matrix.json`** — attack-vector matrix (74 vectors, 17 categories): each vector holds a hypothesis, the guard to look for, and the missing condition (hypothesis → guard → missing condition → variant). Used by `matrix.py` to order vectors per plugin type. P2 vectors are marked `"status": "planned"` (design only).
- **`data/plugin_profiles.json`** — plugin-type profiles (e.g. form, SEO, e-commerce) → priority vectors.
- **`data/probe_library.json`** — dynamic probe templates (4,163 probes): one probe = one curl (method, path, role, expected, control). Probes can declare `depends_on` (chaining DSL: nonce from step 1 → step 2), `positive_control` + `negative_control` (control-pair enforcement — a finding is not CONFIRMED if either control fails), and `extract` (grab variables from a response for the next step). Add a new probe by filling in the same fields; don't write multi-payload scripts.
- **`data/canaries.json`** — payload/canary library: curated payloads per class with lab-safe markers for reliable detection.
- **`data/probe_chains.json`** — probe chains (exploit-chain builder): two weak findings that chain into one bigger impact.
- **`data/semgrep-wp.yml`** — custom PHP/WP semgrep ruleset (missing cap check, missing nonce, echo superglobal, unserialize without allowed_classes, etc.) for Stage 3.
- **`data/strict_gate.json`** — thresholds (CVSS 6.5, AC:L, 50,000 installs), the never-submit list, rejected CVSS patterns, in-scope roles, and the gate item list. Change gate numbers here, not in `verdict.py` code.
- **`data/skills/`** — all 35 bug bounty/hunting skills codified as JSON (1,941 checklist items) + `skills_index.json`. Used by `skills.py` to map bug classes / vectors to the relevant skill.

Rules: data files may use a `"_notes"` field for comments. Never put any secret in the repo — the dummy lab password only exists in `config.py` with a clear LAB-ONLY comment, and is never used against a non-local host.

---

## Roadmap

### v1.1 — done in this round

- [x] **Mass-tactic binder** (`wpaudit/binder.py`) wired into Stage 2 — tactics bind to real endpoints before running.
- [x] **Per-type object factory** (`wpaudit/factory.py`) wired into Stage 2 — plugin-specific fixtures for dynamic probes.
- [x] **Narrow-terminal CLI fix** — mini banner + ellipsis truncation; `wp-audit doctor` now runs **8 checks** (banner, menus, info-block counts, info-block format, narrow widths, key parser, ui helpers, windowing).
- [x] **Rate-limit positive polarity** — the setting reads "Rate limit ON = throttling active" everywhere; stored key `no_rate_limit` kept as an alias.
- [x] **Test suite green** — the previously failing mutation-count test fixed; run `python3 -m unittest discover -s tests` to verify.

### v1.1 — upcoming

- [x] **CVE mining** — mine every public WordPress CVE (NVD, WPScan, Patchstack, ExploitDB, Wordfence, WPVulnerability) into probes + payloads + exploits, CVE ID kept as provenance. Corpus merged: 23,612 records / 23,287 real CVE IDs in the shipped snapshot `data/cve_corpus.sqlite3.gz.b64` (4 chunk files); real `wp-audit update-db` command built.
- [x] **Thousands-scale probe/payload/exploit libraries** — the CVE corpus merged into `data/`, stored in SQLite and streamed: 4,163 probes, 1,517 distinct payloads, 50,400 exploits.
- [ ] **Systematic fuzzing** (`wpaudit/fuzz.py`) — real `plan_fuzz` execution on top of the mutation engine + massprobe.
- [ ] **Guard database auto-learning** — learn false positives from audit results automatically (today: manual via `guard learn`).
- [ ] **Watch mode, HackerOne mode, PDF export, multi-device sync, skill-gap analyzer, TODO queue** — designs exist as honest stubs; commands return a v1.1 message, not fake results.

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

- **The Patchstack scraper is fragile.** The Patchstack DB page can change shape at any time; if the scrape fails, `fetch.py` records the failure in `fetch.json` and the audit continues with the data it has — check Patchstack manually before a submission decision.
- **Dynamic is lab-only.** Probes only run against localhost. There is no support for auditing live sites, and there must not be.
- **Manual approval for submission.** The tool only creates drafts. Submission, vendor disclosure, and adding entries to the ledger remain your decisions.
- **Automatic `install_plugin` is still experimental.** Installing plugins into the lab via the tool is not yet stable across all WP versions; if it fails, install manually from the zip then re-run the dynamic phase.
- **Systematic fuzzing = massprobe.** `wpaudit/fuzz.py` is still an honest stub (real `plan_fuzz`, execution not yet) — but systematic fuzzing already lives via the mutation engine + massprobe (thousands of parallel probes + triage). ffuf + wordlists enter Stage 3 gradually. The probe library holds hand-written probes per pattern.
- **The guard database is already real.** `wpaudit/guarddb.py` stores guards/false positives per plugin and Stage 1 skips static findings already marked (`guard learn` / `guard list`); what's not there yet: automatic learning from audit results (still manual via `guard learn`).
- **Watch / HackerOne mode / learn / compare / threat-model / depgraph / todo / sync / skillgap / PDF (v1.1).** Stubs + designs exist — commands return a clear v1.1 message, not fake results. The HackerOne trial-report tracker (`wpaudit/hackerone.py`) is already real: 3 allowance, refill on Triaged/Resolved, 90-day pause — but the initial state must be verified against the HackerOne banner. `h1-ready` checks H1 draft readiness (trial budget, scope, duplicates, evidence) — PARK findings (static-only) do NOT count as lab-confirmed.
- **The duplicate check cannot prove there are no private duplicates.** Public checks only rule out duplicates already published — speed (proof → draft in the same session) remains its main defense.
- **Downloads through the proxy sometimes get cut off.** `download_binary()` uses retry (5x) + resume Range + Content-Length verification + zip validation; if the proxy keeps cutting off, try again later.
- **The dynamic phase has only been tested against the local lab.** Snapshot/restore has not been tested against a real MariaDB in all environments. Doctor can false-positive "MariaDB running" if another process is listening on port 3306.
- **Resilient to restarts.** The tool never relies on `/tmp` for state — checkpoints are written inside the audit folder, so an interrupted audit is continued via `wp-audit resume <slug>`, not restarted from scratch.
- **Hotspot map: the function column still uses file:line.** When the static engine doesn't give a function/handler name, the hotspot row shows `file:line` twice (file + function) — cosmetic, the scores and ranking are still correct.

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
Never. It writes a draft Patchstack report per finding that passes the strict gate. Submission, vendor disclosure, and ledger entries are your decisions.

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

MIT — see `LICENSE`. Copyright 2026 21xthSerenade.
