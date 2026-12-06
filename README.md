# wp-audit

Audit WordPress plugins / themes in a way that is **deterministic, with no AI, no mandatory API key** — all audit knowledge is embedded as code + local data files. Built so audits can run any time, without depending on an AI assistant — all audit knowledge is embedded as code + local data files.

One command runs the full flow:

```
wp-audit <slug>   # fetch → static → dynamic (lab) → verdict → report
```

The result: `fetch.json`, `static.json`, `dynamic.json`, `verdict.json`, `report.md`, and `audit.json` in `audits/<slug>-<version>/`. If there are findings, per-finding results are written to `results-<slug>/` (see [Result folder structure](#result-folder-structure)). Findings that pass the strict gate get a **draft** Patchstack report — a draft only: submission stays manual and must be approved by Arief. This tool **never submits on its own**, never contacts vendors, and never touches live sites.

This repo is **PUBLIC** (approved by Arief 2026-12-06).

## Runtime: Ubuntu proot on the phone (primary), Termux + VM (fallback)

The primary runtime is **Ubuntu via proot-distro on the phone** — closer to Kali than plain Termux. Termux is kept alive (wakelock, locked in recent apps, unrestricted battery) because proot runs on top of it, and the WordPress lab stays in the Termux home (`/data/data/com.termux/files/home/wordpress`, visible from inside proot). The scripts detect their own environment (proot Ubuntu vs Termux vs VM) and adjust paths/commands. Python 3 is the orchestrator language in all environments (stdlib only, no dependencies).

## Installation

### One-line installer (fastest)

```sh
curl -fsSL https://raw.githubusercontent.com/21xthSerenade/wp-audit/main/scripts/install.sh | bash
```

The installer (`scripts/install.sh`) detects proot Ubuntu / Termux / VM, checks python3 + git, clones (or updates) the repo to `~/wp-audit`, symlinks `wp-audit` to `~/bin`, then runs `scripts/install-tools.sh --check` (check only — tools are not installed automatically; add `--with-tools` for a full install). Safe: no hardcoded tokens, `set -euo pipefail`, and asks for confirmation before overwriting an old installation. After that:

```sh
wp-audit init     # first-time setup wizard (lab, Telegram, severity, WPScan)
wp-audit lab up   # start the lab (OK! if already running)
```

### Ubuntu proot on the phone (primary, manual)

```sh
# Inside proot Ubuntu:
proot-distro login ubuntu

# 1. Base packages
apt update && apt install -y python3 git curl unzip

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

### Plain Termux (fallback)

```sh
pkg update && pkg install -y python git
git clone https://github.com/21xthSerenade/wp-audit.git ~/wp-audit
cd ~/wp-audit
chmod +x wp-audit lab/lab-up.sh
bash lab/lab-up.sh
```

### Linux (development)

```sh
git clone https://github.com/21xthSerenade/wp-audit.git ~/wp-audit
cd ~/wp-audit
chmod +x wp-audit lab/lab-up.sh
```

On a Linux machine without a local lab, run only commands that don't need a lab (`--help`, `--version`, `--dry-run`, `doctor`, `settings`). Dynamic audits need a local WordPress lab — run `lab/lab-up.sh` or `wp-audit lab up` on the same machine as the lab.

### External tools (optional, Stage 3)

```sh
bash scripts/install-tools.sh
```

Installs Kali-style tools that support WP hunting: ffuf, sqlmap, wpscan, nuclei (+ templates), nikto, dirsearch, nmap, whatweb, wafw00f, gobuster, and more. The script detects the environment (proot Ubuntu / Termux / VM), uses apt on Ubuntu, is idempotent (skips tools already present, prints `OK!` per tool), and summarizes what was installed / skipped / failed. **No Kali repos are added to Ubuntu** (that breaks dependencies) — tools only available in Kali are skipped with the reason noted. All tools are lab-only.

## Lab: check → install → verify → start

`lab/lab-up.sh` (also `wp-audit lab up` / `wp-audit lab setup`) is a full bootstrap, not just a starter:

1. **CHECK** — check each component and print its status: PHP (version + curl, mysqli, zip, mbstring, xml, gd extensions), MariaDB/MySQL server (in this lab MySQL = MariaDB server 13.x; mariadb-server provides the mysql command — treated as one component, but reported under both names), WordPress (~/wordpress exists + wp-config.php + HTTP 200), wp-cli (optional). A missing component is printed as `Not installed` — **never** printed as OK!.
2. **INSTALL** — install everything missing (apt/pkg per environment: php + extensions, mariadb-server, wp-cli phar, then WordPress itself — download the latest WP, create the database + DB user, write wp-config.php, run core install with dummy admin credentials clearly marked lab-only). Idempotent: what's already there is skipped.
3. **VERIFY** — re-check all components after installation; only when EVERYTHING is installed AND running, print `OK!` per component and `Lab ready OK!`. If anything still fails, print exactly which component failed and which command/log to check — never print OK! for a failed component.
4. **START** — run the stack (mysqld_safe + `php -S 127.0.0.1:8080`, no systemd in proot), with `OK!` per service if already running.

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

## Usage examples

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
- The terminal is fully cleared (screen + scrollback) on every menu change. The banner adapts to terminal width (large font ≥120 columns, medium 80–119, compact <80) with a 4-space margin on the left and right.
- **Info block** below the banner shows complete tool info (version, tool/probe/exploit/payload/tactic/vector counts, author, repo, lab status, audits + findings, settings, Telegram status, active session) — all numbers computed LIVE from the data files at startup (not hardcoded), single column, `Key : Value` with all `:` vertically aligned.
- Color palette: white (text), green (OK!/clean), yellow (warnings), red (errors/High–Critical), teal (accents + selected-item highlight).
- Not a tty (piped/scripted)? The menu refuses with a message — use the subcommands below. Headless CLI self-test (renders all menus at 80x24 + 120x40, without executing): `wp-audit doctor`.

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

# See all audits ever run
wp-audit list

# All past audits for one plugin (verdict + date)
wp-audit history redirection

# Re-check a past audit: freshness + duplicate check, then update the verdict
wp-audit --recheck redirection

# Resume an interrupted audit (tunnel dropped / Termux died)
wp-audit resume redirection

# Queue: many targets, still one-by-one in order, resumable
wp-audit queue redirection,tablepress,duplicate-post --static-only
wp-audit queue plan redirection,tablepress   # see the plan only

# Patch-diff: compare two versions, highlight security changes
wp-audit diff hello-dolly 1.6 1.7.2

# CVSS builder: pick metrics, get vector + score + strict gate result
wp-audit cvss --vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
wp-audit cvss   # interactive

# Retest: re-run a past audit's probes against a new version (URE F1+B-5 pattern)
wp-audit retest redirection audits/redirection-5.10.1

# CVE re-test: verify historical CVE fixes in code + re-probe
wp-audit cve-retest redirection

# Replay: re-run the PoC commands from a finding folder
wp-audit replay audits/results-akismet/low/S1

# Ledger (parked findings)
wp-audit ledger
wp-audit ledger show 6

# Hunt shortlist SEPI (installs, Patchstack count, changelog traps)
wp-audit hunt

# Personal scoreboard (audits, findings per severity, parked, changelog credits)
wp-audit stats

# Portfolio: all lab-confirmed findings + changelog credits in one file
wp-audit portfolio

# Vendor disclosure draft (Zephyr path: email, fix suggestion, 90 days, credit)
wp-audit disclose redirection audits/redirection-5.10.1

# Self-check: installation, dependencies, tools, lab, telegram
wp-audit selftest

# Notifications: test sending a Telegram message (test message auto-deletes)
wp-audit telegram test

# Lab
wp-audit lab up        # start the lab (idempotent, prints OK! if already running)
wp-audit lab status    # check the lab without starting anything
wp-audit lab doctor    # diagnosis + fix-it list

# Settings (severity focus, language, rate limit, auto-delete)
wp-audit settings            # interactive menu
wp-audit settings show       # view active settings
wp-audit settings set low off
wp-audit settings set language id
wp-audit settings set no_rate_limit on
wp-audit settings set autodelete 60
wp-audit settings reset      # back to repo defaults (all severities ON)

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

# Watchlist of weak candidates (re-test when a new version is released)
wp-audit watchlist add duplicate-post "W1: check-changes diff"
wp-audit watchlist check
wp-audit watchlist list

# Bisection: find the version where a bug was introduced
wp-audit bisect akismet S3

# CVE-to-probe: probes derived from historical CVEs
wp-audit cve-probes akismet

# Autopilot: hunt -> queue -> 4-stage audit -> retest -> notify
wp-audit autopilot --category high --count 5

# Daily digest (hunt summary — can be scheduled via cron)
wp-audit digest

# Guard DB: mark false positives so re-audits skip them
wp-audit guard learn akismet S1 "false positive: $wpdb->prepare() aman"
wp-audit guard list akismet

# Changelog credit (vendor disclosure / changelog credit)
wp-audit credit add user-role-editor 4.68.1 "B-5 fixed, credited 21xthSerenade"
wp-audit credit list

# Massive results (SQLite): only "interesting" responses are stored
wp-audit results --show interesting
wp-audit results --show interesting --slug akismet

# Offline mode (cached data only, no network) + time limit
wp-audit --offline akismet
wp-audit --max-time 30m akismet

# Tactic budget (mutation engine, range 1-99,999; default 50,000)
wp-audit --tactics 20000 akismet
wp-audit --tactics max akismet

# Hotspot map (riskiest files/functions, hottest first)
wp-audit hotspots akismet

# Audit-diff: compare two audits of the same plugin (what's fixed/new)
wp-audit diff-audit akismet 5.7.2 5.7.3

# Evidence vault: raw evidence (raw probe response, gzip) per finding
wp-audit vault list akismet
wp-audit vault list akismet --finding S1

# HackerOne readiness: check readiness before drafting an H1 report
wp-audit h1-ready audits/results-akismet/low/S1
wp-audit h1-ready akismet S1 --program automattic

# Bounty estimator (ESTIMATE only, not a payout promise)
wp-audit bounty automattic medium
wp-audit bounty gitlab critical --cvss 9.8

# Hotspot map is above; changelog mining + silent-fix hunter:
wp-audit changelog akismet

# Cross-plugin learning: plugin DNA profile + priority tactic families
wp-audit dna akismet

# Named audit sessions (group many targets + notes, resumable)
wp-audit session start round-7 google-site-kit duplicate-post
wp-audit session list
wp-audit session resume round-7
wp-audit note akismet "W1 lemah, re-test saat 5.7.3 rilis"
wp-audit note --list

# P2 (v1.1 stubs — commands answer with the design, not fake results):
wp-audit todo
wp-audit sync export wp-audit-state.tar.gz
wp-audit skillgap akismet
wp-audit pdf report audits/results-akismet/low/S1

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

`--lab-url` **must be localhost** (`127.0.0.1`, `localhost`, `::1`) — other URLs are rejected by default. A non-localhost host needs the explicit `--allow-remote-lab` flag **and** interactive confirmation (type YA) — a safety lock so no probe ever strays to a live site.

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

### Four audit stages

Every audit runs in 4 sequential stages; each stage records its own time + counts, and the final report has a per-stage summary:

1. **Stage 1 — Static:** patch-diff, code audit, attack-vector matrix, exploit hypotheses, probe plan.
2. **Stage 2 — Dynamic:** lab probes, one curl per run.
3. **Stage 3 — External tools:** wpscan, nuclei, ffuf, sqlmap (when an injection point is suspected), semgrep — **against the LAB only**, and the results are **leads, not findings**. Every lead must be confirmed with a Stage 2-style probe before becoming a finding (Patchstack rejects scanner-only reports).
4. **Stage 4 — Retest:** only when there are findings — re-run the finding probes to confirm reproducibility, then final verdict + draft.

### Result folder structure

**`results-<slug>/` is NOT created when an audit starts.** It is created ONLY after the audit finishes AND only when there is at least one finding — so **no folder means 0 findings (clean)**. The audit report itself ALWAYS exists in the audit directory (`audits/<slug>-<version>/`), whether or not there are findings.

```
results-duplicate-post/
  low/
    W1/
      poc.md              # PoC executable, langkah single-curl
      documentation.md    # deskripsi, root cause, dampak, file:line
      manual-test.md      # panduan tes manual Bahasa Indonesia
      technique.md        # provenance: vector/probe/teknik/tool penemu
      patchstack-draft.md # draf SAJA — tool tidak pernah submit
  critical/
    S1/
      poc.md
      documentation.md
      manual-test.md
      technique.md
      patchstack-draft.md
```

Severity levels: `low/`, `medium/`, `high/`, `critical/` from the CVSS score, and `zero-day/` for findings with the Zero Day flag (not from the score). Built by `report.render_finding_folders(audit_dir, findings)`. Each deduped finding (the same bug class from several vectors merged into ONE finding) records all its vectors in technique.md. Relevant verbose-log excerpts are embedded in documentation.md / technique.md, so each level folder is self-contained evidence.

### Role-scope enforcement

The role rules are enforced in three places, not just in documentation:

- **Dynamic probes** only use the **Unauthenticated, Subscriber, and Customer** roles. The Contributor role is only tested when the plugin is confirmed mVDP; Author / Editor / Admin are never used as attackers.
- **Verdict** (`verdict.evaluate`) checks each finding's role against `data/strict_gate.json` and adds automatic out-of-scope warnings: payment bypass, private-post disclosure, Contributor+ without mVDP, and CVSS below threshold.
- **Same-day duplicate check** (`verdict.duplicate_check`) re-queries the Patchstack DB + CVE feed on the finalization date; if the result is `possible-duplicate`, the decision **must drop to PARK** + a warning.

Beyond that: lab-only (localhost only), one curl per probe, one finding per plugin, and no submission without Arief's manual approval.

## Telegram notifications (primary) + Termux (fallback)

Telegram is the reliable notification channel; termux-notification is only a best-effort fallback (it may work from proot via the Termux bin path, but can't be relied on across all Android versions — it fails silently and never blocks an audit).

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
   WP_AUDIT_TG_TOKEN=isi-token-bot-di-sini
   WP_AUDIT_TG_CHAT_ID=isi-chat-id-di-sini
   EOF
   chmod 600 ~/.config/wp-audit/telegram.conf
   ```
   You can also use the environment variables `WP_AUDIT_TG_TOKEN` / `WP_AUDIT_TG_CHAT_ID`. **Never** hardcode a token, commit it to the repo, or print it in logs.
5. Test: `wp-audit notify test` — a test message should arrive on Telegram.

**What's sent:** every lab-CONFIRMED finding → a message with a fixed neat template (target, version, finding title, severity + CVSS, one impact line, strict-gate decision, confidence, file list) + the finding files (poc.md, documentation.md, manual-test.md, technique.md) as documents via sendDocument + verbose log excerpts. Queue completion → a summary (audited targets, findings per level, clean targets). Bot API limits are respected (4096 message length, 50 MB max file, rate limit); a failed send is retried once, then logged and the audit continues — **a notification failure never fails an audit**.

**Message lifecycle:**

- **Findings + their files are PERMANENT** — never deleted.
- **Test messages + all non-finding notifications** (queue summary, digest, "audit all" notice) **auto-disappear**: the tool deletes them via the Bot API `deleteMessage` after a configurable delay (`telegram_autodelete_seconds`, default 60 seconds; 0 = don't delete). Deletion runs in a background process — the sender is not blocked during the delay. If deletion fails, it's logged and the audit continues.

## Settings (`wp-audit settings`)

`wp-audit settings` (interactive menu), `settings show`, `settings reset`, `settings set <key> <value>`. Settings live in `~/.config/wp-audit/config.yaml`.

**Severity focus (Low/Medium/High/Critical/Zero Day):** repo default is **ALL ON**. This repo is public — the default must make sense for everyone. Arief's personal setup: **Low OFF, Medium+ ON** — that lives in his own personal config (not in the repo). Focus controls hunt ranking, probe order, and in-focus vs parked labels — **not blocking**: findings are still recorded and strict-gate evaluated as usual. Per-run override: `--severity medium+` (or `low,high`, `all`).

**Rate limit (`no_rate_limit`):** default **ON** = no throttling, because the default lab is localhost (there is no rate limit on localhost). OFF = rate limiting on. **Safety override:** with `--allow-remote-lab`, this toggle is **forced OFF** (rate limiting on) whatever the settings say, with a printed note.

**Language (`language`):** default **`en`**. `en` = everything in English. `id` = **ONLY** three things become Indonesian: the verbose log language, the menu language, and `manual-test.md`. Everything else (audit report, documentation, PoC, technique, Telegram finding messages) stays English. The `--lang id|en` flag overrides per run.

**Telegram auto-delete (`telegram_autodelete_seconds`):** default **60** seconds for non-finding notifications (see the lifecycle above).

## Hunt: automatic shortlist (`wp-audit hunt`)

`wp-audit hunt` (interactive) or `wp-audit hunt --category <low|medium|high|critical> --count <n>`. Categories are based on active installs: **Low 1K–10K, Medium 10K–50K, High 50K–500K, Critical 500K+**. The chosen count (5/10/15/20/Custom) = **total targets in the shortlist**, not the number of shortlists.

Each candidate is filtered **before** entering the shortlist: CVE history + count, last disclosure date, total historical bugs, patched count, last updated, changelog check (a security-fix release <30 days = HOT → dropped to fallback), VDP status, and fresh/hot/cold classification — **COLD/SEPI** (no disclosure in 30+ days, no security-fix release in 30 days, low patched count) ranks best.

**Two pools per category:** primary (passed the filter) and fallback (dropped, with the reason listed). When the primary is exhausted, the next shortlist is built from the fallback (clearly marked + reason). When both pools have been fully audited → a `has been audit all — sudah di audit semua` notification (print + Telegram) — informative only, not a block; the user may still generate again.

**Tracking:** every slug is recorded with category + status (queued / shortlisted / audited / clean / finding + severity) in per-category folders (`hunt/low/`, `hunt/medium/`, `hunt/high/`, `hunt/critical/` — shortlist files + status ledger) and the state file `hunt/state.json` (machine-readable mirror). Targets below 100K installs are clearly marked in the shortlist (⚠ DI BAWAH 100K) — Arief's 100K+ audit rule is a preference, not a block in the tool (rules relaxed, see "Strict gate").

## Massive generation: mutation engine, thousands of probes, thousands of exploits

Audits are no longer limited to hand-written probes. This tool deterministically generates thousands of tactics/probes/exploits (audit duration is not a concern — "however long one audit takes, so be it"):

- **Mutation engine (`wpaudit/mutations.py`):** base tactic templates per CWE/bug class × mutation operators = **tens of thousands of tactics — range 10,000–99,999, not a 10k cap** (100k = hundreds of thousands). Operators: case flip, single/double URL-encoding, Unicode/overlong encoding, null byte, whitespace variants (space/tab/newline/`%0a`), separator variants (`,` `;` `|` `&` `:` `/`), numeric ID shift (±1, 0, -1, large), param-name variants (case, prefix/suffix, plural), value-order permutations, quote/backtick variants, comment/whitespace injection — applied as **mutation chains up to depth 3** (singles + pairs + triples), so the unique tactic space totals ~132k (per plugin type 15k–99k after budget cuts). Results are deduped; each tactic records its base template + full mutation chain (provenance for technique.md).
- **Streaming + tactic budget:** tactics are generated on the fly (a generator — never all in RAM, important for a phone with ~3.5 GB), deduped via a hash set (budget ≤10k) or a Bloom filter (above that). The budget is adjustable: `--tactics N` / `--tactics max` (1–99,999) or the `tactics_budget` setting (default 50,000).
- **Thousands of probes per audit (`wpaudit/massprobe.py`):** progress display (`probe 1,247/3,000` + ETA), checkpoint every N probes (resume mid-run), per-probe timeout (a hanging probe never stops a run), parallel execution on localhost (10 curls at once — safe, no rate limit on localhost), automatic session refresh/rotation, and result triage: thousands of responses are condensed into a short "interesting" list via canary markers + status/body anomaly detection.
- **Hundreds–thousands of exploits (`wpaudit/exploits.py`):** exploit template library per bug class, parameterized by target context (endpoint, param, role, sink context) — **scale 1,000–10,000 types** (not a 100 cap). Context-aware payload selection: HTML attribute vs JS string vs SQL vs shell vs header contexts get different payload sets.
- **Smart ordering:** highest-probability tactics run first (scored from plugin-type profile + historical data), so hits land early even inside a 10k run.
- **Time-boxing (`--max-time 30m|2h|90s`):** time cap per audit; when it expires, the audit checkpoints + stops cleanly, resumable later (`wp-audit resume <slug>`).
- **Dry-run counts:** `--dry-run` prints exact counts (X tactics, Y probes, Z exploits) before executing anything — and dry-run is now truly execution-free (no fetch, no download, no lab; data from the last audit cache if available).
- **Resource guard (`wpaudit/resources.py`):** monitors RAM/disk during massive runs; pauses + checkpoints when low. Arief's phone has ~3.5 GB RAM — that limit is recorded in the code (`PHONE_RAM_MB = 3584`).
- **Result database (`wpaudit/results_db.py`):** SQLite holding everything run (tactics/probes/exploits + target + result + timestamp), queryable (`wp-audit results --show interesting`); identical results are merged (dedup), only unique "interesting" responses are stored.
- **Second-order canary tracking (`wpaudit/canaries.py`):** each stored payload gets a unique canary ID, so the tool knows exactly which payload fired and where.
- **OOB detection (`wpaudit/oob.py`):** lab-local listener for blind SSRF/XSS/XXE detection (127.0.0.1 only, ephemeral port).
- **Attack narrative:** reports tell the chain as a story (tactic → probe → exploit → impact) in each finding's documentation.md.

## Tool configuration file

`~/.config/wp-audit/config.yaml` (created automatically with `wp-audit config`, mode 0600 when it contains a token):

```yaml
lab_url: http://127.0.0.1:8080
default_roles: [unauthenticated, subscriber, customer]
notifications:
  telegram: true
  termux: true
wpscan_token: ""
severity_focus:
  low: true
  medium: true
  high: true
  critical: true
  zero-day: true
language: en
no_rate_limit: true
telegram_autodelete_seconds: 60
tactics_budget: 50000
queue:
  static_only: false
```

CLI flags always win over the config file; environment variables win over both for tokens (`WPSCAN_TOKEN`, `WP_AUDIT_TG_TOKEN`, `WP_AUDIT_TG_CHAT_ID`).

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
| `wpaudit/sessions.py`, `wpaudit/replay.py`, `wpaudit/chains.py` | Per-role cookie jar + auto re-login, replay PoC from a finding folder, exploit-chain builder + impact prover |
| `wpaudit/stage3.py`, `wpaudit/wordlists.py`, `wpaudit/deps.py` | External-tool runner (leads only), wordlist harvesting from plugin code, JS dep audit via OSV API |
| `wpaudit/cvss.py`, `wpaudit/cvss_builder.py` | CVSS 3.1 base score calculator (Decimal, Roundup spec FIRST), interactive CVSS builder |
| `wpaudit/retest.py` | CVE re-test + retest mode |
| `wpaudit/verdict.py` | Per-item strict gate + decision + Patchstack draft + same-day `duplicate_check()` + automatic out-of-scope warnings |
| `wpaudit/report.py` | `report.md` + `audit.json` + ledger entry + `render_finding_folders()` (`results-<slug>/` structure) + `render_patchstack_draft()` per finding |
| `wpaudit/checkpoint.py`, `wpaudit/queue.py` | Checkpoint/resume per stage, one-by-one queue + resumable |
| `wpaudit/telegram.py`, `wpaudit/notify.py` | Telegram notifications (primary) + termux-notification (fallback) |
| `wpaudit/toolconfig.py`, `wpaudit/doctor.py`, `wpaudit/selftest.py` | Config file, lab diagnosis, installation selftest |
| `wpaudit/ledger.py`, `wpaudit/hunt.py`, `wpaudit/stats.py`, `wpaudit/portfolio.py` | Ledger commands, SEPI shortlist, scoreboard, portfolio export |
| `wpaudit/disclosure.py`, `wpaudit/hackerone.py`, `wpaudit/snapshot.py`, `wpaudit/wpcore.py` | Vendor disclosure draft, HackerOne trial-report tracker, lab snapshot/restore, lab WP version check |
| `wpaudit/settings.py`, `wpaudit/i18n.py`, `wpaudit/watchlist.py`, `wpaudit/init_wizard.py`, `wpaudit/maintenance.py` | Settings (severity focus, language, no_rate_limit, autodelete, tactics_budget), id/en message catalog, weak-candidate watchlist, `init` wizard, `clean`/`backup` |
| `wpaudit/bisect.py`, `wpaudit/cve_probe.py`, `wpaudit/html_report.py` | Version bisection, CVE-to-probe auto-mapping, `report.html` export (self-contained; contains hotspot heatmap + timeline) |
| `wpaudit/autopilot.py`, `wpaudit/digest.py`, `wpaudit/events.py` | Autopilot (hunt → queue → audit → retest → notify), daily digest, JSONL event log (`audits/events.jsonl`) |
| `wpaudit/mutations.py`, `wpaudit/massprobe.py`, `wpaudit/exploits.py` | Mutation engine (chains to depth 3, streaming, Bloom dedup, 10k–99k budget), parallel mass-probing + triage, context-aware exploit template library |
| `wpaudit/timebox.py`, `wpaudit/resources.py`, `wpaudit/results_db.py`, `wpaudit/canaries.py`, `wpaudit/oob.py`, `wpaudit/narrative.py` | `--max-time`, phone resource guard (3584 MB RAM), SQLite results, second-order canaries, lab-local OOB listener, attack narrative in reports |
| `wpaudit/hotspots.py`, `wpaudit/audit_diff.py`, `wpaudit/vault.py`, `wpaudit/timeline.py` | Hotspot map + HTML heatmap, two-audit diff, evidence vault (gzip), chronological timeline for the HTML report |
| `wpaudit/h1ready.py`, `wpaudit/bounty.py`, `wpaudit/destructive.py` | HackerOne readiness checker, bounty estimator, destructive-probe guard (read-only by default, `--allow-destructive` lab-only) |
| `wpaudit/depgraph.py`, `wpaudit/fuzz.py`, `wpaudit/threatmodel.py`, `wpaudit/learn.py`, `wpaudit/compare.py`, `wpaudit/todo.py`, `wpaudit/sync.py`, `wpaudit/skillgap.py`, `wpaudit/pdf_export.py` | Honest v1.1 stubs (dependency graph, fuzzing, threat-model card, learn/compare, TODO queue, multi-device sync, skill-gap analyzer, PDF export + finding card) — commands return a v1.1 message, not fake results |
| `data/*.json`, `data/*.yml`, `data/*.md` | Audit knowledge as data: patterns, matrices, probes, strict gate, canaries, semgrep ruleset, probe-chains, skills (35) |

Python **3.8+ stdlib only** — no external dependencies, runs on proot Ubuntu (Python 3.14) and the VM (Python 3.12). Code comments are in Indonesian so the tactics can be learned from the code. The verbose log uses **simple English** (short sentences, no unexplained jargon) so it's easy to follow while watching live.

## Strict gate (summary)

A new finding may become a Patchstack submission candidate only when **all** of these are true: lab **CONFIRMED** (not static-only), **substantive** impact, **CVSS ≥ 6.5 with AC:L** (or Zero Day), role **Unauthenticated / Subscriber / Customer** (Contributor only when the plugin is mVDP), plugin on the **latest version, ≥100 installs** (Patchstack minimum — the tool rule has been RELAXED since spec #8: Arief's 100K+ preference is info only, not a block), **same-day duplicate check passed**, **not a never-submit pattern**, **clean freshness**, and **Arief approves the draft**. One failure = no submission. Verdict decisions:

- `SUBMIT-CANDIDATE` — all technical gates passed (the draft stays a DRAFT).
- `PARK` — parked in the ledger, to be discussed again later.
- `DISCLOSE-TO-VENDOR` — genuine + lab-CONFIRMED, but the Patchstack path is closed; the Zephyr path (direct vendor disclosure).
- `SKIP` — duplicate / dead chain.

Full details: `data/strict_gate.json` and `~/workspace/custom-skills/patchstack-bug-bounty/references/strict-mode.md`.

## Data file guide

All audit knowledge lives in `data/` as JSON — add knowledge without changing code:

- **`data/patterns.json`** — static patterns: sinks, entry points, and hints about their guards. Adding one pattern = adding one JSON object with `id`, `kind`, `regex`/`grep`, and guard notes.
- **`data/attack_matrix.json`** — attack-vector matrix (74 vectors, 17 categories): each vector holds a hypothesis, the guard to look for, and the missing condition (hypothesis → guard → missing condition → variant). Used by `matrix.py` to order vectors per plugin type. P2 vectors are marked `"status": "planned"` (design only).
- **`data/plugin_profiles.json`** — plugin-type profiles (e.g. form, SEO, e-commerce) → priority vectors.
- **`data/probe_library.json`** — dynamic probe templates (39 probes): one probe = one curl (method, path, role, expected, control). Probes can declare `depends_on` (chaining DSL: nonce from step 1 → step 2), `positive_control` + `negative_control` (control-pair enforcement — a finding is not CONFIRMED if either control fails), and `extract` (grab variables from a response for the next step). Add a new probe by filling in the same fields; don't write multi-payload scripts.
- **`data/canaries.json`** — payload/canary library: curated payloads per class with lab-safe markers (the `PRIVATE-CANARY-789` pattern) for reliable detection.
- **`data/probe_chains.json`** — probe chains (exploit-chain builder): two weak findings that chain into one bigger impact.
- **`data/semgrep-wp.yml`** — custom PHP/WP semgrep ruleset (missing cap check, missing nonce, echo superglobal, unserialize without allowed_classes, etc.) for Stage 3.
- **`data/strict_gate.json`** — thresholds (CVSS 6.5, AC:L, 50,000 installs), the never-submit list, rejected CVSS patterns, in-scope roles, and the gate item list. Change gate numbers here, not in `verdict.py` code.
- **`data/skills/`** — all 35 bug bounty/hunting skills codified as JSON (1,941 checklist items) + `skills_index.json`. Used by `skills.py` to map bug classes / vectors to the relevant skill.

Rules: data files may use a `"_notes"` field for comments. Never put any secret in the repo — the dummy lab password only exists in `config.py` with a clear LAB-ONLY comment, and is never used against a non-local host.

## Testing

Test this tool **only in your own local lab** (local WordPress with dummy data). Never point probes at live sites or other people's sites — the dynamic phase rejects non-localhost hosts unless `--allow-remote-lab` is used explicitly.

Safe checks you can run any time (no lab, no execution):

- Syntax check: `bash -n`, `python3 -m py_compile`.
- Pure-function unit tests with dummy data (CVSS calculation, parser, template rendering).
- Inspect `--help` / `--version` / `--dry-run` output (dry-run only prints the plan — it executes nothing).
- Config parsing (`wp-audit config`).
- Headless CLI self-test: `wp-audit doctor` (renders all menus at 80x24 + 120x40, without executing probes).

**How to test end-to-end (needs a local lab):**

```sh
cd ~/wp-audit
./wp-audit --version
./wp-audit --dry-run hello-dolly   # plan only, no execution
wp-audit lab up                    # start the lab (OK! if already running)
./wp-audit --static-only hello-dolly
./wp-audit hello-dolly             # first full audit (lab-only)
```

## Limitations

- **The Patchstack scraper is fragile.** The Patchstack DB page can change shape at any time; if the scrape fails, `fetch.py` records the failure in `fetch.json` and the audit continues with the data it has — check Patchstack manually before a submission decision.
- **Dynamic is lab-only.** Probes only run against localhost. There is no support for auditing live sites, and there must not be.
- **Manual approval for submission.** The tool only creates drafts. Submission, vendor disclosure, and adding entries to the ledger remain Arief's decisions.
- **Automatic `install_plugin` is still experimental.** Installing plugins into the lab via the tool is not yet stable across all WP versions; if it fails, install manually from the zip (the same way as in previous audits) then re-run the dynamic phase.
- **Systematic fuzzing = massprobe.** `wpaudit/fuzz.py` is still an honest stub (real plan_fuzz, execution not yet) — but systematic fuzzing already lives via the mutation engine + massprobe (thousands of parallel probes + triage). ffuf + wordlists enter Stage 3 gradually. The probe library holds hand-written probes per pattern.
- **The guard database is already real.** `wpaudit/guarddb.py` stores guards/false positives per plugin and Stage 1 skips static findings already marked (`guard learn` / `guard list`); what's not there yet: automatic learning from audit results (still manual via `guard learn`).
- **Watch / update-db / HackerOne mode / learn / compare / threat-model / depgraph / todo / sync / skillgap / PDF (v1.1).** Stubs + designs exist — commands return a clear v1.1 message, not fake results. The HackerOne trial-report tracker (`wpaudit/hackerone.py`) is already real: 3 allowance, refill on Triaged/Resolved, 90-day pause — but the initial state must be verified against the HackerOne banner (Arief's estimate: ~2 remaining). `h1-ready` checks H1 draft readiness (trial budget, scope, duplicates, evidence) — PARK findings (static-only) do NOT count as lab-confirmed.
- **The duplicate check cannot prove there are no private duplicates.** Public checks only rule out duplicates already published — speed (proof → draft in the same session) remains its main defense.
- **Downloads through the proxy sometimes get cut off.** `download_binary()` uses retry (5x) + resume Range + Content-Length verification + zip validation; if the proxy keeps cutting off, try again later.
- **The dynamic phase has only been tested against the local lab.** Snapshot/restore has not been tested against a real MariaDB in all environments. Doctor can false-positive "MariaDB running" if another process is listening on port 3306.
- **Resilient to restarts / Termux dying.** The tool never relies on `/tmp` for state — checkpoints are written inside the audit folder, so an interrupted audit is continued via `wp-audit resume <slug>`, not restarted from scratch.
- **Hotspot map: the function column still uses file:line.** When the static engine doesn't give a function/handler name, the hotspot row shows `file:line` twice (file + function) — cosmetic, the scores and ranking are still correct.

## License

MIT — see `LICENSE`. Copyright 2026 21xthSerenade.
