# Quickstart

Get from a fresh machine to your first audit in three commands.

## 1. Install

```sh
curl -fsSL https://raw.githubusercontent.com/21xthSerenade/wp-audit/master/scripts/install.sh | bash
```

The installer detects your Linux distribution, checks python3 + git, clones (or updates) the repo to `~/wp-audit`, symlinks `wp-audit` into `~/bin`, then runs `scripts/install-tools.sh --check` (check only — tools are not installed automatically; add `--with-tools` for a full install). It asks for confirmation before overwriting an old installation.

Prefer manual setup?

```sh
sudo apt update && sudo apt install -y python3 git curl unzip
git clone https://github.com/21xthSerenade/wp-audit.git ~/wp-audit
cd ~/wp-audit
chmod +x wp-audit lab/lab-up.sh scripts/install-tools.sh
mkdir -p ~/bin
ln -sf ~/wp-audit/wp-audit ~/bin/wp-audit
```

Requirements: **Python 3.8+ (stdlib only, no external dependencies)**, MariaDB/MySQL + PHP for the local WordPress lab, and `git` + `curl` for setup. Any Linux works: Ubuntu, Debian, Kali, a VM, or a server.

## 2. First-time setup

```sh
wp-audit init
```

The wizard walks through lab setup, Telegram notifications (optional), severity focus, and the WPScan token (optional — without one, WPScan is auto-skipped, never an error).

## 3. Start the lab, then audit

```sh
wp-audit lab up          # check → install → verify → start; prints OK! if already running
wp-audit redirection     # full audit: fetch → static → dynamic → verdict → report
```

## What you get

```
audits/redirection-5.10.1/
  fetch.json      # wordpress.org + Patchstack + CVE metadata
  static.json     # static findings
  dynamic.json    # probe results (one curl per probe, lab-only)
  stage3.json     # external-tool leads (NOT findings)
  verdict.json    # strict gate evaluation (+ warnings + duplicate check)
  report.md       # final report
  audit.json      # complete audit summary
  checkpoint.json # resume checkpoint
  probes.log      # probe commands exactly as executed
  progress.log    # step-by-step verbose log (simple English)
```

If there are findings, per-finding evidence lands in `results-redirection/` (one folder per severity, one subfolder per finding: `poc.md`, `documentation.md`, `manual-test.md`, `technique.md`, `patchstack-draft.md`). **No `results-<slug>/` folder means 0 findings — the audit was clean.**

## No lab yet?

These commands work without a lab:

```sh
wp-audit --version
wp-audit --help
wp-audit --dry-run redirection   # audit plan only — executes nothing
wp-audit --static-only redirection
wp-audit doctor                  # 8-check headless self-test
wp-audit settings show
```

## Next steps

- [Commands](Commands.md) — everything the CLI can do.
- [Audit stages](Audit-stages.md) — what each stage does and what it writes.
- [Lab setup](Lab-setup.md) — the lab in detail.
- [Settings](Settings.md) — severity focus, language, rate limit.
