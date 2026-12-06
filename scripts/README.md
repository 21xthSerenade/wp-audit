# scripts/ — wp-audit support scripts

## install-tools.sh

Installs the supporting tools for Kali-Linux-style WP bounty hunting.
Bash only, idempotent: tools that already exist are skipped and printed
as `<tool> ... OK!`. If one tool fails, it is logged and the script
moves on to the next tool.

### Usage

```bash
./scripts/install-tools.sh                 # install everything not yet present
./scripts/install-tools.sh --check         # report status only (no install)
./scripts/install-tools.sh --dry-run       # show the plan (no install)
./scripts/install-tools.sh --dry-run --tools ffuf,nmap
./scripts/install-tools.sh --help
```

### Termux vs VM (Debian/Ubuntu/Kali)

| Environment | Install method |
|---|---|
| Termux (Android) | `pkg install` where available; `gem install wpscan` (ruby); `go install` where go exists; binaries from GitHub releases; `git clone` (nikto, dirsearch, whatweb, seclists); `pip install` where needed |
| Debian / Ubuntu / Kali | `apt-get install` (a single `apt-get update`); fallback to `gem`/`go`/`pip`/binary release/`git clone` as above |
| Others | Generic methods only: `go` / `pip` / `git clone` / binary release |

The script detects the environment from `uname -o` (= Android) / `$PREFIX`
(containing `com.termux`) / `/etc/os-release`. Downloaded binaries go to
`$PREFIX/bin` (Termux) or `/usr/local/bin` (regular systems, needs
root/sudo if not writable). Repos from `git clone` go to
`~/.local/share/wp-audit-tools/`.

### Tool list (36)

| Tool | Function | WP relevance |
|---|---|---|
| curl | HTTP client — the backbone of dynamic probes | Critical |
| jq | JSON parsing in the shell | Medium |
| python3 | wp-audit runtime & Python tooling | Critical |
| go | Go compiler — prerequisite for all `go install` tools | Critical |
| git | Cloning tool repos & versioning | Medium |
| unzip | Extracting .zip files (plugins, binary releases) | Medium |
| ffuf | Fast web fuzzing (directories/files/parameters/vhosts) | High |
| gobuster | Directory/DNS/vhost brute-forcing (Go) | High |
| dirsearch | Directory/file brute-forcing | High |
| arjun | HTTP parameter enumeration (GET/POST/JSON/header) | High |
| hakrawler | Crawling links/endpoints from HTML/JS | Medium |
| katana | Fast web crawler (URLs, JS endpoints, forms) | Medium–High |
| httpx | Mass HTTP probing (status, title, technology) | Medium |
| gau | Historical URLs (Wayback/Common Crawl/OTX) — HackerOne-only | HackerOne-only |
| waybackurls | Historical URLs (Wayback Machine) — HackerOne-only | HackerOne-only |
| wpscan | WordPress vulnerability scanner + CVE DB | High |
| nuclei | YAML template scanner (CVE & misconfig) | High |
| nikto | Web server configuration scanner | Medium |
| nmap | Lab port & service mapping | Low–Medium |
| whatweb | Web technology fingerprinting | Medium |
| wafw00f | WAF detection | Low |
| cmsmap | CMS scanner (WP/Joomla/Drupal/Moodle) | Medium |
| sqlmap | Automated SQLi detection & exploitation | High |
| commix | Command injection detection & exploitation | Medium |
| xsstrike | XSS detection (reflected/stored/DOM) | High |
| dalfox | Modern XSS scanner (Go) | High |
| trufflehog | Scanning hardcoded secrets in code & git history | High |
| gitleaks | Secret detection in git repos & code files | High |
| hashcat | Password hash cracking (CPU-only) — LAB-ONLY | Low–Medium |
| john | Password hash cracking (John the Ripper) — LAB-ONLY | Low–Medium |
| hydra | Login brute-forcing (lab wp-login.php) — LAB-ONLY | Low–Medium |
| semgrep | Pattern-based static analysis (wp-audit ruleset) | High |
| phpstan | PHP static analysis (.phar, needs php) | Medium |
| psalm | PHP static analysis, type inference (.phar, needs php) | Medium |
| seclists | Standard wordlists for fuzzing | High |
| wp-cli | Managing WordPress from the CLI (lab users, plugin install) | High |

Details per tool (purpose, version command, install method per
environment): `data/tools.json`. That inventory is read by
`wpaudit/tools.py` to record tool versions in audit reports. When adding
a tool, update `data/tools.json` AND the list in `install-tools.sh`.

### LAB-ONLY note

All tools here are **for your own local WordPress lab only**
(`127.0.0.1` / `localhost`, dummy data). Do not point them at live sites,
do not use real credentials, and do not install tools that phone home to
a server with real credentials. This script does not install tools of
that kind.

Specifically **hashcat / john / hydra (LAB-ONLY)**: only for the password
hashes of your own dummy lab users (`wp_users.user_pass`) and
brute-forcing the local lab `wp-login.php`. Without a GPU on a phone/VM,
hashcat runs CPU-only (slow) — use a small wordlist.

**gau & waybackurls (HackerOne-mode only)**: both call public APIs
(Wayback Machine / Common Crawl / OTX) and need a live internet target —
NOT used for Patchstack lab audits. The script still installs them so
they are available for HackerOne mode; wp-audit Stage 3 does not call
either of them in the lab.

### Not yet verified

Real installation has **not been tested on Termux/Kali** yet — only
`--check` and `--dry-run` on an Ubuntu VM. Methods still estimated (see
the `notes` field in `data/tools.json`): the `nuclei` / `dirsearch` /
`wafw00f` / `gobuster` packages on Termux (fallback: binary release /
`git clone` / `pip`), `whatweb` on Termux (fallback: `git clone` +
ruby), `seclists` via `apt` on Debian (fallback: `git clone`),
`hakrawler` / `gau` / `waybackurls`, which are only available via
`go install` (go required), `cmsmap` via `git clone` + `pip install .`
(not on PyPI/apt), `xsstrike --version`, `semgrep` via pip on Termux
(manylinux wheels can fail on Bionic — use proot Ubuntu if it fails),
and `phpstan`/`psalm` via the latest release `.phar` (needs a php
runtime; `php-cli` on Debian, `php` on Termux). Arief needs to run
`./scripts/install-tools.sh --dry-run` on the phone first, then do a
real install and report what fails.

### Skipped per environment

No tool on the list is skipped entirely — all of them have an install
path outside the Kali repo (apt/pkg, `go install`, pip, GitHub binary
release, or `git clone`); this script **never** adds the Kali repo to
Ubuntu. What this script does not install:

- **exploitdb** — needed by cmsmap for full CVE lookup. The apt
  `exploitdb` package is practically only available on Kali; on
  Ubuntu/Termux cmsmap still runs without exploitdb, just without CVE
  lookup. (If needed: `git clone https://github.com/offensive-security/exploitdb`
  then set `edbtype = GIT` in `cmsmap.conf`.)
- **Kali-only tools with no other path** — none on this list; if one
  ever appears, the script records it as FAILED with a clear reason in
  the final summary, rather than silently skipping it.
