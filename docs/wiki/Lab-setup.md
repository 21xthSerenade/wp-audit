# Lab setup

The lab is your own local WordPress on your own machine, with dummy data. All dynamic probes run against it — and only it.

## Quick start

```sh
wp-audit lab up        # check → install → verify → start
```

`lab up` is a full bootstrap, not just a starter:

1. **CHECK** — check each component and print its status: PHP (version + curl, mysqli, zip, mbstring, xml, gd extensions), MariaDB/MySQL server, WordPress (`~/wordpress` exists + `wp-config.php` + HTTP 200), wp-cli (optional). A missing component is printed as `Not installed` — **never** printed as OK!.
2. **INSTALL** — install everything missing (apt per distribution: php + extensions, mariadb-server, wp-cli phar, then WordPress itself — download the latest WP, create the database + DB user, write `wp-config.php`, run core install with dummy admin credentials clearly marked lab-only). Idempotent: what's already there is skipped.
3. **VERIFY** — re-check all components after installation; only when EVERYTHING is installed AND running, print `OK!` per component and `Lab ready OK!`. If anything still fails, print exactly which component failed and which command/log to check — never print OK! for a failed component.
4. **START** — run the stack (`mysqld_safe` + `php -S 127.0.0.1:8080` — works with or without systemd), with `OK!` per service if already running.

## Commands

```sh
wp-audit lab up            # check → install → verify → start
wp-audit lab setup         # same as lab up
wp-audit lab status        # check only, without starting anything
wp-audit lab doctor        # lab diagnosis + fix-it list
wp-audit lab snapshot      # snapshot lab DB + uploads before an audit
wp-audit lab restore       # restore the lab to the snapshot (lab stays clean)
bash lab/lab-up.sh check        # only the CHECK step
bash lab/lab-up.sh --dry-run    # see the plan without executing
```

## Lab profiles (`lab up --profile NAME`)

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
| `multisite` | No plugins — runs `wp core multisite-convert --title="Lab Network" --base=/` | Converts the single-site lab into a network (subdirectory mode, subsites at `<lab-url>/site2/`, no DNS needed), so network-admin, subsite-isolation, and cross-subsite checks have a real network. Skipped when the lab is already a network. Needs wp-cli; without it the step reports manual steps (Tools → Network Setup in the lab admin). After the conversion, log in again and create at least one subsite at `/site2/` — see the "Multisite lab" section below. |
| `lms` | `learnpress`, `learnpress-course-review` | The LMS itself (courses, lessons, quizzes, enrollments) plus its official review add-on. Only one LMS is installed — running two at once registers overlapping course types and roles. |

How it installs: plugins go through the existing lab installer (wp-cli `wp plugin install <slug> --activate` when wp-cli is present, otherwise the wp-admin upload path with the lab admin session). A plugin that fails is reported and does not stop the rest; the profile reports NOT fully installed in that case. Products, courses, and subsites are not created by a profile — create them in the lab admin before auditing a target that needs them. Profile contents live in `wpaudit/lab_profiles.py` (the shell script mirrors the list for standalone use).

## Core integrity check (WordPress core vs the official checksums)

Before any dynamic probing, the tool verifies the lab's WordPress core files against the official checksums published by wordpress.org — so a tampered core is caught before it can make audit results misleading:

```sh
wp-audit wpcore verify              # check ~/wordpress against the official checksums
wp-audit wpcore verify --wp-dir /var/www/html --version 6.8.1 --locale en_US
wp-audit wpcore                     # version check only (lab version vs the newest)
```

What it does: reads the lab version from `wp-includes/version.php`, fetches the official MD5 checksum list for that version from `https://api.wordpress.org/core/checksums/1.0/` (only the version + locale are sent; no file contents ever leave the lab), hashes the lab's core files locally, and reports **modified** files, **missing** files, and **extra** files in the core directories (`wp-admin`, `wp-includes`). Files under `wp-content` and site files at the install root (`wp-config.php`, `.htaccess`) are not core files and are not flagged.

When it runs: automatically, as a pre-audit check at the start of every audit (`--skip-core-check` turns it off; `--wp-dir` points it at a non-default lab directory). The full result is saved as `core-check.json` in the audit folder and its warnings are added to the report.

What a mismatch means: one or more core files differ from the official release — the lab was edited, patched, or tampered with, so dynamic results may not represent a clean install. Inspect the listed files, restore the lab (`wp-audit lab restore`, or reinstall the core), then re-run the audit.

**Warn, not block (deliberate):** a mismatch prints a loud warning banner and is recorded in the report, but the audit continues. The lab is the operator's own machine — modified core files are often deliberate (a local debug patch, a core fix being tested) — and static analysis never touches the lab at all, so a tampered core cannot affect it. Blocking on an unreachable checksums endpoint would also make offline audits impossible. What the check never does is stay silent: if the checksums cannot be fetched, or the version cannot be read, the result is "could not verify" — never a false "clean".

One honest limit: the official API publishes MD5 hashes only, and MD5 is not collision-resistant. The check reliably detects accidental edits and ordinary tampering; it is a tamper signal, not a forensic guarantee.

## Lab compatibility pre-check (requirements vs lab, with auto-install)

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

## Layout

- WordPress lives at `~/wordpress` (or `/var/www/html` if you prefer).
- The stack runs with `mysqld_safe` + `php -S 127.0.0.1:8080`. systemd is optional, not required.
- The scripts detect the Linux distribution and adjust paths/commands automatically.

## Safety rules

- **`--lab-url` must be localhost** (`127.0.0.1`, `localhost`, `::1`). Other URLs are rejected by default. A non-localhost host needs the explicit `--allow-remote-lab` flag **and** interactive confirmation — and it forces rate limiting ON.
- **Dummy data only.** The lab uses dummy users and fixtures created by the tool. Never point probes at a live site or anyone else's site.
- **Test users:** the tool auto-creates Unauthenticated / Subscriber / Customer test accounts. Author / Editor / Admin are never used as attackers.
- **Snapshots:** `lab snapshot` before an audit and `lab restore` after keeps the lab clean between targets. Checkpoints live inside the audit folder (never in `/tmp`), so a machine restart doesn't lose resume state.

## Optional: external tools (Stage 3)

```sh
bash scripts/install-tools.sh
```

Installs ffuf, sqlmap, wpscan, nuclei (+ templates), nikto, dirsearch, nmap, whatweb, wafw00f, gobuster, and more. Idempotent (skips tools already present, prints `OK!` per tool). No Kali repos are added to Ubuntu — tools only available in Kali are skipped with the reason noted. All tools are lab-only.

## Multisite lab

Multisite checks (`wp-audit multisite`) need a network, not a single site. Set one up in the same local lab — dummy data only, localhost only.

### 1. Enable multisite in `wp-config.php`

Add these constants **above** the `/* That's all, stop editing! */` line:

```php
define( 'WP_ALLOW_MULTISITE', true );
define( 'MULTISITE', true );
define( 'SUBDOMAIN_INSTALL', false );          // false = subdirectory install
define( 'DOMAIN_CURRENT_SITE', '127.0.0.1:8080' );
define( 'PATH_CURRENT_SITE', '/' );
define( 'SITE_ID_CURRENT_SITE', 1 );
define( 'BLOG_ID_CURRENT_SITE', 1 );
```

- `SUBDOMAIN_INSTALL false` gives subsites at `<lab-url>/site2/`, `<lab-url>/site3/` — the default the multisite checks expect (`--site2` defaults to `<lab-url>/site2`).
- `SUBDOMAIN_INSTALL true` gives subsites at `site2.127.0.0.1:8080` etc. That needs a wildcard host entry pointing at 127.0.0.1 and `--site2 http://site2.127.0.0.1:8080` on every multisite run. Prefer the subdirectory install unless the target specifically needs subdomains.

### 2. Run Network Setup

In the lab admin: **Tools → Network Setup** → pick **Subdirectories** (or **Sub-domains**) → **Install**. WordPress prints the exact `wp-config.php` constants and `.htaccess` (or nginx) rules to add — copy them verbatim, then log in again. The admin menu gains a **My Sites → Network Admin** entry when the network is live.

### 3. Create the test subsites

**My Sites → Network Admin → Sites → Add New**, and create at least:

- **Site 2** at path `/site2/` — the second subsite the checks probe (`{site2}`).
- A subscriber on site 2 (the checks log in as the dummy `labsub` user; add that user to site 2 with the Subscriber role so the subsite-isolation checks have a real member to test with).
- A main-site-only admin (user id 1 by default) who is **not** a member of site 2, plus one post/page that exists **only** on the main site — the cross-subsite checks use `--post-id`, `--page-id`, `--user-id` (all default to 1) to test whether main-site content leaks through subsite endpoints.

The runner also creates a dummy subsite admin (`labsubadmin`, administrator of one subsite, never a super admin) for the network-admin checks. Never use the network super admin account as an attacker role — that would make every network-admin check meaningless.

### 4. Run the checks

```sh
wp-audit multisite --dry-run                 # see the 21-check plan, no request sent
wp-audit multisite <slug>                    # run all three categories
wp-audit multisite <slug> --categories network-admin
wp-audit multisite <slug> --site2 http://127.0.0.1:8080/site2
wp-audit multisite <slug> --post-id 12 --page-id 7 --user-id 3 --admin-slug admin
```

Results go to `audits/multisite-<slug>/multisite.json` (or `--out <dir>`). A CONFIRMED result is a lead, not a finding: read the evidence, confirm the impact, and check scope before reporting anything. Subsite-admin checks are out-of-scope-mvdp-only — they only count when the target plugin has a confirmed managed VDP.

### 5. Tear down

To go back to a single site, remove the multisite constants from `wp-config.php` and restore a pre-network snapshot (`wp-audit lab restore`). Do not run multisite checks against a single-site lab: the `/wp-admin/network/` paths return 404 there and every check comes back inconclusive.

## Troubleshooting

- **"Not installed" for a component you have:** run `wp-audit lab doctor` — it prints the diagnosis and the fix-it list.
- **Lab was already running:** `lab up` prints `OK!` per service and exits. It is idempotent by design.
- **MariaDB false positive:** `doctor` can report "MariaDB running" if another process is listening on port 3306. Check what is actually on the port.
- **Downloads cut off:** `download_binary()` retries 5x with resume Range + Content-Length verification + zip validation. If a proxy keeps cutting downloads off, try again later.
