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

## Troubleshooting

- **"Not installed" for a component you have:** run `wp-audit lab doctor` — it prints the diagnosis and the fix-it list.
- **Lab was already running:** `lab up` prints `OK!` per service and exits. It is idempotent by design.
- **MariaDB false positive:** `doctor` can report "MariaDB running" if another process is listening on port 3306. Check what is actually on the port.
- **Downloads cut off:** `download_binary()` retries 5x with resume Range + Content-Length verification + zip validation. If a proxy keeps cutting downloads off, try again later.
