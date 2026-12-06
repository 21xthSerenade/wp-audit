# Commands

The full command reference for wp-audit v1.2.0. Run `wp-audit --help` for the same list on your machine. Every command listed here is real — there are no stubs left: `wp-audit sync` is file-based export/import (see below), `wp-audit update-db` refreshes the corpus, and `wp-audit watch` checks watched slugs for new versions and disclosures.

## Audits

```sh
wp-audit <slug>                        # full audit: fetch → static → dynamic → verdict → report
wp-audit theme <slug>                  # theme audit (same flow, theme data sources)
wp-audit <path-to-zip>                 # audit a local plugin/theme zip (same flow; slug/kind/version read from the zip headers)
wp-audit --zip <path>                  # same, explicit flag
wp-audit --url <url>                   # audit a zip from a direct download URL (Google Drive share links converted automatically)
wp-audit --static-only <slug>          # static-only — no dynamic phase, no lab
wp-audit --dry-run <slug>              # audit plan without executing anything
wp-audit --quiet <slug>                # log to file only, not to screen
wp-audit --offline <slug>              # cached data only, no network
wp-audit --max-time 30m <slug>         # time-box the audit (30m | 2h | 90s); checkpoints + stops cleanly
wp-audit --tactics 20000 <slug>        # tactic budget (1–132,125; default 50,000)
wp-audit --tactics max <slug>          # tactic budget = 132,125
wp-audit --preset quick|full|deep <slug>  # audit preset: budget + vector set (overrides --tactics for the budget)
#   quick = 10,000 tactics, core vectors only; full = 50,000 tactics, default vectors;
#   deep = 132,125 tactics, all vectors. The interactive menu asks for a preset
#   at the end of the audit flow instead of a tactics number.
wp-audit --allow-destructive <slug>    # allow destructive probes (delete/overwrite); lab-only
wp-audit <slug> --out <dir>            # custom audit output directory
wp-audit <slug> --lab-url <url>        # lab URL (must be localhost unless --allow-remote-lab)
wp-audit <slug> --severity medium+     # per-run severity focus override
wp-audit <slug> --lang id              # per-run language override (id | en)
wp-audit list                          # all audits ever run
wp-audit history <slug>                # all past audits for one plugin (verdict + date)
wp-audit --recheck <slug>              # freshness + duplicate check, then update the verdict
wp-audit resume <slug>                 # resume an interrupted audit from its checkpoint
```

## Queue & sessions

```sh
wp-audit queue <slug1,slug2,...> [--static-only]   # many targets, one-by-one in order, resumable
wp-audit queue plan <slug1,slug2,...>              # see the queue plan only
wp-audit session start <name> <slug...>            # named audit session (group + notes, resumable)
wp-audit session list
wp-audit session resume <name>
wp-audit note <slug> "<text>"                     # attach a note to a target
wp-audit note --list
```

## Analysis & re-testing

```sh
wp-audit diff <slug> <v1> <v2>         # patch-diff: compare two versions, highlight security changes
wp-audit diff-audit <slug> <v1> <v2>   # compare two audits of the same plugin (what's fixed/new)
wp-audit cvss [--vector "..."]         # CVSS 3.1 builder (interactive without --vector)
wp-audit retest <slug> <audit-dir>     # re-run a past audit's probes against a new version
wp-audit cve-retest <slug>             # verify historical CVE fixes in code + re-probe
wp-audit cve-probes <slug>             # probes derived from historical CVEs
wp-audit replay <finding-dir>          # re-run the PoC commands from a finding folder
wp-audit bisect <slug> <finding>       # find the version where a bug was introduced
wp-audit hotspots <slug>               # hotspot map (riskiest files/functions, hottest first)
wp-audit changelog <slug>              # changelog mining + silent-fix hunter
wp-audit dna <slug>                    # plugin DNA profile + priority tactic families
wp-audit vault list <slug> [--finding S1]   # evidence vault (raw probe response, gzip)
wp-audit results --show interesting [--slug <slug>]   # query the SQLite results DB
```

## Ledger, hunt & scoreboard

```sh
wp-audit ledger                        # parked findings
wp-audit ledger show <n>
wp-audit hunt [--category <low|medium|high|critical>] [--count <n>] [--re-audit]   # COLD shortlist
wp-audit stats                         # scoreboard (audits, findings per severity, parked, credits)
wp-audit portfolio                     # all lab-confirmed findings + changelog credits in one file
wp-audit disclose <slug> <audit-dir>   # vendor disclosure draft (email, fix suggestion, 90 days, credit)
wp-audit credit add <slug> <ver> "<note>"   # record a changelog credit
wp-audit credit list
wp-audit watchlist add <slug> "<note>" # weak candidates, re-test on new releases
wp-audit watchlist check
wp-audit watchlist list
wp-audit guard learn <slug> <id> "<reason>"  # mark a false positive so re-audits skip it
wp-audit guard list <slug>
wp-audit submissions add --slug <slug> --plugin-version <ver> --class <class> --cvss <score>  # record a Patchstack submission
wp-audit submissions list [--status <status>] [--slug <slug>]
wp-audit submissions update <id> --status <status> [--report-id <id>] [--cvss <score>] [--notes "<text>"]
wp-audit submissions summary  # counts by status + rejection-rate hint for the Patchstack cooldown rule
wp-audit autopilot --category high --count 5  # hunt → queue → 4-stage audit → retest → notify
wp-audit digest                        # daily digest (hunt summary — schedulable via cron)
wp-audit round-report [audits-dir] [--out <file>] [--ledger <path>] [--title <text>]   # one summary markdown for a whole round (per-target verdict, confirmed by severity, parked, clean)
```

Ledger rule: the ledger is a parking lot, not a retest queue — retesting parked findings is the hunter's own job during a hunt. The ledger starts EMPTY before a hunt.

Submission tracker: `wp-audit submissions` ships empty — no submission records are bundled with the tool. Records live only in the user's own local state file (`~/.config/wp-audit/submissions.json`, mode 0600); the user adds and edits them manually. The summary shows counts by status and the rejection rate over decided reports (accepted + rejected; duplicates excluded) — at 50% or more with at least 10 decided reports, Patchstack applies a one-month cooldown.

Hunt dedupe: slugs already audited at the latest released version are skipped (reason listed in the shortlist file under "Skipped by hunt dedupe", and the freed slot is backfilled from the pool); a newer version since the last audit makes the slug a re-audit candidate. `--re-audit` includes already-audited slugs anyway. If the version fetch fails, the candidate is included with a note — never silently skipped.

## HackerOne & bounty helpers

```sh
wp-audit h1-ready <finding-dir>                    # HackerOne readiness check
wp-audit h1-ready <slug> <finding> --program <name>
wp-audit bounty <program> <severity>               # bounty ESTIMATE only, not a payout promise
wp-audit bounty automattic critical --cvss 9.8
```

HackerOne mode in wp-audit covers WordPress plugins that run in the local lab only (example: Automattic). Other programs (Airbnb, PayPal, Shopify, GitLab, and any non-WordPress target) are automatically rejected.

## Lab

```sh
wp-audit lab up            # check → install → verify → start (idempotent)
wp-audit lab setup         # same as lab up
wp-audit lab up --profile woocommerce|multisite|lms   # pre-install profile dependencies after up
wp-audit lab status        # check only, without starting anything
wp-audit lab doctor        # lab diagnosis + fix-it list
wp-audit lab snapshot      # snapshot lab DB + uploads before an audit
wp-audit lab restore       # restore the lab to the snapshot
bash lab/lab-up.sh check        # only the CHECK step
bash lab/lab-up.sh --dry-run    # see the plan without executing
```

## Settings & maintenance

```sh
wp-audit settings                    # interactive menu
wp-audit settings show
wp-audit settings set <key> <value>  # e.g. low off | language id | rate_limit on | autodelete 60
wp-audit settings reset              # back to repo defaults (all severities ON)
wp-audit init                        # first-time setup wizard
wp-audit update                      # self-update from GitHub + data refresh
wp-audit completions bash|zsh        # shell completions
wp-audit selftest                    # installation, dependencies, tools, lab, telegram
wp-audit telegram test               # test Telegram notification (auto-deletes)
wp-audit notify test                 # same, via the notify path
wp-audit doctor                      # 9-check headless CLI self-test (no lab, no execution)
wp-audit doctor --update-manifest    # regenerate data/integrity.json after a probe-library / CVE-corpus update
wp-audit clean --dry-run
wp-audit clean --older-than 30
wp-audit backup                      # back up state
wp-audit --version
wp-audit --help
```

## Web GUI (local only)

```sh
wp-audit gui                 # start the local GUI on http://127.0.0.1:8765
wp-audit gui --port 9000     # same, on another local port
```

The GUI is a stdlib-only web server for the same CLI underneath it — dashboard, audit runner with a live log, results browser, ledger, hunt queue, lab, corpus & update-db, and settings. It reads and writes the same files as the CLI (`audits/`, `results-<slug>/`, ledger, queue state, `config.yaml`), so CLI and GUI stay in sync by construction. It binds `127.0.0.1` only and never exposes the lab or any secret; the lab safety lock still applies. Settings: `gui.port` (default 8765), `gui.theme` (`dark` default / `light`).

- **Shortlist builder** (Hunt screen): install-category picker, Cold-only filter, type picker, per-candidate profile chips, add to queue grouped by detected profile. Building a shortlist runs as a background job; a terminal panel below the builder streams the build log live — one progress line per candidate evaluated during the gather phase (plus one line per page scanned with no new evaluation, so the log never goes silent while the engine works through up to 60 evaluations x 3 API calls), a dedupe stage line, then one line per candidate (slug, installs, patched count, COLD or not, picked/skipped with the reason) plus a summary line. The picks table is cleared once the chosen picks are queued. Severity focus is **not** set here — it lives only in Settings, and the builder uses the Settings focus.
- **Queue runner** (Hunt screen): a **Run!** button in the Execution Order card runs the queue one target at a time, in order, resumable (finished targets are skipped via `queue-state.json`). Item statuses update live (queued → running → done/failed) and the banner shows the live run state plus the remaining count. The Execution Order card has its own **Scan Preset** selector (Quick / Full / Deep, default Full) — the chosen preset is passed as `--preset` to every target's audit; the CLI equivalent is `wp-audit queue run <slugs> --preset NAME` (the interactive menu asks for the preset too). Without a preset the queue runs the audit default (Full behaviour).
- **Live Execution** (Audit screen): while a queue run is active, the Audit tab switches to a live view — a START/PAUSE toggle (PAUSE in yellow while running, START in green while paused) and a STOP button in red beside it, above a terminal card streaming the run's verbose log (expandable). Pausing really pauses the running audit (SIGSTOP/SIGCONT on its process group). STOP prevents the next queued target from starting; an audit that already finished before STOP keeps its status "done" with its real version — STOP never rewrites a finished audit as "stopped". When no queue run is active, the Audit tab shows the normal form again.
- **Audit form** (Audit screen): besides slug / kind / preset / dry-run / static-only, the form has an **Allow destructive probes** checkbox (default OFF). When checked, Start Audit and queue runs pass `--allow-destructive` to the audit subprocesses, so delete/overwrite probes may run in the lab; when off, the destructive-probe guard blocks them and the audit stays read-only. Same flag as the CLI `--allow-destructive` (see Audits above).
- **Dashboard**: each audit row shows one overall verdict — the audit-level decision (e.g. PARK, SUBMIT-CANDIDATE, SKIP) — never a joined list of the per-finding decisions.
- **Corpus** (Corpus screen): besides CVE records / CVE IDs / probes / freshness, a second card row shows the engine totals — Total Corpus, Probes, Exploits, Payloads, Tactics, Vectors — all computed live from the data files.
- **Lab** (Lab screen): every card shows a spinning loading indicator on the first load only; on re-entry the last lab data renders instantly and refreshes in the background without blanking the cards, and a failed refresh keeps the old data with the error shown in the status card. Running Doctor refreshes the lab data the same way.
- **Settings**: saving shows a confirmation popup ("Settings saved", auto-dismisses); an empty Lab URL field keeps the previous value instead of failing the save.
- **Navigation**: the mobile bottom bar shows the full section names (Dashboard, Audit, Results, Ledger, Hunt, Settings).

## Sync (file-based, no server)

```sh
wp-audit sync export wp-audit-state.tar.gz
```

Multi-device sync is file-based export/import: `sync export` writes a state bundle (hunt state, watchlist, sessions, notes, credits, todo list, audits index, non-secret config — never audit dirs, results folders, or secrets), and `sync import` merges it, never silently overwriting newer local state. Network/server sync stays out of scope: it needs a server, and none exists.
