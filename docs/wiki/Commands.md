# Commands

The full command reference for wp-audit v0.1.0. Run `wp-audit --help` for the same list on your machine. Commands marked **(v1.1 stub)** answer with their design, not fake results.

## Audits

```sh
wp-audit <slug>                        # full audit: fetch → static → dynamic → verdict → report
wp-audit theme <slug>                  # theme audit (same flow, theme data sources)
wp-audit --static-only <slug>          # static-only — no dynamic phase, no lab
wp-audit --dry-run <slug>              # audit plan without executing anything
wp-audit --quiet <slug>                # log to file only, not to screen
wp-audit --offline <slug>              # cached data only, no network
wp-audit --max-time 30m <slug>         # time-box the audit (30m | 2h | 90s); checkpoints + stops cleanly
wp-audit --tactics 20000 <slug>        # tactic budget (1–99,999; default 50,000)
wp-audit --tactics max <slug>          # tactic budget = 99,999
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
wp-audit hunt [--category <low|medium|high|critical>] [--count <n>]   # COLD shortlist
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
wp-audit autopilot --category high --count 5  # hunt → queue → 4-stage audit → retest → notify
wp-audit digest                        # daily digest (hunt summary — schedulable via cron)
```

## HackerOne & bounty helpers

```sh
wp-audit h1-ready <finding-dir>                    # HackerOne readiness check
wp-audit h1-ready <slug> <finding> --program <name>
wp-audit bounty <program> <severity>               # bounty ESTIMATE only, not a payout promise
wp-audit bounty gitlab critical --cvss 9.8
```

## Lab

```sh
wp-audit lab up            # check → install → verify → start (idempotent)
wp-audit lab setup         # same as lab up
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
wp-audit doctor                      # 8-check headless CLI self-test (no lab, no execution)
wp-audit clean --dry-run
wp-audit clean --older-than 30
wp-audit backup                      # back up state
wp-audit --version
wp-audit --help
```

## v1.1 stubs (honest — design only, no fake results)

```sh
wp-audit update-db                   # CVE-corpus refresh (real — rebuilds data/cve_corpus.sqlite3)
wp-audit todo
wp-audit sync export wp-audit-state.tar.gz
wp-audit skillgap <slug>
wp-audit pdf report <finding-dir>
```

`wp-audit update-db` today reports data-file ages and refuses to pretend a refresh happened. See [CVE mining & update-db](CVE-mining-and-update-db.md).
