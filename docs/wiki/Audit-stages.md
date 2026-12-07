# Audit stages

Every audit runs four sequential stages. Each stage records its own time + counts, and the final report carries a per-stage summary.

```mermaid
flowchart LR
    A["fetch\nwordpress.org\n+ Patchstack\n+ CVE metadata"] --> B["Stage 1 — Static\npatch-diff · code audit · js mining\nattack-vector matrix\nexploit hypotheses · probe plan"]
    B --> C["Stage 2 — Dynamic\nlab probes · one curl each\nbinder + factory\nmutation engine · massprobe"]
    C --> D["Stage 3 — External tools\nwpscan · nuclei · ffuf\nsqlmap · semgrep\nLEADS ONLY, never findings"]
    D --> E["Stage 4 — Retest\nonly if findings exist\nre-run finding probes\nconfirm reproducibility"]
    E --> F["Verdict\nstrict gate\nduplicate check\nPatchstack draft"]
    F --> G["Report\nreport.md · audit.json\nresults-<slug>/"]
```

## Stage 0 — Fetch

Before the stages proper, the fetcher gathers metadata: wordpress.org plugin data, the Patchstack DB entry (scraped — fragile by nature; a scrape failure is recorded in `fetch.json` and the audit continues), and CVE data (NVD, plus WPScan when a token is configured). A freshness gate checks the version is still the latest.

## Stage 1 — Static

- **Patch-diff** (`wpaudit/diff.py`): compare two versions, highlight security-relevant changes.
- **Code audit** (`wpaudit/static.py`): download + extract the zip, sweep sinks and entry points against `data/patterns.json`.
- **JS bundle mining** (`wpaudit/jsmine.py`, part of the static audit): mines ALL JavaScript — every `.js` asset including minified/bundled files, inline `<script>` blocks in PHP templates, and `.map` source maps (embedded original sources are mined too). Extracts AJAX actions, REST routes, fetch/XHR URLs, nonces, DOM XSS sinks, postMessage listeners + origin checks, prototype pollution sinks, client-side redirects, hardcoded secrets (high/low confidence split — a random-looking string is never reported as a leaked key), client-side logic flaws, third-party scripts/CDNs + missing SRI, `wp_localize_script` / PII data, browser-storage secrets, and vulnerable JS library versions. Results land in `static.json` as `js_discovered`, plus `counts.js_files` / `js_endpoints` / `js_findings`.
  - **Probe-plan feed:** discovered AJAX/REST/admin-post endpoints join the static entry points in the same format the PHP scan writes, so the fuzz plan (`wpaudit/fuzz.py`) and the binder/factory target them; endpoints the PHP scan already found are not duplicated. DOM findings use kind `sink-dom`, which `build_plan` maps to `dom-xss-hash` (hash-fed sinks), `dom-post-param`, `dom-postmessage-origin`, and `dom-prototype-pollution` (plus CVE-anchored DOM probes). `js-secret` maps to the generic `secret-exposure` probe (manual verification) and `js-open-redirect` to the generic `open-redirect` probe (browser proof) — both are built-in probes in `probes.py` (`_BUILTIN_PROBES`), because the shipped library only has plugin-type-specific `open-redirect-*-ajax-nopriv` probes and no secret-exposure probe. `js-vuln-lib` maps to the Stage 3 OSV result (`deps.js_vuln_lib_to_osv`, recorded in `stage3.json` as `js_vuln_lib_osv`). `js-logic-flaw`, `js-sourcemap`, and `js-sensitive-data` have no probe yet — manual verification only. WebSocket and plain-HTTP endpoints stay in `js_discovered["endpoints"]` only (no matching entry-point type yet).
- **Attack-vector matrix** (`wpaudit/matrix.py`): order the 77 hypothesis-first vectors per plugin type (hypothesis → guard → missing condition → variant).
- **Exploit hypotheses + probe plan**: each static hit becomes a hypothesis with the exact probe that would prove it.

Output: `static.json`.

## Stage 2 — Dynamic

Lab probes, one curl per probe, against `localhost` only.

- **Probe library** (`data/probe_library.json`, 8,798 probes): each probe declares method, path, role, expected status/marker, `depends_on` chaining (nonce from step 1 → step 2), `positive_control` + `negative_control` (a finding is not CONFIRMED if either control fails), and `extract` (grab variables for the next step).
- **Mass-tactic binder** (`wpaudit/binder.py`): binds generated tactics to the target's real endpoints — tactic families are matched to discovered routes/params, screen probes confirm reachability, only bound tactics run in full.
- **Per-type object factory** (`wpaudit/factory.py`): builds the plugin-specific objects a probe needs (forms, products, courses, …) from the plugin-type profile, so dynamic probes don't fail for lack of a fixture.
- **Mutation engine** (`wpaudit/mutations.py`): 181,731 unique tactics from base templates × mutation operators chained to depth 3, generated streaming (never all in RAM). Per-run budget `--tactics N` / `--tactics max` (1–181,731, default 50,000).
- **Mass probing** (`wpaudit/massprobe.py`): thousands of probes per audit with progress + ETA, checkpoints, per-probe timeouts, parallel execution on localhost, and triage into an "interesting" list via canaries + anomaly detection.
- **Second-order canaries** (`wpaudit/canaries.py`): each stored payload gets a unique canary ID, so the tool knows exactly which payload fired and where.
- **OOB detection** (`wpaudit/oob.py`): lab-local listener on 127.0.0.1 only, for blind SSRF/XSS/XXE.
- **Roles**: only Unauthenticated, Subscriber, and Customer. Contributor only when the plugin is confirmed mVDP; Author / Editor / Admin are never used as attackers.

Output: `dynamic.json`, `probes.log` (probe commands exactly as executed), `progress.log` (verbose log in simple English).

## Stage 3 — External tools

Runs wpscan, nuclei, ffuf, sqlmap (when an injection point is suspected), and semgrep **against the lab only**. Results are **leads, not findings** — every lead must be confirmed with a Stage 2-style probe before it can become a finding. Patchstack rejects scanner-only reports, and so does this tool.

WPScan is auto-skipped with a one-line note when no token is configured (free tier is limited); that is never an error.

Output: `stage3.json`.

## Stage 4 — Retest

Runs **only when there are findings**: re-runs the finding probes to confirm reproducibility, then the final verdict + draft.

## Verdict — the strict gate

A finding becomes a `SUBMIT-CANDIDATE` only when **all** of these are true:

- Lab **CONFIRMED** (not static-only)
- **Substantive** impact
- **CVSS ≥ 2.0** (or Zero Day) — the `gate.min_cvss` setting (default 2.0 = Patchstack's published floor); the Attack Complexity requirement is `gate.min_ac` (default "any")
- Role **Unauthenticated / Subscriber / Customer** (Contributor only when mVDP)
- Plugin on the **latest version, ≥100 installs** (Patchstack minimum)
- **Same-day duplicate check passed** (the actual Patchstack DB entry list + CVE feed re-queried on the finalization date, matches cross-checked against the local CVE corpus; `possible-duplicate` drops the decision to PARK — see `verdict.json`, which records the matched entries with links)
- **Not a never-submit pattern**
- **Clean freshness**
- **Manual approval of the draft**

Decisions: `SUBMIT-CANDIDATE` (all gates passed — the draft stays a DRAFT), `PARK` (parked in the ledger), `DISCLOSE-TO-VENDOR` (genuine + lab-confirmed, Patchstack path closed), `SKIP` (duplicate / dead chain).

Output: `verdict.json`, `report.md`, `audit.json`, and — only if there is at least one finding — `results-<slug>/`.

## Files written by an audit

```
audits/<slug>-<version>/
  fetch.json
  static.json
  dynamic.json
  stage3.json
  verdict.json
  report.md
  audit-report-<version>.md
  audit.json
  checkpoint.json   # written at every stage/step — resume with wp-audit resume <slug>
  probes.log
  progress.log
```

## Result folders

`results-<slug>/` is created **only after the audit finishes AND only when there is at least one finding**. No folder = 0 findings = clean. The report always exists in `audits/<slug>-<version>/` either way.

```
results-<slug>/
  low/ | medium/ | high/ | critical/ | zero-day/
    <FindingID>/
      poc.md              # executable PoC, single-curl steps, each explained
      documentation.md    # full report: description, root cause, impact,
                          # how to reproduce, additional information
      manual-test.md      # manual test guide (English + Indonesian)
      technique.md        # provenance: vector/probe/technique/finding tool
      patchstack-draft.md # draft ONLY — the tool never submits
```

Severity folders come from the CVSS score; `zero-day/` is for findings with the Zero Day flag, not from the score. Deduped findings (same bug class from several vectors merged into ONE finding) record all their vectors in `technique.md`. Verbose-log excerpts are embedded in `documentation.md` / `technique.md`, so each folder is self-contained evidence.

Each file is a complete report, not a stub: `poc.md`, `documentation.md`, and `technique.md` open with a Standard Information block (plugin, version tested, bug type, severity, CVSS score + vector, attacker role, VDP/mVDP status, affected version range); `poc.md` explains every curl step; `documentation.md` adds a "How to reproduce" narrative and an "Additional information" section (lab environment, references — CVE / Patchstack DB links when the finding matches a known entry, else the literal line `none` — and related findings in the same audit, else `none`); `manual-test.md` carries the same Information block in English and Indonesian; `patchstack-draft.md` carries the bug type in its Affected section. Values come from the finding itself; anything the pipeline genuinely does not record is an explicit `[FILL IN — ...]` placeholder, never invented evidence.
