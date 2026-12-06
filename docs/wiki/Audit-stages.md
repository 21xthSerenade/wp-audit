# Audit stages

Every audit runs four sequential stages. Each stage records its own time + counts, and the final report carries a per-stage summary.

```mermaid
flowchart LR
    A["fetch\nwordpress.org\n+ Patchstack\n+ CVE metadata"] --> B["Stage 1 — Static\npatch-diff · code audit\nattack-vector matrix\nexploit hypotheses · probe plan"]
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
- **Attack-vector matrix** (`wpaudit/matrix.py`): order the 74 hypothesis-first vectors per plugin type (hypothesis → guard → missing condition → variant).
- **Exploit hypotheses + probe plan**: each static hit becomes a hypothesis with the exact probe that would prove it.

Output: `static.json`.

## Stage 2 — Dynamic

Lab probes, one curl per probe, against `localhost` only.

- **Probe library** (`data/probe_library.json`, 4,163 probes): each probe declares method, path, role, expected status/marker, `depends_on` chaining (nonce from step 1 → step 2), `positive_control` + `negative_control` (a finding is not CONFIRMED if either control fails), and `extract` (grab variables for the next step).
- **Mass-tactic binder** (`wpaudit/binder.py`): binds generated tactics to the target's real endpoints — tactic families are matched to discovered routes/params, screen probes confirm reachability, only bound tactics run in full.
- **Per-type object factory** (`wpaudit/factory.py`): builds the plugin-specific objects a probe needs (forms, products, courses, …) from the plugin-type profile, so dynamic probes don't fail for lack of a fixture.
- **Mutation engine** (`wpaudit/mutations.py`): 132,125 unique tactics from base templates × mutation operators chained to depth 3, generated streaming (never all in RAM). Per-run budget `--tactics N` / `--tactics max` (1–99,999, default 50,000).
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
- **CVSS ≥ 6.5 with AC:L** (or Zero Day)
- Role **Unauthenticated / Subscriber / Customer** (Contributor only when mVDP)
- Plugin on the **latest version, ≥100 installs** (Patchstack minimum; the 100K+ preference is info only, not a block)
- **Same-day duplicate check passed** (Patchstack DB + CVE feed re-queried on the finalization date; `possible-duplicate` drops the decision to PARK)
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
      poc.md              # executable PoC, single-curl steps
      documentation.md    # description, root cause, impact, file:line
      manual-test.md      # manual test guide
      technique.md        # provenance: vector/probe/technique/finding tool
      patchstack-draft.md # draft ONLY — the tool never submits
```

Severity folders come from the CVSS score; `zero-day/` is for findings with the Zero Day flag, not from the score. Deduped findings (same bug class from several vectors merged into ONE finding) record all their vectors in `technique.md`. Verbose-log excerpts are embedded in `documentation.md` / `technique.md`, so each folder is self-contained evidence.
