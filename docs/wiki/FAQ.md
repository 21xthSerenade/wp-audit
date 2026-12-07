# FAQ

## Do I need an API key?

No. Everything works without one. A WPScan token is optional (Stage 3 CVE enrichment); without it, WPScan is auto-skipped with a one-line note, never an error.

## Does it submit findings to Patchstack or HackerOne?

Never. It writes a draft Patchstack report per finding that passes the strict gate. Submission, vendor disclosure, and ledger entries are your decisions.

## Can I audit a live site?

No. Probes run against localhost only. `--allow-remote-lab` exists for a remote lab you own, and it forces rate limiting ON and asks for interactive confirmation.

## Why did my audit find nothing?

No `results-<slug>/` folder means 0 findings — the audit was clean for the strict gate. The report in `audits/<slug>-<version>/` still explains what was checked. Weak signals are parked in the ledger, not inflated into findings.

## How long does an audit take?

As long as it takes — the mutation engine can run thousands of tactics and probes per audit, with checkpoints so you can resume (`wp-audit resume <slug>`). Use `--max-time 30m` to time-box, or `--tactics 20000` for a smaller budget.

## What is `wp-audit update-db`?

The CVE-corpus refresh command. `wp-audit update-db` reports data-file ages + corpus counts; `--refresh` fetches fresh NVD data and rebuilds the corpus; `--refresh --offline` verifies the shipped snapshot with no network. See [CVE mining & update-db](CVE-mining-and-update-db.md).

## What do the live counts mean?

They are computed from the data files at startup and verified by `wp-audit doctor`:

| Knowledge | Count (v1.2.0) |
|---|---|
| External tools (Stage 3) | 36 |
| Dynamic probes (one curl each) | 8,798 |
| Exploit templates | 134,400 |
| Distinct payloads | 1,517 |
| Unique tactics (mutation engine) | 181,731 |
| Attack vectors | 77 |
| CVEs mined into the repo | 23,385 |

## Why is a finding PARKed instead of submitted?

The strict gate requires lab CONFIRMED + substantive impact + CVSS ≥ 2.0 (or Zero Day) + in-scope role + latest version + same-day duplicate check passed + not a never-submit pattern + manual approval. One failure = no submission. The CVSS threshold (`gate.min_cvss`, default 2.0) and the Attack Complexity requirement (`gate.min_ac`, default "any") are user settings — set stricter values in your own config if you want fewer rejections. PARK means "genuine but not submittable yet" — it stays in the ledger for later discussion.

## What's the difference between a finding and a lead?

A **finding** is lab-confirmed by a Stage 2 probe with passing controls. A **lead** is Stage 3 external-tool output (wpscan, nuclei, ffuf, …) that has not been probe-confirmed. Leads never become findings on their own.

## Can I use it for HackerOne?

Yes, with care. `wp-audit h1-ready` checks trial-report budget, scope, duplicates, and evidence before a draft is written. PARK findings (static-only) do NOT count as lab-confirmed. The trial-report tracker models 3 pooled trial reports, refill on Triaged/Resolved, and a 90-day pause — verify the initial state against the HackerOne banner. HackerOne mode in wp-audit covers WordPress plugins that run in the local lab only (example: Automattic). Other programs (Airbnb, PayPal, Shopify, GitLab, and any non-WordPress target) are automatically rejected.

## Does it work on narrow terminals?

Yes. The banner adapts to terminal width — FIGlet Standard art at ≥59 columns, a hand-drawn solid-stroke compact font at 51–58, plain text below 51 — and resizing the terminal (zooming) redraws the menu immediately at the new size, no keypress needed. On narrow terminals a compact title + ellipsis truncation keeps everything fitting. `wp-audit doctor` renders all menus at 80×24, 120×40, and narrow widths to verify.

## Where do I learn more?

- [Quickstart](Quickstart.md)
- [Commands](Commands.md)
- [Audit stages](Audit-stages.md)
- [Lab setup](Lab-setup.md)
- [Settings](Settings.md)
- The verbose log (`progress.log` in each audit folder) is written in simple English so you can follow an audit live.
