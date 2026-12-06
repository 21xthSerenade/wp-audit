# wp-audit wiki

**Deterministic WordPress plugin & theme security auditing — no AI, no mandatory API key, no guesswork.**

`wp-audit <slug>` runs the full flow — **fetch → static → dynamic (lab) → verdict → report** — with every piece of audit knowledge embedded as code + local data files. A finding only becomes a submission candidate when it is **lab-confirmed, substantive, and passes a strict gate**. The tool never submits anything on its own, never contacts vendors, and never touches a live site.

## Live counts (v0.1.0)

All counts are computed from the data files at startup, never hardcoded. Verify them any time with `wp-audit doctor`.

| Knowledge | Count |
|---|---|
| External tools (Stage 3) | 36 |
| Dynamic probes (one curl each) | 4,393 |
| Exploit templates | 134,400 |
| Distinct payloads | 1,517 |
| Unique tactics (mutation engine) | 132,125 |
| Attack vectors | 77 |
| Skills codified as data | 35 (1,941 checklist items) |
| CVEs mined into the repo | 23,287 — see [CVE mining & update-db](CVE-mining-and-update-db.md) |

## Pages

- [Quickstart](Quickstart.md) — install and run your first audit in 3 commands.
- [Commands](Commands.md) — the full command reference.
- [Audit stages](Audit-stages.md) — the 4-stage pipeline, files, and result folders.
- [CVE mining & update-db](CVE-mining-and-update-db.md) — the live corpus, tiers, and the real `update-db` command.
- [Lab setup](Lab-setup.md) — the local WordPress lab: check → install → verify → start.
- [Settings](Settings.md) — severity focus, language, rate limit, auto-delete.
- [Contributing](Contributing.md) — add audit knowledge as data, no Python needed.
- [FAQ](FAQ.md) — the questions everyone asks.

## The rules that never change

1. **Lab-only.** Probes run against `localhost`. No live sites, ever.
2. **One curl per probe.** No multi-payload scripts, no blind spraying.
3. **Lab-confirmed or it isn't a finding.** Static-only results are parked, not submitted.
4. **Scanner leads are leads, not findings.** Every Stage 3 lead must be probe-confirmed.
5. **Nothing is submitted without a human.** The tool writes drafts; you decide.
6. **Honest stubs.** A command that isn't built yet says so — it never fakes a result.

## Links

- Repository: https://github.com/21xthSerenade/wp-audit
- README: https://github.com/21xthSerenade/wp-audit/blob/main/README.md
- Contributing guide: https://github.com/21xthSerenade/wp-audit/blob/main/CONTRIBUTING.md
- License: Apache 2.0
