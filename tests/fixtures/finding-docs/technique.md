# Technique — Subscriber+ Stored XSS via display_name in breadcrumbs

Provenance notes so this technique is reusable in the next audit — not just one-off evidence.

## Information

| Field | Value |
| --- | --- |
| Plugin | Example Plugin (slug: `example-plugin`) |
| Version tested | 5.0.6.2 |
| Bug type | Cross-Site Scripting (XSS) |
| Severity | Medium |
| CVSS | 6.1 (Medium) (`CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N`) |
| Attacker role | subscriber |
| VDP / mVDP | VDP: not indicated; mVDP: no |
| Affected versions | < 5.0.7 (fixed in 5.0.7; tested version 5.0.6.2) |

## How this finding was found

- Attack-vector id: `vec-xss-breadcrumb`
- Probe template: `P3`
- Technique: Static pattern sink-echo + probe P3 (lab CONFIRMED)
- Tools: wp-audit (fetch + static + probes), curl (single-curl, lab-only)

## Attack pattern

- Hypothesis: display_name is rendered raw in the breadcrumb label.
- Guard looked for: no escaping on the breadcrumb label path
- Missing condition: lab proof that the payload executes

## Reuse (next audit)

- Worth trying as variants: other endpoints/parameters/fields with the same guard (sibling pattern).
- If this pattern shows up again, add the probe template to `data/probe_library.json` and the vector to `data/attack_matrix.json` so the next audit finds it automatically.
- Guard database: record this guard so variants still blocked by the same guard are not re-tested blindly.

## Merged vectors / findings (dedup)

- Merged from: S2, S3

## Verbose log (excerpt)

```
P3 CONFIRMED: marker <script>alert(1)</script> in body
```
