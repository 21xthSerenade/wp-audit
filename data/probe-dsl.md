# Probe DSL — chaining, control pair, differential

Documentation for the advanced wp-audit probe format (spec update #6, 2026-12-06).
All fields below are **optional** — old probes without the new fields run
exactly as before. Language: English. Scope: Patchstack WordPress,
dynamic roles Unauthenticated / Subscriber / Customer only, lab-only,
one curl per probe.

## 1. Chaining DSL — chained probes

One probe may use the results of another probe. Three fields:

| Field | Meaning |
|---|---|
| `depends_on` | id of another probe (string) or a list of ids. This probe only runs after its dependencies finish. |
| `variables` | dict `var_name → {"from_probe": id, "extract": regex, "from": "body" \| "headers"}`. Values are extracted from the source probe's result. |
| `sets` | list of variable names produced by this probe (documentation — the actual values are extracted via `variables` in the next probe). |

The `{var_name}` placeholder can be used in the next probe's `url_template`,
`data`, and `headers` — it is replaced with the extracted value.

### Regex rules

- `extract` is a Python (`re`) regex with **exactly one capture group**,
  e.g. `nonce=([a-z0-9]+)`. The first group (`group(1)`) is taken.
- A regex with no capture group, an invalid regex, or a regex that does not
  match in the source body/header = **failure**. A probe whose variable
  fails to extract is **skipped** (verdict `skipped` + a clear note), **NOT guessed**.
- `from: "body"` uses the full response body of the source probe; `from: "headers"`
  uses the response headers (the source probe is automatically run with
  header recording).

### Ordering

`run_plan` orders the plan following `depends_on` (stable topological —
the original order is preserved as much as possible). If there is a **cycle**
(A depends_on B, B depends_on A) or a dependency refers to a probe that
does not exist in the plan, that probe is skipped (verdict `skipped` + note).

### Full example — harvest a nonce, then use it

```json
[
  {
    "id": "harvest-nonce",
    "title": "Harvest _wpnonce from the settings page (Subscriber)",
    "method": "GET",
    "url_template": "{lab}/wp-admin/admin.php?page=target-settings",
    "role": "subscriber",
    "auth": "cookie:subscriber",
    "expected_status": 200,
    "sets": ["target_nonce"]
  },
  {
    "id": "use-nonce",
    "title": "Use the harvested nonce for the plugin action",
    "method": "POST",
    "url_template": "{lab}/wp-admin/admin-post.php",
    "data": "action=target_action&_wpnonce={target_nonce}",
    "role": "subscriber",
    "auth": "cookie:subscriber",
    "expected_status": 403,
    "vulnerable_marker": "target_action_ok",
    "depends_on": "harvest-nonce",
    "variables": {
      "target_nonce": {
        "from_probe": "harvest-nonce",
        "extract": "_wpnonce=([a-f0-9]{10,})",
        "from": "body"
      }
    }
  }
]
```

Other ready-to-use examples: `data/probe_chains.json` (2 chains: nonce-harvest
→ use the nonce; create object → modify → verify without logging in).

## 2. Control pair — positive + negative

A probe may declare both of these controls:

```json
"positive_control": {"role": "admin", "expected_status": 200},
"negative_control": {"role": "unauthenticated", "expected_status": 403}
```

Meaning:

- **Positive control** — the role that *should be able to* (usually `admin`)
  runs the same request and *must* get the expected status (usually 200).
  If even admin fails, the endpoint/fixture is broken, not the proof.
- **Negative control** — the role that *should not be able to* (usually
  `unauthenticated`) runs the same request and *must* be blocked
  (usually 401/403).

### Verdict rules (MANDATORY)

- If a probe declares **both**, `run_probe`/`run_plan`
  **MUST** run both controls (one curl per control, using each role's jar
  from the `cookies` argument) **AFTER** the main probe.
- Verdict `CONFIRMED` is **only kept** if the positive control
  **PASSES** (status matches expected) **AND** the negative control **PASSES**
  (blocked as expected).
- If either control fails → verdict drops to `inconclusive` +
  note `control pair failed — do not claim a finding`.
- Control results are stored in `result["controls"]`:

```json
"controls": {
  "positive": {"role": "admin", "expected_status": 200,
               "status_code": 200, "passed": true, "note": "",
               "raw_request": "curl ..."},
  "negative": {"role": "unauthenticated", "expected_status": 403,
               "status_code": 403, "passed": true, "note": "",
               "raw_request": "curl ..."}
}
```

- If a probe does **NOT** declare controls, the old behavior stays
  (`CONFIRMED` from status + marker only) — but the `note` records
  `no control pair`, so the reader knows the proof has not been
  controlled yet.
- If the cookie jar for a control role is not available in `cookies`,
  that control is recorded as `passed: false` + note `cookie jar not available`
  (not silently skipped) — and `CONFIRMED` still drops to
  `inconclusive`.

Note: a control runs **the same request** as the main probe
(same method, URL, data, headers, only the cookie differs). For POST
probes that have an effect (creating/modifying data), the controls also
produce the same effect — use dummy lab data and clean up the fixture
afterwards.

## 3. Differential probing — comparing two roles

A probe may declare:

```json
"differential_roles": ["unauthenticated", "subscriber"]
```

`run_plan` runs that probe via `run_differential(lab_url, probe,
cookies, context)` — the same request is run as both roles, then status
+ body are compared. The result is still **one entry** in `results`
(dynamic.json) with the same verdict + a `differential` field:

```json
"differential": {
  "role_a": "unauthenticated", "role_b": "subscriber",
  "low_role": "unauthenticated", "high_role": "subscriber",
  "status_a": 200, "status_b": 200,
  "body_diff": true,
  "leaked_markers": ["WP-AUDIT-CANARY-PRIVATE"],
  "verdict": "CONFIRMED",
  "note": "..."
}
```

The "low" vs "high" role is determined by privilege rank:
`unauthenticated (0) < subscriber/customer (1) < contributor (2) <
author (3) < editor (4) < admin (5)`.

### Differential verdict rules

The attacker role = the probe's own `role` (if it is in the pair; if not:
the role with the higher rank). The comparison role = the other one.

| Condition | Verdict |
|---|---|
| marker visible to the attacker role, **not** to the comparison role | `CONFIRMED` + `leaked_markers: [marker]` (disclosure to the low role proven, and not public) |
| marker visible to the attacker role **and** to a comparison role with a **higher** rank (e.g. admin) | `CONFIRMED` + `leaked_markers: [marker]` (privileged content leaked to the low role) |
| marker visible to both roles and the comparison role's rank is **lower** (e.g. unauthenticated also sees it) | `inconclusive` (the content is probably public) |
| marker not visible to the attacker role | `closed` |
| probe **without** a `vulnerable_marker` | `inconclusive` + note (a body difference alone is not proof of a leak) |
| cookie jar for either role unavailable | `inconclusive` + note |

## 4. New fields (summary)

| Field | Location | Example |
|---|---|---|
| `depends_on` | probe | `"harvest-nonce"` or `["a", "b"]` |
| `variables` | probe | `{"nonce": {"from_probe": "a", "extract": "nonce=([a-z0-9]+)", "from": "body"}}` |
| `sets` | probe | `["nonce"]` |
| `positive_control` | probe | `{"role": "admin", "expected_status": 200}` |
| `negative_control` | probe | `{"role": "unauthenticated", "expected_status": 403}` |
| `differential_roles` | probe | `["unauthenticated", "subscriber"]` |
| `controls` | probe result | see §2 |
| `differential` | probe result | see §3 |
| `variables_used` | probe result | `{"nonce": "abc123"}` |

## 5. Golden rules

1. **Without both controls passing → not a finding.** `CONFIRMED` without
   a passing control pair must drop to `inconclusive`.
2. **Variable fails to extract → skip, don't guess.** Never invent a value
   just so the probe "runs".
3. **One curl per call.** Controls and differential each use one curl;
   never wrap multiple requests in one script.
4. **Lab-only, dummy data.** All URLs must be localhost; all accounts and
   content dummy.
