# Contributing to wp-audit

This repo is PUBLIC. The most valuable contribution is **new audit
knowledge as data files** — you don't need to know how to write Python code
to add a vector, probe, or plugin profile.

## How to add knowledge without code

All audit knowledge lives in `data/` as JSON. Follow the existing
format (look at the files; each object has the same fields).

### 1. New attack vector — `data/attack_matrix.json`

One vector = one JSON object:

```json
{
  "id": "rest-method-role-matrix",
  "category": "api",
  "title": "REST method x role matrix",
  "roles_in_scope": ["unauthenticated", "subscriber", "customer"],
  "mvdp_only": false,
  "never_submit": false,
  "hypothesis": "The plugin locks GET but forgets PUT/DELETE on the same route.",
  "guard": "permission_callback checks the capability/method.",
  "missing_condition": "A route without permission_callback, or a callback that does not check the method.",
  "variant": "Test each route with GET/POST/PUT/PATCH/DELETE x each role.",
  "probe_ids": ["rest-matrix-get", "rest-matrix-post", "rest-matrix-put", "rest-matrix-delete"]
}
```

Rules:
- `id` unique, lowercase + hyphens (kebab-case).
- `roles_in_scope` only from: `unauthenticated`, `subscriber`,
  `customer`. If a vector needs Contributor+, set `mvdp_only: true`
  and explain in `notes` — the tool will label it OUT-OF-SCOPE, not
  turn it into a submittable finding.
- `never_submit: true` if this class is always rejected by Patchstack
  (e.g. pure open redirect).
- Vectors newly designed but not yet implemented: add
  `"status": "planned"` — don't pretend they're done.
- The `"_notes"` field is free to use for comments.

### 2. New dynamic probe — `data/probe_library.json`

One probe = one curl. Don't write multi-payload scripts.

```json
{
  "id": "rest-matrix-put",
  "title": "REST route: PUT as Subscriber",
  "class": "rest",
  "vector_id": "rest-method-role-matrix",
  "method": "PUT",
  "role": "subscriber",
  "auth": "cookie:subscriber",
  "url_template": "{lab}/wp-json/<route>",
  "expected_status": 401,
  "expected_marker": "",
  "vulnerable_marker": "",
  "cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
  "scope": "in-scope",
  "control": {
    "id": "rest-matrix-put-ctrl",
    "title": "Control: PUT as admin must return 200",
    "method": "PUT",
    "role": "admin",
    "url_template": "{lab}/wp-json/<route>",
    "expected_status": 200
  },
  "notes": "Replace <route> with the target route. If admin gets 200 but Subscriber also gets 200 without a marker, the verdict is inconclusive — read the body manually."
}
```

Advanced features (optional, the engine already supports them):
- `depends_on`: ["probe-id-lain"] — chaining DSL: this probe runs
  after the referenced probe, and can use variables extracted by
  the previous probe (`extract` + `{variabel}` in
  `url_template` / `data`).
- `extract`: "nama_variabel" — take a value from the response (e.g. a nonce)
  for the next step.
- `positive_control` + `negative_control`: two structured controls —
  a finding does NOT become CONFIRMED if either control fails.
- `data`: POST body (supports `{variabel}` placeholders from chaining).

### 3. New plugin-type profile — `data/plugin_profiles.json`

```json
{
  "form": {
    "keywords": ["form", "contact", "survey"],
    "priority_vectors": ["ac-mass-assignment", "file-upload-bypass", "xss-stored"]
  }
}
```

### 4. New static pattern — `data/patterns.json`

One pattern = `id`, `kind` (`sink` / `entry-point` / `guard`),
`regex` (Python re, beware of catastrophic backtracking),
and a note on the guard being looked for.

### 5. New semgrep rule — `data/semgrep-wp.yml`

Follow the existing rule format (id `wp-<nama>`, `patterns`,
`message`, `severity`, `metadata` with `category` + `cwe`).
Test with: `semgrep --config data/semgrep-wp.yml --json <dir-plugin>`.

## How to add code

- Python **3.8+ stdlib only** — no external dependencies.
- English comments in sections that explain tactics
  (so readers learn from the code); the verbose log uses simple
  English.
- One module = one responsibility (see `ARCHITECTURE.md` for
  the inter-module contract: inter-stage JSON files, finding schema).
- Don't change other modules' behavior; add new functions, don't
  rewrite existing functions without a reason.
- Stage 3 (external tools) may only produce **leads**, never
  findings — this rule must not be relaxed.
- Dynamic probes may only run against **localhost** — the safety lock in
  `probes.py` / `lab.py` / `stage3.py` must not be quietly bypassed.
- Don't commit any secrets (tokens, real passwords, keys).
  Lab dummy passwords only in `config.py` and clearly marked LAB-ONLY.

## How to test changes

```sh
# All modules must compile
python3 -m py_compile wpaudit/*.py

# Static-only (no lab) — small plugin
./wp-audit --static-only hello-dolly

# Diff two versions
./wp-audit diff hello-dolly 1.6 1.7.2

# Selftest (lab + telegram will SKIP/FAIL if missing — that is normal on a VM)
./wp-audit selftest

# Queue two static-only targets
./wp-audit queue run hello-dolly,akismet --static-only --force
```

If you change the CLI, update `--help` and the README. If you change
the finding schema / inter-stage JSON, update `ARCHITECTURE.md`.

## Reporting bugs / requesting features

Open a GitHub issue with: the command you ran, the full output
(including `progress.log` if any), the tool version
(`wp-audit --version`), and the environment (Linux distro + version).
Don't include tokens, passwords, or personal lab data.
