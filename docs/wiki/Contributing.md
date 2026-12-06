# Contributing

This repo is PUBLIC. The most valuable contribution is **new audit knowledge as data files** — you don't need to know how to write Python code to add a vector, probe, or plugin profile.

Full guide: [CONTRIBUTING.md](https://github.com/21xthSerenade/wp-audit/blob/main/CONTRIBUTING.md)

## How to add knowledge without code

All audit knowledge lives in `data/` as JSON. Follow the existing format (look at the files; each object has the same fields).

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
- `roles_in_scope` only from: `unauthenticated`, `subscriber`, `customer`. If a vector needs Contributor+, set `mvdp_only: true` and explain in `notes` — the tool will label it OUT-OF-SCOPE, not turn it into a submittable finding.
- `never_submit: true` if this class is always rejected by Patchstack (e.g. pure open redirect).
- Vectors newly designed but not yet implemented: add `"status": "planned"` — don't pretend they're done.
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
  "vulnerable_marker": ""
}
```

Probes can declare `depends_on` (chaining DSL), `positive_control` + `negative_control` (control-pair enforcement), and `extract` (grab variables from a response for the next step).

### 3. New static pattern — `data/patterns.json`

One pattern = one JSON object with `id`, `kind`, `regex`/`grep`, and guard notes.

### 4. New plugin-type profile — `data/plugin_profiles.json`

Map a plugin type (form, SEO, e-commerce, …) to its priority vectors. The per-type object factory and the binder use the profile to build fixtures and bind tactics.

## Rules for every contribution

- **Never put a secret in the repo.** The dummy lab password only exists in `config.py` with a clear LAB-ONLY comment, and is never used against a non-local host.
- **Never claim a stub is done.** Stubs return a v1.1 message, not fake results. If you implement one, remove the stub and update the README roadmap + this wiki.
- **Counts are live, not hardcoded.** If your change adds probes, payloads, exploits, tactics, or vectors, the info block picks them up automatically — and `wp-audit doctor` verifies the counts match a live recount. Don't hardcode numbers in docs; point at the live table in the README.
- **Regenerate the integrity manifest after any data update.** If your change touches the probe library or the CVE corpus snapshots (`data/probe_library.json.gz.b64`, `data/cve_corpus.sqlite3.gz.b64.part*`), run `wp-audit doctor --update-manifest` and commit the regenerated `data/integrity.json` — otherwise `wp-audit doctor` fails on the stale checksums/counts.
- **English only.** All docs, code comments, and user-facing strings are 100% English.
- **Verify headless before opening a PR:** `python3 -m py_compile` on touched files, `python3 -m unittest discover -s tests`, `./wp-audit doctor`, `./wp-audit --version`.

## Code contributions

Module map: see the [README architecture table](https://github.com/21xthSerenade/wp-audit/blob/main/README.md#architecture-overview). Python 3.8+ stdlib only — no external dependencies. The verbose log uses simple English (short sentences, no unexplained jargon).
