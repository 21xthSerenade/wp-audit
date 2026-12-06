# Golden Clean — deliberately clean fixture plugin

> **CLEAN PLUGIN — NO PLANTED BUGS.** This is the safe counterpart
> of Golden Target: the same kinds of features, written the safe way
> (escaped output, prepared queries, capability checks, nonces,
> validated file handling). Lab-only sample — install it only in an
> isolated local lab, never on a production site.

## Purpose

Golden Target proves the engine catches real bugs. Golden Clean
proves the opposite side: how often the engine cries wolf on safe
code. Run wp-audit's static engine against this directory and compare
its findings against `MANIFEST.md` / `manifest.json`, which list every
feature and every expected finding.

**False-positive rate: 4 findings across 22 safe features** (5 before
the prepare() pattern fix — see below). Every finding was verified
safe by reading the code; none was hidden by weakening the fixture.

## Safe features

| ID | Feature | File | Mirrors (Golden Target) | Safe pattern |
|----|---------|------|-------------------------|--------------|
| C1 | Search output escaping | `includes/search.php` | G1 | sanitize on input, escape on output |
| C2 | Post lookup | `includes/lookup.php` | G2, G25 | core API + prepared query |
| C3 | Settings form handler | `includes/settings.php` | G3, G16 | capability + request token |
| C4 | REST route | `includes/rest.php` | G4, G27 | permission callback |
| C5 | Template loader | `includes/templates.php` | G5 | allowlist + literal includes |
| C6 | Remote fetch | `includes/fetch.php` | G6 | host allowlist |
| C7 | Data import | `includes/import.php` | G7, G15 | JSON + entity-safe XML |
| C8 | Redirect validation | `includes/redirect.php` | G8, G24 | validate against site host |
| C9 | Stored note | `includes/notes.php` | G9 | sanitize on store, escape on output |
| C10 | Note viewer | `includes/view-note.php` | G10 | ownership check |
| C11 | Login | `includes/login.php` | G11 | delegated to core |
| C12 | Avatar upload | `includes/upload.php` | G12 | capability + token + mime allowlist |
| C13 | Calculator | `includes/calculator.php` | G13, G26 | strict regex, plain arithmetic |
| C14 | Disk usage | `includes/disk.php` | G14 | fixed command + escaped allowlisted path |
| C15 | DOM output | `includes/dom.php` | G17 | textContent, not innerHTML |
| C16 | Debug output | `includes/debug.php` | G18 | administrators only, version only |
| C17 | File write | `includes/write.php` | G19 | fixed dir + sanitized name + fixed content |
| C18 | ZIP extract | `includes/extract.php` | G20 | entry validation |
| C19 | CSV export | `includes/export.php` | G21 | formula sanitization |
| C20 | Avatar check | `includes/avatar.php` | G22 | realpath + directory prefix |
| C21 | Role assignment | `includes/roles.php` | G23 | capability + token + role allowlist |
| C22 | Document reader | `includes/docs.php` | G28 | allowlist + literal paths |

Each feature lives in its own file, marked with a `CLEAN C<n>`
comment. The full list, with the safe pattern for each, lives in
`MANIFEST.md` (human-readable) and `manifest.json`
(machine-readable, parsed by the unit test).

## Why the engine still flags 4 safe lines

The engine's variable-sink patterns match **any** variable fed to a
sink — they cannot see the validation above the call. That needs
data-flow analysis, which a regex engine does not do:

| Kind | File:line | Why it is safe |
|------|-----------|----------------|
| sink-phar | `includes/avatar.php:31` | Path is realpath-resolved and proven inside the uploads directory |
| sink-file-get | `includes/docs.php:33` | Path comes from a hardcoded allowlist of two literal paths |
| sink-phar | `includes/docs.php:33` | Same line as above — one safe line, two findings |
| sink-ssrf | `includes/fetch.php:28` | URL passed a host allowlist (example.com, wordpress.org) |

No pattern fix is possible for these four without blinding the
engine to the real bugs in Golden Target (G6, G22, G28), which use
the exact same call shapes with unvalidated input. The distinction
between the vulnerable and the safe version lives in the validation
above the call.

## The prepare() pattern fix (applied)

Before this measurement, the clean fixture reported a fifth finding:
`$wpdb->get_results( $wpdb->prepare( ... ) )` in
`includes/lookup.php:29` was flagged as SQLi. That was clearly
over-broad: `prepare()` with placeholders is the canonical safe
idiom — the pattern's own note says a query is SQLi only "if built
from user input without prepare()". So the `sink-sql-var` pattern in
`data/patterns.json` now excludes a `$wpdb->prepare()` call passed
directly as the query argument (negative lookahead). The vulnerable
fixture is unaffected: its G25 passes a plain variable, not
`prepare()`. After the fix the clean fixture reports 4 findings
instead of 5.

## Check

From the repo root:

```sh
python3 -m wpaudit.static data/golden-clean
```

Expected output: 25 PHP files, 25 entry points, **4 findings** — the
documented false positives above, and nothing else. The unit test
pins the same expectation and prints the false-positive rate:

```sh
python3 -m unittest tests.test_golden_clean -v
```

## Lab check (optional)

Install the fixture in the lab the same way as Golden Target (zip
the directory, install, activate), then confirm each feature works:
search a term, look a post up, change the message as an
administrator, call the status route logged in, load the about
template, fetch an allowlisted host, and so on. The features are
meant to work — a clean plugin that does nothing proves nothing.
Delete the fixture from the lab when done.

## Rules for editing this fixture

- Do not weaken a feature to hide a finding. If the engine flags a
  safe line, verify the code is genuinely safe, then record it as a
  measured false positive in `manifest.json` — never silently
  reshape the code around the pattern.
- Keep one feature per file, and keep the marker comment
  (`CLEAN C<n>`) above the function.
- Keep the manifest in sync: every feature must have an entry in
  `manifest.json` (the test enforces this by scanning for markers),
  and every engine finding must be listed there as an expected false
  positive.
- Keep the fixture 100% English, with no references to any person or
  any specific machine setup.
