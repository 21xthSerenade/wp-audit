# Golden Clean — manifest of safe features and measured false positives

> **CLEAN PLUGIN — NO PLANTED BUGS.** This is the safe counterpart
> of Golden Target: the same kinds of features, written the safe way.
> Lab-only sample. Install it only in an isolated local lab.

Machine-readable version: `manifest.json` (same directory). The unit
test in `tests/test_golden_clean.py` parses `manifest.json` and
verifies the static engine against it.

## False-positive measurement

- **22 safe features** (C1–C22), mirroring all 28 planted bugs of
  Golden Target
- **4 findings** on genuinely safe code (after the prepare() pattern
  fix; **5 before it**)
- **False-positive rate: 4 findings across 22 safe features**

Every finding below was verified safe by reading the code: each
flagged line feeds a variable to a sink only after the variable was
validated. The engine's variable-sink patterns cannot see upstream
validation — that would need data-flow analysis, which a regex
engine does not do.

## Measured false positives

| Kind | File | Line | Why the code is safe | Why the engine flags it |
|------|------|------|----------------------|-------------------------|
| sink-phar | `includes/avatar.php` | 31 | Path is realpath-resolved and proven to stay inside the uploads directory (lines 26–28); a Phar path can never reach the check | `file_exists()` on any variable matches the file-operation pattern |
| sink-file-get | `includes/docs.php` | 33 | Path comes from a hardcoded allowlist keyed by the sanitized request key (lines 24–32); only two literal paths can ever be read | `file_get_contents()` on any variable matches the file-read pattern |
| sink-phar | `includes/docs.php` | 33 | Same line as above — one safe line, two findings | `file_get_contents()` also matches the file-operation pattern |
| sink-ssrf | `includes/fetch.php` | 28 | URL passed a host allowlist check (lines 23–26); only example.com and wordpress.org can ever be fetched | `wp_remote_get()` on any variable matches the remote-request pattern |

No pattern fix is possible for these four without blinding the
engine to the real bugs in Golden Target (G6, G22, G28), which use
the exact same call shapes with unvalidated input. The distinction
between the vulnerable and the safe version lives in the validation
above the call — and only a data-flow engine could see it.

## The prepare() pattern fix (applied)

Before this measurement, the clean fixture reported a fifth finding:

| Kind | File | Line | What happened |
|------|------|------|---------------|
| sink-sql | `includes/lookup.php` | 29 | `$wpdb->get_results( $wpdb->prepare( ... ) )` was flagged |

That was clearly over-broad: `prepare()` with placeholders is the
canonical safe idiom — the pattern's own note says a query is SQLi
only "if built from user input without prepare()". So the
`sink-sql-var` pattern in `data/patterns.json` now excludes a
`$wpdb->prepare()` call passed directly as the query argument
(negative lookahead). The vulnerable fixture is unaffected: its G25
passes a plain variable, not `prepare()`. After the fix the clean
fixture reports 4 findings instead of 5.

## Safe features

| ID | Feature | File | Line | Mirrors (Golden Target) | Safe pattern |
|----|---------|------|------|-------------------------|--------------|
| C1 | Search output escaping | `includes/search.php` | 18 | G1 | sanitize on input, escape on output |
| C2 | Post lookup | `includes/lookup.php` | 19 | G2, G25 | core API + prepared query |
| C3 | Settings form handler | `includes/settings.php` | 21 | G3, G16 | capability + request token |
| C4 | REST route | `includes/rest.php` | 19 | G4, G27 | permission callback |
| C5 | Template loader | `includes/templates.php` | 22 | G5 | allowlist + literal includes |
| C6 | Remote fetch | `includes/fetch.php` | 25 | G6 | host allowlist |
| C7 | Data import | `includes/import.php` | 22 | G7, G15 | JSON + entity-safe XML |
| C8 | Redirect validation | `includes/redirect.php` | 20 | G8, G24 | validate against site host |
| C9 | Stored note | `includes/notes.php` | 23 | G9 | sanitize on store, escape on output |
| C10 | Note viewer | `includes/view-note.php` | 25 | G10 | ownership check |
| C11 | Login | `includes/login.php` | 20 | G11 | delegated to core |
| C12 | Avatar upload | `includes/upload.php` | 25 | G12 | capability + token + mime allowlist |
| C13 | Calculator | `includes/calculator.php` | 18 | G13, G26 | strict regex, plain arithmetic |
| C14 | Disk usage | `includes/disk.php` | 25 | G14 | fixed command + escaped allowlisted path |
| C15 | DOM output | `includes/dom.php` | 17 | G17 | textContent, not innerHTML |
| C16 | Debug output | `includes/debug.php` | 17 | G18 | administrators only, version only |
| C17 | File write | `includes/write.php` | 26 | G19 | fixed dir + sanitized name + fixed content |
| C18 | ZIP extract | `includes/extract.php` | 27 | G20 | entry validation |
| C19 | CSV export | `includes/export.php` | 28 | G21 | formula sanitization |
| C20 | Avatar check | `includes/avatar.php` | 27 | G22 | realpath + directory prefix |
| C21 | Role assignment | `includes/roles.php` | 25 | G23 | capability + token + role allowlist |
| C22 | Document reader | `includes/docs.php` | 29 | G28 | allowlist + literal paths |
