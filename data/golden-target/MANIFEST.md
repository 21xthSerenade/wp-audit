# Golden Target — manifest of planted bugs

> **WARNING: DELIBERATELY VULNERABLE. LAB-ONLY.** Every bug listed
> here is planted on purpose. Never install this plugin on a real or
> production site.

Machine-readable version: `manifest.json` (same directory). The unit
test in `tests/test_golden_target.py` parses `manifest.json` and
verifies the static engine against it.

## Catch rate

- **28 planted bugs** (G1–G28)
- **22 statically detectable** — the engine must raise a finding for
  every one of them (28 findings: G3, G10, G11, G12, G23 give two
  findings each, G28 gives two findings on one line)
- **6 dynamic/manual only** — the engine raises no finding for these;
  they are proven with a lab probe or a manual step (see below)
- **Static catch rate: 22/22 (100%)** — every statically-detectable
  planted bug is caught
- **Overall static catch: 22/28 (79%)** — the remaining 6 are by
  design outside what a regex static engine can see

## Detection levels

- `static` — the engine raises a finding at the listed line.
- `static+dynamic` — the engine raises a finding (a missing gate),
  but the impact still needs a lab probe to prove.
- `dynamic` — the engine raises no finding; a lab probe (curl) proves
  the bug.
- `manual` — the engine raises no finding; a manual step (browser or
  file inspection) proves the bug.

## Planted bugs

| ID | Class | File | Line | Detection | Engine finding(s) |
|----|-------|------|------|-----------|-------------------|
| G1 | Reflected XSS | `includes/reflected-xss.php` | 17 | static | sink-echo:17 |
| G2 | SQL injection (interpolated query) | `includes/sql-injection.php` | 19 | static | sink-sql:19 |
| G3 | Broken access control | `includes/missing-authz.php` | 16 | static+dynamic | missing-cap-check:16, missing-nonce:16 |
| G4 | Public REST route (no permission callback) | `includes/public-rest.php` | 17 | static | rest-no-perm:17 |
| G5 | Local file inclusion (include) | `includes/lfi.php` | 21 | static | sink-include:21 |
| G6 | SSRF | `includes/ssrf.php` | 18 | static | sink-ssrf:18 |
| G7 | Object injection (unserialize) | `includes/unserialize.php` | 20 | static | sink-unserialize:20 |
| G8 | Open redirect (wp_redirect) | `includes/open-redirect.php` | 20 | static | sink-redirect:20 |
| G9 | Stored XSS | `includes/stored-xss.php` | 29 | dynamic | — (store handler is gated; sink is a stored value) |
| G10 | IDOR / BOLA | `includes/idor.php` | 14 | static+dynamic | missing-cap-check:14, missing-nonce:14 |
| G11 | Auth bypass (magic login token) | `includes/auth-bypass.php` | 14 | static+dynamic | missing-cap-check:14, missing-nonce:14 |
| G12 | Arbitrary file upload | `includes/file-upload.php` | 15 | static+dynamic | missing-cap-check:15, missing-nonce:15 |
| G13 | RCE (eval) | `includes/eval-rce.php` | 17 | static | sink-eval:17 |
| G14 | Command injection (shell_exec) | `includes/command-exec.php` | 17 | static | sink-exec:17 |
| G15 | XXE | `includes/xxe.php` | 22 | dynamic | — (sink recorded: sink-xxe:22) |
| G16 | CSRF | `includes/csrf.php` | 15 | static+dynamic | missing-nonce:15 |
| G17 | DOM XSS | `includes/dom-xss.php` | 19 | static | sink-dom:19 (JS mining) |
| G18 | Information disclosure (phpinfo) | `includes/info-disclosure.php` | 18 | manual | — (phpinfo is not a sink pattern) |
| G19 | Arbitrary file write | `includes/file-write.php` | 22 | dynamic | — (sink recorded: sink-file-put:22) |
| G20 | ZIP slip | `includes/zip-slip.php` | 24 | dynamic | — (sink recorded: sink-zip-slip:24) |
| G21 | CSV formula injection | `includes/csv-injection.php` | 27 | manual | — (sink recorded: sink-csv:27) |
| G22 | Phar deserialization | `includes/phar.php` | 21 | static | sink-phar:21 |
| G23 | Privilege escalation (self-promotion) | `includes/priv-esc.php` | 14 | static+dynamic | missing-cap-check:14, missing-nonce:14 |
| G24 | Open redirect (Location header) | `includes/header-redirect.php` | 20 | static | sink-redirect:20 |
| G25 | SQL injection (variable query) | `includes/sql-var.php` | 20 | static | sink-sql:20 |
| G26 | RCE (create_function) | `includes/create-function.php` | 19 | static | sink-create-function:19 |
| G27 | Public REST route (permission callback always true) | `includes/rest-return-true.php` | 17 | static | rest-no-perm:17 |
| G28 | Local file inclusion (file_get_contents) | `includes/file-get-lfi.php` | 20 | static | sink-file-get:20, sink-phar:20 |

Notes on the dynamic/manual bugs — why the engine cannot catch them:

- **G9 stored XSS:** the sink echoes a stored option value, not direct
  user input, and the store handler is properly gated. A pattern for
  "echo of get_option()" would flag every plugin that prints a setting.
- **G15 XXE:** the XML parser sink is recorded, but parsing user XML
  is only XXE when external entities are enabled (here `LIBXML_NOENT`
  enables them). No new pattern was added — flagging every user-XML
  parse would over-flag parsers that disable entities.
- **G17 DOM XSS:** client-side code; the server never sees the
  payload. It is caught statically since JS bundle mining
  (wpaudit/jsmine.py) mines the inline `<script>` block — but the
  finding still needs a browser proof (see the manifest proof).
- **G18 info disclosure:** `phpinfo()` is not a sink pattern — it is a
  function call with no user input. A pattern for it would flag every
  legitimate debug page.
- **G19 arbitrary file write / G20 ZIP slip / G21 CSV injection:**
  the sinks (`file_put_contents`, `extractTo`, `fputcsv`) are recorded
  but not flagged as user-input sinks, because each is also used for
  legitimate writes — the bug is in the missing validation around the
  call, which a regex cannot see.

## Lab proof steps

See `proof` for each bug in `manifest.json`, and Proof 2 in
`README.md` for the full lab walkthrough.

## Classes NOT planted (and why)

- **SSTI** — no template engine ships with the fixture. SSTI needs
  Twig/Blade or similar; planting a fake one would not prove anything
  about real detection, and the engine has no SSTI pattern.
- **assert() code execution** — only evaluated as code on old PHP
  (removed in PHP 8.0), and the existing sink pattern only matches a
  string literal start, which cannot carry direct user input.
- **Race condition / TOCTOU** — a timing property, not a code shape;
  it cannot be planted as a static fixture bug.
- **Session fixation / weak session handling** — WordPress core owns
  session handling; a plugin fixture cannot plant a meaningful session
  bug without reimplementing auth.
- **Prototype pollution / postMessage flaws** — client-side JavaScript
  bug classes with no PHP surface in this fixture. DOM XSS (G17) is
  the client-side representative here, and it IS caught statically
  now that JS mining scans inline scripts.
