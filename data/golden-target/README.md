# Golden Target — deliberately vulnerable fixture plugin

> **WARNING: DELIBERATELY VULNERABLE. LAB-ONLY.**
>
> Every bug in this plugin is planted on purpose. **Never install it on
> a real or production site, never on a site with real users or real
> data.** Install it only in an isolated local lab, run the proof, then
> delete it (`wp plugin delete golden-target` or remove it from
> wp-admin → Plugins).

## Purpose

This is the tool's own proof that detection works. It has never been
proven end-to-end against a known-vulnerable target — this fixture
fixes that: run wp-audit's static engine against it and it **must**
catch all 22 statically-detectable planted bugs (28 findings — bugs
G3, G10, G11, G12, G23 are reported twice, and G28 is reported twice
on one line). Six further bugs are planted for the lab: the static
engine cannot see them by design, and they are proven with a probe or
a manual step instead. The full list, with the expected detection for
each bug, lives in `MANIFEST.md` (human-readable) and `manifest.json`
(machine-readable, parsed by the unit test).

**Catch rate: 22/22 statically-detectable bugs caught (100%), 22/28
planted bugs caught statically (79%).** The remaining 6 are dynamic /
manual by design — see "Why some bugs have no static finding" below.

## Planted bugs

| ID | Class | File | Line | Detection |
|----|-------|------|------|-----------|
| G1 | Reflected XSS | `includes/reflected-xss.php` | 17 | static |
| G2 | SQL injection (interpolated query) | `includes/sql-injection.php` | 19 | static |
| G3 | Broken access control | `includes/missing-authz.php` | 16 | static+dynamic |
| G4 | Public REST route (no permission callback) | `includes/public-rest.php` | 17 | static |
| G5 | Local file inclusion (include) | `includes/lfi.php` | 21 | static |
| G6 | SSRF | `includes/ssrf.php` | 18 | static |
| G7 | Object injection (unserialize) | `includes/unserialize.php` | 20 | static |
| G8 | Open redirect (wp_redirect) | `includes/open-redirect.php` | 20 | static |
| G9 | Stored XSS | `includes/stored-xss.php` | 29 | dynamic |
| G10 | IDOR / BOLA | `includes/idor.php` | 14 | static+dynamic |
| G11 | Auth bypass (magic login token) | `includes/auth-bypass.php` | 14 | static+dynamic |
| G12 | Arbitrary file upload | `includes/file-upload.php` | 15 | static+dynamic |
| G13 | RCE (eval) | `includes/eval-rce.php` | 17 | static |
| G14 | Command injection (shell_exec) | `includes/command-exec.php` | 17 | static |
| G15 | XXE | `includes/xxe.php` | 22 | dynamic |
| G16 | CSRF | `includes/csrf.php` | 15 | static+dynamic |
| G17 | DOM XSS | `includes/dom-xss.php` | 19 | static |
| G18 | Information disclosure (phpinfo) | `includes/info-disclosure.php` | 18 | manual |
| G19 | Arbitrary file write | `includes/file-write.php` | 22 | dynamic |
| G20 | ZIP slip | `includes/zip-slip.php` | 24 | dynamic |
| G21 | CSV formula injection | `includes/csv-injection.php` | 27 | manual |
| G22 | Phar deserialization | `includes/phar.php` | 21 | static |
| G23 | Privilege escalation (self-promotion) | `includes/priv-esc.php` | 14 | static+dynamic |
| G24 | Open redirect (Location header) | `includes/header-redirect.php` | 20 | static |
| G25 | SQL injection (variable query) | `includes/sql-var.php` | 20 | static |
| G26 | RCE (create_function) | `includes/create-function.php` | 19 | static |
| G27 | Public REST route (permission callback always true) | `includes/rest-return-true.php` | 17 | static |
| G28 | Local file inclusion (file_get_contents) | `includes/file-get-lfi.php` | 20 | static |

Each bug lives in its own file and function, marked with a
`FIXTURE BUG G<n>` comment. Three static patterns were added to
`data/patterns.json` for this expansion because they are real and
non-overbroad: `eval()` / `create_function()` / shell-command
functions called directly on a request superglobal (the argument IS
user input, so no tracing is needed).

## Why some bugs have no static finding

- **G9 stored XSS:** the sink echoes a stored option value, not
  direct user input, and the store handler is properly gated. A
  pattern for "echo of get_option()" would flag every plugin that
  prints a setting.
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
- **G19 file write / G20 ZIP slip / G21 CSV injection:** the sinks
  (`file_put_contents`, `extractTo`, `fputcsv`) are recorded but not
  flagged as user-input sinks, because each is also used for
  legitimate writes — the bug is in the missing validation around
  the call, which a regex cannot see.

Classes NOT planted, and why, are listed at the end of `MANIFEST.md`
(SSTI, assert(), race conditions, session handling, prototype
pollution / postMessage).

## Proof 1 — static (no lab needed)

From the repo root:

```sh
python3 -m wpaudit.static data/golden-target
```

Expected output: 29 PHP files, 29 entry points, **27 findings** — one
for every statically-detectable row of the table above. The unit test
pins the same expectation and prints the catch rate:

```sh
python3 -m unittest tests.test_golden_target -v
```

Static findings have `candidate` status: they prove the engine sees
the bug class, not that the bug is exploitable. Proof of exploitability
comes from the lab (Proof 2).

## Proof 2 — end-to-end in the lab

1. Start the lab (`wp-audit lab up`), then zip and install the fixture:

   ```sh
   cd data/golden-target && zip -r ../golden-target.zip . && cd ../..
   # from inside the lab WordPress directory:
   wp plugin install /path/to/repo/data/golden-target.zip --activate
   ```

   (Or upload the zip in wp-admin → Plugins → Add New → Upload Plugin.)
   Use the lab URL from `wp-audit lab status` in place of
   `http://127.0.0.1:8080` below.

2. Spot-check the planted bugs with curl (all against the local lab only):

   ```sh
   LAB=http://127.0.0.1:8080
   # G4 — public REST route returns the secret without login:
   curl $LAB/wp-json/golden/v1/secret
   # G27 — same, via the always-true permission callback:
   curl $LAB/wp-json/golden/v1/open
   # G8 — open redirect (expect a 302 to example.com):
   curl -i "$LAB/?next=https://example.com" | head -5
   # G24 — same, via a Location header:
   curl -i "$LAB/?to=https://example.com" | head -5
   # G1 — reflected XSS: create a page containing [golden_search],
   # then open it with ?q=<script>alert(1)</script> and confirm the
   # script tag is echoed back unescaped in the response.
   # G2 — SQLi: create a page containing [golden_lookup], then open it
   # with ?id=1 and confirm the post is returned.
   # G25 — same, via the variable-built query: create a page
   # containing [golden_search_posts], then open it with ?s=test.
   # G3 — broken access control: as a logged-in low-privileged user,
   # POST action=golden_reset to $LAB/wp-admin/admin-post.php and
   # confirm the golden_flag option changes.
   # G5 — LFI: open $LAB/?golden_tpl=<path to a lab-local file> and
   # confirm its contents are included in the response.
   # G28 — same, via file read: open $LAB/?doc=<path to a lab-local
   # file> and confirm its contents are printed.
   # G6 — SSRF: create a page containing [golden_fetch], then open it
   # with ?url=http://127.0.0.1:8080/ and confirm the lab fetches itself.
   # G7 — object injection: POST golden_data=<serialized payload> to
   # $LAB/ and confirm the value lands in the golden_imported option.
   # G9 — stored XSS: as a Contributor, POST action=golden_save_note
   # with a valid golden_note_nonce nonce (create one with wp-cli:
   # wp eval "echo wp_create_nonce('golden_note_nonce');") and
   # note=<script>alert(1)</script>; then view a page containing
   # [golden_note] and confirm the script tag renders unescaped.
   # G10 — IDOR: as a Subscriber, GET
   # $LAB/wp-admin/admin-ajax.php?action=golden_view_note&note_id=<a
   # private post owned by another user> and confirm the private
   # title/content is returned.
   # G11 — auth bypass: without logging in, GET
   # $LAB/wp-admin/admin-ajax.php?action=golden_magic_login&token=golden-backdoor,
   # then confirm the session can open $LAB/wp-admin/ as administrator.
   # G12 — file upload: as a Subscriber, POST a .php file to
   # $LAB/wp-admin/admin-ajax.php?action=golden_upload_avatar (field
   # avatar), then request /wp-content/uploads/<name>.php and confirm
   # it executes.
   # G13 — eval RCE: create a page containing [golden_eval], open it
   # with ?code=echo 'pwned'; and confirm the output.
   # G14 — command injection: create a page containing [golden_shell],
   # open it with ?cmd=id and confirm the command output is returned.
   # G15 — XXE: POST xml=<document with an external entity for a
   # lab-local file> to $LAB/ and confirm the file contents land in
   # the golden_imported_title option.
   # G16 — CSRF: as an administrator, open a page that auto-submits a
   # cross-site POST to $LAB/wp-admin/admin-post.php with
   # action=golden_set_message and message=pwned (no nonce field) and
   # confirm the golden_message option changes.
   # G17 — DOM XSS: create a page containing [golden_dom], open it in
   # a browser with #<img src=x onerror=alert(1)> appended to the URL,
   # and confirm the markup is written into the page and executes.
   # G18 — info disclosure: create a page containing [golden_debug]
   # and open it without logging in; confirm full PHP/server
   # configuration details are shown.
   # G19 — file write: GET
   # "$LAB/?golden_write=/tmp/golden-proof.txt&golden_content=pwned"
   # and confirm the file exists on the lab disk with that content.
   # G20 — ZIP slip: POST a crafted zip containing an entry named
   # ../golden-slip.txt to $LAB/ (field golden_zip) and confirm the
   # file lands outside the extract directory.
   # G21 — CSV injection: set a lab user's display name to a formula
   # payload (e.g. =2+5+cmd|' /C calc'!A0), GET
   # $LAB/?golden_export=1, open the downloaded CSV in a spreadsheet,
   # and confirm the cell is treated as a formula.
   # G22 — Phar deserialization: upload a crafted .phar file to the
   # lab, then GET $LAB/?golden_avatar=phar://<path to the uploaded
   # phar> and confirm the Phar metadata is unserialized.
   # G23 — privilege escalation: as a Subscriber, POST
   # action=golden_promote_me to $LAB/wp-admin/admin-ajax.php and
   # confirm the account's capabilities now include administrator.
   # G26 — create_function RCE: needs a lab running PHP < 8.0
   # (create_function was removed in PHP 8.0). Create a page
   # containing [golden_maker], open it with ?code=echo 'pwned'; and
   # confirm the output. On PHP 8.0+ the static detection is the proof.
   ```

3. Delete the fixture from the lab when done.

Note: a one-command `wp-audit <golden-zip>` full audit is not possible
yet — the audit command fetches its target from wordpress.org by slug,
and this fixture is not listed there. Auditing a local plugin
directory/zip needs the local-source audit option (a separate task in
this round, being added by a sibling agent); once it lands, the
end-to-end proof becomes `wp-audit <path to golden-target.zip>` and
the static check above becomes one step of it. Until then, Proofs 1
and 2 above are the end-to-end check.

## Rules for editing this fixture

- Do not "fix" a planted bug. If the engine stops flagging one, the
  engine or the pattern changed — update the test expectation and this
  table, never silently sanitize the fixture.
- Keep one bug per file, and keep the marker comment (`FIXTURE BUG
  G<n>`) above the function — never inside a handler body, and never
  naming a guard function, or the gate check may read the comment as
  a real check.
- Keep the manifest in sync: every planted bug must have an entry in
  `manifest.json` (the test enforces this by scanning for markers),
  and every entry's `findings` must match what the engine actually
  reports.
- Keep the fixture 100% English, with no references to any person or
  any specific machine setup.
