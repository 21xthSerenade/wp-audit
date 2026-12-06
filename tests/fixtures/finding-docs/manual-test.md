# Manual Test — Subscriber+ Stored XSS via display_name in breadcrumbs

Run this yourself in the local lab when the automated PoC was blocked or has not run yet.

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

## Preparation

- Lab running: `wp-audit lab up` (check `wp-audit lab status`).
- Plugin Example Plugin 5.0.6.2 active in the lab.
- Dummy account: log in as `labsub` (role subscriber).

## Steps

1. Run this one command in your terminal, wait for the result, then continue:

   ```sh
   curl -s -b cookies-labsub.txt 'http://127.0.0.1:8080/wp-login.php' -d 'log=labsub&pwd=labsub-pass'
   ```

2. Run this one command in your terminal, wait for the result, then continue:

   ```sh
   curl -s -b cookies-labsub.txt 'http://127.0.0.1:8080/?author=5'
   ```

## Expected result

HTTP 200 + raw <script>alert(1)</script> marker in the body

## Negative controls

- Repeat the steps above as a logged-out user → must fail (401/403).
- Repeat with clean input (no payload) → no impact.

## Cleanup

Restore fixtures to their original state after the test.

## Notes (common misreads)

- A 302 from `wp-login.php` = SUCCESSFUL login (redirect), not a failure.
- The cookie file is named `cookies-<user>.txt` — digit `1`, not letter `l`.
- The nonce for WP forms is the `wp_nonce` parameter (not `ure_nonce`).
- If the admin bar is missing from the curl HTML, suspect a LiteSpeed Cache ESI artifact: disable LiteSpeed Cache first, then repeat.
