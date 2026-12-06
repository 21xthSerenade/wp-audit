# Documentation — Subscriber+ Stored XSS via display_name in breadcrumbs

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

## Description

The breadcrumb label renders the author display_name without escaping, so a Subscriber can store a script tag that runs in a visitor browser on author pages.

## Root cause

- Hypothesis: display_name is rendered raw in the breadcrumb label.
- Existing guard: no escaping on the breadcrumb label path
- Missing condition: lab proof that the payload executes

## Affected code

- File: `includes/breadcrumbs.php:42`

```php
echo $author->display_name;
```

## Impact

Stored cross-site scripting: any visitor of an author archive page runs attacker JavaScript in their session.

## How to reproduce

In the lab, act as subscriber against Example Plugin 5.0.6.2 (http://127.0.0.1:8080).

1. Log in as subscriber by sending POST /wp-login.php (a 302 redirect from wp-login.php means the login succeeded).
2. Send GET /?author=5 as subscriber.

Observe: HTTP 200 + raw <script>alert(1)</script> marker in the body

## Attack narrative

Subscriber logs in, sets display_name to a script tag, and an anonymous visit to /?author=5 runs it.

## CVSS

- Score: 6.1
- Vector: `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N`
- Zero Day: no

## Scope

- Attacker role: subscriber
- Nonce: obtainable
- VDP/mVDP: not indicated

## Suggested fix

Escape the display_name with esc_html() before rendering the breadcrumb label.

## Additional information

### Lab environment

- WordPress version: 6.7.1
- PHP version: 8.2.14
- Lab profile: woocommerce
- Lab URL: http://127.0.0.1:8080

### References

- CVE-2026-100152 (patchstack): https://patchstack.com/database/wordpress/plugin/example-plugin/vulnerability/wordpress-example-plugin-5-0-2-1-stored-xss

### Related findings in this audit

- S2
- S3

## Verbose log (excerpt)

```
P3 CONFIRMED: marker <script>alert(1)</script> in body
```
