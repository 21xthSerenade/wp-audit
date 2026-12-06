> **DRAFT — DO NOT SUBMIT.** This report framework was created by wp-audit and MUST be approved by the user manually before being sent to Patchstack. Tool this never submit own.

# [Example Plugin 5.0.6.2] Subscriber+ Stored XSS via display_name in breadcrumbs

## Summary

Subscriber+ Stored XSS via display_name in breadcrumbs in Example Plugin 5.0.6.2 allows a subscriber attacker to Stored cross-site scripting: any visitor of an author archive page runs attacker JavaScript in their session..

## Affected

- Plugin: Example Plugin (slug: `example-plugin`)
- Version: 5.0.6.2
- File/line: `includes/breadcrumbs.php:42`
- Bug type: Cross-Site Scripting (XSS)
- CVSS v3.1: 6.1 Medium (`CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N`)
- Fixed version: 5.0.7

## Preconditions

- WordPress with Example Plugin 5.0.6.2 installed and activated.
- Attacker role: subscriber.
- Nonce: obtainable.

## Steps to reproduce

1. curl -s -b cookies-labsub.txt 'http://127.0.0.1:8080/wp-login.php' -d 'log=labsub&pwd=labsub-pass'
2. curl -s -b cookies-labsub.txt 'http://127.0.0.1:8080/?author=5'

## Proof of concept

HTTP 200 response on /?author=5 contains the raw <script>alert(1)</script> payload.

## Impact

Stored cross-site scripting: any visitor of an author archive page runs attacker JavaScript in their session.

CVSS v3.1 vector: `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` (score 6.1, Medium).

## Remediation

Escape the display_name with esc_html() before rendering the breadcrumb label.
