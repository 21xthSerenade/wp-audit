"""wp-audit — vendor disclosure email draft (Zephyr path, P1).

Used when a finding is lab-CONFIRMED with real impact, but the
Patchstack path is closed (below threshold / role out of scope / No VDP).
The vendor is contacted DIRECTLY (like Zephyr Project Manager to Dylan
Kotze and User Role Editor to Vladimir Garagulia) for a changelog credit.

This module ONLY renders a draft — it never sends email itself.
Sending stays manual by the user (or via the email_management skill
after the user approves the text).

The template follows references/report-templates.md (vendor disclosure):
English, short, professional, full chain + proposed fix,
asks for a changelog credit, offers a re-test, and the report stays private
until the fix ships (90-day coordinated disclosure).
"""

import json
import os
from datetime import date, timedelta

try:  # used as a package (wp-audit/wpaudit/...)
    from . import __version__ as _TOOL_VERSION
except ImportError:  # used as a standalone module
    _TOOL_VERSION = "0.1.0"

__all__ = ["render_vendor_email", "cmd_disclose"]

# Standard coordinated disclosure window used by this hunt.
DISCLOSURE_WINDOW_DAYS = 90


def _get(finding, *keys, default=""):
    """Take the first present value from several synonym keys."""
    for key in keys:
        value = finding.get(key)
        if value not in (None, ""):
            return value
    return default


def render_vendor_email(finding, meta, vendor_name,
                        reporter="21xthSerenade"):
    """Render a vendor disclosure email draft (str, English).

    ``finding`` follows the ARCHITECTURE.md finding schema, plus optional
    keys: ``description``, ``impact``, ``suggested_fix``, ``steps``
    (list of reproduction steps), ``lab_poc`` (lab evidence notes),
    ``chain`` (list of chain steps file:line). ``meta`` from fetch.json
    (``name``, ``slug``, ``version``, ``active_installs``).
    ``vendor_name`` vendor / maintainer name (e.g. "Yoast").
    """
    finding = finding or {}
    meta = meta or {}
    name = meta.get("name") or meta.get("slug") or "Plugin"
    slug = meta.get("slug") or finding.get("slug") or "?"
    version = meta.get("version") or finding.get("version") or "?"
    title = _get(finding, "title", default="Security vulnerability")
    role = _get(finding, "role", default="?")
    vector = _get(finding, "cvss_vector", default="")
    cvss = finding.get("cvss_score")
    file_line = "%s:%s" % (_get(finding, "file", default="?"),
                           _get(finding, "line", default="?"))
    today = date.today()
    deadline = today + timedelta(days=DISCLOSURE_WINDOW_DAYS)

    # Chain: an explicit list wins; otherwise use file:line +
    # hypothesis/guard/missing_condition from the finding schema.
    chain = finding.get("chain")
    if isinstance(chain, str):
        chain_lines = [chain]
    elif isinstance(chain, list):
        chain_lines = [str(c) for c in chain]
    else:
        chain_lines = ["%s — %s" % (file_line,
                                     _get(finding, "hypothesis",
                                          default="see description below"))]
        if finding.get("guard"):
            chain_lines.append("Existing guard: %s" % finding["guard"])
        if finding.get("missing_condition"):
            chain_lines.append("Missing condition: %s"
                               % finding["missing_condition"])

    steps = finding.get("steps") or finding.get("poc_steps") or []
    if isinstance(steps, str):
        steps = [steps]
    if steps:
        steps_text = "\n".join("%d. %s" % (n + 1, s)
                               for n, s in enumerate(steps))
    else:
        steps_text = ("1. [FILL IN REPRODUCTION STEPS FROM THE LAB PoC — "
                      "do not send this email before these steps are "
                      "complete]")

    if cvss is not None and vector:
        cvss_text = "CVSS v3.1: %.1f (`%s`)." % (float(cvss), vector)
    elif cvss is not None:
        cvss_text = "CVSS v3.1: %.1f." % float(cvss)
    elif vector:
        cvss_text = "CVSS v3.1 vector: `%s` (score not yet calculated)." % vector
    else:
        cvss_text = "CVSS v3.1: not yet scored."

    lines = [
        "Subject: Security report: %s %s - %s" % (name, version, title),
        "",
        "Hi %s team," % vendor_name,
        "",
        "I'm %s, an independent WordPress security researcher. I found "
        "a security issue in %s %s (slug: `%s`) while auditing it in my "
        "local lab, and I'm reporting it to you directly so it can be "
        "fixed and credited." % (reporter, name, version, slug),
        "",
        "## What the issue is",
        "",
        "%s" % (_get(finding, "description",
                      "impact", default=title)),
        "",
        "Affected version: %s %s. Affected code: `%s`."
        % (name, version, file_line),
        "",
        "## Chain (source to sink)",
        "",
    ]
    for item in chain_lines:
        lines.append("- %s" % item)
    lines.extend([
        "",
        "## Steps to reproduce (local lab only)",
        "",
        steps_text,
        "",
        "Lab setup: local WordPress install, dummy test accounts only "
        "(attacker role: %s). No live site and no real user data were "
        "involved." % role,
        "",
        "## Impact",
        "",
        "%s" % (_get(finding, "impact",
                      default="See the description above.")),
        "",
        cvss_text,
        "",
        "## Proposed fix",
        "",
        "%s" % (_get(finding, "suggested_fix",
                      default="Add a capability check (current_user_can) "
                              "and a nonce check on the affected handler, "
                              "and escape output on render.")),
        "",
        "## Coordinated disclosure",
        "",
        "I will keep this report private until a fix is released. My "
        "standard window is %d days (until %s). If you need more time, "
        "please let me know and I'm happy to extend it." % (
            DISCLOSURE_WINDOW_DAYS, deadline.isoformat()),
        "I can re-test the fix against a beta build if that helps, and "
        "I'd appreciate a credit in the changelog (as %s) once the fix "
        "ships." % reporter,
        "",
        "Thank you for maintaining %s — happy to answer any questions "
        "about the reproduction steps above." % name,
        "",
        "Best regards,",
        reporter,
        "",
        "---",
        "Draft generated by wp-audit %s on %s. DRAFT ONLY — do not send "
        "before the user approves the text." % (_TOOL_VERSION,
                                             today.isoformat()),
    ])
    return "\n".join(lines)


def _load_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def cmd_disclose(args):
    """Handler CLI `wp-audit disclose ...` (return exit code).

    Arguments (see the wiring snippet in the report): --finding FILE
    (finding JSON, required), --meta FILE (fetch.json meta JSON,
    optional — when missing, meta is taken from the finding itself),
    --vendor NAME (required), --reporter NAME (default 21xthSerenade),
    --out FILE (optional — when given, the draft is written to the file,
    otherwise printed).
    """
    if not getattr(args, "finding", None):
        print("disclose: --finding FILE (finding JSON) required.")
        return 2
    if not getattr(args, "vendor", None):
        print("disclose: --vendor NAME required.")
        return 2
    try:
        finding = _load_json(args.finding)
    except (OSError, ValueError) as exc:
        print("disclose: cannot read %s: %s" % (args.finding, exc))
        return 1
    meta = {}
    if getattr(args, "meta", None):
        try:
            raw_meta = _load_json(args.meta)
            # fetch.json wraps meta under the "meta" key; accept both.
            meta = raw_meta.get("meta") if isinstance(raw_meta, dict) \
                else raw_meta
            if not isinstance(meta, dict):
                meta = {}
        except (OSError, ValueError) as exc:
            print("disclose: cannot read %s: %s" % (args.meta, exc))
            return 1
    email = render_vendor_email(
        finding, meta, args.vendor,
        reporter=getattr(args, "reporter", None) or "21xthSerenade")
    out = getattr(args, "out", None)
    if out:
        try:
            with open(out, "w", encoding="utf-8") as fh:
                fh.write(email)
            print("Vendor disclosure draft written to %s" % out)
        except OSError as exc:
            print("disclose: cannot write %s: %s" % (out, exc))
            return 1
    else:
        print(email)
    print("")
    print("DRAFT ONLY — do not send before the user approves the text.")
    return 0


if __name__ == "__main__":
    # Demo: W1 Duplicate Post (ledger entry 7) to Yoast.
    _finding = {
        "id": "W1",
        "title": "Contributor+ Second-Order Private-Post Disclosure "
                 "via check-changes diff",
        "file": "check-changes-handler.php", "line": 10,
        "role": "contributor", "nonce": "obtainable",
        "status": "confirmed",
        "cvss_vector": "AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
        "cvss_score": 3.1,
        "hypothesis": "check-changes handler guarded only by a per-copy "
                      "nonce, no capability check on the original post.",
        "guard": "Per-copy nonce only.",
        "missing_condition": "A read_post/edit_post check on the original "
                             "post before rendering the diff.",
        "impact": "A Contributor holding a Rewrite & Republish copy can "
                  "read the current title/content/excerpt of the original "
                  "post even after it went private (lab-CONFIRMED: "
                  "canary PRIVATE-CANARY-789 leaked in the diff).",
        "suggested_fix": "Check read_post/edit_post on the original post "
                         "before rendering the diff in check_changes.",
        "steps": [
            "Create a Rewrite & Republish copy of an admin post as "
            "contributor (copy_posts).",
            "Make the original post private and change its content to a "
            "canary string.",
            "As the contributor, call the check-changes handler for the "
            "copy with its valid nonce.",
            "The returned diff contains the canary from the now-private "
            "original post.",
        ],
    }
    _meta = {"name": "Duplicate Post", "slug": "duplicate-post",
             "version": "4.7", "active_installs": "3,000,000+"}
    print(render_vendor_email(_finding, _meta, "Yoast"))
