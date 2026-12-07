"""Tests for report quality (v1.1 completion): Patchstack draft
validator (wpaudit/draftcheck.py) and the Coverage section in audit
reports (wpaudit/report.py).

Pure-function tests with dummy data only: hand-made draft dicts and
Markdown drafts, and synthetic audit data. No network, no lab, no
real drafts.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from wpaudit import draftcheck as draftcheck_mod
from wpaudit import report as report_mod


COMPLETE_DRAFT = {
    "title": "Subscriber+ Stored XSS via display_name in breadcrumbs",
    "description": ("The breadcrumb label renders the author display_name "
                    "without escaping, so a Subscriber can store a script "
                    "tag that runs in a visitor browser on author pages."),
    "poc": ("1. Log in as Subscriber and set display_name to "
            "<script>alert(1)</script>.\n"
            "2. Visit /?author=5 as an anonymous user.\n"
            "3. The script runs: HTTP 200 with the payload unescaped."),
    "impact": ("Stored cross-site scripting: any visitor of an author "
               "archive page runs attacker JavaScript in their session."),
    "cvss": 6.1,
    "affected_versions": "<= 5.0.6.2",
    "fixed_version": "not fixed in 5.0.6.2",
}

# Markdown shaped like the draft verdict.py/report.py generate.
COMPLETE_DRAFT_MD = """\
> **DRAFT — DO NOT SUBMIT.** This report framework was created by wp-audit.

# [Example Plugin 5.0.6.2] Subscriber+ Stored XSS via display_name in breadcrumbs

## Summary

The breadcrumb label renders the author display_name without escaping, so a Subscriber can store a script tag that runs in a visitor browser on author pages.

## Affected

- Plugin: Example Plugin (slug: `example-plugin`)
- Version: 5.0.6.2
- File/line: `includes/breadcrumbs.php:42`
- Fixed version: not fixed in 5.0.6.2
- CVSS v3.1: 6.1 Medium (`CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N`)

## Preconditions

- WordPress with Example Plugin 5.0.6.2 installed and activated.
- Attacker role: subscriber.

## Steps to reproduce

1. Log in as Subscriber and set display_name to <script>alert(1)</script>.
2. Visit /?author=5 as an anonymous user.
3. The script runs: HTTP 200 with the payload unescaped.

## Proof of concept

HTTP 200 response on /?author=5 contains the raw <script>alert(1)</script> payload.

## Impact

Stored cross-site scripting: any visitor of an author archive page runs attacker JavaScript in their session.

CVSS v3.1 vector: `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` (score 6.1, Medium).

## Remediation

Escape the display_name with esc_html() before rendering the breadcrumb label.
"""

# Same layout, but the way a fresh generated draft actually looks:
# placeholder steps/evidence, impact to be described, no fixed version.
GENERATED_DRAFT_MD = """\
> **DRAFT — DO NOT SUBMIT.** This report framework was created by wp-audit.

# [Example Plugin 5.0.6.2] Subscriber+ Stored XSS via display_name

## Summary

Stored XSS in Example Plugin 5.0.6.2 allows a subscriber attacker to run script in a visitor browser.

## Affected

- Plugin: Example Plugin (slug: `example-plugin`)
- Version: 5.0.6.2
- File/line: `includes/breadcrumbs.php:42`
- CVSS v3.1: not yet assessed

## Preconditions

- WordPress with Example Plugin 5.0.6.2 installed and activated.
- Attacker role: subscriber.

## Steps to reproduce

1. [FILL IN THE REPRODUCTION STEPS FROM THE LAB PoC — do not submit before step this complete]

## Proof of concept

[PASTE LAB EVIDENCE HERE — HTTP response / DB rows / screenshot that shows impact, with marker unique visible]

## Impact

To be described from the lab proof.

CVSS v3.1 vector: not yet assessed.

## Remediation

Add a capability check (current_user_can) and a nonce check on the affected handler, and escape output on render.
"""


def _audit_data(**overrides):
    """Minimal synthetic audit data for render_report()."""
    data = {
        "fetch": {"name": "Example Plugin", "slug": "example-plugin",
                  "version": "5.0.6.2", "active_installs": "100,000+",
                  "is_latest": True,
                  "patchstack": {"present": 0, "patched": 3,
                                 "vdp": "No VDP"}},
        "static": {"files": 10, "lines": 1234},
        "dynamic": {"lab_url": "http://127.0.0.1:8080/", "probes": []},
        "verdict": {"decision": "NO-FINDING",
                    "rationale": "No finding passed the strict gate."},
        "audit_date": "2026-12-06",
    }
    data.update(overrides)
    return data


class TestDraftValidatorDict(unittest.TestCase):
    def test_complete_draft_is_valid(self):
        result = draftcheck_mod.validate_draft(dict(COMPLETE_DRAFT))
        self.assertTrue(result["valid"])
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["issues"], [])

    def test_empty_draft_flags_every_field_by_name(self):
        result = draftcheck_mod.validate_draft({})
        self.assertFalse(result["valid"])
        self.assertEqual(result["missing"],
                         list(draftcheck_mod.REQUIRED_FIELDS))

    def test_each_missing_field_flagged_by_name(self):
        for field in draftcheck_mod.REQUIRED_FIELDS:
            draft = dict(COMPLETE_DRAFT)
            draft.pop(field)
            result = draftcheck_mod.validate_draft(draft)
            self.assertFalse(result["valid"], field)
            self.assertEqual(result["missing"], [field], field)

    def test_empty_string_counts_as_missing(self):
        draft = dict(COMPLETE_DRAFT, impact="   ")
        result = draftcheck_mod.validate_draft(draft)
        self.assertIn("impact", result["missing"])

    def test_placeholder_text_counts_as_incomplete(self):
        draft = dict(COMPLETE_DRAFT,
                     poc="[FILL IN THE REPRODUCTION STEPS FROM THE LAB POC]")
        result = draftcheck_mod.validate_draft(draft)
        self.assertIn("poc", result["missing"])

    def test_generic_title_counts_as_incomplete(self):
        draft = dict(COMPLETE_DRAFT, title="Vulnerability")
        result = draftcheck_mod.validate_draft(draft)
        self.assertIn("title", result["missing"])

    def test_too_short_description_counts_as_incomplete(self):
        draft = dict(COMPLETE_DRAFT, description="XSS here.")
        result = draftcheck_mod.validate_draft(draft)
        self.assertIn("description", result["missing"])

    def test_cvss_number_string_and_vector_accepted(self):
        for value in (7.5, "7.5", "7.5 (High)",
                      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
            draft = dict(COMPLETE_DRAFT, cvss=value)
            result = draftcheck_mod.validate_draft(draft)
            self.assertNotIn("cvss", result["missing"], value)

    def test_cvss_out_of_range_or_unassessed_rejected(self):
        for value in (11.0, -1, "not yet assessed", "no cvss here", ""):
            draft = dict(COMPLETE_DRAFT, cvss=value)
            result = draftcheck_mod.validate_draft(draft)
            self.assertIn("cvss", result["missing"], value)

    def test_affected_versions_needs_a_version_number(self):
        for value in ("?", "", "unknown"):
            draft = dict(COMPLETE_DRAFT, affected_versions=value)
            result = draftcheck_mod.validate_draft(draft)
            self.assertIn("affected_versions", result["missing"], value)
        for value in ("<= 1.2.3", "1.2.3", "up to 2.0.1", "3.6.0-3.6.2"):
            draft = dict(COMPLETE_DRAFT, affected_versions=value)
            result = draftcheck_mod.validate_draft(draft)
            self.assertNotIn("affected_versions", result["missing"], value)

    def test_fixed_version_may_state_not_fixed(self):
        for value in ("not fixed in 5.0.6.2", "no fixed version yet",
                      "fixed in 5.0.7"):
            draft = dict(COMPLETE_DRAFT, fixed_version=value)
            result = draftcheck_mod.validate_draft(draft)
            self.assertNotIn("fixed_version", result["missing"], value)


class TestDraftValidatorMarkdown(unittest.TestCase):
    def test_complete_markdown_draft_is_valid(self):
        result = draftcheck_mod.validate_draft_text(COMPLETE_DRAFT_MD)
        self.assertTrue(result["valid"], result["issues"])
        self.assertEqual(result["missing"], [])

    def test_generated_draft_flags_poc_impact_cvss_fixed(self):
        result = draftcheck_mod.validate_draft_text(GENERATED_DRAFT_MD)
        self.assertFalse(result["valid"])
        for field in ("poc", "impact", "cvss", "fixed_version"):
            self.assertIn(field, result["missing"], field)
        # Title, description and affected versions ARE substantive here.
        for field in ("title", "description", "affected_versions"):
            self.assertNotIn(field, result["missing"], field)

    def test_generated_draft_has_fixed_version_line(self):
        # Regression: the draft generator used to emit no fixed-version
        # statement, so draft-check flagged fixed_version on every
        # fresh draft. A generated draft states "not fixed in <version>"
        # when no fixed version is known (never invents one).
        from wpaudit import verdict as verdict_mod
        finding = {
            "title": "Missing capability check on AJAX handler",
            "role": "subscriber", "file": "includes/ajax.php", "line": 42,
            "impact": "A subscriber can delete arbitrary posts.",
            "steps": ["Log in as subscriber.",
                      "POST action=delete_post with id=1."],
        }
        meta = {"name": "Example Plugin", "slug": "example-plugin",
                "version": "1.2.3"}
        draft = verdict_mod.draft_patchstack_report(
            finding, meta, {}, 7.5,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N")
        self.assertIn("not fixed in 1.2.3", draft)
        result = draftcheck_mod.validate_draft_text(draft)
        self.assertNotIn("fixed_version", result["missing"], result)

    def test_generated_draft_uses_known_fixed_version(self):
        from wpaudit import verdict as verdict_mod
        finding = {
            "title": "Missing capability check on AJAX handler",
            "role": "subscriber", "file": "includes/ajax.php", "line": 42,
            "impact": "A subscriber can delete arbitrary posts.",
            "steps": ["Log in as subscriber."],
            "fixed_version": "1.2.4",
        }
        meta = {"name": "Example Plugin", "slug": "example-plugin",
                "version": "1.2.3"}
        draft = verdict_mod.draft_patchstack_report(
            finding, meta, {}, 7.5,
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N")
        self.assertIn("Fixed version: 1.2.4", draft)
        result = draftcheck_mod.validate_draft_text(draft)
        self.assertNotIn("fixed_version", result["missing"], result)

    def test_parse_extracts_title_without_bracket_prefix(self):
        fields = draftcheck_mod.parse_draft_text(COMPLETE_DRAFT_MD)
        self.assertTrue(fields["title"].startswith("Subscriber+ Stored"))
        self.assertEqual(fields["cvss"], "6.1")
        self.assertIn("5.0.6.2", fields["affected_versions"])


class TestDraftCheckCli(unittest.TestCase):
    def _write_draft(self, tmpdir, text):
        path = os.path.join(tmpdir, "patchstack-draft.md")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return tmpdir

    def test_valid_finding_dir_returns_zero(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            self._write_draft(tmpdir, COMPLETE_DRAFT_MD)
            args = draftcheck_mod.build_draft_check_parser().parse_args(
                [tmpdir])
            self.assertEqual(draftcheck_mod.cmd_draft_check(args), 0)

    def test_incomplete_finding_dir_returns_one(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            self._write_draft(tmpdir, GENERATED_DRAFT_MD)
            args = draftcheck_mod.build_draft_check_parser().parse_args(
                [tmpdir])
            self.assertEqual(draftcheck_mod.cmd_draft_check(args), 1)

    def test_missing_draft_file_returns_two(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            args = draftcheck_mod.build_draft_check_parser().parse_args(
                [tmpdir])
            self.assertEqual(draftcheck_mod.cmd_draft_check(args), 2)


class TestCoverageSection(unittest.TestCase):
    def test_coverage_section_lists_untested_items_with_reasons(self):
        data = _audit_data(coverage=[
            {"item": "Paid-course enrollment flow",
             "reason": "no paid course fixture exists in the lab"},
            {"item": "Multisite mode",
             "reason": "lab is single-site only"},
        ])
        text = report_mod.render_report(None, data)
        self.assertIn("## 5. Coverage", text)
        self.assertIn("Paid-course enrollment flow", text)
        self.assertIn("no paid course fixture exists in the lab", text)
        self.assertIn("Multisite mode", text)
        self.assertIn("lab is single-site only", text)

    def test_coverage_collects_run_records(self):
        data = _audit_data()
        data["dynamic"] = {
            "lab_url": "http://127.0.0.1:8080/",
            "reason": "--static-only: dynamic phase skipped.",
            "summary": {"skipped": 2},
            "binder": {"skipped_entries": [
                {"tactic": "T-123", "reason": "no sink bound"}],
                "unbound_sinks": ["sink_a"]},
            "factory": {"manual": [
                {"object": "paid LMS course",
                 "reason": "needs manual setup in the lab"}],
                "not_applicable": ["webhook endpoints"]},
            "probes": [{"id": "P1", "probe": "probe one",
                        "verdict": "SKIPPED", "reason": "lab down"}],
        }
        data["static"] = {"files": 10, "lines": 1234,
                          "guard_skipped": [
                              {"id": "S1",
                               "reason": "known false positive"}]}
        text = report_mod.render_report(None, data)
        for fragment in ("Dynamic probes", "2 dynamic probe(s) skipped",
                         "Binder entry: T-123", "unbound sink: sink_a",
                         "Fixture: paid LMS course",
                         "Not applicable: webhook endpoints",
                         "Probe P1", "guard: S1"):
            self.assertIn(fragment, text, fragment)

    def test_coverage_renders_int_skipped_entries(self):
        # Regression: the binder summary used to store
        # skipped_entries as a COUNT, and the report iterated it as
        # a list (TypeError crash, no report written).  Legacy and
        # resumed dynamic.json files still carry the int — render a
        # count summary instead of crashing.
        data = _audit_data()
        data["dynamic"] = {
            "lab_url": "http://127.0.0.1:8080/",
            "binder": {"skipped_entries": 3,
                       "deferred_bindings": 1,
                       "unbound_sinks": 0,
                       "uncovered_sinks": 0},
            "probes": [],
        }
        text = report_mod.render_report(None, data)
        self.assertIn("3 skipped entry point(s)", text)

    def test_coverage_renders_list_skipped_entries(self):
        # Current shape: skipped_entries is the entry list (type /
        # name / file / line / reason, as build_target_map records
        # them) — each one renders with its name and reason.
        data = _audit_data()
        data["dynamic"] = {
            "lab_url": "http://127.0.0.1:8080/",
            "binder": {"skipped_entries": [
                {"type": "shortcode", "name": "demo_gallery",
                 "file": "inc/shortcode.php", "line": 3,
                 "reason": "shortcode needs a seeded post"},
                {"type": "cron", "name": "demo_cleanup",
                 "file": "inc/cron.php", "line": 7,
                 "reason": "cron entries are not callable over HTTP"}],
                       "deferred_bindings": 0,
                       "unbound_sinks": 0,
                       "uncovered_sinks": 0},
            "probes": [],
        }
        text = report_mod.render_report(None, data)
        self.assertIn("Binder entry: demo_gallery", text)
        self.assertIn("shortcode needs a seeded post", text)
        self.assertIn("Binder entry: demo_cleanup", text)
        self.assertIn("cron entries are not callable over HTTP", text)

    def test_no_finding_never_claims_100_percent_safe(self):
        text = report_mod.render_report(None, _audit_data())
        self.assertIn("NO FINDING", text)
        self.assertIn("NOT a claim", text)
        self.assertNotIn("100% safe", text)
        self.assertIn("## 5. Coverage", text)

    def test_coverage_section_present_even_with_no_gaps_recorded(self):
        text = report_mod.render_report(None, _audit_data())
        self.assertIn("No skipped items were recorded by this run", text)
        self.assertIn("anything outside those was not tested", text)

    def test_audit_json_carries_coverage(self):
        data = _audit_data(coverage=[
            {"item": "Webhook endpoints",
             "reason": "no webhook receiver in the lab"}])
        audit_json = report_mod.build_audit_json(data)
        self.assertEqual(len(audit_json["coverage"]), 1)
        self.assertEqual(audit_json["coverage"][0]["item"],
                         "Webhook endpoints")

    def test_verdict_line_no_finding_points_at_coverage(self):
        line = report_mod._verdict_line({"decision": "NO-FINDING"})
        self.assertIn("NOT a claim that the plugin is safe", line)
        self.assertIn("Coverage", line)


if __name__ == "__main__":
    unittest.main()
