"""Tests for enriched finding-folder docs (workstream F, v1.2).

The four finding-folder files (poc.md, documentation.md,
manual-test.md, technique.md) must be complete reports: a Standard
Information block, per-step PoC explanations, a "How to reproduce"
narrative and an "Additional information" section in documentation.md,
plus the explicit ``bug_type`` vulnerability class on the finding.

Pure-function tests with dummy fixtures only — no network, no lab,
no live probing. Two fixtures: COMPLETE (every field the pipeline
can record) and SPARSE (fields deliberately missing, so placeholders
appear ONLY for those fields).
"""

import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from wpaudit import draftcheck as draftcheck_mod
from wpaudit import report as report_mod
from wpaudit import verdict as verdict_mod

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"

COMPLETE_FINDING = {
    "id": "F1",
    "title": "Subscriber+ Stored XSS via display_name in breadcrumbs",
    "kind": "sink-echo",
    "file": "includes/breadcrumbs.php",
    "line": 42,
    "snippet": "echo $author->display_name;",
    "role": "subscriber",
    "nonce": "obtainable",
    "cvss_score": 6.1,
    "cvss_vector": VECTOR,
    "description": ("The breadcrumb label renders the author display_name "
                    "without escaping, so a Subscriber can store a script "
                    "tag that runs in a visitor browser on author pages."),
    "hypothesis": "display_name is rendered raw in the breadcrumb label.",
    "guard": "no escaping on the breadcrumb label path",
    "missing_condition": "lab proof that the payload executes",
    "impact": ("Stored cross-site scripting: any visitor of an author "
               "archive page runs attacker JavaScript in their session."),
    "suggested_fix": "Escape the display_name with esc_html() before "
                     "rendering the breadcrumb label.",
    "steps": [
        "curl -s -b cookies-labsub.txt "
        "'http://127.0.0.1:8080/wp-login.php' "
        "-d 'log=labsub&pwd=labsub-pass'",
        "curl -s -b cookies-labsub.txt "
        "'http://127.0.0.1:8080/?author=5'",
    ],
    "expected_result": "HTTP 200 + raw <script>alert(1)</script> marker "
                       "in the body",
    "dynamic_evidence": {
        "status": "confirmed",
        "evidence": "HTTP 200 response on /?author=5 contains the raw "
                    "<script>alert(1)</script> payload.",
    },
    "lab_url": "http://127.0.0.1:8080",
    "test_user": "labsub",
    "vector_id": "vec-xss-breadcrumb",
    "probe_template": "P3",
    "technique": "Static pattern sink-echo + probe P3 (lab CONFIRMED)",
    "narrative": ("Subscriber logs in, sets display_name to a script tag, "
                  "and an anonymous visit to /?author=5 runs it."),
    "log_excerpt": "P3 CONFIRMED: marker <script>alert(1)</script> in body",
    "fixed_version": "5.0.7",
    "duplicate_check": {
        "date": "2026-12-06",
        "result": "possible-duplicate",
        "matches": [
            {"source": "patchstack",
             "title": "Example Plugin <= 5.0.2.1 - Stored XSS",
             "entry": "Example Plugin <= 5.0.2.1 - Stored XSS",
             "affected": "<= 5.0.2.1",
             "shared_keywords": ["stored", "xss"],
             "url": "https://patchstack.com/database/wordpress/plugin/"
                    "example-plugin/vulnerability/"
                    "wordpress-example-plugin-5-0-2-1-stored-xss",
             "cve_id": "CVE-2026-100152",
             "corpus": []},
        ],
    },
    "merged_from": ["S2", "S3"],
}

COMPLETE_META = {
    "name": "Example Plugin",
    "slug": "example-plugin",
    "version": "5.0.6.2",
    "wordpress_version": "6.7.1",
    "php_version": "8.2.14",
    "lab_profile": "woocommerce",
    "patchstack": {"vdp": "not indicated", "mvdp": False},
}

# Deliberately sparse: no CVSS, no steps, no description/impact, no
# duplicate check, no merged ids, no WP/PHP versions, no profile,
# no VDP record, no tested version in meta. Placeholders must appear
# ONLY for these fields (bug type still derives from the kind).
SPARSE_FINDING = {
    "id": "S1",
    "title": "Handler test_handler has no capability check",
    "kind": "missing-cap-check",
    "file": "includes/admin.php",
    "line": 10,
    "role": "subscriber",
    "hypothesis": "Handler test_handler does not call current_user_can().",
    "guard": "not checked dynamically",
    "missing_condition": "curl proof needed.",
    "status": "candidate",
}

SPARSE_META = {
    "name": "Example Plugin",
    "slug": "example-plugin",
}

GOLDEN_DIR = os.path.join(os.path.dirname(__file__), "fixtures",
                          "finding-docs")


def _render_all(finding, meta):
    return {
        "poc.md": report_mod._render_poc_md(finding, meta),
        "documentation.md": report_mod._render_documentation_md(finding,
                                                                  meta),
        "manual-test.md": report_mod._render_manual_test_md(finding, meta,
                                                            lang="en"),
        "manual-test-id.md": report_mod._render_manual_test_md(
            finding, meta, lang="id"),
        "technique.md": report_mod._render_technique_md(finding, meta),
        "patchstack-draft.md": report_mod.render_patchstack_draft(
            finding, meta),
    }


class TestBugType(unittest.TestCase):
    def test_bug_type_for_known_kinds(self):
        cases = {
            ("missing-cap-check", None):
                "Broken Access Control (Missing Capability Check)",
            ("missing-nonce", None):
                "Cross-Site Request Forgery (CSRF)",
            ("rest-no-perm", None):
                "Broken Access Control (REST Route Without Permission "
                "Callback)",
            ("sink-sql", "Sink sink-sql-var with user input at a.php:1"):
                "SQL Injection (SQLi)",
            ("sink-echo", "Sink sink-echo-user-input at a.php:1"):
                "Cross-Site Scripting (XSS)",
            ("sink-ssrf", "Sink sink-remote-user-url at a.php:1"):
                "Server-Side Request Forgery (SSRF)",
            # Kind sink-phar is shared: the pattern name in the title
            # must win — a file-op sink is NOT Phar deserialization.
            ("sink-phar", "Sink sink-file-op-var with user input at a.php:1"):
                "Path Traversal / Arbitrary File Operation",
            ("sink-phar", "Sink sink-phar-scheme with user input at a.php:1"):
                "PHP Object Injection via Phar Deserialization",
            ("js-secret", "Exposed secret in bundle.js"):
                "Sensitive Data Exposure (Exposed Secret)",
            ("sink-dom", "DOM XSS sink innerHTML fed by location.hash"):
                "DOM-Based Cross-Site Scripting (DOM XSS)",
        }
        for (kind, title), expected in cases.items():
            self.assertEqual(verdict_mod.bug_type_for(kind, title),
                             expected, kind)

    def test_bug_type_for_unknown_kind_is_none(self):
        self.assertIsNone(verdict_mod.bug_type_for("something-new"))
        self.assertIsNone(verdict_mod.bug_type_for(None, None))
        self.assertIsNone(verdict_mod.bug_type_for("", ""))

    def test_evaluate_sets_bug_type_and_keeps_explicit_value(self):
        finding = {"id": "S1", "kind": "missing-cap-check",
                   "title": "Handler x has no capability check",
                   "role": "subscriber", "status": "candidate"}
        verdict_mod.evaluate(finding, {"name": "Example Plugin",
                                       "slug": "example-plugin",
                                       "version": "1.0.0"},
                             {"vdp": "none"}, None, None)
        self.assertEqual(
            finding["bug_type"],
            "Broken Access Control (Missing Capability Check)")
        explicit = dict(finding, bug_type="Custom Class")
        verdict_mod.evaluate(explicit, {"name": "Example Plugin",
                                        "slug": "example-plugin",
                                        "version": "1.0.0"},
                             {"vdp": "none"}, None, None)
        self.assertEqual(explicit["bug_type"], "Custom Class")


class TestInformationBlock(unittest.TestCase):
    def test_complete_fixture_has_every_field(self):
        docs = _render_all(copy.deepcopy(COMPLETE_FINDING), COMPLETE_META)
        for name in ("poc.md", "documentation.md", "technique.md"):
            text = docs[name]
            self.assertIn("## Information", text, name)
            self.assertIn("Example Plugin (slug: `example-plugin`)",
                          text, name)
            self.assertIn("| Version tested | 5.0.6.2 |", text, name)
            self.assertIn("| Bug type | Cross-Site Scripting (XSS) |",
                          text, name)
            self.assertIn("| Severity | Medium |", text, name)
            self.assertIn("6.1 (Medium) (`%s`)" % VECTOR, text, name)
            self.assertIn("| Attacker role | subscriber |", text, name)
            self.assertIn("| VDP / mVDP | VDP: not indicated; mVDP: no |",
                          text, name)
            self.assertIn("| Affected versions | < 5.0.7 (fixed in 5.0.7; "
                          "tested version 5.0.6.2) |", text, name)
            self.assertNotIn("[FILL IN", text, name)

    def test_manual_test_has_information_in_both_languages(self):
        docs = _render_all(copy.deepcopy(COMPLETE_FINDING), COMPLETE_META)
        self.assertIn("## Information", docs["manual-test.md"])
        self.assertIn("| Bug type | Cross-Site Scripting (XSS) |",
                      docs["manual-test.md"])
        self.assertIn("## Informasi", docs["manual-test-id.md"])
        self.assertIn("| Jenis bug | Cross-Site Scripting (XSS) |",
                      docs["manual-test-id.md"])
        self.assertIn("| Versi yang diuji | 5.0.6.2 |",
                      docs["manual-test-id.md"])

    def test_sparse_fixture_placeholders_only_for_missing_fields(self):
        docs = _render_all(copy.deepcopy(SPARSE_FINDING), SPARSE_META)
        for name in ("poc.md", "documentation.md", "technique.md"):
            text = docs[name]
            self.assertIn("## Information", text, name)
            # Bug type derives from the kind, so it is NOT a placeholder.
            self.assertIn("| Bug type | Broken Access Control (Missing "
                          "Capability Check) |", text, name)
            self.assertIn("[FILL IN — tested version]", text, name)
            self.assertIn("[FILL IN — severity (CVSS not assessed yet)]",
                          text, name)
            self.assertIn("[FILL IN — CVSS not assessed yet]", text, name)
            self.assertIn("[FILL IN — VDP/mVDP status]", text, name)
            self.assertIn("[FILL IN — affected version range]", text, name)
            # No placeholder may appear for a field that IS present.
            self.assertNotIn("[FILL IN — attacker role]", text, name)
            self.assertNotIn("[FILL IN — vulnerability class]", text, name)

    def test_explicit_bug_type_is_used_verbatim(self):
        finding = copy.deepcopy(COMPLETE_FINDING)
        finding["bug_type"] = "Stored Cross-Site Scripting (XSS)"
        text = report_mod._render_poc_md(finding, COMPLETE_META)
        self.assertIn("| Bug type | Stored Cross-Site Scripting (XSS) |",
                      text)


class TestPocStepExplanations(unittest.TestCase):
    def test_every_step_gets_an_explanation(self):
        text = report_mod._render_poc_md(copy.deepcopy(COMPLETE_FINDING),
                                         COMPLETE_META)
        self.assertIn("Sends POST /wp-login.php as subscriber using the "
                      "subscriber session cookie; observe the response "
                      "before continuing.", text)
        self.assertIn("Sends GET /?author=5 as subscriber using the "
                      "subscriber session cookie; observe: HTTP 200 + raw "
                      "<script>alert(1)</script> marker in the body", text)

    def test_non_curl_step_gets_factual_fallback_line(self):
        finding = copy.deepcopy(COMPLETE_FINDING)
        finding["steps"] = ["Log in to wp-admin as subscriber."]
        text = report_mod._render_poc_md(finding, COMPLETE_META)
        self.assertIn("Carry out this step as subscriber; observe the "
                      "response before continuing.", text)

    def test_sparse_finding_keeps_step_placeholder(self):
        text = report_mod._render_poc_md(copy.deepcopy(SPARSE_FINDING),
                                         SPARSE_META)
        self.assertIn("[FILL IN STEP 1 FROM THE LAB POC", text)


class TestHowToReproduce(unittest.TestCase):
    def test_complete_fixture_narrative(self):
        text = report_mod._render_documentation_md(
            copy.deepcopy(COMPLETE_FINDING), COMPLETE_META)
        self.assertIn("## How to reproduce", text)
        self.assertIn("In the lab, act as subscriber against Example "
                      "Plugin 5.0.6.2 (http://127.0.0.1:8080).", text)
        self.assertIn("1. Log in as subscriber by sending POST "
                      "/wp-login.php (a 302 redirect from wp-login.php "
                      "means the login succeeded).", text)
        self.assertIn("2. Send GET /?author=5 as subscriber.", text)
        self.assertIn("Observe: HTTP 200 + raw <script>alert(1)</script> "
                      "marker in the body", text)
        # The narrative is distinct from the curl steps in poc.md.
        self.assertNotIn("curl -s -b cookies-labsub.txt", text)

    def test_sparse_finding_marks_unknown_steps(self):
        text = report_mod._render_documentation_md(
            copy.deepcopy(SPARSE_FINDING), SPARSE_META)
        self.assertIn("## How to reproduce", text)
        self.assertIn("[FILL IN — end-to-end reproduction steps from the "
                      "lab PoC", text)


class TestAdditionalInformation(unittest.TestCase):
    def test_complete_fixture_lab_references_related(self):
        text = report_mod._render_documentation_md(
            copy.deepcopy(COMPLETE_FINDING), COMPLETE_META)
        self.assertIn("## Additional information", text)
        self.assertIn("- WordPress version: 6.7.1", text)
        self.assertIn("- PHP version: 8.2.14", text)
        self.assertIn("- Lab profile: woocommerce", text)
        self.assertIn("- Lab URL: http://127.0.0.1:8080", text)
        self.assertIn("### References", text)
        self.assertIn("CVE-2026-100152 (patchstack): "
                      "https://patchstack.com/database/wordpress/plugin/"
                      "example-plugin/vulnerability/"
                      "wordpress-example-plugin-5-0-2-1-stored-xss", text)
        self.assertIn("### Related findings in this audit", text)
        self.assertIn("- S2", text)
        self.assertIn("- S3", text)

    def test_sparse_fixture_none_and_placeholders(self):
        text = report_mod._render_documentation_md(
            copy.deepcopy(SPARSE_FINDING), SPARSE_META)
        self.assertIn("- WordPress version: [FILL IN — WordPress version "
                      "in the lab]", text)
        self.assertIn("- PHP version: [FILL IN — PHP version in the lab]",
                      text)
        self.assertIn("- Lab profile: [FILL IN — lab profile used "
                      "(if any)]", text)
        self.assertIn("### References\n\nnone", text)
        self.assertIn("### Related findings in this audit\n\nnone", text)

    def test_verdict_duplicate_check_is_also_used(self):
        finding = copy.deepcopy(COMPLETE_FINDING)
        dup = finding.pop("duplicate_check")
        finding["verdict"] = {"duplicate_check": dup}
        text = report_mod._render_documentation_md(finding, COMPLETE_META)
        self.assertIn("CVE-2026-100152 (patchstack): "
                      "https://patchstack.com/database/wordpress/plugin/"
                      "example-plugin/vulnerability/"
                      "wordpress-example-plugin-5-0-2-1-stored-xss", text)


class TestLabEnvironmentThreading(unittest.TestCase):
    """The CLI threads the compat pre-check's lab versions (compat.json
    "lab") and Stage 1's applied profiles (static.json "lab_profiles")
    into the render meta — the renderer must show those real values,
    not placeholders."""

    def test_compat_lab_versions_and_static_profiles_render(self):
        meta = {
            "name": "Example Plugin",
            "slug": "example-plugin",
            "version": "5.0.6.2",
            "lab": {"wp_version": "6.7.1", "php_version": "8.2.14"},
            "lab_profiles": {"confirmed": ["woocommerce"],
                             "applied": ["woocommerce"]},
            "patchstack": {"vdp": "not indicated", "mvdp": False},
        }
        text = report_mod._render_documentation_md(
            copy.deepcopy(COMPLETE_FINDING), meta)
        self.assertIn("- WordPress version: 6.7.1", text)
        self.assertIn("- PHP version: 8.2.14", text)
        self.assertIn("- Lab profile: woocommerce", text)
        self.assertNotIn("[FILL IN — WordPress version in the lab]", text)
        self.assertNotIn("[FILL IN — PHP version in the lab]", text)
        self.assertNotIn("[FILL IN — lab profile used (if any)]", text)


class TestPreexistingContent(unittest.TestCase):
    def test_everything_already_there_is_still_there(self):
        docs = _render_all(copy.deepcopy(COMPLETE_FINDING), COMPLETE_META)
        poc = docs["poc.md"]
        self.assertIn("## Negative controls (must run)", poc)
        self.assertIn("## Cleanup", poc)
        doc = docs["documentation.md"]
        self.assertIn("## Description", doc)
        self.assertIn("## Root cause", doc)
        self.assertIn("## Affected code", doc)
        self.assertIn("## Impact", doc)
        self.assertIn("Subscriber logs in, sets display_name to a script "
                      "tag, and an anonymous visit to /?author=5 runs it.",
                      doc)  # attack narrative
        self.assertIn("## Suggested fix", doc)
        self.assertIn("Escape the display_name with esc_html()", doc)
        self.assertIn("## Verbose log (excerpt)", doc)
        self.assertIn("P3 CONFIRMED", doc)
        manual = docs["manual-test.md"]
        self.assertIn("## Notes (common misreads)", manual)
        self.assertIn("302 from `wp-login.php` = SUCCESSFUL login", manual)
        manual_id = docs["manual-test-id.md"]
        self.assertIn("## Catatan (sering bikin salah baca)", manual_id)
        technique = docs["technique.md"]
        self.assertIn("## How this finding was found", technique)
        self.assertIn("## Reuse (next audit)", technique)
        self.assertIn("## Merged vectors / findings (dedup)", technique)
        self.assertIn("- Merged from: S2, S3", technique)


class TestDraftStillValidates(unittest.TestCase):
    def test_complete_draft_validates_with_bug_type(self):
        draft = report_mod.render_patchstack_draft(
            copy.deepcopy(COMPLETE_FINDING), COMPLETE_META)
        self.assertIn("- Bug type: Cross-Site Scripting (XSS)", draft)
        result = draftcheck_mod.validate_draft_text(draft)
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["missing"], [])
        self.assertEqual(result["issues"], [])


class TestRenderFindingFolders(unittest.TestCase):
    def test_all_five_files_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit_dir = os.path.join(tmp, "example-plugin-5.0.6.2")
            os.makedirs(audit_dir)
            created = report_mod.render_finding_folders(
                audit_dir, [copy.deepcopy(COMPLETE_FINDING)],
                dict(COMPLETE_META), lang="en")
            self.assertEqual(len(created), 1)
            folder = created[0]
            self.assertTrue(folder.endswith(
                os.path.join("results-example-plugin", "medium", "F1")))
            for name in ("poc.md", "documentation.md", "manual-test.md",
                         "technique.md", "patchstack-draft.md"):
                self.assertTrue(os.path.isfile(os.path.join(folder, name)),
                                name)
            with open(os.path.join(folder, "documentation.md"),
                      encoding="utf-8") as fh:
                self.assertIn("## How to reproduce", fh.read())

    def test_golden_files(self):
        """Rendered fixture output matches the checked-in goldens."""
        with tempfile.TemporaryDirectory() as tmp:
            audit_dir = os.path.join(tmp, "example-plugin-5.0.6.2")
            os.makedirs(audit_dir)
            created = report_mod.render_finding_folders(
                audit_dir, [copy.deepcopy(COMPLETE_FINDING)],
                dict(COMPLETE_META), lang="en")
            folder = created[0]
            for name in ("poc.md", "documentation.md", "manual-test.md",
                         "technique.md", "patchstack-draft.md"):
                golden = os.path.join(GOLDEN_DIR, name)
                self.assertTrue(os.path.isfile(golden),
                                "missing golden: %s" % golden)
                with open(os.path.join(folder, name),
                          encoding="utf-8") as fh:
                    rendered = fh.read()
                with open(golden, encoding="utf-8") as fh:
                    expected = fh.read()
                self.assertEqual(rendered, expected, name)


if __name__ == "__main__":
    unittest.main()
