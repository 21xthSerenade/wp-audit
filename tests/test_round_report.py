"""Unit tests for `wp-audit round-report` (wpaudit/round_report.py).

SAFE tests only: pure functions with DUMMY data in temp directories.
Nothing here sends a request to any lab, downloads anything, or runs
an audit/probe/exploit. The dummy audits mimic the real on-disk
shapes (audit.json, verdict.json, results-<slug>/ folders) and the
dummy ledger mimics ~/workspace/patchstack/ledger.md.

Run:  python3 -m unittest tests.test_round_report -v   (from repo root)
"""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import round_report


def _write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle)


def _make_audit(base, dirname, slug, version, decision, findings=None,
                decisions=None, generated_at="2026-12-06T10:00:00+00:00"):
    """One dummy audit directory with audit.json + verdict.json."""
    audit_dir = os.path.join(base, dirname)
    os.makedirs(audit_dir, exist_ok=True)
    audit = {
        "plugin": {"name": slug, "slug": slug, "version": version},
        "verdict": {"decision": decision},
        "findings": findings or [],
        "generated_at": generated_at,
    }
    _write_json(os.path.join(audit_dir, "audit.json"), audit)
    _write_json(os.path.join(audit_dir, "verdict.json"), {
        "decision": decision,
        "decisions": decisions or [],
    })
    return audit_dir


def _make_results(base, slug, level, finding_id):
    """One dummy confirmed-finding folder results-<slug>/<level>/<id>/."""
    path = os.path.join(base, "results-" + slug, level, finding_id)
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, "poc.md"), "w",
              encoding="utf-8") as handle:
        handle.write("# PoC (dummy)\n")
    return path


DUMMY_LEDGER = """# Patchstack Hunt Ledger

## 1. FooGallery 3.3.37 — Contributor+ Stored XSS — PARKED

- **Severity:** Strict CVSS 3.1 **4.3 Low**

## 2. Duplicate Post 4.7 — Contributor+ second-order private-post disclosure — PARKED

- **Severity:** CVSS 3.1 Low

## 3. Rank Math SEO 1.0.283 — Subscriber self user-meta write — PARKED

- **Severity:** CVSS 4.3 Low
"""


class RoundReportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = self.tmp.name
        self.ledger = os.path.join(self.base, "ledger.md")
        with open(self.ledger, "w", encoding="utf-8") as handle:
            handle.write(DUMMY_LEDGER)

    def tearDown(self):
        self.tmp.cleanup()

    def _collect(self, ledger=True):
        return round_report.collect_round(
            self.base, ledger_path=self.ledger if ledger else None)

    # -- aggregation counts -------------------------------------------

    def test_aggregation_counts(self):
        # Clean target: NO-FINDING, no results folder, no parked.
        _make_audit(self.base, "hello-dolly-1.7.2", "hello-dolly",
                    "1.7.2", "NO-FINDING")
        # Confirmed target: two findings in results folders.
        _make_audit(self.base, "akismet-5.7.2", "akismet", "5.7.2",
                    "SUBMIT-CANDIDATE",
                    findings=[{"id": "S1", "title": "Stored XSS in admin"},
                              {"id": "S2", "title": "SQLi in search"}],
                    decisions=[
                        {"finding_id": "S1",
                         "decision": "SUBMIT-CANDIDATE",
                         "cvss_score": 7.5, "severity": "High"},
                        {"finding_id": "S2",
                         "decision": "SUBMIT-CANDIDATE",
                         "cvss_score": 5.3, "severity": "Medium"},
                    ])
        _make_results(self.base, "akismet", "high", "S1")
        _make_results(self.base, "akismet", "medium", "S2")
        # Parked target: PARK decision, ledger entry #2 matches.
        _make_audit(self.base, "duplicate-post-4.7", "duplicate-post",
                    "4.7", "PARK",
                    findings=[{"id": "W1",
                               "title": "Private-post disclosure"}],
                    decisions=[{"finding_id": "W1", "decision": "PARK",
                                "cvss_score": 3.1, "severity": "Low"}])

        data = self._collect()
        totals = data["totals"]
        self.assertEqual(totals["targets"], 3)
        self.assertEqual(totals["confirmed"], 2)
        self.assertEqual(totals["confirmed_by_severity"],
                         {"high": 1, "medium": 1})
        self.assertEqual(totals["parked"], 1)
        self.assertEqual(totals["clean"], 1)
        self.assertEqual(totals["unknown"], 0)
        self.assertEqual(totals["with_findings"], 1)
        self.assertEqual(totals["with_parked"], 1)

    def test_parked_vs_confirmed_vs_clean_split(self):
        _make_audit(self.base, "hello-dolly-1.7.2", "hello-dolly",
                    "1.7.2", "NO-FINDING")
        _make_audit(self.base, "akismet-5.7.2", "akismet", "5.7.2",
                    "SUBMIT-CANDIDATE",
                    findings=[{"id": "S1", "title": "Stored XSS"}],
                    decisions=[{"finding_id": "S1",
                                "decision": "SUBMIT-CANDIDATE",
                                "cvss_score": 7.5, "severity": "High"}])
        _make_results(self.base, "akismet", "high", "S1")
        _make_audit(self.base, "duplicate-post-4.7", "duplicate-post",
                    "4.7", "PARK",
                    findings=[{"id": "W1", "title": "Disclosure"}],
                    decisions=[{"finding_id": "W1", "decision": "PARK",
                                "cvss_score": 3.1, "severity": "Low"}])

        data = self._collect()
        by_slug = {row["slug"]: row for row in data["targets"]}
        self.assertEqual(by_slug["hello-dolly"]["clean"], "yes")
        self.assertEqual(by_slug["hello-dolly"]["confirmed"], [])
        self.assertEqual(by_slug["hello-dolly"]["parked"], [])
        self.assertEqual(by_slug["akismet"]["clean"], "no")
        self.assertEqual(len(by_slug["akismet"]["confirmed"]), 1)
        self.assertEqual(by_slug["akismet"]["confirmed"][0]["severity"],
                         "High")
        self.assertEqual(by_slug["akismet"]["parked"], [])
        self.assertEqual(by_slug["duplicate-post"]["clean"], "no")
        self.assertEqual(by_slug["duplicate-post"]["confirmed"], [])
        self.assertEqual(len(by_slug["duplicate-post"]["parked"]), 1)
        # Ledger match: Duplicate Post 4.7 is entry #2 in DUMMY_LEDGER.
        self.assertEqual(
            by_slug["duplicate-post"]["parked"][0]["ledger_entry"], 2)

    def test_confirmed_severity_from_results_folder(self):
        # Results folders are the proof: folder name sets the severity,
        # even when the verdict decision carries no severity.
        _make_audit(self.base, "seo-by-rank-math-1.0.283",
                    "seo-by-rank-math", "1.0.283", "DISCLOSE-TO-VENDOR",
                    findings=[{"id": "F1", "title": "Zero-day chain"}],
                    decisions=[{"finding_id": "F1",
                                "decision": "DISCLOSE-TO-VENDOR",
                                "cvss_score": None, "severity": None}])
        _make_results(self.base, "seo-by-rank-math", "zero-day", "F1")
        data = self._collect()
        row = data["targets"][0]
        self.assertEqual(len(row["confirmed"]), 1)
        self.assertEqual(row["confirmed"][0]["severity"], "Zero Day")
        self.assertEqual(data["totals"]["confirmed_by_severity"],
                         {"zero-day": 1})

    def test_confirmed_fallback_to_verdict_without_results_folder(self):
        # No results folder: confirmed count comes from the verdict
        # decisions, and the row says so in its notes.
        _make_audit(self.base, "akismet-5.7.2", "akismet", "5.7.2",
                    "SUBMIT-CANDIDATE",
                    findings=[{"id": "S1", "title": "Stored XSS"}],
                    decisions=[{"finding_id": "S1",
                                "decision": "SUBMIT-CANDIDATE",
                                "cvss_score": 8.8, "severity": "High"}])
        data = self._collect()
        row = data["targets"][0]
        self.assertEqual(len(row["confirmed"]), 1)
        self.assertEqual(row["confirmed"][0]["severity"], "High")
        self.assertTrue(any("no results-akismet/ folder" in note
                            for note in row["notes"]))

    # -- unknown, never clean ------------------------------------------

    def test_missing_verdict_is_unknown_not_clean(self):
        # Directory with no audit.json and no verdict.json.
        os.makedirs(os.path.join(self.base, "broken-plugin-1.0.0"))
        # Directory with broken JSON.
        broken = os.path.join(self.base, "bad-json-2.0.0")
        os.makedirs(broken)
        with open(os.path.join(broken, "audit.json"), "w",
                  encoding="utf-8") as handle:
            handle.write("{not json")
        data = self._collect()
        self.assertEqual(data["totals"]["targets"], 2)
        self.assertEqual(data["totals"]["unknown"], 2)
        self.assertEqual(data["totals"]["clean"], 0)
        for row in data["targets"]:
            self.assertEqual(row["clean"], "unknown")
            self.assertEqual(row["verdict"], "unknown")

    def test_inconsistent_verdict_flagged_not_clean(self):
        # Verdict PARK but no per-finding decisions recorded: not
        # clean, and the row carries a needs-review note.
        _make_audit(self.base, "odd-plugin-1.0.0", "odd-plugin", "1.0.0",
                    "PARK", decisions=[])
        data = self._collect(ledger=False)
        row = data["targets"][0]
        self.assertEqual(row["clean"], "no")
        self.assertTrue(any("needs review" in note
                            for note in row["notes"]))

    def test_results_folders_are_not_audit_targets(self):
        _make_audit(self.base, "akismet-5.7.2", "akismet", "5.7.2",
                    "NO-FINDING")
        _make_results(self.base, "akismet", "low", "S1")
        data = self._collect()
        self.assertEqual(data["totals"]["targets"], 1)
        self.assertEqual(data["targets"][0]["slug"], "akismet")

    # -- ledger matching ------------------------------------------------

    def test_ledger_match_by_name_and_version(self):
        self.assertEqual(
            round_report._ledger_matches(
                [{"id": 2, "title": "Duplicate Post 4.7 — disclosure"}],
                "duplicate-post", "4.7"),
            [2])
        # Wrong version must not match.
        self.assertEqual(
            round_report._ledger_matches(
                [{"id": 2, "title": "Duplicate Post 4.7 — disclosure"}],
                "duplicate-post", "4.6"),
            [])
        # Wrong plugin must not match.
        self.assertEqual(
            round_report._ledger_matches(
                [{"id": 2, "title": "Duplicate Post 4.7 — disclosure"}],
                "redirection", "4.7"),
            [])

    def test_parked_without_verdict_matched_from_ledger_only(self):
        audit_dir = os.path.join(self.base, "duplicate-post-4.7")
        os.makedirs(audit_dir)
        _write_json(os.path.join(audit_dir, "audit.json"), {
            "plugin": {"slug": "duplicate-post", "version": "4.7"},
            "verdict": {"decision": "unknown"},
            "findings": [],
        })
        data = self._collect()
        row = data["targets"][0]
        self.assertEqual(len(row["parked"]), 1)
        self.assertEqual(row["parked"][0]["ledger_entry"], 2)

    # -- markdown output -------------------------------------------------

    def test_markdown_contains_all_sections(self):
        _make_audit(self.base, "hello-dolly-1.7.2", "hello-dolly",
                    "1.7.2", "NO-FINDING")
        _make_audit(self.base, "akismet-5.7.2", "akismet", "5.7.2",
                    "SUBMIT-CANDIDATE",
                    findings=[{"id": "S1", "title": "Stored XSS"}],
                    decisions=[{"finding_id": "S1",
                                "decision": "SUBMIT-CANDIDATE",
                                "cvss_score": 7.5, "severity": "High"}])
        _make_results(self.base, "akismet", "high", "S1")
        _make_audit(self.base, "duplicate-post-4.7", "duplicate-post",
                    "4.7", "PARK",
                    findings=[{"id": "W1", "title": "Disclosure"}],
                    decisions=[{"finding_id": "W1", "decision": "PARK",
                                "cvss_score": 3.1, "severity": "Low"}])
        os.makedirs(os.path.join(self.base, "broken-plugin-1.0.0"))

        text = round_report.render_round_report(self._collect(),
                                                title="Round 6 report")
        for section in ("# Round 6 report", "## Summary",
                        "## Targets", "## Confirmed findings",
                        "## Parked in ledger", "## Clean targets",
                        "## Unknown / needs review"):
            self.assertIn(section, text)
        self.assertIn("Targets audited: 4", text)
        self.assertIn("Confirmed findings: 1 (High 1)", text)
        self.assertIn("Parked in ledger: 1 finding(s)", text)
        self.assertIn("Clean targets: 1", text)
        self.assertIn("Unknown (no verdict): 1", text)
        self.assertIn("| akismet | 5.7.2 | SUBMIT-CANDIDATE | 1 (High 1) "
                      "| - | no |", text)
        self.assertIn("| duplicate-post | 4.7 | PARK | - | 1 (ledger #2) "
                      "| no |", text)
        self.assertIn("| hello-dolly | 1.7.2 | NO-FINDING | - | - | "
                      "yes |", text)
        self.assertIn("**akismet 5.7.2** — S1 (High): Stored XSS", text)
        self.assertIn("**duplicate-post 4.7** — W1 (Low): Disclosure "
                      "(ledger #2)", text)
        self.assertIn("- hello-dolly 1.7.2 (2026-12-06)", text)

    def test_empty_round_renders(self):
        text = round_report.render_round_report(self._collect())
        self.assertIn("Targets audited: 0", text)
        self.assertIn("(no audits in", text)
        self.assertIn("## Confirmed findings\n\n(none)", text)

    # -- CLI handler ------------------------------------------------------

    def test_cmd_round_report_writes_out_file(self):
        _make_audit(self.base, "hello-dolly-1.7.2", "hello-dolly",
                    "1.7.2", "NO-FINDING")
        out = os.path.join(self.base, "round-report.md")
        args = SimpleNamespace(path=self.base, out=out,
                               ledger=self.ledger, title="Test round")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = round_report.cmd_round_report(args)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(out))
        with open(out, encoding="utf-8") as handle:
            self.assertIn("# Test round", handle.read())
        self.assertIn("Round report written to", buf.getvalue())

    def test_cmd_round_report_missing_dir_returns_2(self):
        args = SimpleNamespace(
            path=os.path.join(self.base, "no-such-dir"), out=None,
            ledger=None, title=None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = round_report.cmd_round_report(args)
        self.assertEqual(code, 2)
        self.assertIn("not found", buf.getvalue())

    def test_cmd_round_report_round_name_lookup(self):
        # A bare round name resolves as audits/<name> relative to cwd.
        round_dir = os.path.join(self.base, "audits", "round-6")
        os.makedirs(round_dir)
        _make_audit(round_dir, "hello-dolly-1.7.2", "hello-dolly",
                    "1.7.2", "NO-FINDING")
        old_cwd = os.getcwd()
        os.chdir(self.base)
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = round_report.cmd_round_report(
                    ["round-6", "--ledger", self.ledger])
            self.assertEqual(code, 0)
            self.assertIn("Targets audited: 1", buf.getvalue())
        finally:
            os.chdir(old_cwd)

    def test_severity_label_bands(self):
        self.assertEqual(round_report._severity_label(None), "unknown")
        self.assertEqual(round_report._severity_label(0.0), "None")
        self.assertEqual(round_report._severity_label(3.1), "Low")
        self.assertEqual(round_report._severity_label(5.3), "Medium")
        self.assertEqual(round_report._severity_label(7.5), "High")
        self.assertEqual(round_report._severity_label(9.8), "Critical")


if __name__ == "__main__":
    unittest.main()
