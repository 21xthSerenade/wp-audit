"""Tests for the real duplicate check: Patchstack entry parsing
(wpaudit/fetch.py), same-day duplicate matching + local CVE corpus
cross-check (wpaudit/verdict.py).

Pure-function tests with dummy data only: hand-made Patchstack page
HTML, a mocked fetch function, and fake corpus records. No network,
no lab, no real corpus DB (corpus_records is always passed in, or the
loader is monkeypatched).
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from wpaudit import fetch as fetch_mod
from wpaudit import verdict as verdict_mod


# A fragment shaped like a real Patchstack plugin page: history list
# anchors plus one unrelated link and one duplicated anchor.
PATCHSTACK_HTML = """
<html><body>
<h2>Vulnerability history</h2>
<p>0 present 51 patched</p>
<ul>
<li><a href="/database/wordpress/plugin/elementor/vulnerability/wordpress-elementor-website-builder-plugin-4-3-6-contributor-stored-xss-vulnerability">Contributor+ Stored XSS vulnerability &lt; 4.3.6 11/11/2026</a></li>
<li><a href="/database/wordpress/plugin/elementor/vulnerability/wordpress-elementor-website-builder-plugin-4-4-0-cross-site-scripting-xss-vulnerability">Cross Site Scripting (XSS) vulnerability &lt;= 4.4.0 18/11/2026</a></li>
<li><a href="/database/wordpress/plugin/elementor/vulnerability/wordpress-elementor-website-builder-plugin-3-6-2-arbitrary-file-upload-vulnerability">Arbitrary File Upload vulnerability 3.6.0-3.6.2 13/04/2022</a></li>
<li><a href="/database/wordpress/plugin/elementor/vulnerability/wordpress-elementor-website-builder-plugin-2-3-10-xxe">XXE &lt;= 2.3.10 17/06/2015</a></li>
<li><a href="/database/wordpress/plugin/elementor/vulnerability/wordpress-elementor-website-builder-plugin-11-3-1-shop-manager-customer-password-disclosure-vulnerability">Shop Manager+ Customer Password Disclosure vulnerability &lt; 11.3.1 1 day ago</a></li>
<li><a href="/database/wordpress/plugin/elementor/vulnerability/wordpress-elementor-website-builder-plugin-4-1-0-broken-access-control-vulnerability">Broken Access Control vulnerability &lt;= 4.1.0 02/06/2026 (CVE-2026-12345)</a></li>
<li><a href="/database/wordpress/plugin/elementor/vulnerability/wordpress-elementor-website-builder-plugin-4-3-6-contributor-stored-xss-vulnerability">Contributor+ Stored XSS vulnerability &lt; 4.3.6 11/11/2026</a></li>
<li><a href="/database/wordpress/plugin/elementor">Back to Elementor</a></li>
<li><a href="https://patchstack.com/database">Vulnerability database</a></li>
</ul>
</body></html>
"""

# A page whose counts exist but whose entry anchors are missing
# (markup changed): the parser must return [] and the caller must
# fall back to count-only, never invent entries.
PATCHSTACK_HTML_NO_ENTRIES = """
<html><body><h2>Vulnerability history</h2>
<p>3 present 12 patched</p>
<div class="entries">entries load with JavaScript</div>
</body></html>
"""


def _finding(kind="xss", title="Contributor+ Stored XSS via widget",
             version="4.3.5"):
    return {"kind": kind, "title": title, "version": version,
            "slug": "elementor"}


def _corpus_record(cve_id="CVE-2026-99999", bug_class="xss",
                   fixed_version="4.3.6",
                   description="The Elementor Website Builder plugin "
                               "for WordPress is vulnerable to Stored "
                               "Cross-Site Scripting via a widget "
                               "before 4.3.6."):
    return {"id": cve_id, "slug": "elementor",
            "plugin_name": "Elementor Website Builder",
            "title": "Elementor <= 4.3.5 - Contributor+ Stored XSS",
            "description": description, "bug_class": bug_class,
            "cwe": "CWE-79", "endpoint": "", "param": "",
            "severity": "medium", "cvss": 6.1,
            "published": "2026-11-11", "fixed_version": fixed_version,
            "tier": "B",
            "sources": [{"db": "nvd", "id": cve_id,
                         "link": "https://nvd.nist.gov/vuln/detail/"
                                 + cve_id}]}


class ParsePatchstackEntriesTest(unittest.TestCase):
    def test_parses_all_entries_newest_first(self):
        entries = fetch_mod.parse_patchstack_entries(
            PATCHSTACK_HTML, "elementor")
        # 6 unique entries: the duplicated Stored XSS anchor is deduped,
        # the two non-vulnerability links are ignored.
        self.assertEqual(len(entries), 6)
        self.assertEqual(
            entries[0]["title"],
            "Contributor+ Stored XSS vulnerability")
        self.assertEqual(entries[0]["affected"], "<4.3.6")
        self.assertEqual(entries[0]["date"], "11/11/2026")
        self.assertEqual(
            entries[0]["url"],
            "https://patchstack.com/database/wordpress/plugin/elementor/"
            "vulnerability/wordpress-elementor-website-builder-plugin-"
            "4-3-6-contributor-stored-xss-vulnerability")
        self.assertIsNone(entries[0]["cve_id"])

    def test_range_version_and_relative_date(self):
        entries = fetch_mod.parse_patchstack_entries(
            PATCHSTACK_HTML, "elementor")
        upload = [e for e in entries
                  if "Arbitrary File Upload" in e["title"]][0]
        self.assertEqual(upload["affected"], "3.6.0-3.6.2")
        self.assertEqual(upload["date"], "13/04/2022")
        disclosure = [e for e in entries
                      if "Password Disclosure" in e["title"]][0]
        self.assertEqual(disclosure["affected"], "<11.3.1")
        self.assertEqual(disclosure["date"], "1 day ago")

    def test_entry_without_vulnerability_word(self):
        entries = fetch_mod.parse_patchstack_entries(
            PATCHSTACK_HTML, "elementor")
        xxe = [e for e in entries if e["title"] == "XXE"][0]
        self.assertEqual(xxe["affected"], "<=2.3.10")

    def test_cve_id_in_link_text(self):
        entries = fetch_mod.parse_patchstack_entries(
            PATCHSTACK_HTML, "elementor")
        bac = [e for e in entries
               if "Broken Access Control" in e["title"]][0]
        self.assertEqual(bac["cve_id"], "CVE-2026-12345")
        self.assertEqual(bac["affected"], "<=4.1.0")

    def test_no_anchors_returns_empty(self):
        self.assertEqual(
            fetch_mod.parse_patchstack_entries(
                PATCHSTACK_HTML_NO_ENTRIES, "elementor"), [])
        self.assertEqual(
            fetch_mod.parse_patchstack_entries("", "elementor"), [])
        self.assertEqual(
            fetch_mod.parse_patchstack_entries(None, "elementor"), [])

    def test_entry_text_without_version_or_date_skipped(self):
        html = ('<a href="/database/wordpress/plugin/x/vulnerability/'
                'some-title">Some Title Without Version</a>')
        self.assertEqual(
            fetch_mod.parse_patchstack_entries(html, "x"), [])


class FetchPatchstackEntriesTest(unittest.TestCase):
    def _run(self, html, status=200):
        original = fetch_mod.http_get
        fetch_mod.http_get = lambda url, timeout=20, headers=None: (
            status, html)
        try:
            return fetch_mod.fetch_patchstack("elementor")
        finally:
            fetch_mod.http_get = original

    def test_entries_counts_and_partial_flag(self):
        result = self._run(PATCHSTACK_HTML)
        self.assertEqual(result["present"], 0)
        self.assertEqual(result["patched"], 51)
        self.assertEqual(len(result["entries"]), 6)
        # Page lists 6 of 51 recorded entries -> partial.
        self.assertTrue(result["entries_partial"])
        self.assertNotIn("entries_error", result)

    def test_full_list_not_partial(self):
        html = PATCHSTACK_HTML.replace("0 present 51 patched",
                                       "0 present 6 patched")
        result = self._run(html)
        self.assertFalse(result["entries_partial"])

    def test_unparsable_list_falls_back_to_count_only(self):
        result = self._run(PATCHSTACK_HTML_NO_ENTRIES)
        self.assertEqual(result["entries"], [])
        self.assertEqual(result["present"], 3)
        self.assertEqual(result["patched"], 12)
        self.assertIn("entries_error", result)
        self.assertIn("falls back to counts only",
                      result["entries_error"])

    def test_http_404_keeps_error_and_empty_entries(self):
        result = self._run("", status=404)
        self.assertEqual(result["entries"], [])
        self.assertIn("error", result)


class DuplicateCheckTest(unittest.TestCase):
    def test_patchstack_entry_match_reports_url(self):
        entries = fetch_mod.parse_patchstack_entries(
            PATCHSTACK_HTML, "elementor")
        result = verdict_mod.duplicate_check(
            "elementor", _finding(),
            lambda slug, finding: {"patchstack": entries, "cve": []},
            corpus_records=[])
        self.assertEqual(result["result"], "possible-duplicate")
        self.assertEqual(result["entries_checked"], 6)
        self.assertTrue(result["corpus_checked"])
        self.assertEqual(result["corpus_matches"], 0)
        match = result["matches"][0]
        self.assertEqual(match["source"], "patchstack")
        self.assertIn("Stored XSS", match["entry"])
        self.assertEqual(match["affected"], "<4.3.6")
        self.assertTrue(match["url"].startswith(
            "https://patchstack.com/database/"))
        self.assertIsNone(match["cve_id"])
        self.assertEqual(match["corpus"], [])

    def test_version_out_of_range_is_clear(self):
        entries = [{
            "title": "Cross Site Scripting (XSS) vulnerability",
            "class": "Cross Site Scripting (XSS) vulnerability",
            "affected": "<= 4.0.0", "date": "01/01/2025",
            "url": "https://patchstack.com/database/wordpress/plugin/"
                   "elementor/vulnerability/x", "cve_id": None}]
        result = verdict_mod.duplicate_check(
            "elementor", _finding(version="4.3.5"),
            lambda slug, finding: {"patchstack": entries, "cve": []},
            corpus_records=[])
        self.assertEqual(result["result"], "clear")
        self.assertEqual(result["matches"], [])
        self.assertEqual(result["entries_checked"], 1)

    def test_cve_source_entries_match_on_description_and_fixed_in(self):
        cves = [{"id": "CVE-2026-12345",
                 "description": "Stored Cross-Site Scripting (XSS) in "
                                "Elementor via a widget parameter.",
                 "fixed_in": "4.3.6", "source": "nvd"}]
        result = verdict_mod.duplicate_check(
            "elementor", _finding(),
            lambda slug, finding: {"patchstack": [], "cve": cves},
            corpus_records=[])
        self.assertEqual(result["result"], "possible-duplicate")
        match = result["matches"][0]
        self.assertEqual(match["source"], "cve")
        self.assertEqual(match["cve_id"], "CVE-2026-12345")
        self.assertEqual(match["affected"], "<4.3.6")

    def test_corpus_cross_match_class_and_version(self):
        entries = fetch_mod.parse_patchstack_entries(
            PATCHSTACK_HTML, "elementor")
        result = verdict_mod.duplicate_check(
            "elementor", _finding(),
            lambda slug, finding: {"patchstack": entries, "cve": []},
            corpus_records=[_corpus_record()])
        self.assertEqual(result["result"], "possible-duplicate")
        self.assertTrue(result["corpus_checked"])
        # The xss corpus record matches BOTH xss entries on the page
        # (Contributor+ Stored XSS and plain XSS), one hit each.
        self.assertEqual(result["corpus_matches"], 2)
        stored = [m for m in result["matches"]
                  if "Stored XSS" in m["entry"]][0]
        self.assertEqual(len(stored["corpus"]), 1)
        hit = stored["corpus"][0]
        self.assertEqual(hit["id"], "CVE-2026-99999")
        self.assertEqual(hit["match"], "class+version")
        self.assertEqual(hit["version"], "confirmed")
        self.assertEqual(hit["fixed_version"], "4.3.6")
        self.assertIn("nvd.nist.gov", hit["link"])

    def test_corpus_cve_id_match_without_class(self):
        entries = [{
            "title": "Broken Access Control vulnerability",
            "class": "Broken Access Control vulnerability",
            "affected": "<= 4.1.0", "date": "02/06/2026",
            "url": "https://patchstack.com/database/wordpress/plugin/"
                   "elementor/vulnerability/bac",
            "cve_id": "CVE-2026-12345"}]
        record = _corpus_record(cve_id="CVE-2026-12345",
                                bug_class="other", fixed_version="4.1.1",
                                description="Broken access control in "
                                           "Elementor.")
        result = verdict_mod.duplicate_check(
            "elementor",
            _finding(kind="idor",
                     title="Broken Access Control via template",
                     version="4.1.0"),
            lambda slug, finding: {"patchstack": entries, "cve": []},
            corpus_records=[record])
        self.assertEqual(result["result"], "possible-duplicate")
        match = result["matches"][0]
        self.assertEqual(match["cve_id"], "CVE-2026-12345")
        self.assertEqual(len(match["corpus"]), 1)
        self.assertEqual(match["corpus"][0]["match"], "cve-id")

    def test_corpus_fixed_version_out_of_range_no_corpus_hit(self):
        entries = fetch_mod.parse_patchstack_entries(
            PATCHSTACK_HTML, "elementor")
        record = _corpus_record(fixed_version="4.0.0")
        result = verdict_mod.duplicate_check(
            "elementor", _finding(),
            lambda slug, finding: {"patchstack": entries, "cve": []},
            corpus_records=[record])
        self.assertEqual(result["result"], "possible-duplicate")
        stored = [m for m in result["matches"]
                  if "Stored XSS" in m["entry"]][0]
        self.assertEqual(stored["corpus"], [])
        self.assertEqual(result["corpus_matches"], 0)

    def test_corpus_load_failure_recorded_not_fatal(self):
        entries = fetch_mod.parse_patchstack_entries(
            PATCHSTACK_HTML, "elementor")
        original = verdict_mod._load_corpus_records
        verdict_mod._load_corpus_records = lambda slug: (_ for _ in ()).throw(
            RuntimeError("corpus DB missing"))
        try:
            result = verdict_mod.duplicate_check(
                "elementor", _finding(),
                lambda slug, finding: {"patchstack": entries, "cve": []},
                corpus_records=None)
        finally:
            verdict_mod._load_corpus_records = original
        self.assertEqual(result["result"], "possible-duplicate")
        self.assertFalse(result["corpus_checked"])
        self.assertIn("corpus_error", result)
        self.assertIn("corpus DB missing", result["corpus_error"])

    def test_fetch_failure_is_clear_with_error(self):
        def _boom(slug, finding):
            raise RuntimeError("network down")
        result = verdict_mod.duplicate_check(
            "elementor", _finding(), _boom, corpus_records=[])
        self.assertEqual(result["result"], "clear")
        self.assertIn("fetch_error", result)
        self.assertIn("network down", result["fetch_error"])

    def test_entries_error_and_partial_pass_through(self):
        result = verdict_mod.duplicate_check(
            "elementor", _finding(),
            lambda slug, finding: {
                "patchstack": [],
                "patchstack_entries_error":
                    "Patchstack: entry list could not be parsed",
                "patchstack_entries_partial": True,
                "cve": []},
            corpus_records=[])
        self.assertEqual(result["result"], "clear")
        self.assertEqual(
            result["entries_error"],
            "Patchstack: entry list could not be parsed")
        self.assertTrue(result["entries_partial"])
        # No Patchstack entries to cross-check: corpus not consulted.
        self.assertFalse(result["corpus_checked"])

    def test_plain_list_fetch_still_works(self):
        entries = fetch_mod.parse_patchstack_entries(
            PATCHSTACK_HTML, "elementor")
        result = verdict_mod.duplicate_check(
            "elementor", _finding(), lambda slug, finding: entries,
            corpus_records=[])
        self.assertEqual(result["result"], "possible-duplicate")


class CorpusLoaderTest(unittest.TestCase):
    def test_load_corpus_records_reads_real_db(self):
        # Regression guard: iter_records() needs an explicit DB path —
        # calling it with None raises TypeError, so the loader must
        # resolve the shipped data dir itself. Reads the local SQLite
        # file only; no network.
        rows = verdict_mod._load_corpus_records("elementor")
        self.assertGreater(len(rows), 0)
        self.assertTrue(all(r["slug"] == "elementor" for r in rows))
        self.assertTrue(any((r["id"] or "").startswith("CVE-")
                            for r in rows))

    def test_load_corpus_records_unknown_slug_is_empty(self):
        rows = verdict_mod._load_corpus_records("no-such-plugin-slug")
        self.assertEqual(rows, [])


class CrossCheckCorpusTest(unittest.TestCase):
    def test_direct_call_returns_hits_only(self):
        entries = fetch_mod.parse_patchstack_entries(
            PATCHSTACK_HTML, "elementor")
        hits = verdict_mod.cross_check_corpus(
            "elementor", entries, "4.3.5",
            corpus_records=[_corpus_record(),
                            _corpus_record(cve_id="CVE-2026-00001",
                                           bug_class="sqli")])
        # The xss record matches both xss entries; the sqli record
        # matches nothing.
        self.assertEqual(len(hits), 2)
        self.assertTrue(all("XSS" in h["entry"] for h in hits))
        self.assertEqual(hits[0]["corpus"][0]["id"], "CVE-2026-99999")

    def test_no_match_returns_empty(self):
        entries = fetch_mod.parse_patchstack_entries(
            PATCHSTACK_HTML, "elementor")
        hits = verdict_mod.cross_check_corpus(
            "elementor", entries, "4.3.5", corpus_records=[])
        self.assertEqual(hits, [])

    def test_entry_bug_class_normalizes_hyphens(self):
        self.assertEqual(
            verdict_mod._entry_bug_class(
                "Cross Site Scripting (XSS) vulnerability"), "xss")
        self.assertEqual(
            verdict_mod._entry_bug_class(
                "Broken Access Control vulnerability"), "idor")
        self.assertEqual(
            verdict_mod._entry_bug_class(
                "Something nobody has named"), "other")


class EvaluateDuplicateGateTest(unittest.TestCase):
    def test_possible_duplicate_detail_carries_url(self):
        entries = fetch_mod.parse_patchstack_entries(
            PATCHSTACK_HTML, "elementor")
        dup = verdict_mod.duplicate_check(
            "elementor", _finding(),
            lambda slug, finding: {"patchstack": entries, "cve": []},
            corpus_records=[_corpus_record()])
        finding = _finding()
        finding["status"] = "confirmed"
        meta = {"name": "Elementor", "slug": "elementor",
                "version": "4.3.5"}
        ps = {"vdp_status": "active"}
        decision = verdict_mod.evaluate(
            finding, meta, ps, 6.1,
            cvss_vector="AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N",
            dynamic_evidence={"status": "confirmed"},
            duplicate_check_result=dup)
        self.assertEqual(decision["decision"], "PARK")
        checks = {c["item"]: c for c in decision["gate"]}
        self.assertEqual(checks["duplicate_check"]["result"], "FAIL")
        self.assertIn("patchstack.com/database",
                      checks["duplicate_check"]["note"])

    def test_clear_check_pass_note_reports_entries_checked(self):
        dup = verdict_mod.duplicate_check(
            "elementor", _finding(version="4.3.5"),
            lambda slug, finding: {"patchstack": [], "cve": []},
            corpus_records=[])
        finding = _finding()
        finding["status"] = "confirmed"
        meta = {"name": "Elementor", "slug": "elementor",
                "version": "4.3.5"}
        ps = {"vdp_status": "active"}
        decision = verdict_mod.evaluate(
            finding, meta, ps, 6.1,
            cvss_vector="AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N",
            dynamic_evidence={"status": "confirmed"},
            duplicate_check_result=dup)
        checks = {c["item"]: c for c in decision["gate"]}
        self.assertEqual(checks["duplicate_check"]["result"], "PASS")
        self.assertIn("clear", checks["duplicate_check"]["note"])


if __name__ == "__main__":
    unittest.main()
