"""Tests for the CVE corpus pipeline (wpaudit/cve_corpus.py) and the
real update-db command (wpaudit/updatedb.py).

Pure-function tests with dummy data only: tiny hand-made NVD/WPVuln
fixtures in temp dirs, no network, no lab, no real CVE fetch.
"""

import base64
import gzip
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from wpaudit import cve_corpus
from wpaudit import cve_probe
from wpaudit import updatedb as updatedb_mod


def _nvd_page(records):
    return {"resultsPerPage": 2000, "startIndex": 0,
            "totalResults": len(records), "vulnerabilities": records}


def _nvd_record(cve_id, description, cwe=None, cvss=None, refs=None,
                cpe=None):
    cve = {"id": cve_id, "published": "2026-01-01T00:00:00.000",
           "descriptions": [{"lang": "en", "value": description}]}
    if cwe:
        cve["weaknesses"] = [{"description": [{"value": cwe}]}]
    if cvss is not None:
        cve["metrics"] = {"cvssMetricV31": [
            {"cvssData": {"baseScore": cvss}}]}
    if refs:
        cve["references"] = [{"url": url} for url in refs]
    if cpe:
        cve["configurations"] = [{"nodes": [{"cpeMatch": [
            {"criteria": cpe}]}]}]
    return {"cve": cve}


class TestExtractHints(unittest.TestCase):
    def test_parameter_stopwords_are_dropped(self):
        hints = cve_probe.extract_hints({
            "description": "XSS in the Foo WordPress plugin via the "
                           "title parameter to admin.php."})
        self.assertEqual(hints.get("parameter"), ["title"])

    def test_prose_words_are_not_parameters(self):
        # "parameter to ..." and "parameter in ..." used to leak the
        # words "to" / "in" as fake parameter names.
        hints = cve_probe.extract_hints({
            "description": "XSS via the name parameter to wp-login.php "
                           "and the value parameter in the form."})
        self.assertEqual(sorted(hints.get("parameter", [])),
                         ["name", "value"])


class TestClassifyRecord(unittest.TestCase):
    def test_xss_with_param_and_endpoint_is_tier_b(self):
        bug, cwe, endpoint, param, tier = cve_corpus.classify_record({
            "description": "Cross-site scripting (XSS) vulnerability in "
                           "the Foo WordPress plugin allows attackers to "
                           "inject script via the name parameter to "
                           "admin.php.",
            "cwe": "CWE-79", "sources": []})
        self.assertEqual(bug, "xss")
        self.assertEqual(param, "name")
        self.assertEqual(endpoint, "admin.php")
        self.assertEqual(tier, "B")

    def test_enumerated_params_are_extracted(self):
        _bug, _cwe, endpoint, param, tier = cve_corpus.classify_record({
            "description": "Multiple cross-site scripting (XSS) "
                           "vulnerabilities in Wordpress 1.2 allow remote "
                           "attackers to inject script via the (1) "
                           "redirect_to, text, or popuptitle parameters "
                           "to wp-login.php.",
            "cwe": "", "sources": []})
        self.assertEqual(param, "redirect_to")
        self.assertEqual(endpoint, "wp-login.php")
        self.assertEqual(tier, "B")

    def test_exploit_db_link_is_tier_a(self):
        _bug, _cwe, _ep, _p, tier = cve_corpus.classify_record({
            "description": "SQL injection in the Bar plugin.",
            "cwe": "CWE-89",
            "sources": [{"db": "nvd", "id": "CVE-2026-0001",
                         "link": "https://www.exploit-db.com/exploits/1"}]})
        self.assertEqual(tier, "A")

    def test_generic_word_exploit_is_not_tier_a(self):
        # NVD prose says "allows attackers to exploit..." — that alone
        # is NOT proof-of-concept evidence.
        _bug, _cwe, _ep, _p, tier = cve_corpus.classify_record({
            "description": "The plugin allows remote attackers to exploit "
                           "a flaw to read files.",
            "cwe": "", "sources": []})
        self.assertEqual(tier, "C")

    def test_minimal_description_is_tier_c_other(self):
        bug, _cwe, _ep, _p, tier = cve_corpus.classify_record({
            "description": "An issue was discovered in the Foo plugin.",
            "cwe": "", "sources": []})
        self.assertEqual(bug, "other")
        self.assertEqual(tier, "C")

    def test_remote_file_inclusion_is_lfi(self):
        bug, _cwe, _ep, _p, _t = cve_corpus.classify_record({
            "description": "PHP remote file inclusion vulnerability in "
                           "the Foo plugin for WordPress.",
            "cwe": "", "sources": []})
        self.assertEqual(bug, "lfi")


class TestParseNvd(unittest.TestCase):
    def test_non_wordpress_record_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "page_0.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(_nvd_page([
                    _nvd_record("CVE-2026-0001",
                                "A flaw in Foo Router allows remote "
                                "attackers to reboot it."),
                ]), fh)
            records = list(cve_corpus.parse_nvd_file(path))
            self.assertEqual(len(records), 1)
            self.assertTrue(records[0].get("skipped"))

    def test_wordpress_plugin_record_parses(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "page_0.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(_nvd_page([
                    _nvd_record(
                        "CVE-2026-0002",
                        "Cross-site scripting (XSS) in the Foo WordPress "
                        "plugin via the title parameter.",
                        cwe="CWE-79", cvss=6.1,
                        refs=["https://example.com/advisory"]),
                ]), fh)
            records = list(cve_corpus.parse_nvd_file(path))
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["id"], "CVE-2026-0002")
            self.assertEqual(records[0]["cvss"], 6.1)
            self.assertEqual(records[0]["cwe"], "CWE-79")


class TestBuildCorpus(unittest.TestCase):
    def _write_fixtures(self, tmp):
        nvd_dir = os.path.join(tmp, "nvd")
        wpv_dir = os.path.join(tmp, "wpvuln")
        os.makedirs(nvd_dir)
        os.makedirs(wpv_dir)
        with open(os.path.join(nvd_dir, "page_0.json"), "w",
                  encoding="utf-8") as fh:
            json.dump(_nvd_page([
                _nvd_record(
                    "CVE-2026-0002",
                    "Cross-site scripting (XSS) in the Foo WordPress "
                    "plugin via the title parameter.",
                    cwe="CWE-79", cvss=6.1),
                _nvd_record(
                    "CVE-2026-0003",
                    "SQL injection in the Foo WordPress plugin via the "
                    "id parameter to admin.php.",
                    cwe="CWE-89", cvss=8.8),
            ]), fh)
        with open(os.path.join(wpv_dir, "foo.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"data": {
                "name": "Foo", "plugin": "foo", "latest": "1.0",
                "vulnerability": [{
                    "uuid": "abc123",
                    "name": "Foo < 1.0 - XSS",
                    "operator": {"max_version": "1.0",
                                 "max_operator": "lt"},
                    "source": [{
                        "id": "CVE-2026-0002",
                        "name": "CVE-2026-0002",
                        "link": "https://www.cve.org/CVERecord"
                                "?id=CVE-2026-0002",
                        "description": "XSS in Foo via title.",
                        "date": "2026-01-02"},
                        {"id": "patchstack-xyz",
                         "name": "Foo XSS",
                         "link": "https://patchstack.com/database/"
                                 "wordpress/plugin/foo/vulnerability/x",
                         "description": "XSS in Foo.",
                         "date": "2026-01-02"}],
                }]}},
                fh)
        return nvd_dir, wpv_dir

    def test_build_dedups_by_cve_id_and_streams(self):
        with tempfile.TemporaryDirectory() as tmp:
            nvd_dir, wpv_dir = self._write_fixtures(tmp)
            db_path = os.path.join(tmp, "cve_corpus.sqlite3")
            counts = cve_corpus.build_corpus(nvd_dir, wpv_dir, db_path)
            # CVE-2026-0002 appears in both sources: one merged row.
            self.assertEqual(counts["total"], 2)
            self.assertEqual(counts["cve_ids"], 2)
            self.assertEqual(counts["tiers"]["B"], 2)
            # Streaming read-back: rows come one at a time, in order.
            rows = list(cve_corpus.iter_records(db_path))
            self.assertEqual([r["id"] for r in rows],
                             ["CVE-2026-0002", "CVE-2026-0003"])
            merged = rows[0]
            dbs = {s["db"] for s in merged["sources"]}
            self.assertIn("nvd", dbs)
            self.assertIn("patchstack", dbs)
            self.assertEqual(merged["slug"], "foo")
            self.assertEqual(cve_corpus.cve_count(db_path), 2)

    def test_update_db_offline_reports_shipped_corpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            nvd_dir, wpv_dir = self._write_fixtures(tmp)
            db_path = os.path.join(tmp, "cve_corpus.sqlite3")
            cve_corpus.build_corpus(nvd_dir, wpv_dir, db_path)
            report = updatedb_mod.update_db(data_dir=tmp, offline=True)
            self.assertTrue(report["ok"])
            self.assertEqual(report["mode"], "offline")
            self.assertEqual(report["counts"]["total"], 2)
            self.assertEqual(report["counts"]["cve_ids"], 2)

    def test_update_db_offline_without_corpus_reports_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = updatedb_mod.update_db(data_dir=tmp, offline=True)
            self.assertFalse(report["ok"])
            self.assertIn("error", report)
            self.assertIsNotNone(report["error"])


class TestGzipSnapshot(unittest.TestCase):
    def _build_tiny_db(self, tmp):
        nvd_dir = os.path.join(tmp, "nvd")
        wpv_dir = os.path.join(tmp, "wpvuln")
        os.makedirs(nvd_dir)
        os.makedirs(wpv_dir)
        with open(os.path.join(nvd_dir, "page_0.json"), "w",
                  encoding="utf-8") as fh:
            json.dump(_nvd_page([
                _nvd_record(
                    "CVE-2026-0002",
                    "Cross-site scripting (XSS) in the Foo WordPress "
                    "plugin via the title parameter.",
                    cwe="CWE-79", cvss=6.1),
            ]), fh)
        db_path = os.path.join(tmp, "cve_corpus.sqlite3")
        cve_corpus.build_corpus(nvd_dir, wpv_dir, db_path)
        return db_path

    def test_counts_unpack_shipped_gz(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = self._build_tiny_db(tmp)
            gz_path = db_path + ".gz"
            with open(db_path, "rb") as src, gzip.open(gz_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
            os.remove(db_path)
            counts = cve_corpus.corpus_counts(db_path)
            self.assertTrue(counts["exists"])
            self.assertEqual(counts["total"], 1)
            self.assertEqual(counts["cve_ids"], 1)
            self.assertTrue(os.path.exists(db_path))
            rows = list(cve_corpus.iter_records(db_path))
            self.assertEqual([r["id"] for r in rows], ["CVE-2026-0002"])

    def test_counts_unpack_shipped_b64(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = self._build_tiny_db(tmp)
            gz_path = db_path + ".gz"
            with open(db_path, "rb") as src, gzip.open(gz_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
            b64_path = gz_path + ".b64"
            with open(gz_path, "rb") as src, open(b64_path, "w",
                                                  encoding="ascii") as dst:
                dst.write(base64.b64encode(src.read()).decode("ascii"))
            os.remove(db_path)
            os.remove(gz_path)
            counts = cve_corpus.corpus_counts(db_path)
            self.assertTrue(counts["exists"])
            self.assertEqual(counts["total"], 1)
            self.assertTrue(os.path.exists(db_path))
            rows = list(cve_corpus.iter_records(db_path))
            self.assertEqual([r["id"] for r in rows], ["CVE-2026-0002"])

    def test_counts_unpack_chunked_b64_parts(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = self._build_tiny_db(tmp)
            gz_path = db_path + ".gz"
            with open(db_path, "rb") as src, gzip.open(gz_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
            b64_path = gz_path + ".b64"
            with open(gz_path, "rb") as src:
                b64_text = base64.b64encode(src.read()).decode("ascii")
            half = len(b64_text) // 2
            for index, chunk in enumerate((b64_text[:half], b64_text[half:])):
                with open("%s.part%02d" % (b64_path, index), "w",
                          encoding="ascii") as dst:
                    dst.write(chunk)
            os.remove(db_path)
            os.remove(gz_path)
            counts = cve_corpus.corpus_counts(db_path)
            self.assertTrue(counts["exists"])
            self.assertEqual(counts["total"], 1)
            self.assertTrue(os.path.exists(db_path))

    def test_missing_db_and_gz_reports_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cve_corpus.sqlite3")
            counts = cve_corpus.corpus_counts(db_path)
            self.assertFalse(counts["exists"])
            self.assertEqual(counts["total"], 0)
            self.assertEqual(list(cve_corpus.iter_records(db_path)), [])


class TestIterRecordsNonePath(unittest.TestCase):
    """Regression: iter_records(None) used to raise TypeError.

    compare.py called iter_records(None, slug=slug); _ensure_db(None)
    crashed on os.path.exists(None), so the duplicate-check /
    cross-check path died instead of degrading gracefully. None now
    means the default shipped corpus (_db_path()).
    """

    def _tiny_db(self, tmp):
        nvd_dir = os.path.join(tmp, "nvd")
        wpv_dir = os.path.join(tmp, "wpvuln")
        os.makedirs(nvd_dir)
        os.makedirs(wpv_dir)
        with open(os.path.join(nvd_dir, "page_0.json"), "w",
                  encoding="utf-8") as fh:
            json.dump(_nvd_page([
                _nvd_record(
                    "CVE-2026-0002",
                    "Cross-site scripting (XSS) in the Foo WordPress "
                    "plugin via the title parameter.",
                    cwe="CWE-79", cvss=6.1),
            ]), fh)
        with open(os.path.join(wpv_dir, "foo.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"data": {
                "name": "Foo", "plugin": "foo", "latest": "1.0",
                "vulnerability": [{
                    "uuid": "abc123",
                    "name": "Foo < 1.0 - XSS",
                    "operator": {"max_version": "1.0",
                                 "max_operator": "lt"},
                    "source": [{
                        "id": "CVE-2026-0002",
                        "name": "CVE-2026-0002",
                        "link": "https://www.cve.org/CVERecord"
                                "?id=CVE-2026-0002",
                        "description": "XSS in Foo via title.",
                        "date": "2026-01-02"}],
                }]}}, fh)
        db_path = os.path.join(tmp, "cve_corpus.sqlite3")
        cve_corpus.build_corpus(nvd_dir, wpv_dir, db_path)
        return db_path

    def test_none_resolves_to_default_corpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = self._tiny_db(tmp)
            old_db_path = cve_corpus._db_path
            cve_corpus._db_path = lambda data_dir=None: db_path
            try:
                rows = list(cve_corpus.iter_records(None, slug="foo"))
            finally:
                cve_corpus._db_path = old_db_path
            self.assertEqual([r["id"] for r in rows],
                             ["CVE-2026-0002"])

    def test_none_with_missing_corpus_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "no-such.sqlite3")
            old_db_path = cve_corpus._db_path
            cve_corpus._db_path = lambda data_dir=None: missing
            try:
                rows = list(cve_corpus.iter_records(None, slug="foo"))
            finally:
                cve_corpus._db_path = old_db_path
            self.assertEqual(rows, [])

    def test_compare_corpus_signals_survive_none_path(self):
        # The compare.py duplicate-check path: real signals, no crash.
        from wpaudit import compare as compare_mod
        with tempfile.TemporaryDirectory() as tmp:
            db_path = self._tiny_db(tmp)
            old_db_path = cve_corpus._db_path
            cve_corpus._db_path = lambda data_dir=None: db_path
            try:
                signals = compare_mod._corpus_cve_signals("foo")
            finally:
                cve_corpus._db_path = old_db_path
            self.assertEqual(signals.get("cve_count"), 1)
            self.assertEqual(signals.get("latest_cve"), "CVE-2026-0002")


class TestEnsureDbNone(unittest.TestCase):
    def test_ensure_db_none_means_default(self):
        path = cve_corpus._ensure_db(None)
        self.assertIsInstance(path, str)
        self.assertTrue(path.endswith(cve_corpus.DB_FILENAME))

    def test_corpus_counts_none_returns_real_counts(self):
        counts = cve_corpus.corpus_counts(None)
        self.assertTrue(counts.get("exists"))
        self.assertGreater(counts.get("total", 0), 0)
        self.assertGreater(counts.get("cve_ids", 0), 0)


if __name__ == "__main__":
    unittest.main()
