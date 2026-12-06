"""Tests for the update-db derivation pipeline (wpaudit/derive.py,
wpaudit/updatedb.py).

Pure-function tests with dummy data only: a tiny synthetic corpus
and data dir in temp dirs, no lab, no network. The real-data tests
only READ the shipped files (counts + offline verification).
"""

import copy
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from wpaudit import derive as derive_mod
from wpaudit import updatedb as updatedb_mod

REPO_DATA = os.path.join(os.path.dirname(__file__), "..", "data")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
  cve_id TEXT PRIMARY KEY,
  slug TEXT,
  plugin_name TEXT,
  title TEXT,
  description TEXT,
  bug_class TEXT,
  cwe TEXT,
  endpoint TEXT,
  param TEXT,
  severity TEXT,
  cvss REAL,
  published TEXT,
  fixed_version TEXT,
  tier TEXT,
  sources TEXT
);
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT
);
"""


def _record(cve_id, bug_class, tier, endpoint="", param="", cwe="",
            description=""):
    return {
        "cve_id": cve_id, "slug": "test-plugin",
        "plugin_name": "Test Plugin",
        "title": "Test %s" % cve_id,
        "description": description or
        ("The Test Plugin plugin for WordPress is vulnerable to %s."
         % bug_class),
        "bug_class": bug_class, "cwe": cwe, "endpoint": endpoint,
        "param": param, "severity": "Medium", "cvss": 5.0,
        "published": "2026-01-01", "fixed_version": "2.0.0",
        "tier": tier, "sources": "[]",
    }


def _write_db(path, records):
    con = sqlite3.connect(path)
    try:
        con.executescript(_SCHEMA)
        cols = ["cve_id", "slug", "plugin_name", "title", "description",
                "bug_class", "cwe", "endpoint", "param", "severity",
                "cvss", "published", "fixed_version", "tier", "sources"]
        for record in records:
            con.execute(
                "INSERT INTO cves (%s) VALUES (%s)"
                % (",".join(cols), ",".join("?" * len(cols))),
                [record[c] for c in cols])
        con.execute("INSERT INTO meta VALUES ('built_from', 'test')")
        con.commit()
    finally:
        con.close()


class TestCountDerivedRealData(unittest.TestCase):
    def test_counts_are_live_and_consistent(self):
        counts = derive_mod.count_derived(REPO_DATA)
        self.assertGreaterEqual(counts["probes"], 4393)
        self.assertGreaterEqual(counts["payloads"], 1462)
        self.assertGreaterEqual(counts["exploits"], 50400)
        self.assertGreaterEqual(counts["vectors"], 77)
        # Consistency with direct loads of the same files.
        library = derive_mod._load_library_file(REPO_DATA)
        self.assertEqual(counts["probes"], len(library))
        matrix = derive_mod._load_json_file(
            os.path.join(REPO_DATA, derive_mod.MATRIX_FILENAME))
        self.assertEqual(counts["vectors"], len(matrix["vectors"]))

    def test_verify_shipped_real_data(self):
        verification = derive_mod.verify_shipped(REPO_DATA)
        self.assertTrue(verification["ok"], verification["issues"])
        counts = derive_mod.count_derived(REPO_DATA)
        # verify_shipped adds 'controls' and 'corpus_records' to
        # the four count_derived keys — compare the shared four.
        for key in ("probes", "payloads", "exploits", "vectors"):
            self.assertEqual(verification["counts"][key], counts[key])
        self.assertEqual(verification["counts"]["corpus_records"],
                         24171)

    def test_update_db_offline(self):
        report = updatedb_mod.update_db(offline=True)
        self.assertTrue(report["ok"], report.get("error"))
        self.assertEqual(report["mode"], "offline")
        self.assertEqual(report["counts"]["total"], 24171)
        # v1.2 (workstream C): +8 vector probes (abilities-mcp x4,
        # business-logic-workflow x2, multisite-tenant-isolation x2).
        # v1.2 (coordinator): +1 code-injection template (CWE-94/95).
        # v1.2 (live refresh): +4,396 mined probes — the fresh NVD
        # rebuild re-tiered the corpus (A/B 2,775 -> 7,591 records)
        # and ExploitDB mining added 461 EDB-only records.
        self.assertEqual(report["derived"]["probes"], 8798)
        self.assertEqual(report["derived"]["vectors"], 77)


class TestUpdateDbOfflineContract(unittest.TestCase):
    def test_offline_ok_with_corpus_but_no_derived_artifacts(self):
        """A data dir with a corpus but no derived artifacts yet
        still verifies offline (the old contract) — the derived
        verification rides along as detail, not as a failure."""
        tmp = tempfile.mkdtemp(prefix="wp-audit-offline-test-")
        try:
            db_path = os.path.join(tmp, "cve_corpus.sqlite3")
            _write_db(db_path, [_record("CVE-2026-900001", "xss",
                                        "A", cwe="CWE-79")])
            report = updatedb_mod.update_db(data_dir=tmp, offline=True)
            self.assertTrue(report["ok"])
            self.assertEqual(report["mode"], "offline")
            self.assertEqual(report["counts"]["total"], 1)
            self.assertFalse(report["verification"]["ok"])
            self.assertTrue(report["verification"]["issues"])
            self.assertEqual(report["derived"]["probes"], 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestDeriveAllSynthetic(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-derive-test-")
        self.data_dir = os.path.join(self.tmp, "data")
        os.makedirs(self.data_dir)
        # Mini library: two real templates + a hand probe for a new
        # class + a probe that already covers one CVE.
        with open(os.path.join(REPO_DATA, "probe_library.json"),
                  encoding="utf-8") as fh:
            real = json.load(fh)["probes"]
        by_id = {p["id"]: p for p in real}
        template_xss = copy.deepcopy(by_id["stored-xss-display"])
        template_sqli = copy.deepcopy(by_id["sqli-error"])
        ldap_probe = copy.deepcopy(template_xss)
        ldap_probe.update({
            "id": "test-ldap-1", "class": "ldap-injection",
            "cve_id": "CVE-2026-900003",
            "cve_ids": ["CVE-2026-900003"], "source": "test"})
        covered_probe = copy.deepcopy(template_xss)
        covered_probe.update({
            "id": "cve-cve-2026-900006-1",
            "cve_id": "CVE-2026-900006",
            "cve_ids": ["CVE-2026-900006"], "source": "cve-mined"})
        library = [template_xss, template_sqli, ldap_probe,
                   covered_probe]
        with open(os.path.join(self.data_dir, "probe_library.json"),
                  "w", encoding="utf-8") as fh:
            json.dump({"probes": library}, fh)
        # Mini matrix: one vector only.
        matrix = {"vectors": [{
            "id": "xss-vector", "name": "XSS vector",
            "category": "web", "priority": 1,
            "bug_classes": ["xss", "stored-xss"],
            "probe_ids": ["stored-xss-display"],
            "description": "test vector",
            "grep_hints": [], "guard_taxonomy": [],
            "missing_condition_taxonomy": [],
            "roles_in_scope": ["unauthenticated"],
            "mvdp_only": False, "never_submit": False,
            "never_submit_reason": None}]}
        with open(os.path.join(self.data_dir, "attack_matrix.json"),
                  "w", encoding="utf-8") as fh:
            json.dump(matrix, fh)
        # Mini canaries: the real shape is {"canaries": [entry, ...]}
        # with each entry carrying canary_prefix + payloads.
        canaries = {"_notes": "test canaries",
                    "canaries": [
                        {"canary_prefix": "TEST-A", "class": None,
                         "note": "test entry",
                         "payloads": ["a", "b", "c"]},
                        {"canary_prefix": "WP-AUDIT-CANARY-CVE",
                         "class": None, "note": "old entry",
                         "payloads": ["old-payload"]}]}
        with open(os.path.join(self.data_dir, "canaries.json"),
                  "w", encoding="utf-8") as fh:
            json.dump(canaries, fh)
        # Corpus records for the synthetic tests.
        self.records = [
            # New Tier A xss CVE, mappable (CWE-79) -> mined probe.
            _record("CVE-2026-900001", "xss", "A",
                    endpoint="/wp-admin/admin-ajax.php", param="name",
                    cwe="CWE-79"),
            # Tier C sqli with a derivable AJAX endpoint+param ->
            # promoted to Tier B.
            _record("CVE-2026-900002", "sqli", "C",
                    description=("The Test Plugin plugin for "
                                 "WordPress is vulnerable to SQL "
                                 "Injection via the 'orderby' "
                                 "parameter of the export_csv AJAX "
                                 "action in versions up to, and "
                                 "including, 1.0.0."),
                    cwe="CWE-89"),
            # Genuinely new class, no template (CWE-90) -> no mined
            # probe, but a new vector from the hand probe.
            _record("CVE-2026-900003", "ldap-injection", "A",
                    endpoint="/wp-admin/admin-ajax.php",
                    param="ldap_filter", cwe="CWE-90"),
            # Classes that must never get a vector.
            _record("CVE-2026-900004", "other", "A"),
            _record("CVE-2026-900005", "open-redirect", "A"),
            # Already covered by a probe -> not re-mined.
            _record("CVE-2026-900006", "xss", "A",
                    endpoint="/wp-admin/admin-ajax.php", param="name",
                    cwe="CWE-79"),
        ]
        self.db_path = os.path.join(self.tmp, "new.db")
        _write_db(self.db_path, self.records)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_derive_all_broad(self):
        """No old DB: every unmined Tier A/B record is mined."""
        stage = os.path.join(self.tmp, "stage")
        report = derive_mod.derive_all(self.data_dir, self.db_path,
                                       stage)
        self.assertEqual(report["mined_added"], 1)
        # Unmappable: the ldap record (CWE-90 has no template) plus
        # the 'other' and 'open-redirect' records (no CWE at all).
        self.assertEqual(report["mined_skipped_unmappable"], 3)
        self.assertEqual(report["promotion"]["promoted"], 1)
        self.assertEqual(report["promotion"]["by_kind"], {"ajax": 1})
        # Two new vectors: ldap-injection (hand probe) and sqli —
        # the promotion makes a Tier B sqli record and the mini
        # matrix covers no sqli alias yet.
        self.assertEqual(report["new_vectors"],
                         ["ldap-injection", "sqli"])
        self.assertIn("other", report["vectors_skipped"])
        self.assertIn("open-redirect", report["vectors_skipped"])
        # Counts are monotonic; probes +2 (mined + promoted).
        self.assertEqual(report["before"]["probes"], 4)
        self.assertEqual(report["after"]["probes"], 6)
        self.assertEqual(report["before"]["vectors"], 1)
        self.assertEqual(report["after"]["vectors"], 3)
        self.assertGreaterEqual(report["after"]["payloads"],
                                report["before"]["payloads"])
        self.assertGreaterEqual(report["after"]["exploits"],
                                report["before"]["exploits"])
        # CVE payload entry rebuilt: the tiny corpus yields exactly
        # 3 distinct Tier A/B (class, param) pairs — (xss, name),
        # (ldap-injection, ldap_filter), and (sqli, orderby) once
        # the promotion lands 900002 in Tier B. (The real corpus
        # yields the full 40.)
        self.assertEqual(report["cve_payloads"], 3)
        staged_canaries = derive_mod._load_json_file(
            os.path.join(stage, derive_mod.CANARIES_FILENAME))
        entries = {e["canary_prefix"]: e
                   for e in staged_canaries["canaries"]}
        self.assertEqual(len(entries["WP-AUDIT-CANARY-CVE"]
                               ["payloads"]), 3)
        self.assertEqual(len(entries["TEST-A"]["payloads"]), 3)
        # Param-values file staged; controls overlay staged (one
        # entry per probe — the two templates, the hand probe, the
        # covered probe, the mined probe and the promoted probe).
        self.assertTrue(os.path.exists(
            os.path.join(stage, derive_mod.PARAM_VALUES_FILENAME)))
        controls_doc = derive_mod._load_json_file(
            os.path.join(stage, derive_mod.PROBE_CONTROLS_FILENAME))
        self.assertEqual(len(controls_doc["controls"]), 6)
        self.assertEqual(report["controls"]["either"], 6)
        # Staged library contains the mined + promoted probes.
        staged_library = derive_mod._load_library_file(stage)
        self.assertIn("cve-cve-2026-900001-1", staged_library)
        self.assertIn("cve-cve-2026-900002-p1", staged_library)
        # Staged matrix contains the new vector.
        staged_matrix = derive_mod._load_json_file(
            os.path.join(stage, derive_mod.MATRIX_FILENAME))
        self.assertEqual(
            [v["id"] for v in staged_matrix["vectors"]],
            ["xss-vector", "ldap-injection", "sqli"])

    def test_derive_all_legacy_preserved(self):
        """With an old DB: records already Tier A/B there are NOT
        re-mined, even when no probe covers them (the legacy gap is
        preserved by a refresh)."""
        old_db = os.path.join(self.tmp, "old.db")
        _write_db(old_db, [self.records[0], self.records[5]])
        stage = os.path.join(self.tmp, "stage")
        report = derive_mod.derive_all(self.data_dir, self.db_path,
                                       stage, old_db_path=old_db)
        self.assertEqual(report["mined_added"], 0)
        # Promotion is a full pass, not a delta: it still applies.
        self.assertEqual(report["promotion"]["promoted"], 1)
        # The new-class vector still appears (plus sqli, from the
        # promoted Tier B record — see the broad test).
        self.assertEqual(report["new_vectors"],
                         ["ldap-injection", "sqli"])
        self.assertEqual(report["after"]["probes"], 5)


class TestSwapRollback(unittest.TestCase):
    def test_mid_swap_failure_restores_old_files(self):
        """A failure halfway through the swap rolls everything back:
        replaced files are restored and files the swap created are
        removed again."""
        tmp = tempfile.mkdtemp(prefix="wp-audit-swap-test-")
        try:
            data_dir = os.path.join(tmp, "data")
            os.makedirs(data_dir)
            with open(os.path.join(REPO_DATA, "probe_library.json"),
                      encoding="utf-8") as fh:
                real = json.load(fh)["probes"]
            by_id = {p["id"]: p for p in real}
            library = [copy.deepcopy(by_id["stored-xss-display"]),
                       copy.deepcopy(by_id["sqli-error"])]
            with open(os.path.join(data_dir, "probe_library.json"),
                      "w", encoding="utf-8") as fh:
                json.dump({"probes": library}, fh)
            matrix = {"vectors": [{
                "id": "xss-vector", "name": "XSS vector",
                "category": "web", "priority": 1,
                "bug_classes": ["xss"],
                "probe_ids": ["stored-xss-display"],
                "description": "test", "grep_hints": [],
                "guard_taxonomy": [],
                "missing_condition_taxonomy": [],
                "roles_in_scope": ["unauthenticated"],
                "mvdp_only": False, "never_submit": False,
                "never_submit_reason": None}]}
            with open(os.path.join(data_dir, "attack_matrix.json"),
                      "w", encoding="utf-8") as fh:
                json.dump(matrix, fh)
            canaries = {"_notes": "test canaries",
                        "canaries": [
                            {"canary_prefix": "TEST-A", "class": None,
                             "note": "test entry",
                             "payloads": ["a"]}]}
            with open(os.path.join(data_dir, "canaries.json"),
                      "w", encoding="utf-8") as fh:
                json.dump(canaries, fh)
            old_db = os.path.join(data_dir, "cve_corpus.sqlite3")
            _write_db(old_db, [_record("CVE-2026-900001", "xss",
                                       "A", cwe="CWE-79")])
            new_db = os.path.join(tmp, "new.db")
            _write_db(new_db, [_record("CVE-2026-900001", "xss",
                                       "A", cwe="CWE-79"),
                               _record("CVE-2026-900007", "xss",
                                       "A", cwe="CWE-79",
                                       endpoint="/wp-admin/admin-ajax.php",
                                       param="name")])
            stage = os.path.join(tmp, "stage")
            derive_mod.derive_all(data_dir, new_db, stage)
            # Snapshot every live file before the swap.
            before = {}
            for name in sorted(os.listdir(data_dir)):
                path = os.path.join(data_dir, name)
                if os.path.isfile(path):
                    with open(path, "rb") as fh:
                        before[name] = fh.read()
            self.assertNotIn("probe_controls.json", before)
            real_replace = os.replace
            calls = {"n": 0}

            def flaky_replace(src, dst):
                calls["n"] += 1
                if calls["n"] == 4:
                    raise RuntimeError("simulated mid-swap failure")
                return real_replace(src, dst)

            with mock.patch("os.replace",
                            side_effect=flaky_replace):
                with self.assertRaises(RuntimeError):
                    updatedb_mod._swap_derived(
                        stage, data_dir, new_db, old_db,
                        os.path.join(tmp, "backup"))
            after = {}
            for name in sorted(os.listdir(data_dir)):
                path = os.path.join(data_dir, name)
                if os.path.isfile(path):
                    with open(path, "rb") as fh:
                        after[name] = fh.read()
            self.assertEqual(after, before)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()


class TestUpdateDbAlias(unittest.TestCase):
    """`wp-audit update-db` is the hyphenated alias the docs use for
    `wp-audit updatedb` (coordinator fix, v1.2) — same handler."""

    def test_update_db_alias_dispatches(self):
        from wpaudit import cli as cli_mod

        self.assertIn("update-db", cli_mod.COMMANDS)
        self.assertIs(cli_mod._COMMAND_HANDLERS["update-db"],
                      cli_mod._COMMAND_HANDLERS["updatedb"])
        cmd, rest = cli_mod._split_command(["update-db", "--refresh"])
        self.assertEqual(cmd, "update-db")
        self.assertEqual(rest, ["--refresh"])


class TestCrossDeviceSwap(unittest.TestCase):
    """The atomic swap must work when the staging dir (/tmp) and
    data/ live on different filesystems (coordinator fix, v1.2):
    os.replace raises EXDEV across devices, so the swap falls back
    to copy + remove. The live `update-db --refresh` failed exactly
    this way before the fix."""

    def test_replace_file_falls_back_on_exdev(self):
        import errno

        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "a.txt")
            dst = os.path.join(tmp, "b.txt")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write("hello")
            with mock.patch(
                    "os.replace",
                    side_effect=OSError(errno.EXDEV,
                                        "Invalid cross-device link")):
                updatedb_mod._replace_file(src, dst)
            self.assertFalse(os.path.exists(src))
            with open(dst, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "hello")

    def test_replace_file_reraises_other_errors(self):
        import errno

        with mock.patch(
                "os.replace",
                side_effect=OSError(errno.EACCES, "Permission denied")):
            with self.assertRaises(OSError):
                updatedb_mod._replace_file("/nonexistent-a",
                                           "/nonexistent-b")

    def test_swap_derived_works_when_replace_always_exdev(self):
        import errno

        with tempfile.TemporaryDirectory() as tmp:
            stage = os.path.join(tmp, "stage")
            data = os.path.join(tmp, "data")
            backup = os.path.join(tmp, "backup")
            os.makedirs(stage)
            os.makedirs(data)
            snap = derive_mod.PROBE_SNAPSHOT_FILENAME
            part0 = derive_mod.CORPUS_PARTS_PREFIX + ".part00"
            new_db = os.path.join(tmp, "new.sqlite3")
            for path, content in (
                    (os.path.join(stage, snap), "NEW-SNAPSHOT"),
                    (os.path.join(stage, part0), "NEW-PART"),
                    (new_db, "NEW-DB"),
                    (os.path.join(data, snap), "OLD-SNAPSHOT"),
                    (os.path.join(data, part0), "OLD-PART")):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(content)
            db_path = os.path.join(data, "cve_corpus.sqlite3")
            with mock.patch(
                    "os.replace",
                    side_effect=OSError(errno.EXDEV,
                                        "Invalid cross-device link")):
                backed_up, created = updatedb_mod._swap_derived(
                    stage, data, new_db, db_path, backup)
            # New content landed in data/.
            for path, content in (
                    (os.path.join(data, snap), "NEW-SNAPSHOT"),
                    (os.path.join(data, part0), "NEW-PART"),
                    (db_path, "NEW-DB")):
                with open(path, encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), content)
            # Old content is in the backup dir; the new DB (which did
            # not exist before) is recorded as created.
            self.assertIn(db_path, created)
            self.assertIn(os.path.join(data, snap), backed_up)
            with open(os.path.join(backup, snap + ".bak"),
                      encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "OLD-SNAPSHOT")


class TestInfoBlockAfterRefresh(unittest.TestCase):
    """After an update-db refresh deletes the plain probe library,
    the info-block counts must unpack the snapshot first — not
    report zero probes or reuse a poisoned zero-probe cache
    (coordinator fix, v1.2)."""

    def test_counts_heal_after_plain_library_deleted(self):
        from wpaudit import info_block as info_mod
        from wpaudit import probes as probes_mod

        data_dir = os.path.join(os.path.dirname(__file__), "..",
                                "data")
        plain = os.path.join(data_dir, "probe_library.json")
        # Start from a known-good unpacked library.
        probes_mod.ensure_library()
        self.assertTrue(os.path.exists(plain))
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = os.path.join(tmp, "ui-cache.json")
            with mock.patch.object(info_mod, "CACHE_FILE",
                                   cache_file):
                # Simulate a refresh: delete the plain file and drop
                # a poisoned cache (probes 0, mtime None) in place.
                os.remove(plain)
                poisoned = {"mtimes": {p: None for p in
                                       info_mod.COUNT_SOURCE_FILES},
                            "counts": {"version": "1.1.0", "tools": 36,
                                       "probes": 0, "exploits": 134400,
                                       "payloads": 1517,
                                       "tactics": 132125, "vectors": 77},
                            "computed_at": 0}
                with open(cache_file, "w",
                          encoding="utf-8") as fh:
                    json.dump(poisoned, fh)
                counts, from_cache = info_mod.get_cached_counts()
                self.assertFalse(from_cache)
                self.assertGreater(counts["probes"], 8000)
                self.assertTrue(os.path.exists(plain))
                # A second call now uses the healed cache.
                counts2, from_cache2 = info_mod.get_cached_counts()
                self.assertTrue(from_cache2)
                self.assertEqual(counts2["probes"], counts["probes"])
