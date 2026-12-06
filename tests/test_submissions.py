"""Tests for the Patchstack submission tracker (wpaudit/submissions.py).

Pure-function tests with dummy data only: all state lives in temp
directories, never in the repo, never in the real user config dir.
No network, no lab. Placeholder slugs (example-plugin) are fake.
"""

import argparse
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from wpaudit import submissions as sub_mod

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _ns(**kwargs):
    """argparse.Namespace with submissions-parser defaults filled in."""
    defaults = {"action": "list", "record_id": None, "slug": None,
                "version": None, "plugin_version": None, "vuln_class": None,
                "cvss": None, "status": None, "report_id": None,
                "date": None, "notes": None, "file": None}
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


def _decided_records(n_accepted, n_rejected, n_duplicates=0):
    """Dummy records: accepted/rejected/duplicate only, fake slugs."""
    records = []
    for i in range(n_accepted):
        sub_mod.add_record(
            records, "example-plugin", version="1.0.0",
            vuln_class="BAC", cvss=7.5, status="accepted")
    for i in range(n_rejected):
        sub_mod.add_record(
            records, "example-plugin", version="1.0.0",
            vuln_class="XSS", cvss=6.1, status="rejected")
    for i in range(n_duplicates):
        sub_mod.add_record(
            records, "example-plugin", version="1.0.0",
            vuln_class="SQLi", cvss=8.8, status="duplicate")
    return records


class TestDefaultStateLocation(unittest.TestCase):
    def test_default_path_is_user_config_not_repo(self):
        path = sub_mod.default_state_path()
        self.assertTrue(path.endswith(
            os.path.join(".config", "wp-audit", "submissions.json")))
        self.assertFalse(os.path.abspath(path).startswith(
            os.path.abspath(REPO_ROOT) + os.sep))

    def test_env_override_is_honoured(self):
        with tempfile.TemporaryDirectory() as tmp:
            override = os.path.join(tmp, "custom.json")
            old = os.environ.get(sub_mod.STATE_FILE_ENV)
            os.environ[sub_mod.STATE_FILE_ENV] = override
            try:
                self.assertEqual(sub_mod.default_state_path(), override)
            finally:
                if old is None:
                    os.environ.pop(sub_mod.STATE_FILE_ENV, None)
                else:
                    os.environ[sub_mod.STATE_FILE_ENV] = old


class TestFreshInstallIsEmpty(unittest.TestCase):
    def test_missing_file_loads_empty_and_creates_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "submissions.json")
            records, warning = sub_mod.load_records(path)
            self.assertEqual(records, [])
            self.assertIsNone(warning)
            self.assertFalse(os.path.exists(path))

    def test_summary_of_empty_tracker(self):
        data = sub_mod.summary([])
        self.assertEqual(data["total"], 0)
        self.assertEqual(data["by_status"]["draft"], 0)
        self.assertIsNone(data["rate"])
        self.assertFalse(data["cooldown"])
        self.assertEqual(data["decided"], 0)

    def test_list_and_summary_cli_do_not_create_state_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "submissions.json")
            self.assertEqual(
                sub_mod.cmd_submissions(_ns(action="list", file=path)), 0)
            self.assertEqual(
                sub_mod.cmd_submissions(_ns(action="summary", file=path)), 0)
            self.assertFalse(os.path.exists(path))


class TestAddListUpdate(unittest.TestCase):
    def test_add_assigns_sequential_ids(self):
        records = []
        first = sub_mod.add_record(records, "example-plugin",
                                   version="1.2.3", vuln_class="BAC",
                                   cvss=7.5, status="draft")
        second = sub_mod.add_record(records, "example-plugin",
                                    version="1.2.4", vuln_class="XSS",
                                    cvss=6.1, status="submitted",
                                    report_id="PS-2026-000001")
        self.assertEqual(first["id"], 1)
        self.assertEqual(second["id"], 2)
        self.assertEqual(first["status"], "draft")
        self.assertEqual(second["report_id"], "PS-2026-000001")
        self.assertEqual(len(records), 2)

    def test_add_requires_slug_and_valid_status_cvss(self):
        records = []
        with self.assertRaises(ValueError):
            sub_mod.add_record(records, "   ")
        with self.assertRaises(ValueError):
            sub_mod.add_record(records, "example-plugin", status="bogus")
        with self.assertRaises(ValueError):
            sub_mod.add_record(records, "example-plugin", cvss=11.0)
        with self.assertRaises(ValueError):
            sub_mod.add_record(records, "example-plugin", cvss="high")
        self.assertEqual(records, [])

    def test_list_filters_by_status_and_slug(self):
        records = _decided_records(2, 1)
        sub_mod.add_record(records, "other-plugin", status="draft")
        self.assertEqual(len(sub_mod.list_records(records)), 4)
        self.assertEqual(len(sub_mod.list_records(
            records, status="accepted")), 2)
        self.assertEqual(len(sub_mod.list_records(
            records, slug="other-plugin")), 1)
        self.assertEqual(sub_mod.list_records(
            records, status="rejected", slug="other-plugin"), [])

    def test_update_changes_status_and_refreshes_date(self):
        records = _decided_records(1, 0)
        record = records[0]
        record["updated_date"] = "2000-01-01"
        updated = sub_mod.update_record(records, 1, status="submitted",
                                        report_id="PS-2026-000002")
        self.assertEqual(updated["status"], "submitted")
        self.assertEqual(updated["report_id"], "PS-2026-000002")
        self.assertNotEqual(updated["updated_date"], "2000-01-01")

    def test_update_unknown_id_raises_key_error(self):
        records = _decided_records(1, 0)
        with self.assertRaises(KeyError):
            sub_mod.update_record(records, 99, status="rejected")

    def test_save_and_load_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "submissions.json")
            records = _decided_records(1, 1)
            saved = sub_mod.save_records(records, path)
            self.assertEqual(saved, path)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            loaded, warning = sub_mod.load_records(path)
            self.assertIsNone(warning)
            self.assertEqual(len(loaded), 2)
            self.assertEqual(loaded[0]["slug"], "example-plugin")


class TestRejectionRate(unittest.TestCase):
    def test_below_ten_decided_rate_is_none(self):
        data = sub_mod.rejection_rate(_decided_records(5, 4))
        self.assertEqual(data["decided"], 9)
        self.assertIsNone(data["rate"])
        self.assertFalse(data["cooldown"])

    def test_ten_decided_below_half_no_cooldown(self):
        data = sub_mod.rejection_rate(_decided_records(6, 4))
        self.assertEqual(data["decided"], 10)
        self.assertAlmostEqual(data["rate"], 0.4)
        self.assertFalse(data["cooldown"])

    def test_ten_decided_at_half_cooldown(self):
        data = sub_mod.rejection_rate(_decided_records(5, 5))
        self.assertAlmostEqual(data["rate"], 0.5)
        self.assertTrue(data["cooldown"])

    def test_duplicates_excluded_from_rate(self):
        # 5 accepted + 5 rejected = 50% -> cooldown; 100 duplicates
        # must not move the rate or the decided count.
        records = _decided_records(5, 5, n_duplicates=100)
        data = sub_mod.rejection_rate(records)
        self.assertEqual(data["decided"], 10)
        self.assertEqual(data["duplicates"], 100)
        self.assertAlmostEqual(data["rate"], 0.5)
        self.assertTrue(data["cooldown"])
        # All duplicates and nothing decided -> no rate at all.
        only_dupes = _decided_records(0, 0, n_duplicates=12)
        data = sub_mod.rejection_rate(only_dupes)
        self.assertEqual(data["decided"], 0)
        self.assertIsNone(data["rate"])
        self.assertFalse(data["cooldown"])

    def test_summary_counts_by_status(self):
        records = _decided_records(2, 3, n_duplicates=1)
        sub_mod.add_record(records, "example-plugin", status="draft")
        sub_mod.add_record(records, "example-plugin", status="triaged")
        data = sub_mod.summary(records)
        self.assertEqual(data["total"], 8)
        self.assertEqual(data["by_status"]["accepted"], 2)
        self.assertEqual(data["by_status"]["rejected"], 3)
        self.assertEqual(data["by_status"]["duplicate"], 1)
        self.assertEqual(data["by_status"]["draft"], 1)
        self.assertEqual(data["by_status"]["triaged"], 1)
        self.assertEqual(data["by_status"]["submitted"], 0)


class TestCliHandler(unittest.TestCase):
    def test_add_list_update_summary_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "submissions.json")
            code = sub_mod.cmd_submissions(_ns(
                action="add", file=path, slug="example-plugin",
                plugin_version="1.2.3", vuln_class="BAC", cvss=7.5,
                status="draft", date="2026-12-06"))
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(path))
            with open(path, "r", encoding="utf-8") as handle:
                stored = json.load(handle)
            self.assertEqual(len(stored["submissions"]), 1)
            self.assertEqual(stored["submissions"][0]["slug"],
                             "example-plugin")
            self.assertEqual(sub_mod.cmd_submissions(
                _ns(action="list", file=path)), 0)
            self.assertEqual(sub_mod.cmd_submissions(
                _ns(action="update", record_id="1", file=path,
                    status="submitted", report_id="PS-2026-000003")), 0)
            loaded, _ = sub_mod.load_records(path)
            self.assertEqual(loaded[0]["status"], "submitted")
            self.assertEqual(loaded[0]["report_id"], "PS-2026-000003")
            self.assertEqual(sub_mod.cmd_submissions(
                _ns(action="summary", file=path)), 0)

    def test_add_without_slug_fails_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "submissions.json")
            code = sub_mod.cmd_submissions(_ns(action="add", file=path))
            self.assertEqual(code, 2)
            self.assertFalse(os.path.exists(path))

    def test_update_missing_id_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "submissions.json")
            code = sub_mod.cmd_submissions(_ns(
                action="update", record_id="7", file=path,
                status="rejected"))
            self.assertEqual(code, 1)

    def test_parser_accepts_all_four_actions(self):
        parser = sub_mod.build_submissions_parser()
        for action in ("add", "list", "update", "summary"):
            args = parser.parse_args([action])
            self.assertEqual(args.action, action)
        with self.assertRaises(SystemExit):
            parser.parse_args(["delete"])

    def test_parser_uses_plugin_version_not_version(self):
        # --version is the global tool-version flag (cli.main prints
        # the version when it appears anywhere in argv), so the
        # record's version flag must be --plugin-version.
        parser = sub_mod.build_submissions_parser()
        args = parser.parse_args(["add", "--slug", "example-plugin",
                                  "--plugin-version", "1.2.3"])
        self.assertEqual(args.plugin_version, "1.2.3")


if __name__ == "__main__":
    unittest.main()
