"""Tests for the doctor corpus-integrity check (wpaudit/doctor_cli.py).

Pure-function tests with dummy data in temp directories: a tiny probe
library (a few probes) and a tiny CVE corpus (a few rows) are packed
into the same snapshot formats the repo ships (base64 of gzipped
data; corpus as .part00/.part01 chunks), then verified against a
manifest built from them. The real data files are never touched.
"""

import base64
import gzip
import json
import os
import shutil
import sqlite3
import tempfile
import unittest

from wpaudit import doctor_cli


def _pack_b64(raw_bytes):
    """gzip + base64, the snapshot packing the repo ships."""
    return base64.b64encode(gzip.compress(raw_bytes)).decode("ascii")


def _write_probe_snapshot(data_dir, probes):
    text = _pack_b64(json.dumps({"probes": probes}).encode("utf-8"))
    with open(os.path.join(data_dir,
                           doctor_cli.PROBE_SNAPSHOT_FILENAME),
              "w", encoding="ascii") as handle:
        handle.write(text)


def _write_corpus_snapshot(data_dir, rows, parts=1):
    """Pack ``rows`` [(cve_id, tier)] into a corpus snapshot.

    ``parts`` = 1 writes the single .gz.b64 file, > 1 splits the
    base64 text into that many .partNN chunk files.
    """
    tmp = os.path.join(data_dir, "tmp-corpus.sqlite3")
    if os.path.exists(tmp):
        os.remove(tmp)
    conn = sqlite3.connect(tmp)
    try:
        conn.execute("CREATE TABLE cves "
                     "(cve_id TEXT PRIMARY KEY, tier TEXT)")
        for cve_id, tier in rows:
            conn.execute("INSERT INTO cves (cve_id, tier) VALUES (?, ?)",
                         (cve_id, tier))
        conn.commit()
    finally:
        conn.close()
    with open(tmp, "rb") as handle:
        raw = handle.read()
    os.remove(tmp)
    text = _pack_b64(raw)
    base = doctor_cli.CORPUS_SNAPSHOT_BASE
    if parts == 1:
        with open(os.path.join(data_dir, base), "w",
                  encoding="ascii") as handle:
            handle.write(text)
    else:
        chunk = (len(text) + parts - 1) // parts
        for index in range(parts):
            part = text[index * chunk:(index + 1) * chunk]
            with open(os.path.join(
                    data_dir, "%s.part%02d" % (base, index)),
                    "w", encoding="ascii") as handle:
                handle.write(part)


class CorpusIntegrityTest(unittest.TestCase):
    PROBES = [
        {"id": "probe-a", "title": "Probe A"},
        {"id": "probe-b", "title": "Probe B"},
        {"id": "probe-c", "title": "Probe C"},
    ]
    ROWS = [
        ("CVE-2026-00001", "A"),
        ("CVE-2026-00002", "B"),
        ("CVE-2026-00003", "C"),
        ("WPV-abcdef123456", "C"),
    ]

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-doctor-test-")
        _write_probe_snapshot(self.tmp, self.PROBES)
        _write_corpus_snapshot(self.tmp, self.ROWS, parts=2)
        self.manifest_path, self.manifest = doctor_cli.update_manifest(
            self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _verify(self):
        return doctor_cli.verify_corpus_integrity(self.tmp)

    def _read_text(self, name):
        with open(os.path.join(self.tmp, name), "r",
                  encoding="ascii") as handle:
            return handle.read()

    def _write_text(self, name, text):
        with open(os.path.join(self.tmp, name), "w",
                  encoding="ascii") as handle:
            handle.write(text)

    def test_valid_corpus_passes(self):
        failures, detail = self._verify()
        self.assertEqual(failures, [])
        self.assertIn("3 probes", detail)
        self.assertIn("4 records", detail)
        self.assertIn("3 CVE ids", detail)

    def test_check_function_reports_pass(self):
        """The doctor check itself (failures-list style) passes."""
        real_data_dir = doctor_cli.DATA_DIR
        doctor_cli.DATA_DIR = self.tmp
        try:
            failures = []
            description = doctor_cli._check_corpus_integrity(failures)
        finally:
            doctor_cli.DATA_DIR = real_data_dir
        self.assertEqual(failures, [])
        self.assertIn("3 probes", description)
        self.assertIn("integrity.json", description)

    def test_corrupted_probe_snapshot_fails_loudly(self):
        name = doctor_cli.PROBE_SNAPSHOT_FILENAME
        text = self._read_text(name)
        # Corrupt the middle of the base64 payload (not just the tail).
        bad = text[:len(text) // 2] + "!" + text[len(text) // 2 + 1:]
        self._write_text(name, bad)
        failures, _detail = self._verify()
        self.assertTrue(failures)
        self.assertTrue(any(name in f for f in failures),
                        "no failure names the corrupted file: %r"
                        % (failures,))

    def test_truncated_probe_snapshot_fails_loudly(self):
        name = doctor_cli.PROBE_SNAPSHOT_FILENAME
        text = self._read_text(name)
        self._write_text(name, text[:len(text) // 2])
        failures, _detail = self._verify()
        self.assertTrue(failures)
        self.assertTrue(any(name in f for f in failures),
                        "no failure names the truncated file: %r"
                        % (failures,))

    def test_corrupted_corpus_part_fails_loudly(self):
        name = doctor_cli.CORPUS_SNAPSHOT_BASE + ".part01"
        text = self._read_text(name)
        self._write_text(name, "!" + text[1:])
        failures, _detail = self._verify()
        self.assertTrue(failures)
        self.assertTrue(any("part01" in f for f in failures),
                        "no failure names the corrupted part: %r"
                        % (failures,))

    def test_truncated_corpus_part_fails_loudly(self):
        name = doctor_cli.CORPUS_SNAPSHOT_BASE + ".part00"
        text = self._read_text(name)
        self._write_text(name, text[:len(text) // 2])
        failures, _detail = self._verify()
        self.assertTrue(failures)
        self.assertTrue(any("part00" in f for f in failures),
                        "no failure names the truncated part: %r"
                        % (failures,))

    def test_missing_corpus_part_fails_loudly(self):
        os.remove(os.path.join(
            self.tmp, doctor_cli.CORPUS_SNAPSHOT_BASE + ".part01"))
        failures, _detail = self._verify()
        self.assertTrue(failures)
        self.assertTrue(any("part01" in f for f in failures),
                        "no failure names the missing part: %r"
                        % (failures,))

    def test_count_mismatch_fails(self):
        with open(self.manifest_path, "r", encoding="utf-8") as handle:
            manifest = json.load(handle)
        manifest["counts"]["probes"] = 99
        with open(self.manifest_path, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle)
        failures, _detail = self._verify()
        self.assertTrue(failures)
        self.assertTrue(any("probes" in f for f in failures),
                        "no failure mentions the probe count: %r"
                        % (failures,))

    def test_missing_manifest_fails(self):
        os.remove(self.manifest_path)
        failures, _detail = self._verify()
        self.assertTrue(failures)
        self.assertTrue(any("integrity.json" in f for f in failures),
                        "no failure mentions the manifest: %r"
                        % (failures,))

    def test_manifest_regeneration(self):
        # Change the data: one more probe, one more CVE row.
        _write_probe_snapshot(self.tmp, self.PROBES + [
            {"id": "probe-d", "title": "Probe D"}])
        _write_corpus_snapshot(self.tmp, self.ROWS + [
            ("CVE-2026-00004", "A")], parts=2)
        # The old manifest must now fail...
        failures, _detail = self._verify()
        self.assertTrue(failures)
        # ...and the regenerated manifest must pass again, with the
        # new counts recorded.
        _path, manifest = doctor_cli.update_manifest(self.tmp)
        self.assertEqual(manifest["counts"]["probes"], 4)
        self.assertEqual(manifest["counts"]["cve_records"], 5)
        self.assertEqual(manifest["counts"]["cve_ids"], 4)
        failures, detail = self._verify()
        self.assertEqual(failures, [])
        self.assertIn("4 probes", detail)
        self.assertIn("5 records", detail)

    def test_single_file_corpus_snapshot(self):
        """The corpus also verifies when shipped as one .gz.b64 file."""
        for index in range(2):
            os.remove(os.path.join(
                self.tmp,
                "%s.part%02d" % (doctor_cli.CORPUS_SNAPSHOT_BASE, index)))
        _write_corpus_snapshot(self.tmp, self.ROWS, parts=1)
        doctor_cli.update_manifest(self.tmp)
        failures, detail = self._verify()
        self.assertEqual(failures, [])
        self.assertIn("4 records", detail)

    def test_build_manifest_refuses_corrupt_snapshot(self):
        name = doctor_cli.PROBE_SNAPSHOT_FILENAME
        self._write_text(name, "not base64 at all!!!")
        with self.assertRaises(ValueError):
            doctor_cli.build_manifest(self.tmp)


if __name__ == "__main__":
    unittest.main()
