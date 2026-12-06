"""Tests for the probe-library snapshot unpack (wpaudit/probes.py).

The repo ships data/probe_library.json.gz.b64 (base64 of the gzipped
library) because the plain file is too large for the push path; the
plain file is generated on first use. Pure-function tests with dummy
data only: a tiny hand-made library in a temp dir, no lab, no network.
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

from wpaudit import probes


class TestProbeLibrarySnapshot(unittest.TestCase):
    def _write_tiny_library(self, tmp):
        path = os.path.join(tmp, "probe_library.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"probes": [
                {"id": "probe-a", "method": "GET",
                 "url": "{lab}/?a=1"},
                {"id": "probe-b", "method": "POST",
                 "url": "{lab}/?b=1"},
            ]}, fh)
        return path

    def test_load_library_unpacks_shipped_b64(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_tiny_library(tmp)
            gz_path = path + ".gz"
            with open(path, "rb") as src, gzip.open(gz_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
            b64_path = gz_path + ".b64"
            with open(gz_path, "rb") as src, open(b64_path, "w",
                                                  encoding="ascii") as dst:
                dst.write(base64.b64encode(src.read()).decode("ascii"))
            os.remove(path)
            os.remove(gz_path)
            old_path_fn = probes._library_path
            old_cache = probes._LIBRARY_CACHE
            probes._library_path = lambda: path
            probes._LIBRARY_CACHE = None
            try:
                library = probes.load_library()
                # The tiny unpacked library, plus the built-in generic
                # probes (open-redirect, secret-exposure) that
                # load_library() always merges in.
                self.assertEqual(sorted(library.keys()),
                                 ["open-redirect", "probe-a", "probe-b",
                                  "secret-exposure"])
                self.assertTrue(os.path.exists(path))
            finally:
                probes._library_path = old_path_fn
                probes._LIBRARY_CACHE = old_cache

    def test_load_library_without_snapshot_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "probe_library.json")
            old_path_fn = probes._library_path
            old_cache = probes._LIBRARY_CACHE
            probes._library_path = lambda: path
            probes._LIBRARY_CACHE = None
            try:
                with self.assertRaises(FileNotFoundError):
                    probes.load_library()
            finally:
                probes._library_path = old_path_fn
                probes._LIBRARY_CACHE = old_cache


if __name__ == "__main__":
    unittest.main()
