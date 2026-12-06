"""Unit tests for the queue preset (wpaudit/queue.py run_queue).

The queue (CLI ``wp-audit queue run --preset NAME`` and the GUI Run!
button) passes one preset to every target's audit subprocess. No
preset -> the audit default (full behaviour: 50,000 tactics,
default vectors). An unknown preset fails before any target runs.

Unit tests only: subprocess.run is mocked, so no audit ever runs.
Fixtures live in temp dirs.

Run:  python3 -m unittest tests.test_queue -v   (from repo root)
"""

import os
import shutil
import tempfile
import unittest
from unittest import mock

from wpaudit import queue as queue_mod


class RunQueuePresetTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-queue-preset-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, **kwargs):
        calls = []

        class Proc:
            returncode = 1

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            return Proc()

        with mock.patch.object(queue_mod, "subprocess") as mock_sub:
            mock_sub.run.side_effect = fake_run
            results = queue_mod.run_queue(
                ["fake-one"], audits_dir=self.tmp, quiet=True, **kwargs)
        return calls, results

    def test_preset_reaches_every_target(self):
        """--preset deep is passed to the target's audit subprocess."""
        calls, _results = self._run(preset="deep")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][2], "fake-one")
        self.assertIn("--preset", calls[0])
        self.assertIn("deep", calls[0])

    def test_no_preset_means_no_flag(self):
        """No preset -> the audit runs with its own default (full)."""
        calls, _results = self._run()
        self.assertNotIn("--preset", calls[0])

    def test_unknown_preset_fails_before_running(self):
        """An unknown preset raises before any target (or state) runs."""
        with self.assertRaises(ValueError):
            self._run(preset="nope")
        self.assertFalse(
            os.path.exists(os.path.join(self.tmp, "queue-state.json")))


if __name__ == "__main__":
    unittest.main()
