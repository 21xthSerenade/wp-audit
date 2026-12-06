"""Unit tests for the golden target fixture (data/golden-target/).

The golden target is a deliberately vulnerable plugin shipped with the
tool so detection can be proven end-to-end. Every planted bug is
listed in data/golden-target/manifest.json with its class, location,
expected detection level, and the finding(s) the static engine must
raise for it. These tests run the static audit on the fixture
directory (pure file reading, no network, no lab, no execution of the
plugin code) and verify the engine against the manifest.

Detection levels (see the manifest for definitions):
- static / static+dynamic: the engine MUST raise the listed finding(s).
- dynamic / manual: the engine raises NO finding; the bug is proven
  with a lab probe or a manual step instead. The test asserts the
  engine does not claim these, so the catch rate stays honest.

Run:  python3 -m unittest tests.test_golden_target -v   (from repo root)
"""

import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import static as static_mod

FIXTURE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "golden-target")

MANIFEST_PATH = os.path.join(FIXTURE_DIR, "manifest.json")

# Detection levels for which the engine must raise findings.
STATIC_LEVELS = ("static", "static+dynamic")


def load_manifest():
    with open(MANIFEST_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


def catch_rate_report(manifest, result):
    """Caught vs planted, split by static vs dynamic/manual.

    Returns a dict with the counts and a printable multi-line report.
    A bug counts as statically caught when every finding the manifest
    lists for it is present in the engine output.
    """
    found = {
        (f["kind"], f["file"], f["line"]) for f in result["findings"]
    }
    bugs = manifest["bugs"]
    static_bugs = [b for b in bugs
                   if b["expected_detection"] in STATIC_LEVELS]
    other_bugs = [b for b in bugs
                  if b["expected_detection"] not in STATIC_LEVELS]
    caught_static = [
        b for b in static_bugs
        if all((f["kind"], f["file"], f["line"]) in found
               for f in b["findings"])
    ]
    lines = [
        "golden-target catch rate:",
        "  static:   %d/%d bugs caught (%d findings)"
        % (len(caught_static), len(static_bugs),
           sum(len(b["findings"]) for b in caught_static)),
        "  dynamic/manual: %d bugs (no static finding expected)"
        % len(other_bugs),
        "  overall:  %d/%d planted bugs caught statically"
        % (len(caught_static), len(bugs)),
    ]
    return {
        "static_caught": len(caught_static),
        "static_planted": len(static_bugs),
        "dynamic_manual": len(other_bugs),
        "planted": len(bugs),
        "report": "\n".join(lines),
    }


class TestGoldenTarget(unittest.TestCase):
    def setUp(self):
        self.manifest = load_manifest()
        self.bugs = self.manifest["bugs"]
        self.result = static_mod.analyze(FIXTURE_DIR)
        self.found = {
            (f["kind"], f["file"], f["line"])
            for f in self.result["findings"]
        }
        self.expected_findings = {
            (f["kind"], f["file"], f["line"])
            for b in self.bugs
            if b["expected_detection"] in STATIC_LEVELS
            for f in b["findings"]
        }

    def test_fixture_layout(self):
        """The fixture is 29 PHP files: main plugin + 28 bug files."""
        self.assertEqual(self.result["files"], 29)
        self.assertEqual(self.result["counts"]["entry_points"], 29)
        self.assertEqual(self.result["counts"]["findings"], 28)

    def test_manifest_counts(self):
        """28 planted bugs: 22 static, 6 dynamic/manual."""
        static_bugs = [b for b in self.bugs
                       if b["expected_detection"] in STATIC_LEVELS]
        other_bugs = [b for b in self.bugs
                      if b["expected_detection"] not in STATIC_LEVELS]
        self.assertEqual(len(self.bugs), 28)
        self.assertEqual(len(static_bugs), 22)
        self.assertEqual(len(other_bugs), 6)

    def test_every_statically_detectable_bug_found(self):
        """Each statically-detectable planted bug is found by class + file + line."""
        for bug in self.bugs:
            if bug["expected_detection"] not in STATIC_LEVELS:
                continue
            for finding in bug["findings"]:
                self.assertIn(
                    (finding["kind"], finding["file"], finding["line"]),
                    self.found,
                    "planted bug NOT detected: %s (%s) expected %s "
                    "at %s:%d" % (bug["id"], bug["class"],
                                  finding["kind"], finding["file"],
                                  finding["line"]))

    def test_no_extra_findings(self):
        """No finding outside the manifest (nothing over-flagged)."""
        self.assertEqual(self.found, self.expected_findings)

    def test_dynamic_manual_bugs_have_no_static_finding(self):
        """Bugs marked dynamic/manual must NOT be claimed statically.

        If the engine ever starts flagging one, update its manifest
        entry (and its expected_detection) — never silently count a
        dynamic bug as statically caught.
        """
        for bug in self.bugs:
            if bug["expected_detection"] in STATIC_LEVELS:
                continue
            self.assertEqual(
                bug["findings"], [],
                "bug %s is marked %s but lists findings"
                % (bug["id"], bug["expected_detection"]))
            for finding in self.result["findings"]:
                self.assertNotEqual(
                    finding["file"], bug["file"],
                    "bug %s (%s) unexpectedly flagged statically: %s"
                    % (bug["id"], bug["expected_detection"], finding))

    def test_recorded_sinks_present(self):
        """Where the manifest says a sink is recorded (not a finding),
        the engine's sinks list must actually contain it."""
        sinks = {
            (s["kind"], s["pattern"], s["file"], s["line"])
            for s in self.result["sinks"]
        }
        for bug in self.bugs:
            recorded = bug.get("sink_recorded")
            if not recorded:
                continue
            self.assertIn(
                (recorded["kind"], recorded["pattern"],
                 recorded["file"], recorded["line"]),
                sinks,
                "manifest says sink %s is recorded for bug %s, "
                "but the engine did not record it"
                % (recorded["pattern"], bug["id"]))

    def test_manifest_complete(self):
        """Every planted bug is documented, and every manifest entry
        points at a real planted bug.

        Scans the fixture for FIXTURE BUG G<n> markers and compares
        the ID set against the manifest, then checks every manifest
        file:line exists and the marker comment names the same ID.
        """
        marker_re = re.compile(r"FIXTURE BUG (G\d+)")
        markers = {}  # bug id -> (relative file, line)
        for dirpath, _dirnames, filenames in os.walk(FIXTURE_DIR):
            for name in filenames:
                if not name.endswith(".php"):
                    continue
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, FIXTURE_DIR)
                with open(path, "r", encoding="utf-8") as fh:
                    for i, line in enumerate(fh, start=1):
                        match = marker_re.search(line)
                        if match:
                            markers[match.group(1)] = (rel, i)
        manifest_ids = {b["id"] for b in self.bugs}
        self.assertEqual(set(markers), manifest_ids,
                         "marker IDs in fixture files != manifest IDs: "
                         "undocumented=%s unplanted=%s"
                         % (sorted(set(markers) - manifest_ids),
                            sorted(manifest_ids - set(markers))))
        for bug in self.bugs:
            rel, marker_line = markers[bug["id"]]
            self.assertEqual(
                rel, bug["file"],
                "bug %s lives in %s but the manifest says %s"
                % (bug["id"], rel, bug["file"]))
            self.assertGreater(
                bug["line"], marker_line,
                "bug %s: manifest line %d is not below its marker "
                "comment (line %d)" % (bug["id"], bug["line"],
                                       marker_line))
            path = os.path.join(FIXTURE_DIR, bug["file"])
            with open(path, "r", encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            self.assertLess(
                bug["line"], len(lines) + 1,
                "bug %s: manifest line %d is past the end of %s "
                "(%d lines)" % (bug["id"], bug["line"], bug["file"],
                                len(lines)))

    def test_findings_are_candidates(self):
        """Static findings are candidates, not proof — status must say so."""
        for finding in self.result["findings"]:
            self.assertEqual(finding["status"], "candidate")

    def test_catch_rate(self):
        """Report the catch rate and assert every statically-detectable
        planted bug is caught."""
        report = catch_rate_report(self.manifest, self.result)
        print("\n" + report["report"])
        self.assertEqual(report["static_caught"], report["static_planted"],
                         "static catch rate is not 100%%")
        self.assertEqual(report["planted"], 28)


if __name__ == "__main__":
    unittest.main()
