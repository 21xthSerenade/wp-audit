"""Unit tests for the golden clean fixture (data/golden-clean/).

The golden clean plugin is the safe counterpart of the golden target:
the same kinds of features, written safely (escaped output, prepared
queries, capability checks, nonces, validated file handling). It
measures the static engine's false-positive rate on genuinely safe
code. Every feature is listed in data/golden-clean/manifest.json,
together with the findings the engine is EXPECTED to report on safe
code — the measured false positives.

The engine's variable-sink patterns match any variable fed to a sink,
so they cannot see upstream validation (allowlist, realpath +
directory prefix, host allowlist). Those findings are real false
positives, verified safe by reading the code, and documented in the
manifest — not hidden. If the engine ever stops flagging one (or
starts flagging a new one), update the manifest: the test asserts the
engine output matches the manifest exactly, so any drift fails here
instead of silently changing the measured rate.

These tests run the static audit on the fixture directory (pure file
reading, no network, no lab, no execution of the plugin code).

Run:  python3 -m unittest tests.test_golden_clean -v   (from repo root)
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
    "data", "golden-clean")

MANIFEST_PATH = os.path.join(FIXTURE_DIR, "manifest.json")


def load_manifest():
    with open(MANIFEST_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


class TestGoldenClean(unittest.TestCase):
    def setUp(self):
        self.manifest = load_manifest()
        self.features = self.manifest["features"]
        self.expected_fps = {
            (f["kind"], f["file"], f["line"])
            for f in self.manifest["expected_false_positives"]
        }
        self.result = static_mod.analyze(FIXTURE_DIR)
        self.found = {
            (f["kind"], f["file"], f["line"])
            for f in self.result["findings"]
        }

    def test_fixture_layout(self):
        """The fixture is 25 PHP files: main plugin + 22 feature
        files + 2 template files."""
        self.assertEqual(self.result["files"], 25)
        self.assertEqual(self.result["counts"]["entry_points"], 25)

    def test_manifest_counts(self):
        """22 safe features; 4 measured false positives."""
        self.assertEqual(len(self.features), 22)
        self.assertEqual(len(self.manifest["expected_false_positives"]), 4)

    def test_findings_are_exactly_the_documented_false_positives(self):
        """The engine reports exactly the documented false positives —
        no more (a new false positive would mean the engine got noisier
        or the fixture regressed) and no fewer (a fixed pattern must be
        recorded in the manifest, not silently dropped)."""
        self.assertEqual(self.found, self.expected_fps)
        self.assertEqual(self.result["counts"]["findings"], 4)

    def test_no_prepared_query_false_positive(self):
        """The canonical safe SQL idiom must not be flagged: the
        sink-sql-var pattern excludes a $wpdb->prepare() call passed
        directly as the query argument."""
        for finding in self.result["findings"]:
            self.assertNotEqual(finding["kind"], "sink-sql",
                                "prepared query flagged as SQLi: %s:%d"
                                % (finding["file"], finding["line"]))

    def test_no_gate_findings(self):
        """No handler in the clean fixture may lack a capability check
        or a request-token check — every gated handler must be gated."""
        for finding in self.result["findings"]:
            self.assertNotIn(finding["kind"],
                             ("missing-cap-check", "missing-nonce",
                              "rest-no-perm"),
                             "clean fixture has a gate finding: %s at "
                             "%s:%d" % (finding["kind"], finding["file"],
                                        finding["line"]))

    def test_manifest_complete(self):
        """Every safe feature is documented, and every manifest entry
        points at a real feature.

        Scans the fixture for CLEAN C<n> markers and compares the ID
        set against the manifest, then checks every manifest file:line
        exists and sits below its marker comment.
        """
        marker_re = re.compile(r"CLEAN (C\d+)")
        markers = {}  # feature id -> (relative file, line)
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
        manifest_ids = {f["id"] for f in self.features}
        self.assertEqual(set(markers), manifest_ids,
                         "marker IDs in fixture files != manifest IDs: "
                         "undocumented=%s unlisted=%s"
                         % (sorted(set(markers) - manifest_ids),
                            sorted(manifest_ids - set(markers))))
        for feature in self.features:
            rel, marker_line = markers[feature["id"]]
            self.assertEqual(
                rel, feature["file"],
                "feature %s lives in %s but the manifest says %s"
                % (feature["id"], rel, feature["file"]))
            self.assertGreater(
                feature["line"], marker_line,
                "feature %s: manifest line %d is not below its marker "
                "comment (line %d)" % (feature["id"], feature["line"],
                                       marker_line))
            path = os.path.join(FIXTURE_DIR, feature["file"])
            with open(path, "r", encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            self.assertLess(
                feature["line"], len(lines) + 1,
                "feature %s: manifest line %d is past the end of %s "
                "(%d lines)" % (feature["id"], feature["line"],
                                feature["file"], len(lines)))

    def test_false_positive_rate(self):
        """Print the false-positive rate and assert it matches the
        manifest measurement."""
        measurement = self.manifest["measurement"]
        report = (
            "\ngolden-clean false-positive rate:\n"
            "  findings: %d (before the prepare() pattern fix: %d)\n"
            "  safe features: %d\n"
            "  rate: %d findings across %d safe features"
            % (len(self.found),
               measurement["findings_before_prepare_fix"],
               len(self.features), len(self.found), len(self.features)))
        print(report)
        self.assertEqual(len(self.found),
                         measurement["findings_after_prepare_fix"])
        self.assertEqual(len(self.features),
                         measurement["features"])


if __name__ == "__main__":
    unittest.main()
