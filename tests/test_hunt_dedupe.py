"""Tests for hunt dedupe (wpaudit/hunt.py): shortlists never repeat a
target already audited at the latest released version.

Pure-function tests with dummy data only: hand-made audit history,
mocked version fetch, stub fetch/query functions. No network, no lab.
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from wpaudit import hunt as hunt_mod
from wpaudit import settings as settings_mod


def _pick(slug, version="1.0", kind="plugin", source="primary"):
    """A select_shortlist-style pick with a minimal state record."""
    return {"slug": slug,
            "record": {"kind": kind, "category": "high",
                       "status": "candidate", "name": slug,
                       "version": version, "installs": 100000,
                       "patched": 0, "total_bugs": 0, "cve_count": 0,
                       "max_cve_cvss": None, "last_disclosure": None,
                       "vdp": "not confirmed",
                       "classification": "cold", "pool": "primary",
                       "filter_reason": None, "below_min_installs": False},
            "source": source}


def _history_entry(version, date="2026-12-01", decision="NO-FINDING"):
    return {"version": version, "date": date, "decision": decision}


class TestVersionKey(unittest.TestCase):
    def test_numeric_segments_compare_numerically(self):
        self.assertGreater(hunt_mod._version_key("1.10.0"),
                           hunt_mod._version_key("1.9.0"))
        self.assertGreater(hunt_mod._version_key("2.0"),
                           hunt_mod._version_key("1.99.99"))

    def test_equal_versions(self):
        self.assertEqual(hunt_mod._version_key("1.2.3"),
                         hunt_mod._version_key("1.2.3"))

    def test_unknown_versions(self):
        self.assertIsNone(hunt_mod._version_key(None))
        self.assertIsNone(hunt_mod._version_key("?"))
        self.assertIsNone(hunt_mod._version_key(""))
        self.assertIsNone(hunt_mod._version_key("   "))

    def test_prerelease_sorts_below_release(self):
        self.assertLess(hunt_mod._version_key("1.2.3-beta1"),
                        hunt_mod._version_key("1.2.3"))


class TestReadAuditHistory(unittest.TestCase):
    def _write_audit(self, audits_dir, dirname, slug, version,
                     date, decision="NO-FINDING"):
        path = os.path.join(audits_dir, dirname)
        os.makedirs(path)
        with open(os.path.join(path, "audit.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"plugin": {"slug": slug, "version": version},
                       "verdict": {"decision": decision},
                       "generated_at": date + "T10:00:00"}, fh)

    def test_latest_audit_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write_audit(tmp, "slug-a-1.0", "slug-a", "1.0",
                              "2026-11-01")
            self._write_audit(tmp, "slug-a-1.1", "slug-a", "1.1",
                              "2026-12-01")
            self._write_audit(tmp, "slug-b-2.0", "slug-b", "2.0",
                              "2026-12-02")
            history = hunt_mod.read_audit_history(tmp)
            self.assertEqual(history["slug-a"]["version"], "1.1")
            self.assertEqual(history["slug-a"]["date"], "2026-12-01")
            self.assertEqual(history["slug-b"]["version"], "2.0")

    def test_results_folders_skipped_and_missing_dir_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "results-slug-a"))
            with open(os.path.join(tmp, "results-slug-a", "audit.json"),
                      "w", encoding="utf-8") as fh:
                json.dump({"plugin": {"slug": "slug-a",
                                      "version": "9.9"}}, fh)
            history = hunt_mod.read_audit_history(tmp)
            self.assertEqual(history, {})
            self.assertEqual(
                hunt_mod.read_audit_history(os.path.join(tmp, "nope")),
                {})


class TestApplyHuntDedupe(unittest.TestCase):
    def test_audited_same_version_skipped(self):
        history = {"slug-a": _history_entry("1.0")}
        fetch_calls = []

        def fetch(slug, kind="plugin"):
            fetch_calls.append(slug)
            return "1.0"

        kept, skipped = hunt_mod.apply_hunt_dedupe(
            [_pick("slug-a")], history, version_fetch_fn=fetch)
        self.assertEqual(kept, [])
        self.assertEqual(len(skipped), 1)
        self.assertEqual(skipped[0]["slug"], "slug-a")
        self.assertIn("already audited at version 1.0", skipped[0]["reason"])
        self.assertIn("2026-12-01", skipped[0]["reason"])
        self.assertEqual(skipped[0]["latest_version"], "1.0")

    def test_audited_newer_version_included_as_reaudit(self):
        history = {"slug-b": _history_entry("1.0")}
        pick = _pick("slug-b", version="1.0")
        kept, skipped = hunt_mod.apply_hunt_dedupe(
            [pick], history,
            version_fetch_fn=lambda s, k="plugin": "2.0")
        self.assertEqual(skipped, [])
        self.assertEqual(len(kept), 1)
        self.assertTrue(kept[0]["dedupe_note"].startswith("re-audit"))
        self.assertIn("2.0", kept[0]["dedupe_note"])
        self.assertIn("1.0", kept[0]["dedupe_note"])
        # The stale record version is refreshed to the latest release.
        self.assertEqual(kept[0]["record"]["version"], "2.0")

    def test_never_audited_included_without_fetch(self):
        history = {"slug-a": _history_entry("1.0")}
        fetch_calls = []

        def fetch(slug, kind="plugin"):
            fetch_calls.append(slug)
            return "9.9"

        kept, skipped = hunt_mod.apply_hunt_dedupe(
            [_pick("slug-c")], history, version_fetch_fn=fetch)
        self.assertEqual(len(kept), 1)
        self.assertEqual(skipped, [])
        self.assertNotIn("dedupe_note", kept[0])
        # No version fetch is spent on a slug with no audit history.
        self.assertEqual(fetch_calls, [])

    def test_re_audit_flag_includes_audited_slugs(self):
        history = {"slug-a": _history_entry("1.0")}
        fetch_calls = []

        def fetch(slug, kind="plugin"):
            fetch_calls.append(slug)
            return "1.0"

        kept, skipped = hunt_mod.apply_hunt_dedupe(
            [_pick("slug-a")], history, version_fetch_fn=fetch,
            re_audit=True)
        self.assertEqual(len(kept), 1)
        self.assertEqual(skipped, [])
        self.assertIn("--re-audit", kept[0]["dedupe_note"])
        # Forced re-audit does not even need the version fetch.
        self.assertEqual(fetch_calls, [])

    def test_version_fetch_failure_includes_with_note(self):
        history = {"slug-a": _history_entry("1.0")}

        def fetch_none(slug, kind="plugin"):
            return None

        def fetch_raises(slug, kind="plugin"):
            raise RuntimeError("network down")

        for fetch in (fetch_none, fetch_raises):
            kept, skipped = hunt_mod.apply_hunt_dedupe(
                [_pick("slug-a")], history, version_fetch_fn=fetch)
            self.assertEqual(len(kept), 1, fetch)
            self.assertEqual(skipped, [], fetch)
            self.assertIn("latest version unknown",
                          kept[0]["dedupe_note"], fetch)
            self.assertTrue(kept[0]["dedupe_unknown_version"], fetch)

    def test_audited_version_unknown_included(self):
        history = {"slug-a": _history_entry("?")}
        kept, skipped = hunt_mod.apply_hunt_dedupe(
            [_pick("slug-a")], history,
            version_fetch_fn=lambda s, k="plugin": "1.0")
        self.assertEqual(len(kept), 1)
        self.assertEqual(skipped, [])
        self.assertIn("audited version unknown", kept[0]["dedupe_note"])

    def test_audited_version_newer_than_latest_skipped(self):
        # Odd but possible (rollback): nothing new to audit.
        history = {"slug-a": _history_entry("2.0")}
        kept, skipped = hunt_mod.apply_hunt_dedupe(
            [_pick("slug-a", version="2.0")], history,
            version_fetch_fn=lambda s, k="plugin": "1.5")
        self.assertEqual(kept, [])
        self.assertEqual(len(skipped), 1)
        self.assertIn("newer than the latest release",
                      skipped[0]["reason"])


class TestSelectShortlistExclude(unittest.TestCase):
    def test_excluded_slugs_never_picked(self):
        state = {"version": 1, "updated": "2026-12-06", "slugs": {},
                 "shortlists": []}
        for slug in ("slug-a", "slug-b"):
            state["slugs"][slug] = {
                "kind": "plugin", "category": "high",
                "status": "candidate", "pool": "primary",
                "patched": 0, "installs": 100000,
                "max_cve_cvss": None}
        picks, _flags = hunt_mod.select_shortlist(
            "high", 2, state, focus=settings_mod.default_focus(),
            exclude={"slug-a"})
        self.assertEqual([p["slug"] for p in picks], ["slug-b"])


class TestBuildCategoryShortlistDedupe(unittest.TestCase):
    def _fetch_fn(self, versions):
        def fetch(slug, kind="plugin"):
            return {"meta": {"slug": slug, "name": slug,
                             "version": versions[slug],
                             "active_installs": 100000,
                             "last_updated": "2025-01-01",
                             "changelog": ""},
                    "patchstack": {"patched": 0, "present": 0,
                                   "vdp_status": "not confirmed"},
                    "cves": []}
        return fetch

    def _query_fn(self, slugs):
        def query(kind, page, per_page):
            if page > 1:
                return []
            return [{"slug": s, "active_installs": 100000}
                    for s in slugs]
        return query

    def test_skipped_backfilled_and_reaudit_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            audits_dir = os.path.join(tmp, "audits")
            hunt_dir = os.path.join(tmp, "hunt")
            for slug, version in (("slug-a", "1.0"), ("slug-b", "1.0")):
                path = os.path.join(audits_dir, "%s-%s" % (slug, version))
                os.makedirs(path)
                with open(os.path.join(path, "audit.json"), "w",
                          encoding="utf-8") as fh:
                    json.dump({"plugin": {"slug": slug,
                                          "version": version},
                               "verdict": {"decision": "NO-FINDING"},
                               "generated_at": "2026-12-01T10:00:00"}, fh)
            versions = {"slug-a": "1.0", "slug-b": "2.0", "slug-c": "1.5"}
            result = hunt_mod.build_category_shortlist(
                "high", 2, kind="plugin", hunt_dir=hunt_dir,
                fetch_fn=self._fetch_fn(versions),
                query_fn=self._query_fn(["slug-a", "slug-b", "slug-c"]),
                audits_dir=audits_dir,
                version_fetch_fn=lambda s, k="plugin": versions[s],
                focus=settings_mod.default_focus())
            # slug-a audited at 1.0, latest 1.0 -> skipped; slug-b is a
            # re-audit (new 2.0), slug-c never audited -> both kept.
            self.assertEqual([p["slug"] for p in result["picks"]],
                             ["slug-b", "slug-c"])
            self.assertEqual([s["slug"] for s in result["skipped"]],
                             ["slug-a"])
            self.assertEqual(result["flags"]["dedupe_skipped"], 1)
            self.assertEqual(result["flags"]["dedupe_reaudit"], 1)
            self.assertEqual(result["count"], 2)
            with open(result["file"], encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("Skipped by hunt dedupe", text)
            self.assertIn("slug-a", text)
            self.assertIn("re-audit: new version 2.0", text)

    def test_re_audit_flag_keeps_everything(self):
        with tempfile.TemporaryDirectory() as tmp:
            audits_dir = os.path.join(tmp, "audits")
            hunt_dir = os.path.join(tmp, "hunt")
            path = os.path.join(audits_dir, "slug-a-1.0")
            os.makedirs(path)
            with open(os.path.join(path, "audit.json"), "w",
                      encoding="utf-8") as fh:
                json.dump({"plugin": {"slug": "slug-a", "version": "1.0"},
                           "verdict": {"decision": "NO-FINDING"},
                           "generated_at": "2026-12-01T10:00:00"}, fh)
            versions = {"slug-a": "1.0"}
            result = hunt_mod.build_category_shortlist(
                "high", 1, kind="plugin", hunt_dir=hunt_dir,
                fetch_fn=self._fetch_fn(versions),
                query_fn=self._query_fn(["slug-a"]),
                audits_dir=audits_dir,
                version_fetch_fn=lambda s, k="plugin": versions[s],
                re_audit=True,
                focus=settings_mod.default_focus())
            self.assertEqual([p["slug"] for p in result["picks"]],
                             ["slug-a"])
            self.assertEqual(result["skipped"], [])
            self.assertEqual(result["flags"]["dedupe_skipped"], 0)


class TestBuildShortlistLegacyDedupe(unittest.TestCase):
    def test_legacy_seed_deduped(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "shortlist.md")

            def fetch(slug):
                return {"meta": {"slug": slug, "name": slug,
                                 "version": "1.0",
                                 "active_installs": 100000,
                                 "last_updated": "2025-01-01",
                                 "changelog": ""},
                        "patchstack": {"patched": 0, "present": 0,
                                       "vdp_status": "not confirmed"},
                        "cves": []}

            history = {"slug-a": _history_entry("1.0")}
            result = hunt_mod.build_shortlist(
                ["slug-a", "slug-b"], out_path, fetch_fn=fetch,
                history=history)
            self.assertEqual([r["slug"] for r in result["ranked"]],
                             ["slug-b"])
            self.assertEqual(len(result["skipped"]), 1)
            self.assertEqual(result["skipped"][0]["slug"], "slug-a")
            with open(out_path, encoding="utf-8") as fh:
                self.assertIn("Skipped by hunt dedupe", fh.read())


class TestShortlistProgress(unittest.TestCase):
    """Live progress during the gather phase (wpaudit/hunt.py).

    Regression for the 2026-12-07 phone report: building a critical
    shortlist took minutes with a single "stage: gather" line in the
    GUI log — the whole gather phase (up to 60 evaluations x 3 API
    calls) was silent, which reads as stuck. gather_candidates now
    logs one line per freshly evaluated candidate and one line per
    page scanned with no new evaluation.
    """

    def _fetch_fn(self, installs=100000):
        def fetch(slug, kind="plugin"):
            return {"meta": {"slug": slug, "name": slug, "version": "1.0",
                             "active_installs": installs,
                             "last_updated": "2025-01-01",
                             "changelog": ""},
                    "patchstack": {"patched": 0, "present": 0,
                                   "vdp_status": "not confirmed"},
                    "cves": []}
        return fetch

    def test_gather_logs_each_evaluation(self):
        lines = []

        def query(kind, page, per_page):
            if page > 1:
                return []
            return [{"slug": "slug-a", "active_installs": 600000},
                    {"slug": "slug-b", "active_installs": 700000}]

        evaluated, pages = hunt_mod.gather_candidates(
            "critical", "plugin", 2, fetch_fn=self._fetch_fn(600000),
            query_fn=query, log_fn=lines.append)
        self.assertEqual(len(evaluated), 2)
        self.assertTrue(any("slug-a" in line for line in lines))
        self.assertTrue(any("slug-b" in line for line in lines))

    def test_gather_logs_pages_without_new_evaluations(self):
        lines = []

        def query(kind, page, per_page):
            if page == 1:
                return [{"slug": "big-one", "active_installs": 5000000}]
            if page == 2:
                return [{"slug": "small-one", "active_installs": 5000}]
            return []

        evaluated, pages = hunt_mod.gather_candidates(
            "low", "plugin", 1, fetch_fn=self._fetch_fn(5000),
            query_fn=query, log_fn=lines.append)
        self.assertEqual(len(evaluated), 1)
        self.assertEqual(evaluated[0]["slug"], "small-one")
        self.assertTrue(any("page 1" in line for line in lines))

    def test_build_logs_gather_and_dedupe_stages(self):
        with tempfile.TemporaryDirectory() as tmp:
            lines = []

            def query(kind, page, per_page):
                if page > 1:
                    return []
                return [{"slug": "slug-a", "active_installs": 100000}]

            result = hunt_mod.build_category_shortlist(
                "high", 1, kind="plugin",
                hunt_dir=os.path.join(tmp, "hunt"),
                fetch_fn=self._fetch_fn(),
                query_fn=query,
                audits_dir=os.path.join(tmp, "audits"),
                version_fetch_fn=lambda s, k="plugin": "1.0",
                focus=settings_mod.default_focus(),
                log_fn=lines.append)
            self.assertEqual([p["slug"] for p in result["picks"]],
                             ["slug-a"])
            self.assertTrue(any("stage: gather" in line for line in lines))
            self.assertTrue(any("evaluating slug-a" in line
                                for line in lines))
            self.assertTrue(any("stage: dedupe" in line for line in lines))
            self.assertTrue(any("stage: select" in line for line in lines))


if __name__ == "__main__":
    unittest.main()
