"""Unit tests for watch mode (v1.2, workstream C).

SAFE tests only: mocked fetchers (no network, no lab) and temp
watchlist files. Nothing here sends a request, downloads anything,
or notifies for real (Telegram / system notification are monkeypatched).

Run:  python3 -m unittest tests.test_watch -v   (from repo root)
"""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import i18n as i18n_mod
from wpaudit import watch as watch_mod

TODAY = date(2026, 12, 6)
YESTERDAY = date(2026, 12, 5)

WATCH_KEYS = [
    "watch_not_in_watchlist", "watch_message_header",
    "watch_message_new_version", "watch_message_new_disclosures",
    "watch_disclosure_line", "watch_message_more_disclosures",
    "watch_message_footer", "watch_check_error",
    "watch_check_new_version", "watch_check_new_disclosures",
    "watch_check_no_change", "watch_check_empty",
    "watch_check_summary", "watch_notify_sent_telegram",
    "watch_notify_sent_termux", "watch_notify_not_sent",
]


def _watchlist(path, targets):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"targets": targets}, handle)


def _target(slug, kind="plugin", version=None, checked=None):
    return {"slug": slug, "kind": kind, "added": "2026-12-01",
            "last_seen_version": version, "last_checked": checked}


def _fetchers(meta_version="1.2.3", ps_entries=None, cve_entries=None,
              meta_error=None, ps_error=None, cve_error=None):
    """Mocked fetchers returning canned public data (no network)."""
    def meta(slug, kind):
        if meta_error:
            return {"kind": kind, "slug": slug, "error": meta_error}
        return {"kind": kind, "slug": slug, "version": meta_version}

    def patchstack(slug, kind):
        if ps_error:
            return {"slug": slug, "kind": kind, "error": ps_error,
                    "entries": []}
        return {"slug": slug, "kind": kind, "entries": ps_entries or []}

    def cve(slug, kind):
        if cve_error:
            return [{"error": cve_error}]
        return list(cve_entries or [])

    return {"meta": meta, "patchstack": patchstack, "cve": cve}


class TestParseDate(unittest.TestCase):
    def test_iso_and_datetime(self):
        self.assertEqual(watch_mod._parse_date("2026-12-06", TODAY),
                         date(2026, 12, 6))
        self.assertEqual(
            watch_mod._parse_date("2026-12-05T10:00:00Z", TODAY),
            date(2026, 12, 5))

    def test_patchstack_dmy(self):
        self.assertEqual(watch_mod._parse_date("06/12/2026", TODAY),
                         date(2026, 12, 6))
        self.assertEqual(watch_mod._parse_date("1/11/2026", TODAY),
                         date(2026, 11, 1))

    def test_relative_dates(self):
        self.assertEqual(watch_mod._parse_date("1 day ago", TODAY),
                         date(2026, 12, 5))
        self.assertEqual(watch_mod._parse_date("3 days ago", TODAY),
                         date(2026, 12, 3))
        self.assertEqual(watch_mod._parse_date("2 weeks ago", TODAY),
                         date(2026, 11, 22))
        self.assertEqual(watch_mod._parse_date("yesterday", TODAY),
                         date(2026, 12, 5))
        self.assertEqual(watch_mod._parse_date("just now", TODAY), TODAY)
        self.assertEqual(watch_mod._parse_date("5 hours ago", TODAY),
                         TODAY)

    def test_unparseable_is_none(self):
        self.assertIsNone(watch_mod._parse_date("", TODAY))
        self.assertIsNone(watch_mod._parse_date(None, TODAY))
        self.assertIsNone(watch_mod._parse_date("not a date", TODAY))


class TestWatchCheck(unittest.TestCase):
    def _run(self, targets, fetchers, slug="demo-plugin"):
        tmp = tempfile.mkdtemp(prefix="wp-audit-watch-test-")
        path = os.path.join(tmp, "watchlist.json")
        _watchlist(path, targets)
        result = watch_mod.watch(slug, watchlist_path=path,
                                 fetchers=fetchers, today=TODAY)
        with open(path, encoding="utf-8") as handle:
            saved = json.load(handle)
        return result, saved["targets"]

    def test_first_check_establishes_baseline(self):
        result, saved = self._run(
            [_target("demo-plugin")],
            _fetchers(ps_entries=[
                {"title": "Old XSS", "date": "01/12/2026",
                 "url": "https://patchstack.com/x/1",
                 "cve_id": "CVE-2026-11111"}],
                cve_entries=[
                    {"id": "CVE-2026-22222",
                     "published": "2026-12-01T00:00:00Z",
                     "description": "Old CVE", "source": "nvd"}]))
        self.assertFalse(result["new_version"])
        self.assertEqual(result["new_disclosures"], [])
        self.assertIsNone(result["error"])
        self.assertEqual(saved[0]["last_seen_version"], "1.2.3")
        self.assertEqual(saved[0]["last_checked"], "2026-12-06")

    def test_no_change(self):
        result, saved = self._run(
            [_target("demo-plugin", version="1.2.3",
                     checked="2026-12-05")],
            _fetchers(ps_entries=[
                {"title": "Old XSS", "date": "01/12/2026",
                 "url": "https://patchstack.com/x/1",
                 "cve_id": None}]))
        self.assertFalse(result["new_version"])
        self.assertEqual(result["new_disclosures"], [])
        self.assertEqual(result["latest_version"], "1.2.3")
        self.assertEqual(saved[0]["last_checked"], "2026-12-06")

    def test_new_version(self):
        result, saved = self._run(
            [_target("demo-plugin", version="1.2.2",
                     checked="2026-12-05")],
            _fetchers(meta_version="1.2.3"))
        self.assertTrue(result["new_version"])
        self.assertEqual(result["previous_version"], "1.2.2")
        self.assertEqual(result["latest_version"], "1.2.3")
        self.assertEqual(saved[0]["last_seen_version"], "1.2.3")

    def test_new_patchstack_disclosure(self):
        result, _saved = self._run(
            [_target("demo-plugin", version="1.2.3",
                     checked="2026-12-05")],
            _fetchers(ps_entries=[
                {"title": "New XSS vulnerability < 1.2.3",
                 "date": "06/12/2026",
                 "url": "https://patchstack.com/x/2",
                 "cve_id": "CVE-2026-33333"},
                {"title": "Old XSS", "date": "01/12/2026",
                 "url": "https://patchstack.com/x/1",
                 "cve_id": "CVE-2026-11111"}]))
        self.assertEqual(len(result["new_disclosures"]), 1)
        entry = result["new_disclosures"][0]
        self.assertEqual(entry["source"], "patchstack")
        self.assertEqual(entry["id"], "CVE-2026-33333")
        self.assertEqual(entry["date"], date(2026, 12, 6))

    def test_new_cve_and_relative_patchstack_date(self):
        result, _saved = self._run(
            [_target("demo-plugin", version="1.2.3",
                     checked="2026-12-04")],
            _fetchers(
                ps_entries=[
                    {"title": "Fresh vuln", "date": "1 day ago",
                     "url": "https://patchstack.com/x/3",
                     "cve_id": None}],
                cve_entries=[
                    {"id": "CVE-2026-44444",
                     "published": "2026-12-05T08:00:00Z",
                     "description": "Fresh CVE", "source": "nvd"}]))
        ids = [e["id"] for e in result["new_disclosures"]]
        self.assertIn("CVE-2026-44444", ids)
        self.assertEqual(len(result["new_disclosures"]), 2)

    def test_same_cve_in_both_sources_deduped(self):
        result, _saved = self._run(
            [_target("demo-plugin", version="1.2.3",
                     checked="2026-12-01")],
            _fetchers(
                ps_entries=[
                    {"title": "Same vuln", "date": "05/12/2026",
                     "url": "https://patchstack.com/x/9",
                     "cve_id": "CVE-2026-55555"}],
                cve_entries=[
                    {"id": "CVE-2026-55555",
                     "published": "2026-12-05T00:00:00Z",
                     "description": "Same CVE", "source": "nvd"}]))
        self.assertEqual(len(result["new_disclosures"]), 1)

    def test_undated_disclosure_never_counts_as_new(self):
        result, _saved = self._run(
            [_target("demo-plugin", version="1.2.3",
                     checked="2026-12-05")],
            _fetchers(ps_entries=[
                {"title": "Undated vuln", "date": "",
                 "url": "https://patchstack.com/x/4",
                 "cve_id": None}]))
        self.assertEqual(result["new_disclosures"], [])

    def test_meta_error_leaves_watchlist_untouched(self):
        result, saved = self._run(
            [_target("demo-plugin", version="1.2.2",
                     checked="2026-12-05")],
            _fetchers(meta_error="wordpress.org down"))
        self.assertIsNotNone(result["error"])
        self.assertFalse(result["new_version"])
        self.assertEqual(saved[0]["last_seen_version"], "1.2.2")
        self.assertEqual(saved[0]["last_checked"], "2026-12-05")

    def test_patchstack_error_leaves_watchlist_untouched(self):
        result, saved = self._run(
            [_target("demo-plugin", version="1.2.3",
                     checked="2026-12-05")],
            _fetchers(ps_error="Patchstack scrape failed"))
        self.assertIsNotNone(result["error"])
        self.assertEqual(saved[0]["last_checked"], "2026-12-05")

    def test_cve_error_leaves_watchlist_untouched(self):
        result, saved = self._run(
            [_target("demo-plugin", version="1.2.3",
                     checked="2026-12-05")],
            _fetchers(cve_error="NVD rate limit (HTTP 429)"))
        self.assertIsNotNone(result["error"])
        self.assertIn("429", result["error"])
        self.assertEqual(saved[0]["last_checked"], "2026-12-05")

    def test_slug_not_in_watchlist_raises(self):
        tmp = tempfile.mkdtemp(prefix="wp-audit-watch-test-")
        path = os.path.join(tmp, "watchlist.json")
        _watchlist(path, [_target("other-plugin")])
        with self.assertRaises(ValueError):
            watch_mod.watch("demo-plugin", watchlist_path=path,
                            fetchers=_fetchers(), today=TODAY)

    def test_theme_uses_theme_fetcher(self):
        seen = {}

        def meta(slug, kind):
            seen["kind"] = kind
            return {"kind": kind, "slug": slug, "version": "2.0"}

        fetchers = _fetchers()
        fetchers["meta"] = meta
        tmp = tempfile.mkdtemp(prefix="wp-audit-watch-test-")
        path = os.path.join(tmp, "watchlist.json")
        _watchlist(path, [_target("demo-theme", kind="theme")])
        result = watch_mod.watch("demo-theme", watchlist_path=path,
                                 fetchers=fetchers, today=TODAY)
        self.assertEqual(seen["kind"], "theme")
        self.assertFalse(result["new_version"])  # first check: baseline


class TestCheckAll(unittest.TestCase):
    def test_empty_watchlist_file_loads_as_empty(self):
        tmp = tempfile.mkdtemp(prefix="wp-audit-watch-test-")
        path = os.path.join(tmp, "watchlist.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("")
        self.assertEqual(watch_mod.load_watchlist(path),
                         {"targets": []})

    def test_one_failure_does_not_stop_the_rest(self):
        tmp = tempfile.mkdtemp(prefix="wp-audit-watch-test-")
        path = os.path.join(tmp, "watchlist.json")
        _watchlist(path, [
            _target("good-plugin", version="1.0", checked="2026-12-05"),
            _target("bad-plugin", version="1.0", checked="2026-12-05"),
        ])

        def meta(slug, kind):
            if slug == "bad-plugin":
                return {"kind": kind, "slug": slug,
                        "error": "wordpress.org down"}
            return {"kind": kind, "slug": slug, "version": "1.1"}

        fetchers = _fetchers()
        fetchers["meta"] = meta
        results = watch_mod.check_all(watchlist_path=path,
                                      fetchers=fetchers, today=TODAY)
        self.assertEqual(len(results), 2)
        self.assertTrue(results[0]["new_version"])
        self.assertIsNotNone(results[1]["error"])
        self.assertFalse(results[1]["new_version"])


class TestNotify(unittest.TestCase):
    def test_no_change_sends_nothing(self):
        results = [{"slug": "demo-plugin", "new_version": False,
                    "new_disclosures": []}]
        self.assertIsNone(watch_mod.notify_watch_results(results))

    def test_telegram_first(self):
        import wpaudit.notify as notify_mod
        import wpaudit.telegram as telegram_mod
        sent = []
        real_send = telegram_mod.send_message
        real_notify = notify_mod.notify_finding
        telegram_mod.send_message = lambda text: sent.append(text) or True
        notify_mod.notify_finding = lambda t, b: False
        try:
            channel = watch_mod.notify_watch_results([{
                "slug": "demo-plugin", "new_version": True,
                "latest_version": "1.2.3", "previous_version": "1.2.2",
                "new_disclosures": []}])
        finally:
            telegram_mod.send_message = real_send
            notify_mod.notify_finding = real_notify
        self.assertEqual(channel, "telegram")
        self.assertIn("demo-plugin", sent[0])
        self.assertIn("1.2.3", sent[0])

    def test_termux_fallback_when_telegram_not_configured(self):
        import wpaudit.notify as notify_mod
        import wpaudit.telegram as telegram_mod
        real_send = telegram_mod.send_message
        real_notify = notify_mod.notify_finding
        telegram_mod.send_message = lambda text: False
        notify_mod.notify_finding = lambda t, b: True
        try:
            channel = watch_mod.notify_watch_results([{
                "slug": "demo-plugin", "new_version": False,
                "new_disclosures": [{
                    "source": "patchstack", "id": "CVE-2026-33333",
                    "title": "New XSS", "date": date(2026, 12, 6),
                    "url": "https://patchstack.com/x/2"}]}])
        finally:
            telegram_mod.send_message = real_send
            notify_mod.notify_finding = real_notify
        self.assertEqual(channel, "termux")

    def test_none_when_no_channel_delivers(self):
        import wpaudit.notify as notify_mod
        import wpaudit.telegram as telegram_mod
        real_send = telegram_mod.send_message
        real_notify = notify_mod.notify_finding
        telegram_mod.send_message = lambda text: False
        notify_mod.notify_finding = lambda t, b: False
        try:
            channel = watch_mod.notify_watch_results([{
                "slug": "demo-plugin", "new_version": True,
                "latest_version": "2.0", "previous_version": "1.0",
                "new_disclosures": []}])
        finally:
            telegram_mod.send_message = real_send
            notify_mod.notify_finding = real_notify
        self.assertIsNone(channel)


class TestCmdWatch(unittest.TestCase):
    def _cmd(self, argv, path):
        import argparse
        parser = argparse.Namespace(
            watch_action=None, slug=None, watchlist=path)
        action = argv[0] if argv else "list"
        parser.watch_action = action
        parser.slug = argv[1] if len(argv) > 1 else None
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = watch_mod.cmd_watch(parser)
        return code, buf.getvalue()

    def test_add_list_remove(self):
        tmp = tempfile.mkdtemp(prefix="wp-audit-watch-test-")
        path = os.path.join(tmp, "watchlist.json")
        code, out = self._cmd(["add", "demo-plugin"], path)
        self.assertEqual(code, 0)
        self.assertIn("demo-plugin", out)
        code, out = self._cmd(["list"], path)
        self.assertEqual(code, 0)
        self.assertIn("demo-plugin", out)
        code, out = self._cmd(["remove", "demo-plugin"], path)
        self.assertEqual(code, 0)
        code, out = self._cmd(["remove", "demo-plugin"], path)
        self.assertEqual(code, 1)

    def test_check_single_slug_new_version(self):
        tmp = tempfile.mkdtemp(prefix="wp-audit-watch-test-")
        path = os.path.join(tmp, "watchlist.json")
        _watchlist(path, [_target("demo-plugin", version="1.2.2",
                                  checked="2026-12-05")])
        real_default = watch_mod._default_fetchers
        watch_mod._default_fetchers = lambda: _fetchers(
            meta_version="1.2.3")
        import wpaudit.telegram as telegram_mod
        real_send = telegram_mod.send_message
        telegram_mod.send_message = lambda text: False
        import wpaudit.notify as notify_mod
        real_notify = notify_mod.notify_finding
        notify_mod.notify_finding = lambda t, b: False
        try:
            code, out = self._cmd(["check", "demo-plugin"], path)
        finally:
            watch_mod._default_fetchers = real_default
            telegram_mod.send_message = real_send
            notify_mod.notify_finding = real_notify
        self.assertEqual(code, 0)
        self.assertIn("new version", out)
        self.assertIn("1.2.3", out)

    def test_check_unknown_slug_returns_1(self):
        tmp = tempfile.mkdtemp(prefix="wp-audit-watch-test-")
        path = os.path.join(tmp, "watchlist.json")
        _watchlist(path, [_target("other-plugin")])
        code, out = self._cmd(["check", "demo-plugin"], path)
        self.assertEqual(code, 1)
        self.assertIn("not in the watchlist", out)

    def test_check_all_empty_returns_0(self):
        tmp = tempfile.mkdtemp(prefix="wp-audit-watch-test-")
        path = os.path.join(tmp, "watchlist.json")
        _watchlist(path, [])
        code, out = self._cmd(["check"], path)
        self.assertEqual(code, 0)
        self.assertIn("empty", out)

    def test_check_all_with_failure_returns_1(self):
        tmp = tempfile.mkdtemp(prefix="wp-audit-watch-test-")
        path = os.path.join(tmp, "watchlist.json")
        _watchlist(path, [_target("demo-plugin", version="1.2.3",
                                  checked="2026-12-05")])
        real_default = watch_mod._default_fetchers
        watch_mod._default_fetchers = lambda: _fetchers(
            meta_error="wordpress.org down")
        try:
            code, out = self._cmd(["check"], path)
        finally:
            watch_mod._default_fetchers = real_default
        self.assertEqual(code, 1)
        self.assertIn("failed", out)


class TestWatchI18nKeys(unittest.TestCase):
    def test_all_watch_keys_exist_with_en_and_id(self):
        for key in WATCH_KEYS:
            self.assertIn(key, i18n_mod.STRINGS, key)
            self.assertTrue(i18n_mod.STRINGS[key]["en"])
            self.assertTrue(i18n_mod.STRINGS[key]["id"])


if __name__ == "__main__":
    unittest.main()
