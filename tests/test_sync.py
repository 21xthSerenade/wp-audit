"""Unit tests for file-based sync (v1.2, workstream D).

SAFE tests only: temp dirs with dummy state files, no network, no
probes, no lab. Covers export -> import round-trip, mtime rules
(older / newer / same), per-record JSON merge, conflict naming +
exit 1, path-traversal rejection, secret stripping, corrupt-bundle
failure, and the CLI entry points.

Run:  python3 -m unittest tests.test_sync -v   (from repo root)
"""

import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import sync as sync_mod

TOKEN = "SECRET-TOKEN-VALUE-12345"
CHAT_ID = "999888777"


def _write_json(path, data, mtime=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def _write_text(path, text, mtime=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def _read_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _state(slugs):
    return {"version": 1, "updated": "2026-12-01",
            "slugs": slugs, "shortlists": []}


def _slug_record(status="candidate", last="2026-12-01"):
    return {"kind": "plugin", "category": "high", "status": status,
            "version": "1.0.0", "installs": 200000,
            "last_evaluated": last, "first_seen": "2026-11-01",
            "shortlists": []}


def _make_device(root, token=True):
    """Build a dummy device tree; return (base_dir, config_path)."""
    base = os.path.join(root, "device")
    config_path = os.path.join(root, "config.yaml")
    _write_json(os.path.join(base, "hunt", "state.json"),
                _state({"alpha": _slug_record(),
                        "beta": _slug_record(last="2026-11-15")}),
                mtime=1000)
    _write_json(os.path.join(base, "hunt", "watchlist.json"),
                {"version": 1, "updated": "2026-12-01",
                 "entries": [{"slug": "alpha", "added": "2026-11-20",
                              "last_checked": "2026-12-01"}]},
                mtime=1000)
    _write_json(os.path.join(base, "hunt", "sessions.json"),
                [{"name": "round-6", "created": "2026-11-20",
                  "targets": ["alpha"], "status": "active",
                  "notes": [{"slug": "alpha", "ts": "2026-11-20T10:00",
                             "text": "first note"}]}],
                mtime=1000)
    _write_json(os.path.join(base, "audits", "credits.json"),
                [{"plugin": "zephyr", "version": "3.3.302",
                  "date": "2026-12-04", "note": "credited",
                  "type": "changelog-credit"}],
                mtime=1000)
    _write_json(os.path.join(base, "audits", "notes.json"),
                {"notes": [{"slug": "alpha", "ts": "2026-11-20T09:00",
                            "text": "global note"}]},
                mtime=1000)
    _write_json(os.path.join(base, "audits", "todo.json"),
                [{"slug": "alpha", "version_audited": "1.0.0",
                  "candidate_id": "W1", "title": "weak one",
                  "cvss": 3.1, "added_on": "2026-11-20",
                  "retest_on": "2026-12-20", "status": "open",
                  "note": ""}],
                mtime=1000)
    _write_json(os.path.join(base, "audits", "demo-1.0.0", "audit.json"),
                {"plugin": {"slug": "demo", "version": "1.0.0"},
                 "verdict": {"decision": "NO-FINDING"},
                 "generated_at": "2026-12-01T00:00:00"})
    config = (
        "lab_url: \"http://127.0.0.1:8080\"\n"
        "language: en\n"
        "wpscan_token: \"%s\"\n"
        "telegram_token: \"%s\"\n"
        "telegram_chat_id: \"%s\"\n"
        "severity_focus:\n"
        "  low: false\n"
        "  medium: true\n" % (TOKEN, TOKEN, CHAT_ID))
    if not token:
        config = ("lab_url: \"http://127.0.0.1:8080\"\n"
                  "language: en\n"
                  "wpscan_token: \"\"\n")
    _write_text(config_path, config, mtime=1000)
    return base, config_path


def _export(device_dir, config_path, out_name="bundle.tar.gz"):
    out = os.path.join(device_dir, out_name)
    return sync_mod.export_bundle(out_path=out, base_dir=device_dir,
                                  config_path=config_path)


def _tar_members(path):
    with tarfile.open(path, "r:gz") as tar:
        return {m.name: tar.extractfile(m).read()
                for m in tar.getmembers() if m.isfile()}


def _craft_bundle(path, members, manifest_files=None):
    """Write a hand-made bundle: members {name: bytes}."""
    if manifest_files is None:
        manifest_files = [
            {"path": name,
             "sha256": hashlib.sha256(data).hexdigest(),
             "mtime": 1000}
            for name, data in sorted(members.items())]
    manifest = {"exported_at": "2026-12-06T00:00:00+00:00",
                "device": "crafted", "wp_audit_version": "1.1.0",
                "secrets_excluded": False, "excluded_secret_keys": [],
                "files": manifest_files}
    with tarfile.open(path, "w:gz") as tar:
        raw = json.dumps(manifest).encode("utf-8")
        info = tarfile.TarInfo("manifest.json")
        info.size = len(raw)
        info.mtime = 1000
        tar.addfile(info, io.BytesIO(raw))
        for name, data in sorted(members.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 1000
            tar.addfile(info, io.BytesIO(data))
    return path


class TestStripSecrets(unittest.TestCase):
    def test_strips_token_and_chat_id(self):
        text = ("lab_url: \"http://127.0.0.1:8080\"\n"
                "wpscan_token: \"%s\"\n"
                "telegram_token: \"%s\"\n"
                "telegram_chat_id: \"%s\"\n"
                "language: en\n" % (TOKEN, TOKEN, CHAT_ID))
        cleaned, stripped = sync_mod.strip_config_secrets(text)
        self.assertNotIn(TOKEN, cleaned)
        self.assertNotIn(CHAT_ID, cleaned)
        self.assertIn("lab_url", cleaned)
        self.assertIn("language", cleaned)
        self.assertEqual(sorted(stripped),
                         ["telegram_chat_id", "telegram_token",
                          "wpscan_token"])

    def test_empty_token_value_still_stripped(self):
        cleaned, stripped = sync_mod.strip_config_secrets(
            "wpscan_token: \"\"\nlanguage: en\n")
        self.assertNotIn("wpscan_token", cleaned)
        self.assertIn("wpscan_token", stripped)

    def test_secret_mapping_block_dropped(self):
        text = ("telegram:\n"
                "  token: \"%s\"\n"
                "  chat_id: \"%s\"\n"
                "language: en\n" % (TOKEN, CHAT_ID))
        cleaned, stripped = sync_mod.strip_config_secrets(text)
        self.assertNotIn(TOKEN, cleaned)
        self.assertNotIn(CHAT_ID, cleaned)
        self.assertIn("language", cleaned)

    def test_config_with_secret_detected(self):
        self.assertTrue(sync_mod._config_has_secret(
            "wpscan_token: abc123\n"))
        self.assertFalse(sync_mod._config_has_secret(
            "wpscan_token: \"\"\nlanguage: en\n"))
        self.assertFalse(sync_mod._config_has_secret(
            "language: en\n"))


class TestExport(unittest.TestCase):
    def test_export_manifest_and_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, cfg = _make_device(tmp)
            out, manifest = _export(base, cfg)
            self.assertTrue(os.path.isfile(out))
            self.assertEqual(manifest["device"],
                             sync_mod.socket.gethostname())
            self.assertEqual(manifest["wp_audit_version"],
                             sync_mod._TOOL_VERSION)
            self.assertTrue(manifest["secrets_excluded"])
            self.assertIn("wpscan_token",
                          manifest["excluded_secret_keys"])
            paths = [f["path"] for f in manifest["files"]]
            for expected in ("hunt/state.json", "hunt/watchlist.json",
                             "hunt/sessions.json", "audits/credits.json",
                             "audits/notes.json", "audits/todo.json",
                             "audits-index.json", "config/config.yaml"):
                self.assertIn(expected, paths)
            self.assertNotIn("audits/demo-1.0.0/audit.json", paths)
            members = _tar_members(out)
            self.assertIn("manifest.json", members)
            # No secret value anywhere in the bundle bytes.
            with open(out, "rb") as handle:
                raw = handle.read()
            self.assertNotIn(TOKEN.encode(), raw)
            self.assertNotIn(CHAT_ID.encode(), raw)
            config = members["config/config.yaml"].decode("utf-8")
            self.assertIn("lab_url", config)
            self.assertNotIn("wpscan_token", config)
            index = json.loads(members["audits-index.json"])
            self.assertEqual(index["audits"][0]["slug"], "demo")
            self.assertEqual(index["audits"][0]["verdict"],
                             "NO-FINDING")
            # Tarball is mode 0600.
            self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)

    def test_export_default_filename_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, cfg = _make_device(tmp)
            cwd = os.getcwd()
            try:
                os.chdir(tmp)
                out, _manifest = sync_mod.export_bundle(
                    base_dir=base, config_path=cfg)
            finally:
                os.chdir(cwd)
            name = os.path.basename(out)
            self.assertTrue(name.startswith("wp-audit-sync-"))
            self.assertTrue(name.endswith(".tar.gz"))

    def test_export_without_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, _cfg = _make_device(tmp)
            out, manifest = sync_mod.export_bundle(
                out_path=os.path.join(tmp, "b.tar.gz"), base_dir=base,
                config_path=os.path.join(tmp, "no-such.yaml"))
            paths = [f["path"] for f in manifest["files"]]
            self.assertNotIn("config/config.yaml", paths)
            self.assertFalse(manifest["secrets_excluded"])


class TestImportRoundTrip(unittest.TestCase):
    def test_round_trip_into_empty_device(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_a, cfg_a = _make_device(os.path.join(tmp, "a"))
            out, _manifest = _export(base_a, cfg_a)
            base_b = os.path.join(tmp, "b", "device")
            cfg_b = os.path.join(tmp, "b", "config.yaml")
            report = sync_mod.import_bundle(out, base_dir=base_b,
                                            config_path=cfg_b)
            self.assertEqual(report["exit_code"], 0)
            actions = {p: a for p, a, _d in report["results"]}
            self.assertEqual(actions["hunt/state.json"], "copied")
            self.assertEqual(actions["audits/todo.json"], "copied")
            self.assertEqual(actions["config/config.yaml"], "copied")
            self.assertEqual(actions["audits-index.json"], "skipped")
            self.assertFalse(os.path.exists(
                os.path.join(base_b, "audits-index.json")))
            state = _read_json(os.path.join(base_b, "hunt",
                                            "state.json"))
            self.assertIn("alpha", state["slugs"])
            self.assertIn("beta", state["slugs"])
            self.assertTrue(os.path.isfile(cfg_b))
            with open(cfg_b, encoding="utf-8") as handle:
                self.assertNotIn(TOKEN, handle.read())
            self.assertEqual(os.stat(cfg_b).st_mode & 0o777, 0o600)

    def test_import_twice_is_unchanged_or_merged(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_a, cfg_a = _make_device(os.path.join(tmp, "a"))
            out, _manifest = _export(base_a, cfg_a)
            base_b = os.path.join(tmp, "b", "device")
            cfg_b = os.path.join(tmp, "b", "config.yaml")
            sync_mod.import_bundle(out, base_dir=base_b,
                                   config_path=cfg_b)
            report = sync_mod.import_bundle(out, base_dir=base_b,
                                            config_path=cfg_b)
            self.assertEqual(report["exit_code"], 0)
            self.assertEqual(report["conflicts"], 0)
            actions = {p: a for p, a, _d in report["results"]}
            self.assertEqual(actions["config/config.yaml"], "unchanged")


class TestMtimeRules(unittest.TestCase):
    def _config_bundle(self, tmp, exported_mtime=1000):
        """Bundle holding only a config file (mtime 1000)."""
        base = os.path.join(tmp, "src")
        os.makedirs(os.path.join(base, "hunt"), exist_ok=True)
        cfg = os.path.join(tmp, "src-config.yaml")
        _write_text(cfg, "language: en\n", mtime=exported_mtime)
        out = os.path.join(tmp, "bundle.tar.gz")
        sync_mod.export_bundle(out_path=out, base_dir=base,
                               config_path=cfg)
        return out

    def test_local_older_copied(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._config_bundle(tmp)
            cfg_b = os.path.join(tmp, "dst-config.yaml")
            _write_text(cfg_b, "language: id\n", mtime=500)
            report = sync_mod.import_bundle(
                out, base_dir=os.path.join(tmp, "dst"),
                config_path=cfg_b)
            self.assertEqual(report["exit_code"], 0)
            with open(cfg_b, encoding="utf-8") as handle:
                self.assertIn("language: en", handle.read())

    def test_local_newer_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._config_bundle(tmp)
            cfg_b = os.path.join(tmp, "dst-config.yaml")
            _write_text(cfg_b, "language: id\n", mtime=2000)
            report = sync_mod.import_bundle(
                out, base_dir=os.path.join(tmp, "dst"),
                config_path=cfg_b)
            self.assertEqual(report["exit_code"], 0)
            actions = {p: a for p, a, _d in report["results"]}
            self.assertEqual(actions["config/config.yaml"], "kept")
            with open(cfg_b, encoding="utf-8") as handle:
                self.assertIn("language: id", handle.read())

    def test_same_mtime_different_hash_conflict(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._config_bundle(tmp)
            cfg_b = os.path.join(tmp, "dst-config.yaml")
            _write_text(cfg_b, "language: id\n", mtime=1000)
            report = sync_mod.import_bundle(
                out, base_dir=os.path.join(tmp, "dst"),
                config_path=cfg_b)
            self.assertEqual(report["exit_code"], 1)
            self.assertEqual(report["conflicts"], 1)
            actions = {p: a for p, a, _d in report["results"]}
            self.assertEqual(actions["config/config.yaml"], "conflict")
            with open(cfg_b, encoding="utf-8") as handle:
                self.assertIn("language: id", handle.read())
            conflict = [f for f in os.listdir(tmp)
                        if f.startswith("dst-config.imported-")]
            self.assertEqual(len(conflict), 1)
            with open(os.path.join(tmp, conflict[0]),
                      encoding="utf-8") as handle:
                self.assertIn("language: en", handle.read())

    def test_same_mtime_same_content_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._config_bundle(tmp)
            cfg_b = os.path.join(tmp, "dst-config.yaml")
            _write_text(cfg_b, "language: en\n", mtime=1000)
            report = sync_mod.import_bundle(
                out, base_dir=os.path.join(tmp, "dst"),
                config_path=cfg_b)
            self.assertEqual(report["exit_code"], 0)
            actions = {p: a for p, a, _d in report["results"]}
            self.assertEqual(actions["config/config.yaml"], "unchanged")


class TestPerRecordMerge(unittest.TestCase):
    def test_state_json_newer_record_wins_per_slug(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_a, cfg_a = _make_device(os.path.join(tmp, "a"))
            out, _m = _export(base_a, cfg_a)
            base_b = os.path.join(tmp, "b", "device")
            cfg_b = os.path.join(tmp, "b", "config.yaml")
            # Local: alpha NEWER than the export, beta OLDER, gamma
            # local-only.
            _write_json(os.path.join(base_b, "hunt", "state.json"),
                        _state({"alpha": _slug_record(
                                    status="audited",
                                    last="2026-12-05"),
                                "beta": _slug_record(last="2026-11-01"),
                                "gamma": _slug_record()}))
            report = sync_mod.import_bundle(out, base_dir=base_b,
                                            config_path=cfg_b)
            self.assertEqual(report["exit_code"], 0)
            state = _read_json(os.path.join(base_b, "hunt",
                                            "state.json"))
            self.assertEqual(state["slugs"]["alpha"]["status"],
                             "audited")  # local newer kept
            self.assertEqual(state["slugs"]["beta"]["last_evaluated"],
                             "2026-11-15")  # export newer won
            self.assertIn("gamma", state["slugs"])  # local-only kept

    def test_todo_merge_per_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_a, cfg_a = _make_device(os.path.join(tmp, "a"))
            out, _m = _export(base_a, cfg_a)
            base_b = os.path.join(tmp, "b", "device")
            cfg_b = os.path.join(tmp, "b", "config.yaml")
            local_todo = [
                {"slug": "alpha", "candidate_id": "W1",
                 "title": "weak one", "cvss": 3.1,
                 "added_on": "2026-11-20", "retest_on": "2026-12-25",
                 "status": "open", "note": ""},
                {"slug": "beta", "candidate_id": "W2",
                 "title": "local only", "cvss": 2.0,
                 "added_on": "2026-11-21", "retest_on": "2026-12-21",
                 "status": "open", "note": ""},
            ]
            _write_json(os.path.join(base_b, "audits", "todo.json"),
                        local_todo)
            report = sync_mod.import_bundle(out, base_dir=base_b,
                                            config_path=cfg_b)
            self.assertEqual(report["exit_code"], 0)
            todo = _read_json(os.path.join(base_b, "audits",
                                           "todo.json"))
            by_key = {(i["slug"], i["candidate_id"]): i for i in todo}
            # Local W1 is newer (retest_on 2026-12-25) -> kept.
            self.assertEqual(by_key[("alpha", "W1")]["retest_on"],
                             "2026-12-25")
            self.assertIn(("beta", "W2"), by_key)

    def test_sessions_and_notes_union(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_a, cfg_a = _make_device(os.path.join(tmp, "a"))
            out, _m = _export(base_a, cfg_a)
            base_b = os.path.join(tmp, "b", "device")
            cfg_b = os.path.join(tmp, "b", "config.yaml")
            _write_json(os.path.join(base_b, "hunt", "sessions.json"),
                        [{"name": "round-6", "created": "2026-11-19",
                          "targets": ["beta"], "status": "active",
                          "notes": [{"slug": "beta",
                                     "ts": "2026-11-19T10:00",
                                     "text": "local note"}]}])
            _write_json(os.path.join(base_b, "audits", "notes.json"),
                        {"notes": [{"slug": "beta",
                                    "ts": "2026-11-19T09:00",
                                    "text": "local global note"}]})
            report = sync_mod.import_bundle(out, base_dir=base_b,
                                            config_path=cfg_b)
            self.assertEqual(report["exit_code"], 0)
            sessions = _read_json(os.path.join(base_b, "hunt",
                                               "sessions.json"))
            self.assertEqual(len(sessions), 1)
            texts = [n["text"] for n in sessions[0]["notes"]]
            self.assertIn("first note", texts)  # imported
            self.assertIn("local note", texts)  # local kept
            notes = _read_json(os.path.join(base_b, "audits",
                                            "notes.json"))
            texts = [n["text"] for n in notes["notes"]]
            self.assertIn("global note", texts)
            self.assertIn("local global note", texts)

    def test_watchlist_and_credits_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_a, cfg_a = _make_device(os.path.join(tmp, "a"))
            out, _m = _export(base_a, cfg_a)
            base_b = os.path.join(tmp, "b", "device")
            cfg_b = os.path.join(tmp, "b", "config.yaml")
            _write_json(os.path.join(base_b, "hunt", "watchlist.json"),
                        {"version": 1, "updated": "2026-12-05",
                         "entries": [
                             {"slug": "alpha", "added": "2026-11-20",
                              "last_checked": "2026-12-05"},
                             {"slug": "delta", "added": "2026-12-01",
                              "last_checked": "2026-12-01"}]})
            _write_json(os.path.join(base_b, "audits", "credits.json"),
                        [{"plugin": "zephyr", "version": "3.3.302",
                          "date": "2026-12-05", "note": "local newer",
                          "type": "changelog-credit"},
                         {"plugin": "other", "version": "1.0",
                          "date": "2026-12-01", "note": "local only",
                          "type": "vendor-disclosure"}])
            report = sync_mod.import_bundle(out, base_dir=base_b,
                                            config_path=cfg_b)
            self.assertEqual(report["exit_code"], 0)
            watch = _read_json(os.path.join(base_b, "hunt",
                                            "watchlist.json"))
            by_slug = {e["slug"]: e for e in watch["entries"]}
            self.assertEqual(by_slug["alpha"]["last_checked"],
                             "2026-12-05")  # local newer kept
            self.assertIn("delta", by_slug)
            credits = _read_json(os.path.join(base_b, "audits",
                                              "credits.json"))
            by_key = {(c["plugin"], c["version"]): c for c in credits}
            self.assertEqual(by_key[("zephyr", "3.3.302")]["note"],
                             "local newer")
            self.assertIn(("other", "1.0"), by_key)


class TestValidation(unittest.TestCase):
    def test_path_traversal_rejected_and_nothing_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, cfg = _make_device(tmp)
            state_before = _read_json(os.path.join(
                base, "hunt", "state.json"))
            bundle = os.path.join(tmp, "evil.tar.gz")
            _craft_bundle(bundle, {
                "../evil.txt": b"pwned",
                "hunt/state.json": json.dumps(
                    _state({})).encode("utf-8"),
            })
            with self.assertRaises(sync_mod.SyncError):
                sync_mod.import_bundle(bundle, base_dir=base,
                                       config_path=cfg)
            self.assertFalse(os.path.exists(os.path.join(tmp,
                                                         "evil.txt")))
            self.assertEqual(_read_json(os.path.join(
                base, "hunt", "state.json")), state_before)

    def test_absolute_path_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, cfg = _make_device(tmp)
            bundle = os.path.join(tmp, "abs.tar.gz")
            _craft_bundle(bundle, {
                "/tmp/evil.txt": b"x",
                "hunt/state.json": b"{}",
            })
            with self.assertRaises(sync_mod.SyncError):
                sync_mod.import_bundle(bundle, base_dir=base,
                                       config_path=cfg)

    def test_corrupt_bundle_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, cfg = _make_device(tmp)
            garbage = os.path.join(tmp, "garbage.tar.gz")
            with open(garbage, "wb") as handle:
                handle.write(b"this is not a tarball at all")
            with self.assertRaises(sync_mod.SyncError):
                sync_mod.import_bundle(garbage, base_dir=base,
                                       config_path=cfg)
            missing = os.path.join(tmp, "nope.tar.gz")
            with self.assertRaises(sync_mod.SyncError):
                sync_mod.import_bundle(missing, base_dir=base,
                                       config_path=cfg)

    def test_tampered_hash_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_a, cfg_a = _make_device(os.path.join(tmp, "a"))
            out, _m = _export(base_a, cfg_a)
            members = _tar_members(out)
            members["hunt/state.json"] = json.dumps(
                _state({"pwned": _slug_record()})).encode("utf-8")
            tampered = os.path.join(tmp, "tampered.tar.gz")
            # Rebuild with the ORIGINAL manifest (stale hashes).
            with tarfile.open(tampered, "w:gz") as tar:
                for name, data in sorted(members.items()):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mtime = 1000
                    tar.addfile(info, io.BytesIO(data))
            base_b = os.path.join(tmp, "b", "device")
            cfg_b = os.path.join(tmp, "b", "config.yaml")
            with self.assertRaises(sync_mod.SyncError):
                sync_mod.import_bundle(tampered, base_dir=base_b,
                                       config_path=cfg_b)
            self.assertFalse(os.path.exists(
                os.path.join(base_b, "hunt", "state.json")))

    def test_missing_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, cfg = _make_device(tmp)
            bundle = os.path.join(tmp, "nomanifest.tar.gz")
            with tarfile.open(bundle, "w:gz") as tar:
                data = b"{}"
                info = tarfile.TarInfo("hunt/state.json")
                info.size = len(data)
                info.mtime = 1000
                tar.addfile(info, io.BytesIO(data))
            with self.assertRaises(sync_mod.SyncError):
                sync_mod.import_bundle(bundle, base_dir=base,
                                       config_path=cfg)

    def test_member_not_in_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, cfg = _make_device(tmp)
            bundle = os.path.join(tmp, "extra.tar.gz")
            _craft_bundle(bundle, {
                "hunt/state.json": json.dumps(_state({})).encode(),
            }, manifest_files=[])
            with self.assertRaises(sync_mod.SyncError):
                sync_mod.import_bundle(bundle, base_dir=base,
                                       config_path=cfg)

    def test_secret_config_in_bundle_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, cfg = _make_device(tmp)
            state_before = _read_json(os.path.join(
                base, "hunt", "state.json"))
            bundle = os.path.join(tmp, "secret.tar.gz")
            _craft_bundle(bundle, {
                "config/config.yaml":
                    ("language: en\nwpscan_token: abc123\n").encode(),
                "hunt/state.json": json.dumps(_state({})).encode(),
            })
            with self.assertRaises(sync_mod.SyncError):
                sync_mod.import_bundle(bundle, base_dir=base,
                                       config_path=cfg)
            # Nothing applied: local state untouched.
            self.assertEqual(_read_json(os.path.join(
                base, "hunt", "state.json")), state_before)

    def test_telegram_conf_in_bundle_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, cfg = _make_device(tmp)
            bundle = os.path.join(tmp, "tg.tar.gz")
            _craft_bundle(bundle, {
                "hunt/telegram.conf": b"BOT_TOKEN=x\n",
                "hunt/state.json": json.dumps(_state({})).encode(),
            })
            with self.assertRaises(sync_mod.SyncError):
                sync_mod.import_bundle(bundle, base_dir=base,
                                       config_path=cfg)

    def test_out_of_set_member_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, cfg = _make_device(tmp)
            bundle = os.path.join(tmp, "oos.tar.gz")
            _craft_bundle(bundle, {
                "audits/demo-1.0.0/audit.json": b"{}",
                "hunt/state.json": json.dumps(_state({})).encode(),
            })
            with self.assertRaises(sync_mod.SyncError):
                sync_mod.import_bundle(bundle, base_dir=base,
                                       config_path=cfg)


class TestCli(unittest.TestCase):
    def test_no_subcommand_prints_help_and_returns_zero(self):
        parser = sync_mod.build_sync_parser()
        code = sync_mod.cmd_sync(parser.parse_args([]))
        self.assertEqual(code, 0)

    def test_export_import_via_cmd_sync(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_a, cfg_a = _make_device(os.path.join(tmp, "a"))
            out = os.path.join(tmp, "via-cli.tar.gz")
            parser = sync_mod.build_sync_parser()
            code = sync_mod.cmd_sync(parser.parse_args(
                ["--base-dir", base_a, "--config-path", cfg_a,
                 "export", out]))
            self.assertEqual(code, 0)
            self.assertTrue(os.path.isfile(out))
            # The CLI export used the fixture config (not the real
            # ~/.config one): all three secret keys were stripped.
            members = _tar_members(out)
            manifest = json.loads(members["manifest.json"])
            self.assertEqual(sorted(manifest["excluded_secret_keys"]),
                             ["telegram_chat_id", "telegram_token",
                              "wpscan_token"])
            self.assertNotIn(TOKEN.encode(),
                             members["config/config.yaml"])
            base_b = os.path.join(tmp, "b", "device")
            cfg_b = os.path.join(tmp, "b", "config.yaml")
            parser = sync_mod.build_sync_parser()
            args = parser.parse_args(
                ["--base-dir", base_b, "--config-path", cfg_b,
                 "import", out])
            code = sync_mod.cmd_sync(args)
            self.assertEqual(code, 0)
            self.assertTrue(os.path.isfile(os.path.join(
                base_b, "hunt", "state.json")))

    def test_import_missing_file_returns_two(self):
        parser = sync_mod.build_sync_parser()
        code = sync_mod.cmd_sync(parser.parse_args(
            ["import", "/definitely/not/here.tar.gz"]))
        self.assertEqual(code, 2)

    def test_import_conflict_returns_one_via_cmd(self):
        with tempfile.TemporaryDirectory() as tmp:
            base_a, cfg_a = _make_device(os.path.join(tmp, "a"))
            out, _m = _export(base_a, cfg_a)
            cfg_b = os.path.join(tmp, "b-config.yaml")
            _write_text(cfg_b, "language: id\n", mtime=1000)
            # Exported config mtime is 1000 too (device fixture), so
            # same mtime + different content -> conflict.
            args = sync_mod.build_sync_parser().parse_args(
                ["--base-dir", os.path.join(tmp, "b"),
                 "--config-path", cfg_b, "import", out])
            code = sync_mod.cmd_sync(args)
            self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
