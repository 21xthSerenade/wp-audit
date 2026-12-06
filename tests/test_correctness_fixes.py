"""Unit tests for the three correctness fixes (BUILD-REPORT section 8):

1. Doctor MariaDB check: a plain TCP listener on the database port must
   NOT be reported as a running MariaDB server; only a real
   MySQL/MariaDB handshake counts.
2. Hotspot function column: when the static engine gives no function
   name, the file:line location must appear exactly once.
3. Dry-run labels: the two probe counts must be labelled so it is clear
   which number is the runnable library probes and which is the total
   plan size (one probe run per tactic).
4. Hotspot log line: the line must carry the line number, so two
   hotspots in the same file at different lines with equal scores do
   not print identically.

SAFE tests only: pure functions with DUMMY data, temp files, and
loopback sockets owned by the test itself. Nothing here sends a request
to any lab, downloads anything, or runs an audit/probe/exploit. The
fake "MySQL server" is a tiny socket in the test that only speaks the
handshake bytes the test itself builds.

Run:  python3 -m unittest tests.test_correctness_fixes -v   (from repo root)
"""

import io
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import doctor
from wpaudit import hotspots
from wpaudit.cli import _dry_run_plan, _hotspot_log_line


def _free_port():
    """An unused loopback port (bind port 0, read it back, close)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _mysql_handshake_packet(server_version="8.0.36"):
    """A minimal but well-formed MySQL handshake packet.

    Payload: protocol version 10, NUL-terminated server version,
    then filler bytes (connection id, auth data, capability flags).
    Header: 3-byte little-endian payload length + sequence id 0.
    """
    payload = b"\x0a" + server_version.encode("ascii") + b"\x00"
    payload += b"\x01\x00\x00\x00"          # connection id
    payload += b"abcdefgh"                  # auth-plugin data part 1
    payload += b"\x00"                      # filler
    payload += b"\xff\xf7"                  # capability flags (lower)
    payload += b"\x21"                      # charset
    payload += b"\x02\x00"                  # status flags
    payload += b"\x0f\x80\x15"              # capability flags (upper)
    payload += b"\x00" * 10                 # reserved
    header = struct.pack("<I", len(payload))[:3] + b"\x00"
    return header + payload


class _OneShotServer(threading.Thread):
    """Serve one connection with fixed bytes, then stop. Daemon thread."""

    def __init__(self, port, payload):
        super().__init__(daemon=True)
        self.port = port
        self.payload = payload
        self.ready = threading.Event()

    def run(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", self.port))
            srv.listen(1)
            self.ready.set()
            conn, _addr = srv.accept()
            with conn:
                if self.payload:
                    conn.sendall(self.payload)
                # Hold the connection briefly so the client can read.
                conn.settimeout(2)
                try:
                    conn.recv(64)
                except OSError:
                    pass


class TestMariaDBHandshake(unittest.TestCase):
    def test_valid_handshake_reports_running(self):
        port = _free_port()
        server = _OneShotServer(port, _mysql_handshake_packet("8.0.36"))
        server.start()
        self.assertTrue(server.ready.wait(timeout=5))
        ok, version = doctor._mysql_handshake_ok("127.0.0.1", port)
        self.assertTrue(ok)
        self.assertEqual(version, "8.0.36")

    def test_non_mysql_listener_reports_not_running(self):
        port = _free_port()
        server = _OneShotServer(port, b"HTTP/1.1 200 OK\r\n\r\nhello")
        server.start()
        self.assertTrue(server.ready.wait(timeout=5))
        ok, reason = doctor._mysql_handshake_ok("127.0.0.1", port)
        self.assertFalse(ok)
        # Either rejection is fine: a garbage length that can never
        # arrive ("truncated") or a bad protocol version — both mean
        # the listener is not a MySQL/MariaDB server.
        self.assertTrue("handshake" in reason or "protocol" in reason)

    def test_silent_listener_reports_not_running(self):
        port = _free_port()
        server = _OneShotServer(port, b"")
        server.start()
        self.assertTrue(server.ready.wait(timeout=5))
        ok, _reason = doctor._mysql_handshake_ok("127.0.0.1", port)
        self.assertFalse(ok)

    def test_closed_port_reports_not_running(self):
        ok, _reason = doctor._mysql_handshake_ok("127.0.0.1",
                                                  _free_port())
        self.assertFalse(ok)

    def test_check_mariadb_running_with_fake_server(self):
        # End-to-end through _check_mariadb_running with mysqladmin
        # forced to fail: a valid handshake -> "ok", garbage bytes ->
        # "fail", never "ok" for a non-MySQL listener.
        port = _free_port()
        server = _OneShotServer(port, _mysql_handshake_packet("10.11.6"))
        server.start()
        self.assertTrue(server.ready.wait(timeout=5))
        real_run = doctor._run
        doctor._run = lambda cmd, timeout=10: (1, "", "no mysqladmin")
        try:
            check = doctor._check_mariadb_running("127.0.0.1", port)
            self.assertEqual(check["status"], "ok")
            self.assertIn("10.11.6", check["detail"])
        finally:
            doctor._run = real_run

    def test_check_mariadb_running_with_garbage_listener(self):
        port = _free_port()
        server = _OneShotServer(port, b"not a database at all")
        server.start()
        self.assertTrue(server.ready.wait(timeout=5))
        real_run = doctor._run
        doctor._run = lambda cmd, timeout=10: (1, "", "no mysqladmin")
        try:
            check = doctor._check_mariadb_running("127.0.0.1", port)
            self.assertEqual(check["status"], "fail")
            self.assertIn("handshake", check["detail"])
        finally:
            doctor._run = real_run

    def test_check_mariadb_running_with_closed_port(self):
        real_run = doctor._run
        doctor._run = lambda cmd, timeout=10: (1, "", "no mysqladmin")
        try:
            check = doctor._check_mariadb_running("127.0.0.1",
                                                   _free_port())
            self.assertEqual(check["status"], "fail")
        finally:
            doctor._run = real_run


class TestHotspotFunctionColumn(unittest.TestCase):
    def test_no_function_name_shows_file_line_once(self):
        findings = [{
            "file": "my-plugin/inc/foo.php",
            "line": 42,
            "kind": "sink-echo",
            "snippet": "echo $_GET['x'];",  # no function declaration
        }]
        rows = hotspots.rank_hotspots(findings)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["function_or_handler"], "")
        html = hotspots.heatmap_html(rows)
        # The location "foo.php:42" must appear exactly once (the
        # File:line column); the Handler column shows a dash.
        self.assertEqual(html.count("foo.php:42"), 1)
        self.assertIn("—", html)

    def test_real_function_name_still_shown(self):
        findings = [{
            "file": "my-plugin/inc/foo.php",
            "line": 7,
            "kind": "sink-echo",
            "snippet": "function render_thing() { echo $_GET['x']; }",
        }]
        rows = hotspots.rank_hotspots(findings)
        self.assertEqual(rows[0]["function_or_handler"],
                         "render_thing")
        html = hotspots.heatmap_html(rows)
        self.assertIn("render_thing", html)
        self.assertEqual(html.count("foo.php:7"), 1)

    def test_text_output_shows_file_line_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit_dir = os.path.join(tmp, "dummy-1.0")
            os.makedirs(audit_dir)
            static = {"findings": [{
                "file": "my-plugin/inc/foo.php",
                "line": 42,
                "kind": "sink-echo",
                "snippet": "echo $_GET['x'];",
            }], "entry_points": [], "sinks": []}
            with open(os.path.join(audit_dir, "static.json"),
                      "w", encoding="utf-8") as handle:
                json.dump(static, handle)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = hotspots.cmd_hotspots(SimpleNamespace(
                    slug="dummy", audit_dir=audit_dir, audits_dir=tmp))
            self.assertEqual(rc, 0)
            self.assertEqual(buf.getvalue().count("foo.php:42"), 1)


class TestHotspotLogLine(unittest.TestCase):
    def test_same_file_different_lines_print_distinctly(self):
        # Same file, different lines, equal score: the old format
        # ("Hotspot: <file> (score N) — <reasons>") printed both
        # rows identically. The line number is part of the identity.
        rows = hotspots.rank_hotspots([
            {"file": "my-plugin/inc/foo.php", "line": 10,
             "kind": "sink-echo", "snippet": "echo $_GET['a'];"},
            {"file": "my-plugin/inc/foo.php", "line": 42,
             "kind": "sink-echo", "snippet": "echo $_GET['b'];"},
        ])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["risk_score"], rows[1]["risk_score"])
        lines = [_hotspot_log_line(r) for r in rows]
        self.assertNotEqual(lines[0], lines[1])
        self.assertIn("foo.php:10", lines[0])
        self.assertIn("foo.php:42", lines[1])
        self.assertIn("(score ", lines[0])

    def test_log_line_format(self):
        row = {"file": "my-plugin/inc/foo.php", "line": 7,
               "risk_score": 30, "reasons": ["raw echo", "no escape"]}
        self.assertEqual(
            _hotspot_log_line(row),
            "Hotspot: my-plugin/inc/foo.php:7 (score 30) — "
            "raw echo, no escape")


class TestDryRunLabels(unittest.TestCase):
    def test_labels_disambiguate_the_two_counts(self):
        # No cached audit -> generic plan, pure computation, no
        # network, no lab. Small tactics budget keeps it fast.
        with tempfile.TemporaryDirectory() as tmp:
            opts = SimpleNamespace(lab_url="http://127.0.0.1:8080")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = _dry_run_plan("dummy-plugin", "plugin", opts, tmp,
                                   focus=None, lang="en",
                                   max_time_seconds=None, quiet=True,
                                   tactics_budget=100)
            self.assertEqual(rc, 0)
        out = buf.getvalue()
        # The old ambiguous labels must be gone.
        self.assertNotIn("  Probes planned:", out)
        self.assertNotIn("  TOTAL probes to run:", out)
        # The new labels name what each number is: runnable library
        # probes vs total plan size (one run per tactic).
        self.assertIn("Runnable probes planned (library):", out)
        self.assertIn("TOTAL probe runs in plan:", out)
        self.assertIn("one run per tactic", out)
        # Counts themselves are unchanged in shape: both lines still
        # carry a number.
        for line in out.splitlines():
            if "Runnable probes planned" in line:
                self.assertRegex(line, r"\d+ \(\+ \d+ CVE-derived\)")
            if "TOTAL probe runs in plan" in line:
                self.assertRegex(line, r"\d+")


class TestRunEnv(unittest.TestCase):
    def test_run_sets_wp_cli_allow_root(self):
        # Same root rule as compat.default_runner: the doctor runs
        # wp --version as root in the lab, so its runner must carry
        # WP_CLI_ALLOW_ROOT or wp-cli refuses and reports missing.
        code = ("import os, sys; sys.stdout.write("
                "os.environ.get('WP_CLI_ALLOW_ROOT') or '')")
        rc, out, _err = doctor._run(
            [sys.executable, "-c", code], timeout=20)
        self.assertEqual(rc, 0)
        self.assertEqual(out, "1")


if __name__ == "__main__":
    unittest.main()
