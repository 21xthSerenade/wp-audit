"""Unit tests for the lab admin login (wpaudit/lab.py wp_login).

Regression test for the 2026-12-07 phone-lab failure: with correct
credentials WordPress answered the tool's bare POST with HTTP 200 +
the login form (no test cookie in the request) while still setting
the ``wordpress_logged_in`` cookie — the old code demanded a 302 and
reported "admin login failed" on every audit. The fix GETs the login
page first (like a browser, so the test cookie is collected) and
accepts a 200 that carries the logged-in cookie as success.

SAFE tests only: a stub HTTP server on 127.0.0.1 that mimics the
observed WordPress behaviour. Nothing here contacts a real lab,
downloads anything, or runs wp-cli.

Run:  python3 -m unittest tests.test_lab_login -v   (from repo root)
"""

import http.server
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import lab as lab_mod

ADMIN = "admin"
PASSWORD = "labadmin123"
LOGGED_IN_COOKIE = "wordpress_logged_in_abc123"
AUTH_COOKIE = "wordpress_abc123"


class _StubWPHandler(http.server.BaseHTTPRequestHandler):
    """Mimics the observed wp-login.php behaviour.

    GET  /wp-login.php -> 200 + Set-Cookie wordpress_test_cookie.
    POST correct creds WITH the test cookie -> 302 + auth cookies.
    POST correct creds WITHOUT the test cookie -> 200 + auth cookies
    (the login form again — the exact behaviour the phone lab showed).
    POST wrong creds -> 200, no auth cookies.
    When ``always_200`` is set, correct creds always answer 200 with
    the auth cookies (a WordPress that never redirects).
    """

    always_200 = False

    def _send_auth_cookies(self):
        self.send_header(
            "Set-Cookie",
            "%s=admin%%7C1796751996%%7Ctoken%%7Chmac; path=/; HttpOnly"
            % LOGGED_IN_COOKIE)
        self.send_header(
            "Set-Cookie",
            "%s=admin%%7C1796751996%%7Ctoken%%7Chmac; path=/wp-admin; HttpOnly"
            % AUTH_COOKIE)

    def do_GET(self):
        if self.path == "/wp-login.php":
            self.send_response(200)
            self.send_header(
                "Set-Cookie",
                "wordpress_test_cookie=WP+Cookie+check; path=/; HttpOnly")
            self.send_header("Content-Type", "text/html; charset=UTF-8")
            self.end_headers()
            self.wfile.write(b"<html><body>login form</body></html>")
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", "replace")
        fields = urllib.parse.parse_qs(body)
        ok = (fields.get("log", [None])[0] == ADMIN
              and fields.get("pwd", [None])[0] == PASSWORD)
        if self.path != "/wp-login.php" or not ok:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=UTF-8")
            self.end_headers()
            self.wfile.write(b"<html><body>login form</body></html>")
            return
        has_test_cookie = "wordpress_test_cookie" in (
            self.headers.get("Cookie") or "")
        if has_test_cookie and not self.always_200:
            self.send_response(302)
            self.send_header("Location", "/wp-admin/")
        else:
            self.send_response(200)
        self._send_auth_cookies()
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.end_headers()
        self.wfile.write(b"<html><body>login form</body></html>")

    def log_message(self, *args):
        pass


class LabLoginTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.HTTPServer(
            ("127.0.0.1", 0), _StubWPHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.lab_url = "http://127.0.0.1:%d" % cls.port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_login_succeeds_after_get_first(self):
        """Regression: bare POST got 200 (no test cookie); the fix
        GETs the login page first, so the POST now returns 302."""
        with tempfile.TemporaryDirectory() as tmp:
            jar = lab_mod.wp_login(
                self.lab_url, ADMIN, PASSWORD, tmp)
            self.assertTrue(os.path.exists(jar))
            with open(jar, "r", errors="replace") as handle:
                self.assertIn("wordpress_logged_in", handle.read())

    def test_login_succeeds_on_200_with_cookie(self):
        """A WordPress that answers 200 but sets the logged-in cookie
        still counts as a successful login."""
        _StubWPHandler.always_200 = True
        try:
            with tempfile.TemporaryDirectory() as tmp:
                jar = lab_mod.wp_login(
                    self.lab_url, ADMIN, PASSWORD, tmp)
                with open(jar, "r", errors="replace") as handle:
                    self.assertIn("wordpress_logged_in", handle.read())
        finally:
            _StubWPHandler.always_200 = False

    def test_login_wrong_password_fails(self):
        """200 without the logged-in cookie is still a failure."""
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                lab_mod.wp_login(
                    self.lab_url, ADMIN, "wrong-password", tmp)

    def test_login_stale_cookie_does_not_count(self):
        """A logged-in cookie left in the jar by an earlier login
        must not make a failed login look successful."""
        with tempfile.TemporaryDirectory() as tmp:
            lab_mod.wp_login(self.lab_url, ADMIN, PASSWORD, tmp)
            with self.assertRaises(ValueError):
                lab_mod.wp_login(
                    self.lab_url, ADMIN, "wrong-password", tmp)


if __name__ == "__main__":
    unittest.main()
