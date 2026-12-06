"""Unit tests for the lab plugin install (wpaudit/lab.py install_plugin).

Regression test for the 2026-12-07 phone-lab failure: every audit
reported "install_plugin failed: nonce upload not found", so the
plugin was never installed in the lab and Stage 2 probed nothing.
Root cause: step 1 fetched the nonce from
``/wp-admin/update.php?action=upload-plugin`` — the POST-only
submission endpoint. WordPress checks the nonce before rendering
anything there, so a GET can never carry a nonce (it answers the
"Are you sure..." page instead). The nonce lives on the upload FORM
page, ``/wp-admin/plugin-install.php?tab=upload``. The fix fetches
the form page; the old page is pinned here as nonce-free.

Second regression (2026-12-07, phone lab): the activation step
failed with HTTP 403. Root cause: the code harvested the FIRST
"activate" nonce on plugins.php — which belongs to whatever
inactive plugin sorts first (Akismet, Hello Dolly, ...) — and
WordPress checks the nonce per plugin
(check_admin_referer('activate-plugin_' . $plugin)), so it died
with 403. The fix matches the activation link for THIS plugin's
main file only. The stub pins both: a decoy Akismet link first,
and the real main file wp-contact-form-7.php (so the
<slug>/<slug>.php guess fails and the fallback must read the
URL-encoded plugin= value).

SAFE tests only: a stub HTTP server on 127.0.0.1 that mimics the
WordPress admin pages involved. Nothing here contacts a real lab,
downloads anything, or runs wp-cli.

Run:  python3 -m unittest tests.test_lab_install -v   (from repo root)
"""

import contextlib
import http.server
import io
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import lab as lab_mod

SLUG = "contact-form-7"
UPLOAD_NONCE = "abcdef1234567890"
ACTIVATE_NONCE = "0123456789abcdef"
AKISMET_NONCE = "deadbeefdeadbeef"

UPLOAD_FORM_HTML = """<html><body>
<form method="post" enctype="multipart/form-data" class="wp-upload-form"
 action="http://127.0.0.1/wp-admin/update.php?action=upload-plugin">
<input type="hidden" id="_wpnonce" name="_wpnonce" value="%s" />
<input type="hidden" name="_wp_http_referer" value="/wp-admin/plugin-install.php?tab=upload" />
<input type="file" name="pluginzip" />
</form></body></html>""" % UPLOAD_NONCE

ARE_YOU_SURE_HTML = """<html><body>
<p>Are you sure you want to do this?</p>
<p><a href="/wp-admin/plugin-install.php">Please try again.</a></p>
</body></html>"""

PLUGINS_HTML = """<html><body>
<tr><td>Contact Form 7</td></tr>
<p>contact-form-7/wp-contact-form-7.php</p>
<a href="plugins.php?action=activate&amp;plugin=akismet%%2Fakismet.php&amp;_wpnonce=%s">Activate</a>
<a href="plugins.php?action=activate&amp;plugin=contact-form-7%%2Fwp-contact-form-7.php&amp;_wpnonce=%s">Activate</a>
</body></html>""" % (AKISMET_NONCE, ACTIVATE_NONCE)

PLUGINS_ACTIVE_HTML = """<html><body>
<tr><td>Contact Form 7</td></tr>
<p>contact-form-7/wp-contact-form-7.php</p>
<a href="plugins.php?action=deactivate&amp;plugin=contact-form-7%%2Fwp-contact-form-7.php&amp;_wpnonce=%s">Deactivate</a>
</body></html>""" % ACTIVATE_NONCE


class _StubWPHandler(http.server.BaseHTTPRequestHandler):
    """Mimics the WordPress admin pages install_plugin touches.

    GET  /wp-admin/plugin-install.php?tab=upload -> 200 + upload form
         with the hidden _wpnonce input (the page that really holds it).
    GET  /wp-admin/update.php?action=upload-plugin -> 200 + the
         "Are you sure..." page, no nonce (core checks the nonce
         before rendering anything on this POST-only endpoint).
    POST /wp-admin/update.php?action=upload-plugin&_wpnonce=<nonce>
         -> 200 + "successfully installed" when the nonce matches.
    GET  /wp-admin/plugins.php -> 200 + the plugin rows. The page
         carries TWO activation links — Akismet FIRST (a decoy with
         its own nonce), then Contact Form 7 — and the main file is
         the real wp-contact-form-7.php, NOT <slug>/<slug>.php, so
         the <slug>/<slug>.php guess fails and the fallback must find
         the file from the activation link (whose plugin= value is
         URL-encoded, %2F).
    GET  /wp-admin/plugins.php?action=activate&plugin=...&_wpnonce=...
         -> 200 only when the nonce belongs to THAT plugin (real
         WordPress checks check_admin_referer('activate-plugin_' .
         $plugin)); any other nonce -> 403, like core.
    """

    def _send_html(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        if (parsed.path == "/wp-admin/plugin-install.php"
                and query.get("tab") == ["upload"]):
            self._send_html(200, UPLOAD_FORM_HTML)
        elif (parsed.path == "/wp-admin/update.php"
                and query.get("action") == ["upload-plugin"]):
            self._send_html(200, ARE_YOU_SURE_HTML)
        elif parsed.path == "/wp-admin/plugins.php":
            if query.get("action") == ["activate"]:
                plugin = query.get("plugin", [None])[0]
                nonce = query.get("_wpnonce", [None])[0]
                if (plugin == "contact-form-7/wp-contact-form-7.php"
                        and nonce == ACTIVATE_NONCE):
                    self._send_html(
                        200, "<html><body>Plugin activated.</body></html>")
                else:
                    # Wrong plugin's nonce -> core answers 403.
                    self.send_response(403)
                    self.end_headers()
            else:
                self._send_html(200, PLUGINS_HTML)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)  # multipart body; content is irrelevant
        if (parsed.path == "/wp-admin/update.php"
                and query.get("action") == ["upload-plugin"]
                and query.get("_wpnonce") == [UPLOAD_NONCE]):
            self._send_html(
                200, "<html><body>Plugin installed successfully.</body></html>")
        else:
            self.send_response(403)
            self.end_headers()

    def log_message(self, *args):
        pass


class _StubWPActiveHandler(_StubWPHandler):
    """Same stub, but the plugin is already active: plugins.php
    carries a deactivate link instead of an activate link."""

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        if (parsed.path == "/wp-admin/plugins.php"
                and not query.get("action")):
            self._send_html(200, PLUGINS_ACTIVE_HTML)
        else:
            super().do_GET()


class _StubWPAlreadyExistsHandler(_StubWPHandler):
    """Upload POST is refused with "Destination folder already
    exists." — the plugin is already on disk, so the install must
    continue to activation instead of failing (2026-12-07 phone lab:
    the Redirection audit died here even though the plugin was
    installed and active)."""

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        if (parsed.path == "/wp-admin/update.php"
                and query.get("action") == ["upload-plugin"]
                and query.get("_wpnonce") == [UPLOAD_NONCE]):
            self._send_html(
                200, "<html><body>Destination folder already exists."
                     "</body></html>")
        else:
            self.send_response(403)
            self.end_headers()


class _StubWPUploadErrorHandler(_StubWPHandler):
    """Upload POST answers 200 with an error page (no success wording)
    — the failure log must show the actual reason, not just the HTTP
    status (2026-12-07 phone lab: "install_plugin failed in step
    upload (HTTP 200)" with no clue why)."""

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        if (parsed.path == "/wp-admin/update.php"
                and query.get("action") == ["upload-plugin"]
                and query.get("_wpnonce") == [UPLOAD_NONCE]):
            self._send_html(
                200, "<html><body><div class='error'><p><strong>"
                     "Upload failed.</strong> The uploaded file exceeds "
                     "the maximum upload size.</p></div></body></html>")
        else:
            self.send_response(403)
            self.end_headers()


WP_ERROR_PAGE = """<html><head><title>WordPress &rsaquo; Error</title>
<style>html { background: #f1f1f1; } body { background: #fff; border: 1px solid #ccd0d4; color: #444; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen-Sans, Ubuntu, Cantarell, "Helvetica Neue", sans-serif; margin: 2em auto; padding: 1em 2em; max-width: 700px; }</style>
<script>var x = 1;</script></head>
<body><div id="error-page"><p>There has been a critical error on this website.</p><p>Learn more about troubleshooting WordPress.</p></div></body></html>"""


class _StubWPUpload500Handler(_StubWPHandler):
    """Upload POST answers 500 with the WordPress critical-error page
    (2026-12-07 phone lab: AMP upload). The page starts with a big
    CSS block -- the excerpt must skip it and show the real error."""

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        if (parsed.path == "/wp-admin/update.php"
                and query.get("action") == ["upload-plugin"]
                and query.get("_wpnonce") == [UPLOAD_NONCE]):
            self._send_html(500, WP_ERROR_PAGE)
        else:
            self.send_response(403)
            self.end_headers()


class LabInstallTest(unittest.TestCase):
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

    def _make_zip(self, tmp):
        zip_path = os.path.join(tmp, SLUG + ".zip")
        with open(zip_path, "wb") as handle:
            handle.write(b"PK\x03\x04fake-plugin-zip")
        return zip_path

    def test_nonce_comes_from_the_form_page(self):
        """Regression: the old page (update.php?action=upload-plugin)
        never carries a nonce; the form page does."""
        with tempfile.TemporaryDirectory() as tmp:
            jar = os.path.join(tmp, "cookies-admin.txt")
            self.assertIsNone(lab_mod._admin_nonce_from_page(
                self.lab_url, jar,
                "/wp-admin/update.php?action=upload-plugin",
                "upload-plugin"))
            self.assertEqual(
                UPLOAD_NONCE, lab_mod._admin_nonce_from_page(
                    self.lab_url, jar,
                    "/wp-admin/plugin-install.php?tab=upload",
                    "upload-plugin"))

    def test_install_succeeds_end_to_end(self):
        """Upload form nonce -> POST upload -> activation link nonce
        -> activate. The old code failed at the first step; the
        pre-fix activation code failed at the last step (it took the
        first "activate" nonce on the page — Akismet's — and core
        answered 403, and its fallback regex never matched the
        URL-encoded plugin= value of the real main file
        wp-contact-form-7.php)."""
        with tempfile.TemporaryDirectory() as tmp:
            jar = os.path.join(tmp, "cookies-admin.txt")
            zip_path = self._make_zip(tmp)
            self.assertTrue(
                lab_mod.install_plugin(self.lab_url, jar, zip_path))

    def test_install_returns_true_when_already_active(self):
        """No activate link, but a deactivate link for the same file
        means the plugin is already active — nothing to activate."""
        server = http.server.HTTPServer(
            ("127.0.0.1", 0), _StubWPActiveHandler)
        port = server.server_address[1]
        thread = threading.Thread(
            target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                jar = os.path.join(tmp, "cookies-admin.txt")
                zip_path = self._make_zip(tmp)
                self.assertTrue(lab_mod.install_plugin(
                    "http://127.0.0.1:%d" % port, jar, zip_path))
        finally:
            server.shutdown()
            server.server_close()

    def _run_with_handler(self, handler_cls):
        server = http.server.HTTPServer(("127.0.0.1", 0), handler_cls)
        port = server.server_address[1]
        thread = threading.Thread(
            target=server.serve_forever, daemon=True)
        thread.start()
        return server, "http://127.0.0.1:%d" % port

    def test_install_continues_when_folder_already_exists(self):
        """The upload is refused because the folder exists, but the
        plugin is already on disk — the install continues to the
        activation step and returns True instead of failing."""
        server, lab_url = self._run_with_handler(
            _StubWPAlreadyExistsHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                jar = os.path.join(tmp, "cookies-admin.txt")
                zip_path = self._make_zip(tmp)
                self.assertTrue(
                    lab_mod.install_plugin(lab_url, jar, zip_path))
        finally:
            server.shutdown()
            server.server_close()

    def test_excerpt_skips_style_and_script_blocks(self):
        """A WordPress error page starts with a big CSS block: the
        excerpt must show the error message, not the CSS, and decode
        entities (&rsaquo; -> ›)."""
        excerpt = lab_mod._clean_text_excerpt(WP_ERROR_PAGE)
        self.assertIn("There has been a critical error", excerpt)
        self.assertIn("WordPress \u203a Error", excerpt)
        self.assertNotIn("background:", excerpt)
        self.assertNotIn("var x = 1", excerpt)
        self.assertEqual(lab_mod._clean_text_excerpt(""), "(empty response)")

    def test_upload_500_prints_the_real_error(self):
        """The AMP case: upload POST answers 500 with the WP
        critical-error page. The log must show the error message,
        not the page's CSS."""
        server, lab_url = self._run_with_handler(
            _StubWPUpload500Handler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                jar = os.path.join(tmp, "cookies-admin.txt")
                zip_path = self._make_zip(tmp)
                captured = io.StringIO()
                with contextlib.redirect_stdout(captured):
                    result = lab_mod.install_plugin(
                        lab_url, jar, zip_path)
                self.assertFalse(result)
                out = captured.getvalue()
                self.assertIn("upload response:", out)
                self.assertIn("There has been a critical error", out)
                self.assertNotIn("background:", out)
        finally:
            server.shutdown()
            server.server_close()

    def test_upload_failure_prints_the_real_reason(self):
        """A 200 without success wording prints the cleaned WordPress
        answer, so the log shows WHY the upload failed."""
        server, lab_url = self._run_with_handler(
            _StubWPUploadErrorHandler)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                jar = os.path.join(tmp, "cookies-admin.txt")
                zip_path = self._make_zip(tmp)
                captured = io.StringIO()
                with contextlib.redirect_stdout(captured):
                    result = lab_mod.install_plugin(
                        lab_url, jar, zip_path)
                self.assertFalse(result)
                out = captured.getvalue()
                self.assertIn("upload response:", out)
                self.assertIn("The uploaded file exceeds the maximum "
                              "upload size", out)
                self.assertNotIn("<div", out)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
