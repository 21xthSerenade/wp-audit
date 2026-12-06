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

SAFE tests only: a stub HTTP server on 127.0.0.1 that mimics the
WordPress admin pages involved. Nothing here contacts a real lab,
downloads anything, or runs wp-cli.

Run:  python3 -m unittest tests.test_lab_install -v   (from repo root)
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

SLUG = "contact-form-7"
UPLOAD_NONCE = "abcdef1234567890"
ACTIVATE_NONCE = "0123456789abcdef"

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
<p>contact-form-7/contact-form-7.php</p>
<a href="plugins.php?action=activate&amp;plugin=contact-form-7%%2Fcontact-form-7.php&amp;_wpnonce=%s">Activate</a>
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
    GET  /wp-admin/plugins.php -> 200 + the plugin row with its
         activation link carrying an _wpnonce.
    GET  /wp-admin/plugins.php?action=activate... -> 200.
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
        -> activate. The old code failed at the first step."""
        with tempfile.TemporaryDirectory() as tmp:
            jar = os.path.join(tmp, "cookies-admin.txt")
            zip_path = self._make_zip(tmp)
            self.assertTrue(
                lab_mod.install_plugin(self.lab_url, jar, zip_path))


if __name__ == "__main__":
    unittest.main()
