"""Unit tests for the factory discovery fallback (2026-12-07).

Two root problems, one fix (wpaudit/factory.py):

1. A plugin with NO lab object (e.g. AMP, which transforms pages
   instead of managing objects) used to get a MANUAL STEP demanding
   "the plugin's main object (whatever it manages)" -- an object
   that does not exist. Now the factory records it as
   not_applicable and the audit continues quietly.
2. A plugin that DOES manage objects but is typed "other" (so its
   spec says automation "none") used to jump straight to that same
   manual step. Now the factory first tries the generic creation
   paths from static discovery -- the CPTs the plugin registers, its
   POST REST routes, its AJAX create actions -- and only asks the
   user when something was found but could not be created, naming
   the discovered object and spelling out every step.

SAFE tests only: a stub HTTP server on 127.0.0.1 (same pattern as
TestRedirectCreateEndToEnd in tests/test_factory.py), dummy data,
temp dirs. Nothing here touches a real lab or sends a request
anywhere else.

Run:  python3 -m unittest tests.test_factory_discovery -v   (from repo root)
"""

import http.server
import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import factory
from wpaudit.factory import (
    _cpt_candidates,
    format_factory_report,
    format_manual_instruction,
    render_manual_instruction,
)


class _StubDiscoveryHandler(http.server.BaseHTTPRequestHandler):
    """Stub lab: answers the nonce page, the CPT search (empty) and
    the CPT create (201 with id 42, or 404 when create_ok is False)."""
    create_ok = True
    seen = []

    def log_message(self, *args):
        pass

    def _send_json(self, status, payload):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-admin/index.php":
            body = ('<html><script>var wpApiSettings = '
                    '{"root": "http://127.0.0.1/wp-json/", '
                    '"nonce": "0123456789"};</script></html>')
            data = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path.startswith("/wp-json/wp/v2/foogallery"):
            self._send_json(200, [])
            return
        self.send_response(404)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        _StubDiscoveryHandler.seen.append(
            (self.path, json.loads(raw or b"{}")))
        if self.path == "/wp-json/wp/v2/foogallery":
            if _StubDiscoveryHandler.create_ok:
                self._send_json(201, {"id": 42,
                                      "title": {"rendered": "x"}})
            else:
                self._send_json(404, {"code": "rest_no_route",
                                      "message": "No route was found"})
            return
        self.send_response(404)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")


class TestFactoryDiscovery(unittest.TestCase):
    def _run_fixtures(self, create_ok, php_source):
        server = http.server.HTTPServer(
            ("127.0.0.1", 0), _StubDiscoveryHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            _StubDiscoveryHandler.seen = []
            _StubDiscoveryHandler.create_ok = create_ok
            lab_url = "http://127.0.0.1:%d" % port
            with tempfile.TemporaryDirectory() as tmp:
                src = os.path.join(tmp, "src")
                os.makedirs(src)
                if php_source:
                    with open(os.path.join(src, "plugin.php"),
                              "w", encoding="utf-8") as handle:
                        handle.write(php_source)
                jar = os.path.join(tmp, "cookies-admin.txt")
                result = factory.ensure_type_fixtures(
                    lab_url, jar, "other", "amp",
                    static_data={"entry_points": []},
                    static_root=src, state={})
            return result, lab_url, list(_StubDiscoveryHandler.seen)
        finally:
            server.shutdown()
            server.server_close()

    def test_other_no_discovery_is_not_applicable(self):
        """AMP case: no CPT, no POST REST route, no AJAX create
        action in the source -- no manual step, just not_applicable."""
        result, _lab_url, _seen = self._run_fixtures(True, "")
        self.assertEqual(result["manual"], [])
        self.assertEqual(len(result["not_applicable"]), 1)
        self.assertIn("no lab object",
                      result["not_applicable"][0]["reason"])
        obj = result["objects"]["object"]
        self.assertIsNone(obj["id"])
        self.assertTrue(obj.get("not_applicable"))
        report = format_factory_report(result)
        self.assertIn("no lab object needed for this type", report)
        self.assertNotIn("MANUAL STEP", report)

    def test_other_with_cpt_creates_object(self):
        """Mistyped plugin: the source registers a CPT, so the
        factory creates the object via generic REST -- no manual."""
        php = ("<?php register_post_type('foogallery', "
               "array('public' => true));")
        result, _lab_url, seen = self._run_fixtures(True, php)
        self.assertEqual(result["manual"], [])
        obj = result["objects"]["object"]
        self.assertTrue(obj["created"])
        self.assertEqual(obj["id"], 42)
        self.assertEqual(obj["method"], "rest-cpt")
        self.assertEqual(obj["route"], "/wp-json/wp/v2/foogallery")
        posts = [p for p, _b in seen
                 if p == "/wp-json/wp/v2/foogallery"]
        self.assertEqual(len(posts), 1)

    def test_other_with_cpt_failure_gets_named_tutorial(self):
        """Discovery found the CPT but creation failed: the manual
        step names the real object and spells out every step."""
        php = ("<?php register_post_type('foogallery', "
               "array('public' => true));")
        result, lab_url, _seen = self._run_fixtures(False, php)
        self.assertEqual(len(result["manual"]), 1)
        instr = result["manual"][0]
        self.assertIn("foogallery", instr["object_label"])
        text = format_manual_instruction(instr)
        self.assertIn(lab_url + "/wp-admin/", text)
        self.assertIn("post.php?post=", text)
        self.assertIn("wp-audit retest amp", text)
        self.assertIn("If you skip", text)

    def test_tutorial_steps_complete(self):
        """Pure check: the tutorial carries the lab URL, the ID
        location, the resume command and the skip note -- and keeps
        the old dict keys the report relies on."""
        spec = factory.TYPE_SPECS["other"]["objects"][0]
        instr = render_manual_instruction(
            "amp", "other", spec,
            attempts=["[CPT] CPT foogallery failed: HTTP 404"],
            lab_url="http://127.0.0.1:8080")
        self.assertEqual(instr["resume_command"], "wp-audit retest amp")
        self.assertIn("WP-AUDIT-FACTORY-OBJECT", instr["canary"])
        text = format_manual_instruction(instr)
        self.assertIn("http://127.0.0.1:8080/wp-admin/", text)
        self.assertIn("post.php?post=", text)
        self.assertIn("wp-audit retest amp", text)
        self.assertIn("If you skip", text)
        self.assertIn("HTTP 404", text)

    def test_cpt_candidates_empty_keywords_match_all(self):
        """A keyword-less spec (other) treats every CPT the plugin
        registers as its object -- otherwise the discovery fallback
        could never try any of them."""
        spec = factory.TYPE_SPECS["other"]["objects"][0]
        self.assertEqual(
            _cpt_candidates(spec, ["foogallery", "my_log"]),
            ["foogallery", "my_log"])


if __name__ == "__main__":
    unittest.main()
