"""Unit tests for the factory non-creatable-CPT fix (2026-12-07).

Root problem: the factory's CPT scan only read the slug from
register_post_type('slug', ...) and never read the args array, so
an internal type that cannot be created by hand -- e.g. a type
with 'create_posts' => 'do_not_allow' (created programmatically
only) or 'show_ui' => false (no admin UI) -- was treated as a
normal object. The REST create 404'd and the user got a MANUAL
STEP tutorial telling them to "Add New" an object that has no
Add New screen. Now the scan reads the args and skips such types,
and the audit records not_applicable instead.

A second trigger for the same symptom, fixed in the same round:
static analysis sometimes records a REST route as the raw PHP
fragment that builds it (e.g. $this->namespace/' . $this->rest_base
for a controller that builds its route dynamically). That is not a
route the factory can POST to -- the attempt fails with HTTP 0 and
produces a manual step for an object that cannot be created that
way. _ranked_entries now skips REST entries whose name is a PHP
expression rather than a route path.

SAFE tests only: a stub HTTP server on 127.0.0.1 (same pattern as
tests/test_factory_discovery.py), dummy data, temp dirs. Nothing
here touches a real lab or sends a request anywhere else.

Run:  python3 -m unittest tests.test_factory_cpt_creatable -v
       (from repo root)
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
    _ranked_entries,
    discover_post_types,
    format_factory_report,
    format_manual_instruction,
)


class _StubCreatableHandler(http.server.BaseHTTPRequestHandler):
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
        self._send_json(404, {"code": "rest_no_route"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        _StubCreatableHandler.seen.append(
            (self.path, json.loads(raw or b"{}")))
        if self.path == "/wp-json/wp/v2/foogallery":
            if _StubCreatableHandler.create_ok:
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


class TestFactoryCptCreatable(unittest.TestCase):
    def _run_fixtures(self, create_ok, php_source, entry_points=None):
        server = http.server.HTTPServer(
            ("127.0.0.1", 0), _StubCreatableHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            _StubCreatableHandler.seen = []
            _StubCreatableHandler.create_ok = create_ok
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
                    static_data={"entry_points":
                                 entry_points or []},
                    static_root=src, state={})
            return result, lab_url, list(_StubCreatableHandler.seen)
        finally:
            server.shutdown()
            server.server_close()

    def _scan(self, php_source):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "plugin.php"),
                      "w", encoding="utf-8") as handle:
                handle.write(php_source)
            excluded = []
            found = discover_post_types(tmp, excluded)
            return found, excluded

    def test_scan_excludes_create_posts_do_not_allow(self):
        """array() syntax, single quotes: the type is skipped and
        the reason is recorded."""
        php = ("<?php register_post_type('my_log', array("
               "'public' => false, "
               "'create_posts' => 'do_not_allow'));")
        found, excluded = self._scan(php)
        self.assertEqual(found, [])
        self.assertEqual(excluded, [{"slug": "my_log",
                                     "reason": "create_posts "
                                               "do_not_allow"}])

    def test_scan_excludes_create_posts_do_not_allow_brackets(self):
        """[] syntax, double quotes: same exclusion."""
        php = ('<?php register_post_type("audit_trail", ['
               '"public" => false, '
               '"create_posts" => "do_not_allow"]);')
        found, excluded = self._scan(php)
        self.assertEqual(found, [])
        self.assertEqual(excluded[0]["slug"], "audit_trail")
        self.assertEqual(excluded[0]["reason"],
                         "create_posts do_not_allow")

    def test_scan_includes_normal_public_cpt(self):
        """A normal public CPT is still discovered."""
        php = ("<?php register_post_type('foogallery', "
               "array('public' => true));")
        found, excluded = self._scan(php)
        self.assertEqual(found, ["foogallery"])
        self.assertEqual(excluded, [])

    def test_scan_excludes_show_ui_false(self):
        """An explicit 'show_ui' => false means no admin UI to
        create the type from, so it is skipped too."""
        php = ("<?php register_post_type('hidden_log', "
               "array('public' => false, 'show_ui' => false));")
        found, excluded = self._scan(php)
        self.assertEqual(found, [])
        self.assertEqual(excluded, [{"slug": "hidden_log",
                                     "reason": "show_ui false"}])

    def test_scan_mixed_creatable_and_not(self):
        """One file with a creatable and a non-creatable type:
        only the creatable one is returned."""
        php = ("<?php register_post_type('foogallery', "
               "array('public' => true)); "
               "register_post_type('my_log', array("
               "'create_posts' => 'do_not_allow'));")
        found, excluded = self._scan(php)
        self.assertEqual(found, ["foogallery"])
        self.assertEqual([item["slug"] for item in excluded],
                         ["my_log"])

    def test_non_creatable_only_cpt_is_not_applicable(self):
        """End to end: the only CPT is non-creatable, no POST REST
        route, no AJAX create action -- not_applicable, no manual
        step, and the report says why the type was skipped."""
        php = ("<?php register_post_type('my_log', array("
               "'public' => false, "
               "'create_posts' => 'do_not_allow'));")
        result, _lab_url, _seen = self._run_fixtures(True, php)
        self.assertEqual(result["manual"], [])
        self.assertEqual(len(result["not_applicable"]), 1)
        obj = result["objects"]["object"]
        self.assertTrue(obj.get("not_applicable"))
        self.assertIsNone(obj["id"])
        self.assertIn("my_log", obj["detail"])
        self.assertIn("create_posts do_not_allow", obj["detail"])
        self.assertIn("no lab object", obj["detail"])
        report = format_factory_report(result)
        self.assertIn("no lab object needed for this type", report)
        self.assertIn("skipped non-creatable CPT 'my_log'", report)
        self.assertNotIn("MANUAL STEP", report)

    def test_creatable_cpt_failure_still_gets_manual(self):
        """Regression guard (PR #6 behavior): a CREATABLE CPT whose
        REST create fails must still produce the manual tutorial."""
        php = ("<?php register_post_type('foogallery', "
               "array('public' => true));")
        result, lab_url, _seen = self._run_fixtures(False, php)
        self.assertEqual(len(result["manual"]), 1)
        instr = result["manual"][0]
        self.assertIn("foogallery", instr["object_label"])
        text = format_manual_instruction(instr)
        self.assertIn(lab_url + "/wp-admin/", text)
        self.assertIn("wp-audit retest amp", text)

    def test_ranked_entries_skips_dynamic_rest_route_name(self):
        """A REST entry whose name is a PHP expression (dynamic
        route built from $this->namespace) is not a create
        candidate, even with POST in its methods."""
        spec = factory.TYPE_SPECS["other"]["objects"][0]
        entries = [
            {"type": "rest",
             "name": "$this->namespace/' . $this->rest_base",
             "methods": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
            {"type": "rest",
             "name": "$this->namespace/validate-post-url",
             "methods": ["GET"]},
        ]
        self.assertEqual(_ranked_entries(entries, spec, ("rest",)),
                         [])

    def test_ranked_entries_keeps_real_post_route(self):
        """A real POST route still ranks as a create candidate."""
        spec = factory.TYPE_SPECS["other"]["objects"][0]
        entries = [
            {"type": "rest", "name": "myplugin/v1/items",
             "methods": ["POST"]},
        ]
        ranked = _ranked_entries(entries, spec, ("rest",))
        self.assertEqual(len(ranked), 1)
        self.assertEqual(ranked[0]["name"], "myplugin/v1/items")

    def test_amp_like_case_is_not_applicable(self):
        """The real AMP shape: its only CPT is registered via a
        class constant (so the scan never sees it) and its static
        entry points carry a dynamic POST route name. Neither may
        produce a manual step -- the result is not_applicable."""
        php = ("<?php class AMP_Validated_URL_Post_Type { "
               "const POST_TYPE_SLUG = 'amp_validated_url'; "
               "public static function register() { "
               "register_post_type(self::POST_TYPE_SLUG, array("
               "'public' => false, 'supports' => false, "
               "'create_posts' => 'do_not_allow')); } }")
        entries = [
            {"type": "rest",
             "name": "$this->namespace/' . $this->rest_base",
             "methods": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
            {"type": "rest",
             "name": "$this->namespace/validate-post-url",
             "methods": ["GET"]},
            {"type": "ajax-auth", "name": "dismiss-wp-pointer",
             "callback": ""},
        ]
        result, _lab_url, _seen = self._run_fixtures(True, php, entries)
        self.assertEqual(result["manual"], [])
        self.assertEqual(len(result["not_applicable"]), 1)
        obj = result["objects"]["object"]
        self.assertTrue(obj.get("not_applicable"))
        report = format_factory_report(result)
        self.assertIn("no lab object needed for this type", report)
        self.assertNotIn("MANUAL STEP", report)


if __name__ == "__main__":
    unittest.main()
