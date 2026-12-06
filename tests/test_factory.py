"""Unit tests for wpaudit/factory.py (v1.1 Task 3b).

SAFE tests only: pure functions with DUMMY data and temp dirs.
Nothing here sends a request to any lab, downloads anything, or runs
an audit/probe/exploit. Lab-touching functions (_try_rest_create,
_try_ajax_create, ensure_type_fixtures) are NOT exercised here — they
are verified end-to-end on the lab by the user.

Run:  python3 -m unittest tests.test_factory -v   (from repo root)
"""

import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import factory
from wpaudit.factory import (
    TYPE_SPECS,
    _ajax_success,
    _candidate_score,
    _cpt_candidates,
    _extract_created_id,
    _ranked_entries,
    cache_key,
    canary_for,
    discover_ajax_actions,
    discover_post_types,
    dummy_value,
    fields_payload,
    format_factory_report,
    format_manual_instruction,
    infer_fields,
    render_manual_instruction,
    type_spec,
)


class TestCanaryAndCacheKey(unittest.TestCase):
    def test_canary_for(self):
        self.assertEqual(canary_for("form"), "WP-AUDIT-FACTORY-FORM")
        self.assertEqual(canary_for("shop_order"),
                         "WP-AUDIT-FACTORY-SHOP-ORDER")
        self.assertTrue(canary_for("form").startswith("WP-AUDIT-FACTORY-"))

    def test_cache_key(self):
        self.assertEqual(cache_key("my-plugin", "form", "form"),
                         "factory:my-plugin:form:form")
        self.assertNotEqual(cache_key("a", "form", "form"),
                            cache_key("b", "form", "form"))


class TestDummyValue(unittest.TestCase):
    def test_email(self):
        self.assertEqual(dummy_value("user_email"), "dummy@lab.local")
        self.assertEqual(dummy_value("email"), "dummy@lab.local")

    def test_price(self):
        self.assertEqual(dummy_value("regular_price"), "9.99")
        self.assertEqual(dummy_value("amount"), "9.99")

    def test_int_fields(self):
        self.assertEqual(dummy_value("product_id"), 1)
        self.assertEqual(dummy_value("quantity"), 1)
        self.assertEqual(dummy_value("count"), 1)

    def test_url(self):
        self.assertEqual(dummy_value("redirect_url"),
                         "https://lab.local/test")
        self.assertEqual(dummy_value("website"), "https://lab.local/test")

    def test_title_uses_canary(self):
        value = dummy_value("form_title", "WP-AUDIT-FACTORY-FORM")
        self.assertIn("WP-AUDIT-FACTORY-FORM", value)

    def test_fallback(self):
        self.assertEqual(dummy_value("whatever"), "test")
        self.assertEqual(dummy_value(""), "test")

    def test_no_real_data(self):
        # Every dummy value must be lab-only: no real-looking domain.
        for name in ("email", "url", "title", "name", "price", "phone"):
            value = str(dummy_value(name))
            self.assertNotIn("gmail", value)
            self.assertNotIn("example.com", value)


class TestInferFields(unittest.TestCase):
    HANDLER = """function save_my_form() {
        $title = sanitize_text_field($_POST['form_title']);
        $email = sanitize_email($_POST['notify_email']);
        $price = floatval($_POST['regular_price']);
        $count = intval($_REQUEST['quantity']);
        if (isset($_FILES['attachment'])) {
            $file = $_FILES['attachment'];
        }
        $other = $request->get_param('course_id');
        $data = json_decode(file_get_contents('php://input'), true);
        $label = $data['label'];
        $when = filter_input(INPUT_POST, 'start_date');
    }"""

    def test_post_and_request_keys(self):
        fields = infer_fields(self.HANDLER)
        names = [f["name"] for f in fields]
        for expected in ("form_title", "notify_email", "regular_price",
                         "quantity", "course_id", "label", "start_date"):
            self.assertIn(expected, names)

    def test_file_field(self):
        fields = infer_fields(self.HANDLER)
        by_name = {f["name"]: f for f in fields}
        self.assertEqual(by_name["attachment"]["kind"], "file")
        self.assertEqual(by_name["attachment"]["source"], "file")

    def test_kinds(self):
        fields = infer_fields(self.HANDLER)
        by_name = {f["name"]: f for f in fields}
        self.assertEqual(by_name["notify_email"]["kind"], "email")
        self.assertEqual(by_name["regular_price"]["kind"], "string")
        self.assertEqual(by_name["course_id"]["kind"], "int")
        self.assertEqual(by_name["quantity"]["kind"], "int")

    def test_no_duplicates(self):
        code = "$a = $_POST['x']; $b = $_POST['x']; $c = $_GET['x'];"
        self.assertEqual(len(infer_fields(code)), 1)

    def test_empty(self):
        self.assertEqual(infer_fields(""), [])
        self.assertEqual(infer_fields(None), [])

    def test_fields_payload_skips_files(self):
        fields = infer_fields(self.HANDLER)
        payload, skipped = fields_payload(fields, "WP-AUDIT-FACTORY-FORM")
        self.assertNotIn("attachment", payload)
        self.assertIn("attachment", skipped)
        self.assertEqual(payload["notify_email"], "dummy@lab.local")
        self.assertEqual(payload["course_id"], 1)


class TestCandidateScoring(unittest.TestCase):
    def test_create_plus_object(self):
        self.assertEqual(
            _candidate_score("create_form", ("form",)), 4)
        self.assertEqual(
            _candidate_score("save_product", ("product",)), 4)

    def test_create_only(self):
        self.assertEqual(_candidate_score("save_settings", ("form",)), 2)

    def test_no_create_keyword(self):
        self.assertEqual(_candidate_score("list_forms", ("form",)), 0)
        self.assertEqual(_candidate_score("get_form", ("form",)), 0)

    def test_cpt_no_create_needed(self):
        self.assertEqual(
            _candidate_score("lp_course", ("course",),
                             require_create=False), 2)
        self.assertEqual(
            _candidate_score("unrelated", ("course",),
                             require_create=False), 0)

    def test_ranked_entries(self):
        entries = [
            {"type": "rest", "name": "/my/v1/forms",
             "callback": "list_forms"},
            {"type": "rest", "name": "/my/v1/create-form",
             "callback": "create_form"},
            {"type": "ajax-auth", "name": "save_form",
             "callback": "save_form"},
            {"type": "shortcode", "name": "my_form",
             "callback": "render"},
        ]
        spec = {"keywords": ("form",)}
        ranked = _ranked_entries(entries, spec, ("rest",))
        self.assertEqual(len(ranked), 1)
        self.assertEqual(ranked[0]["name"], "/my/v1/create-form")
        ranked_ajax = _ranked_entries(entries, spec, ("ajax-auth",))
        self.assertEqual(len(ranked_ajax), 1)
        self.assertEqual(ranked_ajax[0]["name"], "save_form")


class TestDiscovery(unittest.TestCase):
    def _write_plugin(self, tmpdir, files):
        for rel, content in files.items():
            path = os.path.join(tmpdir, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(content)

    def test_discover_post_types(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write_plugin(tmp, {
                "includes/cpt.php": (
                    "register_post_type('my_form', array());\n"
                    "register_post_type( \"my_course\" , array());\n"
                    "// register_post_type('commented_out', array());\n"),
                "readme.txt": "register_post_type('not_php', array());\n",
            })
            found = discover_post_types(tmp)
            self.assertIn("my_form", found)
            self.assertIn("my_course", found)
            # A commented-out call still matches the regex (source scan
            # is a heuristic); a non-PHP file must not match.
            self.assertNotIn("not_php", found)

    def test_discover_post_types_missing_dir(self):
        self.assertEqual(discover_post_types("/nonexistent/dir"), [])
        self.assertEqual(discover_post_types(None), [])

    def test_discover_ajax_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write_plugin(tmp, {
                "admin.php": (
                    "add_action('wp_ajax_create_form', "
                    "'my_create_form');\n"
                    "add_action('wp_ajax_nopriv_submit', 'x');\n"
                    "add_action('wp_ajax_save_form', "
                    "array($this, 'save_form'));\n"),
            })
            found = discover_ajax_actions(tmp)
            actions = {f["action"]: f for f in found}
            self.assertIn("create_form", actions)
            self.assertIn("save_form", actions)
            # nopriv actions are not creation handlers for the factory.
            self.assertNotIn("submit", actions)

    def test_cpt_candidates_order(self):
        spec = {"keywords": ("form",),
                "cpt_candidates": ["wpcf7_contact_form", "wpforms"]}
        ordered = _cpt_candidates(spec, ["my_form", "unrelated_type"])
        self.assertEqual(ordered[0], "my_form")
        self.assertIn("wpcf7_contact_form", ordered)
        self.assertNotIn("unrelated_type", ordered)


class TestTypeSpecs(unittest.TestCase):
    def test_all_16_profile_types_covered(self):
        import json
        profiles_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data", "plugin_profiles.json")
        with open(profiles_path, encoding="utf-8") as handle:
            profiles = json.load(handle)["profiles"]
        for profile_type in profiles:
            self.assertIn(profile_type, TYPE_SPECS,
                          "factory has no spec for type %r" % profile_type)

    def test_no_forbidden_strings(self):
        # Public-tool rule: English only, no personal names, no
        # phone-runtime mentions in user-facing content.
        import re as _re
        blob = open(os.path.abspath(factory.__file__),
                    encoding="utf-8").read()
        lowered = blob.lower()
        self.assertNotIn("arief", lowered)
        for word in ("termux", "proot", "android"):
            self.assertNotIn(word, lowered,
                             "factory.py mentions %r" % word)
        # Non-ASCII (Indonesian) strings must not appear.
        non_ascii = [c for c in blob if ord(c) > 127]
        self.assertEqual(non_ascii, [], "non-ASCII chars in factory.py")

    def test_not_applicable_types_have_no_objects(self):
        for ptype in ("analytics", "cache", "duplicate-clone", "security",
                      "seo", "smtp-mail"):
            spec = type_spec(ptype)
            self.assertEqual(spec["objects"], [])
            self.assertTrue(spec.get("not_applicable_reason"))

    def test_builder_types_have_objects(self):
        for ptype in ("form", "ecommerce", "lms", "membership",
                      "gallery-media", "page-builder", "redirect",
                      "social-feed"):
            self.assertTrue(type_spec(ptype)["objects"],
                            "%s should have a builder" % ptype)

    def test_manual_only_types(self):
        for ptype in ("backup-migration", "other"):
            objects = type_spec(ptype)["objects"]
            self.assertTrue(objects)
            self.assertTrue(all(o.get("automation") == "none"
                                for o in objects))

    def test_unknown_type_falls_back_to_other(self):
        self.assertIs(type_spec("nonsense"), TYPE_SPECS["other"])
        self.assertIs(type_spec(None), TYPE_SPECS["other"])

    def test_every_object_has_manual_fields(self):
        for ptype, spec in TYPE_SPECS.items():
            for obj in spec["objects"]:
                self.assertTrue(obj.get("admin_screen"),
                                "%s/%s needs admin_screen"
                                % (ptype, obj.get("key")))
                self.assertTrue(obj.get("manual_fields"),
                                "%s/%s needs manual_fields"
                                % (ptype, obj.get("key")))
                self.assertTrue(obj.get("label"))


class TestManualInstruction(unittest.TestCase):
    def test_render_and_format(self):
        spec = type_spec("form")["objects"][0]
        instr = render_manual_instruction(
            "contact-form-7", "form", spec,
            attempts=["REST /wp-json/wp/v2/wpcf7_contact_form -> HTTP 404"])
        self.assertEqual(instr["resume_command"],
                         "wp-audit retest contact-form-7")
        self.assertIn("WP-AUDIT-FACTORY-FORM", instr["canary"])
        self.assertIn("Forms", instr["admin_screen"])
        text = format_manual_instruction(instr)
        self.assertIn("wp-audit retest contact-form-7", text)
        self.assertIn("HTTP 404", text)
        self.assertIn("WP-AUDIT-FACTORY-FORM", text)

    def test_format_factory_report(self):
        result = {
            "plugin_type": "form",
            "objects": {
                "form": {"key": "form", "label": "form",
                         "id": 12, "created": True, "reused": False,
                         "method": "rest-cpt"},
            },
            "manual": [],
            "not_applicable": [],
        }
        text = format_factory_report(result)
        self.assertIn("id 12", text)
        self.assertIn("rest-cpt", text)
        empty = {"plugin_type": "seo", "objects": {},
                 "manual": [],
                 "not_applicable": [{"reason": "no object needed"}]}
        self.assertIn("no object needed",
                      format_factory_report(empty))


class TestAjaxAndRestAnswers(unittest.TestCase):
    def test_extract_created_id(self):
        self.assertEqual(_extract_created_id({"id": 5}), 5)
        self.assertEqual(_extract_created_id({"data": {"id": 7}}), 7)
        self.assertEqual(_extract_created_id({"data": {"form_id": 9}}), 9)
        self.assertIsNone(_extract_created_id({"code": "rest_no_route"}))
        self.assertIsNone(_extract_created_id({}))
        self.assertIsNone(_extract_created_id("not a dict"))

    def test_ajax_success(self):
        self.assertEqual(_ajax_success('{"success":true,"data":{"id":3}}'),
                         (True, 3))
        self.assertEqual(_ajax_success('{"success":true,"data":{}}'),
                         (True, None))
        self.assertEqual(_ajax_success('{"success":false}'), (False, None))
        self.assertEqual(_ajax_success("0"), (False, None))
        self.assertEqual(_ajax_success("-1"), (False, None))
        self.assertEqual(_ajax_success(""), (False, None))
        self.assertEqual(_ajax_success("42"), (True, 42))
        self.assertEqual(_ajax_success("<html>not json</html>"),
                         (False, None))


class TestDummyPng(unittest.TestCase):
    def test_png_header(self):
        self.assertTrue(factory.DUMMY_PNG_BYTES.startswith(
            b"\x89PNG\r\n\x1a\n"))
        self.assertTrue(len(factory.DUMMY_PNG_BYTES) > 0)
        self.assertTrue(factory.DUMMY_PNG_BYTES.endswith(b"\xaeB`\x82"))


class TestShortcodeFixtures(unittest.TestCase):
    """Seeded shortcode fixtures: pure content builders + mocked
    lab calls (no network, no lab)."""

    def test_canary(self):
        self.assertEqual(
            factory.shortcode_canary("demo_gallery"),
            "WP-AUDIT-FACTORY-SHORTCODE-DEMO-GALLERY")

    def test_default_content_carries_canary_attr(self):
        content = factory.shortcode_fixture_content("demo_gallery")
        self.assertTrue(content.startswith("[demo_gallery "))
        self.assertTrue(content.endswith("]"))
        self.assertIn('title="WP-AUDIT-FACTORY-SHORTCODE-DEMO-GALLERY"',
                      content)

    def test_explicit_attrs(self):
        content = factory.shortcode_fixture_content(
            "my_gallery", {"ids": "1,2", "columns": "3"})
        self.assertEqual(content, '[my_gallery ids="1,2" columns="3"]')

    def test_quotes_stripped_from_attr_values(self):
        content = factory.shortcode_fixture_content(
            "demo", {"title": 'say "hi"'})
        self.assertEqual(content, '[demo title="say hi"]')

    def test_brackets_stripped_from_name(self):
        self.assertEqual(
            factory.shortcode_fixture_content("[demo]"),
            '[demo title="WP-AUDIT-FACTORY-SHORTCODE-DEMO"]')

    def test_ensure_fixture_creates_when_missing(self):
        with mock.patch.object(factory, "_find_post_by_marker",
                               return_value=None) as find_mock, \
                mock.patch.object(factory, "_try_rest_create",
                                  return_value=(42, "REST ok")) as \
                create_mock:
            record = factory.ensure_shortcode_fixture(
                "http://127.0.0.1:8080", "/tmp/jar",
                "demo_gallery")
        self.assertEqual(record["id"], 42)
        self.assertTrue(record["created"])
        self.assertFalse(record["reused"])
        self.assertEqual(record["route"], "/wp-json/wp/v2/posts")
        self.assertIn("[demo_gallery ", record["content"])
        self.assertIn("WP-AUDIT-FACTORY-SHORTCODE-DEMO-GALLERY",
                      record["content"])
        find_mock.assert_called_once()
        create_mock.assert_called_once()
        route = create_mock.call_args[0][2]
        self.assertEqual(route, "/wp-json/wp/v2/posts")
        payload = create_mock.call_args[0][3]
        self.assertEqual(payload["status"], "publish")
        self.assertIn("[demo_gallery ", payload["content"])

    def test_ensure_fixture_reuses_existing(self):
        with mock.patch.object(factory, "_find_post_by_marker",
                               return_value=7) as find_mock, \
                mock.patch.object(factory, "_try_rest_create") as \
                create_mock:
            record = factory.ensure_shortcode_fixture(
                "http://127.0.0.1:8080", "/tmp/jar", "demo_gallery")
        self.assertEqual(record["id"], 7)
        self.assertTrue(record["reused"])
        self.assertFalse(record["created"])
        find_mock.assert_called_once()
        create_mock.assert_not_called()

    def test_ensure_fixture_failure_recorded_not_raised(self):
        with mock.patch.object(factory, "_find_post_by_marker",
                               return_value=None), \
                mock.patch.object(factory, "_try_rest_create",
                                  return_value=(None, "REST 404")):
            record = factory.ensure_shortcode_fixture(
                "http://127.0.0.1:8080", "/tmp/jar", "demo_gallery")
        self.assertIsNone(record["id"])
        self.assertFalse(record["created"])
        self.assertIn("404", record["detail"])

    def test_ensure_fixtures_plural_aggregates(self):
        made = {}

        def fake_fixture(lab_url, jar_path, name, attrs=None,
                         slug="", state=None):
            made[name] = True
            return {"key": "shortcode-%s" % name, "shortcode": name,
                    "id": len(made), "created": True, "reused": False,
                    "canary": factory.shortcode_canary(name),
                    "route": "/wp-json/wp/v2/posts", "detail": "",
                    "attempts": []}
        with mock.patch.object(factory, "ensure_shortcode_fixture",
                               side_effect=fake_fixture):
            fixtures = factory.ensure_shortcode_fixtures(
                "http://127.0.0.1:8080", "/tmp/jar",
                ["demo_gallery", "demo_form"])
        self.assertEqual(set(fixtures), {"demo_gallery", "demo_form"})
        self.assertEqual(fixtures["demo_gallery"]["id"], 1)
        self.assertEqual(fixtures["demo_form"]["id"], 2)

    def test_non_localhost_refused(self):
        with self.assertRaises(ValueError):
            factory.ensure_shortcode_fixture(
                "https://example.com", "/tmp/jar", "demo_gallery")


class TestNormalizeRestRoute(unittest.TestCase):
    """Factory REST attempts used to 404 for two independent reasons:
    the bare entry name went into the URL without the /wp-json/ prefix,
    and WP regex groups ((?P<id>[\\d]+)) went in verbatim."""

    def test_bare_name_gets_prefix(self):
        self.assertEqual(
            factory._normalize_rest_route("redirection/v1/redirect"),
            "/wp-json/redirection/v1/redirect")

    def test_regex_groups_cleaned(self):
        self.assertEqual(
            factory._normalize_rest_route(
                "redirection/v1/redirect/(?P<id>[\\d]+)"),
            "/wp-json/redirection/v1/redirect/1")
        self.assertEqual(
            factory._normalize_rest_route(
                "/$api_namespace/import/file/(?P<group_id>\\d+)"),
            "/wp-json/$api_namespace/import/file/1")

    def test_full_path_unchanged(self):
        self.assertEqual(
            factory._normalize_rest_route("/wp-json/wp/v2/posts"),
            "/wp-json/wp/v2/posts")

    def test_enum_group_uses_first_branch(self):
        # (?P<bulk>delete|enable|...) -- "1" is not a valid value for
        # an enum, so bulk routes 404d. The first branch is used.
        self.assertEqual(
            factory._normalize_rest_route(
                "redirection/v1/bulk/redirect/(?P<bulk>delete|enable|disable|reset)"),
            "/wp-json/redirection/v1/bulk/redirect/delete")


class TestExtractCreatedIdList(unittest.TestCase):
    """Some create handlers return the whole collection, not the new
    object (Redirection's route_create returns the redirect list).
    Only the item MATCHING the expectation counts: the old code took
    the highest id, so a POST that merely returned the current list
    (e.g. route_create called without a ``url``) was counted as a
    creation of somebody else's object."""

    def test_list_matches_by_expect(self):
        self.assertEqual(
            factory._extract_created_id(
                [{"id": 3, "url": "/old"},
                 {"id": 7, "url": "/wp-audit-redirect-test"}],
                expect={"url": "/wp-audit-redirect-test"}),
            7)

    def test_list_no_match_is_none(self):
        self.assertIsNone(factory._extract_created_id(
            [{"id": 3, "url": "/old"}],
            expect={"url": "/wp-audit-redirect-test"}))

    def test_list_without_expect_is_none(self):
        # A list with no expectation proves nothing -- not even the
        # highest id (it may be another object's).
        self.assertIsNone(factory._extract_created_id(
            [{"id": 3, "url": "/old"},
             {"id": 7, "url": "/wp-audit-redirect-test"}]))

    def test_empty_list_is_none(self):
        self.assertIsNone(factory._extract_created_id([]))

    def test_dict_still_works(self):
        self.assertEqual(factory._extract_created_id({"id": 5}), 5)
        self.assertEqual(
            factory._extract_created_id({"data": {"id": 6}}), 6)


class TestCandidateScoreMethods(unittest.TestCase):
    """A REST route that accepts POST is create-capable by method, not
    just by name -- otherwise POST /redirection/v1/redirect scores 0
    (no create keyword in its name) and is never tried."""

    def test_post_route_scores_without_create_keyword(self):
        obj = ("redirect", "rule")
        self.assertEqual(
            factory._candidate_score("redirection/v1/redirect", obj,
                                     require_create=True,
                                     methods=["GET"]),
            0)
        self.assertEqual(
            factory._candidate_score("redirection/v1/redirect", obj,
                                     require_create=True,
                                     methods=["GET", "POST"]),
            4)

    def test_redirect_outranks_import(self):
        obj_spec = factory.TYPE_SPECS["redirect"]["objects"][0]
        entries = [
            {"type": "rest", "name": "redirection/v1/import/plugin",
             "methods": ["GET"]},
            {"type": "rest", "name": "redirection/v1/redirect",
             "methods": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
            {"type": "rest",
             "name": "redirection/v1/import/file/1",
             "methods": ["POST"]},
        ]
        ranked = factory._ranked_entries(entries, obj_spec, ("rest",))
        self.assertEqual(ranked[0]["name"], "redirection/v1/redirect")


class TestRedirectSpecCandidates(unittest.TestCase):
    def test_redirection_candidate_present(self):
        obj_spec = factory.TYPE_SPECS["redirect"]["objects"][0]
        candidates = obj_spec.get("rest_candidates") or []
        self.assertEqual(len(candidates), 1)
        cand = candidates[0]
        self.assertEqual(cand["route"],
                         "/wp-json/redirection/v1/redirect")
        payload = cand["payload"]
        self.assertEqual(payload["url"], "/wp-audit-redirect-test")
        self.assertEqual(payload["action_data"], {"url": "/"})
        self.assertEqual(payload["action_code"], 301)
        # group_id is no longer hardcoded: the setup step creates (or
        # reuses) a group first and threads its id in here.
        self.assertEqual(payload["group_id"], "{setup.group_id}")
        self.assertIn("WP-AUDIT-FACTORY-RULE", payload["title"])
        setup = obj_spec.get("setup_candidates") or []
        self.assertEqual(len(setup), 1)
        self.assertEqual(setup[0]["route"],
                         "/wp-json/redirection/v1/group")
        self.assertEqual(setup[0]["capture"], "group_id")


class _StubRedirectHandler(http.server.BaseHTTPRequestHandler):
    """Mimics the lab pages the redirect create touches.

    GET  /wp-admin/index.php -> 200 + wpApiSettings nonce (the REST
         nonce _rest reads before every call).
    GET  /wp-json/redirection/v1/group -> 200 + the group LIST
         (the setup step's lookup).
    POST /wp-json/redirection/v1/group -> 200 + the group LIST with
         the new group (id 4) in it -- Red_Group::create has no
         duplicate-name check, so the stub dedupes by name itself.
    POST /wp-json/redirection/v1/redirect -> 200 + the redirect LIST
         (what Redirection's route_create actually returns), with the
         new rule (id 7) in it.
    Anything else -> 404 + {}.
    """
    seen = []
    groups = []

    def log_message(self, *args):
        pass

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
        if self.path == "/wp-json/redirection/v1/group":
            data = json.dumps(_StubRedirectHandler.groups).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_response(404)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        _StubRedirectHandler.seen.append(
            (self.path, json.loads(raw or b"{}")))
        if self.path == "/wp-json/redirection/v1/group":
            payload = json.loads(raw or b"{}")
            name = payload.get("name") or ""
            existing = [g for g in _StubRedirectHandler.groups
                        if g.get("name") == name]
            if not existing:
                _StubRedirectHandler.groups.append(
                    {"id": 4, "name": name,
                     "moduleId": payload.get("moduleId")})
            data = json.dumps(_StubRedirectHandler.groups).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path == "/wp-json/redirection/v1/redirect":
            items = [
                {"id": 3, "url": "/old-page", "title": "old"},
                {"id": 7, "url": "/wp-audit-redirect-test",
                 "title": "wp-audit test redirect WP-AUDIT-FACTORY-RULE"},
            ]
            data = json.dumps(items).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_response(404)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")


class TestRedirectCreateEndToEnd(unittest.TestCase):
    """The full chain on a stub lab: the setup step creates (or reuses)
    the Redirection group first, the curated candidate POSTs the exact
    payload with that group's id, the list response yields the new
    rule id, and the record is created (no manual step)."""

    def _run(self, groups):
        server = http.server.HTTPServer(
            ("127.0.0.1", 0), _StubRedirectHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            _StubRedirectHandler.seen = []
            _StubRedirectHandler.groups = list(groups)
            lab_url = "http://127.0.0.1:%d" % port
            with tempfile.TemporaryDirectory() as tmp:
                jar = os.path.join(tmp, "cookies-admin.txt")
                spec = factory.TYPE_SPECS["redirect"]
                obj_spec = spec["objects"][0]
                record, manual = factory._ensure_one_object(
                    lab_url, jar, "redirection", "redirect", obj_spec,
                    [], [], None, {})
            return record, manual, list(_StubRedirectHandler.seen)
        finally:
            server.shutdown()
            server.server_close()

    def test_create_redirect_via_rest_candidate(self):
        record, manual, seen = self._run([])
        self.assertIsNone(manual)
        self.assertTrue(record["created"])
        self.assertEqual(record["id"], 7)
        self.assertEqual(record["route"],
                         "/wp-json/redirection/v1/redirect")
        self.assertEqual(record["method"], "rest-plugin")
        # Setup first: POST /group (name + moduleId), then the
        # redirect with the created group's id threaded in.
        self.assertEqual(len(seen), 2)
        group_path, group_payload = seen[0]
        self.assertEqual(group_path, "/wp-json/redirection/v1/group")
        self.assertEqual(group_payload["name"],
                         "wp-audit test group WP-AUDIT-FACTORY-RULE")
        self.assertEqual(group_payload["moduleId"], 1)
        path, payload = seen[1]
        self.assertEqual(path, "/wp-json/redirection/v1/redirect")
        self.assertEqual(payload["url"], "/wp-audit-redirect-test")
        self.assertEqual(payload["action_data"], {"url": "/"})
        self.assertEqual(payload["action_code"], 301)
        self.assertEqual(payload["group_id"], 4)
        self.assertTrue(any("id 4" in note for note in record["setup"]))

    def test_group_reused_when_it_already_exists(self):
        # The group is already there (lookup finds it by name): no
        # second group is created, the redirect still uses its id.
        groups = [{"id": 4,
                   "name": "wp-audit test group WP-AUDIT-FACTORY-RULE",
                   "moduleId": 1}]
        record, manual, seen = self._run(groups)
        self.assertIsNone(manual)
        self.assertTrue(record["created"])
        self.assertEqual(record["id"], 7)
        self.assertEqual(len(seen), 1)
        path, payload = seen[0]
        self.assertEqual(path, "/wp-json/redirection/v1/redirect")
        self.assertEqual(payload["group_id"], 4)
        self.assertTrue(any("already exists (id 4)" in note
                            for note in record["setup"]))


class TestFactoryReport(unittest.TestCase):
    """The factory report names the first error on the NOT-created
    line (so the log reader sees the cause without scrolling to the
    manual block) and shows the setup steps that ran."""

    def test_not_created_line_names_first_error(self):
        result = {
            "plugin_type": "redirect",
            "objects": {
                "rule": {"key": "rule",
                         "label": "redirect rule /wp-audit-redirect-test -> / (301)",
                         "id": None,
                         "setup": ["REST /wp-json/redirection/v1/group -> HTTP 200, id 4"]},
            },
            "shortcodes": {},
            "manual": [{
                "object_key": "rule",
                "object_label": "redirect rule /wp-audit-redirect-test -> / (301)",
                "plugin_type": "redirect",
                "slug": "redirection",
                "canary": "WP-AUDIT-FACTORY-RULE",
                "attempts": ["[known REST] REST /wp-json/redirection/v1/redirect -> HTTP 400 (redirect: Invalid group when creating redirect)"],
            }],
            "not_applicable": [],
        }
        report = factory.format_factory_report(result)
        self.assertIn("rule: NOT created -- first error: [known REST] REST "
                      "/wp-json/redirection/v1/redirect -> HTTP 400 "
                      "(redirect: Invalid group when creating redirect)",
                      report)
        self.assertIn("setup: REST /wp-json/redirection/v1/group -> HTTP 200, id 4",
                      report)


if __name__ == "__main__":
    unittest.main()
