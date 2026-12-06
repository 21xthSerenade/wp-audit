"""Unit tests for JS bundle mining (wpaudit/jsmine.py).

Covers all 11 mining categories with dummy fixtures built in temp
dirs — no lab, no requests, no code execution. Mining only READS
files; the fixtures are fake plugin code written by the test itself.

Run:  python3 -m unittest tests.test_jsmine -v   (from repo root)
"""

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import fuzz as fuzz_mod
from wpaudit import jsmine as jsmine_mod
from wpaudit import probes as probes_mod
from wpaudit import static as static_mod

# --- Dummy fixtures (fake plugin code, written by the test) -----------

# One-line minified bundle: every category that lives in .js files.
MINIFIED_BUNDLE = (
    "/*! jQuery v3.4.1 */"
    "var myObj={ajax_url:\"https://example.com/wp-admin/admin-ajax.php\","
    "nonce:\"abc123\"};"
    "jQuery.post(ajaxurl,{action:\"my_ajax_action\",nonce:myObj.nonce});"
    "fetch(\"/wp-json/myplug/v1/items\").then(function(r){return r.json()});"
    "fetch(\"/wp-json/myplug/v1/items/1\",{headers:{\"X-WP-Nonce\":wpApiSettings.nonce}});"
    "document.getElementById(\"x\").innerHTML=location.hash.slice(1);"
    "window.addEventListener(\"message\",function(e){document.title=e.data;});"
    "var merged=Object.assign({},JSON.parse(location.search.slice(1)));"
    "location.href=location.search.slice(5);"
    "var apiKey=\"sk_live_FAKETESTKEY1234567\";"
    "var bearer=\"Bearer abcdefghij1234567890ABCDEFGH\";"
    "localStorage.setItem(\"auth_token\",tok);"
    "sessionStorage.setItem(\"ui_theme\",\"dark\");"
    "var checksum=\"abcdef0123456789abcdef0123456789\";"
    "var sock=new WebSocket(\"wss://example.com/socket\");"
    "axios.get(\"https://api.example.com/data\");"
    "if(user.isAdmin){makeAdmin(user.id);}"
    "console.log(\"debug-mode\",window.location.href);"
)

# PHP template: inline <script>, localize, external scripts, form.
PHP_TEMPLATE = """<?php
// Fake template: inline script + localize + CDN + form.
function myplug_render() {
    wp_localize_script('my-handle', 'myObj', array(
        'ajax_url' => admin_url('admin-ajax.php'),
        'user_email' => 'user@example.com',
        'nonce' => wp_create_nonce('my_nonce'),
    ));
    return '<div id="y"></div>'
        . '<script>document.getElementById("y").innerHTML = location.search;'
        . 'fetch(\\'/wp-json/myplug/v1/notes\\');</script>'
        . '<script src="https://cdn.example.com/lib.js"></script>'
        . '<script src="https://cdn.jsdelivr.net/npm/vue@2.6.11/dist/vue.min.js" '
        . 'integrity="sha384-abc123"></script>'
        . '<form action="/wp-admin/admin-post.php?action=my_form_action" '
        . 'method="post"><input type="submit"></form>';
}
"""

# Source map whose embedded original source hides a REST route + secret.
SOURCEMAP = {
    "version": 3,
    "sources": ["webpack://app/src/main.js"],
    "sourcesContent": [
        "fetch(\"/wp-json/myplug/v1/secret\");\n"
        "var token = \"ghp_FAKETESTTOKEN1234567890\";\n"
        "el.innerHTML = document.URL;\n"
    ],
    "names": [],
    "mappings": "AAAA",
}

# Safe patterns: must NOT be flagged (negative controls).
SAFE_BUNDLE = (
    "/*! jQuery v3.7.1 */"
    "document.getElementById(\"z\").textContent = location.hash.slice(1);"
    "var apiKey = \"your-api-key-here\";"
    "window.addEventListener(\"message\", function(e){"
    "  if(e.origin !== \"https://example.com\") return;"
    "  console.log(e.data);"
    "});"
    "var label = \"hello world\";"
)


def _write(root, rel_path, content):
    path = os.path.join(root, rel_path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


def _build_fixture(root, bundle=True, template=True, sourcemap=True,
                   safe=False):
    """Build a fake plugin dir in ``root``; return the js_discovered dict."""
    os.makedirs(os.path.join(root, "myplug"), exist_ok=True)
    if bundle:
        _write(root, "myplug/assets/app.min.js", MINIFIED_BUNDLE)
    if template:
        _write(root, "myplug/templates/page.php", PHP_TEMPLATE)
    if sourcemap:
        _write(root, "myplug/assets/app.min.js.map",
               json.dumps(SOURCEMAP))
    if safe:
        _write(root, "myplug/assets/safe.min.js", SAFE_BUNDLE)
    return jsmine_mod.mine_js(os.path.join(root, "myplug"))


class TestJsMineMinifiedBundle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-jsmine-")
        self.js = _build_fixture(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_files_mined(self):
        self.assertEqual(self.js["files_mined"], 1)
        self.assertEqual(self.js["inline_scripts"], 1)
        self.assertEqual(self.js["source_maps"], 1)

    def test_ajax_action_extracted(self):
        self.assertIn("my_ajax_action", self.js["ajax_actions"])
        ajax = [e for e in self.js["endpoints"]
                if e["kind"] == "ajax" and e["name"] == "my_ajax_action"]
        self.assertEqual(len(ajax), 1)
        self.assertEqual(ajax[0]["url"],
                         "/wp-admin/admin-ajax.php?action=my_ajax_action")

    def test_rest_routes_extracted(self):
        # From the bundle, the inline script, AND the source map.
        self.assertIn("myplug/v1/items", self.js["rest_routes"])
        self.assertIn("myplug/v1/notes", self.js["rest_routes"])
        self.assertIn("myplug/v1/secret", self.js["rest_routes"])

    def test_fetch_xhr_websocket_endpoints(self):
        kinds = {(e["kind"], e["name"]) for e in self.js["endpoints"]}
        self.assertIn(("websocket", "wss://example.com/socket"), kinds)
        self.assertIn(("http", "https://api.example.com/data"), kinds)

    def test_nonces_extracted(self):
        names = {n["name"] for n in self.js["nonces"]}
        self.assertIn("nonce", names)
        self.assertIn("wpApiSettings.nonce", names)
        self.assertIn("X-WP-Nonce", names)

    def test_dom_sink_high_confidence(self):
        sinks = [s for s in self.js["dom_sinks"]
                 if s["sink"] == "innerHTML"]
        self.assertTrue(sinks)
        self.assertTrue(all(s["user_controlled"] for s in sinks))
        self.assertTrue(all(s["confidence"] == "high" for s in sinks))
        self.assertTrue(any("location.hash" in (s["source"] or "")
                            for s in sinks))

    def test_postmessage_without_origin_check(self):
        listeners = self.js["postmessage"]
        self.assertEqual(len(listeners), 1)
        self.assertFalse(listeners[0]["has_origin_check"])

    def test_prototype_pollution_high_confidence(self):
        hits = [h for h in self.js["prototype_pollution"]
                if h["sink"] == "Object.assign"]
        self.assertTrue(hits)
        self.assertTrue(hits[0]["user_controlled"])

    def test_redirect_high_confidence(self):
        self.assertTrue(self.js["redirects"])
        self.assertTrue(all(r["user_controlled"]
                            for r in self.js["redirects"]))

    def test_secrets_split_by_confidence(self):
        high = [s for s in self.js["secrets"]
                if s["confidence"] == "high"]
        low = [s for s in self.js["secrets"]
               if s["confidence"] == "low"]
        high_kinds = {s["kind"] for s in high}
        self.assertIn("stripe-live-key", high_kinds)
        self.assertIn("github-token", high_kinds)
        self.assertIn("bearer-token", high_kinds)
        # A bare hex string is a lead only — never a high-confidence key.
        self.assertTrue(any(s["kind"] == "bare-hex" for s in low))
        # Placeholders are dropped entirely.
        self.assertFalse(any("your-api-key" in s["value"]
                             for s in self.js["secrets"]))

    def test_secret_snippet_redacted(self):
        for secret in self.js["secrets"]:
            if secret["confidence"] != "high":
                continue
            self.assertNotIn(secret["value"], secret["snippet"])
            self.assertIn(secret["redacted"], secret["snippet"])

    def test_vulnerable_jquery_flagged(self):
        libs = [lib for lib in self.js["libraries"]
                if lib["name"] == "jquery"]
        self.assertEqual(len(libs), 1)
        self.assertEqual(libs[0]["version"], "3.4.1")
        self.assertTrue(libs[0]["vulnerable"])
        self.assertIn("CVE-2020-11022", libs[0]["cve"])

    def test_sensitive_storage(self):
        storage = [s for s in self.js["sensitive_data"]
                   if s["kind"] == "storage" and s["sensitive_key"]]
        self.assertTrue(any("auth_token" in s["detail"] for s in storage))
        # A theme preference is recorded but not sensitive.
        plain = [s for s in self.js["sensitive_data"]
                 if "ui_theme" in s["detail"]]
        self.assertTrue(plain)
        self.assertFalse(plain[0]["sensitive_key"])

    def test_logic_flaws(self):
        kinds = {f["kind"] for f in self.js["logic_flaws"]}
        self.assertIn("client-role-check", kinds)
        self.assertIn("hidden-admin", kinds)

    def test_third_party_sri_split(self):
        third = self.js["third_party"]
        no_sri = [t for t in third
                  if t["src"] == "https://cdn.example.com/lib.js"]
        with_sri = [t for t in third if "jsdelivr" in t["src"]]
        self.assertTrue(no_sri)
        self.assertFalse(no_sri[0]["has_sri"])
        self.assertTrue(with_sri)
        self.assertTrue(with_sri[0]["has_sri"])


class TestJsMineInlinePhpAndSourcemap(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-jsmine-")
        self.js = _build_fixture(self.tmp, bundle=False)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_inline_script_mined(self):
        self.assertEqual(self.js["inline_scripts"], 1)
        self.assertIn("myplug/v1/notes", self.js["rest_routes"])
        sinks = [s for s in self.js["dom_sinks"]
                 if s["sink"] == "innerHTML"]
        self.assertTrue(sinks)
        # The inline-script sink is reported at the PHP line of the
        # <script> tag; the source map's original source contributes
        # its own sink under a virtual map::source file.
        self.assertTrue(any(s["file"].endswith("templates/page.php")
                            for s in sinks))
        self.assertTrue(any("::" in s["file"] for s in sinks))

    def test_form_admin_post_endpoint(self):
        posts = [e for e in self.js["endpoints"]
                 if e["kind"] == "admin-post"
                 and e["name"] == "my_form_action"]
        self.assertEqual(len(posts), 1)

    def test_localize_object_and_pii(self):
        self.assertEqual(len(self.js["localized"]), 1)
        self.assertEqual(self.js["localized"][0]["object"], "myObj")
        self.assertIn("user_email",
                      self.js["localized"][0]["pii_keys"])
        localize_hits = [s for s in self.js["sensitive_data"]
                         if s["kind"] == "localize"]
        self.assertTrue(localize_hits)

    def test_sourcemap_resolves_original_sources(self):
        self.assertEqual(self.js["source_maps"], 1)
        detail = self.js["source_maps_detail"][0]
        self.assertEqual(detail["source_count"], 1)
        self.assertTrue(detail["has_sources_content"])
        self.assertIn("webpack://app/src/main.js", detail["sources"])
        # The REST route + secret hidden in the ORIGINAL source are
        # found and labelled with the virtual map::source file.
        self.assertIn("myplug/v1/secret", self.js["rest_routes"])
        gh = [s for s in self.js["secrets"]
              if s["kind"] == "github-token"]
        self.assertTrue(gh)
        self.assertIn("::", gh[0]["file"])


class TestJsMineSafePatterns(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-jsmine-safe-")
        self.js = _build_fixture(self.tmp, bundle=False, template=False,
                                 sourcemap=False, safe=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_textcontent_is_not_a_sink(self):
        self.assertEqual(self.js["dom_sinks"], [])

    def test_placeholder_is_not_a_secret(self):
        self.assertEqual(self.js["secrets"], [])

    def test_origin_checked_listener_is_not_a_finding(self):
        self.assertEqual(len(self.js["postmessage"]), 1)
        self.assertTrue(self.js["postmessage"][0]["has_origin_check"])
        self.assertEqual(jsmine_mod.js_findings(self.js), [])

    def test_safe_jquery_not_flagged(self):
        libs = [lib for lib in self.js["libraries"]
                if lib["name"] == "jquery"]
        self.assertEqual(len(libs), 1)
        self.assertEqual(libs[0]["version"], "3.7.1")
        self.assertFalse(libs[0]["vulnerable"])


class TestJsMineStaticIntegration(unittest.TestCase):
    """Endpoints land in static.json in probe-plan format; findings
    land in the findings list the probe-plan builder reads."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wp-audit-jsmine-int-")
        plugin_dir = os.path.join(self.tmp, "myplug")
        _write(self.tmp, "myplug/myplug.php",
               "<?php\n/*\nPlugin Name: MyPlug\n*/\n"
               "add_action('wp_ajax_my_php_action', 'my_php_handler');\n"
               "function my_php_handler() { echo 'ok'; }\n")
        _write(self.tmp, "myplug/assets/app.min.js", MINIFIED_BUNDLE)
        _write(self.tmp, "myplug/templates/page.php", PHP_TEMPLATE)
        self.plugin_dir = plugin_dir
        self.result = static_mod.analyze(plugin_dir)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_js_discovered_section_present(self):
        js = self.result["js_discovered"]
        self.assertEqual(js["files_mined"], 1)
        self.assertIn("my_ajax_action", js["ajax_actions"])
        self.assertIn("myplug/v1/items", js["rest_routes"])

    def test_js_endpoints_are_static_entry_points(self):
        entries = {(e["type"], e["name"]): e
                   for e in self.result["entry_points"]}
        ajax = entries.get(("ajax-auth", "my_ajax_action"))
        self.assertIsNotNone(ajax)
        self.assertTrue(ajax["js_discovered"])
        self.assertEqual(ajax["source"], "js")
        self.assertEqual(ajax["role"], "subscriber")
        rest = entries.get(("rest", "myplug/v1/items"))
        self.assertIsNotNone(rest)
        self.assertEqual(rest["role"], "unauthenticated")
        admin_post = entries.get(("admin-post", "my_form_action"))
        self.assertIsNotNone(admin_post)
        # The PHP-registered action is NOT duplicated by the JS miner.
        php_ajax = entries.get(("ajax-auth", "my_php_action"))
        self.assertIsNotNone(php_ajax)
        self.assertFalse(php_ajax.get("js_discovered"))

    def test_fuzz_plan_targets_js_endpoints(self):
        plan = fuzz_mod.plan_fuzz(self.result)
        targets = {(t["kind"], t.get("action") or t.get("route"))
                   for t in plan["targets"]}
        self.assertIn(("ajax", "my_ajax_action"), targets)
        self.assertIn(("rest", "/wp-json/myplug/v1/items"), targets)

    def test_js_findings_are_candidates(self):
        js_kinds = {"sink-dom", "js-secret", "js-logic-flaw",
                    "js-open-redirect", "js-sensitive-data", "js-vuln-lib"}
        js_findings = [f for f in self.result["findings"]
                       if f["kind"] in js_kinds]
        self.assertTrue(js_findings)
        self.assertTrue(all(f["status"] == "candidate"
                            for f in js_findings))
        kinds = {f["kind"] for f in js_findings}
        self.assertIn("sink-dom", kinds)
        self.assertIn("js-secret", kinds)
        self.assertIn("js-vuln-lib", kinds)
        # Low-confidence hits never become findings.
        self.assertFalse(any("bare-hex" in f["title"]
                             for f in js_findings))

    def test_probe_plan_picks_up_sink_dom(self):
        plan = probes_mod.build_plan(
            "other", self.result["findings"], {"priority_vectors": []})
        ids = {p["id"] for p in plan}
        # sink-dom is mapped in probes.py _KIND_TO_PROBES — no
        # probes.py change needed for these three.
        self.assertIn("dom-postmessage-origin", ids)
        self.assertIn("dom-prototype-pollution", ids)
        self.assertIn("dom-post-param", ids)
        # NOTE: dom-xss-hash is NOT in the sink-dom mapping (it is
        # reached via sink-echo / the xss vector). Adding it for
        # hash-fed JS sinks is a probes-owner integration point —
        # see docs/wiki/Audit-stages.md.

    def test_counts_include_js(self):
        counts = self.result["counts"]
        self.assertEqual(counts["js_files"], 1)
        self.assertGreater(counts["js_endpoints"], 0)
        self.assertGreater(counts["js_findings"], 0)


class TestJsMineGoldenTarget(unittest.TestCase):
    """The golden fixture's DOM XSS bug (G17, inline <script> with
    innerHTML = location.hash) is now caught statically by JS mining —
    see the manifest update for G17."""

    def test_dom_xss_caught(self):
        fixture = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data", "golden-target")
        result = static_mod.analyze(fixture)
        found = {(f["kind"], f["file"], f["line"])
                 for f in result["findings"]}
        self.assertIn(("sink-dom", "includes/dom-xss.php", 19), found)


class TestJsProbeMappings(unittest.TestCase):
    """Probe-plan mappings for the JS miner's finding kinds.

    (a) sink-dom -> dom-xss-hash (hash-fed sinks).
    (b) js-secret -> secret-exposure (generic manual-verification probe).
    (c) js-open-redirect -> open-redirect (generic browser-proof probe).
    (d) js-vuln-lib -> Stage 3 OSV result (deps.js_vuln_lib_to_osv),
        NOT a Stage 2 probe.
    All with dummy findings only — no lab, no network.
    """

    def _finding(self, kind, title="dummy"):
        return {"id": "F1", "kind": kind, "title": title, "file": "a.js",
                "line": 1, "role": "unauthenticated",
                "status": "candidate"}

    def _plan_ids(self, findings):
        plan = probes_mod.build_plan("other", findings, {"vectors": []})
        return [p["id"] for p in plan]

    def test_sink_dom_maps_to_dom_xss_hash(self):
        ids = self._plan_ids([self._finding("sink-dom")])
        self.assertIn("dom-xss-hash", ids)
        # The generic DOM probes are still there too.
        self.assertIn("dom-post-param", ids)
        self.assertIn("dom-postmessage-origin", ids)

    def test_js_secret_maps_to_secret_exposure_probe(self):
        ids = self._plan_ids([self._finding("js-secret")])
        self.assertIn("secret-exposure", ids)
        probe = probes_mod.load_library()["secret-exposure"]
        self.assertEqual(probe["evaluation"], "manual")
        self.assertEqual(probe["source"], "builtin")

    def test_js_open_redirect_maps_to_generic_open_redirect(self):
        ids = self._plan_ids([self._finding("js-open-redirect")])
        self.assertIn("open-redirect", ids)
        probe = probes_mod.load_library()["open-redirect"]
        self.assertEqual(probe["evaluation"], "browser")
        self.assertEqual(probe["source"], "builtin")

    def test_js_vuln_lib_adds_no_stage2_probe(self):
        # js-vuln-lib is consumed by Stage 3 OSV, not by Stage 2: a
        # plan built from only that finding must not contain any
        # probe derived from it (only the generic smoke-test
        # fallback, which build_plan adds when nothing is selected).
        ids = self._plan_ids([self._finding("js-vuln-lib")])
        self.assertNotIn("open-redirect", ids)
        self.assertNotIn("secret-exposure", ids)
        self.assertNotIn("dom-xss-hash", ids)

    def test_builtin_probes_do_not_clobber_library(self):
        # The shipped library still loads whole, plus the two
        # built-ins on top (derive's 4393 count is unchanged — it
        # reads the JSON file directly, not load_library()).
        library = probes_mod.load_library()
        self.assertGreaterEqual(len(library), 4393)
        self.assertIn("dom-xss-hash", library)
        self.assertIn("open-redirect", library)
        self.assertIn("secret-exposure", library)


class TestJsVulnLibOsvMapping(unittest.TestCase):
    """deps.js_vuln_lib_to_osv: js-vuln-lib findings -> OSV result."""

    def _finding(self, title=None, **extra):
        finding = {
            "kind": "js-vuln-lib",
            "title": (title or "Vulnerable JS library shipped: "
                       "jquery 1.12.4 (CVE-2020-11022)"),
            "file": "assets/jquery.min.js", "line": 1,
        }
        finding.update(extra)
        return finding

    def _deps(self, libraries, vulns, error=None, queried=True):
        result = {"libraries": libraries, "vulns": vulns,
                  "osv_queried": queried}
        if error:
            result["error"] = error
        return result

    def test_confirmed_vulnerable(self):
        from wpaudit import deps as deps_mod
        out = deps_mod.js_vuln_lib_to_osv(
            [self._finding()],
            self._deps([{"name": "jquery", "version": "1.12.4"}],
                       [{"library": "jquery", "version": "1.12.4",
                         "id": "GHSA-abc", "summary": "XSS",
                         "aliases": ["CVE-2020-11022"]}], queried=True))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["osv_status"], "confirmed-vulnerable")
        self.assertEqual(out[0]["osv_vulns"], ["GHSA-abc"])
        self.assertEqual(out[0]["library"], "jquery")
        self.assertEqual(out[0]["version"], "1.12.4")

    def test_osv_clean_when_queried_and_detected(self):
        from wpaudit import deps as deps_mod
        out = deps_mod.js_vuln_lib_to_osv(
            [self._finding()],
            self._deps([{"name": "jquery", "version": "1.12.4"}],
                       [], queried=True))
        self.assertEqual(out[0]["osv_status"], "osv-clean")

    def test_not_in_osv_scope_when_lib_unknown_to_deps(self):
        from wpaudit import deps as deps_mod
        out = deps_mod.js_vuln_lib_to_osv(
            [self._finding(title="Vulnerable JS library shipped: "
                                 "fancybox 2.1.5 (CVE-2019-1)")],
            self._deps([{"name": "jquery", "version": "1.12.4"}],
                       [], queried=True))
        self.assertEqual(out[0]["osv_status"], "not-in-osv-scope")

    def test_osv_unchecked_on_error_and_when_not_queried(self):
        from wpaudit import deps as deps_mod
        out = deps_mod.js_vuln_lib_to_osv(
            [self._finding()],
            self._deps([{"name": "jquery", "version": "1.12.4"}],
                       [], error="OSV unreachable: boom", queried=True))
        self.assertEqual(out[0]["osv_status"], "osv-unchecked")
        # query_osv=False: "no vulns" means not checked, never clean.
        out = deps_mod.js_vuln_lib_to_osv(
            [self._finding()],
            self._deps([{"name": "jquery", "version": "1.12.4"}],
                       [], queried=False))
        self.assertEqual(out[0]["osv_status"], "osv-unchecked")

    def test_non_js_vuln_lib_findings_ignored(self):
        from wpaudit import deps as deps_mod
        out = deps_mod.js_vuln_lib_to_osv(
            [self._finding(), {"kind": "sink-dom", "title": "DOM sink"}],
            self._deps([], [], queried=True))
        self.assertEqual(len(out), 1)

    def test_js_findings_end_to_end_with_osv_mapping(self):
        # The miner flags the vulnerable jQuery, and the mapping
        # consumes that exact finding (title-parsed name/version).
        from wpaudit import deps as deps_mod
        js_result = {"libraries": [
            {"name": "jquery", "version": "1.12.4", "file": "a.js",
             "line": 1, "vulnerable": True, "cve": "CVE-2020-11022",
             "note": "below floor"}]}
        findings = jsmine_mod.js_findings(js_result)
        self.assertEqual([f["kind"] for f in findings], ["js-vuln-lib"])
        out = deps_mod.js_vuln_lib_to_osv(
            findings,
            self._deps([{"name": "jquery", "version": "1.12.4"}],
                       [{"library": "jquery", "version": "1.12.4",
                         "id": "GHSA-abc", "summary": "XSS",
                         "aliases": ["CVE-2020-11022"]}], queried=True))
        self.assertEqual(out[0]["osv_status"], "confirmed-vulnerable")


if __name__ == "__main__":
    unittest.main()
