"""Unit tests for REST namespace resolution + method detection.

Regression tests for the 2026-12-07 phone-lab failure: every Redirection
audit printed "MANUAL STEP NEEDED -- object not created automatically:
redirect rule" because the factory's REST attempts 404d. Root causes,
all verified against redirection 5.10.1 source:

1. Unresolved namespace variable: Redirection registers routes as
   register_rest_route($api_namespace, ...) where the value
   'redirection/v1' lives in define('REDIRECTION_API_NAMESPACE', ...).
   The static engine captured the raw "$api_namespace" text, so every
   route was named "$api_namespace/..." -- a URL that does not exist.
2. _parse_methods read only the FIRST 'methods' entry, so a route with
   a READABLE list array and an EDITABLE create array looked GET-only.
3. WP_REST_Server::EDITABLE was mapped to PUT/PATCH only; WP core
   defines it as POST, PUT, PATCH, DELETE -- so POST create endpoints
   registered with EDITABLE were never recognised as POST-capable.

SAFE tests only: temp dirs with dummy PHP files, plus a stub-free
static analysis of those dirs. Nothing contacts a real lab.

Run:  python3 -m unittest tests.test_rest_routes -v   (from repo root)
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import enum as enum_mod
from wpaudit import static as static_mod
from wpaudit.restns import (
    build_namespace_table,
    build_namespace_table_from_texts,
    resolve_rest_namespace,
)

FIXTURE_API = """<?php
define( 'REDIRECTION_API_NAMESPACE', 'redirection/v1' );
"""

FIXTURE_ROUTES = """<?php
class Redirection_Api_Redirect {
    public function __construct( $api_namespace ) {
        // GET /redirect - List redirects
        // POST /redirect - Create redirect
        register_rest_route(
            $api_namespace,
            '/redirect',
            [
                [
                    'methods' => WP_REST_Server::READABLE,
                    'callback' => [ $this, 'route_list' ],
                ],
                [
                    'methods' => WP_REST_Server::EDITABLE,
                    'callback' => [ $this, 'route_create' ],
                ],
            ]
        );
        register_rest_route(
            $api_namespace,
            '/import/file/(?P<group_id>\\d+)',
            [
                [
                    'methods' => WP_REST_Server::CREATABLE,
                    'callback' => [ $this, 'route_import' ],
                ],
            ]
        );
        register_rest_route(
            'other/v1',
            '/thing',
            [
                [
                    'methods' => 'GET',
                    'callback' => 'thing_cb',
                ],
            ]
        );
    }
}
"""


def _write_fixture(tmpdir, files):
    for rel, text in files.items():
        path = os.path.join(tmpdir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    return tmpdir


class TestNamespaceTable(unittest.TestCase):
    def test_define_collected(self):
        table = build_namespace_table_from_texts(
            {"api.php": FIXTURE_API})
        self.assertEqual(table.get("REDIRECTION_API_NAMESPACE"),
                         "redirection/v1")

    def test_assignment_and_const_collected(self):
        table = build_namespace_table_from_texts({
            "a.php": "$ns = 'my-plugin/v2';\nconst REST_NS = 'other/v1';\n",
        })
        self.assertEqual(table.get("$ns"), "my-plugin/v2")
        self.assertEqual(table.get("REST_NS"), "other/v1")

    def test_non_namespace_values_ignored(self):
        table = build_namespace_table_from_texts({
            "a.php": "define('VERSION', '1.2.3');\ndefine('NAME', 'x');\n",
        })
        self.assertEqual(table, {})


class TestResolveRestNamespace(unittest.TestCase):
    def test_literal_passthrough(self):
        self.assertEqual(
            resolve_rest_namespace("'demo/v1'", {}), "demo/v1")
        self.assertEqual(
            resolve_rest_namespace("redirection/v1", {}), "redirection/v1")

    def test_variable_via_table(self):
        table = {"$api_namespace": "redirection/v1"}
        self.assertEqual(resolve_rest_namespace("$api_namespace", table),
                         "redirection/v1")

    def test_constant_via_table(self):
        table = {"REDIRECTION_API_NAMESPACE": "redirection/v1"}
        self.assertEqual(
            resolve_rest_namespace("REDIRECTION_API_NAMESPACE", table),
            "redirection/v1")
        self.assertEqual(
            resolve_rest_namespace("self::REST_NAMESPACE",
                                  {"REST_NAMESPACE": "demo/v1"}),
            "demo/v1")

    def test_single_namespace_fallback(self):
        # $api_namespace is a constructor parameter: no assignment in
        # the tree. The plugin defines exactly one namespace, so it
        # is the value (the Redirection shape).
        table = {"REDIRECTION_API_NAMESPACE": "redirection/v1"}
        self.assertEqual(resolve_rest_namespace("$api_namespace", table),
                         "redirection/v1")

    def test_multi_namespace_stays_raw(self):
        table = {"NS_A": "a/v1", "NS_B": "b/v1"}
        self.assertEqual(resolve_rest_namespace("$ns", table), "$ns")

    def test_build_table_from_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_fixture(tmp, {"api.php": FIXTURE_API})
            table = build_namespace_table(tmp)
            self.assertEqual(table.get("REDIRECTION_API_NAMESPACE"),
                             "redirection/v1")


class TestParseMethods(unittest.TestCase):
    def test_editable_includes_post(self):
        self.assertIn("POST", enum_mod._METHOD_CONSTANTS["EDITABLE"])
        self.assertIn("DELETE", enum_mod._METHOD_CONSTANTS["EDITABLE"])

    def test_multiple_endpoint_arrays(self):
        block = ("'methods' => WP_REST_Server::READABLE,\n"
                 "'callback' => 'list',\n"
                 "'methods' => WP_REST_Server::EDITABLE,\n"
                 "'callback' => 'create',\n")
        methods = enum_mod._parse_methods(block)
        self.assertIn("GET", methods)
        self.assertIn("POST", methods)

    def test_no_methods_defaults_get(self):
        self.assertEqual(enum_mod._parse_methods("'callback' => 'x'"),
                         ["GET"])


class TestEnumerateRestRoutes(unittest.TestCase):
    def test_variable_namespace_resolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_fixture(tmp, {"api.php": FIXTURE_API,
                                 "route.php": FIXTURE_ROUTES})
            routes = enum_mod.enumerate_rest_routes(tmp)
            by_name = {r["namespace"] + r["route"]: r for r in routes}
            self.assertIn("redirection/v1/redirect", by_name)
            self.assertIn("redirection/v1/import/file/(?P<group_id>\\d+)",
                          by_name)
            self.assertIn("other/v1/thing", by_name)
            self.assertNotIn("$api_namespace", str(by_name))
            redirect = by_name["redirection/v1/redirect"]
            self.assertIn("POST", redirect["methods"])
            self.assertIn("GET", redirect["methods"])


LEAK_FIXTURE = """<?php
register_rest_route( 'demo/v1', '/log', [
    [
        'methods' => WP_REST_Server::READABLE,
        'callback' => [ $this, 'route_log' ],
    ],
] );
register_rest_route( 'demo/v1', '/redirect', [
    [
        'methods' => WP_REST_Server::READABLE,
        'callback' => [ $this, 'route_list' ],
    ],
    [
        'methods' => WP_REST_Server::EDITABLE,
        'callback' => [ $this, 'route_create' ],
    ],
] );
"""


class TestStaticAnalyzeRestEntries(unittest.TestCase):
    def test_methods_do_not_leak_from_next_route(self):
        """Two routes ~4 lines apart (real plugins pack them ~20 lines
        apart): the GET-only /log must NOT inherit the next route's
        POST. The old 20-line window swallowed the neighbour's
        methods, so the factory/binder tried doomed POSTs at GET-only
        routes (Redirection phone log: /log, /setting, /group/dropdown
        all 404d on POST)."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_fixture(tmp, {"route.php": LEAK_FIXTURE})
            res = static_mod.analyze(tmp)
            entries = [e for e in res["entry_points"]
                       if e["type"] == "rest"]
            names = {e["name"]: e for e in entries}
            self.assertEqual(names["demo/v1/log"]["methods"], ["GET"])
            self.assertIn("POST",
                          names["demo/v1/redirect"]["methods"])

    def test_entry_names_resolved_with_methods(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_fixture(tmp, {"api.php": FIXTURE_API,
                                 "route.php": FIXTURE_ROUTES})
            res = static_mod.analyze(tmp)
            entries = [e for e in res["entry_points"]
                       if e["type"] == "rest"]
            names = {e["name"]: e for e in entries}
            self.assertIn("redirection/v1/redirect", names)
            self.assertIn("POST", names["redirection/v1/redirect"]["methods"])
            self.assertNotIn("$api_namespace", " ".join(names))


if __name__ == "__main__":
    unittest.main()
