"""Unit tests for the v1.2 vectors (workstream C): abilities-mcp,
multisite-tenant-isolation, business-logic-workflow.

SAFE tests only: pure functions with DUMMY data, plus a fake
run_curl for run_probe verdict checks (no network, no lab, no curl).
Nothing here sends a request, downloads anything, or runs an
audit/probe/exploit.

Run:  python3 -m unittest tests.test_vectors_v12 -v   (from repo root)
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import learn as learn_mod
from wpaudit import matrix as matrix_mod
from wpaudit import multisite as multisite_mod
from wpaudit import probes as probes_mod

LAB_URL = "http://127.0.0.1:8080"

VECTORS = ("abilities-mcp", "multisite-tenant-isolation",
           "business-logic-workflow")

NEW_PROBE_IDS = {
    "abilities-mcp": ["abilities-enum", "abilities-enum-v1",
                      "abilities-enum-subscriber",
                      "abilities-run-subscriber"],
    "multisite-tenant-isolation": ["tenant-netoption-rest",
                                   "tenant-settings-context-edit"],
    "business-logic-workflow": ["workflow-approve-other",
                                "workflow-refund-no-step"],
}

STANDARD_ROLES = {"unauthenticated", "subscriber", "customer"}


def _matrix_vectors():
    vectors = matrix_mod.load_matrix().get("vectors", [])
    return {v["id"]: v for v in vectors}


def _fake_run_curl_factory(status, body):
    """Fake run_curl: write `body` to the -o file, return the status.

    Mirrors the real run_curl contract (args without "curl" in front;
    stdout's last line is the HTTP status from -w %{http_code}).
    """
    def fake_run_curl(args, timeout=35):
        out_path = None
        for i, arg in enumerate(args):
            if arg == "-o" and i + 1 < len(args):
                out_path = args[i + 1]
        if out_path:
            with open(out_path, "w", encoding="utf-8") as handle:
                handle.write(body)
        return 0, "%d\n" % status, ""
    return fake_run_curl


class TestMatrixEntriesReal(unittest.TestCase):
    def test_vector_count_still_77(self):
        vectors = matrix_mod.load_matrix().get("vectors", [])
        self.assertEqual(len(vectors), 77)

    def test_no_vector_is_planned_anymore(self):
        for vector in matrix_mod.load_matrix().get("vectors", []):
            self.assertNotEqual(vector.get("status"), "planned",
                                vector["id"])
            self.assertNotIn("STUB", vector.get("description", ""),
                             vector["id"])

    def test_three_vectors_have_real_probe_ids(self):
        vectors = _matrix_vectors()
        for vector_id in VECTORS:
            vector = vectors[vector_id]
            self.assertTrue(vector.get("probe_ids"), vector_id)
            self.assertNotIn("STUB", vector.get("description", ""))

    def test_matrix_probe_ids_exist_in_library(self):
        library = probes_mod.load_library()
        vectors = _matrix_vectors()
        for vector_id in VECTORS:
            for probe_id in vectors[vector_id]["probe_ids"]:
                self.assertIn(probe_id, library,
                              "%s references missing probe %s"
                              % (vector_id, probe_id))

    def test_new_probes_carry_the_vector_id(self):
        library = probes_mod.load_library()
        for vector_id, probe_ids in NEW_PROBE_IDS.items():
            for probe_id in probe_ids:
                self.assertEqual(library[probe_id].get("vector_id"),
                                 vector_id, probe_id)

    def test_new_probes_use_standard_roles_only(self):
        library = probes_mod.load_library()
        for probe_ids in NEW_PROBE_IDS.values():
            for probe_id in probe_ids:
                probe = library[probe_id]
                self.assertIn(probe["role"], STANDARD_ROLES, probe_id)
                self.assertEqual(probe["scope"], "in-scope", probe_id)

    def test_new_probes_have_required_fields(self):
        library = probes_mod.load_library()
        required = ("id", "title", "class", "method", "url_template",
                    "role", "expected_status", "cvss_vector", "scope")
        for probe_ids in NEW_PROBE_IDS.values():
            for probe_id in probe_ids:
                probe = library[probe_id]
                for field in required:
                    self.assertIn(field, probe,
                                  "%s missing %s" % (probe_id, field))

    def test_workflow_vector_lists_representative_library_probes(self):
        vectors = _matrix_vectors()
        probe_ids = vectors["business-logic-workflow"]["probe_ids"]
        library = probes_mod.load_library()
        wired = [p["id"] for p in library.values()
                 if p.get("vector_id") == "business-logic-workflow"]
        self.assertGreaterEqual(len(wired), 166)
        for probe_id in probe_ids:
            self.assertIn(probe_id, library)
        self.assertIn("business-logic-form-ajax-nopriv", probe_ids)

    def test_learn_explains_the_three_vectors(self):
        for vector_id in VECTORS:
            explained = learn_mod.explain_vector(vector_id)
            self.assertIsNotNone(explained, vector_id)
            self.assertTrue(explained["look_for"], vector_id)


class TestVectorToProbesWiring(unittest.TestCase):
    def test_vector_to_probes_covers_all_three(self):
        mapping = probes_mod._VECTOR_TO_PROBES
        library = probes_mod.load_library()
        for vector_id in VECTORS:
            self.assertIn(vector_id, mapping)
            for probe_id in mapping[vector_id]:
                self.assertIn(probe_id, library, probe_id)

    def test_build_plan_selects_abilities_probes(self):
        plan = probes_mod.build_plan(
            "other", [],
            {"priority_vectors": ["abilities-mcp"]})
        ids = [p["id"] for p in plan]
        for probe_id in NEW_PROBE_IDS["abilities-mcp"]:
            self.assertIn(probe_id, ids)

    def test_build_plan_selects_workflow_probes(self):
        plan = probes_mod.build_plan(
            "other", [],
            {"priority_vectors": ["business-logic-workflow"]})
        ids = [p["id"] for p in plan]
        for probe_id in NEW_PROBE_IDS["business-logic-workflow"]:
            self.assertIn(probe_id, ids)

    def test_build_plan_selects_tenant_probes_for_multisite_type(self):
        vectors = matrix_mod.priority_vectors("multisite")
        self.assertIn("multisite-tenant-isolation", vectors)
        plan = probes_mod.build_plan(
            "multisite", [], {"priority_vectors": vectors})
        ids = [p["id"] for p in plan]
        for probe_id in NEW_PROBE_IDS["multisite-tenant-isolation"]:
            self.assertIn(probe_id, ids)


class TestProbeVerdictsMockedTransport(unittest.TestCase):
    def setUp(self):
        self._real_run_curl = probes_mod.run_curl

    def tearDown(self):
        probes_mod.run_curl = self._real_run_curl

    def test_abilities_enum_closed_on_401(self):
        probes_mod.run_curl = _fake_run_curl_factory(
            401, '{"code":"rest_forbidden","message":"Sorry."}')
        library = probes_mod.load_library()
        result = probes_mod.run_probe(LAB_URL, library["abilities-enum"])
        self.assertEqual(result["status_code"], 401)
        self.assertEqual(result["verdict"], "closed")

    def test_abilities_enum_inconclusive_on_200_list(self):
        # A 200 abilities list is enumeration, not a finding on its
        # own — the guard-pattern probe must stay inconclusive.
        probes_mod.run_curl = _fake_run_curl_factory(
            200, '{"abilities":[{"name":"my-plugin/site-info"}]}')
        library = probes_mod.load_library()
        result = probes_mod.run_probe(LAB_URL, library["abilities-enum"])
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["verdict"], "inconclusive")

    def test_abilities_run_closed_on_403(self):
        probes_mod.run_curl = _fake_run_curl_factory(
            403, '{"code":"rest_ability_cannot_execute"}')
        library = probes_mod.load_library()
        result = probes_mod.run_probe(
            LAB_URL, library["abilities-run-subscriber"],
            context={"ability": "my-plugin/create-draft"})
        self.assertEqual(result["status_code"], 403)
        self.assertEqual(result["verdict"], "closed")
        self.assertIn("my-plugin/create-draft",
                      result["raw_request"])

    def test_tenant_netoption_confirmed_on_200_settings(self):
        probes_mod.run_curl = _fake_run_curl_factory(
            200, '{"title":"Lab Site","description":"lab"}')
        library = probes_mod.load_library()
        result = probes_mod.run_probe(
            LAB_URL, library["tenant-netoption-rest"])
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["verdict"], "CONFIRMED")
        self.assertTrue(result["vulnerable_marker_found"])

    def test_tenant_netoption_closed_on_403(self):
        probes_mod.run_curl = _fake_run_curl_factory(
            403, '{"code":"rest_forbidden"}')
        library = probes_mod.load_library()
        result = probes_mod.run_probe(
            LAB_URL, library["tenant-netoption-rest"])
        self.assertEqual(result["verdict"], "closed")

    def test_workflow_approve_closed_on_403(self):
        probes_mod.run_curl = _fake_run_curl_factory(403, "-1")
        library = probes_mod.load_library()
        result = probes_mod.run_probe(
            LAB_URL, library["workflow-approve-other"])
        self.assertEqual(result["verdict"], "closed")
        self.assertIn("wp_audit_probe_workflow",
                      result["raw_request"])

    def test_run_probe_refuses_remote_lab(self):
        library = probes_mod.load_library()
        with self.assertRaises(ValueError):
            probes_mod.run_probe("http://example.com",
                                 library["abilities-enum"])


class TestMultisiteTenantChecks(unittest.TestCase):
    def test_checks_total_and_categories(self):
        checks = multisite_mod.load_checks()
        self.assertEqual(len(checks), 24)
        counts = multisite_mod.count_by_category(checks)
        self.assertEqual(counts["network-admin"], 7)
        self.assertEqual(counts["subsite-isolation"], 7)
        self.assertEqual(counts["cross-subsite"], 7)
        self.assertEqual(counts["tenant-isolation"], 3)

    def test_tenant_checks_have_required_fields(self):
        checks = [c for c in multisite_mod.load_checks()
                  if c["category"] == "tenant-isolation"]
        self.assertEqual(
            sorted(c["id"] for c in checks),
            ["ms-tenant-netoption-write", "ms-tenant-network-users-rest",
             "ms-tenant-signup-claim"])
        for check in checks:
            for field in multisite_mod.REQUIRED_FIELDS:
                self.assertIn(field, check, check["id"])
            self.assertTrue(check["id"].startswith("ms-tenant-"))

    def test_tenant_checks_use_subsite_roles_only(self):
        checks = [c for c in multisite_mod.load_checks()
                  if c["category"] == "tenant-isolation"]
        roles = {c["role"] for c in checks}
        self.assertEqual(roles, {"subsite-admin", "unauthenticated",
                                 "subscriber"})
        # No check ever runs as a network super admin.
        self.assertNotIn("super-admin", roles)
        self.assertNotIn("admin", roles)

    def test_dry_run_plan_includes_tenant_checks(self):
        result = multisite_mod.run_multisite(LAB_URL, dry_run=True)
        self.assertEqual(len(result["plan"]), 24)
        tenant = [i for i in result["plan"]
                  if i["category"] == "tenant-isolation"]
        self.assertEqual(len(tenant), 3)
        urls = [i["url"] for i in tenant]
        self.assertTrue(any("network/settings.php" in u for u in urls))
        self.assertTrue(any("wp-signup.php" in u for u in urls))
        self.assertTrue(any("wp-json/wp/v2/users" in u for u in urls))

    def test_build_plan_filters_tenant_category(self):
        plan = multisite_mod.build_plan(
            multisite_mod.load_checks(),
            categories=["tenant-isolation"])
        self.assertEqual(len(plan), 3)
        self.assertTrue(all(p["category"] == "tenant-isolation"
                            for p in plan))


if __name__ == "__main__":
    unittest.main()
