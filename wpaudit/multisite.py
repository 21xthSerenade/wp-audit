"""multisite.py — multisite audit coverage for wp-audit (lab-only).

Covers four failure classes on a local multisite lab:

  network-admin     network-admin-only endpoints reachable from a
                    subsite context (subsite admin / subscriber
                    reaching /wp-admin/network/*).
  subsite-isolation data/options/users/media of one subsite leaking to
                    users of another subsite (or to visitors) via REST,
                    AJAX, or admin screens.
  cross-subsite     leaks through shared tables/options: the global
                    users table, network (site) options, shared
                    uploads paths, and switch_to_blog mistakes that
                    expose one subsite's content through another
                    subsite's endpoints.
  tenant-isolation  (v1.2, matrix vector multisite-tenant-isolation)
                    tenant boundaries: network-option writes via the
                    network settings screen, signup claiming an
                    existing subsite name, and main-site data readable
                    from a subsite account. These checks only mean
                    something when the lab was converted to multisite
                    with the `multisite` lab profile; in a single-site
                    lab they 404/redirect and prove nothing.

Transport: every check is ONE curl sent through the existing lab
transport — wpaudit.probes.run_probe (same session/cookie handling,
same localhost guard, same verdict logic as the main probe library).
This module invents no HTTP stack of its own.

Check definitions live in a separate data file,
data/multisite_checks.json, loaded by load_checks(). The main probe
library snapshot (data/probe_library.json.gz.b64) and wpaudit/probes.py
are NOT touched.

Roles (attacker side only — never a network super admin):
  unauthenticated  no login.
  subscriber       member of the second subsite (lab dummy user labsub).
  subsite-admin    administrator of ONE subsite, not a super admin
                   (lab dummy user labsubadmin, created by the runner).
                   These checks are scope 'out-of-scope-mvdp-only':
                   they only count when the target has a confirmed
                   managed VDP, same rule as other privileged-role
                   probes in probes.py.

Placeholders in url_template / data (filled by probes.run_probe):
  {lab}        lab_url (main site)
  {site2}      second subsite URL — default {lab}/site2 (subdirectory
               install); pass --site2 for a subdomain install.
  {post_id} / {page_id} / {user_id}
               fixture ids from the lab (defaults 1; use --post-id,
               --page-id, --user-id to point at real fixtures).
  {admin_slug} username slug of a main-site-only admin (default
               'admin'); used by the cross-subsite user-list check.

Safety: lab-only. run_probe refuses any non-localhost lab URL, and
the CLI handler validates the URL before anything runs. No probe is
ever sent to a live site.
"""

import json
import os
import tempfile

from . import config

try:
    from . import i18n as _i18n
except ImportError:
    _i18n = None


def _t(key, default):
    """Localised user-facing string; English `default` when i18n is absent."""
    if _i18n is not None:
        try:
            if key in _i18n.STRINGS:
                return _i18n.t(key)
        except Exception:
            pass
    return default


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CHECKS_PATH = os.path.join(REPO_ROOT, "data", "multisite_checks.json")

CATEGORIES = ("network-admin", "subsite-isolation", "cross-subsite",
              "tenant-isolation")

# Attacker roles and the cookie-jar key probes.run_probe expects.
# 'subsite_admin' is the lab dummy user created by _prepare_cookies().
ROLE_COOKIE_KEY = {
    "unauthenticated": None,
    "subscriber": "subscriber",
    "customer": "customer",
    "subsite-admin": "subsite_admin",
}

# Lab-only dummy subsite admin (same pattern as config.DUMMY_USERS:
# a local test account, never used against a non-local host).
SUBSITE_ADMIN_USER = "labsubadmin"
SUBSITE_ADMIN_PASS = "lab-subadmin-pass"

# Fields every check must carry (validated by load_checks()).
REQUIRED_FIELDS = ("id", "category", "title", "role", "auth", "method",
                   "url_template", "expected_status")


def _checks_path(path=None):
    if path:
        return path
    return DEFAULT_CHECKS_PATH


def load_checks(path=None):
    """Load and validate the multisite checks data file.

    Pure function (no network, no lab). Returns the list of check
    dicts, in file order. Raises ValueError on a missing file,
    bad JSON, or a check missing a required field / with an unknown
    category or role.
    """
    path = _checks_path(path)
    if not os.path.isfile(path):
        raise ValueError(_t("multisite_checks_file_not_found", "multisite checks file not found: %s") % path)
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    checks = data.get("checks")
    if not isinstance(checks, list) or not checks:
        raise ValueError(_t("multisite_checks_file_has_no_checks", "multisite checks file %s has no checks") % path)
    seen = set()
    for check in checks:
        for field in REQUIRED_FIELDS:
            if field not in check:
                raise ValueError(
                    _t("multisite_check_is_missing_field", "multisite check %s is missing field %r")
                    % (check.get("id", "?"), field))
        if check["category"] not in CATEGORIES:
            raise ValueError(
                _t("multisite_check_has_unknown_category", "multisite check %s has unknown category %r")
                % (check["id"], check["category"]))
        if check["role"] not in ROLE_COOKIE_KEY:
            raise ValueError(
                _t("multisite_check_has_unknown_role", "multisite check %s has unknown role %r")
                % (check["id"], check["role"]))
        if check["id"] in seen:
            raise ValueError(
                _t("duplicate_multisite_check_id", "duplicate multisite check id %r") % check["id"])
        seen.add(check["id"])
    return checks


def checks_by_category(checks):
    """Group checks by category (pure function). Returns a dict
    category -> [check, ...] in file order; empty categories omitted."""
    grouped = {}
    for check in checks:
        grouped.setdefault(check["category"], []).append(check)
    return grouped


def count_by_category(checks):
    """Count checks per category (pure function)."""
    counts = {category: 0 for category in CATEGORIES}
    for check in checks:
        counts[check["category"]] += 1
    return counts


def default_context(lab_url, site2=None, post_id=1, page_id=1, user_id=1,
                    admin_slug="admin"):
    """Build the placeholder context for probes.run_probe.

    site2 defaults to the subdirectory-install subsite {lab}/site2.
    Pure function.
    """
    base = lab_url.rstrip("/")
    return {
        "site2": (site2.rstrip("/") if site2 else base + "/site2"),
        "post_id": post_id,
        "page_id": page_id,
        "user_id": user_id,
        "admin_slug": admin_slug,
    }


def build_probe(check, context=None):
    """Convert one multisite check into a probe dict for
    probes.run_probe (pure function — no network).

    The probe keeps the check's id/title/role/scope so verdicts and
    scope labels match the main probe library's conventions.
    """
    probe = {
        "id": check["id"],
        "title": check["title"],
        "role": check["role"],
        "auth": check.get("auth", "none"),
        "method": check.get("method", "GET"),
        "url_template": check["url_template"],
        "expected_status": check.get("expected_status"),
        "expected_marker": check.get("expected_marker"),
        "vulnerable_marker": check.get("vulnerable_marker"),
        "scope": check.get("scope", "in-scope"),
        "scope_note": check.get("scope_note", ""),
        "cvss_vector": check.get("cvss_vector", ""),
        "category": check["category"],
        "notes": check.get("notes", ""),
    }
    if check.get("data") is not None:
        probe["data"] = check["data"]
    return probe


def build_plan(checks, context=None, categories=None):
    """Build the ordered probe plan (pure function).

    categories: optional iterable of category names to keep
    (None = all three). Returns a list of probe dicts.
    """
    wanted = set(categories) if categories else None
    plan = []
    for check in checks:
        if wanted is not None and check["category"] not in wanted:
            continue
        plan.append(build_probe(check, context=context))
    return plan


def _prepare_cookies(lab_url, cookie_dir, roles_needed):
    """Create lab test users and log them in; return the cookies dict
    role-key -> cookie jar path, in the shape probes.run_probe
    expects (same pattern as the audit flow in cli.py).

    Only the roles the plan actually needs are prepared. The
    subsite-admin user is a plain administrator of the main site
    (never a super admin) — in a multisite lab that is exactly an
    admin of one subsite, which is the attacker role for the
    network-admin checks.
    """
    from . import lab as lab_mod

    cookies = {}
    os.makedirs(cookie_dir, exist_ok=True)
    admin_jar = None
    try:
        admin_user, admin_pass = config.DUMMY_USERS["labadmin"]
        admin_jar = lab_mod.wp_login(lab_url, admin_user, admin_pass,
                                     cookie_dir)
    except Exception as exc:
        raise ValueError(_t("multisite_lab_admin_login_failed", "multisite: lab admin login failed: %s") % exc)
    if admin_jar is None:
        raise ValueError(
            _t("multisite_lab_admin_login_failed_check_w", "multisite: lab admin login failed — check "
            "WP_AUDIT_LAB_ADMIN_USER / WP_AUDIT_LAB_ADMIN_PASS or the "
            "lab admin password."))
    for role in roles_needed:
        if role == "unauthenticated":
            continue
        if role == "subsite-admin":
            username, password = SUBSITE_ADMIN_USER, SUBSITE_ADMIN_PASS
            wp_role = "administrator"
            key = "subsite_admin"
        elif role == "subscriber":
            username = "labsub"
            password = config.DUMMY_USERS["labsub"][1]
            wp_role = "subscriber"
            key = "subscriber"
        elif role == "customer":
            username = "labcust"
            password = config.DUMMY_USERS["labcust"][1]
            wp_role = "customer"
            key = "customer"
        else:  # pragma: no cover - load_checks() rejects other roles
            continue
        try:
            lab_mod.ensure_user(lab_url, admin_jar, username, wp_role,
                                password)
            cookies[key] = lab_mod.wp_login(lab_url, username, password,
                                            cookie_dir)
        except Exception as exc:
            raise ValueError(
                _t("multisite_could_not_prepare_user", "multisite: could not prepare %s user %s: %s")
                % (role, username, exc))
    return cookies


def run_multisite(lab_url, slug=None, out_dir=None, checks_path=None,
                  categories=None, site2=None, post_id=1, page_id=1,
                  user_id=1, admin_slug="admin", dry_run=False,
                  quiet=False):
    """Run the multisite checks against the local lab.

    lab_url: local lab URL (must be localhost — enforced by
        probes.run_probe). slug: plugin/theme slug under audit
        (recorded in the report; None = generic multisite run).
    out_dir: directory for multisite.json (default: a temp dir is
        used for probe temp files only; the JSON is still returned).
    dry_run: True = build and return the plan without sending any
        request (no lab contact at all).

    Returns a dict with keys: slug, lab_url, site2, summary
    (total/closed/confirmed/inconclusive per category), checks
    (one result per check), status. With dry_run the dict has
    status 'dry-run' and a 'plan' list instead of results.
    """
    from .probes import run_probe

    checks = load_checks(checks_path)
    context = default_context(lab_url, site2=site2, post_id=post_id,
                              page_id=page_id, user_id=user_id,
                              admin_slug=admin_slug)
    plan = build_plan(checks, context=context, categories=categories)
    result = {
        "slug": slug,
        "lab_url": lab_url.rstrip("/"),
        "site2": context["site2"],
        "categories": list(categories) if categories else list(CATEGORIES),
        "summary": {"total": len(plan), "closed": 0, "confirmed": 0,
                    "inconclusive": 0},
        "by_category": {},
        "checks": [],
    }
    if dry_run:
        result["status"] = "dry-run"
        result["plan"] = [{
            "id": probe["id"],
            "category": probe["category"],
            "title": probe["title"],
            "role": probe["role"],
            "method": probe["method"],
            "url": (probe["url_template"]
                    .replace("{lab}", lab_url.rstrip("/"))
                    .replace("{site2}", context["site2"])),
            "expected_status": probe.get("expected_status"),
        } for probe in plan]
        return result

    roles_needed = sorted({probe["role"] for probe in plan})
    cookie_dir = (os.path.join(out_dir, "cookies") if out_dir
                  else tempfile.mkdtemp(prefix="wp-audit-multisite-"))
    cookies = _prepare_cookies(lab_url, cookie_dir, roles_needed)

    for probe in plan:
        try:
            probe_result = run_probe(lab_url, probe, cookies=cookies,
                                     context=context, output_dir=out_dir)
        except Exception as exc:
            probe_result = {
                "id": probe["id"],
                "title": probe["title"],
                "role": probe["role"],
                "status_code": 0,
                "verdict": "inconclusive",
                "note": "probe error: %s" % exc,
            }
        verdict = probe_result.get("verdict", "inconclusive")
        entry = {
            "id": probe["id"],
            "category": probe["category"],
            "title": probe["title"],
            "role": probe["role"],
            "status_code": probe_result.get("status_code"),
            "expected": probe.get("expected_status"),
            "verdict": verdict,
            "marker_found": probe_result.get("marker_found"),
            "vulnerable_marker_found": probe_result.get(
                "vulnerable_marker_found"),
            "note": probe_result.get("note", ""),
        }
        result["checks"].append(entry)
        if verdict == "closed":
            result["summary"]["closed"] += 1
        elif verdict == "CONFIRMED":
            result["summary"]["confirmed"] += 1
        else:
            result["summary"]["inconclusive"] += 1
        by_cat = result["by_category"].setdefault(
            probe["category"], {"total": 0, "closed": 0, "confirmed": 0,
                                "inconclusive": 0})
        by_cat["total"] += 1
        if verdict == "closed":
            by_cat["closed"] += 1
        elif verdict == "CONFIRMED":
            by_cat["confirmed"] += 1
        else:
            by_cat["inconclusive"] += 1
        if not quiet:
            print(_t("multisite_http", "multisite [%s] %s: %s (HTTP %s)")
                  % (probe["category"], probe["id"], verdict,
                     probe_result.get("status_code")))
    result["status"] = "done"
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        out_path = os.path.join(out_dir, "multisite.json")
        with open(out_path, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=1)
        result["out_path"] = out_path
    return result


def build_multisite_parser():
    """Argument parser for `wp-audit multisite` (used by cli.py)."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="wp-audit multisite",
        description="Run multisite checks (network-admin paths, "
                    "subsite isolation, cross-subsite leaks) against "
                    "the local multisite lab. Lab-only.")
    parser.add_argument("slug", nargs="?", default=None,
                        help=_t("plugin_theme_slug_under_audit_recorded_i", "plugin/theme slug under audit (recorded "
                             "in the report; optional)"))
    parser.add_argument("--lab-url",
                        default=config.LAB_URL,
                        help=_t("url_of_the_local_multisite_lab_default", "URL of the local multisite lab "
                             "(default: %(default)s)"))
    parser.add_argument("--site2", default=None,
                        help=_t("url_of_the_second_subsite_default_lab_ur", "URL of the second subsite (default: "
                             "<lab-url>/site2, subdirectory install)"))
    parser.add_argument("--categories", default=None,
                        help=_t("comma_separated_categories_to_run_networ", "comma-separated categories to run: "
                             "network-admin,subsite-isolation,"
                             "cross-subsite (default: all)"))
    parser.add_argument("--post-id", type=int, default=1,
                        help=_t("fixture_post_id_that_exists_only_on_the", "fixture post id that exists only on the "
                             "main site (default: 1)"))
    parser.add_argument("--page-id", type=int, default=1,
                        help=_t("fixture_page_id_that_exists_only_on_the", "fixture page id that exists only on the "
                             "main site (default: 1)"))
    parser.add_argument("--user-id", type=int, default=1,
                        help=_t("fixture_user_id_that_exists_only_on_the", "fixture user id that exists only on the "
                             "main site (default: 1)"))
    parser.add_argument("--admin-slug", default="admin",
                        help=_t("username_slug_of_a_main_site_only_admin", "username slug of a main-site-only admin "
                             "(default: admin)"))
    parser.add_argument("--dry-run", action="store_true",
                        help=_t("show_the_check_plan_without_sending_any", "show the check plan without sending any "
                             "request"))
    parser.add_argument("--out", default=None,
                        help=_t("output_directory_for_multisite_json_defa", "output directory for multisite.json "
                             "(default: audits/multisite-<slug>)"))
    parser.add_argument("--quiet", action="store_true",
                        help=_t("suppress_per_check_progress_lines", "suppress per-check progress lines"))
    return parser


def cmd_multisite(args):
    """Handler for `wp-audit multisite` (called from cli.py).

    args: parsed argparse namespace from build_multisite_parser().
    Returns an exit code (0 = done, 1 = error, 2 = bad usage).
    """
    from .cli import validate_lab_url

    categories = None
    if args.categories:
        categories = [c.strip() for c in args.categories.split(",") if c.strip()]
        unknown = [c for c in categories if c not in CATEGORIES]
        if unknown:
            print(_t("multisite_unknown_categor_valid", "multisite: unknown categor%s: %s (valid: %s)")
                  % ("y" if len(unknown) == 1 else "ies",
                     ", ".join(unknown), ", ".join(CATEGORIES)))
            return 2
    try:
        lab_url = validate_lab_url(args.lab_url)
    except ValueError as exc:
        print("multisite: %s" % exc)
        return 1
    out_dir = args.out or ("audits/multisite-%s" % (args.slug or "lab"))
    try:
        result = run_multisite(
            lab_url, slug=args.slug, out_dir=out_dir,
            categories=categories, site2=args.site2,
            post_id=args.post_id, page_id=args.page_id,
            user_id=args.user_id, admin_slug=args.admin_slug,
            dry_run=args.dry_run, quiet=args.quiet)
    except ValueError as exc:
        print("multisite: %s" % exc)
        return 1
    if result.get("status") == "dry-run":
        print(_t("multisite_dry_run_checks_planned_no_requ", "multisite dry-run: %d checks planned (no request sent):")
              % len(result["plan"]))
        for item in result["plan"]:
            print("  [%s] %s (%s, %s) -> %s [expect %s]"
                  % (item["category"], item["id"], item["role"],
                     item["method"], item["url"],
                     item["expected_status"]))
        return 0
    summary = result["summary"]
    print(_t("multisite_done_checks_closed_confirmed_i", "multisite done: %d checks, %d closed, %d CONFIRMED, "
          "%d inconclusive.")
          % (summary["total"], summary["closed"], summary["confirmed"],
             summary["inconclusive"]))
    for category, counts in result["by_category"].items():
        print(_t("checks_closed_confirmed_inconclusive", "  %s: %d checks, %d closed, %d CONFIRMED, %d inconclusive")
              % (category, counts["total"], counts["closed"],
                 counts["confirmed"], counts["inconclusive"]))
    if result.get("out_path"):
        print(_t("result_written_to", "Result written to %s") % result["out_path"])
    if summary["confirmed"]:
        print(_t("warning_multisite_check_s_confirmed_read", "WARNING: %d multisite check(s) CONFIRMED — read "
              "multisite.json before treating any of them as a "
              "finding; confirm impact and scope first.")
              % summary["confirmed"])
    return 0
