"""lab_profiles.py — lab profiles for ``lab up --profile <name>`` (LAB-ONLY).

A profile pre-installs the common dependencies one class of audit
targets needs, so the lab matches how the target is actually used
instead of a bare WordPress install. Profiles are data, not code:
each profile lists the wordpress.org plugins to install (in order,
each with the reason it is needed), the wp-cli steps to run (if any),
and notes about what the profile does not cover.

Profiles (every plugin slug below was verified to exist on
wordpress.org):

- ``woocommerce`` — a store: WooCommerce itself plus its two official
  payment gateways (Stripe and PayPal Payments), so checkout, order,
  and payment-gateway code paths exist in the lab.
- ``multisite`` — no plugins. The profile converts the single-site lab
  into a multisite network (subdirectory mode, no DNS needed) via
  ``wp core multisite-convert``, so network-admin and subsite checks
  have a real network to run against.
- ``lms`` — a learning site: LearnPress plus its official Course Review
  add-on, so course, lesson, quiz, enrollment, and review code paths
  exist in the lab.

How a profile installs (never rewritten here, only called):

- Plugins go through the existing public installer
  ``compat.install_plugin_dependency`` — wp-cli
  ``wp plugin install <slug> --activate`` when wp-cli is present,
  otherwise the wp-admin upload path (``lab.install_plugin``) with
  the lab admin session.
- wp-cli steps go through the existing public runner
  ``compat.default_runner`` — plain local ``wp ... --path=<wp-dir>``
  commands, no network target involved.

Safety: profiles only ever touch the local lab. ``install_profile``
rejects a non-localhost ``lab_url`` the same way the rest of the lab
code does, before installing anything. A plugin that fails to install
is recorded in the result and does not stop the remaining items; the
caller decides whether the profile as a whole counts as ready.
"""

import copy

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


# ---------------------------------------------------------------------------
# Profile definitions
# ---------------------------------------------------------------------------

PROFILES = {
    "woocommerce": {
        "description": (
            "WooCommerce store: the shop itself plus its official "
            "payment gateways, so checkout, order, and payment code "
            "paths exist in the lab."),
        "plugins": [
            {
                "slug": "woocommerce",
                "why": (
                    "The store itself (products, cart, checkout, "
                    "orders, Customer role). Most WooCommerce targets "
                    "assume it is active."),
            },
            {
                "slug": "woocommerce-gateway-stripe",
                "why": (
                    "Official Stripe gateway (requires WooCommerce). "
                    "Adds a real payment-gateway surface to checkout; "
                    "test mode works with Stripe test keys, no live "
                    "account needed."),
            },
            {
                "slug": "woocommerce-paypal-payments",
                "why": (
                    "Official PayPal gateway (requires WooCommerce). "
                    "Adds PayPal / card checkout buttons on product, "
                    "cart, and checkout pages."),
            },
        ],
        "wp_cli_steps": [],
        "notes": [
            "Gateways stay in test/sandbox mode — no live keys are "
            "ever entered in the lab.",
            "Products, orders, and coupons are not created by the "
            "profile; create them in the lab admin (or with the "
            "per-type object factory) before auditing a target that "
            "needs them.",
        ],
    },
    "multisite": {
        "description": (
            "Multisite network: converts the single-site lab into a "
            "network (subdirectory mode), so network-admin, "
            "subsite-isolation, and cross-subsite checks have a real "
            "network to run against."),
        "plugins": [],
        "wp_cli_steps": [
            {
                "argv": [
                    "wp", "core", "multisite-convert",
                    "--title=Lab Network", "--base=/",
                ],
                "why": (
                    "Convert the single-site lab into a multisite "
                    "network and write the network constants into "
                    "wp-config.php. Subdirectory mode is used "
                    "(subsites at <lab-url>/site2/, ...) because it "
                    "needs no DNS or host entries on localhost."),
                "skip_if": "multisite",
            },
        ],
        "notes": [
            "No plugin is installed by this profile — the network "
            "setup itself is the dependency.",
            "Needs wp-cli. Without it the step is recorded as failed "
            "with manual steps (Tools -> Network Setup in the lab "
            "admin, subdirectories).",
            "After the conversion, log in again (the admin session "
            "changes) and create at least one subsite at /site2/ "
            "before running multisite checks. See the 'Multisite lab' "
            "section in docs/wiki/Lab-setup.md.",
            "To go back to a single site, remove the multisite "
            "constants from wp-config.php and restore a pre-network "
            "snapshot (wp-audit lab restore).",
        ],
    },
    "lms": {
        "description": (
            "Learning site: LearnPress plus its official Course Review "
            "add-on, so course, lesson, quiz, enrollment, and review "
            "code paths exist in the lab."),
        "plugins": [
            {
                "slug": "learnpress",
                "why": (
                    "The LMS itself (courses, lessons, quizzes, "
                    "enrollments, orders). Most LMS targets assume a "
                    "course object exists."),
            },
            {
                "slug": "learnpress-course-review",
                "why": (
                    "Official LearnPress add-on (requires LearnPress). "
                    "Adds course ratings and reviews — the review "
                    "submission and display paths."),
            },
        ],
        "wp_cli_steps": [],
        "notes": [
            "Courses, lessons, and quizzes are not created by the "
            "profile; create them in the lab admin (or with the "
            "per-type object factory) before auditing a target that "
            "needs them.",
            "Only one LMS is installed: running two LMS plugins at "
            "once (e.g. LearnPress plus Tutor LMS) registers "
            "overlapping course types and roles, so the profile "
            "picks LearnPress. Install Tutor LMS separately if a "
            "target specifically needs it.",
        ],
    },
}

# Slug shown in the skip reason when a step is already done.
_SKIP_REASON = {
    "multisite": "lab is already a multisite network",
}


# ---------------------------------------------------------------------------
# Lookup helpers (pure functions)
# ---------------------------------------------------------------------------

def list_profiles():
    """Return the available profile names, sorted."""
    return sorted(PROFILES)


def get_profile(name):
    """Return a copy of the profile definition for ``name``.

    The name is matched case-insensitively with surrounding
    whitespace stripped. Raise ValueError with the available names
    for an unknown profile.
    """
    key = (name or "").strip().lower()
    if key not in PROFILES:
        raise ValueError(
            _t("unknown_lab_profile_available", "unknown lab profile %r (available: %s)")
            % (name, ", ".join(list_profiles())))
    return copy.deepcopy(PROFILES[key])


def profile_plan(name):
    """Return the human-readable install plan for a profile.

    One line per item, in install order: plugins first, then wp-cli
    steps, then notes. Pure function — no lab contact, safe for
    ``--dry-run`` output.
    """
    profile = get_profile(name)
    lines = []
    for plugin in profile["plugins"]:
        lines.append("install plugin %s — %s"
                     % (plugin["slug"], plugin["why"]))
    for step in profile["wp_cli_steps"]:
        lines.append("run: %s — %s"
                     % (" ".join(step["argv"]), step["why"]))
    if not lines:
        lines.append("(no plugins to install — setup steps only)")
    for note in profile["notes"]:
        lines.append("note: %s" % note)
    return lines


# ---------------------------------------------------------------------------
# Install (lab-only; calls existing public functions)
# ---------------------------------------------------------------------------

def _is_multisite(wp_dir, runner):
    """True when the lab WordPress is already a multisite network.

    Asks wp-cli (``wp config get MULTISITE``); any failure or missing
    wp-cli means "not known to be multisite" (False), so the caller
    attempts the conversion and reports the real outcome.
    """
    if runner is None:
        return False
    argv = ["wp", "config", "get", "MULTISITE"]
    if wp_dir:
        argv.append("--path=%s" % wp_dir)
    try:
        rc, out, _err = runner(argv, timeout=30)
    except Exception:
        return False
    return rc == 0 and (out or "").strip() == "1"


def _run_wp_cli_step(step, wp_dir, runner):
    """Run one profile wp-cli step; return (ok, detail).

    ``step`` is a ``wp_cli_steps`` entry. ``--path=<wp_dir>`` is
    appended when a wp_dir is given. A missing runner (no wp-cli
    available) is a clean failure with a clear reason, never a crash.
    """
    if runner is None:
        return False, ("wp-cli is not available — run this step by hand: "
                       "%s" % " ".join(step["argv"]))
    argv = list(step["argv"])
    if wp_dir:
        argv.append("--path=%s" % wp_dir)
    try:
        rc, out, err = runner(argv, timeout=300)
    except Exception as exc:
        return False, "wp-cli step failed to run: %s" % exc
    if rc == 0:
        return True, (out or "").strip()[:200]
    detail = (err or out or "").strip()
    return False, ("wp-cli step failed (exit %s): %s"
                   % (rc, detail[:200] if detail else "no output"))


def install_profile(name, lab_url, wp_dir=None, admin_cookies=None,
                    runner=None, installer=None, downloader=None):
    """Pre-install one lab profile into the local lab.

    ``lab_url`` must be localhost (rejected otherwise, before
    anything is installed). Plugins are installed in profile order
    through ``installer`` (default:
    ``compat.install_plugin_dependency`` — wp-cli, else the wp-admin
    upload path via ``lab.install_plugin``); wp-cli steps run through
    ``runner`` (default: ``compat.default_runner``). ``installer``
    and ``runner`` are injectable so tests can mock them; ``installer``
    must accept the ``install_plugin_dependency`` signature and return
    its ``{"ok": bool, "method": str, "detail": str}`` dict (a plain
    True/False return is also accepted).

    Returns a result dict::

        {"profile": name, "ok": bool,
         "installed": [slugs installed OK],
         "failed": [{"item": slug-or-step, "detail": str}, ...],
         "skipped": [{"item": step, "detail": str}, ...],
         "steps": [{"step": argv-joined, "ok": bool, "detail": str}]}

    ``ok`` is True only when every plugin and step succeeded (skipped
    steps do not count as failures). A single failure never stops the
    remaining items. Raises ValueError for an unknown profile name or
    a non-localhost lab URL.
    """
    profile = get_profile(name)
    from .lab import _require_local
    _require_local(lab_url)
    if installer is None:
        from . import compat as compat_mod
        installer = compat_mod.install_plugin_dependency
    if runner is None:
        from . import compat as compat_mod
        runner = compat_mod.default_runner

    result = {"profile": (name or "").strip().lower(), "ok": True,
              "installed": [], "failed": [], "skipped": [], "steps": []}

    def _record_install(outcome, item):
        if isinstance(outcome, dict):
            ok = bool(outcome.get("ok"))
            detail = outcome.get("detail") or ""
        else:
            ok = bool(outcome)
            detail = ""
        if ok:
            result["installed"].append(item)
        else:
            result["ok"] = False
            result["failed"].append(
                {"item": item, "detail": detail or "install failed"})

    for plugin in profile["plugins"]:
        slug = plugin["slug"]
        try:
            outcome = installer(slug, lab_url, wp_dir=wp_dir,
                                admin_cookies=admin_cookies,
                                runner=runner, downloader=downloader)
        except Exception as exc:
            outcome = {"ok": False, "method": "none",
                       "detail": "installer raised: %s" % exc}
        _record_install(outcome, slug)

    for step in profile["wp_cli_steps"]:
        argv_text = " ".join(step["argv"])
        skip_if = step.get("skip_if")
        if skip_if and _is_multisite(wp_dir, runner):
            reason = _SKIP_REASON.get(
                skip_if, "already done (%s)" % skip_if)
            result["skipped"].append({"item": argv_text, "detail": reason})
            result["steps"].append(
                {"step": argv_text, "ok": True, "detail": reason})
            continue
        ok, detail = _run_wp_cli_step(step, wp_dir, runner)
        result["steps"].append(
            {"step": argv_text, "ok": ok, "detail": detail})
        if not ok:
            result["ok"] = False
            result["failed"].append({"item": argv_text, "detail": detail})

    return result
