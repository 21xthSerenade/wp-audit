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
import json
import os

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
# Auto-apply state (v1.2): which profiles the lab already has
# ---------------------------------------------------------------------------
# The lab is stateful — once a profile is installed it stays for the
# next target that needs it, so re-apply is skipped. State lives in
# the user's config directory (NOT in the repo): applied profile
# names, whether the multisite prompt was already shown for this lab
# conversion, and which LMS the lab already runs (for the conflict
# rule below). The file is JSON; a missing or broken file means
# "nothing applied yet", never an error.

def default_lab_profile_state_path():
    """Default path of the lab-profile state file."""
    return os.path.join(os.path.expanduser("~"), ".config", "wp-audit",
                        "lab-profiles.json")


def load_lab_profile_state(path=None):
    """Read the lab-profile state file; a fresh state when absent/broken."""
    path = path or default_lab_profile_state_path()
    state = {"applied": [], "multisite_prompted": False,
             "multisite_converted": False, "network": False,
             "lms_source": None, "snapshot_dir": None}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return state
    if not isinstance(data, dict):
        return state
    applied = data.get("applied")
    if isinstance(applied, list):
        state["applied"] = [str(p) for p in applied
                            if str(p) in PROFILES]
    state["multisite_prompted"] = bool(data.get("multisite_prompted"))
    state["multisite_converted"] = bool(data.get("multisite_converted"))
    state["network"] = bool(data.get("network"))
    lms_source = data.get("lms_source")
    state["lms_source"] = str(lms_source) if lms_source else None
    snapshot_dir = data.get("snapshot_dir")
    state["snapshot_dir"] = str(snapshot_dir) if snapshot_dir else None
    return state


def save_lab_profile_state(state, path=None):
    """Write the lab-profile state file atomically (.tmp + os.replace)."""
    path = path or default_lab_profile_state_path()
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    data = {"applied": [str(p) for p in (state or {}).get("applied", [])
                        if str(p) in PROFILES],
            "multisite_prompted": bool((state or {}).get(
                "multisite_prompted")),
            "multisite_converted": bool((state or {}).get(
                "multisite_converted")),
            "network": bool((state or {}).get("network")),
            "lms_source": (state or {}).get("lms_source"),
            "snapshot_dir": (state or {}).get("snapshot_dir")}
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
    return path


# ---------------------------------------------------------------------------
# Profile interaction rules (v1.2, enforced in code, not just docs)
# ---------------------------------------------------------------------------
# - WooCommerce + LMS coexist: no rule between them.
# - Two LMS plugins conflict (overlapping course types and roles):
#   the ``lms`` profile installs LearnPress. When the target itself
#   IS a different LMS (tutor-lms, lifterlms, ...), installing
#   LearnPress alongside it would register the overlapping types and
#   roles — so the profile is refused/skipped with a clear message
#   and the audit continues with the target's own LMS. When the lab
#   already runs an LMS from a previous apply, the profile is reused
#   (no second install), never installed twice.

def lms_conflict(applied, requested, target_slug=None, metadata=None,
                 requires_plugins=None, lms_source=None):
    """Check the two-LMS conflict rule for one target.

    Returns ``{"conflict": bool, "reason": str, "action": str}`` where
    ``action`` is "skip" (refuse the lms profile), "reuse" (the lab
    already has an LMS — use it, do not install again) or "apply"
    (safe to install the lms profile). ``applied`` is the list of
    profiles already in the lab; ``requested`` the detected profiles
    for this target; ``lms_source`` is the LMS slug the lab already
    runs (from state), if any.
    """
    if "lms" not in (requested or []):
        return {"conflict": False, "reason": "",
                "action": "apply"}
    if "lms" in (applied or []):
        return {"conflict": False,
                "reason": ("LMS profile already applied in the lab"
                           + (" (%s)" % lms_source if lms_source else "")
                           + " — reusing it, not installing again."),
                "action": "reuse"}
    from . import profiles as _profiles_mod
    source = _profiles_mod.detect_lms_source(
        target_slug, metadata, requires_plugins)
    if source and source != "learnpress":
        return {"conflict": True,
                "reason": (
                    "target %s is itself an LMS (%s) — installing the "
                    "LearnPress profile alongside it would register "
                    "overlapping course types and roles, so the lms "
                    "profile is skipped; audit with the target's own "
                    "LMS." % (target_slug or source, source)),
                "action": "skip"}
    return {"conflict": False, "reason": "", "action": "apply"}


def decide_multisite(allow_auto, interactive, already_network=False,
                     prompted_before=False):
    """Decide what to do about a needed ``multisite`` profile.

    Returns one of "convert" (go ahead), "prompt" (ask the user
    first) or "skip" (do not convert). Rules, in order:

    - already a network -> "skip" (nothing to convert).
    - ``allow_auto`` ON (setting ``lab.allow_multisite_auto`` / CLI
      ``--allow-multisite-auto``) -> "convert" with no prompt.
    - not interactive (piped stdin, scripts, ``--yes`` flows) ->
      "skip": the default is NO, and a non-interactive run must
      never silently convert the lab.
    - already prompted once for this lab conversion -> "skip": the
      prompt appears once per lab conversion, not once per audit.
    - otherwise -> "prompt".
    """
    if already_network:
        return "skip"
    if allow_auto:
        return "convert"
    if not interactive:
        return "skip"
    if prompted_before:
        return "skip"
    return "prompt"


def prompt_multisite_convert(input_fn=None, print_fn=None):
    """Ask once whether to convert the lab into a multisite network.

    Default answer is NO: an empty answer, anything other than
    "y"/"yes", EOF, or a non-interactive stdin all decline. Returns
    True only on an explicit yes. ``input_fn`` / ``print_fn`` are
    injectable so tests can drive the prompt without a terminal.
    """
    _print = print_fn or print
    _input = input_fn or input
    _print(_t("multisite_convert_prompt",
              "This target needs the multisite profile: converting the "
              "lab into a network is semi-permanent (going back needs "
              "a snapshot restore) and changes role/user handling and "
              "activation scope. A snapshot is taken before converting."))
    try:
        answer = _input(_t("convert_lab_to_multisite_y_n",
                           "Convert the lab to a multisite network? [y/N]: "))
    except (EOFError, KeyboardInterrupt):
        return False
    return str(answer or "").strip().lower() in ("y", "yes")


def apply_auto_profiles(detected, lab_url, wp_dir=None,
                        admin_cookies=None, state=None, state_path=None,
                        allow_multisite_auto=False, interactive=True,
                        confirm_fn=None, snapshot_fn=None,
                        installer=None, runner=None, target_slug=None,
                        metadata=None, requires_plugins=None):
    """Apply only the detected profiles to the lab (v1.2 auto-apply).

    ``detected`` is the confirmed profile list for this target
    (from ``profiles.confirm_profiles``). Profiles already in the
    lab state are skipped (the lab is stateful); the two-LMS
    conflict rule refuses the ``lms`` profile when the target is
    itself a different LMS; ``multisite`` goes through
    ``decide_multisite`` (auto / prompt-once / never-silent) and a
    snapshot is taken before converting (``snapshot_fn(lab_url,
    wp_dir, out_dir)`` — when it raises, the conversion is aborted
    and recorded as failed). ``confirm_fn`` answers the multisite
    prompt (default: ``prompt_multisite_convert``); ``installer`` /
    ``runner`` are injected into ``install_profile`` (tests pass
    fakes — no real install ever runs from a unit test).

    Returns a record dict (also written to the lab state file)::

        {"detected": [...], "applied": [...], "skipped": [...],
         "failed": [...], "network": bool,
         "snapshot_dir": str|None, "multisite_prompted": bool}

    ``network`` is True when the lab is (now) a multisite network —
    results of such an audit are read as network results, not
    single-site results. Never raises for a profile failure: a
    failed profile is recorded and the audit continues with what is
    available (the compat pre-check still catches undeclared
    dependencies and records them in the coverage statement).
    """
    detected = [p for p in PROFILES if p in (detected or [])]
    own_state = state is None
    if own_state:
        state = load_lab_profile_state(state_path)
    applied_state = list(state.get("applied") or [])
    record = {"detected": list(detected), "applied": [],
              "skipped": [], "failed": [],
              "network": bool(state.get("network")),
              "snapshot_dir": state.get("snapshot_dir"),
              "multisite_prompted": bool(state.get("multisite_prompted"))}
    if not detected:
        return record

    for profile in detected:
        if profile in applied_state:
            record["skipped"].append(
                {"profile": profile,
                 "reason": "already applied in the lab — reusing it"})
            continue
        if profile == "lms":
            check = lms_conflict(
                applied_state, detected, target_slug=target_slug,
                metadata=metadata, requires_plugins=requires_plugins,
                lms_source=state.get("lms_source"))
            if check["action"] == "reuse":
                record["skipped"].append(
                    {"profile": profile, "reason": check["reason"]})
                continue
            if check["conflict"]:
                record["skipped"].append(
                    {"profile": profile, "reason": check["reason"]})
                continue
        if profile == "multisite":
            already_network = bool(state.get("network"))
            decision = decide_multisite(
                allow_multisite_auto, interactive,
                already_network=already_network,
                prompted_before=bool(state.get("multisite_prompted")))
            if decision == "skip":
                reason = ("lab is already a multisite network"
                          if already_network else
                          "multisite conversion not approved "
                          "(auto-apply off and no confirmation)")
                record["skipped"].append(
                    {"profile": profile, "reason": reason})
                if already_network:
                    record["network"] = True
                continue
            if decision == "prompt":
                ask = confirm_fn or prompt_multisite_convert
                try:
                    approved = bool(ask())
                except Exception:
                    approved = False
                record["multisite_prompted"] = True
                state["multisite_prompted"] = True
                if not approved:
                    record["skipped"].append(
                        {"profile": profile,
                         "reason": "multisite conversion declined — "
                                   "audit continues on a single-site lab"})
                    continue
            # Convert: snapshot first, then the profile step.
            snapshot_dir = None
            if snapshot_fn is not None:
                try:
                    snap = snapshot_fn(lab_url, wp_dir)
                    if isinstance(snap, dict):
                        snapshot_dir = (snap.get("snapshot_dir")
                                        or snap.get("out_dir"))
                    elif snap:
                        snapshot_dir = str(snap)
                except Exception as exc:
                    record["failed"].append(
                        {"profile": profile,
                         "detail": ("pre-conversion snapshot failed "
                                    "(%s) — conversion aborted, audit "
                                    "continues on a single-site lab"
                                    % exc)})
                    continue
                record["snapshot_dir"] = snapshot_dir
                state["snapshot_dir"] = snapshot_dir
        try:
            result = install_profile(
                profile, lab_url, wp_dir=wp_dir,
                admin_cookies=admin_cookies, runner=runner,
                installer=installer)
        except Exception as exc:
            record["failed"].append(
                {"profile": profile, "detail": "install failed: %s" % exc})
            continue
        if result.get("ok"):
            record["applied"].append(profile)
            applied_state.append(profile)
            if profile == "multisite":
                record["network"] = True
                state["network"] = True
                state["multisite_converted"] = True
            if profile == "lms":
                state["lms_source"] = "learnpress"
        else:
            failed_items = result.get("failed") or []
            detail = "; ".join(
                str(item.get("detail") or item.get("item") or "?")
                for item in failed_items) or "install failed"
            record["failed"].append(
                {"profile": profile, "detail": detail})

    state["applied"] = [p for p in PROFILES if p in applied_state]
    state["multisite_prompted"] = bool(record["multisite_prompted"])
    if record["network"]:
        state["network"] = True
    if record["snapshot_dir"]:
        state["snapshot_dir"] = record["snapshot_dir"]
    if own_state:
        try:
            save_lab_profile_state(state, state_path)
        except OSError:
            pass
    return record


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
            "subsite-isolation, cross-subsite, and tenant-isolation "
            "checks have a real network to run against."),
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
