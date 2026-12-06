"""destructive.py — destructive-probe guard (spec #11, P2, real detector).

Probes are read-only by default. A probe is DESTRUCTIVE when it
deletes or overwrites something: DELETE method, an action like
delete/trash, a parameter value saying delete/overwrite, or a
file-write endpoint.

is_destructive(probe) -> True/False for one probe dict.
check_destructive(plan, allow_destructive=False) -> (safe_plan, blocked):
splits a probe plan into the probes that may run and the ones blocked.
Destructive probes run only with an explicit --allow-destructive AND
only against the local lab (lab_url must be localhost — the existing
safety lock in probes.py / lab.py already enforces that; this module
also exposes is_local_lab() so callers can check early).

The CLI flag --allow-destructive and the run_plan() integration are
the coordinator's — see the wiring snippets at the bottom of this
file. This module never runs anything.
"""

import re
import urllib.parse

__all__ = ["is_destructive", "check_destructive", "is_local_lab",
           "DESTRUCTIVE_ACTIONS", "DESTRUCTIVE_METHODS"]

# HTTP methods that always change or remove server state.
DESTRUCTIVE_METHODS = {"DELETE"}

# Action / parameter names and values that mean delete or overwrite.
# Matched case-insensitively, as whole words where the value allows it.
DESTRUCTIVE_ACTIONS = {
    "delete", "trash", "remove", "destroy", "drop", "wipe", "purge",
    "uninstall", "overwrite",
}

# Parameter names whose VALUE decides destructiveness (e.g.
# action=delete, mode=overwrite, do=trash). A probe with
# action=update is not destructive; action=delete is.
_ACTION_PARAMS = {"action", "do", "mode", "operation", "op", "task",
                  "what", "cmd", "command"}

# URL path fragments that mean a delete/trash endpoint.
_DESTRUCTIVE_PATHS = ("/delete", "/trash", "/remove", "/destroy",
                     "/purge", "/wipe", "/uninstall")

# An explicit opt-in on the probe itself ("destructive": true) always
# counts, and ("destructive": false) never overrides the other checks
# — a probe that deletes is destructive even if it claims otherwise.
_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def is_local_lab(lab_url):
    """True when lab_url points at localhost (safety-lock rule).

    Mirrors the rule in probes.py / lab.py: only 127.0.0.1, localhost
    and ::1 count as local. Anything else needs the explicit
    WP_AUDIT_ALLOW_REMOTE_LAB=1 escape hatch, which this guard does
    NOT grant — destructive probes are lab-only, full stop.
    """
    try:
        host = (urllib.parse.urlparse(str(lab_url)).hostname or "")
    except ValueError:
        return False
    return host.lower() in _LOCAL_HOSTS


def _text_fields(probe):
    """(method, url, data, action_values) pulled from a probe dict.

    Probe dicts vary (library probes use url_template + data; planned
    probes may use url + params). All known spellings are checked so
    a destructive probe cannot hide behind a different key name.
    """
    method = str(probe.get("method") or "GET").strip().upper()
    url = str(probe.get("url_template") or probe.get("url") or "")
    data = probe.get("data")
    if data is None:
        data = probe.get("body") or ""
    if not isinstance(data, str):
        data = str(data)
    action_values = []
    for key in _ACTION_PARAMS:
        if probe.get(key) is not None:
            action_values.append(str(probe.get(key)))
    params = probe.get("params")
    if isinstance(params, dict):
        for key, value in params.items():
            if str(key).lower() in _ACTION_PARAMS:
                action_values.append(str(value))
    # data= "action=delete&..." — parse query-style bodies too.
    if data:
        try:
            parsed = urllib.parse.parse_qs(data)
            for key, values in parsed.items():
                if key.lower() in _ACTION_PARAMS:
                    action_values.extend(values)
        except ValueError:
            pass
    return method, url, data, action_values


def _is_destructive_action(value):
    """True when an action value means delete/overwrite.

    Exact match ("delete") plus token match on _/- separators
    ("delete_post", "trash-comment", "remove_user" all count — these
    are the usual WordPress AJAX action names). A single token that
    merely CONTAINS the word ("undelete") does NOT count.
    """
    if not isinstance(value, str):
        return False
    lowered = value.strip().lower()
    if lowered in DESTRUCTIVE_ACTIONS:
        return True
    for token in re.split(r"[_-]+", lowered):
        if token in DESTRUCTIVE_ACTIONS:
            return True
    return False


def is_destructive(probe):
    """True when a probe deletes or overwrites (dict probe -> bool).

    Checks, in order:
    1. explicit "destructive": true on the probe;
    2. DELETE method;
    3. a destructive path fragment in the URL (/delete, /trash, ...);
    4. an action parameter whose value is a destructive action
       (action=delete, mode=overwrite, ...);
    5. the raw data/body naming a destructive action.
    """
    if not isinstance(probe, dict):
        return False
    if probe.get("destructive") is True:
        return True
    method, url, data, action_values = _text_fields(probe)
    if method in DESTRUCTIVE_METHODS:
        return True
    path = urllib.parse.urlparse(url).path.lower()
    if any(fragment in path for fragment in _DESTRUCTIVE_PATHS):
        return True
    for value in action_values:
        if _is_destructive_action(value):
            return True
    lowered_data = data.lower()
    for action in DESTRUCTIVE_ACTIONS:
        if ("action=%s" % action) in lowered_data.replace(" ", ""):
            return True
    return False


def check_destructive(plan, allow_destructive=False):
    """Split a probe plan into (safe_plan, blocked).

    allow_destructive=False (default): destructive probes are removed
    from safe_plan and listed in blocked (with their probe id + the
    reason "destructive"). allow_destructive=True: the plan passes
    through unchanged and blocked is empty — the caller must still
    enforce lab-only (is_local_lab) before running it.
    """
    safe_plan = []
    blocked = []
    for probe in plan or []:
        if is_destructive(probe) and not allow_destructive:
            blocked.append({
                "id": probe.get("id") if isinstance(probe, dict)
                      else str(probe),
                "reason": "destructive probe blocked (needs "
                          "--allow-destructive, lab-only)",
            })
        else:
            safe_plan.append(probe)
    return safe_plan, blocked


# ---------------------------------------------------------------------------
# Wiring snippets (for the coordinator; do NOT edit cli.py / probes.py
# here — only the snippets below).
#
# 1) cli.py — parser flag, in the audit command's argument setup
#    (near the other --static-only / --lab-url options):
#
#   parser.add_argument("--allow-destructive", action="store_true",
#                       help="allow destructive probes (delete/overwrite) "
#                            "— lab-only, localhost only; without this "
#                            "flag destructive probes are blocked")
#
# 2) cli.py — pass it into run_plan() at the run_plan() call site
#    (currently: probes_mod.run_plan(lab_url, plan, static_findings,
#    out_dir, cookies=..., context=..., mvdp_confirmed=mvdp, lang=lang)):
#
#   summary = probes_mod.run_plan(
#       lab_url, plan, static_findings, out_dir,
#       cookies=cookies, context=context,
#       mvdp_confirmed=mvdp, lang=lang,
#       allow_destructive=getattr(opts, "allow_destructive", False))
#
# 3) probes.py — run_plan() signature + filtering, at the top of
#    run_plan() (after _require_local(lab_url), before the results
#    loop), so blocked probes are recorded as skipped, not silently
#    dropped:
#
#   def run_plan(lab_url, plan, static_findings, audit_dir, cookies=None,
#                context=None, roles_allowed=None, mvdp_confirmed=False,
#                include_out_of_scope=False, lang="en",
#                allow_destructive=False):
#       ...
#       from . import destructive as _destructive_mod
#       if not allow_destructive:
#           plan, _blocked = _destructive_mod.check_destructive(plan)
#           for _b in _blocked:
#               results.append(_skipped_result(
#                   by_id.get(_b["id"], {"id": _b["id"]}), _b["reason"]))
#       elif not _destructive_mod.is_local_lab(lab_url):
#           raise ValueError("destructive probes need a localhost lab "
#                            "(--allow-destructive is lab-only)")
#
#    NOTE: the _skipped_result() call above needs by_id built first —
#    move the by_id construction above the filter, or record blocked
#    probes after the _order_plan() step using the ordered plan's own
#    probe dicts. Either way, blocked probes must appear in
#    dynamic.json as verdict "skipped" with the destructive reason.
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    import sys
    import json
    # Tiny demo on probe dicts passed as JSON on the command line.
    for raw in sys.argv[1:]:
        probe = json.loads(raw)
        print("%s -> destructive=%s"
              % (probe.get("id"), is_destructive(probe)))
