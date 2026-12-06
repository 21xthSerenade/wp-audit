"""fuzz.py — STUB v1.1 (P2): systematic ffuf-style fuzzing — NOT IMPLEMENTED YET.

HONEST STATUS: this module ONLY contains planning (plan_fuzz, real) and
design. The fuzz_rest() / fuzz_ajax() / fuzz_params() execution functions
deliberately raise NotImplementedError("v1.1 — stub"). Do not claim fuzzing
is running before those functions are written and tested in the lab.

Design (v1.1 target)
--------------------
ffuf style: one wordlist -> many requests, but tightly limited because
the target is the local lab WordPress, not a live site.

1. Target sources — ALWAYS from static.json (not guesses):
   - entry_points type "rest"     -> GET/POST /wp-json/<namespace>/<route>
   - entry_points type "ajax-*"   -> POST /wp-admin/admin-ajax.php?action=<name>
   - entry_points type "admin-post*" -> POST /wp-admin/admin-post.php?action=<name>
   - sinks in the same file      -> payload class hints
     (sink-sql -> SQLi payloads, sink-echo -> XSS, sink-unserialize -> PHP
     object injection, sink-upload -> file names / extensions).

2. Wordlist sources — local files in data/wordlists/ (NOT YET in the repo):
   - params.txt    — common WP parameter names (id, post_id, user_id, file, ...)
   - sqli.txt      — classic SQLi payloads (' OR 1=1 --, UNION SELECT, ...)
   - xss.txt       — XSS payloads (<script>, "><img onerror=...>, ...)
   - traversal.txt — ../, ..%2f, /etc/passwd, ...
   - filenames.txt — extensions & file names for uploads (shell.php, .htaccess)
   Wordlists are NOT auto-downloaded from the internet — the user adds
   the files to data/wordlists/, or the tool uses a small built-in list
   written explicitly in code (not AI-generated at runtime).

3. Safety limits (lab-only, mandatory):
   - lab_url MUST be localhost (config.LOCAL_HOSTS) — same as probes.py.
   - Maximum MAX_REQUESTS_PER_MINUTE requests/minute (default 60) — pause
     between requests, do not flood your own lab until MariaDB/PHP stalls.
   - Maximum MAX_REQUESTS_PER_TARGET per target (default 200) — stop
     when there is enough evidence, do not brute force endlessly.
   - Only unauthenticated / subscriber / customer roles (per hunt
     rules) — never use admin credentials for fuzzing.
   - One request per call (utils.run_curl / probes.run_probe pattern),
     not a script with many payloads at once.
   - Interesting results (status changed, response length changed
     drastically, error keywords) are recorded in dynamic.json as
     candidates — NOT automatically treated as findings; still need
     manual confirmation / follow-up probes as usual.

4. Planned v1.1 flow:
   plan_fuzz(static.json)          -> FuzzPlan (already real in v1.0)
   fuzz_rest(lab_url, plan, ...)   -> run REST targets (TODO v1.1)
   fuzz_ajax(lab_url, plan, ...)   -> run AJAX targets (TODO v1.1)
   fuzz_params(lab_url, plan, ...) -> fuzz parameter names (TODO v1.1)

Example FuzzPlan (plan_fuzz output for a plugin with 1 REST route):
    {
      "version": "v1.1-stub-plan",
      "generated_at": "2026-12-06T...",
      "targets": [
        {
          "kind": "rest",
          "method": "GET",
          "route": "/wp-json/myplugin/v1/items",
          "role": "unauthenticated",
          "file": "includes/api.php",
          "line": 42,
          "params": ["id"],
          "payload_classes": ["idor", "sqli"],
          "wordlist": "data/wordlists/params.txt",
          "max_requests": 200
        },
        {
          "kind": "ajax",
          "method": "POST",
          "action": "myplugin_save",
          "url": "/wp-admin/admin-ajax.php?action=myplugin_save",
          "role": "subscriber",
          "file": "includes/ajax.php",
          "line": 17,
          "params": [],
          "payload_classes": ["missing-nonce", "missing-cap-check"],
          "wordlist": "data/wordlists/params.txt",
          "max_requests": 200
        }
      ],
      "wordlists_needed": ["data/wordlists/params.txt"],
      "limits": {"max_requests_per_minute": 60,
                 "max_requests_per_target": 200},
      "notes": ["..."]
    }

Note: plan_fuzz does NOT send any requests — it only builds a plan
from static.json. Safe to run anywhere (VM-only).
"""

import datetime
import json
import os

# Fuzzing safety limits (see module docstring). Do not raise them without
# a reason — the local lab runs on a low-resource machine; it stalls easily when flooded.
MAX_REQUESTS_PER_MINUTE = 60
MAX_REQUESTS_PER_TARGET = 200

# Wordlist directory (relative to the repo root). The files do NOT exist
# yet — plan_fuzz only NAMES the files needed, it does not read them.
WORDLIST_DIR = os.path.join("data", "wordlists")
WORDLIST_PARAMS = os.path.join(WORDLIST_DIR, "params.txt")
WORDLIST_SQLI = os.path.join(WORDLIST_DIR, "sqli.txt")
WORDLIST_XSS = os.path.join(WORDLIST_DIR, "xss.txt")
WORDLIST_TRAVERSAL = os.path.join(WORDLIST_DIR, "traversal.txt")
WORDLIST_FILENAMES = os.path.join(WORDLIST_DIR, "filenames.txt")

# Payload classes used for each sink type (hints, not proof).
# Used by plan_fuzz to tag targets with the relevant classes.
_SINK_TO_PAYLOADS = {
    "sink-sql": ["sqli"],
    "sink-echo": ["xss"],
    "sink-unserialize": ["php-object-injection"],
    "sink-upload": ["upload-bypass"],
    "sink-include": ["lfi", "traversal"],
    "sink-eval": ["code-injection"],
    "sink-redirect": ["open-redirect"],
}

# Common WordPress parameters worth trying when static.json does not
# name explicit parameters (small, explicit, lab-only list).
_COMMON_PARAMS = ["id", "post_id", "user_id", "file", "path", "url",
                  "page", "action", "nonce", "post", "term_id"]


def _load_static(static_json):
    """Accept a static.json dict or its file path. Return a dict."""
    if isinstance(static_json, dict):
        return static_json
    if isinstance(static_json, str):
        with open(static_json, "r", encoding="utf-8") as handle:
            return json.load(handle)
    raise TypeError("static_json must be a dict or a JSON file path, "
                    "not %r" % type(static_json).__name__)


def _payload_classes_for_file(static_data, filename):
    """Payload classes from sinks found in the same file."""
    classes = set()
    for sink in static_data.get("sinks", []):
        if sink.get("file") == filename:
            classes.update(_SINK_TO_PAYLOADS.get(sink.get("kind"), []))
    return sorted(classes)


def _params_for_entry(static_data, entry):
    """Guess relevant parameters: sinks in the same file -> use the common list.

    static.json currently does not store parameter names per entry point,
    so the plan only marks common parameters worth trying — v1.1 fuzz_params
    will test them one by one and record which ones the endpoint recognizes
    (response changes).
    """
    if _payload_classes_for_file(static_data, entry.get("file")):
        return list(_COMMON_PARAMS)
    return []


def plan_fuzz(static_json):
    """Build a fuzz plan from static.json — WITHOUT sending requests.

    Returns a FuzzPlan dict (see the example in the module docstring):
    list of REST/AJAX/admin-post targets + parameters + payload classes +
    needed wordlists + rate limit bounds. When static.json has no entry
    points at all, targets is empty and notes explain why (not a fake plan).
    """
    static_data = _load_static(static_json)
    targets = []
    wordlists_needed = set()
    for entry in static_data.get("entry_points", []):
        kind = entry.get("type", "")
        name = entry.get("name", "")
        filename = entry.get("file", "")
        role = entry.get("role", "unauthenticated")
        payload_classes = _payload_classes_for_file(static_data, filename)
        params = _params_for_entry(static_data, entry)
        base = {
            "role": role,
            "file": filename,
            "line": entry.get("line"),
            "params": params,
            "payload_classes": payload_classes,
            "wordlist": WORDLIST_PARAMS,
            "max_requests": MAX_REQUESTS_PER_TARGET,
        }
        if kind == "rest":
            # name for REST is usually "namespace/route" (see static.py).
            route = name if name.startswith("/") else "/" + name
            targets.append(dict(base, kind="rest", method="GET",
                                route="/wp-json" + route))
            wordlists_needed.add(WORDLIST_PARAMS)
        elif kind in ("ajax-auth", "ajax-nopriv"):
            targets.append(dict(
                base, kind="ajax", method="POST", action=name,
                url="/wp-admin/admin-ajax.php?action=" + name,
                payload_classes=sorted(set(payload_classes)
                                       | {"missing-nonce",
                                          "missing-cap-check"})))
            wordlists_needed.add(WORDLIST_PARAMS)
        elif kind in ("admin-post", "admin-post-nopriv", "admin-action"):
            targets.append(dict(
                base, kind="admin-post", method="POST", action=name,
                url="/wp-admin/admin-post.php?action=" + name,
                payload_classes=sorted(set(payload_classes)
                                       | {"missing-nonce",
                                          "missing-cap-check"})))
            wordlists_needed.add(WORDLIST_PARAMS)
        else:
            # Other entry point types (e.g. "init") — not direct fuzz
            # targets, but recorded so they do not silently disappear.
            targets.append(dict(base, kind="other-" + kind, method="?",
                                note="not a direct fuzz target"))
    notes = []
    if not targets:
        notes.append("static.json holds no entry points — no fuzz "
                     "targets. Run the static audit first / this plugin "
                     "exposes no REST/AJAX/admin-post.")
    if wordlists_needed:
        notes.append(
            "Needed wordlists are not in the repo yet (%s) — create files "
            "in data/wordlists/ before running fuzz v1.1."
            % ", ".join(sorted(wordlists_needed)))
    notes.append("STUB v1.1: this plan has not been executed yet — "
                 "fuzz_rest / fuzz_ajax / fuzz_params are still "
                 "NotImplementedError.")
    return {
        "version": "v1.1-stub-plan",
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "targets": targets,
        "wordlists_needed": sorted(wordlists_needed),
        "limits": {"max_requests_per_minute": MAX_REQUESTS_PER_MINUTE,
                   "max_requests_per_target": MAX_REQUESTS_PER_TARGET},
        "notes": notes,
    }


def fuzz_rest(lab_url, plan, cookies=None):
    """TODO v1.1 — STUB: run fuzz against the REST targets in the plan.

    Plan: for each kind "rest" target, send requests one by one
    (run_probe / run_curl), vary parameters from the params.txt wordlist
    + payloads per class, obey MAX_REQUESTS_PER_MINUTE, record anomalous
    responses. Deliberately not implemented yet.
    """
    raise NotImplementedError(
        "v1.1 — stub: fuzz_rest() not implemented yet. Run "
        "plan_fuzz() first to see the plan, then wait for v1.1.")


def fuzz_ajax(lab_url, plan, cookies=None):
    """TODO v1.1 — STUB: run fuzz against the AJAX targets in the plan.

    Plan: POST to admin-ajax.php?action=<name> per kind "ajax" target,
    vary parameters + payloads, obey the rate limit, record anomalies.
    Deliberately not implemented yet.
    """
    raise NotImplementedError(
        "v1.1 — stub: fuzz_ajax() not implemented yet. Run "
        "plan_fuzz() first to see the plan, then wait for v1.1.")


def fuzz_params(lab_url, plan, cookies=None):
    """TODO v1.1 — STUB: fuzz parameter names (parameter discovery).

    Plan: for each target, try parameter names one by one from the
    params.txt wordlist (harmless dummy values, e.g. "1"), compare the
    response with a no-parameter baseline — parameters that change the
    response are recorded as "recognized by the endpoint". Deliberately
    not implemented yet.
    """
    raise NotImplementedError(
        "v1.1 — stub: fuzz_params() not implemented yet. Run "
        "plan_fuzz() first to see the plan, then wait for v1.1.")


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else None
    if not path:
        print("usage: python -m wpaudit.fuzz <static.json>")
        sys.exit(2)
    print(json.dumps(plan_fuzz(path), indent=2, ensure_ascii=False))
