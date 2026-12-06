"""fuzz.py — systematic ffuf-style fuzzing (v1.1, real execution).

ffuf style: one wordlist -> many requests, but tightly limited because
the target is the local lab WordPress, not a live site.

1. Target sources — ALWAYS from static.json (not guesses):
   - entry_points type "rest"     -> GET/POST /wp-json/<namespace>/<route>
   - entry_points type "ajax-*"   -> POST /wp-admin/admin-ajax.php?action=<name>
   - entry_points type "admin-post*" -> POST /wp-admin/admin-post.php?action=<name>
   - sinks in the same file      -> payload class hints
     (sink-sql -> SQLi payloads, sink-echo -> XSS, sink-unserialize -> PHP
     object injection, sink-upload -> file names / extensions).

2. Wordlist sources — local files in data/wordlists/ when present:
   - params.txt    — common WP parameter names (id, post_id, user_id, file, ...)
   - sqli.txt      — classic SQLi payloads (' OR 1=1 --, UNION SELECT, ...)
   - xss.txt       — XSS payloads (<script>, "><img onerror=...>, ...)
   - traversal.txt — ../, ..%2f, /etc/passwd, ...
   - filenames.txt — extensions & file names for uploads (shell.php, .htaccess)
   Wordlists are NOT auto-downloaded from the internet. When a file is
   missing, a small built-in list written explicitly in this module is
   used instead (never generated at runtime).

3. Safety limits (lab-only, mandatory):
   - lab_url MUST be localhost (config.LOCAL_HOSTS) — enforced by
     lab._require_local() before any request, same as probes.py.
   - Maximum MAX_REQUESTS_PER_MINUTE requests/minute (default 60) — pause
     between requests, do not flood your own lab until MariaDB/PHP stalls.
   - Maximum MAX_REQUESTS_PER_TARGET per target (default 200) — stop
     when there is enough evidence, do not brute force endlessly.
   - Only unauthenticated / subscriber / customer roles (per hunt
     rules) — never use admin credentials for fuzzing.
   - One request per call (massprobe._execute_one -> probes.run_probe,
     one curl each), not a script with many payloads at once.
   - Interesting results (status changed, response length changed
     drastically, error keywords) are recorded in fuzz.json as
     candidates — NOT automatically treated as findings; still need
     manual confirmation / follow-up probes as usual.

4. Flow:
   plan_fuzz(static.json)          -> FuzzPlan (no requests sent)
   build_fuzz_requests(plan)       -> probe dicts (pure, testable)
   run_fuzz(lab_url, plan, ...)    -> execute + checkpoint + triage
   fuzz_rest / fuzz_ajax / fuzz_params -> kind-filtered wrappers

Python 3.8+ stdlib only. Comments in simple English.
"""

import argparse
import datetime
import json
import os
import time

# Fuzzing safety limits (see module docstring). Do not raise them without
# a reason — the local lab runs on a low-resource machine; it stalls easily when flooded.
MAX_REQUESTS_PER_MINUTE = 60
MAX_REQUESTS_PER_TARGET = 200

# Wordlist directory (relative to the repo root).
WORDLIST_DIR = os.path.join("data", "wordlists")
WORDLIST_PARAMS = os.path.join(WORDLIST_DIR, "params.txt")
WORDLIST_SQLI = os.path.join(WORDLIST_DIR, "sqli.txt")
WORDLIST_XSS = os.path.join(WORDLIST_DIR, "xss.txt")
WORDLIST_TRAVERSAL = os.path.join(WORDLIST_DIR, "traversal.txt")
WORDLIST_FILENAMES = os.path.join(WORDLIST_DIR, "filenames.txt")

# Roles allowed to fuzz (hunt rules: never admin / contributor+).
ALLOWED_ROLES = {"unauthenticated", "subscriber", "customer"}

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

# Small built-in wordlists, used only when the matching file under
# data/wordlists/ is missing. Written explicitly here, never generated
# at runtime. Kept short on purpose: the lab is low-resource and the
# mutation engine already covers large-scale payload variation.
_BUILTIN_WORDLISTS = {
    "params": list(_COMMON_PARAMS),
    "sqli": ["1", "1'", "1' OR '1'='1", "1' OR 1=1--", "' OR 1=1--",
             "1 UNION SELECT 1,2,3--", "1 AND SLEEP(0)--", "0",
             "-1", "999999"],
    "xss": ["<script>alert(1)</script>",
            "\"><img src=x onerror=alert(1)>",
            "'\"><svg onload=alert(1)>",
            "javascript:alert(1)",
            "<iframe src=javascript:alert(1)>"],
    "traversal": ["../", "..%2f", "../../etc/passwd",
                  "..\\..\\windows\\win.ini", "/etc/passwd",
                  "....//....//etc/passwd"],
    "filenames": ["shell.php", "test.php5", "test.phtml", ".htaccess",
                  "shell.php.jpg", "test.svg", "test.html"],
    "php-object-injection": ["O:8:\"stdClass\":0:{}",
                             "O:7:\"WP_User\":0:{}"],
    "code-injection": ["${7*7}", "#{7*7}", "1;phpinfo();",
                       "'; system('id'); //"],
    "open-redirect": ["https://example.com", "//example.com",
                      "/\\example.com", "javascript:alert(1)"],
    "idor": ["1", "2", "0", "-1", "999999"],
    "lfi": ["../", "..%2f", "../../etc/passwd", "/etc/passwd"],
}

# Payload class -> built-in wordlist name. Classes with no payload
# (missing-nonce, missing-cap-check) are guard checks, not payload
# classes: they only need the baseline request + param discovery.
_PAYLOAD_CLASS_TO_WORDLIST = {
    "sqli": "sqli",
    "xss": "xss",
    "traversal": "traversal",
    "lfi": "lfi",
    "upload-bypass": "filenames",
    "php-object-injection": "php-object-injection",
    "code-injection": "code-injection",
    "open-redirect": "open-redirect",
    "idor": "idor",
}

# Error markers that make a fuzz response interesting even when the
# status looks normal (same family as massprobe SQL_ERROR_MARKERS,
# kept local so this module stays importable on its own).
_ERROR_MARKERS = (
    "You have an error in your SQL syntax",
    "Warning: mysql_", "mysqli_", "pg_query",
    "Uncaught Error", "Fatal error", "Parse error",
    "Warning: include", "Warning: require",
    "failed to open stream", "No such file or directory",
)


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
    so the plan only marks common parameters worth trying — fuzz_params
    tests them one by one and records which ones the endpoint recognizes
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
            "Wordlists live in data/wordlists/ when present; otherwise "
            "the small built-in lists in wpaudit/fuzz.py are used "
            "(%s)."
            % ", ".join(sorted(wordlists_needed)))
    return {
        "version": "v1.1",
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "targets": targets,
        "wordlists_needed": sorted(wordlists_needed),
        "limits": {"max_requests_per_minute": MAX_REQUESTS_PER_MINUTE,
                   "max_requests_per_target": MAX_REQUESTS_PER_TARGET},
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# Wordlists
# ---------------------------------------------------------------------------

def load_wordlist(name, wordlist_dir=None):
    """Load one wordlist by name ("params", "sqli", "xss", ...).

    Reads <wordlist_dir>/<name>.txt (default data/wordlists/) when the
    file exists — one token per line, blank lines and "#" comments
    skipped, duplicates removed, order kept. Falls back to the small
    built-in list in _BUILTIN_WORDLISTS when the file is missing.
    Returns a list of tokens (may be empty for an unknown name with
    no built-in list — never raises for a missing file).
    """
    wordlist_dir = wordlist_dir or WORDLIST_DIR
    path = os.path.join(wordlist_dir, name + ".txt")
    if os.path.isfile(path):
        seen = set()
        tokens = []
        try:
            with open(path, "r", encoding="utf-8",
                      errors="replace") as handle:
                for line in handle:
                    token = line.strip()
                    if not token or token.startswith("#"):
                        continue
                    if token not in seen:
                        seen.add(token)
                        tokens.append(token)
        except OSError:
            return list(_BUILTIN_WORDLISTS.get(name, []))
        return tokens
    return list(_BUILTIN_WORDLISTS.get(name, []))


def _payload_values_for_target(target):
    """Ordered (param, value) pairs to try against one plan target.

    Param discovery values first (each known param with dummy value
    "1"), then one payload per payload class against the first known
    param (or "id" when the plan names none). Guard classes
    (missing-nonce / missing-cap-check) add no payloads — the baseline
    request already shows whether the guard holds.
    """
    pairs = []
    params = target.get("params") or []
    for param in params:
        pairs.append((param, "1"))
    seen_payloads = set()
    probe_param = params[0] if params else "id"
    for cls in target.get("payload_classes") or []:
        wordlist_name = _PAYLOAD_CLASS_TO_WORDLIST.get(cls)
        if not wordlist_name:
            continue
        for value in load_wordlist(wordlist_name):
            key = (probe_param, value)
            if key not in seen_payloads:
                seen_payloads.add(key)
                pairs.append(key)
    return pairs


def build_fuzz_requests(plan, max_requests_per_target=None):
    """Expand a FuzzPlan into probe dicts — pure, sends nothing.

    Returns a list of task-format probe dicts (compatible with
    massprobe._adapt_probe / probes.run_probe): each has id, title,
    role, method, path, params, expected (None — fuzzing has no
    expected status; triage decides what is interesting), plus
    "fuzz_target" and "fuzz_param"/"fuzz_value" bookkeeping fields.
    One baseline probe per target (no params) comes first, then the
    param-discovery and payload probes, capped at
    max_requests_per_target per target (default MAX_REQUESTS_PER_TARGET).
    Targets whose role is outside the allowed roles are skipped and
    reported in the returned "skipped" list (never silently dropped).
    """
    cap = max_requests_per_target or MAX_REQUESTS_PER_TARGET
    requests = []
    skipped = []
    for target in (plan or {}).get("targets", []):
        kind = target.get("kind", "")
        if kind.startswith("other-"):
            skipped.append({"target": target, "reason": "not a direct fuzz target"})
            continue
        role = str(target.get("role") or "unauthenticated").strip().lower()
        if role not in ALLOWED_ROLES:
            skipped.append({"target": target,
                            "reason": "role %s out of scope for fuzzing" % role})
            continue
        if kind == "rest":
            path = target.get("route", "")
            method = target.get("method", "GET")
        else:
            path = target.get("url", "")
            method = target.get("method", "POST")
        label = target.get("route") or target.get("action") or path
        # Baseline first: no parameters at all.
        probe_id = "fuzz-%s-baseline" % _safe_id(label)
        requests.append({
            "id": probe_id, "title": "fuzz baseline: %s" % label,
            "role": role, "method": method, "path": path, "params": {},
            "expected": None, "fuzz_target": label,
            "fuzz_param": None, "fuzz_value": None,
        })
        count = 1
        for param, value in _payload_values_for_target(target):
            if count >= cap:
                break
            probe_id = "fuzz-%s-%s-%d" % (_safe_id(label),
                                         _safe_id(param), count)
            requests.append({
                "id": probe_id,
                "title": "fuzz %s: %s=%s" % (label, param, value),
                "role": role, "method": method, "path": path,
                "params": {param: value},
                "expected": None, "fuzz_target": label,
                "fuzz_param": param, "fuzz_value": value,
            })
            count += 1
    return {"requests": requests, "skipped": skipped}


def _safe_id(text):
    """Short URL-safe id fragment from a label (alphanumerics only)."""
    cleaned = "".join(ch if ch.isalnum() else "-" for ch in str(text))
    cleaned = "-".join(part for part in cleaned.split("-") if part)
    return cleaned[:48] or "target"


# ---------------------------------------------------------------------------
# Execution
# ---------------------------------------------------------------------------

def _default_request_fn(lab_url, probe, cookies, context, output_dir):
    """One fuzz request via the existing massprobe transport.

    massprobe._execute_one runs probes.run_probe (one curl) when
    available, else its urllib fallback — same shape either way.
    """
    from . import massprobe as _mass_mod
    return _mass_mod._execute_one(lab_url, probe, cookies, context,
                                  output_dir, timeout=10)


def _require_local_lab(lab_url):
    """Reject a non-localhost lab_url (same rule as probes.py)."""
    try:
        from .lab import _require_local
    except Exception:
        import urllib.parse
        host = urllib.parse.urlparse(lab_url).hostname or ""
        if host.lower() not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("lab_url must be localhost, not %r" % host)
        return
    _require_local(lab_url)


def _checkpoint_fuzz(audit_dir, state):
    """Write fuzz-checkpoint.json (best effort, never raises)."""
    if not audit_dir:
        return None
    try:
        from . import massprobe as _mass_mod
        return _mass_mod._checkpoint(audit_dir, state,
                                     checkpoint_name="fuzz-checkpoint.json")
    except Exception:
        return None


def _is_interesting(result, baseline):
    """Extra fuzz-level interest checks beyond massprobe.triage.

    A result is interesting when its status differs from the target
    baseline status, its body contains an error marker, or its body
    length differs from the baseline length by more than 50%.
    Returns a list of reason strings (empty when not interesting).
    """
    reasons = []
    body = ""
    for key in ("response_body", "body", "evidence"):
        value = result.get(key)
        if value:
            body = str(value)
            break
    status = result.get("status_code")
    if baseline and status is not None \
            and baseline.get("status_code") is not None \
            and status != baseline.get("status_code"):
        reasons.append("status changed vs baseline: %s -> %s"
                       % (baseline.get("status_code"), status))
    for marker in _ERROR_MARKERS:
        if marker in body:
            reasons.append("error marker: %s" % marker)
            break
    base_len = (baseline or {}).get("body_length") or 0
    if base_len > 0 and abs(len(body) - base_len) >= base_len * 0.5:
        reasons.append("body length anomaly: %d bytes vs baseline %d"
                       % (len(body), base_len))
    return reasons


def run_fuzz(lab_url, plan, cookies=None, context=None, audit_dir=None,
             dry_run=False, request_fn=None, max_requests=None,
             checkpoint_every=25, progress=None):
    """Execute a FuzzPlan against the local lab.

    - lab_url must be localhost (ValueError otherwise — checked before
      any request is sent).
    - dry_run=True only builds the request list and returns it — no
      request is sent, no checkpoint is written.
    - request_fn(lab_url, probe, cookies, context, output_dir) runs one
      request and returns a result dict with at least "status_code";
      defaults to the massprobe transport. Tests pass a fake.
    - Rate limit: at most MAX_REQUESTS_PER_MINUTE requests/minute —
      the runner sleeps between requests to stay under it.
    - Checkpoint: fuzz-checkpoint.json in audit_dir every
      checkpoint_every requests (resume data: done ids + interesting).
    - Triage: massprobe.triage() over all results + the per-target
      baseline comparison in _is_interesting(). Interesting results
      are CANDIDATES, never findings.
    Returns a result dict {requests_sent, skipped, interesting,
    results, checkpoints} and writes fuzz.json into audit_dir when
    given. Never invents results: a failed request is recorded with
    status_code 0 / verdict "inconclusive".
    """
    _require_local_lab(lab_url)
    expanded = build_fuzz_requests(plan)
    requests = expanded["requests"]
    skipped = expanded["skipped"]
    if max_requests is not None:
        requests = requests[:max_requests]
    if dry_run:
        return {
            "dry_run": True,
            "requests_planned": len(requests),
            "skipped": skipped,
            "requests": requests,
            "interesting": [],
            "results": [],
        }
    fn = request_fn or _default_request_fn
    interval = 60.0 / MAX_REQUESTS_PER_MINUTE
    results = []
    baselines = {}  # fuzz_target -> {"status_code", "body_length"}
    interesting = []
    sent = 0
    for probe in requests:
        started = time.time()
        try:
            result = fn(lab_url, probe, cookies, context, audit_dir)
        except Exception as exc:
            result = {"id": probe.get("id"), "status_code": 0,
                      "verdict": "inconclusive",
                      "note": "fuzz request failed: %s" % exc}
        if not isinstance(result, dict):
            result = {"id": probe.get("id"), "status_code": 0,
                      "verdict": "inconclusive",
                      "note": "fuzz request returned no result dict"}
        result = dict(result)
        result.setdefault("fuzz_target", probe.get("fuzz_target"))
        result.setdefault("fuzz_param", probe.get("fuzz_param"))
        result.setdefault("fuzz_value", probe.get("fuzz_value"))
        result.setdefault("payload", probe.get("fuzz_value") or "")
        body = ""
        for key in ("response_body", "body", "evidence"):
            value = result.get(key)
            if value:
                body = str(value)
                break
        target = probe.get("fuzz_target")
        if probe.get("fuzz_param") is None:
            baselines[target] = {"status_code": result.get("status_code"),
                                 "body_length": len(body)}
        else:
            for reason in _is_interesting(result, baselines.get(target)):
                interesting.append({"probe_id": probe.get("id"),
                                    "target": target,
                                    "param": probe.get("fuzz_param"),
                                    "value": probe.get("fuzz_value"),
                                    "status": result.get("status_code"),
                                    "reason": reason,
                                    "evidence": body[:300]})
        results.append(result)
        sent += 1
        if progress is not None:
            try:
                progress(sent, len(requests), result)
            except Exception:
                pass
        if audit_dir and checkpoint_every and sent % checkpoint_every == 0:
            _checkpoint_fuzz(audit_dir, {
                "stage": "fuzz", "done": sent, "total": len(requests),
                "interesting": interesting,
                "done_ids": [r.get("id") for r in results],
            })
        elapsed = time.time() - started
        if elapsed < interval:
            time.sleep(interval - elapsed)
    # Triage over the whole run (canary / error / status / length).
    try:
        from . import massprobe as _mass_mod
        triaged = _mass_mod.triage(results)
    except Exception:
        triaged = []
    seen = {(e.get("probe_id"), e.get("reason")) for e in interesting}
    for entry in triaged:
        key = (entry.get("probe_id"), entry.get("reason"))
        if key not in seen:
            interesting.append(entry)
            seen.add(key)
    output = {
        "version": "v1.1",
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "lab_url": lab_url,
        "requests_sent": sent,
        "skipped": skipped,
        "interesting": interesting,
        "results": results,
    }
    if audit_dir:
        try:
            os.makedirs(audit_dir, exist_ok=True)
            with open(os.path.join(audit_dir, "fuzz.json"), "w",
                      encoding="utf-8") as handle:
                json.dump(output, handle, indent=2, ensure_ascii=False)
        except OSError:
            pass
        _checkpoint_fuzz(audit_dir, {
            "stage": "fuzz", "done": sent, "total": len(requests),
            "interesting": interesting,
            "done_ids": [r.get("id") for r in results],
        })
    return output


def fuzz_rest(lab_url, plan, cookies=None, **kwargs):
    """Run fuzz against the REST targets in the plan (lab-only)."""
    sub = dict(plan or {})
    sub["targets"] = [t for t in (plan or {}).get("targets", [])
                      if t.get("kind") == "rest"]
    return run_fuzz(lab_url, sub, cookies=cookies, **kwargs)


def fuzz_ajax(lab_url, plan, cookies=None, **kwargs):
    """Run fuzz against the AJAX targets in the plan (lab-only)."""
    sub = dict(plan or {})
    sub["targets"] = [t for t in (plan or {}).get("targets", [])
                      if t.get("kind") == "ajax"]
    return run_fuzz(lab_url, sub, cookies=cookies, **kwargs)


def fuzz_params(lab_url, plan, cookies=None, **kwargs):
    """Fuzz parameter names (parameter discovery, lab-only).

    For each target, try parameter names one by one from the params
    wordlist (harmless dummy value "1") and compare each response
    with the no-parameter baseline — parameters that change the
    response are recorded as "recognized by the endpoint" in the
    interesting list.
    """
    sub = dict(plan or {})
    sub["targets"] = []
    for target in (plan or {}).get("targets", []):
        copy = dict(target)
        copy["payload_classes"] = []
        sub["targets"].append(copy)
    return run_fuzz(lab_url, sub, cookies=cookies, **kwargs)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_fuzz_parser():
    """Argparse parser for `wp-audit fuzz`."""
    parser = argparse.ArgumentParser(prog="wp-audit fuzz")
    parser.add_argument("input", nargs="?",
                        help="static.json file or audit dir holding one")
    parser.add_argument("--lab-url", default=None,
                        help="lab WordPress URL (default: config LAB_URL)")
    parser.add_argument("--dry-run", action="store_true",
                        help="show the plan + request count, send nothing")
    parser.add_argument("--out", default=None,
                        help="write fuzz.json here (default: <audit-dir>/fuzz.json)")
    parser.add_argument("--max-requests", type=int, default=None,
                        help="cap on total requests (default: plan cap)")
    parser.add_argument("--kind", default=None,
                        choices=["rest", "ajax", "params"],
                        help="only run one fuzz kind")
    return parser


def _resolve_static_input(path):
    """Load static.json from a file path or an audit dir. Return (data, dir)."""
    if not path:
        return None, None
    if os.path.isdir(path):
        candidate = os.path.join(path, "static.json")
        if os.path.isfile(candidate):
            return _load_static(candidate), path
        return None, path
    if os.path.isfile(path):
        return _load_static(path), os.path.dirname(os.path.abspath(path))
    return None, None


def cmd_fuzz(args):
    """Handler CLI `wp-audit fuzz` (return exit code).

    `wp-audit fuzz <static.json|audit-dir> [--lab-url URL] [--dry-run]
    [--kind rest|ajax|params] [--out FILE]` — plan first, then execute
    against the local lab only. --dry-run sends nothing.
    """
    if isinstance(args, (list, tuple)):
        args = build_fuzz_parser().parse_args(list(args))
    static_data, audit_dir = _resolve_static_input(
        getattr(args, "input", None))
    if static_data is None:
        print("fuzz: need a static.json file or an audit dir holding one.")
        print("  wp-audit fuzz <static.json|audit-dir> [--dry-run]")
        return 2
    plan = plan_fuzz(static_data)
    if not plan["targets"]:
        print("fuzz: no fuzz targets in this static.json "
              "(no REST/AJAX/admin-post entry points).")
        return 0
    dry_run = bool(getattr(args, "dry_run", False))
    kind = getattr(args, "kind", None)
    if kind == "rest":
        plan["targets"] = [t for t in plan["targets"]
                           if t.get("kind") == "rest"]
    elif kind == "ajax":
        plan["targets"] = [t for t in plan["targets"]
                           if t.get("kind") == "ajax"]
    elif kind == "params":
        for target in plan["targets"]:
            target["payload_classes"] = []
    if not plan["targets"]:
        print("fuzz: no targets left after --kind %s filter." % kind)
        return 0
    lab_url = getattr(args, "lab_url", None)
    if not lab_url:
        try:
            from . import config as _cfg
            lab_url = _cfg.LAB_URL
        except Exception:
            lab_url = "http://127.0.0.1:8080"
    out = getattr(args, "out", None)
    out_dir = None
    if out:
        out_dir = os.path.dirname(os.path.abspath(out))
    elif audit_dir:
        out_dir = audit_dir
    try:
        result = run_fuzz(
            lab_url, plan,
            audit_dir=out_dir,
            dry_run=dry_run,
            max_requests=getattr(args, "max_requests", None))
    except ValueError as exc:
        print("fuzz: %s" % exc)
        return 2
    if dry_run:
        print("fuzz: dry run — %d request(s) planned, %d target(s) "
              "skipped (see fuzz.json plan)."
              % (result["requests_planned"], len(result["skipped"])))
        for request in result["requests"][:10]:
            print("  %s %s %s" % (request.get("method"),
                                  request.get("path"),
                                  request.get("params") or ""))
        if len(result["requests"]) > 10:
            print("  ... and %d more"
                  % (len(result["requests"]) - 10))
        return 0
    if out and out_dir:
        try:
            os.makedirs(out_dir, exist_ok=True)
            with open(out, "w", encoding="utf-8") as handle:
                json.dump(result, handle, indent=2, ensure_ascii=False)
        except OSError as exc:
            print("fuzz: could not write %s: %s" % (out, exc))
            return 2
    print("fuzz: %d request(s) sent, %d interesting candidate(s), "
          "%d target(s) skipped."
          % (result["requests_sent"], len(result["interesting"]),
             len(result["skipped"])))
    for item in result["interesting"][:10]:
        print("  - %s: %s" % (item.get("probe_id"), item.get("reason")))
    if result["interesting"]:
        print("Candidates need manual confirmation — they are NOT findings.")
    return 0


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help"):
        build_fuzz_parser().print_help()
        sys.exit(0)
    sys.exit(cmd_fuzz(build_fuzz_parser().parse_args(sys.argv[1:])))
