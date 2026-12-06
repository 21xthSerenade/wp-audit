"""massprobe.py — massive probe runner support (spec #10 + #11).

Runs THOUSANDS of probes against the lab with:
- streaming input: the plan may be a list OR a generator (e.g.
  mutations.generate_stream) — probes are pulled one at a time and
  only a bounded number is ever in flight, so the run never loads
  everything into memory (low-resource machine: ~3.5 GB RAM);
- progress callback with probe i/N + ETA (elapsed/rate based);
- checkpoint every N probes (default 100);
- per-probe timeout (default 10 s; a hanging probe never stalls
  the run — its thread is abandoned and the run moves on);
- parallel execution (ThreadPoolExecutor, 10 workers, localhost only);
- session refresh on 403/expiry (per-role cookie jars);
- optional time-box (max_time) that stops submitting new probes.

Execution reuses probes.run_probe when its signature fits (it does:
run_probe(lab_url, probe, cookies, context, output_dir, ...)).
Probes arrive in the task format {id, title, role, method, path,
params, expected, cvss_vector, control} and are adapted to the
probes.py library format (url_template / expected_status / auth /
data). Library-format probes (with url_template already set) pass
through unchanged. If probes.py cannot be imported, a small local
single-curl runner (urllib, stdlib) with the same result shape is
used instead — the difference is noted in the result's "runner"
field ("probes.run_probe" vs "local-urllib").

SAFETY: lab_url must be localhost (127.0.0.1 / localhost / ::1).
Anything else raises ValueError. Nothing here ever touches a live
site. All comments in simple English. Python 3.8+ stdlib only.
"""

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from datetime import datetime, timezone

try:
    from .probes import run_probe as _probes_run_probe
except Exception:  # pragma: no cover - probes.py not importable
    _probes_run_probe = None

try:
    from .probes import build_multipart_body as _build_multipart_body
except Exception:  # pragma: no cover - probes.py not importable
    _build_multipart_body = None

try:
    from .checkpoint import write_checkpoint as _write_checkpoint
except Exception:  # pragma: no cover - checkpoint.py not importable
    _write_checkpoint = None

try:
    from .timebox import Timebox
except Exception:  # pragma: no cover
    Timebox = None

# SQL error strings that mark a response as interesting in triage.
SQL_ERROR_MARKERS = [
    "SQL syntax", "mysql_fetch", "mysqli_", "Warning: mysqli",
    "pg_query", "ORA-", "SQLite3::", "SQLSTATE", "Uncaught",
    "Fatal error", "stack trace", "XDEBUG", "supplied argument is not",
]

# Canary markers look like CANARY-<slug>-<8 hex> or WP-AUDIT-CANARY-*.
_CANARY_RE = re.compile(r"(?:CANARY|WP-AUDIT-CANARY)-[A-Z0-9][A-Z0-9\-]*")

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def require_localhost(lab_url):
    """Raise ValueError unless lab_url is localhost. No env override:
    mass probing is lab-only, always."""
    host = (urllib.parse.urlparse(lab_url).hostname or "").lower()
    if host not in LOCAL_HOSTS:
        raise ValueError("massprobe is lab-only: lab_url host %r is not "
                         "localhost (use 127.0.0.1 / localhost / ::1)"
                         % (host,))
    return host


def _adapt_probe(probe):
    """Adapt a task-format probe dict to the probes.py library format.

    Task format: {id, title, role, method, path, params, expected,
    cvss_vector, control}. Library format: {id, title, role, method,
    url_template, expected_status, auth, data, ...}. Probes that
    already carry url_template pass through unchanged.
    """
    probe = dict(probe or {})
    if probe.get("url_template"):
        return probe
    path = probe.get("path") or "/"
    params = probe.get("params") or {}
    method = str(probe.get("method") or "GET").upper()
    if method == "GET" and params:
        query = urllib.parse.urlencode(params, doseq=True)
        sep = "&" if "?" in path else "?"
        path = path + sep + query
    adapted = dict(probe)
    adapted["url_template"] = "{lab}" + path
    adapted["method"] = method
    adapted["expected_status"] = probe.get("expected", probe.get(
        "expected_status"))
    multipart = probe.get("multipart")
    if multipart and _build_multipart_body is not None:
        # File-upload probe: the body is built here (fields + file
        # part) and sent verbatim with --data-binary; the urlencoded
        # path below is skipped. The boundary is stored back on the
        # multipart spec so _run_control can rebuild the same body
        # with benign values for the negative control.
        spec = dict(multipart)
        body, content_type = _build_multipart_body(
            spec.get("fields") or {}, spec.get("files") or {},
            boundary=spec.get("boundary"))
        boundary = content_type.rsplit("boundary=", 1)[-1]
        spec["boundary"] = boundary
        adapted["multipart"] = spec
        adapted["data"] = body
        adapted["data_binary"] = True
        headers = [h for h in (adapted.get("headers") or [])
                   if not h.lower().startswith("content-type:")]
        headers.append("Content-Type: %s" % content_type)
        adapted["headers"] = headers
    elif method != "GET" and params:
        adapted["data"] = urllib.parse.urlencode(params, doseq=True)
    role = str(probe.get("role") or "unauthenticated").strip().lower()
    adapted["auth"] = "none" if role == "unauthenticated" else \
        "cookie:%s" % role
    return adapted


def _local_run(lab_url, probe, cookies, context, timeout):
    """Fallback single-request runner (urllib) with the same result
    shape as probes.run_probe. Used only when probes.py cannot be
    imported. One request, no shell, timeout enforced by urllib."""
    adapted = _adapt_probe(probe)
    base = lab_url.rstrip("/")
    url = adapted["url_template"].replace("{lab}", base)
    for key, value in (context or {}).items():
        url = url.replace("{%s}" % key, str(value))
    method = adapted.get("method", "GET").upper()
    data = None
    headers = {}
    for header in adapted.get("headers") or []:
        if ":" in str(header):
            name, value = str(header).split(":", 1)
            headers[name.strip()] = value.strip()
    if adapted.get("data") is not None:
        raw = str(adapted["data"])
        # Multipart bodies are latin-1 str (byte-exact); urlencoded
        # bodies are plain text. Keep the two encodings apart so a
        # multipart body is sent verbatim.
        encoding = ("latin-1" if adapted.get("data_binary")
                    else "utf-8")
        data = raw.encode(encoding, "replace")
        headers.setdefault("Content-Type",
                           "multipart/form-data" if adapted.get(
                               "data_binary") else
                           "application/x-www-form-urlencoded")
    auth = adapted.get("auth", "none")
    jar = None
    if auth and auth.startswith("cookie:"):
        jar = (cookies or {}).get(auth.split(":", 1)[1])
    if jar:
        if os.path.exists(str(jar)):
            try:
                with open(str(jar), "r", errors="replace") as handle:
                    cookie_bits = []
                    for line in handle:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            fields = line.split("\t")
                            if len(fields) >= 7:
                                cookie_bits.append("%s=%s" % (
                                    fields[5], fields[6]))
                    if cookie_bits:
                        headers["Cookie"] = "; ".join(cookie_bits)
            except OSError:
                pass
        else:
            headers["Cookie"] = str(jar)
    request = urllib.request.Request(url, data=data, headers=headers,
                                     method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            status = resp.status
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
    except Exception as exc:  # lab down, timeout, bad URL
        return {
            "id": adapted.get("id"), "title": adapted.get("title", ""),
            "role": adapted.get("role", "unauthenticated"),
            "status_code": 0, "expected": adapted.get("expected_status"),
            "marker_found": False, "vulnerable_marker_found": False,
            "verdict": "inconclusive", "evidence": "",
            "raw_request": "%s %s" % (method, url),
            "curl_returncode": None, "curl_stderr": str(exc)[:300],
            "control": adapted.get("control"), "runner": "local-urllib",
            "note": "local runner: request failed: %s" % exc,
        }
    expected_marker = adapted.get("expected_marker")
    vulnerable_marker = adapted.get("vulnerable_marker")
    marker_found = bool(expected_marker) and expected_marker in body
    vuln_found = bool(vulnerable_marker) and vulnerable_marker in body
    expected = adapted.get("expected_status")
    if vuln_found and status == 200:
        verdict = "CONFIRMED"
    elif status == expected:
        verdict = "closed"
    else:
        verdict = "inconclusive"
    return {
        "id": adapted.get("id"), "title": adapted.get("title", ""),
        "role": adapted.get("role", "unauthenticated"),
        "status_code": status, "expected": expected,
        "marker_found": marker_found,
        "vulnerable_marker_found": vuln_found,
        "verdict": verdict, "evidence": body[:500],
        "raw_request": "%s %s" % (method, url),
        "curl_returncode": 0, "curl_stderr": "",
        "control": adapted.get("control"), "runner": "local-urllib",
        "response_body": body,
        "note": "",
    }


def _execute_one(lab_url, probe, cookies, context, output_dir, timeout):
    """Run ONE probe (adapted) and return its result dict."""
    if _probes_run_probe is not None:
        adapted = _adapt_probe(probe)
        result = _probes_run_probe(
            lab_url, adapted, cookies=cookies, context=context,
            output_dir=output_dir, keep_body=True)
        result["runner"] = "probes.run_probe"
        return result
    result = _local_run(lab_url, probe, cookies, context, timeout)
    return result


def _checkpoint(audit_dir, state, checkpoint_name="checkpoint.json"):
    """Write a checkpoint via checkpoint.py, or straight to
    ``checkpoint_name`` when that module is unavailable. Never raises:
    a failed checkpoint must not kill the run. ``checkpoint_name``
    lets a caller keep its own checkpoint file (the binder writes
    binder-checkpoint.json so it never clobbers the CLI's stage
    checkpoint)."""
    if not audit_dir:
        return None
    try:
        if _write_checkpoint is not None and checkpoint_name == \
                "checkpoint.json":
            return _write_checkpoint(audit_dir, state)
        os.makedirs(audit_dir, exist_ok=True)
        path = os.path.join(audit_dir, checkpoint_name)
        tmp = path + ".tmp"
        payload = dict(state)
        payload["checkpoint_version"] = 1
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
        os.replace(tmp, path)
        return path
    except OSError:
        return None


def run_mass_probes(plan, lab_url, cookies=None, context=None,
                    audit_dir=None, checkpoint_every=100, timeout=10,
                    workers=10, progress=None, refresh_session=None,
                    session_store=None, credentials=None, max_probes=None,
                    max_time=None, checkpoint_name="checkpoint.json",
                    stage="mass-probe", slug=None, guard_store=None):
    """Run MANY probes (streaming) against the lab.

    ``plan``: a list of probe dicts OR a generator/iterable of them
    (e.g. mutations.generate_stream) — items are pulled one at a
    time and at most ``workers`` probes are in flight, so a 50k
    plan never loads fully into memory. ``lab_url`` must be
    localhost (ValueError otherwise). ``progress`` is an optional
    callback progress(done, total, eta_seconds, last_result) where
    total/eta are None when the plan length is unknown (generator).
    ``max_time`` (seconds or "30m" string) stops submitting new
    probes when the budget is spent. ``refresh_session`` is an
    optional callable role -> new cookies dict (or None); when a
    probe returns 403 and a refresher is available, the session is
    refreshed and the probe is retried once. ``session_store`` (a
    sessions.SessionStore) + ``credentials`` {role: (user, pass)}
    does the same via the store's ensure_role() — TODO for the
    coordinator: wire lab DUMMY_USERS credentials here so refresh
    works without a caller-supplied callable.

    ``checkpoint_name`` / ``stage`` let a caller keep its own
    checkpoint file and stage label (the binder writes
    binder-checkpoint.json with stage "binder-screen" so its
    per-100 checkpoints never clobber the CLI's stage checkpoint).

    ``slug`` / ``guard_store`` (v1.1 guard auto-skip): when slug is
    given, each probe is checked against the guard DB first and
    probes already recorded dead are recorded as skipped (verdict
    "skipped") instead of running. Any guard-DB error falls back to
    running the full plan.

    Returns {total, completed, timed_out, timebox_exceeded,
    summary, interesting, results, checkpoint_path}. Results keep
    evidence (500 chars); full bodies are stripped after triage to
    bound memory.
    """
    require_localhost(lab_url)
    cookies = dict(cookies or {})
    context = context or {}
    if audit_dir:
        os.makedirs(audit_dir, exist_ok=True)
    total = len(plan) if hasattr(plan, "__len__") else None
    # Guard DB auto-skip (v1.1): wrap the plan iterator so probes
    # already recorded dead never reach the pool. Works for lists
    # and streaming generators alike.
    guard_skipped = []
    if slug:
        try:
            from . import guarddb as _guard_mod
            _guard_should_skip = lambda probe: _guard_mod.should_skip_probe(
                slug, probe, store_path=guard_store)
        except Exception:
            _guard_should_skip = None
        if _guard_should_skip is not None:
            _raw_iter = iter(plan)

            def _guarded_iter():
                for probe in _raw_iter:
                    try:
                        skip, reason = _guard_should_skip(probe)
                    except Exception:
                        skip, reason = False, ""
                    if skip:
                        guard_skipped.append({
                            "id": probe.get("id"),
                            "title": probe.get("title", ""),
                            "role": probe.get("role", "unauthenticated"),
                            "status_code": None,
                            "expected": probe.get("expected"),
                            "marker_found": False,
                            "vulnerable_marker_found": False,
                            "verdict": "skipped",
                            "evidence": "",
                            "raw_request": "",
                            "note": "probe skipped: %s" % reason,
                        })
                        continue
                    yield probe

            plan = _guarded_iter()
            total = None  # filtering changes the count; total unknown
    timebox = None
    if max_time is not None:
        if Timebox is None:
            raise RuntimeError("timebox module unavailable — cannot "
                               "enforce max_time")
        timebox = Timebox(max_time)
    started = time.monotonic()
    iterator = iter(plan)
    submitted = 0
    done = 0
    timed_out = 0
    exhausted = False
    timebox_exceeded = False
    results = []
    done_ids = []
    checkpoint_path = None
    progress = progress or (lambda *a: None)

    def _refresh(role):
        """Try to refresh one role's session. Returns True on success."""
        if session_store is not None and credentials:
            pair = credentials.get(role)
            if pair:
                try:
                    jar = session_store.ensure_role(role, pair[0], pair[1])
                except Exception:
                    jar = None
                if jar:
                    cookies[role] = jar
                    return True
        if refresh_session is not None:
            try:
                fresh = refresh_session(role)
            except Exception:
                fresh = None
            if isinstance(fresh, dict):
                cookies.update(fresh)
                return True
        return False

    def _run_with_retry(probe):
        result = _execute_one(lab_url, probe, cookies, context,
                              audit_dir, timeout)
        if result.get("status_code") in (401, 403):
            role = str(probe.get("role") or "unauthenticated").lower()
            if _refresh(role):
                result = _execute_one(lab_url, probe, cookies, context,
                                      audit_dir, timeout)
                result["session_refreshed"] = True
        return result

    pool = ThreadPoolExecutor(max_workers=max(1, workers))
    in_flight = {}  # future -> (probe, submit_time)
    try:
        while True:
            # Fill free slots from the (possibly streaming) plan.
            while len(in_flight) < max(1, workers) and not exhausted:
                if timebox is not None and timebox.exceeded():
                    timebox_exceeded = True
                    exhausted = True
                    break
                if max_probes is not None and submitted >= max_probes:
                    exhausted = True
                    break
                try:
                    probe = next(iterator)
                except StopIteration:
                    exhausted = True
                    break
                future = pool.submit(_run_with_retry, probe)
                in_flight[future] = (probe, time.monotonic())
                submitted += 1
            if not in_flight:
                break
            # Wait briefly for a completion, then collect anything
            # done AND anything past its per-probe deadline.
            finished, _pending = wait(
                list(in_flight), timeout=0.5,
                return_when=FIRST_COMPLETED)
            now = time.monotonic()
            overdue = [f for f, (_p, started_at) in in_flight.items()
                       if f not in finished
                       and now - started_at > timeout]
            for future in list(finished) + overdue:
                probe, _started_at = in_flight.pop(future)
                if future in overdue:
                    # Hanging probe: abandon the thread (its curl has
                    # its own 35 s cap in probes.py, so the thread
                    # dies on its own) and move on — never stall.
                    timed_out += 1
                    result = {
                        "id": probe.get("id"),
                        "title": probe.get("title", ""),
                        "role": probe.get("role", "unauthenticated"),
                        "status_code": None,
                        "expected": probe.get("expected"),
                        "marker_found": False,
                        "vulnerable_marker_found": False,
                        "verdict": "timeout",
                        "evidence": "",
                        "raw_request": "",
                        "note": ("probe exceeded the %ss timeout — "
                                 "abandoned, run continued" % timeout),
                    }
                else:
                    try:
                        result = future.result()
                    except Exception as exc:  # runner itself crashed
                        result = {
                            "id": probe.get("id"),
                            "title": probe.get("title", ""),
                            "role": probe.get("role", "unauthenticated"),
                            "status_code": None,
                            "expected": probe.get("expected"),
                            "marker_found": False,
                            "vulnerable_marker_found": False,
                            "verdict": "error",
                            "evidence": "",
                            "raw_request": "",
                            "note": "runner error: %s" % exc,
                        }
                results.append(result)
                done_ids.append(result.get("id"))
                done += 1
                if checkpoint_every and done % checkpoint_every == 0:
                    checkpoint_path = _checkpoint(audit_dir, {
                        "stage": stage,
                        "slug": os.path.basename(audit_dir or ""),
                        "completed": done,
                        "total": total,
                        "done_ids": done_ids,
                        "started_at": datetime.now(timezone.utc).isoformat(),
                    }, checkpoint_name)
                elapsed = time.monotonic() - started
                rate = done / elapsed if elapsed > 0 else 0
                eta = None
                if total is not None and rate > 0:
                    eta = (total - done) / rate
                progress(done, total, eta, result)
            if timebox is not None and timebox.exceeded():
                timebox_exceeded = True
                exhausted = True
                # Cancel futures that never started; running ones
                # finish on their own and are ignored.
                for future in list(in_flight):
                    future.cancel()
                in_flight.clear()
                break
    finally:
        pool.shutdown(wait=False)
    if audit_dir:
        checkpoint_path = _checkpoint(audit_dir, {
            "stage": stage,
            "slug": os.path.basename(audit_dir or ""),
            "completed": done,
            "total": total,
            "done_ids": done_ids,
            "timebox_exceeded": timebox_exceeded,
            "started_at": datetime.now(timezone.utc).isoformat(),
        }, checkpoint_name)
    interesting = triage(results)
    # Guard-skipped probes (v1.1): recorded, never run — prepend them
    # so the caller sees the full plan outcome, skipped included.
    if guard_skipped:
        results = guard_skipped + results
        done_ids = [r.get("id") for r in guard_skipped] + done_ids
    # Bound memory: full bodies were only needed for triage.
    for result in results:
        result.pop("response_body", None)
    summary = {
        "total": len(results),
        "closed": sum(1 for r in results if r["verdict"] == "closed"),
        "confirmed": sum(1 for r in results
                         if r["verdict"] == "CONFIRMED"),
        "inconclusive": sum(1 for r in results
                            if r["verdict"] == "inconclusive"),
        "skipped": sum(1 for r in results if r["verdict"] == "skipped"),
        "timeout": timed_out,
        "interesting": len(interesting),
    }
    return {
        "total": total if total is not None else len(results),
        "completed": done,
        "timed_out": timed_out,
        "timebox_exceeded": timebox_exceeded,
        "summary": summary,
        "interesting": interesting,
        "results": results,
        "checkpoint_path": checkpoint_path,
    }


# ---------------------------------------------------------------------------
# Triage: collapse thousands of results into a short "interesting" list.
# Pure function — unit-testable with dummy data, no I/O.
# ---------------------------------------------------------------------------

def _result_body(result):
    """Body text of a result dict, from any of its body fields."""
    for key in ("response_body", "body", "evidence"):
        value = result.get(key)
        if value:
            return str(value)
    return ""


def _result_status(result):
    status = result.get("status_code")
    if status is None:
        status = result.get("status")
    return status


def triage(results, length_delta_threshold=500, length_ratio=0.5):
    """Collapse probe results into a short interesting list.

    A result is interesting when:
    (a) its body contains a CANARY-... marker that was in the
        payload (stored payload fired somewhere), or
    (b) its body contains an error marker (SQL error strings etc.), or
    (c) its status is anomalous (200 while 401/403 was expected, or
        any status differing from the probe's expected status), or
    (d) its body length differs from the baseline (median body
        length of the run) by more than the threshold AND the ratio.
    Identical results (same probe_id + status + body hash) collapse
    into one entry, reasons merged. Returns a list of
    {probe_id, reason, evidence} sorted by interest (canary first).
    """
    results = list(results or [])
    if not results:
        return []
    # Baseline body length: the median length (robust to outliers).
    lengths = sorted(len(_result_body(r)) for r in results)
    baseline = lengths[len(lengths) // 2]
    merged = {}  # (probe_id, status, body_hash) -> entry
    order = []
    for result in results:
        probe_id = result.get("id") or result.get("probe_id") or "?"
        body = _result_body(result)
        status = _result_status(result)
        expected = result.get("expected")
        if expected is None:
            expected = result.get("expected_status")
        reasons = []
        interest = 0
        # (a) canary markers in the body.
        canaries = sorted(set(_CANARY_RE.findall(body)))
        payload = str(result.get("payload") or "")
        payload_canaries = set(_CANARY_RE.findall(payload))
        fired = [c for c in canaries
                 if not payload_canaries or c in payload_canaries]
        if fired:
            reasons.append("canary fired: %s" % ", ".join(fired))
            interest = max(interest, 100)
        # (b) error markers in the body.
        found_errors = [m for m in SQL_ERROR_MARKERS if m in body]
        if found_errors:
            reasons.append("error marker: %s" % found_errors[0])
            interest = max(interest, 60)
        # (c) status anomaly.
        if expected is not None and status is not None:
            try:
                if int(status) != int(expected):
                    if int(status) == 200 and int(expected) in (401, 403):
                        reasons.append(
                            "status anomaly: got 200, expected %s (guard bypassed)"
                            % expected)
                        interest = max(interest, 40)
                    else:
                        reasons.append(
                            "status anomaly: got %s, expected %s"
                            % (status, expected))
                        interest = max(interest, 30)
            except (TypeError, ValueError):
                pass
        # (d) body length anomaly vs the median baseline.
        delta = abs(len(body) - baseline)
        if baseline > 0 and delta >= length_delta_threshold \
                and delta >= baseline * length_ratio:
            reasons.append("body length anomaly: %d bytes vs baseline %d"
                           % (len(body), baseline))
            interest = max(interest, 20)
        if not reasons:
            continue
        key = (probe_id, status,
               hashlib.sha256(body.encode("utf-8", "replace")).hexdigest())
        if key in merged:
            entry = merged[key]
            for reason in reasons:
                if reason not in entry["reason"]:
                    entry["reason"] += "; " + reason
            entry["_interest"] = max(entry["_interest"], interest)
            continue
        merged[key] = {
            "probe_id": probe_id,
            "reason": "; ".join(reasons),
            "evidence": body[:500],
            "_interest": interest,
        }
        order.append(key)
    interesting = [merged[key] for key in order]
    interesting.sort(key=lambda e: (-e["_interest"], e["probe_id"]))
    for entry in interesting:
        del entry["_interest"]
    return interesting


# ---------------------------------------------------------------------------
# Dry-run counts (execution-free): library sizes + plan only.
# ---------------------------------------------------------------------------

# Finding kind (static.py) -> bug classes it points at.
_KIND_TO_CLASSES = {
    "sink-echo": ["xss"], "sink-sql": ["sqli"], "sink-include": ["lfi"],
    "sink-ssrf": ["ssrf"], "sink-upload": ["file-upload"],
    "missing-cap-check": ["idor"], "missing-nonce": ["csrf"],
    "rest-no-perm": ["idor"], "sink-export": ["business-logic"],
    "sink-cache": ["cache-poisoning"], "sink-race": ["business-logic"],
    "sink-import": ["xxe"], "sink-ai": ["ssrf"],
    "auth-bypass": ["auth-bypass"], "info-disclosure": ["info-disclosure"],
}

_CVE_KEYWORDS = [
    ("cross-site scripting", "xss"), ("xss", "xss"),
    ("sql injection", "sqli"), ("sqli", "sqli"),
    ("path traversal", "lfi"), ("local file inclusion", "lfi"),
    ("server-side request forgery", "ssrf"), ("ssrf", "ssrf"),
    ("broken access control", "idor"), ("idor", "idor"),
    ("cross-site request forgery", "csrf"), ("csrf", "csrf"),
    ("unrestricted file upload", "file-upload"),
    ("template injection", "ssti"), ("ssti", "ssti"),
    ("xml external entity", "xxe"), ("xxe", "xxe"),
    ("command injection", "rce"), ("remote code execution", "rce"),
    ("open redirect", "open-redirect"),
    ("information disclosure", "info-disclosure"),
    ("authentication bypass", "auth-bypass"),
    ("business logic", "business-logic"),
    ("cache poisoning", "cache-poisoning"),
]


def _relevant_classes(plugin_type, static_findings, cves):
    """Bug classes worth generating for this target: from the plugin
    type's boosts, from static finding kinds, and from CVE history
    keywords. Empty signal -> all classes."""
    from .mutations import BASE_TACTICS, PLUGIN_TYPE_BOOSTS
    classes = set()
    boosts = PLUGIN_TYPE_BOOSTS.get(str(plugin_type or "general"), {})
    classes.update(boosts)
    for finding in static_findings or []:
        if isinstance(finding, dict):
            classes.update(_KIND_TO_CLASSES.get(
                finding.get("kind", ""), []))
            text = (str(finding.get("kind", "")) + " "
                    + str(finding.get("title", ""))).lower()
            for keyword, cls in _CVE_KEYWORDS:
                if keyword in text:
                    classes.add(cls)
    for cve in cves or []:
        text = ""
        if isinstance(cve, dict):
            text = str(cve.get("description", "")) + " " + \
                str(cve.get("title", "")) + " " + str(cve.get("id", ""))
        elif isinstance(cve, str):
            text = cve
        text = text.lower()
        for keyword, cls in _CVE_KEYWORDS:
            if keyword in text:
                classes.add(cls)
    classes = {c for c in classes if c in BASE_TACTICS}
    return sorted(classes) if classes else sorted(BASE_TACTICS)


def estimate_counts(plugin_type, static_findings=None, cves=None,
                    budget=None):
    """Dry-run counts, computed PURELY from library sizes + plan —
    no execution, no network: {"tactics": N, "probes": N, "exploits": N}.

    tactics = exact unique tactics for the relevant classes
    (mutations.count_tactics), capped by ``budget`` (None = the
    default tactics budget, DEFAULT_TACTICS_BUDGET). probes = tactics
    (one probe per tactic). exploits = exact template x context x
    parameter combinations for the relevant classes.
    """
    from .exploits import count_exploits
    from .mutations import DEFAULT_TACTICS_BUDGET, count_tactics
    if budget is None:
        budget = DEFAULT_TACTICS_BUDGET
    classes = _relevant_classes(plugin_type, static_findings, cves)
    tactics = sum(count_tactics(cls) for cls in classes)
    tactics = min(tactics, budget)
    exploits = sum(count_exploits(cls) for cls in classes)
    return {"tactics": tactics, "probes": tactics, "exploits": exploits}


if __name__ == "__main__":
    # Dry-run only: counts, no execution, no network.
    print(estimate_counts("form", [{"kind": "sink-echo"}], []))
    print(estimate_counts("general", [], []))
    demo = [{"id": "P1", "status_code": 200, "expected": 403,
             "evidence": "ok CANARY-DEMO-0123ABCD"}]
    print("triage demo:", triage(demo))
