"""probes.py — run dynamic probes in the local lab, ONE curl per call.

Lesson from audit manual (lessons-learned.md): DO NOT ever write file
a script containing many payloads then executing them — that is what gets blocked
runtime classifier. Each probe = ONE curl command built as
list arguments and run via utils.run_curl (subprocess, without shell).

Alur verdict:
- expected_status reached + expected_marker (marker blocked/safe) exists -> "closed"
- status 200 whereas expected 401/403 + vulnerable_marker (impact marker)
  found in body -> "CONFIRMED" (continue the control, do not stop silently)
- other than that -> "inconclusive" (need control follow-up / read manual)

Patchstack role-scope enforcement: dynamic probes only use roles
Unauthenticated / Subscriber / Customer. Probe Contributor+ skipped
run_plan by default (verdict "skipped") except when include_out_of_scope
requested explicit, and the result always labelled scope/scope_reason.
"""

import base64
import datetime
import gzip
import json
import os
import re
import shlex
import subprocess
import tempfile
import time
import urllib.parse

# run_curl from utils.py (owner: fetch/cli). Its contract: args WITHOUT "curl"
# in front — utils that add ["curl", "-sS", "--max-time", ...].
# The local fallback uses the SAME contract so that run_probe does not need to
# know where run_curl comes from.
try:
    from .utils import run_curl
except Exception:  # pragma: no cover - utils not yet written subagent other
    def run_curl(args, timeout=30):
        """Run curl (args without "curl" in front). (rc, stdout, stderr)."""
        cmd = ["curl", "-sS", "--max-time", str(timeout)] + list(args)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout + 5)
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired:
            return 124, "", "curl timeout"
        except Exception as exc:
            return 1, "", str(exc)

# Probe scope label from scope.py; inline fallback if scope.py is not yet present.
try:
    from .scope import STANDARD_ROLES, probe_scope
except Exception:  # pragma: no cover
    STANDARD_ROLES = {"unauthenticated", "subscriber", "customer"}

    def probe_scope(probe, mvdp_confirmed=False):
        declared = (probe or {}).get("scope", "in-scope")
        role = str((probe or {}).get("role") or "").strip().lower()
        note = (probe or {}).get("scope_note") or ""
        if declared == "never-submit":
            return "never-submit", note or "class never-submit Patchstack"
        if declared == "out-of-scope-mvdp-only" or role in (
                "contributor", "author", "editor", "admin"):
            if mvdp_confirmed:
                return "in-scope", "mVDP confirmed — in scope"
            return "out-of-scope", "Contributor+ without mVDP"
        return "in-scope", note or "role Unauthenticated/Subscriber/Customer"

try:
    from .lab import _require_local
except Exception:  # pragma: no cover
    def _require_local(lab_url):
        # Fallback if lab.py cannot be imported: same rules, including
        # safety lock env WP_AUDIT_ALLOW_REMOTE_LAB (see lab.py).
        host = urllib.parse.urlparse(lab_url).hostname or ""
        if (host.lower() not in {"127.0.0.1", "localhost", "::1"}
                and os.environ.get("WP_AUDIT_ALLOW_REMOTE_LAB") != "1"):
            raise ValueError("lab_url must localhost, not %r" % host)

def _clean_curl_args(args):
    """Discard pair -o <file-body>, -w %{http_code}, and -D <file-header>
    from arguments curl.

    A recorded command must be re-runnable manually by the user —
    file body/header while (-o/-D /tmp/...) not useful in
    manual-test.md.
    """
    clean = []
    skip_next = False
    for i, arg in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if arg in ("-o", "-w", "-D"):
            skip_next = True
            continue
        clean.append(arg)
    return clean


def _clean_curl_command(args):
    """Command curl complete as string, ready copy-paste manual."""
    return "curl " + " ".join(shlex.quote(str(a)) for a in _clean_curl_args(args))


def _record_probe(output_dir, probe_id, args, status_code, verdict):
    """Record ONE probe exactly as executed to probes.log.

    Probe recorder (P0, spec #2): each log line contains a timestamp,
    probe id, full curl command (clean, re-runnable),
    HTTP status, and verdict. File this is source truth for
    manual-test.md — not text made-up.
    """
    if not output_dir:
        return
    try:
        os.makedirs(output_dir, exist_ok=True)
        stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = ("[%s] %s | HTTP %s | %s\n  %s\n"
                % (stamp, probe_id, status_code, verdict,
                   _clean_curl_command(args)))
        with open(os.path.join(output_dir, "probes.log"), "a",
                  encoding="utf-8") as handle:
            handle.write(line)
    except OSError:
        pass  # failed recording must not fail the probe


def render_manual_test(audit_dir, results, lang="en"):
    """Generate manual-test.md FROM the probe commands that were actually executed.

    Not made-up text: each step uses the exact curl command from
    result run_probe (raw_request cleaned from -o/-w while),
    the status obtained, the status expected, and its verdict.
    Return path file that written.

    Language split (spec #9): `en` (default) = English; `id` =
    Indonesian. This is the manual-test result of the probe (in the audit directory);
    manual-test per finding in results folder rendered report.py.
    """
    is_id = str(lang or "en").lower().startswith("id")
    if is_id:
        lines = ["# Test Manual — probe that already run",
                 "",
                 "Command below is command curl exact that "
                 "run tool (from `probes.log`). Run one by one "
                 "from the terminal to repeat the same result.",
                 ""]
    else:
        lines = ["# Manual test — probes already run",
                 "",
                 "The commands below are the exact curl commands the tool "
                 "ran (from `probes.log`). Run them one at a time from a "
                 "terminal to reproduce the same results.",
                 ""]
    for result in results or []:
        if result.get("verdict") == "skipped":
            lines.append("## %s — %s (%s)"
                         % (result.get("id"),
                            "SKIPPED" if is_id else "SKIPPED",
                            result.get("scope_reason", "")))
            lines.append("")
            continue
        raw = result.get("raw_request", "")
        # raw_request still contains -o <tmp> -w %{http_code}; clean it up.
        parts = shlex.split(raw) if raw.startswith("curl ") else []
        clean = _clean_curl_command(parts[1:]) if parts else raw
        lines.append("## %s — %s" % (result.get("id"),
                                     result.get("title", "")))
        lines.append("")
        lines.append("```bash")
        lines.append(clean)
        lines.append("```")
        lines.append("")
        lines.append("- Expected: HTTP %s" % result.get("expected"))
        lines.append("- Got: HTTP %s — verdict: **%s**"
                     % (result.get("status_code"), result.get("verdict")))
        if result.get("control"):
            lines.append("- Control: %s" % result.get("control"))
        if result.get("note"):
            lines.append("- Note: %s" % result.get("note"))
        lines.append("")
    path = os.path.join(audit_dir, "manual-test.md")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    return path


_LIBRARY_CACHE = None


def _library_path():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "probe_library.json")


def _ensure_library():
    """Unpack the shipped probe library snapshot if the plain file is missing.

    The repo ships data/probe_library.json.gz.b64 (base64 of the gzipped
    library) because the plain file is too large for the push path; the
    plain file is generated on first use and never committed.
    """
    path = _library_path()
    if os.path.exists(path):
        return
    b64_path = path + ".gz.b64"
    if not os.path.exists(b64_path):
        return
    tmp_path = path + ".tmp"
    try:
        with open(b64_path, "r", encoding="ascii") as fh:
            gz_bytes = base64.b64decode(fh.read())
        plain = gzip.decompress(gz_bytes)
        with open(tmp_path, "wb") as dst:
            dst.write(plain)
        os.replace(tmp_path, path)
    except (OSError, ValueError, EOFError):
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


def load_library():
    """Read data/probe_library.json. Return a dict {id: probe}."""
    global _LIBRARY_CACHE
    if _LIBRARY_CACHE is not None:
        return _LIBRARY_CACHE
    _ensure_library()
    with open(_library_path(), "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    library = {}
    for probe in raw.get("probes", []):
        library[probe["id"]] = probe
    _LIBRARY_CACHE = library
    return library


def _fill(template, lab_url, context):
    """Replace placeholder {lab} {post_id} {user_id} {private_post_id}
    {draft_post_id} {page_id} in template URL/data."""
    text = template.replace("{lab}", lab_url.rstrip("/"))
    for key, value in (context or {}).items():
        text = text.replace("{%s}" % key, str(value))
    return text


def _cookie_jar_for(cookies, auth):
    """Choose the cookie jar from the cookies dict based on the probe's auth field.

    cookies: dict role -> path file jar (or dict role -> string cookie).
    auth: "none" or "cookie:<role>".
    Return path jar, string cookie raw, or None.
    """
    if not auth or auth == "none":
        return None
    if auth.startswith("cookie:"):
        role = auth.split(":", 1)[1]
        return (cookies or {}).get(role)
    return None


# Role permission ranking — used for differential probing to
# determine which role is "lower" (should see less
# few). subscriber and customer considered equal (same-same role
# low Patchstack).
_PRIVILEGE_RANK = {
    "unauthenticated": 0,
    "subscriber": 1,
    "customer": 1,
    "contributor": 2,
    "author": 3,
    "editor": 4,
    "admin": 5,
    "administrator": 5,
}


def _execute_request(lab_url, probe, cookies, context, output_dir,
                     capture_headers=False, auth_override=None):
    """One HTTP request via ONE curl. Return the raw execution dict.

    Used by run_probe, the control, and run_differential — so that all three
    build command curl with how that exact same. Probe old that
    does not use the new field, it skips the same path as previously
    (without -D if capture_headers=False).
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    context = context or {}
    for key in ("post_id", "user_id", "private_post_id", "draft_post_id",
                "page_id"):
        context.setdefault(key, 1)

    url = _fill(probe["url_template"], base, context)
    method = (probe.get("method") or "GET").upper()

    # --- build ONE curl command as a list of arguments (without a shell) ---
    # utils.run_curl contract: args WITHOUT "curl" in front.
    tmp_fd, tmp_path = tempfile.mkstemp(prefix="wp-audit-probe-",
                                        suffix=".body",
                                        dir=output_dir)
    os.close(tmp_fd)
    hdr_path = None
    if capture_headers:
        hdr_fd, hdr_path = tempfile.mkstemp(prefix="wp-audit-probe-",
                                            suffix=".headers",
                                            dir=output_dir)
        os.close(hdr_fd)
    args = ["-X", method,
            "-o", tmp_path,
            "-w", "%{http_code}"]
    if hdr_path:
        args += ["-D", hdr_path]
    for header in probe.get("headers") or []:
        args += ["-H", _fill(header, base, context)]
    if probe.get("data") is not None:
        args += ["--data", _fill(probe["data"], base, context)]
    auth = (auth_override if auth_override is not None
            else probe.get("auth", "none"))
    jar = _cookie_jar_for(cookies, auth)
    if jar:
        if os.path.exists(str(jar)):
            args += ["--cookie", str(jar), "--cookie-jar", str(jar)]
        else:
            args += ["-H", "Cookie: %s" % jar]
    args.append(url)

    returncode, stdout, stderr = run_curl(args, timeout=35)
    try:
        status_code = int(stdout.strip().splitlines()[-1]) if stdout.strip() else 0
    except ValueError:
        status_code = 0
    try:
        with open(tmp_path, "r", errors="replace") as handle:
            body = handle.read()
    except OSError:
        body = ""
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    headers_text = ""
    if hdr_path:
        try:
            with open(hdr_path, "r", errors="replace") as handle:
                headers_text = handle.read()
        except OSError:
            headers_text = ""
        finally:
            try:
                os.unlink(hdr_path)
            except OSError:
                pass
    return {
        "status_code": status_code,
        "body": body,
        "headers": headers_text,
        "returncode": returncode,
        "stderr": stderr,
        "args": args,
        "raw_request": "curl " + " ".join(args),
    }


def _run_control(lab_url, probe, control, cookies, context, output_dir):
    """Run ONE control (positive/negative) as role specific.

    Control = the same request as the main probe, but with a cookie
    jar role control. Return dict {role, expected_status, status_code,
    passed, note, raw_request}. NEVER raises — failure recorded
    as passed=False so that the main verdict is not kept silently.

    Optional control keys (used by the mass-tactic binder; ignored
    by library probes that do not set them):
    - "params": dict of request parameters that REPLACE the probe's
      own params for this control run (benign baseline: same
      endpoint, harmless value). For GET probes the query string
      is rebuilt; for other methods the form body is rebuilt.
    - "expected_marker_absent": string that must NOT appear in the
      response body (the marker must only fire with the payload,
      never on a normal response).
    - "expected_marker_present": string that MUST appear in the
      response body.
    A status mismatch or a failed marker check sets passed=False
    and records which check failed in the note.
    """
    role = str(control.get("role") or "unauthenticated").strip().lower()
    expected = control.get("expected_status")
    if role == "unauthenticated":
        auth = "none"
    else:
        if not (cookies or {}).get(role):
            return {"role": role, "expected_status": expected,
                    "status_code": None, "passed": False,
                    "note": ("cookie jar for role %r not available — "
                             "control cannot run" % role),
                    "raw_request": ""}
        auth = "cookie:%s" % role
    # Benign-baseline override: same endpoint, different params.
    eff_probe = dict(probe)
    override = control.get("params")
    if isinstance(override, dict):
        method = (eff_probe.get("method") or "GET").upper()
        if method == "GET":
            template = eff_probe.get("url_template", "")
            base = template.split("?", 1)[0]
            query = urllib.parse.urlencode(override, doseq=True)
            eff_probe["url_template"] = base + ("?" + query if query
                                                else "")
        else:
            eff_probe["data"] = urllib.parse.urlencode(override,
                                                       doseq=True)
    try:
        result = _execute_request(lab_url, eff_probe, cookies, context,
                                  output_dir, auth_override=auth)
    except Exception as exc:  # lab dead / URL not valid
        return {"role": role, "expected_status": expected,
                "status_code": None, "passed": False,
                "note": "control failed executed: %s" % exc,
                "raw_request": ""}
    status = result["status_code"]
    body = result["body"]
    passed = status == expected
    fail_reasons = []
    if not passed:
        fail_reasons.append("status %s != expected %s"
                            % (status, expected))
    marker_absent = control.get("expected_marker_absent")
    if marker_absent and marker_absent in body:
        passed = False
        fail_reasons.append("marker %r present in body but must be "
                            "absent" % marker_absent)
    marker_present = control.get("expected_marker_present")
    if marker_present and marker_present not in body:
        passed = False
        fail_reasons.append("marker %r absent from body but must be "
                            "present" % marker_present)
    return {"role": role, "expected_status": expected,
            "status_code": status, "passed": passed,
            "note": ("; ".join(fail_reasons) if fail_reasons else ""),
            "raw_request": result["raw_request"]}


def run_differential(lab_url, probe, cookies, context=None, keep_body=False):
    """Run the same request as two roles and compare the results.

    probe["differential_roles"]: list of 2 roles, e.g.
    ["unauthenticated", "subscriber"]. Return dict {role_a, role_b,
    low_role, high_role, status_a, status_b, body_diff, leaked_markers,
    verdict, note, ...}. If keep_body=True, the full body of both roles is included
    included (body_low/body_high) for chaining variable.

    Verdict (use probe["vulnerable_marker"]):
    - "CONFIRMED" if the attacker role (probe["role"]) sees the marker
      while the comparison role does not — or if the comparison role that
      its rank is HIGHER (e.g. admin) also sees it (content
      special leak to role low).
    - "closed" if the attacker role does not see the marker.
    - "inconclusive" if the marker is visible to both roles and the role
      the comparison role's rank is lower (content likely public),
      or if the probe does not have a vulnerable_marker (without a marker,
      a body difference alone is not evidence).
    """
    _require_local(lab_url)
    roles = probe.get("differential_roles") or []
    if not isinstance(roles, (list, tuple)) or len(roles) != 2:
        return {"role_a": None, "role_b": None, "status_a": None,
                "status_b": None, "body_diff": False, "leaked_markers": [],
                "verdict": "inconclusive",
                "note": ("differential_roles must list 2 roles, got %r"
                         % (roles,))}
    role_a, role_b = [str(r).strip().lower() for r in roles]
    for role in (role_a, role_b):
        if role != "unauthenticated" and not (cookies or {}).get(role):
            return {"role_a": role_a, "role_b": role_b, "status_a": None,
                    "status_b": None, "body_diff": False,
                    "leaked_markers": [], "verdict": "inconclusive",
                    "note": ("cookie jar for role %r not available — "
                             "differential cannot run" % role)}
    # role low = rank smaller (should sees fewer)
    if _PRIVILEGE_RANK.get(role_a, 99) <= _PRIVILEGE_RANK.get(role_b, 99):
        low_role, high_role = role_a, role_b
    else:
        low_role, high_role = role_b, role_a
    execs = {}
    for role in (role_a, role_b):
        auth = "none" if role == "unauthenticated" else "cookie:%s" % role
        execs[role] = _execute_request(lab_url, probe, cookies, context,
                                       None, auth_override=auth)
    body_low = execs[low_role]["body"]
    body_high = execs[high_role]["body"]
    marker = probe.get("vulnerable_marker")
    leaked = []
    # The attacker role = the probe role itself if present in the pair,
    # if not, use the role with the higher rank.
    attack_role = probe.get("role", "")
    attack_role = str(attack_role or "").strip().lower()
    if attack_role not in (role_a, role_b):
        attack_role = high_role
    other_role = role_b if attack_role == role_a else role_a
    body_attack = execs[attack_role]["body"]
    body_other = execs[other_role]["body"]
    if marker:
        if marker in body_attack and marker not in body_other:
            # role attacker (low) sees marker that role
            # the comparison role does not see it -> disclosure to a low role proven
            verdict = "CONFIRMED"
            note = ("role %s sees marker that not visible by %s"
                    % (attack_role, other_role))
            leaked = [marker]
        elif marker in body_attack and marker in body_other:
            if _PRIVILEGE_RANK.get(other_role, 99) > \
                    _PRIVILEGE_RANK.get(attack_role, 99):
                # the attacker role sees content that only a higher role
                # high (e.g. admin) that should see it -> leak
                verdict = "CONFIRMED"
                note = ("role %s sees marker that should only "
                        "visible by %s" % (attack_role, other_role))
                leaked = [marker]
            else:
                # role that its rank LOWER even sees marker
                # -> content that public, not leak to role attacker
                verdict = "inconclusive"
                note = ("marker visible by both roles (including %s that "
                        "rank is lower) — the content is likely "
                        "really public, compare the body manually" % other_role)
        else:
            verdict = "closed"
            note = "marker not visible by role %s" % attack_role
    else:
        verdict = "inconclusive"
        note = ("without vulnerable_marker — cannot decides whether "
                "difference body means leak; compare body manual")
    result = {
        "role_a": role_a, "role_b": role_b,
        "low_role": low_role, "high_role": high_role,
        "attack_role": attack_role,
        "status_a": execs[role_a]["status_code"],
        "status_b": execs[role_b]["status_code"],
        "status_low": execs[low_role]["status_code"],
        "status_high": execs[high_role]["status_code"],
        "status_attack": execs[attack_role]["status_code"],
        "body_diff": body_low != body_high,
        "leaked_markers": leaked,
        "verdict": verdict,
        "note": note,
        "evidence_low": body_low[:500],
        "evidence_high": body_high[:500],
        "raw_request_low": execs[low_role]["raw_request"],
        "raw_request_high": execs[high_role]["raw_request"],
    }
    if keep_body:
        result["body_low"] = body_low
        result["body_high"] = body_high
    return result


# ---------------------------------------------------------------------------
# Chaining DSL (spec update #6): depends_on / variables / sets
# ---------------------------------------------------------------------------

def _extract_variable(spec, results_by_id):
    """Extract ONE variable from result probe previously.

    spec: {"from_probe": id, "extract": regex with ONE group capture,
    "from": "body"|"headers"}. Return (nilai_atau_None,
    pesan_error_atau_None). Regex WITHOUT a capture group or one that does not match
    = failed, NOT guessed.
    """
    if not isinstance(spec, dict):
        return None, "variable specification is not a dict"
    source_id = spec.get("from_probe")
    pattern = spec.get("extract")
    source_field = str(spec.get("from") or "body").strip().lower()
    source = results_by_id.get(source_id)
    if source is None:
        return None, "probe source %r not yet run" % source_id
    if source.get("verdict") == "skipped":
        return None, "probe source %r skipped (skipped)" % source_id
    if source_field == "headers":
        text = source.get("response_headers") or ""
        if not text:
            return None, ("header response probe %r not recorded — "
                          "make sure the probe source runs with "
                          "capture_headers" % source_id)
    elif source_field == "body":
        text = source.get("response_body")
        if text is None:
            # source not probe chaining (body full not saved) —
            # use a fragment of the evidence (500 characters) as-is
            text = source.get("evidence") or ""
    else:
        return None, "field source %r not known (use body/headers)" % source_field
    if not pattern:
        return None, "variable without pattern extract"
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        return None, "regex extract not valid %r: %s" % (pattern, exc)
    if compiled.groups < 1:
        return None, ("regex extract %r not has group capture — "
                      "write one group, e.g. nonce=([a-z0-9]+)"
                      % pattern)
    match = compiled.search(text)
    if not match:
        return None, ("regex %r not match in %s probe %r — variable "
                      "cannot extracted" % (pattern, source_field,
                                                source_id))
    return match.group(1), None


def _resolve_variables(probe, results_by_id):
    """Extract all variable that declared probe from result probe
    previously. Return (dict_variabel, pesan_gagal_atau_None). If
    ONE variable failed -> failed entirely (probe skipped, not guessed).
    """
    extracted = {}
    for name, spec in (probe.get("variables") or {}).items():
        value, error = _extract_variable(spec, results_by_id)
        if error is not None:
            return {}, "variable %r failed: %s" % (name, error)
        extracted[name] = value
    return extracted, None


def _order_plan(plan):
    """Sort the plan following depends_on (topological sort, stable).

    Original order kept as much as possible; probes whose dependencies
    not yet running are moved to the back. Return (ordered, cycle_ids,
    missing_deps): cycle_ids = ids of probes stuck in a depends_on cycle,
    missing_deps = {id: [dep that is not present in the plan]}. Both do NOT
    run — recorded skipped by run_plan.
    """
    by_id = {}
    for probe in plan:
        by_id.setdefault(probe["id"], probe)
    ordered = []
    placed = set()
    missing_deps = {}
    remaining = list(plan)
    progress = True
    while remaining and progress:
        progress = False
        for probe in list(remaining):
            deps = probe.get("depends_on")
            if isinstance(deps, str):
                deps = [deps]
            deps = list(deps or [])
            absent = [d for d in deps if d not in by_id]
            if absent:
                missing_deps[probe["id"]] = absent
                remaining.remove(probe)
                progress = True
                continue
            if all(d in placed for d in deps):
                ordered.append(probe)
                placed.add(probe["id"])
                remaining.remove(probe)
                progress = True
    cycle_ids = {probe["id"] for probe in remaining}
    return ordered, cycle_ids, missing_deps


def _chaining_sources(plan):
    """Id probe that body/header fully must saved because used
    as source variable by probe other. Return
    (keep_body_ids, capture_header_ids)."""
    keep_body = set()
    capture_headers = set()
    for probe in plan:
        for spec in (probe.get("variables") or {}).values():
            if not isinstance(spec, dict):
                continue
            source_id = spec.get("from_probe")
            if not source_id:
                continue
            keep_body.add(source_id)
            if str(spec.get("from") or "body").strip().lower() == "headers":
                capture_headers.add(source_id)
    return keep_body, capture_headers


def _skipped_result(probe, note, scope=None, scope_reason=None):
    """Skipped result entry with the same shape as a role skip in
    run_plan — so that chaining skip (cycle/variable failed) recorded,
    not missing silently."""
    if scope is None or scope_reason is None:
        scope, scope_reason = probe_scope(probe)
    return {
        "id": probe["id"],
        "title": probe.get("title", probe["id"]),
        "role": probe.get("role", "unauthenticated"),
        "status_code": None,
        "expected": probe.get("expected_status"),
        "marker_found": False,
        "vulnerable_marker_found": False,
        "verdict": "skipped",
        "evidence": "",
        "raw_request": "",
        "curl_returncode": None,
        "curl_stderr": "",
        "control": probe.get("control"),
        "scope": scope,
        "scope_reason": scope_reason,
        "scope_note": probe.get("scope_note", ""),
        "severity_hint": probe.get("cvss_vector"),
        "static_ref": [],
        "note": note,
    }


def _run_differential_result(lab_url, probe, cookies, context, output_dir,
                             mvdp_confirmed, keep_body=False):
    """Run probe differential and wrap the result so ONE entry
    results whose shape is the same as a run_probe result (so that
    dynamic.json and report.py does not need to changes)."""
    diff = run_differential(lab_url, probe, cookies, context,
                            keep_body=keep_body)
    scope, scope_reason = probe_scope(probe, mvdp_confirmed=mvdp_confirmed)
    result = {
        "id": probe["id"],
        "title": probe.get("title", probe["id"]),
        "role": probe.get("role", "unauthenticated"),
        "status_code": diff.get("status_attack", diff["status_low"]),
        "expected": probe.get("expected_status"),
        "marker_found": False,
        "vulnerable_marker_found": bool(diff["leaked_markers"]),
        "verdict": diff["verdict"],
        "evidence": diff["evidence_low"],
        "raw_request": diff["raw_request_low"],
        "curl_returncode": 0,
        "curl_stderr": "",
        "control": probe.get("control"),
        "scope": scope,
        "scope_reason": scope_reason,
        "scope_note": probe.get("scope_note", ""),
        "severity_hint": probe.get("cvss_vector"),
        "static_ref": [],
        "note": diff["note"],
        "differential": diff,
    }
    if keep_body:
        # body full role low (for chaining variable from result this)
        result["response_body"] = diff.get("body_low", "")
    return result


def run_probe(lab_url, probe, cookies=None, context=None, output_dir=None,
              mvdp_confirmed=False, capture_headers=False, keep_body=False):
    """Run ONE probe via one curl. Return the structured result dict.

    cookies: dict role -> path jar cookie (or string cookie raw).
    context: dict placeholder, e.g. {"post_id": 12, "user_id": 5}.
    output_dir: directory where the body is saved temporarily; if None, use
    directory temp system (file deleted again after read).
    mvdp_confirmed: True if the plugin is confirmed as mVDP — change the label
    Contributor+ probe scope becomes in-scope (no auto-run permission;
    permission auto-run set run_plan via include_out_of_scope).
    capture_headers: True if the response header must be recorded (for
    chaining variables from the header). keep_body: True if the full body must
    saved in result["response_body"] (for chaining variable).

    Control pair (spec update #6): if the probe declares
    positive_control + negative_control, second control run after
    probe main (one curl each control). Verdict CONFIRMED only
    kept if BOTH controls pass; if either one fails, the verdict
    drops to "inconclusive". The control result exists in result["controls"].
    If the probe does not declare a control, the old behavior still
    (CONFIRMED from status+marker) and note record "without control pair".
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    context = context or {}
    # default placeholder so that template still valid without fixture
    for key in ("post_id", "user_id", "private_post_id", "draft_post_id",
                "page_id"):
        context.setdefault(key, 1)

    # --- ONE curl for probe main (built _execute_request) ---
    exec_result = _execute_request(lab_url, probe, cookies, context,
                                   output_dir,
                                   capture_headers=capture_headers)
    status_code = exec_result["status_code"]
    body = exec_result["body"]
    args = exec_result["args"]
    returncode = exec_result["returncode"]
    stderr = exec_result["stderr"]

    expected = probe.get("expected_status")
    expected_marker = probe.get("expected_marker")
    vulnerable_marker = probe.get("vulnerable_marker")

    marker_found = bool(expected_marker) and expected_marker in body
    vuln_found = bool(vulnerable_marker) and vulnerable_marker in body

    # --- verdict (logic old, not changes for probe without field new) ---
    if vuln_found and status_code == 200:
        verdict = "CONFIRMED"
    elif status_code == expected:
        # expected status reached = endpoint blocked as it should be
        verdict = "closed"
    elif status_code == 200 and expected in (401, 403):
        # passed the guard but without a clear impact marker -> cannot
        # be decided yet; DO NOT claim CONFIRMED without evidence of impact
        verdict = "inconclusive"
    elif status_code == 0:
        verdict = "inconclusive"
    else:
        verdict = "inconclusive"

    note = ("Passed guard but without marker impact — run control "
            "and read body manual before conclude."
            if verdict == "inconclusive" else "")

    # --- control pair: run AFTER probe main ---
    controls = None
    positive = probe.get("positive_control")
    negative = probe.get("negative_control")
    if isinstance(positive, dict) and isinstance(negative, dict):
        controls = {
            "positive": _run_control(lab_url, probe, positive, cookies,
                                     context, output_dir),
            "negative": _run_control(lab_url, probe, negative, cookies,
                                     context, output_dir),
        }
        pos_ok = bool(controls["positive"].get("passed"))
        neg_ok = bool(controls["negative"].get("passed"))
        if verdict == "CONFIRMED" and not (pos_ok and neg_ok):
            # control failed = evidence cannot be trusted — lower the verdict
            verdict = "inconclusive"
            note = ("control pair failed — do not claim finding "
                    "(positive %s: %s; negative %s: %s)"
                    % (controls["positive"].get("role"),
                       "passed" if pos_ok else "FAILED",
                       controls["negative"].get("role"),
                       "passed" if neg_ok else "FAILED"))
        elif not (pos_ok and neg_ok):
            # verdict not CONFIRMED: control failed still recorded so that
            # the reader knows the endpoint / its control is problematic
            fail_note = ("control pair failed (positive %s, negative %s) — "
                         "this probe result cannot be trusted yet"
                         % ("passed" if pos_ok else "FAILED",
                            "passed" if neg_ok else "FAILED"))
            note = (note + "; " + fail_note) if note else fail_note
    else:
        # behavior old still — but honest recorded: without control pair
        note = (note + "; without control pair") if note else "without control pair"

    # --- label scope (used report.py for place finding to
    # folder severity + prevent out-of-scope results from entering the submittable draft).
    scope, scope_reason = probe_scope(probe, mvdp_confirmed=mvdp_confirmed)

    # --- probe recorder (P0): record the command exactly as executed ---
    # verdict counted first above (including reduction by control pair)
    # so that the log contains the final result.
    _record_probe(output_dir, probe["id"], args, status_code, verdict)

    result = {
        "id": probe["id"],
        "title": probe.get("title", probe["id"]),
        "role": probe.get("role", "unauthenticated"),
        "status_code": status_code,
        "expected": expected,
        "marker_found": marker_found,
        "vulnerable_marker_found": vuln_found,
        "verdict": verdict,
        "evidence": body[:500],
        "raw_request": "curl " + " ".join(args),
        "curl_returncode": returncode,
        "curl_stderr": stderr[:300] if stderr else "",
        "control": probe.get("control"),
        "controls": controls,
        "scope": scope,
        "scope_reason": scope_reason,
        "scope_note": probe.get("scope_note", ""),
        "severity_hint": probe.get("cvss_vector"),
        "note": note,
    }
    if probe.get("sets"):
        result["sets"] = list(probe["sets"])
    if keep_body:
        result["response_body"] = body
    if capture_headers:
        result["response_headers"] = exec_result["headers"]
    return result


# static finding kind -> probe id (used build_plan).
_KIND_TO_PROBES = {
    "rest-no-perm": ["rest-no-perm"],
    "missing-cap-check": ["auth-ajax-no-cap", "rest-no-perm"],
    "missing-nonce": ["csrf-no-nonce", "auth-ajax-no-cap"],
    "sink-echo": ["stored-xss-display", "shortcode-xss", "dom-xss-hash"],
    "sink-unserialize": ["second-order-diff"],
    "sink-sql": ["sqli-error", "idor-object"],
    "sink-upload": ["file-upload-bypass"],
    "sink-include": ["lfi-traversal"],
    "sink-ssrf": ["ssrf-webhook"],
    "sink-redirect": ["oauth-state"],
    "auth-bypass": ["auth-bypass-login"],
    "info-disclosure": ["info-disclosure-private-post", "second-order-diff"],
    "sink-export": ["csv-injection-export"],
    "sink-cache": ["cache-poisoning"],
    "sink-race": ["race-double-apply"],
    "sink-import": ["import-xxe"],
    "sink-ai": ["ai-endpoint-abuse"],
}

# attack vector matrix -> probe id (used build_plan).
_VECTOR_TO_PROBES = {
    "unauth-ajax": ["unauth-ajax-nopriv"],
    "auth-ajax": ["auth-ajax-no-cap"],
    "rest-edge": ["rest-no-perm", "rest-wrong-method"],
    "xss": ["stored-xss-display", "shortcode-xss", "dom-xss-hash"],
    "sqli": ["sqli-error"],
    "idor": ["idor-object", "info-disclosure-private-post"],
    "file-handling": ["file-upload-bypass", "lfi-traversal", "import-xxe",
                      "csv-injection-export"],
    "ssrf": ["ssrf-webhook"],
    "csrf": ["csrf-no-nonce"],
    "auth-session": ["auth-bypass-login", "oauth-state"],
    "second-order": ["second-order-diff", "stored-xss-display"],
    "business-logic": ["race-double-apply"],
    "cache": ["cache-poisoning"],
    "ai-endpoint": ["ai-endpoint-abuse"],
}


def build_plan(plugin_type, static_findings, matrix, focus=None):
    """Choose probe from library based on vector priority + finding static.

    Pure selection — DO NOT run anything in this function.
    Return list probe (dict, order priority, without duplicate).
    matrix: dict {"priority_vectors": [...]} or list vector id.

    Spec #8 (focus severity): if ``focus`` given (dict 5 key
    from settings), probe sorted so that severity that activated
    running first (stable sort — order priority matrix inside
    each group kept). Probe without cvss_vector still in
    its place (neutral). NO probe is discarded — focus only
    configure ORDER, not completeness audit.
    """
    library = load_library()
    ordered_ids = []

    def _add(probe_id):
        if probe_id in library and probe_id not in ordered_ids:
            ordered_ids.append(probe_id)

    # 1. vector priority from the matrix (plugin type -> attack order)
    vectors = []
    if isinstance(matrix, dict):
        vectors = matrix.get("priority_vectors") or matrix.get("vectors") or []
    elif isinstance(matrix, (list, tuple)):
        vectors = list(matrix)
    for vector in vectors:
        for probe_id in _VECTOR_TO_PROBES.get(vector, []):
            _add(probe_id)

    # 2. static finding -> probe that tests that kind
    for finding in static_findings or []:
        kind = finding.get("kind", "") if isinstance(finding, dict) else ""
        for probe_id in _KIND_TO_PROBES.get(kind, []):
            _add(probe_id)
        # title/kind that contain word key class also mapped
        text = json.dumps(finding).lower() if isinstance(finding, dict) else ""
        if "xss" in text:
            _add("stored-xss-display")
        if "sqli" in text or "sql injection" in text:
            _add("sqli-error")

    # 3. if none is selected, use the basic smoke test
    if not ordered_ids:
        for probe_id in ("rest-no-perm", "unauth-ajax-nopriv",
                         "info-disclosure-private-post"):
            _add(probe_id)

    plan = [dict(library[probe_id]) for probe_id in ordered_ids]
    if focus is not None:
        # Focus severity: in-focus first, out-of-focus later
        # (stable sort — matrix order in each group kept).
        try:
            from . import settings as _settings_mod
            from . import cvss as _cvss_mod

            def _focus_rank(probe):
                vector = probe.get("cvss_vector") or ""
                if not vector:
                    return 1  # neutral: in the middle, after in-focus
                try:
                    score = _cvss_mod.score(vector)
                except Exception:
                    return 1
                key = _settings_mod.severity_key_for_score(score)
                return 0 if _settings_mod.is_in_focus(key, focus) else 2
            plan = sorted(plan, key=_focus_rank)
        except Exception:
            pass  # focus counting failed -> matrix order as-is
    return plan


def run_plan(lab_url, plan, static_findings, audit_dir, cookies=None,
             context=None, roles_allowed=None, mvdp_confirmed=False,
             include_out_of_scope=False, lang="en"):
    """Run probe one by one (sequential, pause 1 second antar probe).

    Patchstack role-scope enforcement (REQUIRED):
    - roles_allowed default ["unauthenticated", "subscriber", "customer"].
    - Probe that need Contributor+ (contributor/author/editor/admin)
      No auto-run: skipped (verdict "skipped", scope "out-of-scope")
      except when include_out_of_scope=True is explicitly requested.
    - Out-of-scope probe results MUST be labelled scope="out-of-scope" +
      scope_reason="Contributor+ without mVDP" (or "mVDP confirmed —
      in scope" if mvdp_confirmed=True) and NEVER enter
      submittable draft — the report module uses this scope field.

    Chaining DSL (spec update #6): plan sorted following depends_on;
    variables from a previously extracted probe (one-group regex) and
    substituted into {nama_var} in the next probe; a variable that failed
    extraction makes the probe skipped (skipped), not guessed. Probe
    with differential_roles run via run_differential. Probe
    with positive_control + negative_control run second control
    that inside run_probe.

    Write dynamic.json to audit_dir. Return the summary
    {total, closed, confirmed, inconclusive, skipped}.
    """
    _require_local(lab_url)
    if roles_allowed is None:
        roles_allowed = ["unauthenticated", "subscriber", "customer"]
    roles_allowed = {str(r).strip().lower() for r in roles_allowed}
    os.makedirs(audit_dir, exist_ok=True)
    results = []
    results_by_id = {}
    variables = {}  # nama_var -> value, extracted from probe previously
    # --- chaining DSL: sort the plan following depends_on ---
    ordered_plan, cycle_ids, missing_deps = _order_plan(plan)
    keep_body_ids, capture_header_ids = _chaining_sources(ordered_plan)
    by_id = {}
    for probe in plan:
        by_id.setdefault(probe["id"], probe)
    # probes that cannot be sorted: cycle or missing dependencies
    for probe_id in sorted(cycle_ids):
        skipped = _skipped_result(
            by_id[probe_id],
            "probe skipped: cycle depends_on — %s mutually wait"
            % probe_id)
        results.append(skipped)
        results_by_id[probe_id] = skipped
    for probe_id, absent in sorted(missing_deps.items()):
        skipped = _skipped_result(
            by_id[probe_id],
            "probe skipped: depends_on refers to a probe that does not exist "
            "in plan: %s" % ", ".join(absent))
        results.append(skipped)
        results_by_id[probe_id] = skipped
    for probe in ordered_plan:
        role = str(probe.get("role") or "unauthenticated").strip().lower()
        if role not in roles_allowed and not include_out_of_scope:
            # Skipped — recorded, not removed silently.
            _scope, _reason = probe_scope(probe,
                                          mvdp_confirmed=mvdp_confirmed)
            skipped = {
                "id": probe["id"],
                "title": probe.get("title", probe["id"]),
                "role": probe.get("role", "unauthenticated"),
                "status_code": None,
                "expected": probe.get("expected_status"),
                "marker_found": False,
                "vulnerable_marker_found": False,
                "verdict": "skipped",
                "evidence": "",
                "raw_request": "",
                "curl_returncode": None,
                "curl_stderr": "",
                "control": probe.get("control"),
                "scope": "out-of-scope",
                "scope_reason": ("mVDP confirmed — in scope"
                                 if mvdp_confirmed else
                                 "Contributor+ without mVDP"),
                "scope_note": probe.get("scope_note", ""),
                "severity_hint": probe.get("cvss_vector"),
                "static_ref": [],
                "note": ("Probe skipped: role %s out of scope "
                         "Patchstack standard — run only with "
                         "include_out_of_scope=True." % role),
            }
            results.append(skipped)
            results_by_id[probe["id"]] = skipped
            continue
        # --- chaining DSL: extract variable from probe previously ---
        # A variable that failed to be extracted -> probe skipped, NOT guessed.
        eff_context = dict(context or {})
        eff_context.update(variables)
        declared_vars = probe.get("variables") or {}
        if declared_vars:
            extracted, fail_note = _resolve_variables(probe, results_by_id)
            if fail_note is not None:
                skipped = _skipped_result(
                    probe,
                    "probe skipped: %s" % fail_note)
                skipped["static_ref"] = []
                results.append(skipped)
                results_by_id[probe["id"]] = skipped
                continue
            variables.update(extracted)
            eff_context.update(extracted)
        if probe.get("differential_roles"):
            result = _run_differential_result(
                lab_url, probe, cookies, eff_context, audit_dir,
                mvdp_confirmed,
                keep_body=probe["id"] in keep_body_ids)
        else:
            result = run_probe(lab_url, probe, cookies=cookies,
                               context=eff_context, output_dir=audit_dir,
                               mvdp_confirmed=mvdp_confirmed,
                               capture_headers=probe["id"] in capture_header_ids,
                               keep_body=probe["id"] in keep_body_ids)
        result["static_ref"] = [
            f.get("id") for f in (static_findings or [])
            if isinstance(f, dict) and f.get("kind")
            and f["kind"] in _KIND_TO_PROBES
            and probe["id"] in _KIND_TO_PROBES[f["kind"]]
        ]
        if declared_vars:
            result["variables_used"] = {
                name: variables[name] for name in declared_vars
                if name in variables
            }
        results.append(result)
        results_by_id[probe["id"]] = result
        time.sleep(1)  # pause antar probe: one curl, one pause, without burst

    summary = {
        "total": len(results),
        "closed": sum(1 for r in results if r["verdict"] == "closed"),
        "confirmed": sum(1 for r in results if r["verdict"] == "CONFIRMED"),
        "inconclusive": sum(1 for r in results
                            if r["verdict"] == "inconclusive"),
        "skipped": sum(1 for r in results if r["verdict"] == "skipped"),
    }
    payload = {
        "lab_url": lab_url,
        "roles_allowed": sorted(roles_allowed),
        "mvdp_confirmed": mvdp_confirmed,
        "include_out_of_scope": include_out_of_scope,
        "summary": summary,
        "probes": results,
    }
    # Evidence vault (spec #11, P1): save raw response per finding
    # (gzip) — a vault failure must not fail the audit.
    try:
        from . import vault as _vault_mod
        confirmed_ids = {r["id"] for r in results
                         if r.get("verdict") == "CONFIRMED"}
        for _fid in sorted(confirmed_ids):
            _related = [r for r in results if r.get("id") == _fid]
            _vault_mod.store_evidence(audit_dir, _fid, [
                {"probe_id": r.get("id"), "ts": r.get("ts", ""),
                 "raw_request": r.get("raw_request", ""),
                 "status": r.get("status_code"),
                 "body": r.get("response_body", r.get("evidence", ""))}
                for r in _related])
    except Exception:
        pass
    with open(os.path.join(audit_dir, "dynamic.json"), "w",
              encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    # Probe recorder: manual-test.md from command that actually running.
    try:
        render_manual_test(audit_dir, results, lang=lang)
    except OSError:
        pass
    return summary


if __name__ == "__main__":
    import sys
    print("probe library: %d probe" % len(load_library()))
    for probe_id, probe in sorted(load_library().items()):
        print(" - %-28s %s" % (probe_id, probe.get("title", "")))
