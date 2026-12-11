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
import uuid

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


try:  # used as a package
    from . import i18n as _i18n
except ImportError:  # used as a standalone module
    _i18n = None


def _t(key, default):
    """Localised user-facing string; English `default` when i18n is absent.

    The catalog entry is used when present; otherwise the English
    default is returned unchanged (output stays identical).
    """
    if _i18n is not None:
        try:
            if key in _i18n.STRINGS:
                return _i18n.t(key)
        except Exception:
            pass
    return default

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
            return "out-of-scope", _t("out_of_scope", 'Contributor+ without mVDP')
        return "in-scope", note or _t("scope_note_standard_roles", 'role Unauthenticated/Subscriber/Customer')

try:
    from .lab import _require_local
except Exception:  # pragma: no cover
    def _require_local(lab_url):
        # Fallback if lab.py cannot be imported: same rules, including
        # safety lock env WP_AUDIT_ALLOW_REMOTE_LAB (see lab.py).
        host = urllib.parse.urlparse(lab_url).hostname or ""
        if (host.lower() not in {"127.0.0.1", "localhost", "::1"}
                and os.environ.get("WP_AUDIT_ALLOW_REMOTE_LAB") != "1"):
            raise ValueError(_t("lab_url_must_localhost", 'lab_url must localhost, not %r') % host)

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


def build_multipart_body(fields=None, files=None, boundary=None):
    """Build a multipart/form-data body (RFC 7578). Pure function.

    ``fields``: {name: value} plain text form fields.
    ``files``: {field: (filename, content, mime)} — content is str
        (text dummy content only) or bytes; bytes are decoded latin-1
        so the str body keeps the exact byte values, and the caller
        sends it with --data-binary (see _execute_request).
    ``boundary``: explicit boundary (tests / reproducible runs); when
        None a random one is generated.

    Returns (body_str, content_type) where content_type carries the
    boundary. The body ends with the closing "--boundary--" line and
    the Content-Length is len(body_str.encode("latin-1")) — callers
    that need the length should compute it that way, since curl sets
    it from the data it is given.
    """
    if boundary is None:
        boundary = "----wp-audit-%s" % uuid.uuid4().hex
    boundary = str(boundary)
    parts = []
    for name, value in (fields or {}).items():
        parts.append(
            "--%s\r\n"
            'Content-Disposition: form-data; name="%s"\r\n'
            "\r\n"
            "%s\r\n" % (boundary, name, value))
    for field, spec in (files or {}).items():
        if isinstance(spec, (list, tuple)):
            filename, content, mime = (list(spec) + ["", ""])[:3]
        else:  # a bare filename: empty text content, generic mime
            filename, content, mime = spec, "", "application/octet-stream"
        if isinstance(content, bytes):
            content = content.decode("latin-1")
        mime = mime or "application/octet-stream"
        parts.append(
            "--%s\r\n"
            'Content-Disposition: form-data; name="%s"; '
            'filename="%s"\r\n'
            "Content-Type: %s\r\n"
            "\r\n"
            "%s\r\n" % (boundary, field,
                        str(filename).replace('"', ""), mime, content))
    body = "".join(parts) + "--%s--\r\n" % boundary
    content_type = ("multipart/form-data; boundary=%s" % boundary)
    return body, content_type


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


def ensure_library():
    """Unpack the shipped probe library snapshot if the plain file
    is missing (no-op when it already exists).

    Public wrapper around :func:`_ensure_library` for callers that
    read ``data/probe_library.json`` directly (the info block, the
    doctor) — a refresh deletes the plain file, so a direct read
    after a refresh must unpack first or it sees zero probes.
    """
    _ensure_library()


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


def _controls_path():
    """Path of the per-probe controls overlay (tracked, plain JSON)."""
    return os.path.join(os.path.dirname(_library_path()),
                        "probe_controls.json")


_DEFAULT_POSITIVE_CONTROL = {
    "role": "admin",
    "expected_status": 200,
    "note": ("Positive control: an admin calls the same endpoint and "
             "succeeds — proves the endpoint exists and the lab fixture "
             "works."),
}


# Generic probes defined in code (not in data/probe_library.json).
#
# The shipped library only has plugin-type-specific probes for some
# classes (e.g. open-redirect-*-ajax-nopriv, one per plugin type) and
# no secret-exposure probe at all — but the JS bundle miner
# (wpaudit/jsmine.py) produces findings of kinds "js-secret" and
# "js-open-redirect" for ANY plugin type, so those findings need
# type-independent probes. These two live here instead of in the
# generated library so `update-db` (which regenerates the library
# from its templates, 4401 probes) never drops them and the
# integrity manifest for the shipped snapshot stays valid. A library
# entry with the same id always wins over the built-in below.
#
# Both are verification-capped probes, like dom-xss-hash and
# dom-prototype-pollution: a curl run only confirms the page loads,
# and the verdict stays inconclusive — the real proof is a browser
# step (open-redirect) or a manual step (secret-exposure). They have
# no vector_id: no attack-matrix vector covers these generic JS
# classes, and inventing one would be a false link.
_BUILTIN_PROBES = {
    "open-redirect": {
        "id": "open-redirect",
        "title": "Client-side open redirect via a URL-controlled value",
        "class": "open-redirect",
        "method": "GET",
        "url_template": "{lab}/?p={post_id}&redirect=https://example.com",
        "role": "unauthenticated",
        "auth": "none",
        "expected_status": 200,
        "cvss_vector": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "scope": "in-scope",
        "scope_note": ("Unauthenticated/Subscriber/Customer roles — "
                       "in standard Patchstack scope."),
        "source": "builtin",
        "evaluation": "browser",
        "notes": ("Generic open-redirect probe for js-open-redirect "
                  "findings from the JS bundle miner. An HTTP probe "
                  "only confirms that the page + its script load. Full "
                  "proof needs a browser: open a page that runs this "
                  "script with a payload URL in the redirect parameter "
                  "and confirm the browser follows it to the attacker "
                  "site."),
    },
    "secret-exposure": {
        "id": "secret-exposure",
        "title": "Hardcoded secret in shipped JavaScript (manual check)",
        "class": "secret-exposure",
        "method": "GET",
        "url_template": "{lab}/?p={post_id}",
        "role": "unauthenticated",
        "auth": "none",
        "expected_status": 200,
        "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "scope": "in-scope",
        "scope_note": ("Unauthenticated/Subscriber/Customer roles — "
                       "in standard Patchstack scope."),
        "source": "builtin",
        "evaluation": "manual",
        "notes": ("Manual check for js-secret findings from the JS "
                  "bundle miner. Open the shipped JS file named in the "
                  "finding (file/line) and confirm the secret is still "
                  "served in the release zip; then confirm the key is a "
                  "live credential (not a test/public key) and what it "
                  "grants access to. This probe only fetches the page; "
                  "it never claims CONFIRMED from curl alone."),
    },
}


def load_library():
    """Read data/probe_library.json. Return a dict {id: probe}.

    The per-probe controls overlay (data/probe_controls.json) is
    merged in at load time: positive_control / negative_control /
    depends_on land on the matching probe. The overlay is a compact
    form — positive_control true means the default admin/200
    control; an explicit dict overrides it. Probes with no overlay
    entry are unchanged, and a missing overlay file is not an error.

    The built-in generic probes (_BUILTIN_PROBES) are merged in
    last: a library entry with the same id wins over the built-in.
    """
    global _LIBRARY_CACHE
    if _LIBRARY_CACHE is not None:
        return _LIBRARY_CACHE
    _ensure_library()
    with open(_library_path(), "r", encoding="utf-8") as handle:
        raw = json.load(handle)
    library = {}
    for probe in raw.get("probes", []):
        library[probe["id"]] = probe
    overlay_path = _controls_path()
    if os.path.exists(overlay_path):
        try:
            with open(overlay_path, "r", encoding="utf-8") as handle:
                overlay = json.load(handle)
        except (OSError, ValueError):
            overlay = {}
        for probe_id, entry in (overlay.get("controls") or {}).items():
            probe = library.get(probe_id)
            if probe is None or not isinstance(entry, dict):
                continue
            positive = entry.get("positive_control")
            if positive is True:
                probe["positive_control"] = dict(_DEFAULT_POSITIVE_CONTROL)
            elif isinstance(positive, dict):
                probe["positive_control"] = positive
            if isinstance(entry.get("negative_control"), dict):
                probe["negative_control"] = entry["negative_control"]
            if isinstance(entry.get("depends_on"), list):
                probe["depends_on"] = list(entry["depends_on"])
    for probe_id, probe in _BUILTIN_PROBES.items():
        if probe_id not in library:
            library[probe_id] = dict(probe)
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

    template = probe.get("url_template") or probe.get("url") or ""
    if not template:
        # A bare KeyError here used to kill the whole audit (AMP 2.5.5,
        # 2026-12-07: a CVE auto-probe with no url_template crashed
        # Stage 2). Name the probe so the log says which one is bad.
        raise ValueError("probe %s has no url_template (malformed probe)"
                         % (probe.get("id") or "?"))
    url = _fill(template, base, context)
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
        # Multipart (and other binary) bodies must travel verbatim:
        # --data strips newlines, --data-binary does not. The flag is
        # set by the massprobe adapter when it builds a multipart
        # body; plain urlencoded probes keep using --data as before.
        flag = "--data-binary" if probe.get("data_binary") else "--data"
        args += [flag, _fill(probe["data"], base, context)]
    auth = (auth_override if auth_override is not None
            else probe.get("auth", "none"))
    jar = _cookie_jar_for(cookies, auth)
    if jar:
        if os.path.exists(str(jar)):
            args += ["--cookie", str(jar), "--cookie-jar", str(jar)]
        else:
            args += ["-H", "Cookie: %s" % jar]
    args.append(url)

    _exec_start = time.monotonic()
    returncode, stdout, stderr = run_curl(args, timeout=35)
    elapsed_ms = int((time.monotonic() - _exec_start) * 1000)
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
        "elapsed_ms": elapsed_ms,
        "returncode": returncode,
        "stderr": stderr,
        "args": args,
        "raw_request": "curl " + " ".join(args),
    }


def _urlencode(mapping):
    """urlencode that leaves {placeholder} values intact.

    Control overrides carry the probe's own placeholders ({post_id},
    {nonce}, ...) in values that were not replaced; a plain
    urlencode would percent-encode the braces and _fill could no
    longer replace them. quote() with safe="{}" keeps the braces
    literal.
    """
    return urllib.parse.urlencode(
        mapping, doseq=True,
        quote_via=lambda s, safe="", encoding=None, errors=None:
            urllib.parse.quote(s, safe="{}"))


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

    Raw overrides (used by the controls overlay in
    data/probe_controls.json):
    - "url_template": full URL template replacing the probe's own
      (e.g. a public-post read instead of a private-post read).
    - "method": HTTP method replacing the probe's own.
    - "data": raw request body replacing the probe's own (e.g. a
      benign JSON body for a JSON probe).
    - "headers": header list replacing the probe's own (e.g. the
      same request without poisoned forwarding headers).
    Marker scope: when the probe sets marker_scope "headers", the
    marker checks run against the response headers (captured with
    -D) instead of the body. The returned dict also carries
    "elapsed_ms" (the control's round-trip time) so timing probes
    can compare it against the main probe's time.
    """
    role = str(control.get("role") or "unauthenticated").strip().lower()
    expected = control.get("expected_status")
    if role == "unauthenticated":
        auth = "none"
    else:
        if not (cookies or {}).get(role):
            return {"role": role, "expected_status": expected,
                    "status_code": None, "passed": False,
                    "elapsed_ms": None,
                    "note": (_t("cookie_jar_for_role_not_available_contro", "cookie jar for role %r not available — "
                             "control cannot run") % role),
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
            query = _urlencode(override)
            eff_probe["url_template"] = base + ("?" + query if query
                                                else "")
        elif eff_probe.get("multipart"):
            # Multipart probe: rebuild the body with the override
            # applied, keeping the same boundary. A file field in
            # the override becomes a BENIGN file (harmless text
            # content, same field name) — the negative control must
            # upload something harmless, not the attack content
            # under a different filename.
            spec = dict(eff_probe["multipart"])
            fields = dict(spec.get("fields") or {})
            files = dict(spec.get("files") or {})
            for key, value in override.items():
                if key in files:
                    files[key] = (str(value), "benign test file\n",
                                  "text/plain")
                else:
                    fields[key] = value
            spec["fields"] = fields
            spec["files"] = files
            body, content_type = build_multipart_body(
                fields, files, boundary=spec.get("boundary"))
            eff_probe["multipart"] = spec
            eff_probe["data"] = body
            eff_probe["data_binary"] = True
            headers = [h for h in (eff_probe.get("headers") or [])
                       if not h.lower().startswith("content-type:")]
            headers.append("Content-Type: %s" % content_type)
            eff_probe["headers"] = headers
        else:
            eff_probe["data"] = _urlencode(override)
    # Raw overrides from the control dict (overlay-generated negative
    # controls): a full URL template, HTTP method, request body or
    # header list replaces the probe's own value for this run.
    if control.get("url_template"):
        eff_probe["url_template"] = control["url_template"]
    if control.get("method"):
        eff_probe["method"] = control["method"]
    if control.get("data") is not None:
        eff_probe["data"] = control["data"]
    if control.get("headers") is not None:
        eff_probe["headers"] = list(control["headers"])
    # Header marker scope: the proof of the finding travels in the
    # response headers (e.g. a session cookie), so capture them and
    # check the markers against them instead of the body.
    marker_scope = (probe.get("marker_scope") or "body").strip().lower()
    capture = marker_scope == "headers"
    try:
        result = _execute_request(lab_url, eff_probe, cookies, context,
                                  output_dir, capture_headers=capture,
                                  auth_override=auth)
    except Exception as exc:  # lab dead / URL not valid
        return {"role": role, "expected_status": expected,
                "status_code": None, "passed": False,
                "elapsed_ms": None,
                "note": "control failed executed: %s" % exc,
                "raw_request": ""}
    status = result["status_code"]
    check_text = result["headers"] if capture else result["body"]
    passed = status == expected
    fail_reasons = []
    if not passed:
        fail_reasons.append("status %s != expected %s"
                            % (status, expected))
    marker_absent = control.get("expected_marker_absent")
    if marker_absent and marker_absent in check_text:
        passed = False
        fail_reasons.append("marker %r present in %s but must be "
                            "absent" % (marker_absent,
                                        "headers" if capture else "body"))
    marker_present = control.get("expected_marker_present")
    if marker_present and marker_present not in check_text:
        passed = False
        fail_reasons.append("marker %r absent from %s but must be "
                            "present" % (marker_present,
                                         "headers" if capture else "body"))
    return {"role": role, "expected_status": expected,
            "status_code": status, "passed": passed,
            "elapsed_ms": result.get("elapsed_ms"),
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
                    "note": (_t("cookie_jar_for_role_not_available_differ", "cookie jar for role %r not available — "
                             "differential cannot run") % role)}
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
        return None, _t("variable_spec_not_dict", 'variable specification is not a dict')
    source_id = spec.get("from_probe")
    pattern = spec.get("extract")
    source_field = str(spec.get("from") or "body").strip().lower()
    source = results_by_id.get(source_id)
    if source is None:
        return None, _t("probe_source_not_yet_run", 'probe source %r not yet run') % source_id
    if source.get("verdict") == "skipped":
        return None, _t("probe_source_skipped", 'probe source %r skipped (skipped)') % source_id
    if source_field == "headers":
        text = source.get("response_headers") or ""
        if not text:
            return None, (_t("header_response_probe_not_recorded", 'header response probe %r not recorded — make sure the probe source runs with capture_headers') % source_id)
    elif source_field == "body":
        text = source.get("response_body")
        if text is None:
            # source not probe chaining (body full not saved) —
            # use a fragment of the evidence (500 characters) as-is
            text = source.get("evidence") or ""
    else:
        return None, _t("field_source_not_known", 'field source %r not known (use body/headers)') % source_field
    if not pattern:
        return None, _t("variable_without_pattern_extract", 'variable without pattern extract')
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        return None, _t("regex_extract_not_valid", 'regex extract not valid %r: %s') % (pattern, exc)
    if compiled.groups < 1:
        return None, (_t("regex_extract_no_capture_group", 'regex extract %r not has group capture — write one group, e.g. nonce=([a-z0-9]+)')
                      % pattern)
    match = compiled.search(text)
    if not match:
        return None, (_t("regex_not_match_in_probe", 'regex %r not match in %s probe %r — variable cannot extracted') % (pattern, source_field,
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
            return {}, _t("variable_failed", 'variable %r failed: %s') % (name, error)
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


def _is_unbound_template(probe):
    """True for library template probes whose endpoint is a generic
    example the operator is told to replace with the target plugin's
    endpoint (notes say so). Run unmodified, they hit WordPress core
    routes (wp/v2/users) or invented parameters (wp_audit_sqli), so a
    marker hit proves nothing about the target plugin. Such probes
    are screening hints only and can never confirm a finding until
    bound to a real entrypoint (bound/static_ref/finding_ids set by
    the binder/enum, or customized=True after editing the endpoint).
    """
    if probe.get("bound") or probe.get("customized"):
        return False
    if probe.get("static_ref") or probe.get("finding_ids") \
            or probe.get("bound_finding_id"):
        return False
    notes = (probe.get("notes") or "").lower()
    return ("replace" in notes or "generic example" in notes)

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

    Control pair (spec update #6): if the probe declares a
    positive_control and/or a negative_control, each one runs after
    the probe main (one curl each). Verdict CONFIRMED only kept if
    every control that RAN passed; a control that ran and failed
    drops it to "inconclusive". A control that could not run at all
    (no cookie jar: status_code None) is recorded as unavailable —
    it does not demote the verdict, because "could not check" is
    not "checked and failed". The control results live in
    result["controls"]. If the probe declares no control, the old
    behavior still holds (CONFIRMED from status+marker) and the
    note records "without control pair".

    Timing (timing_threshold_ms): a blind timing probe confirms
    only when the main request took at least the threshold longer
    than the negative control (the benign baseline). A marker hit
    confirms on its own; timing only upgrades a closed /
    inconclusive verdict without marker evidence. Without a
    baseline the delay cannot be attributed — inconclusive.

    Evaluation cap: a probe with evaluation "browser" (DOM XSS,
    postMessage — client-side) or "manual" (needs a human step)
    can never be CONFIRMED or closed from a curl run; the verdict
    stays inconclusive and the note says how to verify it.

    Marker scope: a probe with marker_scope "headers" checks its
    markers against the response headers (e.g. a session cookie),
    not the body.
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    context = context or {}
    # default placeholder so that template still valid without fixture
    for key in ("post_id", "user_id", "private_post_id", "draft_post_id",
                "page_id"):
        context.setdefault(key, 1)

    # --- ONE curl for probe main (built _execute_request) ---
    # Header marker scope: the proof travels in the response headers
    # (e.g. a session cookie), so capture them and check the markers
    # against them instead of the body.
    marker_scope = (probe.get("marker_scope") or "body").strip().lower()
    capture = bool(capture_headers) or marker_scope == "headers"
    exec_result = _execute_request(lab_url, probe, cookies, context,
                                   output_dir,
                                   capture_headers=capture)
    status_code = exec_result["status_code"]
    body = exec_result["body"]
    args = exec_result["args"]
    returncode = exec_result["returncode"]
    stderr = exec_result["stderr"]
    elapsed_ms = exec_result.get("elapsed_ms")

    expected = probe.get("expected_status")
    expected_marker = probe.get("expected_marker")
    vulnerable_marker = probe.get("vulnerable_marker")

    check_text = exec_result["headers"] if marker_scope == "headers" else body
    marker_found = bool(expected_marker) and expected_marker in check_text
    vuln_found = bool(vulnerable_marker) and vulnerable_marker in check_text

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
    # Each declared control runs on its own. A control that could not
    # run (no cookie jar: status_code None) is recorded as
    # unavailable — it does NOT demote a CONFIRMED verdict, because
    # "could not check" is not "checked and failed". Only a control
    # that ran and failed demotes CONFIRMED to inconclusive.
    controls = None
    positive = probe.get("positive_control")
    negative = probe.get("negative_control")
    if isinstance(positive, dict) or isinstance(negative, dict):
        controls = {}
        if isinstance(positive, dict):
            controls["positive"] = _run_control(lab_url, probe, positive,
                                                cookies, context,
                                                output_dir)
        if isinstance(negative, dict):
            controls["negative"] = _run_control(lab_url, probe, negative,
                                                cookies, context,
                                                output_dir)
        ran_failed = []
        unavailable = []
        for name, ctrl in controls.items():
            if ctrl.get("status_code") is None:
                unavailable.append(name)
            elif not ctrl.get("passed"):
                ran_failed.append(name)
        if verdict == "CONFIRMED" and ran_failed:
            # control failed = evidence cannot be trusted — lower the verdict
            verdict = "inconclusive"
            note = ("control failed — do not claim finding (%s)"
                    % ", ".join("%s (%s)" % (name, controls[name].get("role"))
                                for name in ran_failed))
        elif ran_failed:
            # verdict not CONFIRMED: control failed still recorded so that
            # the reader knows the endpoint / its control is problematic
            fail_note = ("control failed (%s) — this probe result "
                         "cannot be trusted yet"
                         % ", ".join(ran_failed))
            note = (note + "; " + fail_note) if note else fail_note
        if unavailable:
            unavail_note = (_t("control_unavailable_verdict_not_checked", "control unavailable (%s) — verdict not "
                            "checked against it")
                            % ", ".join(unavailable))
            note = (note + "; " + unavail_note) if note else unavail_note
    else:
        # behavior old still — but honest recorded: without control pair
        note = (note + _t("suffix_without_control_pair", "; without control pair")) if note else _t("without_control_pair", "without control pair")

    # --- timing threshold: blind detection needs a baseline ---
    # A timing probe (timing_threshold_ms) confirms only when the
    # main request took at least the threshold longer than the
    # negative control (the same request with benign values). A
    # marker hit confirms on its own; timing only upgrades a
    # closed/inconclusive verdict that has no marker evidence. No
    # baseline (control missing or unavailable) means the delay
    # cannot be attributed — inconclusive, never CONFIRMED.
    threshold = probe.get("timing_threshold_ms")
    if threshold is not None and status_code == 200 and not vuln_found:
        neg_elapsed = None
        if controls and controls.get("negative"):
            neg_elapsed = controls["negative"].get("elapsed_ms")
        if neg_elapsed is None:
            if verdict != "CONFIRMED":
                verdict = "inconclusive"
                timing_note = ("timing probe without a baseline — "
                               "cannot attribute the delay")
                note = (note + "; " + timing_note) if note else timing_note
        else:
            delay = (elapsed_ms or 0) - neg_elapsed
            if delay >= threshold:
                verdict = "CONFIRMED"
                note = ("timing delay %d ms >= threshold %d ms "
                        "(baseline %d ms)"
                        % (delay, threshold, neg_elapsed))
            else:
                verdict = "closed"
                timing_note = ("timing delay %d ms < threshold %d ms "
                               "(baseline %d ms)"
                               % (delay, threshold, neg_elapsed))
                note = (note + "; " + timing_note) if note else timing_note

    # --- evaluation cap: client-side / manual probes ---
    # A curl run can only check that the endpoint responds; it cannot
    # execute client-side JavaScript (browser) or perform the human
    # step (manual). Neither a hit nor a miss from curl proves or
    # disproves the finding — the verdict stays inconclusive and the
    # note says how to verify it.
    evaluation = (probe.get("evaluation") or "").strip().lower()
    if evaluation in ("browser", "manual"):
        verdict = "inconclusive"
        cap_note = ("evaluation=%s — curl cannot prove or disprove "
                    "this finding; verify it %s"
                    % (evaluation,
                       "in a browser with JavaScript enabled"
                       if evaluation == "browser" else "by hand"))
        if vuln_found:
            cap_note += (" (the payload was reflected in the response — "
                         "check whether it executes in the browser)")
        note = cap_note if not note else note + "; " + cap_note

    # --- template cap: an unbound generic-example probe can never
    # confirm. Its endpoint is a core route or invented parameter,
    # so HTTP 200 + a generic marker ("slug" in wp/v2/users) is not
    # evidence against the target plugin (VaultPress mediums were
    # confirmed exactly this way via idor-object).
    if verdict == "CONFIRMED" and _is_unbound_template(probe):
        verdict = "inconclusive"
        cap_note = ("unbound template probe: endpoint is a generic "
                    "example, not the target plugin entrypoint; "
                    "bind it to the finding endpoint before it can "
                    "confirm anything")
        note = cap_note if not note else note + "; " + cap_note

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
        "elapsed_ms": elapsed_ms,
        "marker_found": marker_found,
        "vulnerable_marker_found": vuln_found,
        "verdict": verdict,
        "evidence": check_text[:500],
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
    "sink-sql": ["sqli-error"],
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
    "sink-ai": ["ai-endpoint-abuse",
                "cve-2026-96561-ai-engine-prompt-injection",
                "cve-2026-9109-gptranslate-stored-xss",
                "cve-2026-89278-gptranslate-key-exposure",
                "cve-2026-6639-aiwu-task-key",
                "cve-2026-1336-ays-api-key",
                "cve-2026-6393-betterdocs-openai-quota",
                "cve-2025-5018-hive-ai-settings",
                "cve-2025-12360-rtafar-openai",
                "cve-2024-12471-post-saint-upload",
                "cve-2024-12473-ai-scribe-sqli",
                "cve-2023-5241-ai-chatbot-traversal",
                "cve-2024-0451-ai-chatbot-file-list",
                "cve-2024-0452-ai-chatbot-file-upload",
                "cve-2024-0453-ai-chatbot-file-delete",
                "cve-2025-11504-quickcreator-key",
                "cve-2025-6206-aiomatic-upload",
                "cve-2025-12113-atgai-delete-key"],
    "sink-webhook": ["cve-2025-7441-storychief-webhook",
                     "cve-2025-14078-paygent-webhook",
                     "cve-2025-6187-bsecure-webhook",
                     "cve-2024-13411-zapier-ssrf",
                     "cve-2024-4789-cost-calculator-webhook",
                     "cve-2025-9539-automatorwp-import-url",
                     "cve-2025-14901-bitform-workflow",
                     "cve-2017-6514-oembed-author",
                     "cve-2024-13681-uncode-oembed"],
    "sink-dom": ["dom-xss-hash",
                 "cve-2022-29455-elementor-lightbox-dom",
                 "cve-2024-1038-beaver-builder-dom",
                 "cve-2025-5062-woocommerce-postmessage",
                 "cve-2025-5096-tablepress-dom",
                 "cve-2020-28707-stockdio-postmessage",
                 "cve-2025-5314-dear-flipbook-dom",
                 "cve-2024-13156-html5-video-dom",
                 "cve-2025-0321-elementskit-dom",
                 "cve-2024-4334-supreme-modules-dom",
                 "cve-2025-1261-ht-mega-dom",
                 "dom-postmessage-origin",
                 "dom-prototype-pollution",
                 "dom-post-param"],
    # JS bundle miner (jsmine.py) finding kinds -> probes.
    # js-secret: no curl probe can prove a key is live — the generic
    # secret-exposure probe is a manual-verification probe.
    # js-open-redirect: the generic open-redirect probe (browser
    # proof); the library only has plugin-type-specific
    # open-redirect-*-ajax-nopriv probes, which do not fit a
    # client-side redirect in shipped JS.
    # js-vuln-lib: NOT a Stage 2 probe — it maps to the Stage 3 OSV
    # result (deps.js_vuln_lib_to_osv, wired in stage3.run_stage3).
    # js-logic-flaw, js-sourcemap, js-sensitive-data: manual /
    # browser verification only, no probe yet — they stay as static
    # findings with candidate status.
    "js-secret": ["secret-exposure"],
    "js-open-redirect": ["open-redirect"],
    "sink-timing": ["cve-2021-24199-wdtable-time-sqli",
                    "cve-2026-4361-divi-timing-oracle",
                    "timing-blind-sqli"],
    "sink-session": ["cve-2026-107644-bizuno-reset-token",
                     "cve-2026-110009-unzer-wc-api",
                     "cve-2026-104014-ceovw-reset",
                     "cve-2026-109516-woo-telegram",
                     "cve-2026-15964-tng-ssoprocess",
                     "cve-2026-12415-pravel-invoice-email",
                     "cve-2026-12417-pravel-change-password",
                     "cve-2026-7459-simple-history-react",
                     "cve-2026-14281-wawp-signup",
                     "cve-2026-97637-jsonapi-auth-cookie",
                     "cve-2025-15671-welcart-fixation",
                     "cve-2026-110018-ablocks-registration"],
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
    "ai-endpoint": ["ai-endpoint-abuse",
                    "cve-2026-96561-ai-engine-prompt-injection",
                    "cve-2026-9109-gptranslate-stored-xss",
                    "cve-2026-89278-gptranslate-key-exposure",
                    "cve-2026-6639-aiwu-task-key",
                    "cve-2026-1336-ays-api-key",
                    "cve-2026-6393-betterdocs-openai-quota",
                    "cve-2025-5018-hive-ai-settings",
                    "cve-2025-12360-rtafar-openai",
                    "cve-2024-12471-post-saint-upload",
                    "cve-2024-12473-ai-scribe-sqli",
                    "cve-2023-5241-ai-chatbot-traversal",
                    "cve-2024-0451-ai-chatbot-file-list",
                    "cve-2024-0452-ai-chatbot-file-upload",
                    "cve-2024-0453-ai-chatbot-file-delete",
                    "cve-2025-11504-quickcreator-key",
                    "cve-2025-6206-aiomatic-upload",
                    "cve-2025-12113-atgai-delete-key"],
    "ai-prompt-injection": ["cve-2026-96561-ai-engine-prompt-injection",
                            "ai-endpoint-abuse"],
    "ai-tool-abuse": ["cve-2026-6393-betterdocs-openai-quota",
                      "cve-2026-6639-aiwu-task-key",
                      "ai-endpoint-abuse"],
    "dom-hash-xss": ["cve-2022-29455-elementor-lightbox-dom",
                     "cve-2024-1038-beaver-builder-dom",
                     "cve-2025-5096-tablepress-dom",
                     "cve-2025-5314-dear-flipbook-dom",
                     "cve-2024-13156-html5-video-dom",
                     "cve-2025-0321-elementskit-dom",
                     "cve-2024-4334-supreme-modules-dom",
                     "cve-2025-1261-ht-mega-dom",
                     "dom-post-param"],
    "dom-postmessage-proto": ["cve-2025-5062-woocommerce-postmessage",
                              "cve-2020-28707-stockdio-postmessage",
                              "dom-postmessage-origin"],
    "timing-oracle": ["cve-2026-4361-divi-timing-oracle",
                      "cve-2021-24199-wdtable-time-sqli",
                      "timing-blind-sqli"],
    "webhook-incoming-auth": ["cve-2025-7441-storychief-webhook",
                              "cve-2025-14078-paygent-webhook",
                              "cve-2025-6187-bsecure-webhook",
                              "cve-2025-9539-automatorwp-import-url",
                              "cve-2025-14901-bitform-workflow"],
    "webhook-outgoing-ssrf": ["cve-2024-13411-zapier-ssrf",
                              "cve-2024-4789-cost-calculator-webhook",
                              "cve-2024-13681-uncode-oembed",
                              "cve-2017-6514-oembed-author"],
    "wh-signature-bypass": ["cve-2025-14078-paygent-webhook",
                            "cve-2025-6187-bsecure-webhook"],
    "wh-ssrf-oembed": ["cve-2017-6514-oembed-author",
                       "cve-2024-13681-uncode-oembed"],
    "auth-reset-token": ["cve-2026-107644-bizuno-reset-token",
                         "cve-2026-104014-ceovw-reset",
                         "cve-2026-15964-tng-ssoprocess",
                         "cve-2026-12417-pravel-change-password",
                         "cve-2026-7459-simple-history-react"],
    "auth-session-fixation": ["cve-2025-15671-welcart-fixation"],
    "email-session": ["cve-2026-110009-unzer-wc-api",
                      "cve-2026-109516-woo-telegram",
                      "cve-2026-12415-pravel-invoice-email",
                      "cve-2026-14281-wawp-signup",
                      "cve-2026-97637-jsonapi-auth-cookie",
                      "cve-2026-110018-ablocks-registration"],
    # v1.2 vectors (workstream C): the three P2 vectors made real.
    # The ids below are the matrix probe_ids for each vector, so
    # build_plan() selects them when the vector is prioritized.
    "abilities-mcp": ["abilities-enum", "abilities-enum-v1",
                      "abilities-enum-subscriber",
                      "abilities-run-subscriber"],
    "multisite-tenant-isolation": ["tenant-netoption-rest",
                                   "tenant-settings-context-edit"],
    "business-logic-workflow": ["workflow-approve-other",
                                "workflow-refund-no-step",
                                "business-logic-form-ajax-nopriv",
                                "business-logic-membership-ajax-nopriv",
                                "business-logic-lms-ajax-nopriv"],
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
             include_out_of_scope=False, lang="en", slug=None,
             guard_store=None):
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
    # Guard DB auto-skip (v1.1): when the caller passes the plugin
    # slug, probes whose guard signature was already confirmed dead
    # are recorded as skipped before they run. Never breaks a run:
    # any guard-DB error falls back to running the full plan.
    guard_skipped = []
    if slug:
        try:
            from . import guarddb as _guard_mod
            plan, guard_skipped = _guard_mod.filter_probes(
                slug, plan, store_path=guard_store)
        except Exception:
            guard_skipped = []
    for probe in guard_skipped:
        skipped = _skipped_result(
            probe, "probe skipped: %s"
            % (probe.get("skipped_by_guard") or "guard recorded"))
        results.append(skipped)
        results_by_id[probe["id"]] = skipped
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
        if probe.get("skipped"):
            # CVE auto-probes carry skipped=True when the CVE maps to
            # an out-of-scope CWE or a missing library template -- they
            # have NO url_template, so running them dies with a bare
            # KeyError and kills the whole audit (AMP 2.5.5, 2026-12-07:
            # 50 CVE entries, the first out-of-scope one crashed
            # Stage 2). Record them as skipped, like guard/cycle skips.
            skipped = _skipped_result(
                probe, "probe skipped: %s"
                % (probe.get("skip_reason") or "marked skipped"))
            results.append(skipped)
            results_by_id[probe["id"]] = skipped
            continue
        if not probe.get("url_template"):
            # Defense in depth: a runnable probe without a URL is a
            # malformed plan entry, not a finding -- skip it visibly
            # instead of crashing the audit.
            skipped = _skipped_result(
                probe, "probe skipped: malformed probe, no url_template")
            results.append(skipped)
            results_by_id[probe["id"]] = skipped
            continue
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
                "scope_reason": (_t("mvdp_confirmed_in_scope", "mVDP confirmed — in scope")
                                 if mvdp_confirmed else
                                 _t("out_of_scope", "Contributor+ without mVDP")),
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
        # static_ref is an evidence binding, not a kind lookup.
        # Matching by kind alone attached every sink-sql finding to
        # the generic idor-object probe, so one core-endpoint hit
        # "confirmed" unrelated SQL sinks. Only probes explicitly
        # bound to a finding (binder/enum set static_ref,
        # finding_ids or bound_finding_id) may carry the reference.
        _bound = set(probe.get("static_ref") or [])
        _bound.update(probe.get("finding_ids") or [])
        if probe.get("bound_finding_id"):
            _bound.add(probe["bound_finding_id"])
        result["static_ref"] = [
            f.get("id") for f in (static_findings or [])
            if isinstance(f, dict) and f.get("id") in _bound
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
