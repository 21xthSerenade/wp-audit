"""wp-audit static engine — static audit of WordPress plugins/themes.

This module's job: download the plugin zip, map entry points, sweep sinks,
cross both into candidate findings, then write static.json.

All regex patterns live in data/patterns.json (not hardcoded here).
Python 3.8+ stdlib only. Comments in English so the user can
learn from the code.

Honest about limits: this is STATIC ANALYSIS. Findings here have
"candidate" status — not proof. Proof only comes from dynamic probes in the lab.
"""

import hashlib
import json
import os
import re
import shutil
import tempfile
import urllib.request
import zipfile

try:
    # utils.py belongs to the fetch/cli subagent; when missing, fall back to urllib.
    # Note: utils.http_get returns a TEXT body so it does not fit
    # downloading a binary zip — zip downloads still use urllib here.
    from .utils import sha256_file as _utils_sha256
except Exception:  # pragma: no cover - utils may not exist yet
    _utils_sha256 = None

try:
    # Explicit vulnerability class for each finding kind (workstream F).
    from .verdict import bug_type_for as _bug_type_for
except Exception:  # pragma: no cover - verdict may not exist yet
    try:
        from verdict import bug_type_for as _bug_type_for
    except Exception:
        _bug_type_for = None


def _finding_bug_type(kind, title=None):
    """bug_type for a finding kind/title, or None when not derivable."""
    if _bug_type_for is None:
        return None
    try:
        return _bug_type_for(kind, title)
    except Exception:
        return None


# Directories treated as vendored (third-party code, not first-party).
# Still counted and still audited, but flagged so reports can
# distinguish "the plugin's own code" vs "bundled libraries".
VENDORED_DIRS = {"vendor", "node_modules", "lib", "third-party", "third_party"}

# How many lines of a function body are read when checking gates (nonce/capability).
# Gates are almost always at the start of a handler; this limit keeps audits fast
# on big plugins (e.g. Yoast 200k+ lines).
MAX_BODY_LINES = 80

# Block of lines after register_rest_route read to find the
# permission_callback (routes are often written multi-line).
REST_BLOCK_LINES = 20

_PATTERNS = None


def _patterns_path():
    """Location of data/patterns.json relative to this file."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(here), "data", "patterns.json")


def load_patterns():
    """Load and compile patterns from data/patterns.json (cached in memory)."""
    global _PATTERNS
    if _PATTERNS is not None:
        return _PATTERNS
    path = _patterns_path()
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    compiled = {"entry_points": [], "sinks": [], "gates": []}
    for section in ("entry_points", "sinks", "gates"):
        for item in raw.get(section, []):
            entry = dict(item)
            entry["_re"] = re.compile(item["regex"])
            compiled[section].append(entry)
    _PATTERNS = compiled
    return _PATTERNS


def sha256_file(path):
    """Compute a file's SHA-256 (use utils when available)."""
    if _utils_sha256 is not None:
        return _utils_sha256(path)
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_vendored(rel_path):
    """True when a relative path passes through a vendored directory."""
    parts = rel_path.replace(os.sep, "/").split("/")
    return any(part in VENDORED_DIRS for part in parts)


def _read_lines(path):
    """Read a text file, tolerant of broken encodings."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read().splitlines()


def _clean_callback(raw):
    """Clean a raw callback expression into a function/method name.

    Example: "'my_handler'" -> "my_handler",
    "$this->my_method" -> "my_method",
    "My_Class::my_method" -> "My_Class::my_method".
    """
    raw = (raw or "").strip().strip(",").strip()
    raw = raw.strip("'\"")
    if "->" in raw:
        raw = raw.split("->", 1)[1].strip()
    return raw.strip("'\" ")


def _extract_callback(match, pattern):
    """Take the callback name from a match per the pattern-group config."""
    if pattern.get("callback_value"):
        return pattern["callback_value"]
    groups = pattern.get("callback_groups")
    if groups:
        parts = [match.group(g) for g in groups if match.group(g)]
        return "::".join(parts)
    group = pattern.get("callback_group")
    if group is not None and match.group(group):
        return _clean_callback(match.group(group))
    return None


def _extract_name(match, pattern):
    """Take the entry point name (action/route/slug) from a match.

    Each part is cleaned of spaces and quotes, because route arguments
    can be string literals ('/path') or constants
    (self::REST_NAMESPACE).
    """
    groups = pattern.get("name_groups")
    if groups:
        parts = []
        for g in groups:
            raw = match.group(g)
            if raw:
                parts.append(raw.strip().strip("'\""))
        return "".join(parts)
    group = pattern.get("name_group", 1)
    return match.group(group)


def _extract_capability(match, pattern):
    """Take the capability from a match when the pattern provides one."""
    group = pattern.get("capability_group")
    if group is not None:
        return match.group(group)
    return None


def _find_functions(php_files):
    """Index all function/method definitions: name -> (file, start_line).

    Used to find callback bodies. Method names are recorded without
    the class name (searching "function method(") because a Class::method
    array callback can still be mapped to its definition.
    """
    func_re = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    index = {}
    for path in php_files:
        try:
            lines = _read_lines(path)
        except OSError:
            continue
        for i, line in enumerate(lines):
            match = func_re.search(line)
            if match:
                # Keep only the first definition; duplicate function names in PHP
                # are a fatal error, so the first definition is enough.
                index.setdefault(match.group(1), (path, i))
    return index


def _extract_body(lines, start_idx, max_lines=MAX_BODY_LINES):
    """Take a function body from its definition line until balanced closing braces.

    Counts { and } roughly (no full PHP parser — strings containing
    braces can throw the count off, but for finding gates at the
    start of a handler this is enough). Stop at max_lines when the
    braces never balance.
    """
    body = []
    depth = 0
    started = False
    for line in lines[start_idx:start_idx + max_lines]:
        body.append(line)
        depth += line.count("{") - line.count("}")
        if "{" in line:
            started = True
        if started and depth <= 0:
            break
    return "\n".join(body)


def _analyze_gates(body_text, patterns):
    """Check the security gates inside a handler body.

    Returns: whether there is a nonce (which function), a capability check
    (which capability), a permission_callback (whether __return_true).
    """
    gates = {
        "has_nonce": False,
        "nonce_funcs": [],
        "has_cap_check": False,
        "capabilities": [],
        "has_permission_callback": False,
        "permission_callback_true": False,
    }
    for gate in patterns["gates"]:
        match = gate["_re"].search(body_text)
        if not match:
            continue
        name = gate["name"]
        if name in ("check_ajax_referer", "wp_verify_nonce",
                    "check_admin_referer"):
            gates["has_nonce"] = True
            gates["nonce_funcs"].append(name)
        elif name == "current_user_can":
            gates["has_cap_check"] = True
            cap = match.group(1) if match.lastindex else None
            if cap and cap not in gates["capabilities"]:
                gates["capabilities"].append(cap)
        elif name == "permission_callback":
            gates["has_permission_callback"] = True
        elif name == "permission_callback_true":
            gates["permission_callback_true"] = True
    return gates


def _lowest_role(entry_kind):
    """The lowest role that can reach this kind of entry point."""
    if entry_kind in ("ajax-nopriv", "admin-post-nopriv", "rest"):
        return "unauthenticated"
    if entry_kind in ("ajax-auth", "admin-post", "admin-action", "init"):
        return "subscriber"
    # shortcode/menu/cron/activation: not a direct auth surface.
    return "subscriber"


def _snippet(lines, line_idx, context=2):
    """Code quote of max 5 lines: the finding line + 2 lines of context."""
    start = max(0, line_idx - context)
    end = min(len(lines), line_idx + context + 1)
    return "\n".join(lines[start:end])


def extract_zip(zip_path, root_dir):
    """Extract a zip into root_dir, return the root dir.

    Zip-slip guard: members that would escape root_dir (absolute
    paths or ones containing ..) are skipped, never extracted. When
    all files share one top-level directory (usually the slug name),
    that first component is stripped so root = the plugin/theme root.
    """
    root_dir = os.path.abspath(root_dir)
    os.makedirs(root_dir, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        members = [m for m in zf.infolist() if not m.is_dir()]
        # When all files share one top-level directory (usually the slug
        # name), strip that first component so root = dest/<slug>/.
        first_parts = set()
        for m in members:
            parts = m.filename.replace("\\", "/").split("/")
            if len(parts) > 1:
                first_parts.add(parts[0])
        strip_top = len(first_parts) == 1
        top = next(iter(first_parts)) if strip_top else None
        for member in members:
            rel = member.filename.replace("\\", "/")
            if strip_top and rel.startswith(top + "/"):
                rel = rel[len(top) + 1:]
            if not rel:
                continue
            target = os.path.realpath(os.path.join(root_dir, rel))
            if os.path.commonpath([target, os.path.realpath(root_dir)]) != \
                    os.path.realpath(root_dir):
                # Zip slip: skip dangerous members, do not extract them.
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(member, "r") as src, open(target, "wb") as out:
                out.write(src.read())
    return root_dir


def download_and_extract(slug, url, dest=None, sha256_expected=None):
    """Download a plugin zip and extract it to dest/<slug>/, return the root dir.

    Flexible signature to fit two callers:
    - download_and_extract(slug, url, dest)
    - download_and_extract(slug, url, sha256_expected, dest)  (ARCHITECTURE.md)
    When the 3rd argument looks like a SHA-256 hash (64 hex) and the 4th
    looks like a path, the two are swapped automatically.

    Honest note about hashes: the wordpress.org API does NOT provide an
    official hash for plugin zips. So the hash recorded in the result is the
    hash of the downloaded file — verification means: the hash is recorded in
    static.json and can be compared when re-downloading the same version.
    When sha256_expected is given and does not match, the download is
    refused (ValueError) because the file may have changed/been corrupted in transit.
    """
    # Handle ARCHITECTURE.md-style calls (hash first, dest second).
    if isinstance(dest, str) and re.fullmatch(r"[0-9a-fA-F]{64}", dest or ""):
        dest, sha256_expected = sha256_expected, dest
    if dest is None:
        dest = os.path.join(tempfile.gettempdir(), "wp-audit-downloads")
    os.makedirs(dest, exist_ok=True)

    zip_path = os.path.join(dest, slug + ".zip")
    # Disk-space guard (spec #8): check free space before downloading.
    # < 50 MB -> stop (OSError); 50-200 MB -> continue with a warning
    # on stdout (cannot log to progress.log from here).
    from .utils import download_binary, check_disk_space
    _ok, _free, _key = check_disk_space(dest)
    if not _ok:
        raise OSError(
            "only %d MB disk space left in %s (below 50 MB) — download "
            "cancelled. Run `wp-audit clean` first." % (_free, dest))
    if _key == "disk_low_warn":
        print("WARNING: only %d MB disk space left in %s (below "
              "200 MB) — continuing, but run `wp-audit clean` when "
              "you can." % (_free, dest))
    # Download the binary with retry + resume (utils.download_binary) — a
    # single download is unstable through the egress proxy (IncompleteRead).
    # When the zip file already exists complete from a previous download, reuse
    # it (the hash is recorded below); delete it first when its size is 0.
    if os.path.exists(zip_path) and os.path.getsize(zip_path) == 0:
        os.unlink(zip_path)
    download_binary(url, zip_path)
    actual_sha256 = sha256_file(zip_path)
    if sha256_expected and sha256_expected.lower() != actual_sha256.lower():
        raise ValueError(
            "SHA-256 of zip %s does not match: expected %s, got %s"
            % (slug, sha256_expected, actual_sha256)
        )
    # Second guard before extracting: extraction needs ~2x the zip size.
    _zip_mb = os.path.getsize(zip_path) // (1024 * 1024)
    _ok, _free, _key = check_disk_space(dest, min_free_mb=_zip_mb * 2 + 50,
                                        hard_min_mb=50)
    if not _ok:
        raise OSError(
            "only %d MB disk space left in %s — extracting %s (%d MB) "
            "cancelled. Run `wp-audit clean` first."
            % (_free, dest, slug, _zip_mb))

    # Extract with a zip-slip guard (see extract_zip): refuse zip
    # members that escape the target directory.
    root_dir = os.path.join(dest, slug)
    return extract_zip(zip_path, root_dir)


def analyze(root_dir):
    """Static analysis of an already-extracted plugin directory.

    Return a dict with counts, entry_points, sinks, findings,
    and the biggest files list. Findings have "candidate" status — not proof yet.
    """
    patterns = load_patterns()
    root_dir = os.path.abspath(root_dir)
    from .enum import _parse_methods as _rest_methods
    from .restns import (
        build_namespace_table_from_texts as _build_ns_table,
        resolve_rest_namespace as _resolve_ns,
    )

    # --- Collect all PHP files + count lines -------------------------
    php_files = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        # Do not enter hidden directories (.git, .svn).
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            if name.lower().endswith(".php"):
                php_files.append(os.path.join(dirpath, name))
    php_files.sort()

    files_lines = {}  # path -> list of lines (reused below)
    total_files = len(php_files)
    total_lines = 0
    fp_files = 0
    fp_lines = 0
    vendored_files = 0
    vendored_lines = 0
    file_sizes = []  # (lines, relative_path)
    for path in php_files:
        try:
            lines = _read_lines(path)
        except OSError:
            continue
        files_lines[path] = lines
        rel = os.path.relpath(path, root_dir)
        n = len(lines)
        total_lines += n
        file_sizes.append((n, rel))
        if _is_vendored(rel):
            vendored_files += 1
            vendored_lines += n
        else:
            fp_files += 1
            fp_lines += n
    file_sizes.sort(reverse=True)
    largest_files = [
        {"file": rel, "lines": n} for n, rel in file_sizes[:10]
    ]

    func_index = _find_functions(php_files)

    # REST namespaces written as variables/constants (e.g.
    # $api_namespace in Redirection) resolve through this
    # tree-wide symbol table (define() / $var = ... / const).
    namespace_table = _build_ns_table(
        {path: "\n".join(lines)
         for path, lines in files_lines.items()})

    # --- Petakan entry point + sapu sink, file per file ------------------
    entry_points = []
    sinks = []
    seen_entries = set()
    # Hook -> callback map from all add_action calls (to resolve cron
    # and callbacks registered separately from their scheduling).
    hook_callbacks = {}
    add_action_re = re.compile(
        r"add_action\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]?([A-Za-z0-9_\\\\:]+)['\"]?"
    )

    for path in php_files:
        lines = files_lines.get(path)
        if lines is None:
            continue
        rel = os.path.relpath(path, root_dir)
        for i, line in enumerate(lines):
            # Skip full comment lines (//, *, #): patterns inside comments
            # are not code — e.g. "// echo $_GET" must not become a sink.
            stripped = line.strip()
            if stripped.startswith(("//", "*", "#")):
                continue
            hook_m = add_action_re.search(line)
            if hook_m:
                hook_callbacks.setdefault(hook_m.group(1),
                                          _clean_callback(hook_m.group(2)))
            for pat in patterns["entry_points"]:
                # REST is handled separately below (file level) because
                # its calls are often multi-line.
                if pat["kind"] == "rest":
                    continue
                match = pat["_re"].search(line)
                if not match:
                    continue
                kind = pat["kind"]
                name = _extract_name(match, pat)
                callback = _extract_callback(match, pat)
                capability = _extract_capability(match, pat)
                key = (kind, name, rel, i)
                if key in seen_entries:
                    continue
                seen_entries.add(key)
                entry = {
                    "type": kind,
                    "name": name,
                    "callback": callback,
                    "file": rel,
                    "line": i + 1,
                    "snippet": line.strip(),
                    "capability": capability,
                    "role": _lowest_role(kind),
                }
                entry_points.append(entry)
            for pat in patterns["sinks"]:
                match = pat["_re"].search(line)
                if not match:
                    continue
                sinks.append({
                    "kind": pat["kind"],
                    "pattern": pat["name"],
                    "file": rel,
                    "line": i + 1,
                    "snippet": _snippet(lines, i),
                    "severity_hint": pat.get("severity_hint", "medium"),
                    "note": pat.get("note", ""),
                })

        # register_rest_route is often written multi-line (namespace on
        # line 1, route on line 2, argument array on following lines) —
        # so search at file-content level, not per line.
        rest_pat = next(
            (p for p in patterns["entry_points"] if p["kind"] == "rest"),
            None)
        if rest_pat is not None:
            content = "\n".join(lines)
            rest_matches = list(rest_pat["_re"].finditer(content))
            for match_no, match in enumerate(rest_matches):
                line_idx = content[:match.start()].count("\n")
                name = _extract_name(match, rest_pat)
                # Resolve a variable/constant namespace (e.g.
                # $api_namespace -> redirection/v1) from the tree-wide
                # table; literals pass through unchanged.
                name_groups = rest_pat.get("name_groups") or [1, 2]
                if len(name_groups) >= 2:
                    ns_raw = match.group(name_groups[0])
                    route_raw = match.group(name_groups[1])
                    name = (_resolve_ns(ns_raw, namespace_table)
                            + route_raw.strip().strip("'\""))
                key = ("rest", name, rel, line_idx)
                if key in seen_entries:
                    continue
                seen_entries.add(key)
                # The 20-line window must NOT swallow the NEXT
                # register_rest_route: routes in real plugins sit
                # ~20 lines apart, so the old window regularly leaked
                # the neighbour's methods (and callback) into this
                # entry -- a GET-only route then looked POST-capable
                # and the factory/binder tried doomed POSTs at it.
                block_end = line_idx + REST_BLOCK_LINES
                if match_no + 1 < len(rest_matches):
                    next_line = content[:rest_matches[match_no + 1].start()].count("\n")
                    block_end = min(block_end, next_line)
                block = "\n".join(lines[line_idx:block_end])
                entry = {
                    "type": "rest",
                    "name": name,
                    "callback": None,
                    "file": rel,
                    "line": line_idx + 1,
                    "snippet": lines[line_idx].strip(),
                    "capability": None,
                    "role": _lowest_role("rest"),
                    "methods": _rest_methods(block),
                    "permission_callback": bool(
                        re.search(r"['\"]permission_callback['\"]\s*=>",
                                  block)),
                    "permission_callback_true": bool(
                        re.search(
                            r"['\"]permission_callback['\"]\s*=>\s*['\"]?"
                            r"__return_true['\"]?", block)),
                }
                # A callback can be a string ('fn'), an array
                # (array('Class', 'method')) or a short array
                # ([ $this, 'method' ]) — try all three.
                cb_m = re.search(
                    r"['\"]callback['\"]\s*=>\s*(?:(?:array\s*\(|\[)"
                    r"\s*[^,]*,\s*)?['\"]?"
                    r"([A-Za-z0-9_\\\\:]+)['\"]?",
                    block)
                if cb_m:
                    entry["callback"] = _clean_callback(cb_m.group(1))
                entry_points.append(entry)

    # --- JS bundle mining (wpaudit/jsmine.py) ---------------------------
    # Mines every .js asset (incl. minified bundles), inline <script>
    # blocks in PHP templates, and .map source maps. Discovered
    # endpoints join entry_points below in the SAME format the probe
    # plan and fuzz plan already read (type/name/file/line/role/gates/
    # body_found); JS findings join findings below. Mining never
    # breaks the static audit: on any error the js_discovered section
    # records the error and the audit continues without it.
    js_result = {"files_mined": 0, "endpoints": [], "error": "not run"}
    js_findings = []
    try:
        from . import jsmine as _jsmine_mod
        js_result = _jsmine_mod.mine_js(root_dir)
        entry_points.extend(
            _jsmine_mod.js_endpoints_to_entry_points(js_result,
                                                     entry_points))
        js_findings = _jsmine_mod.js_findings(js_result)
    except Exception as exc:  # noqa: BLE001 - mining is best-effort
        js_result = {"files_mined": 0, "endpoints": [],
                     "error": "JS mining failed: %s" % exc}
        js_findings = []

    # --- Resolve callbacks + check the gate of each entry point ----------------
    for entry in entry_points:
        callback = entry.get("callback")
        if not callback and entry["type"] == "cron":
            # Cron: callback = the handler add_action-ed to that hook.
            callback = hook_callbacks.get(entry["name"])
            entry["callback"] = callback
        gates = {
            "has_nonce": False, "nonce_funcs": [], "has_cap_check": False,
            "capabilities": [], "has_permission_callback": False,
            "permission_callback_true": False,
        }
        body_found = False
        if callback == "{closure}":
            # Inline closure: read the lines after add_action.
            path = os.path.join(root_dir, entry["file"])
            lines = files_lines.get(path, [])
            start = entry["line"] - 1
            body = _extract_body(lines, start)
            gates = _analyze_gates(body, patterns)
            body_found = True
        elif callback:
            short = callback.split("::")[-1].split("\\")[-1]
            found = func_index.get(short) or func_index.get(callback)
            if found:
                fpath, fstart = found
                flines = files_lines.get(fpath)
                if flines is not None:
                    gates = _analyze_gates(
                        _extract_body(flines, fstart), patterns)
                    body_found = True
        entry["gates"] = gates
        entry["body_found"] = body_found
        if gates["capabilities"]:
            entry["capability"] = gates["capabilities"][0]
        if entry["type"] == "rest":
            # The permission_callback from the route block is more accurate than
            # from the callback body (the callback holds no permission check).
            gates["has_permission_callback"] = entry.get(
                "permission_callback", False)
            gates["permission_callback_true"] = entry.get(
                "permission_callback_true", False)

    # --- Cross entry points x gates -> candidate findings -----------------
    findings = []

    def _new_finding(kind, title, entry, hypothesis, guard, missing):
        nonce = "n/a"
        if kind == "missing-nonce":
            nonce = "none"
        elif entry["gates"]["has_nonce"]:
            nonce = "obtainable"
        elif kind == "missing-cap-check":
            nonce = "none"
        return {
            "id": "",  # filled in after all findings are collected
            "kind": kind,
            "bug_type": _finding_bug_type(kind, title),
            "title": title,
            "file": entry["file"],
            "line": entry["line"],
            "snippet": entry.get("snippet", ""),
            "role": entry["role"],
            "nonce": nonce,
            "hypothesis": hypothesis,
            "guard": guard,
            "missing_condition": missing,
            "status": "candidate",
        }

    for entry in entry_points:
        kind = entry["type"]
        gates = entry["gates"]
        name = entry["name"]
        # AJAX / admin-post / admin-action: no capability check =
        # broken access control for the lowest role that can reach it.
        # Guard/hotfix hooks (protect_*, guard_*, ...) intercept
        # another plugin's action to add protection; they are not
        # state-changing handlers of this plugin, so missing
        # cap/nonce findings on them are false positives
        # (VaultPress protect_aioseo_ajax).
        _callback_short = str(entry.get("callback") or "").lower() \
            .split("::")[-1].split("\\")[-1]
        _is_guard_hook = _callback_short.startswith(
            ("protect_", "guard_", "verify_", "validate_",
             "sanitize_", "hotfix_", "block_"))
        if kind in ("ajax-auth", "ajax-nopriv", "admin-post",
                    "admin-post-nopriv", "admin-action") \
                and not _is_guard_hook:
            if entry["body_found"] and not gates["has_cap_check"]:
                findings.append(_new_finding(
                    "missing-cap-check",
                    "Handler %s has no capability check" % name, entry,
                    "Handler %s (%s) does not call current_user_can(), "
                    "so role %s can trigger the logic inside it."
                    % (name, entry.get("callback") or "?", entry["role"]),
                    "not checked dynamically",
                    "curl proof needed that role %s can call %s "
                    "and trigger an impact (not just 200/0)."
                    % (entry["role"], name)))
            if entry["body_found"] and not gates["has_nonce"]:
                findings.append(_new_finding(
                    "missing-nonce",
                    "Handler %s has no nonce check" % name, entry,
                    "Handler %s does not verify a nonce "
                    "(check_ajax_referer/wp_verify_nonce), so it is vulnerable to "
                    "CSRF when its action changes state." % name,
                    "not checked dynamically",
                    "curl proof needed: one cross-site request without a "
                    "nonce still changes state (single-step, significant "
                    "impact)."))
        # REST without permission_callback (or __return_true) = public.
        if kind == "rest" and not any(
                ch in name for ch in ("$", "'", '"', " ")):
            # Dynamic route names ($this->namespace/...) are source
            # fragments, not routes; their permission_callback lives
            # in the controller and cannot be judged from the name.
            if (not gates["has_permission_callback"]
                    or gates["permission_callback_true"]):
                why = ("permission_callback = __return_true"
                       if gates["permission_callback_true"]
                       else "no permission_callback")
                findings.append(_new_finding(
                    "rest-no-perm",
                    "REST route %s public (%s)" % (name, why), entry,
                    "Route %s has no permission_callback that "
                    "restricts it, so anyone (without login) can "
                    "call callback %s."
                    % (name, entry.get("callback") or "?"),
                    "not checked dynamically",
                    "curl proof needed: GET/POST without login to this route "
                    "returns data / changes state."))

    # --- Sinks with direct user input -> candidate findings ---------------
    # Only patterns flagged user_input (data/patterns.json) rise to
    # findings; other sinks stay recorded in the sinks list for manual reading.
    sink_patterns = {p["name"]: p for p in patterns["sinks"]}
    for sink in sinks:
        pat = sink_patterns.get(sink["pattern"], {})
        if not pat.get("user_input"):
            continue
        # A sink in vendored code (e.g. an include in Composer ClassLoader)
        # is not the plugin's own surface — still recorded in the sinks list,
        # but must not rise to a finding.
        if _is_vendored(sink["file"]):
            continue
        # SQL interpolation of $wpdb table properties
        # ($wpdb->options, {$wpdb->prefix}...) is the canonical safe
        # idiom, not user input. Likewise a query built with
        # $wpdb->prepare() or an esc_sql()-assigned variable in the
        # lines just above. Flagging those made every well-written
        # query a Medium SQLi candidate (VaultPress S2/S22).
        if sink["kind"] == "sink-sql":
            # Snippet is a context window; judge only the query line.
            snippet = next(
                (ln for ln in sink["snippet"].splitlines()
                 if "$wpdb->" in ln), sink["snippet"])
            if "->prepare(" in snippet:
                continue
            # Only variables inside the quoted query string count;
            # the assignment target and $wpdb receiver do not.
            if sink["pattern"] == "sink-sql-var":
                # Query built in a variable: the variable itself is
                # the candidate, its origin needs tracing.
                quoted = snippet
            else:
                quoted = " ".join(re.findall(
                    r'"([^"]*)"|\'([^\']*)\'', snippet)[0]) \
                    if re.search(r'"[^"]*"|\'[^\']*\'', snippet) \
                    else snippet
            interpolated = re.findall(
                r"\$\{?([A-Za-z_][A-Za-z0-9_]*(?:->[A-Za-z_][A-Za-z0-9_]*)?)",
                quoted)
            # Drop the $wpdb receiver itself.
            interpolated = [v for v in interpolated
                            if not v.startswith("wpdb->")
                            and v != "wpdb"]
            if not interpolated:
                continue
            path = os.path.join(root_dir, sink["file"])
            context = sink["snippet"] + "".join(
                (files_lines.get(path) or [])
                [max(0, sink["line"] - 4):sink["line"]])
            if all(re.search(
                    r"\$%s\s*=\s*esc_sql\s*\(" % re.escape(var),
                    context) for var in interpolated):
                continue
        # An echo already escaped on the same line is not a finding.
        if sink["kind"] == "sink-echo":
            line_text = sink["snippet"]
            if re.search(r"\b(esc_html|esc_attr|esc_url|wp_kses)\s*\(",
                         line_text):
                continue
        findings.append({
            "id": "",
            "kind": sink["kind"],
            "bug_type": _finding_bug_type(
                sink["kind"],
                "Sink %s with user input at %s:%d"
                % (sink["pattern"], sink["file"], sink["line"])),
            "title": "Sink %s with user input at %s:%d"
                     % (sink["pattern"], sink["file"], sink["line"]),
            "file": sink["file"],
            "line": sink["line"],
            "snippet": sink["snippet"],
            "role": "unauthenticated",
            "nonce": "n/a",
            "hypothesis": pat.get("note", ""),
            "guard": "not checked dynamically",
            "missing_condition": "the entry point reaching this sink still "
                                 "needs mapping and proving with "
                                 "curl from the lowest role; the role here "
                                 "is still an initial assumption, not a traced result.",
            "status": "candidate",
        })

    # --- JS-mined findings (candidate status, like all static findings) --
    # DOM sinks / postMessage / prototype pollution / secrets / logic
    # flaws / redirects / source maps / storage / vulnerable JS libs
    # found by jsmine.py. Low-confidence JS hits never become findings
    # — they stay as leads in js_discovered.
    findings.extend(js_findings)

    # Dedup (same kind + file + line) then assign IDs S1, S2, ...
    deduped = []
    seen = set()
    for finding in findings:
        key = (finding["kind"], finding["file"], finding["line"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    for idx, finding in enumerate(deduped, start=1):
        finding["id"] = "S%d" % idx

    return {
        "files": total_files,
        "lines": total_lines,
        "first_party": {"files": fp_files, "lines": fp_lines},
        "vendored": {"files": vendored_files, "lines": vendored_lines},
        "largest_files": largest_files,
        "counts": {
            "entry_points": len(entry_points),
            "sinks": len(sinks),
            "findings": len(deduped),
            "js_files": js_result.get("files_mined", 0),
            "js_endpoints": len(js_result.get("endpoints", [])),
            "js_findings": len(js_findings),
        },
        "entry_points": entry_points,
        "sinks": sinks,
        "findings": deduped,
        "js_discovered": js_result,
    }


# Map of CVE description keywords -> sink type searched for in the code.
# Used by verify_cve_history. This is a HEURISTIC, not proof: a sink
# pattern not being found only means "possibly already fixed".
_CVE_KEYWORDS = [
    (("cross-site scripting", "xss", "stored xss", "reflected xss"),
     ("sink-echo",)),
    (("sql injection", "sqli"), ("sink-sql",)),
    (("object injection", "unserialize", "deserialization"),
     ("sink-unserialize",)),
    (("local file inclusion", "lfi", "path traversal",
      "directory traversal", "arbitrary file"), ("sink-include",)),
    (("remote code execution", "rce", "code injection", "code execution"),
     ("sink-eval", "sink-create-function")),
    (("ssrf", "server-side request forgery", "server side request forgery"),
     ("sink-ssrf", "sink-file-get")),
    (("file upload", "arbitrary file upload"), ("sink-upload",)),
    (("privilege escalation", "broken access", "missing authorization",
      "authorization bypass"), ()),
    (("authentication bypass", "auth bypass"), ()),
]


def verify_cve_history(root_dir, cve_list):
    """Rough verification of CVE history: whether the sink pattern is still there.

    For each CVE ({id, description}), look for the bug-class keywords in the
    description, then check whether the related sink is still found in the code.
    - Sink pattern NOT found -> "likely-fixed (pattern not found)"
    - Sink pattern found -> "needs-manual-review"
    - Bug class with no sink mapping (e.g. pure privilege escalation
      about gates, not sinks) -> "needs-manual-review" with an honest reason.
    When cve_list is empty, return [].
    """
    if not cve_list:
        return []
    patterns = load_patterns()
    # Sweep sinks once, collecting the sink types found.
    found_kinds = set()
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            if not name.lower().endswith(".php"):
                continue
            try:
                lines = _read_lines(os.path.join(dirpath, name))
            except OSError:
                continue
            for line in lines:
                for pat in patterns["sinks"]:
                    if pat["_re"].search(line):
                        found_kinds.add(pat["kind"])
    results = []
    for cve in cve_list:
        cve_id = cve.get("id", "?")
        desc = (cve.get("description") or "").lower()
        matched_kinds = set()
        matched_kw = []
        for keywords, kinds in _CVE_KEYWORDS:
            for kw in keywords:
                if kw in desc:
                    matched_kw.append(kw)
                    matched_kinds.update(kinds)
                    break
        present = sorted(matched_kinds & found_kinds)
        if not matched_kinds:
            verdict = "needs-manual-review"
            reason = ("Bug class not mapped to a sink pattern "
                      "(usually a gate/role issue, not a sink) — check manually "
                      "in the changelog and version diff.")
        elif present:
            verdict = "needs-manual-review"
            reason = ("The related sink pattern is still in the code: %s — check manually "
                      "whether that sink really comes from this CVE or has already "
                      "been secured (sanitisation/escape/prepare) around it."
                      % ", ".join(present))
        else:
            verdict = "likely-fixed (pattern not found)"
            reason = ("The sink pattern for this class (%s) is no longer found "
                      "in the code — it may have been fixed already, but this is "
                      "a heuristic: confirm via the changelog/version diff."
                      % ", ".join(sorted(matched_kinds)))
        results.append({
            "id": cve_id,
            "description": cve.get("description", ""),
            "keywords": matched_kw,
            "sink_kinds": sorted(matched_kinds),
            "sink_kinds_present": present,
            "verdict": verdict,
            "reason": reason,
        })
    return results


def run_static(audit_dir, slug, zip_url, cve_list=None, local_zip=None,
               source_label=None):
    """Static orchestration: download -> analyze -> (optional) CVE -> static.json.

    Writes static.json to audit_dir and returns the same result dict
    (plus slug, zip_url, sha256, root_dir, cve_verification).

    local_zip: when given, the zip is NOT downloaded — the supplied
    file (a local zip or a zip downloaded from a direct URL) is copied
    into audit_dir/source/<slug>.zip and extracted from there, so the
    rest of the audit (lab install, --keep-zip cleanup) works exactly
    as for a wordpress.org download. The caller's original file is
    never moved or deleted. source_label names the origin in the
    report ("local zip" / "direct URL").
    """
    audit_dir = os.path.abspath(audit_dir)
    os.makedirs(audit_dir, exist_ok=True)
    source_dir = os.path.join(audit_dir, "source")
    zip_path = os.path.join(source_dir, slug + ".zip")
    if local_zip:
        os.makedirs(source_dir, exist_ok=True)
        if os.path.abspath(local_zip) != os.path.abspath(zip_path):
            shutil.copyfile(local_zip, zip_path)
        root_dir = extract_zip(zip_path, os.path.join(source_dir, slug))
    else:
        root_dir = download_and_extract(slug, zip_url, source_dir)
    result = analyze(root_dir)
    result["slug"] = slug
    result["zip_url"] = zip_url
    result["sha256"] = sha256_file(zip_path) if os.path.exists(zip_path) else ""
    if local_zip:
        # No official hash exists for a supplied file either — the
        # recorded hash is the file's own hash, for later comparison.
        result["sha256_note"] = (
            "Hash of the supplied file (%s); no official hash exists "
            "to compare against."
            % (source_label or "local file"))
        result["source"] = source_label or "local file"
    else:
        # Honest note: wordpress.org provides no official hash, so
        # this hash is the downloaded file's hash (see download_and_extract).
        result["sha256_note"] = (
            "Hash of the downloaded file; wordpress.org does not provide an "
            "official hash. Compare when re-downloading to verify.")
    result["root_dir"] = os.path.relpath(root_dir, audit_dir)
    result["cve_verification"] = verify_cve_history(
        root_dir, cve_list or [])
    out_path = os.path.join(audit_dir, "static.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False)
    result["static_json"] = out_path
    return result


if __name__ == "__main__":
    # Pemakaian manual: python -m wpaudit.static <root_dir_plugin>
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    summary = analyze(target)
    print(json.dumps({
        "files": summary["files"],
        "lines": summary["lines"],
        "first_party": summary["first_party"],
        "vendored": summary["vendored"],
        "counts": summary["counts"],
        "js_discovered": {
            "files_mined": summary["js_discovered"].get("files_mined", 0),
            "inline_scripts": summary["js_discovered"].get(
                "inline_scripts", 0),
            "source_maps": summary["js_discovered"].get("source_maps", 0),
            "ajax_actions": summary["js_discovered"].get(
                "ajax_actions", []),
            "rest_routes": summary["js_discovered"].get("rest_routes", []),
        },
        "findings": summary["findings"],
    }, indent=2, ensure_ascii=False))
