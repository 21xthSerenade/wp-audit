"""wp-audit — Stage 3: audit with external tools (scanner leads ONLY).

Stage this running AFTER Stage 2 (probe dynamic). It run
scanner external (wpscan, nuclei, ffuf, sqlmap, nikto, whatweb,
wafw00f, gobuster, nmap, dirsearch, semgrep) against the LOCAL LAB ONLY — not
ever to a live site — then parse their output into LEADS.

RULE MOST IMPORTANT (also written in each lead):
    Scanner leads are NOT findings — confirm with a Stage 2 probe first.
Means: a scanner lead NEVER automatically becomes a finding.
Lead only give instructions ("try probe X"), and only probe Stage 2
that are lab-confirmed may enter the verdict/report as findings.

Format stage3.json (written to audit_dir by run_stage3):
    {
      "lab_url": "http://127.0.0.1:8080",
      "started_at": "2026-12-06T02:10:00",   # ISO local time
      "finished_at": "...",
      "duration_seconds": 12.3,
      "tools": {                              # result detect_tools()
        "wpscan": {"available": true, "path": "/usr/bin/wpscan",
                   "version": "3.8.27", "reason": null},
        "nuclei": {"available": false, "path": null, "version": null,
                   "reason": "not found in PATH"}
      },
      "results": [                            # one entry per tool
        {"tool": "wpscan", "status": "completed",   # completed | skipped |
         "reason": null,                            #   timeout | error
         "duration_seconds": 8.1,
         "command": ["wpscan", "--url", "...", ...],
         "returncode": 0,
         "output_excerpt": "...",   # max 2000 characters stdout+stderr
         "leads": [ ... ]}           # leads from tool this
      ],
      "leads": [ ... ],               # combined all leads
      "counts": {"tools_available": 2, "tools_skipped": 8,
                 "leads_total": 3, "leads_by_tool": {"wpscan": 2, ...}}
    }

Format one lead:
    {
      "tool": "wpscan",
      "target": "http://127.0.0.1:8080",
      "title": "Plugin FooGallery 2.4.1 detected expired",
      "evidence": "...",              # max 500 characters, from output tool
      "severity_hint": "low",         # low | medium | high | info
      "status": "lead",               # ALWAYS "lead", not "finding"
      "needs_probe": "rest-no-perm",  # id template probe in
                                      # data/probe_library.json that can
                                      # confirm, or "manual"
      "note": "Scanner leads are NOT findings — confirm with a Stage 2
               probe first."
    }

Security & politeness limits:
- Lab-only guard: a lab_url whose host is not localhost is rejected with
  ValueError (use config.LOCAL_HOSTS, same as probes.py).
- Timeout strict per tool (max 120 second, default 60); one tool per
  subprocess call (not a batch script containing many scans).
- Rate limit: throttle / delay / thread=1 in each tool, so that low-memory lab
  (low-resource lab) not flooded.
- sqlmap ONLY if suspected_sqli is given (specific URL + parameter
  from a static finding) — never blind scan.
- nuclei ONLY WordPress templates (http/vulnerabilities/wordpress/ and
  http/exposures/wordpress/ if the template directory exists, if not
  fallback to http/technologies/wordpress/), not whole template.
- semgrep scan CODE plugin (not lab) with ruleset
  data/semgrep-wp.yml; the result still LEADS, not findings.
- ffuf uses a small wordlist: data/wordlists/ if present, if not
  wordlist inline minimal (20 word general) — DO NOT download wordlist
  large.
- A tool that is not present in PATH -> status "skipped" with a clear reason,
  NOT an error — the audit still runs without that tool.

Python 3.8+ stdlib only. Comments in English.
"""

import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
from datetime import datetime

from . import config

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

# --- Rule lead-not-finding (copied to each lead) ------------------------
LEAD_NOTE = ("Scanner leads are NOT findings — confirm with a Stage 2 "
             "probe first.")

# Timeout maximum per tool (second) — must not skipped.
MAX_TOOL_TIMEOUT = 120
DEFAULT_TOOL_TIMEOUT = 60

# Length maximum evidence one lead and excerpt output one tool.
MAX_EVIDENCE_CHARS = 500
MAX_OUTPUT_EXCERPT = 2000

# --- Definition tool -----------------------------------------------------------
# version_cmd: command to get the tool version (for recording in
# stage3.json). command: builder arguments scan (created per tool below).
TOOL_DEFS = {
    "wpscan": {
        "version_cmd": ["--version"],
        "hint": "wpscan --enumerate vp --url <lab> --throttle",
    },
    "nuclei": {
        "version_cmd": ["-version"],
        "hint": "nuclei -u <lab> -t http/vulnerabilities/wordpress/ "
                "-t http/exposures/wordpress/ -rl 10",
    },
    "semgrep": {
        "version_cmd": ["--version"],
        "hint": "semgrep --config data/semgrep-wp.yml --json <root_dir>",
    },
    "ffuf": {
        "version_cmd": ["-V"],
        "hint": "ffuf -u <lab>/FUZZ -w <wordlist> -mc 200,301,302,403",
    },
    "sqlmap": {
        "version_cmd": ["--version"],
        "hint": "sqlmap -u <url> -p <param> --batch --level 1 --risk 1",
    },
    "nikto": {
        "version_cmd": ["-Version"],
        "hint": "nikto -h <lab> -Tuning 1",
    },
    "whatweb": {
        "version_cmd": ["--version"],
        "hint": "whatweb <lab>",
    },
    "wafw00f": {
        "version_cmd": ["--version"],
        "hint": "wafw00f <lab>",
    },
    "gobuster": {
        "version_cmd": ["version"],
        "hint": "gobuster dir -u <lab> -w <wordlist> -t 5",
    },
    "nmap": {
        "version_cmd": ["--version"],
        "hint": "nmap -sV -p 80,443,8080 <host>",
    },
    "dirsearch": {
        "version_cmd": ["--version"],
        "hint": "dirsearch -u <lab> -t 5",
    },
}

# Wordlist inline minimal for ffuf/gobuster/dirsearch (20 word general
# path WordPress). Used only if data/wordlists/ is not present — DO NOT
# download a large wordlist (Seclists etc.) for a lab scan.
INLINE_WORDLIST = [
    "wp-admin", "wp-login.php", "wp-config.php", "wp-content",
    "wp-includes", "wp-json", "wp-cron.php", "xmlrpc.php",
    "readme.html", "license.txt", "uploads", "plugins", "themes",
    "admin-ajax.php", "wp-signup.php", ".htaccess", "robots.txt",
    "sitemap.xml", "feed", "author",
]

# Pattern word key -> id template probe (data/probe_library.json) that
# can confirm lead. If there is none that match -> "manual".
_PROBE_KEYWORDS = [
    (("sql", "injection", "sqli"), "sqli-error"),
    (("xss", "cross-site scripting", "cross site scripting"), "stored-xss-display"),
    (("rest", "wp-json"), "rest-no-perm"),
    (("ajax", "admin-ajax", "nopriv"), "unauth-ajax-nopriv"),
    (("upload",), "file-upload-bypass"),
    (("lfi", "traversal", "path traversal", "include"), "lfi-traversal"),
    (("ssrf", "server-side request forgery"), "ssrf-webhook"),
    (("idor", "object level", "broken access"), "idor-object"),
    (("csrf", "nonce"), "csrf-no-nonce"),
    (("auth", "bypass", "login"), "auth-bypass-login"),
    (("private", "disclosure", "expos"), "info-disclosure-private-post"),
]


def _probe_for_lead(text):
    """Guess the probe template id from the lead text; "manual" if it does not match.

    Matching uses word boundaries (\\b...) so that "rest" does not
    match with the word "inteRESTing" — only "REST"/"REST API" etc.
    """
    low = text.lower()
    for keywords, probe_id in _PROBE_KEYWORDS:
        for keyword in keywords:
            if re.search(r"\b" + re.escape(keyword) + r"\b", low):
                return probe_id
    return "manual"


def _make_lead(tool, target, title, evidence, severity_hint="info"):
    """Build one lead in the standard format (status is always "lead")."""
    return {
        "tool": tool,
        "target": target,
        "title": title.strip(),
        "evidence": (evidence or "").strip()[:MAX_EVIDENCE_CHARS],
        "severity_hint": severity_hint,
        "status": "lead",
        "needs_probe": _probe_for_lead(title + " " + (evidence or "")),
        "note": LEAD_NOTE,
    }


# One-line note when WPScan is skipped because there is no token
# (spec #8). Used as the reason in stage3.json + printed by the CLI.
WPSCAN_NO_TOKEN_NOTE = ("WPScan skipped — no API token configured "
                        "(free tier is 25/day)")


def _resolve_throttle(throttle):
    """Determine throttling Stage 3.

    Explicit True/False wins. None = automatic: True only if
    env WP_AUDIT_ALLOW_REMOTE_LAB=1 (lab remote via --allow-remote-lab
    + confirmation prompt in CLI); lab localhost always False
    (spec #8: without rate limit in localhost).
    """
    if throttle is not None:
        return bool(throttle)
    return os.environ.get("WP_AUDIT_ALLOW_REMOTE_LAB") == "1"


def _resolve_wpscan_token():
    """Token WPScan: env WPSCAN_TOKEN first, then file config tool.

    Return the token string or "" (empty = not configured).
    Token NEVER printed/logged here.
    """
    token = os.environ.get("WPSCAN_TOKEN") or ""
    if token:
        return token
    try:
        from .toolconfig import load_tool_config
        return load_tool_config().get("wpscan_token") or ""
    except Exception:
        return ""


def _validate_lab_url(lab_url):
    """Reject lab_url non-localhost with ValueError (lab-only guard).

    Same rules as cli.validate_lab_url, rewritten here
    so that stage3 can used without import cli. Safety lock
    (spec update #5): env WP_AUDIT_ALLOW_REMOTE_LAB=1 — that only
    set CLI after --allow-remote-lab + confirmation — open guard
    this for lab remote own.
    """
    parsed = urllib.parse.urlparse(lab_url)
    host = (parsed.hostname or "").lower()
    if (host not in config.LOCAL_HOSTS
            and os.environ.get("WP_AUDIT_ALLOW_REMOTE_LAB") != "1"):
        raise ValueError(
            "lab-url rejected: host %r not localhost. Stage 3 only "
            "may scan the local lab (%s). Never point "
            "the scanner at a live site."
            % (host, ", ".join(sorted(config.LOCAL_HOSTS))))
    if parsed.scheme not in ("http", "https"):
        raise ValueError(_t("lab_url_rejected_scheme_r_not_supported", 'lab-url rejected: scheme %r not supported (use http://...)') % parsed.scheme)
    return lab_url.rstrip("/")


# ---------------------------------------------------------------------------
# Tool detection
# ---------------------------------------------------------------------------

def detect_tools(tools=None):
    """Detect external tools available in PATH.

    - `tools`: list of tool names to check (default: all TOOL_DEFS).
    - If the `wpaudit.tools` module exists (owner: install-tools subagent),
      use detect_tools() from there; if not yet exists, implementation in
      here via shutil.which + version_cmd per tool.
    - Return a dict name -> {"available", "path", "version",
      "reason"}; a tool that is not present -> available False + a clear reason.
    """
    names = list(tools) if tools else list(TOOL_DEFS)
    # Try delegating to wpaudit.tools if that module is already written.
    # Contract tools.detect_tools(): receive list dict inventory
    # ({"name", "version_cmd", ...}) and return
    # {name: {"present": bool, "version": str | None}}.
    try:
        from . import tools as tools_mod
        if hasattr(tools_mod, "detect_tools"):
            inventory = []
            for name in names:
                definition = TOOL_DEFS.get(name)
                if definition is None:
                    continue
                inventory.append({
                    "name": name,
                    "version_cmd": name + " " + " ".join(
                        definition["version_cmd"]),
                })
            detected = tools_mod.detect_tools(inventory)
            # Normalization to format stage3: available/path/version/reason.
            out = {}
            for name in names:
                info = detected.get(name) or {}
                available = bool(info.get("present"))
                out[name] = {
                    "available": available,
                    "path": shutil.which(name) if available else None,
                    "version": info.get("version"),
                    "reason": None if available
                    else "not found in PATH (not yet installed?)",
                }
            return out
    except ImportError:
        pass  # the tools module is not yet present — own detection below
    except Exception:
        pass  # delegation failed — fallback to own detection

    out = {}
    for name in names:
        definition = TOOL_DEFS.get(name)
        if definition is None:
            out[name] = {"available": False, "path": None, "version": None,
                         "reason": "tool not known wp-audit"}
            continue
        path = shutil.which(name)
        if not path:
            out[name] = {"available": False, "path": None, "version": None,
                         "reason": "not found in PATH "
                                   "(not yet installed?)"}
            continue
        version = None
        try:
            proc = subprocess.run(
                [path] + definition["version_cmd"],
                capture_output=True, text=True, timeout=15)
            text = (proc.stdout + "\n" + proc.stderr).strip()
            # Take the first line that contains a version number.
            for line in text.splitlines():
                if re.search(r"\d+\.\d+", line):
                    version = line.strip()[:120]
                    break
            version = version or (text.splitlines()[0][:120]
                                  if text else "unknown")
        except Exception as exc:
            version = "cannot read: %s" % exc
        out[name] = {"available": True, "path": path,
                     "version": version, "reason": None}
    return out


# ---------------------------------------------------------------------------
# Runner general (one tool per subprocess call)
# ---------------------------------------------------------------------------

def _run_tool(name, argv, timeout=DEFAULT_TOOL_TIMEOUT):
    """Run one tool, return (returncode, stdout, stderr, duration).

    - argv = list arguments complete (including name tool in front).
    - Without shell=True — no shell injection via arguments.
    - Strict timeout: if exceeded, returncode 124 + stderr contains the message.
    """
    timeout = min(timeout, MAX_TOOL_TIMEOUT)
    start = time.time()
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr, time.time() - start
    except subprocess.TimeoutExpired:
        return (124, "", _t("tool_run_timeout", 'timeout: %s did not finish in %d seconds')
                % (name, timeout), time.time() - start)
    except FileNotFoundError:
        return (127, "", _t("tool_not_found_in_path", "%s not found in PATH") % name,
                time.time() - start)
    except Exception as exc:
        return (1, "", _t("failed_run_tool", "failed run %s: %s") % (name, exc),
                time.time() - start)


def _seclists_wordlist():
    """Search for the small SecLists wordlist (common.txt) if installed.

    Location that checked: ~/seclists and /usr/share/seclists
    (Discovery/Web-Content/common.txt). Return the path or None.
    """
    for base in (os.path.join(os.path.expanduser("~"), "seclists"),
                 "/usr/share/seclists"):
        path = os.path.join(base, "Discovery", "Web-Content", "common.txt")
        if os.path.isfile(path):
            return path
    return None


def _wordlist_path(audit_dir):
    """Search for a small wordlist in data/wordlists/; if not present, create
    wordlist inline in audit_dir (file while, too stored).

    Order: data/wordlists/ (repo) -> SecLists common.txt -> inline.
    DO NOT download a large wordlist (Seclists etc.) for a lab scan.
    The harvested wordlist (wordlists.py) is NOT searched for here — Stage 3
    harvests it first and passes its path directly to _run_ffuf.
    """
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates = []
    wl_dir = os.path.join(repo_root, "data", "wordlists")
    if os.path.isdir(wl_dir):
        for fname in sorted(os.listdir(wl_dir)):
            if fname.endswith((".txt", ".lst")):
                candidates.append(os.path.join(wl_dir, fname))
    if candidates:
        return candidates[0], False  # wordlist repo, not inline
    seclists = _seclists_wordlist()
    if seclists:
        return seclists, False  # SecLists, not inline
    path = os.path.join(audit_dir, "stage3-wordlist.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(INLINE_WORDLIST) + "\n")
    return path, True


def _rest_targets(lab_url, static_summary):
    """Build a fuzz target list (max 3) from the static summary.

    - Entry REST -> fuzz segment last route wp-json.
    - Entry AJAX -> fuzz value `action` in admin-ajax.php.
    - If there is none entry point -> fuzz path general in root lab.
    """
    targets = []
    entries = []
    if static_summary:
        entries = static_summary.get("entry_points") or []
    for entry in entries:
        if len(targets) >= 3:
            break
        etype = (entry.get("type") or entry.get("kind") or "").lower()
        name = (entry.get("name") or "").strip()
        if not name:
            continue
        if "rest" in etype:
            # Route REST: "namespace/v1/thing" -> fuzz segment last.
            parts = name.strip("/").split("/")
            base = "/".join(parts[:-1]) if len(parts) > 1 else name
            targets.append(lab_url + "/wp-json/" + base + "/FUZZ")
        elif "ajax" in etype:
            targets.append(lab_url + "/wp-admin/admin-ajax.php"
                           "?action=FUZZ")
    if not targets:
        targets.append(lab_url + "/FUZZ")
    return targets


# ---------------------------------------------------------------------------
# Parser output per tool -> leads
# ---------------------------------------------------------------------------

def _parse_wpscan(tool, target, output):
    """Parse wpscan output (text or JSON) into leads."""
    leads = []
    text = output or ""
    # If the output is JSON (wpscan --format json), take it from the structure.
    parsed = None
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            parsed = None
    if isinstance(parsed, dict):
        for section in ("plugins", "themes"):
            for _slug, info in (parsed.get(section) or {}).items():
                vulns = info.get("vulnerabilities") or []
                for vuln in vulns:
                    title = vuln.get("title") or "Vulnerability %s" % section
                    leads.append(_make_lead(
                        tool, target, title,
                        "WPScan: %s — %s" % (
                            _slug, vuln.get("references", {}).get("url")
                            or vuln.get("title") or ""),
                        "medium"))
                if info.get("outdated"):
                    leads.append(_make_lead(
                        tool, target,
                        "%s %s expired (latest version %s)"
                        % (section, _slug,
                           info.get("latest_version") or "?"),
                        "WPScan: %s version %s, latest %s"
                        % (_slug, info.get("version") or "?",
                           info.get("latest_version") or "?"),
                        "low"))
        # Enumeration user: each username that exposed = 1 lead info
        # (username enumeration helps brute-force / author disclosure).
        for _user, uinfo in (parsed.get("users") or {}).items():
            found_by = ""
            if isinstance(uinfo, dict):
                found_by = uinfo.get("found_by") or ""
            leads.append(_make_lead(
                tool, target,
                "User WordPress exposed: %s" % _user,
                "WPScan: user %s found (%s)"
                % (_user, found_by or "enumeration"),
                "info"))
        return leads
    # Parse text: line "[+] ..." and block "Vulnerabilities".
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        low = line.lower()
        if "vulnerab" in low or "outdated" in low or "interesting" in low:
            title = re.sub(r"^\[\+\]\s*", "", line)
            title = re.sub(r"\s*\[.*\]\s*$", "", title)
            leads.append(_make_lead(tool, target, title, line, "low"))
    return leads


def _parse_nuclei(tool, target, output):
    """Parse nuclei output (one finding per line) into leads."""
    leads = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        # Format JSONL: {"template-id": ..., "info": {"name", "severity"}}
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except ValueError:
                obj = None
            if isinstance(obj, dict):
                info = obj.get("info") or {}
                name = info.get("name") or obj.get("template-id") or "nuclei"
                sev = (info.get("severity") or "info").lower()
                leads.append(_make_lead(
                    tool, target, "[nuclei] %s" % name,
                    "%s (%s) — %s" % (obj.get("template-id") or name,
                                      obj.get("matched-at") or target,
                                      info.get("description") or ""),
                    sev if sev in ("low", "medium", "high", "critical")
                    else "info"))
                continue
        # Format text: "[template-id] [protocol] [severity] url"
        m = re.match(r"^\[([^\]]+)\]\s*(?:\[([^\]]+)\])?\s*"
                     r"(?:\[([^\]]+)\])?\s*(.*)$", line)
        if m and ("http" in line.lower() or "wordpress" in line.lower()
                  or m.group(1)):
            tpl = m.group(1)
            sev = (m.group(3) or "info").lower()
            leads.append(_make_lead(
                tool, target, "[nuclei] %s" % tpl, line,
                sev if sev in ("low", "medium", "high", "critical")
                else "info"))
    return leads


def _parse_ffuf(tool, target, output):
    """Parse ffuf JSON output (-of json) or text into leads."""
    leads = []
    stripped = (output or "").strip()
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            for item in data.get("results") or []:
                url = item.get("url") or target
                status = item.get("status")
                leads.append(_make_lead(
                    tool, target,
                    "Path found: %s (HTTP %s)"
                    % (url.replace(target, "") or "/", status),
                    "ffuf: %s -> HTTP %s, length %s, word %s"
                    % (url, status, item.get("length"),
                       item.get("words")),
                    "info"))
            return leads
        except ValueError:
            pass
    for line in (output or "").splitlines():
        m = re.search(r"(\S+)\s+\[Status:\s*(\d+)", line)
        if m:
            leads.append(_make_lead(
                tool, target, "Path found: %s (HTTP %s)"
                % (m.group(1), m.group(2)), line.strip(), "info"))
    return leads


def _parse_sqlmap(tool, target, output):
    """Parse output sqlmap: only lead if present parameter injectable."""
    leads = []
    text = output or ""
    if re.search(r"is vulnerable|injectable|parameter .* is .* inject",
                 text, re.IGNORECASE):
        snippet = ""
        for line in text.splitlines():
            if re.search(r"vulnerable|injectable|parameter", line,
                         re.IGNORECASE):
                snippet = line.strip()
                break
        leads.append(_make_lead(
            tool, target,
            "sqlmap: parameter indicated SQL injection",
            snippet or text[:MAX_EVIDENCE_CHARS], "high"))
    return leads


def _parse_generic(tool, target, output, keywords=("vulnerab", "exposed",
                                                    "interesting", "found")):
    """Parser generic (nikto/whatweb/wafw00f/gobuster/nmap/dirsearch):
    each line interesting so one lead info."""
    leads = []
    for line in (output or "").splitlines():
        line = line.strip()
        if not line:
            continue
        low = line.lower()
        if any(k in low for k in keywords):
            leads.append(_make_lead(tool, target, line, line, "info"))
    return leads


def _parse_nmap(tool, target, output):
    """Parse nmap: each port open so one lead info."""
    leads = []
    for line in (output or "").splitlines():
        m = re.match(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)", line.strip())
        if m:
            leads.append(_make_lead(
                tool, target,
                "Port open: %s/%s (%s)" % (m.group(1), m.group(2),
                                              m.group(3)),
                line.strip(), "info"))
    return leads


_SEMGREP_SEVERITY = {"ERROR": "medium", "WARNING": "low", "INFO": "info"}


def _parse_semgrep(tool, target, output):
    """Parse semgrep JSON output (--json) into leads.

    1 finding semgrep = 1 lead (file:line from result). Severity semgrep
    (ERROR/WARNING/INFO) mapped to hint lead; needs_probe guessed
    from id rule (e.g. wp-echo-superglobal -> stored-xss-display).
    If the output is not JSON (semgrep failed / old version), return
    list empty — caller recording it as error, not crash.
    """
    leads = []
    stripped = (output or "").strip()
    if not stripped.startswith("{"):
        return leads
    try:
        data = json.loads(stripped)
    except ValueError:
        return leads
    for item in data.get("results") or []:
        check_id = item.get("check_id") or "semgrep"
        # check_id shape "data/semgrep-wp.yml.wp-echo-superglobal" —
        # take the last segment as the rule id.
        rule_id = check_id.split(".")[-1]
        extra = item.get("extra") or {}
        path = item.get("path") or "?"
        start = item.get("start") or {}
        line = start.get("line") or "?"
        message = extra.get("message") or ""
        severity = (extra.get("severity") or "INFO").upper()
        lead = _make_lead(
            tool, target,
            "[semgrep] %s — %s:%s" % (rule_id, path, line),
            "%s: %s" % (rule_id, message),
            _SEMGREP_SEVERITY.get(severity, "info"))
        # needs_probe from the rule id (more exact than guessing words
        # general): wp-echo-superglobal is certainly about XSS, etc.
        if "echo" in rule_id or "xss" in rule_id:
            lead["needs_probe"] = "stored-xss-display"
        elif "sql" in rule_id or "db-" in rule_id:
            lead["needs_probe"] = "sqli-error"
        elif "upload" in rule_id:
            lead["needs_probe"] = "file-upload-bypass"
        elif "include" in rule_id:
            lead["needs_probe"] = "lfi-traversal"
        elif "unserialize" in rule_id:
            lead["needs_probe"] = "manual"
        leads.append(lead)
    return leads


# Map tool -> function parser.
_PARSERS = {
    "wpscan": _parse_wpscan,
    "nuclei": _parse_nuclei,
    "ffuf": _parse_ffuf,
    "sqlmap": _parse_sqlmap,
    "nikto": _parse_generic,
    "whatweb": _parse_generic,
    "wafw00f": _parse_generic,
    "gobuster": _parse_generic,
    "nmap": _parse_nmap,
    "dirsearch": _parse_generic,
    "semgrep": _parse_semgrep,
}


# ---------------------------------------------------------------------------
# Runner per tool
# ---------------------------------------------------------------------------

def _run_wpscan(lab_url, detected, static_summary, throttle=False,
                token=None):
    """Lightweight wpscan: enumerate the plugin & version only.

    Spec #8: local lab = WITHOUT --throttle; --throttle only if
    throttle=True (remote lab via --allow-remote-lab). Without a token,
    this function is NOT called (run_stage3 skips wpscan with
    a one-line note — free tier only 25 req/day). The token is NOT
    MAY leak into stage3.json — the caller redacts --api-token
    (see _redact_argv).
    """
    argv = ["wpscan", "--url", lab_url, "--enumerate", "vp", "--no-update"]
    if throttle:
        argv += ["--throttle"]
    slug = None
    if static_summary:
        slug = static_summary.get("slug")
    if slug:
        # --plugins <slug> only if the tool supports it; if it fails,
        # wpscan still running without option that (handled in caller).
        argv += ["--plugins", slug]
    token = token or os.environ.get("WPSCAN_TOKEN")
    if token:
        argv += ["--api-token", token]
    return argv


def _nuclei_wp_template_dirs():
    """Directory template WordPress nuclei (once already in-update).

    Return the list of directories that EXIST on disk, from:
      ~/nuclei-templates/http/vulnerabilities/wordpress/
      ~/nuclei-templates/http/exposures/wordpress/
    Empty if templates are not yet downloaded (needs `nuclei -update-templates`
    first) — the caller then uses the default fallback.
    """
    base = os.path.join(os.path.expanduser("~"), "nuclei-templates",
                        "http")
    dirs = []
    for sub in (os.path.join("vulnerabilities", "wordpress"),
                os.path.join("exposures", "wordpress")):
        path = os.path.join(base, sub)
        if os.path.isdir(path):
            dirs.append(path)
    return dirs


def _run_nuclei(lab_url, detected, throttle=False):
    """nuclei: ONLY WordPress templates.

    Spec #8: local lab = WITHOUT -rl (rate limit); -rl 10 only if
    throttle=True (remote lab). If the WordPress template directory exists
    (vulnerabilities + exposures), use -t to each directory that;
    if not yet exists (template not yet in-update), fallback to
    -t http/technologies/wordpress/ as previously — scan still
    running, not error.
    """
    argv = ["nuclei", "-u", lab_url]
    wp_dirs = _nuclei_wp_template_dirs()
    if wp_dirs:
        for path in wp_dirs:
            argv += ["-t", path]
    else:
        argv += ["-t", "http/technologies/wordpress/"]
    if throttle:
        argv += ["-rl", "10"]
    argv += ["-silent"]
    return argv


def _semgrep_ruleset_path():
    """Ruleset path data/semgrep-wp.yml (None if the file is not yet present)."""
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(repo_root, "data", "semgrep-wp.yml")
    return path if os.path.isfile(path) else None


def _run_semgrep(root_dir):
    """semgrep with ruleset wp-audit against CODE plugin (not lab).

    Return argv or None if root_dir / ruleset is not present
    (caller changing it so "skipped" with reason).
    """
    if not root_dir or not os.path.isdir(root_dir):
        return None
    ruleset = _semgrep_ruleset_path()
    if ruleset is None:
        return None
    return ["semgrep", "--config", ruleset, "--json", "--quiet",
            "--timeout", "30", root_dir]


def _run_ffuf(lab_url, detected, static_summary, audit_dir,
              wordlist=None, throttle=False):
    """ffuf against REST/AJAX endpoints from the static summary.

    - `wordlist`: path wordlist result harvest (wordlists.py) if present;
      if None, use _wordlist_path() (repo -> SecLists -> inline).
    - Spec #8: local lab = WITHOUT rate limit (-t/-rate only if
      throttle=True, namely lab remote via --allow-remote-lab).
    """
    if not wordlist:
        wordlist, _inline = _wordlist_path(audit_dir)
    targets = _rest_targets(lab_url, static_summary)
    # One target per call (rule: one tool per call) —
    # first target used here; other targets repeat the caller if
    # intended (run_stage3 is called once per tool, so take target 1).
    argv = ["ffuf", "-u", targets[0], "-w", wordlist,
            "-mc", "200,301,302,403"]
    if throttle:
        argv += ["-t", "1", "-rate", "10"]
    argv += ["-timeout", "5", "-o", os.path.join(audit_dir,
                                                "stage3-ffuf.json"),
             "-of", "json", "-s"]
    return argv


def _run_sqlmap(suspected_sqli):
    """sqlmap ONLY if suspected_sqli is given (URL+parameter)."""
    if not suspected_sqli:
        return None
    url = suspected_sqli.get("url")
    param = suspected_sqli.get("parameter")
    if not url or not param:
        return None
    return ["sqlmap", "-u", url, "-p", param, "--batch",
            "--level", "1", "--risk", "1", "--threads", "1"]


def _run_light(name, lab_url, audit_dir):
    """Lightweight command for the remaining tools (one lab target, timeout
    strict, rate limit). Return argv or None if not
    relevant."""
    if name == "nikto":
        return ["nikto", "-h", lab_url, "-Tuning", "1", "-maxtime", "60s"]
    if name == "whatweb":
        return ["whatweb", lab_url]
    if name == "wafw00f":
        return ["wafw00f", lab_url]
    if name == "gobuster":
        wordlist, _inline = _wordlist_path(audit_dir)
        return ["gobuster", "dir", "-u", lab_url, "-w", wordlist,
                "-t", "5", "-q", "--timeout", "5s"]
    if name == "nmap":
        host = urllib.parse.urlparse(lab_url).hostname or "127.0.0.1"
        return ["nmap", "-sV", "-p", "80,443,8080", host]
    if name == "dirsearch":
        return ["dirsearch", "-u", lab_url, "-t", "5", "--max-time", "60",
                "-q"]
    return None


def _redact_argv(argv):
    """Copy of argv with secret values redacted for stage3.json.

    When this is redacted: the value after --api-token (WPScan token).
    The token MUST NOT be stored in the report file.
    """
    out = []
    hide_next = False
    for arg in argv or []:
        if hide_next:
            out.append("***")
            hide_next = False
        elif arg == "--api-token":
            out.append(arg)
            hide_next = True
        else:
            out.append(arg)
    return out


def _resolve_root_dir(static_summary, audit_dir):
    """Take the plugin root_dir from static_summary (relative to audit_dir
    if not absolute). Return the absolute path or None."""
    if not static_summary:
        return None
    root = static_summary.get("root_dir")
    if not root:
        return None
    if not os.path.isabs(root):
        root = os.path.join(audit_dir, root)
    root = os.path.abspath(root)
    return root if os.path.isdir(root) else None


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def run_stage3(lab_url, audit_dir, static_summary=None, suspected_sqli=None,
               tools=None, throttle=None):
    """Run Stage 3 against lab local, write stage3.json.

    - `lab_url`: MUST be localhost — otherwise ValueError.
    - `audit_dir`: directory audit (created if not yet exists); stage3.json
      written here.
    - `static_summary`: dict result static.analyze() (optional) — used
      for target ffuf and slug wpscan.
    - `suspected_sqli`: dict {"url", "parameter"} from a static finding
      (optional) — sqlmap ONLY runs if this is given.
    - `tools`: list of tool names to run (default: all TOOL_DEFS).
    - `throttle`: None = automatic — False for the local lab (WITHOUT
      rate limit, spec #8: lab in localhost does not need to throttling),
      True if --allow-remote-lab is used (safety: remote lab
      automatic in-throttle + already present confirmation prompt in CLI).
    - Return a dict identical to the contents of stage3.json.
    - A tool that is not present -> "skipped" with a reason, not an error.
    - WPScan: AUTO-SKIP if there is none token configured (free tier
      WPScan only 25 req/day) — one line note, not error.
    - Scanner leads NEVER automatically become findings — all results
      with status "lead" and must confirmed probe Stage 2 first.
    """
    lab_url = _validate_lab_url(lab_url)
    throttle = _resolve_throttle(throttle)
    os.makedirs(audit_dir, exist_ok=True)
    started = datetime.now()
    t0 = time.time()

    names = list(tools) if tools else list(TOOL_DEFS)
    detected = detect_tools(names)

    # --- WPScan auto-skip (spec #8): check token in start Stage 3. -------
    # Token from env WPSCAN_TOKEN or file config tool; if there is none,
    # wpscan skipped with one line note (not error, not
    # prompt loop). Free tier WPScan only 25 request/day — do not
    # discard quota with attempt without token.
    wpscan_token = _resolve_wpscan_token()
    wpscan_skipped_no_token = ("wpscan" in names and not wpscan_token)

    # --- Step new (spec update #6, best-effort): harvest wordlist ---
    # If static_summary carries the plugin root_dir, harvest tokens from
    # code (route REST, action AJAX, option, shortcode, field form) for
    # used by ffuf. On failure -> wordlist_info is None, ffuf uses the fallback
    # normal; Stage 3 NEVER crashes because step this.
    root_dir = _resolve_root_dir(static_summary, audit_dir)
    wordlist_info = None
    harvested_wordlist = None
    if root_dir:
        try:
            from . import wordlists as wordlists_mod
            wordlist_info = wordlists_mod.harvest_wordlist(
                root_dir, audit_dir=audit_dir)
            if wordlist_info.get("count"):
                harvested_wordlist = wordlist_info["path"]
        except Exception as exc:  # best-effort: record, continue without harvest
            wordlist_info = {"count": 0, "path": None, "sources": {},
                             "error": "harvest wordlist failed: %s" % exc}

    results = []
    all_leads = []
    for name in names:
        info = detected.get(name, {})
        if not info.get("available"):
            results.append({
                "tool": name, "status": "skipped",
                "reason": info.get("reason") or "not available",
                "duration_seconds": 0.0, "command": None,
                "returncode": None, "output_excerpt": "", "leads": [],
            })
            continue

        # --- Build the command per tool (lightweight, lab-only) ----------------
        # Local lab = WITHOUT rate limit (spec #8). Throttling is only
        # active if throttle=True (remote lab via --allow-remote-lab).
        argv = None
        skip_reason = None
        if name == "wpscan" and wpscan_skipped_no_token:
            skip_reason = WPSCAN_NO_TOKEN_NOTE
        elif name == "wpscan":
            argv = _run_wpscan(lab_url, info, static_summary,
                               throttle=throttle, token=wpscan_token)
        elif name == "nuclei":
            argv = _run_nuclei(lab_url, info, throttle=throttle)
        elif name == "ffuf":
            argv = _run_ffuf(lab_url, info, static_summary, audit_dir,
                             wordlist=harvested_wordlist,
                             throttle=throttle)
        elif name == "semgrep":
            # semgrep scan CODE plugin (root_dir), not lab_url.
            argv = _run_semgrep(root_dir)
            if argv is None:
                if root_dir is None:
                    skip_reason = ("skipped: semgrep need root_dir "
                                   "plugin from static_summary")
                elif _semgrep_ruleset_path() is None:
                    skip_reason = ("skipped: ruleset "
                                   "data/semgrep-wp.yml not found")
                else:
                    skip_reason = "skipped: root_dir not found"
        elif name == "sqlmap":
            if not suspected_sqli:
                skip_reason = ("skipped: sqlmap only running if present "
                               "suspected_sqli (URL+parameter from "
                               "static finding)")
            else:
                argv = _run_sqlmap(suspected_sqli)
                if argv is None:
                    skip_reason = ("skipped: suspected_sqli not "
                                   "complete (need url + parameter)")
        else:
            argv = _run_light(name, lab_url, audit_dir)
            if argv is None:
                skip_reason = "skipped: not relevant for target this"

        if skip_reason:
            results.append({
                "tool": name, "status": "skipped", "reason": skip_reason,
                "duration_seconds": 0.0, "command": None,
                "returncode": None, "output_excerpt": "", "leads": [],
            })
            continue

        # --- Run one tool, parse output so leads ------------------
        returncode, stdout, stderr, duration = _run_tool(
            name, argv, timeout=DEFAULT_TOOL_TIMEOUT)
        output = (stdout or "") + ("\n" + stderr if stderr else "")
        # ffuf (-s, -of json) write result to FILE stage3-ffuf.json,
        # not stdout — read file that for parsing if present.
        if name == "ffuf":
            ffuf_out = os.path.join(audit_dir, "stage3-ffuf.json")
            try:
                with open(ffuf_out, "r", encoding="utf-8") as fh:
                    file_output = fh.read()
                if file_output.strip():
                    output = file_output
            except OSError:
                pass
        parser = _PARSERS.get(name, _parse_generic)
        try:
            leads = parser(name, lab_url, output)
        except Exception as exc:  # the parser must not fail the stage
            leads = []
            output += "\n[stage3] parser %s failed: %s" % (name, exc)
        if returncode == 124:
            status = "timeout"
            reason = ("timeout after %d second (max %d)"
                      % (DEFAULT_TOOL_TIMEOUT, MAX_TOOL_TIMEOUT))
        elif returncode == 127:
            status = "error"
            reason = "tool not found when run"
        elif returncode != 0 and not leads:
            # Many scanners exit non-zero when they find something OR
            # when failed — if no lead can be parsed, record it
            # as an error so it is not mistaken for clean.
            status = "error"
            reason = _t("exit_with_code", 'exit with code %d') % returncode
        else:
            status = "completed"
            reason = None
        all_leads.extend(leads)
        results.append({
            "tool": name, "status": status, "reason": reason,
            "duration_seconds": round(duration, 2),
            # Token (e.g. WPSCAN_TOKEN) redacted before being saved.
            "command": _redact_argv(argv), "returncode": returncode,
            "output_excerpt": output[:MAX_OUTPUT_EXCERPT],
            "leads": leads,
        })

    # --- Step new (spec update #6, best-effort): audit dep JS ------
    # If root_dir known, check library JS vendored via OSV API
    # (deps.py). Each vuln OSV = 1 lead. Failed/without network -> record
    # in stage3.json as skipped, NOT crash. Not tool scanner
    # network lab — not scan lab_url, only read code + OSV.
    deps_info = None
    deps_result = None
    if root_dir:
        try:
            from . import deps as deps_mod
            deps_result = deps_mod.audit_js_deps(root_dir)
            deps_leads = deps_mod.deps_to_leads(deps_result, lab_url)
            deps_info = {
                "libraries": deps_result.get("libraries") or [],
                "vulns_found": len(deps_result.get("vulns") or []),
                "error": deps_result.get("error"),
            }
            if deps_result.get("error"):
                results.append({
                    "tool": "deps-osv", "status": "skipped",
                    "reason": deps_result["error"],
                    "duration_seconds": 0.0, "command": None,
                    "returncode": None, "output_excerpt": "",
                    "leads": [],
                })
            else:
                all_leads.extend(deps_leads)
                results.append({
                    "tool": "deps-osv", "status": "completed",
                    "reason": None, "duration_seconds": 0.0,
                    "command": ["osv-api-query", "npm"],
                    "returncode": 0, "output_excerpt": "",
                    "leads": deps_leads,
                })
        except Exception as exc:  # best-effort: record, continue
            deps_info = {"libraries": [], "vulns_found": 0,
                         "error": "audit dep JS failed: %s" % exc}
            results.append({
                "tool": "deps-osv", "status": "skipped",
                "reason": deps_info["error"],
                "duration_seconds": 0.0, "command": None,
                "returncode": None, "output_excerpt": "", "leads": [],
            })

    # --- js-vuln-lib -> Stage 3 OSV mapping (v1.1 completion) --------
    # The JS bundle miner flags a shipped library version below its
    # offline safe floor as a js-vuln-lib static finding; the OSV
    # check above (deps.audit_js_deps) is the authoritative version
    # check for it. Map each finding to its OSV result so stage3.json
    # records what OSV actually said about that library+version
    # (confirmed-vulnerable / osv-clean / not-in-osv-scope /
    # osv-unchecked) instead of leaving the finding unmapped.
    # Best-effort: a mapping failure never fails Stage 3. When
    # root_dir is unknown, deps_result is None and every finding
    # maps to osv-unchecked ("OSV was not queried").
    js_vuln_lib_osv = []
    try:
        _js_findings = []
        if isinstance(static_summary, dict):
            _js_findings = [
                f for f in (static_summary.get("findings") or [])
                if isinstance(f, dict) and f.get("kind") == "js-vuln-lib"]
        if _js_findings:
            from . import deps as _deps_mod
            js_vuln_lib_osv = _deps_mod.js_vuln_lib_to_osv(
                _js_findings, deps_result)
    except Exception as exc:  # best-effort: record, continue
        js_vuln_lib_osv = [{
            "finding": "", "library": "", "version": "", "cve": "",
            "osv_status": "osv-unchecked", "osv_vulns": [],
            "note": "js-vuln-lib mapping failed: %s" % exc,
        }]

    finished = datetime.now()
    data = {
        "lab_url": lab_url,
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": finished.isoformat(timespec="seconds"),
        "duration_seconds": round(time.time() - t0, 2),
        "throttle": throttle,
        "wpscan_skipped_no_token": wpscan_skipped_no_token,
        "tools": detected,
        "results": results,
        "leads": all_leads,
        # New step in spec update #6 (best-effort, may be None).
        "wordlist": wordlist_info,
        "deps": deps_info,
        # js-vuln-lib findings mapped to their Stage 3 OSV result
        # (v1.1 completion; [] when no such finding exists).
        "js_vuln_lib_osv": js_vuln_lib_osv,
        "counts": {
            "tools_available": sum(1 for i in detected.values()
                                   if i.get("available")),
            "tools_skipped": sum(1 for r in results
                                 if r["status"] == "skipped"),
            "leads_total": len(all_leads),
            "leads_by_tool": dict(
                {
                    name: len([l for l in all_leads if l["tool"] == name])
                    for name in names
                },
                **({"deps-osv": len(
                    [l for l in all_leads if l["tool"] == "deps-osv"])}
                   if any(l["tool"] == "deps-osv" for l in all_leads)
                   else {})),
        },
        "_notes": ("Stage 3 only produce LEADS from scanner. "
                   "Scanner leads are NOT findings — confirm with a "
                   "Stage 2 probe first. Lead only may so finding "
                   "if probe Stage 2 confirms it in lab."),
    }
    with open(os.path.join(audit_dir, "stage3.json"), "w",
              encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    return data


# ---------------------------------------------------------------------------
# Snippet wiring argparse for coordinator (cli.py)
# ---------------------------------------------------------------------------
# Paste in build_parser() (cli.py), after parser.add_argument("--out"...):
#
#     parser.add_argument("--stage3", action="store_true",
#                         help="run Stage 3 (scanner external, "
#                              "leads only) after dynamic")
#     parser.add_argument("--stage3-tools", default=None,
#                         help="list tool Stage 3 separated comma, e.g. "
#                              "wpscan,nuclei (default: all that exists)")
#
# Paste in run_full_audit(), after Stage 4 (dynamic), before Stage 5:
#
#     # --- Stage 4b: Stage 3 (scanner external, leads only) -------------
#     if getattr(opts, "stage3", False) and not opts.static_only:
#         try:
#             from . import stage3 as stage3_mod
#             log_step(log_path, "stage3: scanner external to lab %s ..."
#                      % lab_url)
#             tools = None
#             if getattr(opts, "stage3_tools", None):
#                 tools = [t.strip() for t in
#                          opts.stage3_tools.split(",") if t.strip()]
#             suspected = None
#             for f in (static_data or {}).get("findings", []):
#                 if f.get("kind") in ("sink-sql", "sqli"):
#                     suspected = {"url": lab_url, "parameter": "id"}
#                     break
#             stage3_data = stage3_mod.run_stage3(
#                 lab_url, out_dir, static_summary=static_data,
#                 suspected_sqli=suspected, tools=tools)
#             log_step(log_path, "stage3 done: %d leads from %d tool"
#                      % (stage3_data["counts"]["leads_total"],
#                         stage3_data["counts"]["tools_available"]))
#         except ImportError:
#             log_step(log_path, "stage3 SKIPPED: module wpaudit.stage3 "
#                      "not yet available")
#         except Exception as exc:
#             log_step(log_path, "stage3 FAILED: %s" % exc)
#
# Also paste the standalone command in main() via _split_command() (optional):
#   wp-audit stage3 --out DIR [--lab-url URL] [--tools wpscan,nuclei]
#   -> stage3_mod.run_stage3(lab_url, out_dir, tools=tools)
#   -> print the leads summary + exit 0.


if __name__ == "__main__":
    import sys
    # Test fast manual (VM-only): python3 -m wpaudit.stage3 <lab_url> <dir>
    url = sys.argv[1] if len(sys.argv) > 1 else config.LAB_URL
    out = sys.argv[2] if len(sys.argv) > 2 else "audits/stage3-manual"
    data = run_stage3(url, out)
    print("Stage 3: %d leads, %d tool available, %d skipped"
          % (data["counts"]["leads_total"],
             data["counts"]["tools_available"],
             data["counts"]["tools_skipped"]))
    for lead in data["leads"]:
        print("  [%s] %s (probe: %s)" % (lead["tool"], lead["title"],
                                         lead["needs_probe"]))
