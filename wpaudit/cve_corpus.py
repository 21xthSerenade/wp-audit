"""wp-audit — CVE corpus: parse, classify, store and stream it.

Turns raw public CVE data (NVD API 2.0 pages, WPVulnerability plugin
files) into one deduplicated SQLite corpus the tool can query and
stream. The corpus is the source of truth for CVE mining: every probe,
payload and exploit generated from it keeps its CVE ID as provenance.

Design (simple English, so the user can learn from the code):
  * Parsing is streaming: one NVD page / one WPVuln file at a time,
    one record at a time — the whole corpus (~25,000 records) is never
    held in RAM. The target machine has about 3.5 GB of RAM; the
    corpus lives in SQLite on disk and is read back row by row.
  * Deduplication is by CVE ID. The same CVE appears in NVD, WPScan,
    Patchstack and Wordfence — those rows merge into one corpus entry
    and every source is kept in the ``sources`` JSON list.
  * Records with no CVE ID (some WPVuln entries only have a
    Patchstack/WPScan/Wordfence ID) still get stored under a stable
    ``WPV-<uuid>`` id, so no real vulnerability is dropped. The
    "CVEs mined" count only counts real ``CVE-...`` ids.
  * Classification is honest: a bug class comes from the CWE and from
    keywords in the description. When neither says anything useful the
    class is ``other`` and the tier is C (checklist only) — never a
    fabricated probe.
  * Tiering (see the wiki page CVE-mining-and-update-db):
      Tier A — a public proof of concept exists (a reference link to
        an exploit, or the description says "proof of concept").
        Becomes a full probe with a control pair.
      Tier B — bug class known AND an endpoint or a parameter was
        extracted from the description. Becomes a template probe.
      Tier C — minimal description only. Checklist entry, never a
        fabricated probe.

Public API:
  - parse_nvd_file(path) -> iterator of normalized dicts
  - parse_wpvuln_file(path) -> iterator of normalized dicts
  - classify_record(record) -> (bug_class, cwe, endpoint, param, tier)
  - build_corpus(nvd_dir, wpvuln_dir, db_path) -> counts dict
  - corpus_counts(db_path) -> counts dict
  - iter_records(db_path, bug_class=None, tier=None, slug=None)
      -> streaming iterator of dicts
  - cve_count(db_path) -> number of real CVE-... ids in the corpus
"""

import base64
import glob
import gzip
import json
import os
import re
import shutil
import sqlite3

__all__ = ["parse_nvd_file", "parse_wpvuln_file", "classify_record",
           "build_corpus", "corpus_counts", "iter_records", "cve_count",
           "BUG_CLASSES", "DB_FILENAME", "SOURCES_FILENAME"]

DB_FILENAME = "cve_corpus.sqlite3"
SOURCES_FILENAME = "cve_sources.json"

# The 15 bug classes of the mutation engine (wpaudit/mutations.py).
BUG_CLASSES = ("auth-bypass", "business-logic", "cache-poisoning",
               "csrf", "file-upload", "idor", "info-disclosure", "lfi",
               "open-redirect", "rce", "sqli", "ssrf", "ssti", "xss",
               "xxe")

# CWE -> bug class. Ordered: the first matching CWE wins.
CWE_TO_CLASS = {
    "CWE-79": "xss",
    "CWE-116": "xss",
    "CWE-89": "sqli",
    "CWE-352": "csrf",
    "CWE-22": "lfi",
    "CWE-23": "lfi",
    "CWE-73": "lfi",
    "CWE-434": "file-upload",
    "CWE-918": "ssrf",
    "CWE-94": "rce",
    "CWE-95": "rce",
    "CWE-78": "rce",
    "CWE-88": "rce",
    "CWE-200": "info-disclosure",
    "CWE-201": "info-disclosure",
    "CWE-359": "info-disclosure",
    "CWE-601": "open-redirect",
    "CWE-1336": "ssti",
    "CWE-611": "xxe",
    "CWE-776": "xxe",
    "CWE-862": "idor",
    "CWE-863": "idor",
    "CWE-284": "idor",
    "CWE-269": "auth-bypass",
    "CWE-287": "auth-bypass",
    "CWE-400": "cache-poisoning",
    "CWE-770": "cache-poisoning",
    "CWE-362": "business-logic",
    "CWE-367": "business-logic",
}

# Keyword (lowercase, searched in the description) -> bug class.
# Used when no CWE is present, or to refine a generic CWE.
KEYWORD_TO_CLASS = (
    ("cross-site scripting", "xss"),
    ("stored xss", "xss"),
    ("reflected xss", "xss"),
    ("sql injection", "sqli"),
    ("cross-site request forgery", "csrf"),
    ("csrf", "csrf"),
    ("path traversal", "lfi"),
    ("directory traversal", "lfi"),
    ("local file inclusion", "lfi"),
    ("remote file inclusion", "lfi"),
    ("file inclusion", "lfi"),
    ("arbitrary file upload", "file-upload"),
    ("unrestricted upload", "file-upload"),
    ("server-side request forgery", "ssrf"),
    ("ssrf", "ssrf"),
    ("remote code execution", "rce"),
    ("arbitrary code", "rce"),
    ("code injection", "rce"),
    ("command injection", "rce"),
    ("information disclosure", "info-disclosure"),
    ("sensitive information", "info-disclosure"),
    ("full path disclosure", "info-disclosure"),
    ("private post", "info-disclosure"),
    ("open redirect", "open-redirect"),
    ("server-side template injection", "ssti"),
    ("template injection", "ssti"),
    ("xml external entity", "xxe"),
    ("xxe", "xxe"),
    ("privilege escalation", "auth-bypass"),
    ("authentication bypass", "auth-bypass"),
    ("missing authorization", "idor"),
    ("improper authorization", "idor"),
    ("broken access control", "idor"),
    ("insecure direct object", "idor"),
    ("cache poisoning", "cache-poisoning"),
    ("race condition", "business-logic"),
)

# Description patterns that prove a record is about WordPress at all.
# NVD keywordSearch=wordpress also returns records that only mention
# WordPress in passing (a product that "integrates with WordPress").
_WP_PLUGIN_RE = re.compile(
    r"wordpress (plugin|theme)|plugin for wordpress|theme for wordpress",
    re.IGNORECASE)
_WP_PATH_RE = re.compile(r"\bwp-(admin|content|includes|json|login|ajax)",
                         re.IGNORECASE)

# Endpoint / parameter extraction from a description.
_PARAM_RE = re.compile(
    r"(?:via the|through the|the)\s+[\"'`\u2018\u2019]?"
    r"([A-Za-z0-9_\-\[\]]{2,40})[\"'`\u2018\u2019]?\s+parameters?",
    re.IGNORECASE)
# A superglobal read in PoC / advisory text: "$_POST['orderby']",
# "$_GET["id"]". ExploitDB PoCs name the vulnerable parameter this
# way; the prose patterns above do not match code.
_SUPERGLOBAL_RE = re.compile(
    r"\$_(?:GET|POST|REQUEST|FILES)\[\s*['\"]([A-Za-z0-9_\-]+)['\"]\s*\]")
# Enumerated style, very common in NVD text: "via the (1) redirect_to,
# text, popupurl, or popuptitle parameters to wp-login.php".
_ENUM_PARAM_RE = re.compile(
    r"via the\s+(?:\(\d+\)\s*)?[\"'`\u2018\u2019]?([A-Za-z0-9_\-]{2,40})"
    r"[\"'`\u2018\u2019]?\b[^.]{0,120}?"
    r"\bparameters?\s+to\s+([A-Za-z0-9_\-/\.]+\.php)",
    re.IGNORECASE)
_PHP_FILE_RE = re.compile(
    r"(?:to|in|via)\s+([A-Za-z0-9_\-/]+\.php)\b", re.IGNORECASE)
_ACTION_RE = re.compile(
    r"wp_ajax_(?:nopriv_)?([A-Za-z0-9_\-]*[A-Za-z0-9])", re.IGNORECASE)
# A prefixed nopriv hook written with the plugin's own prefix, e.g.
# "the `wu_ajax_nopriv_wu_validate_form` AJAX handler": the WordPress
# hook is wp_ajax_nopriv_<action>, so the action is the trailing part.
_PREFIXED_ACTION_RE = re.compile(
    r"[A-Za-z0-9_]+_ajax_nopriv_([A-Za-z0-9_\-]+)", re.IGNORECASE)
# An AJAX action named in prose: "the 'add_image_to_library' AJAX
# action", "via the bitforms_trigger_workflow AJAX action". The quoted
# name is the action itself (no wp_ajax_ prefix in the text).
_AJAX_ACTION_RE = re.compile(
    r"[\"'`\u2018\u2019]?([A-Za-z0-9_\-]{3,60})[\"'`\u2018\u2019]?\s+AJAX action",
    re.IGNORECASE)
# A handler function/method named in prose: "via the
# 'qcld_openai_upload_pagetraining_file' function", "on the
# 'call_webhook' method of the Automator_Send_Webhook class". The name
# must be snake_case (contain an underscore): bare English words such
# as "update" are not handler names. A trailing _callback is stripped
# by the caller — WordPress convention names the AJAX action after the
# handler minus that suffix — and the probe notes record the
# derivation so an auditor can verify it against the plugin source.
_FUNCTION_RE = re.compile(
    r"(?:via|on|in|through|of)\s+the\s+[\"'`\u2018\u2019]?"
    r"([a-z][a-z0-9_]*_[a-z0-9_]{1,58})[\"'`\u2018\u2019]?\s+"
    r"(?:function|method)\b",
    re.IGNORECASE)
# A shortcode named in prose: "via the 'article_builder_generate_data'
# shortcode", "the plugin's 'text_prompter' shortcode", "a malicious
# [wpie_function] shortcode". The name must be quoted, bracketed, or
# contain an underscore: an unquoted plain word before "shortcode" is
# usually a stopword or adjective ("the shortcode", "a two-stage
# shortcode check"), not a name.
_SHORTCODE_RE = re.compile(
    r"(?:[\"'`\u2018\u2019]([A-Za-z0-9_\-]{2,40})[\"'`\u2018\u2019]"
    r"|\[([A-Za-z0-9_\-]{2,40})\]"
    r"|([A-Za-z0-9_]*_[A-Za-z0-9_\-]{1,39}))\s+shortcode",
    re.IGNORECASE)
# A versioned REST route named without its /wp-json prefix: "registers
# the /webhook/v2/order_info/ route". WordPress serves REST routes
# under /wp-json, so the prefix is added by the caller.
_BARE_ROUTE_RE = re.compile(
    r"(?:registers?\s+the|the)\s+(/[A-Za-z0-9_\-/]+v\d+"
    r"(?:/[A-Za-z0-9_\-/]*)?/?)\s+route",
    re.IGNORECASE)
_ROUTE_RE = re.compile(r"(/wp-json/[A-Za-z0-9_\-/\{\}]+)", re.IGNORECASE)
_ADMIN_RE = re.compile(r"(/wp-admin/[A-Za-z0-9_\-/\.\?=&]+)",
                       re.IGNORECASE)
_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
# Proof-of-concept evidence: only a literal "proof of concept" phrase
# or a reference link to a public exploit host counts. The bare word
# "exploit" in NVD prose ("allows attackers to exploit...") does NOT.
_POC_PHRASE_RE = re.compile(r"proof of concept", re.IGNORECASE)
_POC_LINK_RE = re.compile(
    r"exploit-db\.com|exploitdb|packetstormsecurity|0day\.today"
    r"|github\.com/[^ ]*(poc|exploit)",
    re.IGNORECASE)


def _english_description(cve):
    """The English description of one NVD ``cve`` dict."""
    for item in cve.get("descriptions") or []:
        if item.get("lang") == "en":
            return item.get("value") or ""
    return ""


def _nvd_cvss(cve):
    """Best CVSS base score of one NVD ``cve`` dict (3.1, 3.0, then 2.0)."""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = (entries[0] or {}).get("cvssData") or {}
            score = data.get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
    return None


def _nvd_cwe(cve):
    """First CWE id of one NVD ``cve`` dict (``CWE-79`` style, or None)."""
    for weak in cve.get("weaknesses") or []:
        for item in weak.get("description") or []:
            value = (item.get("value") or "").strip()
            if value.upper().startswith("CWE-"):
                return value.upper()
    return None


def _nvd_is_wordpress(cve, description):
    """True when an NVD record is really about WordPress core/plugin/theme."""
    if _WP_PLUGIN_RE.search(description):
        return True
    if _WP_PATH_RE.search(description) and "wordpress" in description.lower():
        return True
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = (match.get("criteria") or "").lower()
                if "wordpress" in criteria:
                    return True
    return False


def _severity(cvss):
    """CVSS score -> Critical / High / Medium / Low / None."""
    if cvss is None:
        return None
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    return "Low"


def _is_ajax_handler(description, name):
    """True when a function named in prose is plausibly an AJAX handler.

    A bare function name is not an endpoint on its own: the same name
    can be a REST handler, a webhook listener, or a hook callback.
    Only derive a ``wp_ajax_`` action when at least one AJAX signal
    holds: the name ends in ``_callback`` (the WordPress convention
    for ``wp_ajax_<action>`` handlers), the name itself contains
    ``ajax``, or the description mentions AJAX at all. Without a
    signal the endpoint stays empty — the record is not promoted.
    """
    lowered = description.lower()
    return (name.endswith("_callback")
            or "ajax" in name.lower()
            or "ajax" in lowered)


def _extract_endpoint_param(description):
    """Best-effort (endpoint, param) from a CVE description.

    Returns ("", "") when nothing recognizable is present — the caller
    must not invent values. Endpoint is a REST route, an admin path or
    an ajax action name; param is a parameter name. A handler function
    named in prose yields a derived ``wp_ajax_<action>`` endpoint only
    when an AJAX signal holds (see ``_is_ajax_handler``): the
    WordPress convention that the action is the handler name minus a
    trailing ``_callback``. Callers that build probes from it must
    record the derivation in the probe notes.
    """
    endpoint = ""
    param = ""
    match = _ROUTE_RE.search(description)
    if match:
        endpoint = match.group(1)
    elif _AJAX_ACTION_RE.search(description):
        name = _AJAX_ACTION_RE.search(description).group(1)
        # The prose sometimes already carries the hook prefix
        # ("the wp_ajax_nopriv_X action") — strip it before adding
        # our own, so the endpoint never becomes wp_ajax_wp_ajax_*.
        for prefix in ("wp_ajax_nopriv_", "wp_ajax_"):
            if name.startswith(prefix):
                name = name[len(prefix):]
                break
        endpoint = "wp_ajax_" + name
    elif _ACTION_RE.search(description):
        endpoint = "wp_ajax_" + _ACTION_RE.search(description).group(1)
    elif _PREFIXED_ACTION_RE.search(description):
        endpoint = ("wp_ajax_"
                    + _PREFIXED_ACTION_RE.search(description).group(1))
    else:
        match = _FUNCTION_RE.search(description)
        if match and _is_ajax_handler(description, match.group(1)):
            name = match.group(1)
            if name.endswith("_callback"):
                name = name[:-len("_callback")]
            endpoint = "wp_ajax_" + name
        else:
            match = _SHORTCODE_RE.search(description)
            if match:
                name = (match.group(1) or match.group(2)
                        or match.group(3))
                endpoint = "shortcode:" + name
            else:
                match = _BARE_ROUTE_RE.search(description)
                if match:
                    endpoint = "/wp-json" + match.group(1)
                else:
                    match = _ADMIN_RE.search(description)
                    if match:
                        endpoint = match.group(1)
    if endpoint in ("wp_ajax_nopriv", "wp_ajax_"):
        # A bare hook prefix ("registered with wp_ajax_nopriv_ hooks")
        # names no action; it is not an endpoint.
        endpoint = ""
    match = _ENUM_PARAM_RE.search(description)
    if match:
        param = match.group(1)
        if not endpoint:
            endpoint = match.group(2)
    if not param:
        match = _PARAM_RE.search(description)
        if match:
            param = match.group(1)
    if not param:
        # A superglobal read names the parameter directly.
        match = _SUPERGLOBAL_RE.search(description)
        if match:
            param = match.group(1)
    if not endpoint:
        match = _PHP_FILE_RE.search(description)
        if match:
            endpoint = match.group(1)
    return endpoint, param


def classify_record(record):
    """Classify one normalized record.

    Returns (bug_class, cwe, endpoint, param, tier). ``bug_class`` is
    one of BUG_CLASSES or ``other``; ``tier`` is A, B or C. Nothing is
    fabricated: unknown fields stay empty.
    """
    description = record.get("description") or ""
    text = description.lower()
    cwe = record.get("cwe") or ""
    if not cwe:
        found = re.search(r"CWE-\d+", description, re.IGNORECASE)
        if found:
            cwe = found.group(0).upper()
    bug_class = CWE_TO_CLASS.get(cwe)
    if not bug_class:
        for keyword, cls in KEYWORD_TO_CLASS:
            if keyword in text:
                bug_class = cls
                break
    if not bug_class:
        bug_class = "other"
    endpoint, param = _extract_endpoint_param(description)
    has_poc = bool(_POC_PHRASE_RE.search(description))
    if not has_poc:
        for source in record.get("sources") or []:
            link = source.get("link") or ""
            if _POC_LINK_RE.search(link):
                has_poc = True
                break
    if has_poc:
        tier = "A"
    elif bug_class != "other" and (endpoint or param):
        tier = "B"
    else:
        tier = "C"
    return bug_class, cwe, endpoint, param, tier


def parse_nvd_file(path):
    """Yield normalized records from one NVD API 2.0 page file.

    Records that are not really about WordPress are skipped (counted
    in the caller via the returned ``skipped`` — see build_corpus).
    Each record: {id, slug, plugin_name, title, description, cwe,
    cvss, published, fixed_version, sources}.
    """
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    for item in data.get("vulnerabilities") or []:
        cve = item.get("cve") or {}
        cve_id = cve.get("id") or ""
        if not cve_id:
            continue
        description = _english_description(cve)
        if not _nvd_is_wordpress(cve, description):
            yield {"id": cve_id, "skipped": True}
            continue
        refs = []
        for ref in cve.get("references") or []:
            refs.append({"db": "nvd", "id": cve_id,
                         "link": ref.get("url") or ""})
        yield {
            "id": cve_id,
            "slug": "",
            "plugin_name": "",
            "title": description[:160],
            "description": description,
            "cwe": _nvd_cwe(cve),
            "cvss": _nvd_cvss(cve),
            "published": (cve.get("published") or "")[:10],
            "fixed_version": "",
            "sources": refs or [{"db": "nvd", "id": cve_id, "link": ""}],
        }


def parse_wpvuln_file(path):
    """Yield normalized records from one WPVulnerability plugin file.

    The file holds one plugin record with a ``vulnerability`` list.
    Each vulnerability carries its own source list; the CVE id is the
    first source id matching CVE-... — otherwise a stable
    ``WPV-<uuid>`` id is used so the record is still stored.
    """
    slug = os.path.splitext(os.path.basename(path))[0]
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    plugin = data.get("data") or {}
    plugin_name = plugin.get("name") or slug
    slug = (plugin.get("plugin") or slug).strip()
    for vuln in plugin.get("vulnerability") or []:
        sources = []
        cve_id = None
        for source in vuln.get("source") or []:
            sid = source.get("id") or ""
            name = source.get("name") or ""
            link = source.get("link") or ""
            db = "wpvuln"
            low = link.lower()
            if "patchstack.com" in low:
                db = "patchstack"
            elif "wpscan.com" in low:
                db = "wpscan"
            elif "wordfence.com" in low:
                db = "wordfence"
            elif "cve.org" in low or "nvd.nist.gov" in low:
                db = "nvd"
            sources.append({"db": db, "id": sid, "link": link,
                            "name": name,
                            "description": source.get("description") or "",
                            "date": source.get("date") or ""})
            if cve_id is None:
                match = _CVE_RE.search(sid)
                if match:
                    cve_id = match.group(0).upper()
        if cve_id is None:
            for source in sources:
                match = _CVE_RE.search(source.get("description") or "")
                if match:
                    cve_id = match.group(0).upper()
                    break
        record_id = cve_id or ("WPV-" + (vuln.get("uuid") or "")[:12])
        operator = vuln.get("operator") or {}
        fixed = operator.get("max_version") or ""
        # The richest description wins: a source description that
        # mentions a parameter or an endpoint beats the bare title.
        description = ""
        for source in sources:
            text = source.get("description") or ""
            if len(text) > len(description):
                description = text
        if not description:
            description = vuln.get("name") or ""
        yield {
            "id": record_id,
            "slug": slug,
            "plugin_name": plugin_name,
            "title": vuln.get("name") or record_id,
            "description": description,
            "cwe": None,
            "cvss": None,
            "published": "",
            "fixed_version": fixed,
            "sources": sources,
        }


def _data_dir(data_dir=None):
    if data_dir:
        return data_dir
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data")


def _db_path(data_dir=None):
    return os.path.join(_data_dir(data_dir), DB_FILENAME)


def _cache_db_path(db_path):
    """Fallback location for the unpacked corpus when the data dir is read-only."""
    cache_dir = os.path.join(os.path.expanduser("~"), ".cache", "wp-audit")
    return os.path.join(cache_dir, os.path.basename(db_path))


def _unpack_snapshot(db_path, target):
    """Unpack the shipped snapshot into target; True on success.

    Tries data/cve_corpus.sqlite3.gz first, then the base64-encoded
    snapshot data/cve_corpus.sqlite3.gz.b64 — the form the repo ships,
    because the push path only accepts UTF-8 text files — either as one
    file or as numbered chunks (.part00, .part01, ...) that are
    concatenated in order.
    """
    tmp_path = target + ".tmp"
    try:
        gz_path = db_path + ".gz"
        b64_path = gz_path + ".b64"
        if os.path.exists(gz_path):
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with gzip.open(gz_path, "rb") as src, open(tmp_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
        elif os.path.exists(b64_path) or os.path.exists(b64_path + ".part00"):
            if os.path.exists(b64_path):
                with open(b64_path, "r", encoding="ascii") as fh:
                    b64_text = fh.read()
            else:
                chunks = []
                index = 0
                while True:
                    part = "%s.part%02d" % (b64_path, index)
                    if not os.path.exists(part):
                        break
                    with open(part, "r", encoding="ascii") as fh:
                        chunks.append(fh.read())
                    index += 1
                b64_text = "".join(chunks)
            gz_bytes = base64.b64decode(b64_text)
            plain = gzip.decompress(gz_bytes)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(tmp_path, "wb") as dst:
                dst.write(plain)
        else:
            return False
        os.replace(tmp_path, target)
        return True
    except (OSError, ValueError, EOFError):
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        return False


def _ensure_db(db_path):
    """Return the usable corpus path, unpacking the shipped snapshot if needed.

    The repo ships data/cve_corpus.sqlite3.gz.b64 (base64 of the gzipped
    SQLite corpus, small); the plain .sqlite3 is generated on first use
    and never committed. If the data dir is not writable, the snapshot
    is unpacked into the user cache dir instead. Readers that cannot
    find any snapshot form get db_path back unchanged and behave as if
    the corpus were empty.

    ``db_path`` of None means the default shipped corpus
    (``_db_path()``) — callers that have no path to pass use None.
    """
    if db_path is None:
        db_path = _db_path()
    if os.path.exists(db_path):
        return db_path
    if not (os.path.exists(db_path + ".gz")
            or os.path.exists(db_path + ".gz.b64")
            or os.path.exists(db_path + ".gz.b64.part00")):
        return db_path
    for target in (db_path, _cache_db_path(db_path)):
        if os.path.exists(target):
            return target
        if _unpack_snapshot(db_path, target):
            return target
    return db_path


_SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
  cve_id TEXT PRIMARY KEY,
  slug TEXT,
  plugin_name TEXT,
  title TEXT,
  description TEXT,
  bug_class TEXT,
  cwe TEXT,
  endpoint TEXT,
  param TEXT,
  severity TEXT,
  cvss REAL,
  published TEXT,
  fixed_version TEXT,
  tier TEXT,
  sources TEXT
);
CREATE INDEX IF NOT EXISTS idx_cves_slug ON cves(slug);
CREATE INDEX IF NOT EXISTS idx_cves_class ON cves(bug_class);
CREATE INDEX IF NOT EXISTS idx_cves_tier ON cves(tier);
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT
);
"""


def build_corpus(nvd_dir, wpvuln_dir, db_path):
    """Build (or rebuild) the SQLite corpus from raw fetch directories.

    Streams both sources one record at a time and commits in batches
    of 1,000. Returns a counts dict:
    {total, cve_ids, wpvuln_only, skipped_non_wordpress,
     tiers: {A, B, C}, classes: {class: n}, sources: {db: n},
     slugs: {slug: n}}.
    """
    if os.path.exists(db_path):
        os.remove(db_path)
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(_SCHEMA)
        counts = {"total": 0, "cve_ids": 0, "wpvuln_only": 0,
                  "skipped_non_wordpress": 0,
                  "tiers": {"A": 0, "B": 0, "C": 0},
                  "classes": {}, "sources": {}, "slugs": {}}
        seen = set()

        def _store(record):
            record_id = record["id"]
            if record_id in seen:
                # Merge: keep the new sources on the existing row, and
                # fill in a slug / plugin name / fixed version when the
                # stored row has none (NVD rows carry no slug; the
                # WPVuln row for the same CVE does).
                row = conn.execute(
                    "SELECT sources, slug, plugin_name, fixed_version"
                    " FROM cves WHERE cve_id = ?",
                    (record_id,)).fetchone()
                if row:
                    try:
                        old = json.loads(row[0] or "[]")
                    except ValueError:
                        old = []
                    have = {(s.get("db"), s.get("id")) for s in old}
                    for source in record.get("sources") or []:
                        key = (source.get("db"), source.get("id"))
                        if key not in have:
                            old.append(source)
                            have.add(key)
                    conn.execute(
                        "UPDATE cves SET sources = ?,"
                        " slug = CASE WHEN slug = '' THEN ? ELSE slug END,"
                        " plugin_name = CASE WHEN plugin_name = '' THEN ?"
                        " ELSE plugin_name END,"
                        " fixed_version = CASE WHEN fixed_version = ''"
                        " THEN ? ELSE fixed_version END"
                        " WHERE cve_id = ?",
                        (json.dumps(old), record.get("slug") or "",
                         record.get("plugin_name") or "",
                         record.get("fixed_version") or "", record_id))
                return
            seen.add(record_id)
            bug_class, cwe, endpoint, param, tier = classify_record(record)
            conn.execute(
                "INSERT INTO cves (cve_id, slug, plugin_name, title,"
                " description, bug_class, cwe, endpoint, param, severity,"
                " cvss, published, fixed_version, tier, sources)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (record_id, record.get("slug") or "",
                 record.get("plugin_name") or "",
                 record.get("title") or "",
                 record.get("description") or "",
                 bug_class, cwe or "", endpoint, param,
                 _severity(record.get("cvss")), record.get("cvss"),
                 record.get("published") or "",
                 record.get("fixed_version") or "", tier,
                 json.dumps(record.get("sources") or [])))
            counts["total"] += 1
            if record_id.startswith("CVE-"):
                counts["cve_ids"] += 1
            else:
                counts["wpvuln_only"] += 1
            counts["tiers"][tier] += 1
            counts["classes"][bug_class] = \
                counts["classes"].get(bug_class, 0) + 1
            for source in record.get("sources") or []:
                db = source.get("db") or "unknown"
                counts["sources"][db] = counts["sources"].get(db, 0) + 1
            slug = record.get("slug") or ""
            if slug:
                counts["slugs"][slug] = counts["slugs"].get(slug, 0) + 1

        nvd_files = sorted(glob.glob(os.path.join(nvd_dir, "*.json")))
        for path in nvd_files:
            for record in parse_nvd_file(path):
                if record.get("skipped"):
                    counts["skipped_non_wordpress"] += 1
                    continue
                _store(record)
            conn.commit()
        wpvuln_files = sorted(glob.glob(os.path.join(wpvuln_dir, "*.json")))
        for path in wpvuln_files:
            for record in parse_wpvuln_file(path):
                _store(record)
            conn.commit()
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
            ("built_from", json.dumps({
                "nvd_files": len(nvd_files),
                "wpvuln_files": len(wpvuln_files)})))
        conn.commit()
        return counts
    finally:
        conn.close()


def corpus_counts(db_path):
    """Counts of the corpus at db_path (no full load — SQL aggregates)."""
    db_path = _ensure_db(db_path)
    if not os.path.exists(db_path):
        return {"total": 0, "cve_ids": 0, "tiers": {}, "classes": {},
                "exists": False}
    conn = sqlite3.connect(db_path)
    try:
        total = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
        cve_ids = conn.execute(
            "SELECT COUNT(*) FROM cves WHERE cve_id LIKE 'CVE-%'"
            ).fetchone()[0]
        tiers = dict(conn.execute(
            "SELECT tier, COUNT(*) FROM cves GROUP BY tier").fetchall())
        classes = dict(conn.execute(
            "SELECT bug_class, COUNT(*) FROM cves GROUP BY bug_class"
            ).fetchall())
        return {"total": total, "cve_ids": cve_ids, "tiers": tiers,
                "classes": classes, "exists": True}
    finally:
        conn.close()


def cve_count(db_path):
    """Number of real CVE-... ids in the corpus (the "CVEs mined" number)."""
    return corpus_counts(db_path).get("cve_ids", 0)


def iter_records(db_path, bug_class=None, tier=None, slug=None):
    """Stream corpus rows as dicts, optionally filtered.

    A generator — rows are fetched one at a time, so callers can
    process tens of thousands of records without loading them all.

    ``db_path`` of None means the default shipped corpus
    (``_db_path()``) — callers that have no path to pass (compare.py,
    the duplicate check) get real rows instead of a TypeError from
    ``os.path.exists(None)``.
    """
    if db_path is None:
        db_path = _db_path()
    db_path = _ensure_db(db_path)
    if not os.path.exists(db_path):
        return
    query = ("SELECT cve_id, slug, plugin_name, title, description,"
             " bug_class, cwe, endpoint, param, severity, cvss,"
             " published, fixed_version, tier, sources FROM cves")
    clauses = []
    params = []
    if bug_class:
        clauses.append("bug_class = ?")
        params.append(bug_class)
    if tier:
        clauses.append("tier = ?")
        params.append(tier)
    if slug:
        clauses.append("slug = ?")
        params.append(slug)
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY cve_id"
    conn = sqlite3.connect(db_path)
    try:
        for row in conn.execute(query, params):
            yield {
                "id": row[0], "slug": row[1], "plugin_name": row[2],
                "title": row[3], "description": row[4],
                "bug_class": row[5], "cwe": row[6], "endpoint": row[7],
                "param": row[8], "severity": row[9], "cvss": row[10],
                "published": row[11], "fixed_version": row[12],
                "tier": row[13],
                "sources": json.loads(row[14] or "[]"),
            }
    finally:
        conn.close()
