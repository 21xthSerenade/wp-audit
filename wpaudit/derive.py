"""wp-audit — derivation pipeline: rebuild every derived artifact
from the CVE corpus.

The corpus (``data/cve_corpus.sqlite3``) is the single source of
truth. Everything else is DERIVED from it, and ``wp-audit updatedb
--refresh`` re-derives all four after a successful corpus rebuild,
so the four grow together:

  * probes    — ``data/probe_library.json`` (+ the shipped
    ``probe_library.json.gz.b64`` snapshot): the template probes
    (carried forward — they do not depend on the corpus) plus
    CVE-mined probes (one per Tier A/B record whose CWE maps to a
    library template; see ``mine_cve_probes``) plus Tier C
    promotion probes (``promote_tierc``) plus the hand-curated
    probes (carried forward by id — they are grounded in specific
    CVEs and never regenerated).
  * payloads  — ``data/canaries.json``: the template entries are
    carried forward; the CVE entry (``WP-AUDIT-CANARY-CVE``) is
    rebuilt from the 40 most common (bug class, parameter) pairs in
    Tier A/B records (see ``build_cve_payload_entry``).
  * exploits  — no artifact file of its own: the count is
    ``exploits.count_exploits()`` over templates x contexts x
    parameter values. The parameter values live in
    ``data/exploit_param_values.json`` (code defaults + the most
    common real endpoints / parameter names from Tier A/B records;
    see ``build_param_values``). New real values grow the count.
  * vectors   — ``data/attack_matrix.json``: the corpus bug classes
    are scanned against the matrix; a class with Tier A/B CVEs and
    real probes but no covering vector gains a vector entry grounded
    in its top CVE (see ``derive_vectors``). Classes that must never
    get a vector (``NO_VECTOR_CLASSES``) are reported, not added.

Rules the derivation follows:
  * Never fabricate: every derived probe, payload and vector carries
    a real endpoint / parameter / CVE from the corpus. Records that
    do not meet the bar are counted as skipped, never invented.
  * Monotonic: a derivation never shrinks a count (param values are
    a union of the old additions and the new ones, capped; probes
    are only appended; vectors are only added). ``derive_all``
    verifies this before anything is swapped.
  * Atomic: ``derive_all`` builds everything in a staging directory
    and verifies it there. ``updatedb`` swaps the staged files into
    place only after the whole derivation succeeded, with a backup
    so a failed swap rolls back. A failed derivation or a failed
    swap leaves the previous corpus AND the previous derived data
    untouched.

Pure functions where possible (no network, no lab access): the
derivation reads the corpus DB and the current data files, and
writes only into the staging directory it is given.
"""

import base64
import copy
import gzip
import json
import os
import re
import sqlite3
import urllib.parse

try:
    from . import cve_corpus as corpus_mod
    from . import cve_probe as cve_probe_mod
    from . import exploits as exploits_mod
    from . import exploitdb_mine as exploitdb_mod
except ImportError:  # used as a loose module
    import cve_corpus as corpus_mod
    import cve_probe as cve_probe_mod
    import exploits as exploits_mod
    import exploitdb_mine as exploitdb_mod

__all__ = [
    "count_derived", "derive_all", "verify_shipped",
    "mine_cve_probes", "promote_tierc", "build_controls",
    "build_cve_payload_entry", "build_param_values",
    "derive_vectors", "pack_probe_snapshot", "pack_corpus_parts",
]

# --- file names (inside the data directory) ---------------------------
PROBE_LIBRARY_FILENAME = "probe_library.json"
PROBE_SNAPSHOT_FILENAME = "probe_library.json.gz.b64"
PROBE_CONTROLS_FILENAME = "probe_controls.json"
CORPUS_PARTS_PREFIX = "cve_corpus.sqlite3.gz.b64"
MATRIX_FILENAME = "attack_matrix.json"
CANARIES_FILENAME = "canaries.json"
PARAM_VALUES_FILENAME = "exploit_param_values.json"
INTEGRITY_FILENAME = "integrity.json"

# Snapshot chunk size (matches the shipped corpus parts).
CORPUS_CHUNK_SIZE = 1947226

# --- derivation caps ---------------------------------------------------
# Param / endpoint values are the code defaults plus corpus additions,
# capped so the exploit count stays bounded (test_spec10 caps the
# total at 200,000; 16 params x 10 endpoints gives at most 134,400).
MAX_PARAMS_TOTAL = 16
MAX_ENDPOINTS_TOTAL = 10
# CVE payload entry: one payload per (bug class, parameter) pair.
CVE_PAYLOAD_COUNT = 40
# A new vector lists at most this many representative probes.
MAX_VECTOR_PROBES = 10

# Parameter names the extractor sometimes invents from prose
# ("via the GET parameter", "user-supplied input") — never real
# parameter names, so they are not added to the exploit values.
_PARAM_ARTIFACTS = frozenset({"GET", "POST", "user-supplied",
                              "user_supplied"})

# Corpus classes that must never gain a matrix vector:
# "other" is not a bug class (unclassifiable records), and open
# redirect is out of scope for Patchstack (never-submit NS-18 —
# cve_probe.py marks CWE-601 out of scope on purpose).
NO_VECTOR_CLASSES = frozenset({"other", "open-redirect"})

# Corpus bug class -> matrix bug_class names that cover it. A corpus
# class is "covered" when any of its aliases appears in any vector's
# bug_classes. (The two vocabularies differ: the corpus says "xss",
# the matrix says "stored-xss" / "second-order-xss" / "dom-xss".)
CLASS_TO_MATRIX_CLASSES = {
    "xss": {"xss", "stored-xss", "second-order-xss", "dom-xss"},
    "sqli": {"sqli", "blind-sqli"},
    "ssrf": {"ssrf", "blind-ssrf"},
    "lfi": {"lfi", "path-traversal", "arbitrary-file-read"},
    "rce": {"rce", "command-injection"},
    "idor": {"idor", "broken-access-control", "mass-assignment"},
    "csrf": {"csrf"},
    "auth-bypass": {"auth-bypass", "account-takeover",
                    "privilege-escalation"},
    "file-upload": {"file-upload", "arbitrary-file-write"},
    "xxe": {"xxe"},
    "ssti": {"ssti"},
    "open-redirect": {"open-redirect", "ui-redressing"},
    "info-disclosure": {"info-disclosure"},
    "business-logic": {"business-logic", "race-condition",
                       "price-tampering"},
    "cache-poisoning": {"cache-poisoning", "esi-injection"},
    "dom-xss": {"dom-xss"},
    "timing-blind": {"timing-attack"},
    "webhook": {"ssrf", "auth-bypass"},
    "session-fixation": {"session-fixation"},
    "ai-endpoint": {"prompt-injection"},
    "rest": {"broken-access-control", "idor"},
}

# New-vector category per corpus class (default "api").
CATEGORY_BY_CLASS = {
    "ai-endpoint": "ai-endpoints",
    "webhook": "third-party-webhooks",
    "dom-xss": "dom-client",
    "timing-blind": "auth-session",
    "session-fixation": "auth-session",
}

SCOPE_NOTE = ("Unauthenticated/Subscriber/Customer roles \u2014 in "
              "standard Patchstack scope.")

_DEFAULT_POSITIVE_CONTROL = {
    "role": "admin",
    "expected_status": 200,
    "note": ("Positive control: an admin calls the same endpoint and "
             "succeeds — proves the endpoint exists and the lab fixture "
             "works."),
}


# ---------------------------------------------------------------------------
# Counters and loaders (read-only on the shipped files)
# ---------------------------------------------------------------------------

def _data_dir(data_dir=None):
    if data_dir:
        return data_dir
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data")


def _load_json_file(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _write_json(path, doc):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=2, sort_keys=True,
                  ensure_ascii=False)
        handle.write("\n")


def _write_json_styled(path, doc, indent, sort_keys, ensure_ascii):
    """Write JSON with a file's existing formatting convention.

    Different derived files were written by different generators:
    the overlay and canaries use indent=1, the matrix indent=2 +
    sorted keys. Rewriting a file in a different style would produce
    a huge cosmetic diff on every refresh, so each writer keeps its
    file's own style.
    """
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=indent, sort_keys=sort_keys,
                  ensure_ascii=ensure_ascii)
        handle.write("\n")


def _load_library_file(data_dir):
    """Load the probe library as an ordered dict {id: probe}.

    Reads the plain file when present, otherwise decodes the shipped
    .b64 snapshot in memory (no write — the derivation must not
    touch the live data dir).
    """
    directory = _data_dir(data_dir)
    plain = os.path.join(directory, PROBE_LIBRARY_FILENAME)
    if os.path.exists(plain):
        doc = _load_json_file(plain)
    else:
        snap = os.path.join(directory, PROBE_SNAPSHOT_FILENAME)
        with open(snap, "r", encoding="ascii") as handle:
            gz_bytes = base64.b64decode(handle.read())
        doc = json.loads(gzip.decompress(gz_bytes).decode("utf-8"))
    library = {}
    for probe in doc.get("probes", []):
        library[probe["id"]] = probe
    return library


def _count_canary_payloads(data_dir):
    path = os.path.join(_data_dir(data_dir), CANARIES_FILENAME)
    doc = _load_json_file(path)
    return sum(len(entry.get("payloads") or [])
               for entry in doc.get("canaries", []))


def _param_values_for(data_dir):
    """Merged exploit parameter values for a data directory."""
    path = os.path.join(_data_dir(data_dir), PARAM_VALUES_FILENAME)
    return exploits_mod.load_param_values(path)


def count_derived(data_dir=None):
    """The four derived-artifact counts from the shipped files.

    Returns {"probes", "payloads", "exploits", "vectors"} — all
    computed live from the files, never from a cached number.
    """
    directory = _data_dir(data_dir)
    library = _load_library_file(directory)
    matrix = _load_json_file(os.path.join(directory, MATRIX_FILENAME))
    return {
        "probes": len(library),
        "payloads": _count_canary_payloads(directory),
        "exploits": exploits_mod.count_exploits(
            param_values=_param_values_for(directory)),
        "vectors": len(matrix.get("vectors", [])),
    }


# ---------------------------------------------------------------------------
# Per-class probe template spec for the Tier C promotion pass.
# (Moved here from scripts/gen_promote_tierc.py — one implementation.)
# Payload / marker / role / CVSS mirror the v2 CVE-mining generator's
# CLASS_META and CLASS_PAYLOADS (same canaries, same vectors).
# ---------------------------------------------------------------------------

CLASS_SPEC = {
    "xss": dict(
        role="subscriber", cvss="AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
        vector="so-admin-render", payload="<script>alert("
        "'WP-AUDIT-CANARY-XSS')</script>",
        marker="WP-AUDIT-CANARY-XSS", expected_status=200),
    "sqli": dict(
        role="unauthenticated", cvss="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        vector="inj-sql-injection", payload="1' AND SLEEP(1) -- ",
        marker="You have an error in your SQL syntax",
        expected_status=200),
    "ssrf": dict(
        role="subscriber", cvss="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        vector="ssrf-collaborator",
        payload="{collaborator_url}/WP-AUDIT-CANARY-SSRF",
        marker="WP-AUDIT-CANARY-SSRF", expected_status=403),
    "lfi": dict(
        role="unauthenticated", cvss="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        vector="ac-path-traversal", payload="../../../../wp-config.php",
        marker="DB_NAME", expected_status=200),
    "rce": dict(
        role="subscriber", cvss="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        vector="inj-command", payload="test; echo WP-AUDIT-CANARY-RCE",
        marker="WP-AUDIT-CANARY-RCE", expected_status=403),
    "idor": dict(
        role="subscriber", cvss="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        vector="ac-bola-rest", payload="2", marker="\"slug\"",
        expected_status=401),
    "csrf": dict(
        role="subscriber", cvss="AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        vector="dom-csrf", payload="csrf-test",
        marker="wp_audit_csrf_ok", expected_status=403),
    "auth-bypass": dict(
        role="unauthenticated", cvss="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        vector="auth-reset-token", payload="admin",
        marker="wordpress_logged_in", expected_status=200),
    "file-upload": dict(
        role="subscriber", cvss="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        vector="inj-command", payload="test.php.jpg",
        marker="wp_audit_upload_ok", expected_status=403),
    "xxe": dict(
        role="subscriber", cvss="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        vector="imp-xml-xxe",
        payload=("<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe "
                 "SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>"),
        marker="root:", expected_status=403),
    "ssti": dict(
        role="subscriber", cvss="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        vector="inj-ssti", payload="{{7*7}}", marker="49",
        expected_status=200),
    "open-redirect": dict(
        role="unauthenticated",
        cvss="AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        vector="rest-param-pollution", payload="https://example.com",
        marker="example.com", expected_status=200),
    "info-disclosure": dict(
        role="unauthenticated", cvss="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        vector="ac-excessive-data", payload="2",
        marker="WP-AUDIT-CANARY-PRIVATE", expected_status=401),
    "business-logic": dict(
        role="subscriber", cvss="AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
        vector="business-logic-workflow", payload="0.01", marker="0.01",
        expected_status=200),
    "cache-poisoning": dict(
        role="unauthenticated", cvss="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        vector="cache-deception", payload="1", marker=None,
        expected_status=200),
}


def _endpoint_kind(endpoint, slug):
    """Buildable kind for a promoted endpoint, or None."""
    if endpoint.startswith("wp_ajax_"):
        return "ajax"
    if endpoint.startswith("/wp-json/"):
        return "rest"
    if endpoint.startswith("shortcode:"):
        return "shortcode"
    if endpoint.startswith("/wp-admin/"):
        return "admin"
    if endpoint.endswith(".php") and slug:
        return "php-with-slug"
    return None


def _build_promotion_probe(cve_id, bug_class, endpoint, param, slug):
    """Build a Tier B template probe from a promoted record."""
    spec = CLASS_SPEC[bug_class]
    kind = _endpoint_kind(endpoint, slug)
    role = spec["role"]
    action = endpoint[len("wp_ajax_"):] if kind == "ajax" else None
    payload_enc = urllib.parse.quote(spec["payload"], safe="")
    probe_id = "cve-%s-p1" % cve_id.lower()
    notes = (
        "Tier C promotion: endpoint and parameter derived from the "
        "CVE description by pattern matching (see wpaudit/cve_corpus.py "
        "_extract_endpoint_param). Endpoint %r, parameter %r. Verify "
        "both against the plugin source before relying on this probe; "
        "the role and the expected status are class defaults, not "
        "stated in the CVE." % (endpoint, param))
    probe = {
        "auth": "none" if role == "unauthenticated" else "cookie:" + role,
        "class": bug_class,
        "cve_id": cve_id,
        "cve_ids": [cve_id],
        "cvss_vector": spec["cvss"],
        "id": probe_id,
        "notes": notes,
        "role": role,
        "scope": "in-scope",
        "scope_note": SCOPE_NOTE,
        "source": "cve-mined",
        "title": "[%s] %s via %s=%s (promoted Tier C)" % (
            cve_id, bug_class, param, endpoint),
        "vector_id": spec["vector"],
        "expected_status": spec["expected_status"],
    }
    if spec["marker"]:
        probe["vulnerable_marker"] = spec["marker"]
    if bug_class == "auth-bypass":
        # The proof of an auth bypass is a session cookie, which
        # travels in the response headers, not the body.
        probe["marker_scope"] = "headers"
    if kind == "ajax":
        probe["method"] = "POST"
        probe["url_template"] = "{lab}/wp-admin/admin-ajax.php"
        probe["data"] = ("action=%s&%s=%s"
                         % (action, param, payload_enc))
    elif kind == "rest":
        probe["method"] = "GET"
        probe["url_template"] = "{lab}%s?%s=%s" % (
            endpoint, param, payload_enc)
    elif kind == "admin":
        probe["method"] = "GET"
        probe["url_template"] = "{lab}%s?%s=%s" % (
            endpoint, param, payload_enc)
    elif kind == "php-with-slug":
        probe["method"] = "GET"
        probe["url_template"] = ("{lab}/wp-content/plugins/%s/%s?%s=%s"
                                 % (slug, endpoint, param, payload_enc))
    elif kind == "shortcode":
        shortcode = endpoint[len("shortcode:"):]
        probe["method"] = "GET"
        probe["url_template"] = "{lab}/?p={post_id}"
        probe["notes"] += (
            " Shortcode probe: needs a fixture post containing "
            "[%s %s=\"%s\"] — the payload travels as a shortcode "
            "attribute, not a request parameter; GET the post page "
            "and look for the marker raw in the HTML."
            % (shortcode, param, spec["payload"]))
    if bug_class == "cache-poisoning":
        probe["headers"] = ["X-Forwarded-Host: evil.lab.local",
                            "X-Forwarded-Proto: http"]
        probe["notes"] += (
            " Needs two requests: poison first, then a plain GET to "
            "see whether the poison ends up cached.")
        probe.pop("vulnerable_marker", None)
    return probe


# ---------------------------------------------------------------------------
# Tier C promotion pass
# (Moved here from scripts/gen_promote_tierc.py — one implementation.)
# ---------------------------------------------------------------------------

def promote_tierc(db_path, library):
    """Promote derivable Tier C records to Tier B + probe templates.

    ``library`` is a list of probe dicts (mutated in place: promoted
    probes are appended). The corpus at ``db_path`` is updated in
    place (endpoint/param/bug_class columns; tier C -> B for promoted
    records). Idempotent: re-running skips already-promoted CVEs.

    Promotion needs ALL THREE: a known bug class (not "other"), an
    endpoint AND a parameter, both derived from the description by a
    clear pattern in ``cve_corpus.classify_record``. Records that gain
    an endpoint or a param but do not meet the full bar keep Tier C —
    the extracted values are still stored, so a later pass can use
    them. CVEs that already have a library probe are skipped (no
    duplicate template for the same CVE).

    Returns a report dict.
    """
    con = sqlite3.connect(db_path)
    try:
        rows = con.execute(
            "SELECT cve_id, slug, description, bug_class, cwe, endpoint,"
            " param, tier, sources FROM cves WHERE tier='C'").fetchall()
        existing_ids = {p["id"] for p in library}
        probed_cves = set()
        for probe in library:
            for cve in probe.get("cve_ids") or []:
                probed_cves.add(cve)
        promoted = 0
        skipped_dup = 0
        unbuildable = 0
        info_gained = 0
        by_kind = {}
        for (cve_id, slug, desc, old_class, cwe, old_ep, old_param,
             tier, sources) in rows:
            record = {"description": desc or "", "cwe": cwe or "",
                      "sources": json.loads(sources or "[]")}
            bug_class, _cwe, endpoint, param, _new_tier = \
                corpus_mod.classify_record(record)
            new_info = bool(endpoint or param) and not bool(old_ep
                                                            or old_param)
            if new_info:
                info_gained += 1
            # Promotion bar: known class AND endpoint AND param.
            if bug_class == "other" or not endpoint or not param:
                if new_info:
                    con.execute(
                        "UPDATE cves SET endpoint=?, param=?, bug_class=?"
                        " WHERE cve_id=?",
                        (endpoint, param, bug_class, cve_id))
                continue
            kind = _endpoint_kind(endpoint, slug)
            if kind is None:
                unbuildable += 1
                con.execute(
                    "UPDATE cves SET endpoint=?, param=?, bug_class=?"
                    " WHERE cve_id=?",
                    (endpoint, param, bug_class, cve_id))
                continue
            if cve_id in probed_cves:
                skipped_dup += 1
                con.execute(
                    "UPDATE cves SET endpoint=?, param=?, bug_class=?,"
                    " tier='B' WHERE cve_id=?",
                    (endpoint, param, bug_class, cve_id))
                continue
            probe = _build_promotion_probe(cve_id, bug_class, endpoint,
                                           param, slug)
            if probe["id"] in existing_ids:
                skipped_dup += 1
                continue
            con.execute(
                "UPDATE cves SET endpoint=?, param=?, bug_class=?,"
                " tier='B' WHERE cve_id=?",
                (endpoint, param, bug_class, cve_id))
            library.append(probe)
            existing_ids.add(probe["id"])
            probed_cves.add(cve_id)
            promoted += 1
            by_kind[kind] = by_kind.get(kind, 0) + 1
        con.commit()
        tiers = dict(con.execute(
            "SELECT tier, COUNT(*) FROM cves GROUP BY tier").fetchall())
    finally:
        con.close()
    return {
        "scanned": len(rows),
        "info_gained": info_gained,
        "promoted": promoted,
        "by_kind": by_kind,
        "unbuildable": unbuildable,
        "skipped_already_probed": skipped_dup,
        "stayed_tier_c": len(rows) - promoted - skipped_dup - unbuildable,
        "tiers": tiers,
    }


# ---------------------------------------------------------------------------
# Per-probe controls overlay
# (Moved here from scripts/gen_probe_controls.py — one implementation.)
# ---------------------------------------------------------------------------

TAINT_RES = [
    re.compile(p, re.I) for p in [
        r"wp-audit-canary", r"<script", r"<img", r"<svg", r"onerror",
        r"onload", r"javascript:", r"\.\./", r"\.\.%2f", r"%2e%2e",
        r"sleep\s*\(", r"union\s+select", r"'\s*or\s+", r"%27",
        r"\{\{", r"collaborator_url", r"127\.0\.0\.1", r"169\.254\.",
        r"10\.\d+\.\d+\.\d+", r"172\.(1[6-9]|2\d|3[01])\.\d+\.\d+",
        r"192\.168\.\d+\.\d+", r"echo\s+wp-audit", r"<\?php",
        r"%3cscript", r"alert\s*\(", r"wp-config\.php",
        r"/etc/passwd", r"evil\.lab\.local", r"test\.php",
        r"\.php\.jpg", r"0\.01", r"example\.com",
    ]
]


def _is_tainted(value):
    return any(rx.search(value) for rx in TAINT_RES)


def _benign_for(value, cls=None):
    if cls == "open-redirect":
        return "/wp-admin/"
    lowered = value.strip().lower()
    if lowered.startswith(("http://", "https://", "{collaborator_url}")):
        return "https://wordpress.org/"
    if re.search(r"\.(jpg|jpeg|png|gif|svg|txt|xml)$", value, re.I):
        return "plain.jpg"
    if re.fullmatch(r"[0-9]+", value.strip()):
        return "1"
    if re.fullmatch(r"[0-9]+\.[0-9]+", value.strip()):
        return "1.00"
    return "plain-value"


def _is_placeholder(probe):
    url = probe.get("url_template") or ""
    data = probe.get("data") or ""
    return ("wp_audit_probe_" in url or "wp_audit_probe_" in data
            or "{route}" in url)


def _derive_negative(probe):
    """Return a negative_control dict, or None when not derivable.

    Same rules as the generator: benign baseline from the probe's own
    query string (GET), form body (POST) or JSON body (POST) by
    replacing payload-bearing values with plain ones; for
    info-disclosure probes the private-post id is swapped for a
    public post id; for cache-poisoning probes the poisoned headers
    are dropped.
    """
    method = (probe.get("method") or "GET").upper()
    url = probe.get("url_template") or ""
    data = probe.get("data")
    role = probe.get("role", "unauthenticated")
    marker = probe.get("vulnerable_marker")
    control = {"role": role, "expected_status": 200,
               "note": "Benign baseline: same endpoint, plain values."}
    if marker:
        control["expected_marker_absent"] = marker
    if method == "GET":
        if "?" in url:
            query = url.split("?", 1)[1]
            pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
            changed = False
            out = {}
            for key, value in pairs:
                if _is_tainted(value):
                    out[key] = _benign_for(value, probe.get("class"))
                    changed = True
                else:
                    out[key] = value
            if changed:
                control["params"] = out
                return control
        # Info-disclosure read of a private object: the benign
        # baseline is the same read of a public object.
        if "{private_post_id}" in url and marker:
            control["url_template"] = url.replace(
                "{private_post_id}", "{post_id}")
            control["note"] = ("Benign baseline: the same read of a "
                               "public post must not leak the marker.")
            return control
        # Cache poisoning travels in headers, not the query string.
        headers = probe.get("headers") or []
        poisoned = [h for h in headers
                    if "evil.lab.local" in h or "X-Forwarded" in h]
        if poisoned:
            control["headers"] = [h for h in headers
                                  if h not in poisoned]
            control["note"] = ("Benign baseline: the same request "
                               "without the poisoned forwarding "
                               "headers.")
            return control
        return None
    if data is None:
        return None
    text = data.strip()
    if text.startswith("{"):
        try:
            obj = json.loads(text)
        except ValueError:
            return None
        cell = {"changed": False}

        def walk(node):
            if isinstance(node, dict):
                return {k: walk(v) for k, v in node.items()}
            if isinstance(node, list):
                return [walk(v) for v in node]
            if isinstance(node, str) and _is_tainted(node):
                cell["changed"] = True
                return _benign_for(node, probe.get("class"))
            return node

        new = walk(obj)
        if not cell["changed"]:
            return None
        control["data"] = json.dumps(new)
        return control
    pairs = urllib.parse.parse_qsl(text, keep_blank_values=True)
    if not pairs:
        return None
    changed = False
    out = {}
    for key, value in pairs:
        if _is_tainted(value):
            out[key] = _benign_for(value, probe.get("class"))
            changed = True
        else:
            out[key] = value
    if not changed:
        return None
    control["params"] = out
    return control


def build_controls(library):
    """Build the per-probe controls overlay dict for a probe list.

    ``library`` is a list of probe dicts. Returns the overlay doc
    (``{"_notes": ..., "version": 1, "controls": {...}}``). The
    compact form is used: ``positive_control: true`` means the
    default admin/200 control (expanded by ``probes.load_library``);
    an explicit dict overrides it. Probes with placeholder endpoints
    (``wp_audit_probe_`` actions, ``{route}``) carry no controls.
    """
    controls = {}
    counts = {"positive": 0, "negative": 0, "both": 0, "either": 0,
              "depends_on": 0, "none": 0}
    for probe in library:
        pid = probe["id"]
        entry = {}
        placeholder = _is_placeholder(probe)
        if not placeholder and probe.get("role") != "admin":
            entry["positive_control"] = True
            counts["positive"] += 1
        if not placeholder:
            negative = _derive_negative(probe)
            if negative is not None:
                entry["negative_control"] = negative
                counts["negative"] += 1
        if pid == "nonce-reuse-cross-object":
            entry["depends_on"] = ["nonce-harvest-dashboard"]
            counts["depends_on"] += 1
        if entry:
            controls[pid] = entry
            counts["either"] += 1
            if ("positive_control" in entry
                    and "negative_control" in entry):
                counts["both"] += 1
        else:
            counts["none"] += 1
    overlay = {
        "_notes": ("Per-probe controls, derived from the probe library "
                   "by wpaudit/derive.py build_controls. "
                   "positive_control true = the default positive control "
                   "(admin, same request, expected 200 — proves the "
                   "endpoint exists and the lab fixture works); an "
                   "explicit dict overrides it. negative_control follows "
                   "the control contract in wpaudit/probes.py "
                   "_run_control (role, expected_status, params/data/"
                   "url_template/headers overrides, "
                   "expected_marker_absent/present). depends_on orders "
                   "the plan (see _order_plan). Probes with placeholder "
                   "endpoints (wp_audit_probe_ actions, {route}) carry "
                   "no controls: a control against a nonexistent action "
                   "proves nothing."),
        "version": 1,
        "controls": controls,
    }
    return overlay, counts


# ---------------------------------------------------------------------------
# CVE-mined probes (the delta: only CVEs without a mined probe yet)
# ---------------------------------------------------------------------------

def mine_cve_probes(records, library):
    """Build cve-mined probes for corpus records (first-template rule).

    ``records`` is an iterable of corpus record dicts (id,
    description, cwe, ...). ``library`` is a dict {id: probe} used
    for the templates. Returns (probes, skipped): ``probes`` are new
    probe dicts, ``skipped`` counts records with no mappable CWE or
    no usable template.

    Shape mirrors the shipped mined probes (id ``cve-<id>-1``, source
    ``cve-mined``): a deep copy of the class template with cve_id /
    cve_ids / cwe / cwe_source / hints / template_id attached, plus a
    hint_note when the CVE mentions a REST route. Only the FIRST
    template per CWE is used (one probe per CVE). The CWE comes from
    the record's cwe field when present, else from the description
    keywords (``cve_probe.extract_cwe`` — a keyword guess is marked
    as such in cwe_source).
    """
    probes = []
    skipped = 0
    for record in records:
        cve = {"id": record["id"],
               "description": record.get("description") or "",
               "title": record.get("title") or "",
               "cwe": record.get("cwe") or ""}
        cwe, cwe_source = cve_probe_mod.extract_cwe(cve)
        if cwe is None:
            skipped += 1
            continue
        template_ids = cve_probe_mod.CWE_TO_PROBES.get(cwe)
        if not template_ids:
            skipped += 1
            continue
        template_id = template_ids[0]
        if (template_id in cve_probe_mod._MISSING_TEMPLATES
                or template_id not in library):
            skipped += 1
            continue
        hints = cve_probe_mod.extract_hints(cve)
        template = library[template_id]
        probe = copy.deepcopy(template)
        probe["id"] = "cve-%s-1" % str(record["id"]).lower()
        probe["source"] = "cve-mined"
        probe["cve_id"] = record["id"]
        probe["cve_ids"] = [record["id"]]
        probe["cwe"] = cwe
        probe["cwe_source"] = cwe_source
        probe["hints"] = hints
        probe["template_id"] = template_id
        probe["title"] = "[%s] %s" % (record["id"],
                                      template.get("title", ""))
        if hints.get("rest_route"):
            probe["hint_note"] = (
                "CVE mentions route(s): %s — consider retargeting "
                "url_template to the plugin route before running."
                % ", ".join(hints["rest_route"]))
        probes.append(probe)
    return probes, skipped


# ---------------------------------------------------------------------------
# CVE payload entry (canaries.json) and exploit parameter values
# ---------------------------------------------------------------------------

def _cve_payload_shape(bug_class, param, number):
    """One canary payload for a (bug class, parameter) pair.

    Shapes mirror the shipped CVE entry: script for xss, boolean OR
    for sqli, traversal for lfi, echo for rce, plain assignment for
    everything else. The canary names its parameter, so the payload
    is traceable to real CVE data. All values are lab-safe (a canary
    string, never a destructive command).
    """
    canary = "WP-AUDIT-CANARY-CVE-%s-%03d" % (param, number)
    if bug_class == "xss":
        return "<script>alert('%s')</script>" % canary
    if bug_class == "sqli":
        return "' OR '%s'='%s" % (param, canary)
    if bug_class == "lfi":
        return "../../../../wp-config.php?%s=%s" % (param, canary)
    if bug_class == "rce":
        return "%s; echo %s" % (param, canary)
    return "%s=%s" % (param, canary)


def _top_cve_pairs(db_path):
    """The most common (bug class, parameter) pairs in Tier A/B.

    Ordered by count desc, then class asc, then parameter asc
    (deterministic), capped at ``CVE_PAYLOAD_COUNT``. Shared by
    ``build_cve_payload_entry`` and the ExploitDB attribution in
    ``derive_all`` so both see the same top list.
    """
    con = sqlite3.connect(db_path)
    try:
        pairs = con.execute(
            "SELECT bug_class, param, COUNT(*) FROM cves"
            " WHERE tier IN ('A','B') AND param != ''"
            " GROUP BY bug_class, param").fetchall()
    finally:
        con.close()
    pairs.sort(key=lambda row: (-row[2], row[0], row[1]))
    return [(cls, param) for cls, param, _count
            in pairs[:CVE_PAYLOAD_COUNT]]


def build_cve_payload_entry(db_path):
    """Rebuild the CVE payload entry from the corpus.

    The 40 most common (bug class, parameter) pairs among Tier A/B
    records with a parameter, ordered by count desc, then class asc,
    then parameter asc (deterministic). Returns the entry dict
    (canary_prefix ``WP-AUDIT-CANARY-CVE``).
    """
    top = _top_cve_pairs(db_path)
    payloads = [_cve_payload_shape(cls, param, index + 1)
                for index, (cls, param) in enumerate(top)]
    return {
        "canary_prefix": "WP-AUDIT-CANARY-CVE",
        "class": None,
        "note": ("Payloads built from the %d most common parameter "
                 "names in Tier A/B corpus records, one per (bug "
                 "class, parameter) pair. Each canary names its "
                 "parameter, so the payload is traceable to real CVE "
                 "data." % CVE_PAYLOAD_COUNT),
        "payloads": payloads,
    }


def build_param_values(db_path, existing=None):
    """Exploit parameter-value additions from the corpus.

    ``existing`` is the additions dict from the currently shipped
    ``exploit_param_values.json`` (or None). Returns the additions
    dict ``{"endpoint": [...], "param": [...]}`` — the UNION of the
    old additions and the new corpus top values, so a refresh never
    drops a value (the exploit count is monotonic). New values are
    added in frequency order until the caps are reached
    (``MAX_PARAMS_TOTAL`` / ``MAX_ENDPOINTS_TOTAL`` on the merged
    lists, defaults included).

    Endpoints are real URL-like endpoints from Tier A/B records
    (``/wp-json/...`` or ``/wp-admin/...``, no query string);
    parameters are the most common parameter names, skipping known
    extractor artifacts (``GET``/``POST``/``user-supplied``).
    """
    defaults = exploits_mod.DEFAULT_EXPLOIT_PARAM_VALUES
    additions = {"endpoint": list((existing or {}).get("endpoint") or []),
                 "param": list((existing or {}).get("param") or [])}
    con = sqlite3.connect(db_path)
    try:
        params = con.execute(
            "SELECT param, COUNT(*) FROM cves"
            " WHERE tier IN ('A','B') AND param != ''"
            " GROUP BY param ORDER BY COUNT(*) DESC, param ASC"
            ).fetchall()
        endpoints = con.execute(
            "SELECT endpoint, COUNT(*) FROM cves"
            " WHERE tier IN ('A','B') AND endpoint != ''"
            " GROUP BY endpoint ORDER BY COUNT(*) DESC, endpoint ASC"
            ).fetchall()
    finally:
        con.close()
    merged_params = list(defaults["param"]) + additions["param"]
    for param, _count in params:
        if param in _PARAM_ARTIFACTS:
            continue
        if param in merged_params:
            continue
        if len(merged_params) >= MAX_PARAMS_TOTAL:
            break
        merged_params.append(param)
        additions["param"].append(param)
    merged_endpoints = list(defaults["endpoint"]) + additions["endpoint"]
    for endpoint, _count in endpoints:
        if not (endpoint.startswith("/wp-json/")
                or endpoint.startswith("/wp-admin/")):
            continue
        if "?" in endpoint or "&" in endpoint:
            continue
        if endpoint.endswith("."):
            continue
        if endpoint in merged_endpoints:
            continue
        if len(merged_endpoints) >= MAX_ENDPOINTS_TOTAL:
            break
        merged_endpoints.append(endpoint)
        additions["endpoint"].append(endpoint)
    return additions


# ---------------------------------------------------------------------------
# Vector derivation: a genuinely new corpus class gains a matrix vector
# ---------------------------------------------------------------------------

def _top_record_for_class(db_path, bug_class):
    """Most recent Tier A/B record of a class with endpoint+param."""
    con = sqlite3.connect(db_path)
    try:
        row = con.execute(
            "SELECT cve_id, slug, plugin_name, title, description,"
            " endpoint, param, published FROM cves"
            " WHERE tier IN ('A','B') AND bug_class = ?"
            " AND endpoint != '' AND param != ''"
            " ORDER BY published DESC, cve_id DESC LIMIT 1",
            (bug_class,)).fetchone()
        if row is None:
            row = con.execute(
                "SELECT cve_id, slug, plugin_name, title, description,"
                " endpoint, param, published FROM cves"
                " WHERE tier IN ('A','B') AND bug_class = ?"
                " ORDER BY published DESC, cve_id DESC LIMIT 1",
                (bug_class,)).fetchone()
        return row
    finally:
        con.close()


def _class_probe_ids(library, bug_class):
    """Probe ids of a class in the library, newest CVE first."""
    ids = []
    for probe in library.values():
        if probe.get("class") != bug_class:
            continue
        cve_id = probe.get("cve_id") or ""
        ids.append((cve_id, probe["id"]))
    ids.sort(reverse=True)
    return [pid for _cve, pid in ids[:MAX_VECTOR_PROBES]]


def derive_vectors(db_path, library, matrix):
    """Add matrix vectors for genuinely new corpus classes.

    ``library`` is a dict {id: probe} (the derived library),
    ``matrix`` is the loaded attack-matrix doc (mutated in place:
    new vectors are appended). Returns (added, skipped): ``added``
    is a list of the new vector ids; ``skipped`` maps a class to the
    reason it got no vector (``no-vector-class`` for
    ``NO_VECTOR_CLASSES``, ``no-probes`` when the class has no probe
    in the library to wire).

    A class is "new" when none of its aliases (see
    ``CLASS_TO_MATRIX_CLASSES``) appears in any existing vector's
    bug_classes. The vector is grounded in the class's top CVE
    (most recent Tier A/B record with endpoint+param): its name,
    description and grep hints name that CVE, and its probe_ids are
    the class's real probes from the library.
    """
    covered = set()
    for vector in matrix.get("vectors", []):
        covered.update(vector.get("bug_classes") or [])
    con = sqlite3.connect(db_path)
    try:
        classes = [row[0] for row in con.execute(
            "SELECT DISTINCT bug_class FROM cves"
            " WHERE tier IN ('A','B') ORDER BY bug_class").fetchall()]
    finally:
        con.close()
    added = []
    skipped = {}
    for bug_class in classes:
        if bug_class in NO_VECTOR_CLASSES:
            skipped[bug_class] = "no-vector-class"
            continue
        aliases = CLASS_TO_MATRIX_CLASSES.get(bug_class, {bug_class})
        if aliases & covered:
            continue
        probe_ids = _class_probe_ids(library, bug_class)
        if not probe_ids:
            skipped[bug_class] = "no-probes"
            continue
        top = _top_record_for_class(db_path, bug_class)
        if top is None:
            skipped[bug_class] = "no-records"
            continue
        (cve_id, slug, plugin_name, title, description, endpoint,
         param, published) = top
        label = bug_class.replace("-", " ").title()
        vector = {
            "bug_classes": [bug_class],
            "category": CATEGORY_BY_CLASS.get(bug_class, "api"),
            "description": (
                "New class seen in the refreshed corpus. Precedent: "
                "%s (%s): %s Probes are the CVE-mined templates for "
                "this class."
                % (cve_id, plugin_name or slug or "unknown plugin",
                   (description or "")[:200])),
            "grep_hints": [hint for hint in (endpoint, param) if hint],
            "guard_taxonomy": [
                "authorization guard: the endpoint checks the "
                "caller's capability before acting",
                "input guard: the endpoint validates its parameters "
                "before use"],
            "id": bug_class,
            "missing_condition_taxonomy": [
                "%s: %s accepts %s without a capability check"
                % (cve_id, endpoint or "the endpoint",
                   param or "its parameter")],
            "mvdp_only": False,
            "name": "%s: %s" % (label, cve_id),
            "never_submit": False,
            "never_submit_reason": None,
            "priority": 3,
            "probe_ids": probe_ids,
            "roles_in_scope": ["unauthenticated", "subscriber",
                               "customer"],
        }
        matrix["vectors"].append(vector)
        covered.update([bug_class])
        added.append(bug_class)
    return added, skipped


# ---------------------------------------------------------------------------
# Snapshot packing
# (Same mechanism as scripts/regen_snapshots.py — one implementation.)
# ---------------------------------------------------------------------------

def pack_probe_snapshot(library_doc, out_path):
    """gzip+base64 a probe-library doc into the shipped snapshot."""
    raw = (json.dumps(library_doc, indent=1, ensure_ascii=False)
           + "\n").encode("utf-8")
    # mtime=0: the snapshot is deterministic — the same library
    # always packs to the same bytes (no timestamp in the header).
    gz_bytes = gzip.compress(raw, compresslevel=9, mtime=0)
    b64_text = base64.b64encode(gz_bytes).decode("ascii")
    with open(out_path, "w", encoding="ascii") as dst:
        dst.write(b64_text)
    return len(gz_bytes), len(b64_text)


def pack_corpus_parts(db_path, b64_base):
    """gzip+base64 a corpus DB into ~1.9 MB .partNN chunks.

    Returns (gz_bytes, b64_chars, n_parts). Removes stale parts
    beyond the new count in the destination directory.
    """
    with open(db_path, "rb") as src:
        # mtime=0: deterministic snapshot bytes (see above).
        gz_bytes = gzip.compress(src.read(), compresslevel=9, mtime=0)
    b64_text = base64.b64encode(gz_bytes).decode("ascii")
    parts = 0
    for index in range(0, len(b64_text), CORPUS_CHUNK_SIZE):
        part_path = "%s.part%02d" % (b64_base, parts)
        with open(part_path, "w", encoding="ascii") as dst:
            dst.write(b64_text[index:index + CORPUS_CHUNK_SIZE])
        parts += 1
    index = parts
    while True:
        stale = "%s.part%02d" % (b64_base, index)
        if not os.path.exists(stale):
            break
        os.remove(stale)
        index += 1
    return len(gz_bytes), len(b64_text), parts


# ---------------------------------------------------------------------------
# Orchestration: derive everything into a staging directory, verify,
# and let the caller swap atomically.
# ---------------------------------------------------------------------------

def _read_library_doc(path):
    return _load_json_file(path)


def _write_library_doc(path, doc):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=1, ensure_ascii=False)
        handle.write("\n")


def _count_staged(stage_dir, db_path):
    """The four counts from the staged artifacts (not the live ones)."""
    library = _load_library_file(stage_dir)
    matrix = _load_json_file(os.path.join(stage_dir, MATRIX_FILENAME))
    param_values = _param_values_for(stage_dir)
    return {
        "probes": len(library),
        "payloads": _count_canary_payloads(stage_dir),
        "exploits": exploits_mod.count_exploits(
            param_values=param_values),
        "vectors": len(matrix.get("vectors", [])),
    }


def _verify_derivation(before, after, stage_dir, library):
    """Check the staged derivation before any swap. Raises ValueError
    on the first problem — the caller must not swap then."""
    for key in ("probes", "payloads", "exploits", "vectors"):
        if after[key] < before[key]:
            raise ValueError(
                "derivation shrank %s: %d -> %d (refusing to swap)"
                % (key, before[key], after[key]))
    ids = [probe["id"] for probe in library]
    if len(ids) != len(set(ids)):
        raise ValueError("derivation produced duplicate probe ids")
    matrix = _load_json_file(os.path.join(stage_dir, MATRIX_FILENAME))
    lib_ids = set(ids)
    for vector in matrix.get("vectors", []):
        for probe_id in vector.get("probe_ids") or []:
            if probe_id.startswith("p-"):
                continue  # placeholder ids from the old matrix
            if probe_id not in lib_ids:
                raise ValueError(
                    "matrix vector %s references missing probe %s"
                    % (vector.get("id"), probe_id))
    # The staged snapshots must decode cleanly.
    snap = os.path.join(stage_dir, PROBE_SNAPSHOT_FILENAME)
    with open(snap, "r", encoding="ascii") as handle:
        doc = json.loads(gzip.decompress(
            base64.b64decode(handle.read())).decode("utf-8"))
    if len(doc.get("probes", [])) != after["probes"]:
        raise ValueError("staged probe snapshot holds %d probes, "
                         "expected %d"
                         % (len(doc.get("probes", [])),
                            after["probes"]))


def derive_all(data_dir, db_path, stage_dir, old_db_path=None):
    """Re-derive every derived artifact from the corpus at ``db_path``.

    ``data_dir`` is the live data directory (read-only here);
    ``db_path`` is the NEW corpus DB (already built by the caller;
    the promotion pass updates its tiers in place); ``stage_dir``
    is created and filled with the staged artifacts. Nothing in
    ``data_dir`` is written. ``old_db_path`` is the PREVIOUS corpus
    DB (the live one during a refresh): the mined-probe delta covers
    only CVEs that are new in this refresh (not in the old corpus)
    or whose tier rose from C to A/B — records the original miner
    left unmined stay unmined, so a refresh does not silently
    re-decide legacy coverage. When ``old_db_path`` is None (a
    standalone run), every unmined Tier A/B record is mined.

    Returns a report dict with before/after counts for all four
    artifacts plus the derivation details (mined probes added,
    promotion, new vectors, payload entry, param values). Raises
    ValueError when the staged derivation fails verification.
    """
    directory = _data_dir(data_dir)
    os.makedirs(stage_dir, exist_ok=True)
    before = count_derived(directory)

    # 1. Probes: current library + mined delta for new Tier A/B CVEs.
    current = _load_library_file(directory)
    library_doc = _load_json_file(os.path.join(directory,
                                               PROBE_LIBRARY_FILENAME)) \
        if os.path.exists(os.path.join(directory,
                                       PROBE_LIBRARY_FILENAME)) else {}
    library_notes = library_doc.get("_notes", "")
    library = [dict(probe) for probe in current.values()]
    before_ids = {probe["id"] for probe in library}
    mined_ids = set()
    for probe in library:
        if not str(probe.get("id", "")).startswith("cve-"):
            continue
        # A CVE is "covered" when it appears in ANY cve-* probe's
        # cve_ids — shared templates list several CVEs, and the
        # primary cve_id alone would miss them and re-mine a
        # duplicate probe for a CVE a template already covers.
        mined_ids.update(probe.get("cve_ids") or [])
        if probe.get("cve_id"):
            mined_ids.add(probe["cve_id"])
    old_tiers = {}
    if old_db_path and os.path.exists(old_db_path):
        con = sqlite3.connect(old_db_path)
        try:
            old_tiers = dict(con.execute(
                "SELECT cve_id, tier FROM cves").fetchall())
        finally:
            con.close()
    new_records = [record for record in corpus_mod.iter_records(db_path)
                   if record["tier"] in ("A", "B")
                   and record["id"] not in mined_ids
                   and (record["id"] not in old_tiers
                        or old_tiers[record["id"]] == "C")]
    mined, skipped_unmappable = mine_cve_probes(new_records, current)
    library.extend(mined)

    # 2. Tier C promotion (updates the staged DB's tiers in place).
    promo = promote_tierc(db_path, library)
    stage_lib_path = os.path.join(stage_dir, PROBE_LIBRARY_FILENAME)
    _write_library_doc(stage_lib_path,
                       {"_notes": library_notes, "probes": library})

    # 3. Controls overlay, regenerated from the final library.
    overlay, ctrl_counts = build_controls(library)
    _write_json_styled(
        os.path.join(stage_dir, PROBE_CONTROLS_FILENAME), overlay,
        indent=1, sort_keys=False, ensure_ascii=False)

    # 4. Payloads: template entries carried forward, CVE entry rebuilt.
    canaries = _load_json_file(os.path.join(directory,
                                            CANARIES_FILENAME))
    cve_entry = build_cve_payload_entry(db_path)
    canaries["canaries"] = [
        entry for entry in canaries.get("canaries", [])
        if entry.get("canary_prefix") != "WP-AUDIT-CANARY-CVE"
    ] + [cve_entry]
    _write_json_styled(os.path.join(stage_dir, CANARIES_FILENAME),
                       canaries, indent=1, sort_keys=True,
                       ensure_ascii=True)

    # 5. Exploit parameter values: old additions + new corpus values.
    existing = None
    param_path = os.path.join(directory, PARAM_VALUES_FILENAME)
    if os.path.exists(param_path):
        existing = _load_json_file(param_path).get("values")
    additions = build_param_values(db_path, existing)
    _write_json(os.path.join(stage_dir, PARAM_VALUES_FILENAME), {
        "_notes": ("Exploit parameter-value additions derived from "
                   "the CVE corpus (most common real endpoints / "
                   "parameter names in Tier A/B records), merged onto "
                   "the code defaults in wpaudit/exploits.py. "
                   "Regenerated by wp-audit updatedb --refresh."),
        "values": additions,
    })

    # 6. Vectors: new classes gain a vector entry.
    matrix = _load_json_file(os.path.join(directory, MATRIX_FILENAME))
    library_dict = {probe["id"]: probe for probe in library}
    new_vectors, vector_skipped = derive_vectors(db_path, library_dict,
                                                 matrix)
    _write_json(os.path.join(stage_dir, MATRIX_FILENAME), matrix)

    # 7. Snapshots: probe library + corpus parts, packed in stage.
    pack_probe_snapshot({"_notes": library_notes, "probes": library},
                        os.path.join(stage_dir, PROBE_SNAPSHOT_FILENAME))
    pack_corpus_parts(db_path, os.path.join(stage_dir,
                                            CORPUS_PARTS_PREFIX))

    # 8. Verify the staged derivation before any swap.
    after = _count_staged(stage_dir, db_path)
    _verify_derivation(before, after, stage_dir, library)

    # 9. ExploitDB contribution: per-class new probes + payloads
    # from ExploitDB-sourced records (new in this run only — see
    # _exploitdb_contribution), plus the standing totals.
    edb_report = _exploitdb_contribution(db_path, library, before_ids,
                                         old_db_path)
    return {
        "before": before,
        "after": after,
        "mined_added": len(mined),
        "mined_skipped_unmappable": skipped_unmappable,
        "promotion": promo,
        "controls": ctrl_counts,
        "cve_payloads": len(cve_entry["payloads"]),
        "param_values": additions,
        "new_vectors": new_vectors,
        "vectors_skipped": vector_skipped,
        "exploitdb": edb_report,
    }


def _exploitdb_contribution(db_path, library, before_ids, old_db_path):
    """Per-class ExploitDB contribution of one derivation run.

    ``library`` is the final probe list, ``before_ids`` the probe
    ids that existed before this run. New probes are the ones this
    run added whose CVE id carries an ExploitDB source; new
    payloads are (bug class, parameter) pairs in the rebuilt CVE
    payload entry that are ExploitDB-attributable and were not in
    the previous run's top list (no old DB: every attributable
    pair counts as new). ``standing_probes_by_class`` counts every
    ExploitDB-derived probe in the final library, old or new.
    """
    edb_ids = exploitdb_mod.exploitdb_record_ids(db_path)
    # Group by the CORPUS record's bug class, not the probe template's
    # class: a mined probe is a copy of a library template (class
    # "rest", "auth-ajax", ...) while the finding it encodes belongs
    # to the record's class (idor, auth-bypass, ...).
    con = sqlite3.connect(db_path)
    try:
        record_class = dict(con.execute(
            "SELECT cve_id, bug_class FROM cves").fetchall())
    finally:
        con.close()

    def _record_class(probe):
        for cve_id in [probe.get("cve_id") or ""] + list(
                probe.get("cve_ids") or []):
            if cve_id in edb_ids:
                return record_class.get(cve_id) or "other"
        return probe.get("class") or "other"

    def _is_edb_probe(probe):
        cve_id = probe.get("cve_id") or ""
        if cve_id in edb_ids:
            return True
        return any(c in edb_ids for c in probe.get("cve_ids") or [])

    probes_by_class = {}
    for probe in library:
        if probe["id"] in before_ids or not _is_edb_probe(probe):
            continue
        cls = _record_class(probe)
        probes_by_class[cls] = probes_by_class.get(cls, 0) + 1
    new_pairs = _top_cve_pairs(db_path)
    old_pairs = []
    if old_db_path and os.path.exists(old_db_path):
        try:
            old_pairs = _top_cve_pairs(old_db_path)
        except Exception:  # noqa: BLE001 - old DB unreadable: all new
            old_pairs = []
    edb_pairs = exploitdb_mod.exploitdb_pairs(db_path)
    payloads_by_class = {}
    for cls, param in new_pairs:
        if (cls, param) in edb_pairs and (cls, param) not in old_pairs:
            payloads_by_class[cls] = payloads_by_class.get(cls, 0) + 1
    standing = {}
    for probe in library:
        if not _is_edb_probe(probe):
            continue
        cls = _record_class(probe)
        standing[cls] = standing.get(cls, 0) + 1
    return {
        "records": len(edb_ids),
        "probes_by_class": probes_by_class,
        "probes_total": sum(probes_by_class.values()),
        "payloads_by_class": payloads_by_class,
        "payloads_total": sum(payloads_by_class.values()),
        "standing_probes_by_class": standing,
    }


def verify_shipped(data_dir=None):
    """Verify the shipped derived artifacts without any network.

    Decodes the probe snapshot and the corpus parts in memory (via
    temp files for SQLite — nothing is written into the data dir),
    parses the overlay / canaries / param-values / matrix, checks
    every matrix probe_id exists in the library, and checks the
    integrity manifest when present. Returns {"ok", "counts",
    "issues"} — ``ok`` is False when any check fails.
    """
    import tempfile
    directory = _data_dir(data_dir)
    issues = []
    counts = {}
    try:
        library = _load_library_file(directory)
        counts["probes"] = len(library)
        if not library:
            issues.append("probe library is empty")
    except Exception as exc:  # noqa: BLE001 - report, do not raise
        library = {}
        counts["probes"] = 0
        issues.append("probe library cannot be loaded: %s" % exc)
    try:
        counts["payloads"] = _count_canary_payloads(directory)
    except Exception as exc:  # noqa: BLE001
        counts["payloads"] = 0
        issues.append("canaries.json cannot be loaded: %s" % exc)
    try:
        counts["exploits"] = exploits_mod.count_exploits(
            param_values=_param_values_for(directory))
    except Exception as exc:  # noqa: BLE001
        counts["exploits"] = 0
        issues.append("exploit count cannot be computed: %s" % exc)
    try:
        matrix = _load_json_file(os.path.join(directory,
                                              MATRIX_FILENAME))
        counts["vectors"] = len(matrix.get("vectors", []))
        lib_ids = set(library)
        missing = sorted({pid for vector in matrix.get("vectors", [])
                          for pid in vector.get("probe_ids") or []
                          if not pid.startswith("p-")
                          and pid not in lib_ids})
        if missing:
            issues.append("matrix references %d missing probe ids "
                          "(first: %s)"
                          % (len(missing), ", ".join(missing[:5])))
    except Exception as exc:  # noqa: BLE001
        counts["vectors"] = 0
        issues.append("attack_matrix.json cannot be loaded: %s" % exc)
    try:
        overlay = _load_json_file(os.path.join(
            directory, PROBE_CONTROLS_FILENAME))
        overlay_entries = len((overlay.get("controls") or {}))
        counts["controls"] = overlay_entries
    except Exception as exc:  # noqa: BLE001
        counts["controls"] = 0
        issues.append("probe_controls.json cannot be loaded: %s" % exc)
    # Corpus snapshot: reassemble the parts in a temp file and open it.
    edb_ids = set()
    try:
        parts_dir = directory
        b64_base = os.path.join(parts_dir, CORPUS_PARTS_PREFIX)
        chunks = []
        index = 0
        while True:
            part = "%s.part%02d" % (b64_base, index)
            if not os.path.exists(part):
                break
            with open(part, "r", encoding="ascii") as handle:
                chunks.append(handle.read())
            index += 1
        if not chunks:
            issues.append("no corpus snapshot parts found")
        else:
            plain = gzip.decompress(base64.b64decode("".join(chunks)))
            fd, tmp_db = tempfile.mkstemp(prefix="wp-audit-verify-",
                                          suffix=".sqlite3")
            try:
                os.write(fd, plain)
                os.close(fd)
                con = sqlite3.connect(tmp_db)
                try:
                    total = con.execute(
                        "SELECT COUNT(*) FROM cves").fetchone()[0]
                    counts["corpus_records"] = total
                    if total == 0:
                        issues.append("corpus snapshot holds 0 records")
                    # ExploitDB-derived rows (informational: a
                    # snapshot built before ExploitDB mining simply
                    # reports 0 — never a failure on its own).
                    cols = {row[1] for row in con.execute(
                        "PRAGMA table_info(cves)").fetchall()}
                    if "sources" in cols:
                        edb_ids = {
                            row[0] for row in con.execute(
                                "SELECT cve_id FROM cves WHERE sources"
                                " LIKE '%exploitdb%'").fetchall()}
                    counts["exploitdb_records"] = len(edb_ids)
                    counts["edb_only_records"] = sum(
                        1 for cve_id in edb_ids
                        if cve_id.startswith("EDB-"))
                finally:
                    con.close()
            finally:
                try:
                    os.remove(tmp_db)
                except OSError:
                    pass
    except Exception as exc:  # noqa: BLE001
        issues.append("corpus snapshot cannot be verified: %s" % exc)
    # ExploitDB-derived probes in the shipped library (a probe
    # counts when any of its CVE ids carries an ExploitDB source).
    counts["exploitdb_probes"] = sum(
        1 for probe in library.values()
        if (probe.get("cve_id") in edb_ids
            or any(c in edb_ids
                   for c in probe.get("cve_ids") or [])))
    # Integrity manifest, when present (doctor's check).
    try:
        from . import doctor_cli as doctor_mod
    except ImportError:  # loose module
        try:
            import doctor_cli as doctor_mod
        except ImportError:
            doctor_mod = None
    if doctor_mod is not None:
        try:
            failures, _detail = doctor_mod.verify_corpus_integrity(
                directory)
            issues.extend(failures)
        except Exception as exc:  # noqa: BLE001
            issues.append("integrity manifest check failed: %s" % exc)
    return {"ok": not issues, "counts": counts, "issues": issues}
