"""wp-audit — CVE-to-probe auto-mapping (spec #9, P0).

Turns CVE history (from fetch.py: NVD + WPScan) into concrete dynamic
probes from data/probe_library.json, so a known CVE class is re-tested
in the lab instead of only being read about.

How it works (simple English, so the user can learn from the code):
  1. Find the CWE for each CVE. fetch.py's CVE dicts have NO "cwe"
     field (NVD/WPScan entries only carry id/description/cvss/source),
     so the CWE is extracted from the description text ("CWE-79") or,
     failing that, guessed from keywords ("cross-site scripting"
     -> CWE-79). The guess is always marked as such — never presented
     as certain.
  2. Map CWE -> probe template ids (CWE_TO_PROBES). The probe dicts
     are CLONED from the library (never mutated in place) and get a
     fresh id "cve-<CVE>-<n>", source "cve-auto", plus the cve_id,
     cwe, and endpoint/param hints pulled out of the CVE description
     with keyword regexes (route-like strings, wp_ajax_ actions,
     action= params, parameter names — best effort, never crash).
  3. CWEs with no usable probe template are NOT silently dropped:
     CWE-601 (open redirect) is marked out-of-scope for Patchstack
     (never-submit NS-18) and comes back as a visible "skipped" entry
     so the audit log shows what was NOT tested and why. CWE-94 /
     CWE-95 (code injection) map to the "code-injection" template in
     the library since v1.2.

Public API:
  - generate_cve_probes(cves, meta) -> list of probe dicts
  - cve_probes_for_audit(fetch_data) -> probes for the audit pipeline
  - cmd_cve_probes(args) -> `wp-audit cve-probes <slug>` (fetch + print)
"""

import argparse
import copy
import json
import re

try:  # used as a package (wp-audit/wpaudit/...)
    from . import fetch as fetch_mod
    from . import probes as probes_mod
except ImportError:  # used as a loose module (python3 cve_probe.py)
    import fetch as fetch_mod
    import probes as probes_mod

__all__ = ["CWE_TO_PROBES", "OUT_OF_SCOPE_CWES", "extract_cwe",
           "extract_hints", "generate_cve_probes",
           "cve_probes_for_audit", "cmd_cve_probes"]

# CWE -> probe template ids from data/probe_library.json.
# Notes on the three special cases:
#  - CWE-20 has no dedicated template in the library, so it maps to
#    "rest-no-perm" as the GENERIC fallback: the probe is only a
#    starting point and the hints from the CVE description must be
#    filled in manually (see the "template_note" on the probe).
#  - CWE-601 (open redirect) has no probe on purpose: it is
#    out-of-scope for Patchstack (never-submit NS-18). The generated
#    entry is marked out-of-scope, never run as a finding probe.
#  - CWE-94 / CWE-95 (code injection) map to the "code-injection"
#    template in the library (v1.2): the payload echoes an arithmetic
#    canary (482917+118238 = 601155) that only appears in the response
#    when the value is executed — a literal reflection cannot produce
#    it, so the vulnerable marker cannot false-positive on reflection.
CWE_TO_PROBES = {
    "CWE-79": ["stored-xss-display"],
    "CWE-89": ["sqli-error"],
    "CWE-862": ["rest-no-perm", "auth-ajax-no-cap"],
    "CWE-863": ["rest-no-perm", "auth-ajax-no-cap"],
    "CWE-352": ["csrf-no-nonce"],
    "CWE-22": ["lfi-traversal"],
    "CWE-434": ["file-upload-bypass"],
    "CWE-918": ["ssrf-webhook"],
    "CWE-200": ["info-disclosure-private-post"],
    "CWE-601": ["open-redirect"],  # no such template: out-of-scope (below)
    "CWE-20": ["rest-no-perm"],    # generic fallback, see note above
    "CWE-94": ["code-injection"],  # template in the library (v1.2)
    "CWE-95": ["code-injection"],  # template in the library (v1.2)
}

# CWEs whose class is out of scope for Patchstack submission.
OUT_OF_SCOPE_CWES = {
    "CWE-601": ("Open redirect is out of scope for Patchstack "
                "(never-submit NS-18) — probe generated for lab "
                "reference only, never a submission candidate."),
}

# Template ids that do NOT exist in data/probe_library.json (kept here
# so the "skipped with note" path is explicit, not an accident).
# "code-injection" used to be here; it has a real template since v1.2.
_MISSING_TEMPLATES = {"open-redirect"}

# Keyword fallback: description phrases -> CWE (used only when the
# description contains no literal "CWE-NNN"). Ordered most-specific
# first; each entry is (compiled regex, CWE).
_KEYWORD_CWES = [
    (re.compile(r"cross-?site scripting|\bxss\b", re.I), "CWE-79"),
    (re.compile(r"sql injection|\bsqli\b", re.I), "CWE-89"),
    (re.compile(r"missing authorization|improper authorization|"
                r"broken access control|authorization bypass", re.I),
     "CWE-862"),
    (re.compile(r"incorrect authorization|improper access control",
                re.I), "CWE-863"),
    (re.compile(r"cross-?site request forgery|\bcsrf\b", re.I), "CWE-352"),
    (re.compile(r"path traversal|directory traversal", re.I), "CWE-22"),
    (re.compile(r"unrestricted upload|arbitrary file upload", re.I),
     "CWE-434"),
    (re.compile(r"server-?side request forgery|\bssrf\b", re.I), "CWE-918"),
    (re.compile(r"exposure of sensitive information|sensitive "
                r"information disclosure|information disclosure", re.I),
     "CWE-200"),
    (re.compile(r"open redirect", re.I), "CWE-601"),
    (re.compile(r"code injection|remote code execution|\brce\b", re.I),
     "CWE-94"),
    (re.compile(r"improper input validation|insufficient validation",
                re.I), "CWE-20"),
]

# Hint extractors: (hint key, regex with ONE capture group). Best
# effort — a CVE description that mentions none of these simply yields
# an empty hints dict, never an error.
_HINT_PATTERNS = [
    ("rest_route", re.compile(r"(/wp-json/[A-Za-z0-9_/\-\.\{\}]+)")),
    ("ajax_action", re.compile(r"\b(wp_ajax_[A-Za-z0-9_]+)")),
    ("ajax_action_nopriv",
     re.compile(r"\b(wp_ajax_nopriv_[A-Za-z0-9_]+)")),
    ("action_param", re.compile(r"action=([A-Za-z0-9_\-]+)")),
    ("parameter", re.compile(
        r"(?:parameter|field|argument)\s+['\"`]?([A-Za-z0-9_\-]+)['\"`]?",
        re.I)),
    # Same idea, name first: "the 'name' parameter".
    ("parameter", re.compile(
        r"['\"`]([A-Za-z0-9_\-]+)['\"`]\s+"
        r"(?:parameter|field|argument)", re.I)),
    # Unquoted name first: "via the title parameter to admin.php".
    ("parameter", re.compile(
        r"\b([A-Za-z0-9_\-]+)\s+(?:parameter|field|argument)\b",
        re.I)),
    ("get_param", re.compile(r"\$_GET\[['\"]([A-Za-z0-9_\-]+)['\"]\]")),
    ("post_param", re.compile(r"\$_POST\[['\"]([A-Za-z0-9_\-]+)['\"]\]")),
    ("request_param", re.compile(
        r"\$_REQUEST\[['\"]([A-Za-z0-9_\-]+)['\"]\]")),
    ("shortcode", re.compile(r"\[([A-Za-z0-9_\-]+)[\s\]]")),
]


def extract_cwe(cve):
    """Find the CWE for one CVE dict.

    Returns (cwe_or_None, how_it_was_found) where how is one of:
    "cwe-field" (the dict already had a "cwe" key), "description"
    (literal CWE-NNN in the description), "keyword" (guessed from
    description keywords — marked as a guess), or "unknown".
    Never raises on odd input — a CVE without text just yields
    (None, "unknown").
    """
    if not isinstance(cve, dict):
        return None, "unknown"
    direct = cve.get("cwe") or cve.get("cwe_id")
    if direct:
        match = re.search(r"CWE-(\d+)", str(direct), re.I)
        if match:
            return "CWE-" + match.group(1), "cwe-field"
    text = " ".join(str(cve.get(k) or "") for k in
                    ("description", "title", "summary"))
    match = re.search(r"CWE-(\d+)", text, re.I)
    if match:
        return "CWE-" + match.group(1), "description"
    for pattern, cwe in _KEYWORD_CWES:
        if pattern.search(text):
            return cwe, "keyword"
    return None, "unknown"


def extract_hints(cve):
    """Pull endpoint/param hints out of a CVE description.

    Returns a dict like {"rest_route": [...], "ajax_action": [...],
    "parameter": [...]} — only keys that matched, values deduped in
    order of appearance. Never crashes on odd text.
    """
    if not isinstance(cve, dict):
        return {}
    text = " ".join(str(cve.get(k) or "") for k in
                    ("description", "title", "summary"))
    hints = {}
    for key, pattern in _HINT_PATTERNS:
        try:
            found = []
            for value in pattern.findall(text):
                if value and value not in found:
                    found.append(value)
            if found:
                # Several patterns share one key (e.g. "parameter"
                # before/after the name) — merge, don't overwrite.
                merged = hints.get(key, [])
                for value in found:
                    if value not in merged:
                        merged.append(value)
                hints[key] = merged
        except re.error:
            continue  # a bad pattern must not kill the whole mapping
    # The "parameter" pattern also matches prose like "parameter to
    # wp-login.php" — "to" is not a parameter name. Drop stopwords so
    # hints only carry plausible identifiers.
    params = hints.get("parameter")
    if params:
        clean = [value for value in params
                 if value.lower() not in _PARAM_STOPWORDS
                 and not value.isdigit()]
        if clean:
            hints["parameter"] = clean
        else:
            del hints["parameter"]
    return hints


# Words the "parameter" hint pattern catches from prose ("parameter
# to ...", "parameter in ...") that are never parameter names.
_PARAM_STOPWORDS = frozenset({
    "to", "in", "the", "a", "an", "via", "parameter", "field",
    "argument", "is", "are", "was", "were", "of", "for", "with",
    "on", "and", "or", "it", "its", "this", "that", "be", "by",
    "at", "from", "as", "into", "through", "when", "which",
    "vulnerable", "affected", "unspecified", "unknown", "arbitrary",
    "user", "supplied", "malicious", "certain", "specific", "remote",
    "multiple", "various", "several", "one", "two", "three",
})


def _skipped_entry(cve, cwe, reason):
    """A visible 'skipped' entry: what was NOT turned into a probe,
    and why. Kept in the returned list so the audit log shows the gap
    instead of hiding it."""
    cve_id = (cve or {}).get("id") or "unknown"
    return {
        "id": "cve-%s-skipped" % str(cve_id).lower(),
        "title": "Skipped CVE probe for %s (%s)" % (cve_id, cwe or "?"),
        "source": "cve-auto",
        "cve_id": cve_id,
        "cwe": cwe,
        "skipped": True,
        "skip_reason": reason,
        "hints": extract_hints(cve),
    }


def generate_cve_probes(cves, meta=None):
    """Map a CVE list to probe dicts cloned from the probe library.

    ``cves`` is the list fetch.py builds: dicts with id / published /
    description / cvss / source (and "error" entries when a source
    failed — those are skipped). ``meta`` is the plugin meta dict
    (only used for the probe title context; may be None).

    Each generated probe is a deep copy of its library template with:
      id "cve-<CVE>-<n>" (n = 1, 2, ... per CVE, in mapping order),
      source "cve-auto", cve_id, cwe (+ cwe_source: how the CWE was
      found), hints (endpoint/param hints from the description),
      and — for CWE-601 — scope "out-of-scope" + scope_note.
    CWEs with no usable template yield a "skipped" entry (see
    _skipped_entry). CVEs with no identifiable CWE yield a "skipped"
    entry too. The input list is never mutated.
    """
    try:
        library = probes_mod.load_library()
    except (OSError, ValueError):
        library = {}
    slug = ""
    if isinstance(meta, dict):
        slug = str(meta.get("slug") or "")
    out = []
    for cve in cves or []:
        if not isinstance(cve, dict):
            continue
        if cve.get("error"):
            continue  # failed source entry, not a real CVE
        cve_id = str(cve.get("id") or "unknown")
        cwe, cwe_source = extract_cwe(cve)
        hints = extract_hints(cve)
        if cwe is None:
            out.append(_skipped_entry(
                cve, None,
                "no CWE identified from the CVE description — cannot "
                "map to a probe template; classify manually."))
            continue
        template_ids = CWE_TO_PROBES.get(cwe)
        if not template_ids:
            out.append(_skipped_entry(
                cve, cwe,
                "CWE %s has no probe mapping in CWE_TO_PROBES — "
                "classify manually." % cwe))
            continue
        n = 0
        for template_id in template_ids:
            if template_id in _MISSING_TEMPLATES \
                    or template_id not in library:
                if cwe in OUT_OF_SCOPE_CWES:
                    # Open redirect: no template on purpose — emit an
                    # out-of-scope marker probe so the class is visible
                    # in the plan but can never become a finding.
                    n += 1
                    out.append({
                        "id": "cve-%s-%d" % (cve_id.lower(), n),
                        "title": "[%s] Open redirect (out of scope) — %s"
                                 % (cve_id, cve.get("description", "")[:80]),
                        "source": "cve-auto",
                        "cve_id": cve_id,
                        "cwe": cwe,
                        "cwe_source": cwe_source,
                        "hints": hints,
                        "skipped": True,
                        "scope": "out-of-scope",
                        "scope_note": OUT_OF_SCOPE_CWES[cwe],
                        "skip_reason": OUT_OF_SCOPE_CWES[cwe],
                        "role": "unauthenticated",
                    })
                else:
                    out.append(_skipped_entry(
                        cve, cwe,
                        "CWE %s maps to template %r, but that template "
                        "is not in data/probe_library.json — no probe "
                        "generated." % (cwe, template_id)))
                continue
            n += 1
            probe = copy.deepcopy(library[template_id])
            probe["id"] = "cve-%s-%d" % (cve_id.lower(), n)
            probe["source"] = "cve-auto"
            probe["cve_id"] = cve_id
            probe["cwe"] = cwe
            probe["cwe_source"] = cwe_source
            probe["hints"] = hints
            probe["template_id"] = template_id
            probe["title"] = "[%s] %s" % (cve_id, probe.get("title", ""))
            if cwe == "CWE-20":
                probe["template_note"] = (
                    "Generic input-validation fallback: the library has "
                    "no dedicated CWE-20 template, so the generic REST "
                    "probe is used as a starting point. Fill in the "
                    "endpoint/parameter from hints (%s) before running."
                    % (hints or "no hints found in the CVE description"))
            if hints.get("rest_route"):
                probe["hint_note"] = (
                    "CVE mentions route(s): %s — consider retargeting "
                    "url_template to the plugin route before running."
                    % ", ".join(hints["rest_route"]))
            out.append(probe)
    return out


def cve_probes_for_audit(fetch_data):
    """Probes for the audit pipeline from a fetch.json-shaped dict.

    ``fetch_data`` is what fetch.py / cli.py build: {"meta": {...},
    "patchstack": {...}, "cves": [...], ...}. Returns the same list
    generate_cve_probes() returns (empty list when there are no CVEs).
    Never raises — a malformed fetch_data just yields [].
    """
    if not isinstance(fetch_data, dict):
        return []
    cves = fetch_data.get("cves") or []
    meta = fetch_data.get("meta") or {}
    return generate_cve_probes(cves, meta)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def build_cve_probes_parser():
    """Argparse parser for `wp-audit cve-probes` (used by cli.py wiring)."""
    parser = argparse.ArgumentParser(
        prog="wp-audit cve-probes",
        description="Fetch a plugin's CVE history and print the "
                    "auto-generated probes (no lab run — plan only).")
    parser.add_argument("slug", help="slug plugin wordpress.org")
    parser.add_argument("--kind", default="plugin",
                        choices=["plugin", "theme"],
                        help="target kind (default: plugin)")
    parser.add_argument("--json", action="store_true",
                        help="print the probes as JSON instead of text")
    return parser


def cmd_cve_probes(args):
    """CLI entry: `wp-audit cve-probes <slug>`.

    Accepts either an argparse.Namespace (as cli.py passes after
    parsing with build_cve_probes_parser) or a raw argv list (parsed
    here). Fetches plugin meta + CVE history (network, read-only),
    prints the generated probes, returns an exit code.
    """
    if isinstance(args, (list, tuple)):
        args = build_cve_probes_parser().parse_args(list(args))
    slug = args.slug
    kind = getattr(args, "kind", "plugin")
    meta = (fetch_mod.fetch_plugin(slug) if kind == "plugin"
            else fetch_mod.fetch_theme(slug))
    if meta.get("error"):
        print("cve-probes: fetch failed: %s" % meta["error"])
        return 1
    cves = fetch_mod.fetch_cve_history(slug, kind=kind)
    probes = generate_cve_probes(cves, meta)
    if getattr(args, "json", False):
        print(json.dumps(probes, indent=2, ensure_ascii=False))
        return 0
    real = [p for p in probes if not p.get("skipped")]
    skipped = [p for p in probes if p.get("skipped")]
    print("CVE probes for %s %s (%d CVE entries, %d probes, %d skipped):"
          % (meta.get("name") or slug, meta.get("version") or "?",
             len([c for c in cves if isinstance(c, dict)
                  and not c.get("error")]),
             len(real), len(skipped)))
    for probe in probes:
        if probe.get("skipped"):
            print("  - %s [SKIPPED] %s"
                  % (probe["id"], probe.get("skip_reason") or
                     probe.get("scope_note") or ""))
        else:
            print("  - %s [%s, template %s] %s"
                  % (probe["id"], probe.get("cwe"),
                     probe.get("template_id"), probe.get("title")))
            if probe.get("hints"):
                print("      hints: %s" % json.dumps(probe["hints"]))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(cmd_cve_probes(sys.argv[1:]))
