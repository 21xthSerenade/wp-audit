"""narrative.py — attack narrative builder (spec #10).

Turns a finding's provenance fields (vectors, probes, technique,
log excerpt, confidence, CVSS) into a short markdown story:
tactic -> probe -> exploit -> impact. report.py stays with the
coordinator — this module only builds the text, plus the exact wiring
snippet the coordinator pastes into render_report().

Rules: never crash on missing fields, never invent specifics.
Anything not recorded is written as "not recorded". All comments in
simple English. Python 3.8+ stdlib only.
"""

# Exact wiring snippet for wpaudit/report.py (coordinator pastes this;
# this module never edits report.py itself). Insert it in
# render_report(), right after the line:
#     lines.append(_render_dynamic(dynamic))
NARRATIVE_WIRING_SNIPPET = '''    # Attack narrative (spec #10): one story block per confirmed finding.
    try:
        from .narrative import build_narrative
        _narr_findings = []
        for _source in (verdict.get("findings") or [],
                        static.get("findings") or []):
            for _f in _source:
                if isinstance(_f, dict) and _f.get("status") == "confirmed":
                    if _f not in _narr_findings:
                        _narr_findings.append(_f)
        for _finding in _narr_findings:
            lines.append(build_narrative(_finding))
            lines.append("")
    except Exception:
        pass  # narrative is decoration; it must never break the report
'''


def _first(finding, *keys, default=None):
    """First non-empty value among the given keys of a dict."""
    for key in keys:
        value = (finding or {}).get(key)
        if value not in (None, "", [], {}):
            return value
    return default


def _as_lines(value):
    """Normalise a string / list of strings / list of dicts into a
    list of display lines. Dicts become their id/title if present."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple)):
        lines = []
        for item in value:
            if isinstance(item, str) and item.strip():
                lines.append(item)
            elif isinstance(item, dict):
                label = (item.get("id") or item.get("title")
                         or item.get("name") or "")
                detail = item.get("note") or item.get("verdict") or ""
                text = label + (" — " + detail if detail else "")
                if text.strip():
                    lines.append(text)
        return lines
    return [str(value)]


def build_narrative(finding):
    """Build the attack narrative markdown for one finding dict.

    Reads (all optional): id, title, bug_class/kind, vectors,
    probes, technique, log_excerpt, confidence, cvss_score,
    cvss_vector, impact, endpoint/file, role, status. Missing steps
    are marked "not recorded" — never invented.
    """
    finding = finding or {}
    fid = _first(finding, "id", default="?")
    title = _first(finding, "title", default="Untitled finding")
    bug_class = _first(finding, "bug_class", "kind", default="unknown class")
    role = _first(finding, "role", default="unknown role")
    status = _first(finding, "status", default="unknown status")
    confidence = _first(finding, "confidence", default="not recorded")
    cvss_score = _first(finding, "cvss_score", default=None)
    cvss_vector = _first(finding, "cvss_vector", default=None)
    endpoint = _first(finding, "endpoint", "file", "url",
                      default="not recorded")
    vectors = _as_lines(_first(finding, "vectors", "vector",
                                default=[]))
    probes = _as_lines(_first(finding, "probes", "probe_ids",
                              default=[]))
    technique = _first(finding, "technique", default=None)
    impact = _first(finding, "impact", default=None)
    log_excerpt = _first(finding, "log_excerpt", "log",
                         default=None)

    lines = []
    lines.append("## Attack narrative — %s" % title)
    lines.append("")
    lines.append("- Finding: `%s` (%s), lowest role: %s, status: %s"
                 % (fid, bug_class, role, status))
    lines.append("- Where: `%s`" % endpoint)
    if cvss_score is not None or cvss_vector:
        lines.append("- CVSS: %s%s"
                     % (cvss_score if cvss_score is not None else "?",
                        (" (`%s`)" % cvss_vector) if cvss_vector else ""))
    lines.append("- Confidence: %s" % confidence)
    lines.append("")
    lines.append("### 1. Tactic — how the attack was found")
    lines.append("")
    if vectors:
        for vector in vectors:
            lines.append("- %s" % vector)
    elif technique:
        lines.append(str(technique))
    else:
        lines.append("Not recorded — no attack vector was stored for "
                     "this finding.")
    lines.append("")
    lines.append("### 2. Probe — what was sent")
    lines.append("")
    if probes:
        for probe in probes:
            lines.append("- %s" % probe)
    else:
        lines.append("Not recorded — no probe was stored for this finding.")
    lines.append("")
    lines.append("### 3. Exploit — what happened")
    lines.append("")
    if log_excerpt:
        lines.append("```")
        lines.append(str(log_excerpt))
        lines.append("```")
    else:
        lines.append("Not recorded — no exploit log excerpt was stored "
                     "for this finding.")
    lines.append("")
    lines.append("### 4. Impact — why it matters")
    lines.append("")
    if impact:
        lines.append(str(impact))
    else:
        lines.append("Not recorded — impact was not written down for "
                     "this finding.")
    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    print(build_narrative({
        "id": "S1", "title": "Demo finding", "bug_class": "xss",
        "role": "subscriber", "status": "confirmed",
        "confidence": "confirmed", "cvss_score": 6.5,
        "cvss_vector": "AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
        "endpoint": "/wp-json/demo/v1/item",
        "vectors": ["stored-xss via display_name"],
        "probes": ["P1 stored-xss-display — CONFIRMED"],
        "technique": "stored payload, read back raw in breadcrumb",
        "log_excerpt": "GET /?author=5 -> <script>alert(1)</script>",
        "impact": "Stored XSS: any visitor viewing the author page runs the script.",
    }))
