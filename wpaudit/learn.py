"""wp-audit — learn mode (v1.1, real).

`wp-audit learn <slug>` explains an audit that already exists, step
by step, in plain language:

- Each vector in the attack matrix: what the vulnerability is,
  why that class is dangerous in WordPress, and example code
  patterns to look for.
- Each dynamic probe: what is tested, what kind of response
  signals vulnerable vs safe, and how to read the result.
- Each finding: the cause-and-effect chain (root -> guard ->
  missing condition) in plain language, plus what to learn
  next (e.g. "read about capability checks in WP").

Goal: the user learns tactics while reading the audit (not just
receiving the final report). Explanations use data that already
exists — attack_matrix.json, probe-plan.json, static.json,
verdict.json, and the skill files in data/skills/ — no AI and no
external API. Learn mode never runs an audit or a probe itself: it
only explains data from a previous audit. When no audit exists for
the slug, it says so honestly (exit 2) instead of inventing one.

`wp-audit learn --vector <vector-id>` explains one attack-matrix
vector without any audit.

Python 3.8+ stdlib only. Comments in simple English.
"""

import argparse
import json
import os

__all__ = ["cmd_learn", "build_learn_parser", "explain_vector",
           "explain_audit"]


def _data_dir():
    """Repo data/ dir (parent of the wpaudit package)."""
    return os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "data")


def _load_json(path):
    """Load JSON; None when missing or broken (never raises)."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _load_matrix(data_dir=None):
    """Attack matrix dict, or {} when the file is missing."""
    path = os.path.join(_data_dir() if data_dir is None else data_dir,
                        "attack_matrix.json")
    data = _load_json(path)
    return data if isinstance(data, dict) else {}


def _vector_by_id(matrix, vector_id):
    """One matrix vector dict by id, or None."""
    for vector in (matrix or {}).get("vectors", []):
        if isinstance(vector, dict) and vector.get("id") == vector_id:
            return vector
    return None


def explain_vector(vector_id, data_dir=None):
    """Plain-language explanation of one attack-matrix vector.

    Returns a dict {id, name, what, why, look_for, guards,
    missing_conditions, skills, learn_next} or None when the
    vector id is unknown (never invents an explanation).
    """
    matrix = _load_matrix(data_dir)
    vector = _vector_by_id(matrix, vector_id)
    if vector is None:
        return None
    bug_classes = vector.get("bug_classes") or []
    return {
        "id": vector.get("id"),
        "name": vector.get("name") or vector.get("id"),
        "what": vector.get("description") or "",
        "why": ("This class matters in WordPress because %s"
                % _why_it_matters(vector)),
        "look_for": vector.get("grep_hints") or [],
        "guards": vector.get("guard_taxonomy") or [],
        "missing_conditions": vector.get("missing_condition_taxonomy")
                               or [],
        "bug_classes": bug_classes,
        "roles_in_scope": vector.get("roles_in_scope") or [],
        "probe_ids": vector.get("probe_ids") or [],
        "learn_next": _learn_next(vector),
    }


def _why_it_matters(vector):
    """One sentence on why this vector is dangerous, from matrix data."""
    category = vector.get("category") or "this class"
    if vector.get("never_submit"):
        return ("%s is usually out of scope for submission "
                "(%s) — learn it to recognize it, not to submit it."
                % (category, vector.get("never_submit_reason") or
                   "never-submit class"))
    if vector.get("mvdp_only"):
        return ("%s only counts inside a managed vulnerability "
                "disclosure program — outside one, it is a dead end "
                "for submission." % category)
    return ("%s turns a low-privilege action into an impact an "
            "attacker can use — that is why the audit probes it "
            "with the lowest roles first." % category)


def _learn_next(vector):
    """What to read next, derived from the vector's own fields."""
    hints = []
    if vector.get("guard_taxonomy"):
        hints.append("Read the guard list above — each guard is a "
                     "check you must look for in the code before "
                     "calling something vulnerable.")
    if vector.get("missing_condition_taxonomy"):
        hints.append("Study the missing-condition list — a finding "
                     "only exists when one of those conditions is "
                     "actually missing.")
    skills = _skills_for_vector(vector)
    if skills:
        hints.append("Read skill(s): %s (data/skills/<name>.json)."
                     % ", ".join(skills))
    return hints


# Vector id / category / bug class -> skill ids (data/skills/).
# Kept in this module; skillgap.py shares the same mapping.
VECTOR_SKILLS = {
    "sqli": ["bug-bounty-hunt-sqli", "bug-bounty-hunt-web"],
    "sql-injection": ["bug-bounty-hunt-sqli", "bug-bounty-hunt-web"],
    "xss": ["bug-bounty-hunt-xss", "bug-bounty-hunt-web"],
    "stored-xss": ["bug-bounty-hunt-xss", "bug-bounty-hunt-web"],
    "reflected-xss": ["bug-bounty-hunt-xss", "bug-bounty-hunt-web"],
    "dom-xss": ["bug-bounty-hunt-client-side", "bug-bounty-hunt-xss"],
    "second-order": ["attack-vector-thinking", "bug-bounty-hunt-web"],
    "second-order-xss": ["attack-vector-thinking", "bug-bounty-hunt-xss"],
    "ssrf": ["bug-bounty-hunt-ssrf", "bug-bounty-hunt-web"],
    "idor": ["bug-bounty-hunt-idor", "bug-bounty-hunt-api"],
    "bola": ["bug-bounty-hunt-idor", "bug-bounty-hunt-api"],
    "business-logic": ["bug-bounty-hunt-business-logic"],
    "auth": ["bug-bounty-hunt-auth"],
    "file-upload": ["bug-bounty-hunt-file-upload"],
    "xxe": ["bug-bounty-hunt-xxe-ssti"],
    "ssti": ["bug-bounty-hunt-xxe-ssti"],
    "lfi": ["bug-bounty-hunt-web"],
    "traversal": ["bug-bounty-hunt-web"],
    "csrf": ["bug-bounty-hunt-web"],
    "rce": ["bug-bounty-hunt-web", "exploit-development-lab"],
    "race": ["bug-bounty-hunt-business-logic"],
    "api": ["bug-bounty-hunt-api"],
}


def _skills_for_vector(vector):
    """Skill ids covering one matrix vector (from id/category/classes)."""
    found = []
    keys = [vector.get("id"), vector.get("category")]
    keys.extend(vector.get("bug_classes") or [])
    for key in keys:
        if not key:
            continue
        for skill in VECTOR_SKILLS.get(str(key).lower(), []):
            if skill not in found:
                found.append(skill)
    return found


def _latest_audit_dir(slug, audits_dir="audits"):
    """Newest audits/<slug>-*/ dir (by name), or None."""
    try:
        names = sorted(
            d for d in os.listdir(audits_dir)
            if d.startswith(slug + "-")
            and os.path.isdir(os.path.join(audits_dir, d)))
    except OSError:
        return None
    if not names:
        return None
    return os.path.join(audits_dir, names[-1])


def explain_audit(audit_dir, data_dir=None):
    """Explain one finished audit in plain language.

    Reads matrix.json, probe-plan.json, static.json and verdict.json
    from the audit dir. Returns a dict with sections:
    vectors (what was tried + what each means), probes (what each
    probe tested + how to read its result), findings (root -> guard
    -> missing condition + learn-next). Sections with no data are
    empty lists with a note — never invented.
    """
    matrix = _load_json(os.path.join(audit_dir, "matrix.json")) or {}
    plan_data = _load_json(os.path.join(audit_dir, "probe-plan.json")) or {}
    static_data = _load_json(os.path.join(audit_dir, "static.json")) or {}
    verdict = _load_json(os.path.join(audit_dir, "verdict.json")) or {}
    full_matrix = _load_matrix(data_dir)

    vectors = []
    tried_ids = set()
    matrix_entries = list(matrix.get("vectors", [])
                          or matrix.get("plan", []))
    # matrix.json also stores the priority list as plain ids.
    for vector_id in matrix.get("priority_vectors", []) or []:
        if isinstance(vector_id, str):
            matrix_entries.append({"id": vector_id})
    for entry in matrix_entries:
        if not isinstance(entry, dict):
            continue
        vector_id = entry.get("id") or entry.get("vector_id")
        if not vector_id:
            continue
        tried_ids.add(vector_id)
        full = _vector_by_id(full_matrix, vector_id)
        vectors.append({
            "id": vector_id,
            "name": (full or {}).get("name") or entry.get("name")
                    or vector_id,
            "what": (full or {}).get("description") or "",
            "priority": entry.get("priority"),
            "skills": _skills_for_vector(full) if full else [],
        })
    probes = []
    for probe in plan_data.get("plan", []) or []:
        if not isinstance(probe, dict):
            continue
        probes.append({
            "id": probe.get("id"),
            "title": probe.get("title") or probe.get("id"),
            "class": probe.get("class"),
            "role": probe.get("role"),
            "what_tested": probe.get("title") or "",
            "how_to_read": _how_to_read_probe(probe),
        })
    findings = []
    for finding in static_data.get("findings", []) or []:
        if not isinstance(finding, dict):
            continue
        findings.append({
            "id": finding.get("id"),
            "kind": finding.get("kind"),
            "title": finding.get("title"),
            "chain": _finding_chain(finding),
            "status": finding.get("status"),
        })
    decisions = verdict.get("decisions") or []
    notes = []
    if not vectors and not probes and not findings:
        notes.append("This audit dir has no matrix / probe-plan / "
                     "static data to explain — run an audit first.")
    return {
        "audit_dir": audit_dir,
        "slug": static_data.get("slug"),
        "vectors_tried": vectors,
        "probes": probes,
        "findings": findings,
        "decisions": [{"finding_id": d.get("finding_id"),
                       "decision": d.get("decision"),
                       "rationale": d.get("rationale")}
                      for d in decisions if isinstance(d, dict)],
        "notes": notes,
    }


def _how_to_read_probe(probe):
    """How to read one probe's result, from its own fields."""
    expected = probe.get("expected_status")
    marker = probe.get("expected_marker")
    vuln = probe.get("vulnerable_marker")
    parts = []
    if expected is not None:
        parts.append("safe = HTTP %s" % expected)
    if marker:
        parts.append("safe marker in body: %s" % marker)
    if vuln:
        parts.append("vulnerable marker in body: %s" % vuln)
    if not parts:
        return ("No expected status/marker recorded for this probe — "
                "read the body manually and compare it with the "
                "control request.")
    return ("; ".join(parts)
            + ". Anything else is inconclusive — run the control "
              "pair before concluding.")


def _finding_chain(finding):
    """Root -> guard -> missing condition, in plain language."""
    hypothesis = finding.get("hypothesis") or ""
    guard = finding.get("guard") or ""
    missing = finding.get("missing_condition") or ""
    chain = []
    if hypothesis:
        chain.append("Root: %s" % hypothesis)
    else:
        chain.append("Root: %s sink at %s:%s"
                     % (finding.get("kind"), finding.get("file"),
                        finding.get("line")))
    if guard:
        chain.append("Guard (what blocks it): %s" % guard)
    else:
        chain.append("Guard: none recorded in static analysis — "
                     "check the code yourself.")
    if missing:
        chain.append("Missing condition (what would make it real): %s"
                     % missing)
    return chain


def _render_vector(explained):
    """Render one explain_vector() result as text lines."""
    lines = ["Vector: %s (%s)" % (explained["id"], explained["name"]),
             "", "What it is:", "  %s" % explained["what"],
             "", "Why it matters:", "  %s" % explained["why"], ""]
    if explained["look_for"]:
        lines.append("Code patterns to look for:")
        for hint in explained["look_for"]:
            lines.append("  - %s" % hint)
        lines.append("")
    if explained["guards"]:
        lines.append("Guards that close it:")
        for guard in explained["guards"]:
            lines.append("  - %s" % guard)
        lines.append("")
    if explained["missing_conditions"]:
        lines.append("Missing conditions (what makes it a real finding):")
        for cond in explained["missing_conditions"]:
            lines.append("  - %s" % cond)
        lines.append("")
    if explained["learn_next"]:
        lines.append("Learn next:")
        for hint in explained["learn_next"]:
            lines.append("  - %s" % hint)
        lines.append("")
    return lines


def _render_audit(explained):
    """Render one explain_audit() result as text lines."""
    lines = ["Learn — audit %s" % explained["audit_dir"], ""]
    vectors = explained["vectors_tried"]
    lines.append("Vectors tried (%d):" % len(vectors))
    for vector in vectors:
        lines.append("- %s (%s)%s"
                     % (vector["id"], vector["name"],
                        (" — priority %s" % vector["priority"])
                        if vector.get("priority") else ""))
        if vector.get("what"):
            lines.append("    %s" % vector["what"])
        if vector.get("skills"):
            lines.append("    Read next: %s"
                         % ", ".join(vector["skills"]))
    lines.append("")
    probes = explained["probes"]
    lines.append("Probes (%d):" % len(probes))
    for probe in probes:
        lines.append("- %s [%s, role %s]: %s"
                     % (probe["id"], probe.get("class"),
                        probe.get("role"), probe.get("title")))
        lines.append("    How to read it: %s" % probe["how_to_read"])
    lines.append("")
    findings = explained["findings"]
    lines.append("Static findings (%d):" % len(findings))
    for finding in findings:
        lines.append("- %s [%s]: %s (status: %s)"
                     % (finding["id"], finding.get("kind"),
                        finding.get("title"), finding.get("status")))
        for step in finding["chain"]:
            lines.append("    %s" % step)
    lines.append("")
    decisions = explained["decisions"]
    if decisions:
        lines.append("Verdict decisions:")
        for decision in decisions:
            lines.append("- %s: %s"
                         % (decision.get("finding_id"),
                            decision.get("decision")))
            if decision.get("rationale"):
                lines.append("    %s" % decision["rationale"])
        lines.append("")
    for note in explained["notes"]:
        lines.append("Note: %s" % note)
    return lines


def build_learn_parser():
    """Argparse parser for `wp-audit learn`."""
    parser = argparse.ArgumentParser(prog="wp-audit learn")
    parser.add_argument("slug", nargs="?", default=None,
                        help="plugin slug (latest audit dir is used)")
    parser.add_argument("--audit-dir", default=None,
                        help="audit dir to explain")
    parser.add_argument("--vector", default=None,
                        help="explain one attack-matrix vector id")
    return parser


def cmd_learn(args):
    """Handler CLI `wp-audit learn` (return exit code).

    `wp-audit learn <slug>` explains the latest audit for the slug.
    `wp-audit learn --vector <id>` explains one matrix vector.
    Explains existing data only — never runs an audit or a probe.
    """
    if isinstance(args, (list, tuple)):
        args = build_learn_parser().parse_args(list(args))
    vector_id = getattr(args, "vector", None)
    if vector_id:
        explained = explain_vector(vector_id)
        if explained is None:
            print("learn: unknown vector id %r — check "
                  "data/attack_matrix.json for valid ids." % vector_id)
            return 2
        print("\n".join(_render_vector(explained)))
        return 0
    audit_dir = getattr(args, "audit_dir", None)
    if audit_dir is None:
        slug = getattr(args, "slug", None)
        if not slug:
            print("learn: need a slug, --audit-dir, or --vector.")
            print("  wp-audit learn <slug>")
            print("  wp-audit learn --vector <vector-id>")
            return 2
        audit_dir = _latest_audit_dir(slug)
        if not audit_dir:
            print("learn: no audit found for %s — run an audit "
                  "first, then learn from it." % slug)
            return 2
    if not os.path.isdir(audit_dir):
        print("learn: audit dir not found: %s" % audit_dir)
        return 2
    explained = explain_audit(audit_dir)
    print("\n".join(_render_audit(explained)))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(cmd_learn(sys.argv[1:]))
