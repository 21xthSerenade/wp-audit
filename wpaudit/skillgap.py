"""skillgap.py — skill-gap analyzer (v1.1, real).

Goal
----
After an audit, tell the user which skills to read next — not by
guessing, but by comparing the vectors the audit TRIED against the
vectors it MISSED (or never got to).

Inputs (all local files, no network)
------------------------------------
- data/attack_matrix.json — the full vector list (what COULD be tried).
- The audit's probe plan: data/probe-plan.json when the audit saved
  one, else the probe ids in dynamic.json "probes" (what WAS tried).
- static.json findings + verdict.json weak_candidates (what was
  FOUND, and what was left weak — a weak candidate in a vector the
  audit barely probed is a strong "read this skill" signal).
- data/skills/skills_index.json — the skill catalogue (35 skills:
  bug-bounty-hunt-*, attack-vector-thinking, red-team-*, blue-team-*,
  threat-intel-osint, ...), each with the vectors/classes it covers.

Mapping
-------
Each attack vector maps to 1+ skills (VECTOR_SKILLS table, shared
with wpaudit/learn.py, e.g. "sqli" -> bug-bounty-hunt-sqli +
bug-bounty-hunt-web, "second-order" -> attack-vector-thinking +
bug-bounty-hunt-web, "ssrf" -> bug-bounty-hunt-ssrf,
"business-logic" -> bug-bounty-hunt-business-logic, ...). A vector
counts as MISSED when it is in the matrix priority list for this
plugin type but no probe for it appears in the audit's plan/results,
or when its probes all ended "inconclusive" without a control pair.

Output
------
`wp-audit skillgap <audit-dir>` prints the top 3 skills to read,
each with: the missed vectors behind it, one line on why it matters
for THIS plugin type, and the skill file path
(data/skills/<name>.json). No more than 3 — the point is a short
reading list, not a catalogue dump. Exit 0 with the list, 1 when the
audit dir has no usable plan data.

Python 3.8+ stdlib only. Comments in simple English.
"""

import argparse
import json
import os

__all__ = ["cmd_skillgap", "build_skillgap_parser", "analyze_skillgap"]

# Vector id / category / bug class -> skill ids. Shared with learn.py
# (imported when available so the two modules never drift apart).
try:
    from .learn import VECTOR_SKILLS
except Exception:
    VECTOR_SKILLS = {
        "sqli": ["bug-bounty-hunt-sqli", "bug-bounty-hunt-web"],
        "xss": ["bug-bounty-hunt-xss", "bug-bounty-hunt-web"],
        "second-order": ["attack-vector-thinking", "bug-bounty-hunt-web"],
        "ssrf": ["bug-bounty-hunt-ssrf", "bug-bounty-hunt-web"],
        "idor": ["bug-bounty-hunt-idor", "bug-bounty-hunt-api"],
        "business-logic": ["bug-bounty-hunt-business-logic"],
        "auth": ["bug-bounty-hunt-auth"],
        "file-upload": ["bug-bounty-hunt-file-upload"],
        "xxe": ["bug-bounty-hunt-xxe-ssti"],
        "ssti": ["bug-bounty-hunt-xxe-ssti"],
        "lfi": ["bug-bounty-hunt-web"],
        "api": ["bug-bounty-hunt-api"],
    }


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


def _load_json_file(path):
    """Load JSON; {} when missing or broken (never raises)."""
    data = _load_json(path)
    return data if isinstance(data, dict) else {}


def _skills_for_vector(vector):
    """Skill ids covering one matrix vector (id/category/bug classes)."""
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


def _probe_coverage(plan_data, dynamic_data):
    """What the audit tried: probe ids, probe classes, inconclusive ids.

    Returns {"ids", "classes", "inconclusive_ids"} — sets of strings.
    """
    ids = set()
    classes = set()
    inconclusive = set()
    for probe in plan_data.get("plan", []) or []:
        if not isinstance(probe, dict):
            continue
        if probe.get("id"):
            ids.add(probe["id"])
        if probe.get("class"):
            classes.add(str(probe["class"]).lower())
    for probe in dynamic_data.get("probes", []) or []:
        if not isinstance(probe, dict):
            continue
        if probe.get("id"):
            ids.add(probe["id"])
        if probe.get("class"):
            classes.add(str(probe["class"]).lower())
        if str(probe.get("verdict") or "").lower() == "inconclusive":
            inconclusive.add(probe.get("id"))
    return {"ids": ids, "classes": classes, "inconclusive": inconclusive}


def _vector_tried(vector, coverage):
    """True when any probe covers this vector (id or bug class)."""
    for probe_id in vector.get("probe_ids") or []:
        if probe_id in coverage["ids"]:
            return True
    for cls in vector.get("bug_classes") or []:
        if str(cls).lower() in coverage["classes"]:
            return True
    return False


def _vector_inconclusive(vector, coverage):
    """True when the vector's probes all ended inconclusive.

    Only meaningful when dynamic results exist; when there are no
    results at all, "not tried" is the honest label instead.
    """
    if not coverage["inconclusive"] and not coverage["ids"]:
        return False
    probe_ids = [p for p in (vector.get("probe_ids") or [])
                 if p in coverage["ids"]]
    if not probe_ids:
        return False
    return all(p in coverage["inconclusive"] for p in probe_ids)


def _weak_vector_keys(static_data, verdict):
    """Vector keys behind weak candidates (PARK decisions + open findings).

    Returns a set of lowercase keys (finding kinds + decision ids)
    that the skill mapping can match.
    """
    keys = set()
    for decision in verdict.get("decisions") or []:
        if not isinstance(decision, dict):
            continue
        if str(decision.get("decision") or "").upper() == "PARK":
            if decision.get("finding_id"):
                keys.add(str(decision["finding_id"]).lower())
    for finding in static_data.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        if str(finding.get("status") or "").upper() == "CONFIRMED":
            continue
        if finding.get("kind"):
            keys.add(str(finding["kind"]).lower())
    return keys


def analyze_skillgap(audit_dir, data_dir=None):
    """Analyze one audit dir. Returns a result dict (never raises for bad data).

    {"audit_dir", "plugin_type", "missed_vectors": [...],
     "recommendations": [{skill, file, missed_vectors, why}],
     "usable": bool, "note": "..."}
    "usable" is False when the audit dir has no probe-plan / matrix /
    dynamic data to analyze — the caller must exit 1, not guess.
    """
    data_dir = data_dir or _data_dir()
    matrix_data = _load_json_file(os.path.join(audit_dir, "matrix.json"))
    plan_data = _load_json_file(os.path.join(audit_dir, "probe-plan.json"))
    dynamic_data = _load_json_file(os.path.join(audit_dir, "dynamic.json"))
    static_data = _load_json_file(os.path.join(audit_dir, "static.json"))
    verdict = _load_json_file(os.path.join(audit_dir, "verdict.json"))
    full_matrix = _load_json_file(
        os.path.join(data_dir, "attack_matrix.json"))
    skills_index = _load_json_file(
        os.path.join(data_dir, "skills", "skills_index.json"))

    has_plan = bool(plan_data.get("plan"))
    has_matrix = bool(matrix_data.get("priority_vectors"))
    has_dynamic = bool(dynamic_data.get("probes"))
    if not has_plan and not has_matrix and not has_dynamic:
        return {
            "audit_dir": audit_dir,
            "plugin_type": matrix_data.get("plugin_type")
                           or plan_data.get("plugin_type"),
            "missed_vectors": [],
            "recommendations": [],
            "usable": False,
            "note": "no usable plan data in %s — need probe-plan.json, "
                    "matrix.json, or dynamic.json (run an audit first)"
                    % audit_dir,
        }
    plugin_type = (matrix_data.get("plugin_type")
                   or plan_data.get("plugin_type") or "unknown")
    priority = list(matrix_data.get("priority_vectors") or [])
    vectors_by_id = {}
    for vector in full_matrix.get("vectors", []) or []:
        if isinstance(vector, dict) and vector.get("id"):
            vectors_by_id[vector["id"]] = vector
    # Priority list is the "should have tried" set; when the audit
    # saved no priority list, every matrix vector counts as candidate.
    candidate_ids = priority or sorted(vectors_by_id)
    coverage = _probe_coverage(plan_data, dynamic_data)
    weak_keys = _weak_vector_keys(static_data, verdict)

    missed = []
    for vector_id in candidate_ids:
        vector = vectors_by_id.get(vector_id)
        if vector is None:
            continue
        tried = _vector_tried(vector, coverage)
        inconclusive = _vector_inconclusive(vector, coverage)
        if not tried or inconclusive:
            missed.append({
                "id": vector_id,
                "name": vector.get("name") or vector_id,
                "category": vector.get("category") or "",
                "description": vector.get("description") or "",
                "reason": ("all probes inconclusive, no control pair"
                           if inconclusive else "never probed"),
                "weak": bool(
                    weak_keys & {str(vector_id).lower(),
                                 str(vector.get("category") or "").lower()}
                    | {str(c).lower()
                       for c in (vector.get("bug_classes") or [])}
                    & weak_keys),
            })
    # Score skills: one point per missed vector, +2 when a weak
    # candidate sits in that vector (strong "read this" signal).
    skill_scores = {}
    for vector in missed:
        full = vectors_by_id.get(vector["id"]) or {}
        for skill in _skills_for_vector(full):
            entry = skill_scores.setdefault(
                skill, {"skill": skill, "score": 0, "vectors": []})
            entry["score"] += 1
            if vector["weak"]:
                entry["score"] += 2
            entry["vectors"].append(vector)
    skill_meta = {}
    for skill in skills_index.get("skills", []) or []:
        if isinstance(skill, dict) and skill.get("id"):
            skill_meta[skill["id"]] = skill
    ranked = sorted(skill_scores.values(),
                    key=lambda e: (-e["score"], e["skill"]))
    recommendations = []
    for entry in ranked[:3]:
        skill_id = entry["skill"]
        meta = skill_meta.get(skill_id) or {}
        vectors = entry["vectors"]
        weak_here = [v for v in vectors if v["weak"]]
        why = ("This %s plugin was %s in %s — %s missed vector(s) "
               "in this area%s."
               % (plugin_type,
                  "barely probed" if weak_here else "not covered",
                  skill_id,
                  len(vectors),
                  (" including a weak candidate left open"
                   if weak_here else "")))
        recommendations.append({
            "skill": skill_id,
            "name": meta.get("name") or skill_id,
            "file": meta.get("file") or "data/skills/%s.json" % skill_id,
            "summary": meta.get("summary") or "",
            "missed_vectors": [v["id"] for v in vectors],
            "why": why,
        })
    return {
        "audit_dir": audit_dir,
        "plugin_type": plugin_type,
        "missed_vectors": missed,
        "recommendations": recommendations,
        "usable": True,
        "note": "",
    }


def _resolve_audit_dir(arg, audits_dir="audits"):
    """An audit dir path, or the latest audits/<slug>-*/ for a slug."""
    if not arg:
        return None
    if os.path.isdir(arg):
        return arg
    try:
        names = sorted(
            d for d in os.listdir(audits_dir)
            if d.startswith(arg + "-")
            and os.path.isdir(os.path.join(audits_dir, d)))
    except OSError:
        return None
    if not names:
        return None
    return os.path.join(audits_dir, names[-1])


def build_skillgap_parser():
    """Argparse parser for `wp-audit skillgap ...`."""
    parser = argparse.ArgumentParser(prog="wp-audit skillgap")
    parser.add_argument("audit_dir", nargs="?", default=None,
                        help="audit dir, or a plugin slug")
    return parser


def cmd_skillgap(args):
    """Handler CLI `wp-audit skillgap` (return exit code).

    Exit 0 with the top-3 reading list, 1 when the audit dir has no
    usable plan data, 2 on bad usage.
    """
    if isinstance(args, (list, tuple)):
        args = build_skillgap_parser().parse_args(list(args))
    arg = getattr(args, "audit_dir", None)
    if not arg:
        print("skillgap: need an audit dir or a plugin slug.")
        print("  wp-audit skillgap <audit-dir|slug>")
        return 2
    audit_dir = _resolve_audit_dir(arg)
    if not audit_dir:
        print("skillgap: no audit dir found for %s." % arg)
        return 2
    result = analyze_skillgap(audit_dir)
    if not result["usable"]:
        print("skillgap: %s" % result["note"])
        return 1
    recommendations = result["recommendations"]
    if not recommendations:
        print("skillgap: no missed vectors found for %s — the audit "
              "covered its priority vectors." % audit_dir)
        return 0
    print("skillgap: top %d skill(s) to read next (%s, %d missed "
          "vector(s)):"
          % (len(recommendations), result["plugin_type"],
             len(result["missed_vectors"])))
    for rec in recommendations:
        print("")
        print("  %s — %s" % (rec["skill"], rec["name"]))
        print("    file: %s" % rec["file"])
        print("    missed vectors: %s"
              % ", ".join(rec["missed_vectors"]))
        print("    why: %s" % rec["why"])
        if rec["summary"]:
            print("    %s" % rec["summary"])
    return 0


if __name__ == "__main__":
    import sys
    raise SystemExit(cmd_skillgap(build_skillgap_parser().parse_args()))
