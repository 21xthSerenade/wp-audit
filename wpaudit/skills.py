"""Access to the 35 custom skills encoded as data (data/skills/).

Each skill in ~/workspace/custom-skills/<skill-id>/SKILL.md is summarised
into one JSON file at data/skills/<skill-id>.json containing only what is
actionable: purpose, bug classes, tactic checklists, grep patterns,
dynamic probe hints, and hard rules. The original SKILL.md stays the full
source — the JSON files here are only machine-readable summaries.

Data paths are relative to the package (not cwd), following the matrix.py
pattern, so they can be imported from anywhere. Importing this module has
no side effects.
"""

import json
import os

# Module cache so JSON files are not re-read on every call.
_INDEX_CACHE = None
_SKILL_CACHE = {}


def _skills_dir():
    """The data/skills directory, relative to the package, not cwd."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "skills")


def _data_path(filename):
    """Data file path relative to the package, not cwd."""
    return os.path.join(_skills_dir(), filename)


def load_index():
    """Read data/skills/skills_index.json -> dict {"count": n, "skills": [...]}."""
    global _INDEX_CACHE
    if _INDEX_CACHE is None:
        with open(_data_path("skills_index.json"), encoding="utf-8") as f:
            _INDEX_CACHE = json.load(f)
    return _INDEX_CACHE


def list_skills():
    """Return the short list of all skills from the index.

    Each entry: {"id", "name", "category", "file", "summary"}.
    Order follows skills_index.json (alphabetical by id).
    """
    return list(load_index().get("skills", []))


def get_skill(skill_id):
    """Read one full skill from data/skills/<skill_id>.json -> dict.

    The dict contains: id, name, category, purpose, bug_classes, checklists,
    grep_patterns, probe_hints, key_rules, source_file.
    Return None when skill_id is unknown (not an exception,
    so the caller can continue with another skill).
    """
    if skill_id in _SKILL_CACHE:
        return _SKILL_CACHE[skill_id]
    path = _data_path(skill_id + ".json")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    _SKILL_CACHE[skill_id] = data
    return data


def _norm(text):
    """Normalise a bug class / vector id for matching (lowercase, strip)."""
    return str(text).strip().lower()


def skills_for_bug_class(bug_class):
    """Return the skills relevant to one bug class.

    A match is when bug_class equals (or is contained in) one of
    the skill's bug_classes, or appears in its probe_hints. Matching is
    case-insensitive. Example: "stored-xss" -> bug-bounty-hunt-xss,
    bug-bounty-hunt-web, patchstack-bug-bounty, attack-vector-thinking.
    """
    want = _norm(bug_class)
    if not want:
        return []
    out = []
    for entry in list_skills():
        skill = get_skill(entry["id"])
        if skill is None:
            continue
        classes = [_norm(c) for c in skill.get("bug_classes", [])]
        # Exact match, or one contains the other
        # ("sqli" matches "blind-sqli", "xss" matches "stored-xss").
        if any(want == c or want in c or c in want for c in classes):
            out.append(skill)
            continue
        hints = " ".join(skill.get("probe_hints", [])).lower()
        if want in hints:
            out.append(skill)
    return out


def skills_for_vector(vector_id):
    """Return the skills relevant to one vector in attack_matrix.json.

    The vector is looked up in data/attack_matrix.json; a skill matches when
    one of the vector's bug_classes is in the skill's bug_classes, or the
    vector id is mentioned in the skill's probe_hints. When attack_matrix.json
    does not exist yet (or vector_id is unknown), return [] — the caller can
    still use skills_for_bug_class() as a fallback.
    """
    matrix_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "data",
        "attack_matrix.json")
    if not os.path.isfile(matrix_path):
        return []
    with open(matrix_path, encoding="utf-8") as f:
        matrix = json.load(f)
    vector = None
    for v in matrix.get("vectors", []):
        if _norm(v.get("id")) == _norm(vector_id):
            vector = v
            break
    if vector is None:
        return []
    classes = {_norm(c) for c in vector.get("bug_classes", [])}
    vid = _norm(vector_id)
    out = []
    for entry in list_skills():
        skill = get_skill(entry["id"])
        if skill is None:
            continue
        skill_classes = {_norm(c) for c in skill.get("bug_classes", [])}
        if classes & skill_classes:
            out.append(skill)
            continue
        hints = " ".join(skill.get("probe_hints", [])).lower()
        if vid and vid in hints:
            out.append(skill)
    return out


if __name__ == "__main__":
    # Quick manual check: python3 -m wpaudit.skills
    print("total skill: %d" % len(list_skills()))
    for s in skills_for_bug_class("stored-xss"):
        print("stored-xss ->", s["id"])
    print("vector so-admin-render ->",
          [s["id"] for s in skills_for_vector("so-admin-render")])
