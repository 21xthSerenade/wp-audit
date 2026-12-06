"""Attack-vector matrix + hypothesis recorder (attack-vector-thinking).

Loads data/attack_matrix.json and data/plugin_profiles.json with paths
relative to the package (not cwd), so it can be called from anywhere.

Hypothesis schema (see ARCHITECTURE.md + attack-vector-thinking skill):
root problem -> guard -> why-failed -> missing condition -> variant.
Hypotheses are stored in <audit_dir>/hypotheses.json as a JSON list;
mark_dead marks hypotheses proven to be dead ends so they are not
blindly retested.
"""

import json
import os

# Module cache so JSON files are not re-read on every call.
_MATRIX_CACHE = None
_PROFILES_CACHE = None
_NICHES_CACHE = None
_THEME_PROFILES_CACHE = None
_THEME_NICHES_CACHE = None


def _data_path(filename):
    """Data file path relative to the package, not cwd."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", filename)


def load_matrix():
    """Read data/attack_matrix.json -> dict {"vectors": [...]}."""
    global _MATRIX_CACHE
    if _MATRIX_CACHE is None:
        with open(_data_path("attack_matrix.json"), encoding="utf-8") as f:
            _MATRIX_CACHE = json.load(f)
    return _MATRIX_CACHE


def load_profiles():
    """Read data/plugin_profiles.json -> dict {"profiles": {...}}."""
    global _PROFILES_CACHE
    if _PROFILES_CACHE is None:
        with open(_data_path("plugin_profiles.json"), encoding="utf-8") as f:
            _PROFILES_CACHE = json.load(f)
    return _PROFILES_CACHE["profiles"]


def load_niches():
    """Read data/plugin_niches.json -> dict {"niches": {...}}.

    Niches are keyword-driven labels under a broad plugin archetype
    (two-level taxonomy). Each niche maps to one archetype, which
    drives the factory builder and the probe relevance.
    """
    global _NICHES_CACHE
    if _NICHES_CACHE is None:
        with open(_data_path("plugin_niches.json"), encoding="utf-8") as f:
            _NICHES_CACHE = json.load(f)
    return _NICHES_CACHE["niches"]


def load_theme_profiles():
    """Read data/theme_profiles.json -> dict {"profiles": {...}}."""
    global _THEME_PROFILES_CACHE
    if _THEME_PROFILES_CACHE is None:
        with open(_data_path("theme_profiles.json"), encoding="utf-8") as f:
            _THEME_PROFILES_CACHE = json.load(f)
    return _THEME_PROFILES_CACHE["profiles"]


def load_theme_niches():
    """Read data/theme_niches.json -> dict {"niches": {...}}."""
    global _THEME_NICHES_CACHE
    if _THEME_NICHES_CACHE is None:
        with open(_data_path("theme_niches.json"), encoding="utf-8") as f:
            _THEME_NICHES_CACHE = json.load(f)
    return _THEME_NICHES_CACHE["niches"]


def _vector_ids():
    """Set of all vector ids in the matrix (for validation)."""
    return {v["id"] for v in load_matrix().get("vectors", [])}


def priority_vectors(plugin_type):
    """Return ordered vector ids for a plugin or theme type.

    The order comes from plugin_profiles.json (or theme_profiles.json
    for theme- types); only ids that actually exist in
    attack_matrix.json are returned. When the type is unknown or the
    profile is empty, return the highest-priority vectors from the
    matrix (priority 5 first, then 4, ...).
    """
    profiles = load_profiles()
    known = _vector_ids()
    profile = profiles.get(plugin_type)
    if not profile:
        profile = (load_theme_profiles().get(plugin_type)
                   or profiles.get("other") or {})
    ids = [v for v in profile.get("priority_vectors", []) if v in known]
    if ids:
        return ids
    # Fallback: highest-priority vectors in the whole matrix.
    vectors = sorted(load_matrix().get("vectors", []),
                     key=lambda v: (-v.get("priority", 1), v["id"]))
    return [v["id"] for v in vectors[:8]]


def _load_hypotheses(audit_dir):
    """Read hypotheses.json; tolerant of a missing file / dict format."""
    path = os.path.join(audit_dir, "hypotheses.json")
    if not os.path.exists(path):
        return [], path
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        return data.get("hypotheses", []), path
    if isinstance(data, list):
        return data, path
    return [], path


def _save_hypotheses(path, hypotheses):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(hypotheses, f, indent=2, ensure_ascii=False)
        f.write("\n")


def _next_hyp_id(hypotheses):
    """Next id: H1, H2, ... based on the largest numeric suffix."""
    biggest = 0
    for h in hypotheses:
        hid = str(h.get("id", ""))
        if hid.startswith("H") and hid[1:].isdigit():
            biggest = max(biggest, int(hid[1:]))
    return "H%d" % (biggest + 1)


def new_hypothesis(audit_dir, hypothesis_dict):
    """Create a new hypothesis and save/append it to <audit_dir>/hypotheses.json.

    hypothesis_dict uses the attack-vector-thinking schema:
        root_problem: root cause (entrypoint, trust boundary, object, sink)
        guard: what (supposedly) blocks it
        why_failed: why the first approach failed (filled in after probing)
        missing_condition: what condition would make it exploitable
        variant: next variant / chain to try
    Optional fields: title, entrypoint, role, status (default "candidate").

    Returns: the stored hypothesis dict (including the new "H<n>" id).
    """
    hypotheses, path = _load_hypotheses(audit_dir)
    record = {
        "id": _next_hyp_id(hypotheses),
        "title": hypothesis_dict.get("title", ""),
        "entrypoint": hypothesis_dict.get("entrypoint", ""),
        "role": hypothesis_dict.get("role", ""),
        # Core attack-vector-thinking schema:
        "root_problem": hypothesis_dict.get("root_problem", ""),
        "guard": hypothesis_dict.get("guard", ""),
        "why_failed": hypothesis_dict.get("why_failed", ""),
        "missing_condition": hypothesis_dict.get("missing_condition", ""),
        "variant": hypothesis_dict.get("variant", ""),
        "status": hypothesis_dict.get("status", "candidate"),
    }
    hypotheses.append(record)
    os.makedirs(audit_dir, exist_ok=True)
    _save_hypotheses(path, hypotheses)
    return record


def mark_dead(audit_dir, hyp_id, guard, missing_condition):
    """Mark a hypothesis as dead, with its guard + missing condition.

    Goal: hypotheses already proven to be dead ends are not blindly
    retested in the next audit; the recorded guard and missing condition
    explain why it is a dead end.

    Returns: the updated hypothesis dict.
    Raises: ValueError when hyp_id is not found in hypotheses.json.
    """
    hypotheses, path = _load_hypotheses(audit_dir)
    for h in hypotheses:
        if h.get("id") == hyp_id:
            h["status"] = "dead"
            h["guard"] = guard
            h["missing_condition"] = missing_condition
            _save_hypotheses(path, hypotheses)
            return h
    raise ValueError("hypothesis %s not found in %s" % (hyp_id, path))


if __name__ == "__main__":
    # Quick test: show the first 5 vectors for the form type.
    print(priority_vectors("form")[:5])
    print(priority_vectors("seo")[:5])
