"""wp-audit — audit presets (quick / full / deep).

An audit preset bundles a tactics budget with a vector set, so the
interactive menu asks ONE question instead of a number: pick a preset
and the audit run gets the matching budget + vectors.

Presets (budgets come from ``wpaudit.settings`` — the same constants
the ``--tactics`` flag uses, so the CLI flag and the presets can never
drift apart):

* quick — light: 10,000 tactics, core vectors only (the attack-vector
  matrix's top-priority tier, priority 5). A fast first pass.
* full  — default: 50,000 tactics, the default per-type priority
  vectors from the attack-vector matrix. The normal audit.
* deep  — maximum: 132,125 tactics (the whole tactic space), ALL
  vectors in the matrix. The exhaustive audit.

Vector modes:

* "core"    — only the matrix vectors with priority >= CORE_PRIORITY
  (the top tier). Small, highest-signal set.
* "default" — the per-type priority vectors
  (``matrix.priority_vectors(plugin_type)``) — the audit's normal
  behaviour, unchanged.
* "all"     — every vector id in the matrix, highest priority first.

The CLI ``--tactics`` flag is unchanged: ``--tactics N`` /
``--tactics max`` still works, and ``--preset NAME`` on the command
line overrides ``--tactics`` for the budget. The menu no longer asks
for a number at all — it asks for a preset at the end of the audit
flow.

All functions here are pure (they take the vector list as an
argument, or fall back to loading the matrix) so they are unit
testable with dummy data.
"""

import copy

from .settings import DEFAULT_TACTICS_BUDGET, TACTICS_BUDGET_MAX

try:
    from . import i18n as _i18n
except ImportError:
    _i18n = None


def _t(key, default):
    """Localised user-facing string; English `default` when i18n is absent."""
    if _i18n is not None:
        try:
            if key in _i18n.STRINGS:
                return _i18n.t(key)
        except Exception:
            pass
    return default


PRESET_NAMES = ("quick", "full", "deep")
DEFAULT_PRESET = "full"

# Core vectors = the matrix's top-priority tier (priority 5 is the
# highest tier in data/attack_matrix.json).
CORE_PRIORITY = 5

# Light preset budget: a fast first pass, well under the default.
QUICK_TACTICS_BUDGET = 10000

PRESETS = {
    "quick": {
        "tactics": QUICK_TACTICS_BUDGET,
        "vectors": "core",
        "label": "Quick",
        "summary": "light — 10,000 tactics, core vectors only",
        "description": "Fast first pass: a small tactics budget and "
                       "only the highest-priority (core) attack vectors.",
    },
    "full": {
        "tactics": DEFAULT_TACTICS_BUDGET,
        "vectors": "default",
        "label": "Full",
        "summary": "default — 50,000 tactics, default vectors",
        "description": "The normal audit: the default tactics budget "
                       "and the per-type priority vectors from the "
                       "attack-vector matrix.",
    },
    "deep": {
        "tactics": TACTICS_BUDGET_MAX,
        "vectors": "all",
        "label": "Deep",
        "summary": "maximum — 132,125 tactics, all vectors",
        "description": "The exhaustive audit: the whole tactic space "
                       "and every vector in the attack-vector matrix.",
    },
}


def preset_names():
    """Preset names in menu order: quick, full, deep."""
    return list(PRESET_NAMES)


def get_preset(name):
    """A copy of the preset dict for ``name`` (case-insensitive), or
    None when the name is unknown."""
    if name is None:
        return None
    preset = PRESETS.get(str(name).strip().lower())
    if preset is None:
        return None
    return copy.deepcopy(preset)


def normalize_preset_choice(text):
    """Normalise a menu answer to a preset name.

    Empty / blank / unknown input -> "full" (the default). The menu
    prints a note when the input was non-empty but unknown.
    """
    if text is None:
        return DEFAULT_PRESET
    cleaned = str(text).strip().lower()
    if cleaned in PRESETS:
        return cleaned
    return DEFAULT_PRESET


def preset_tactics(name):
    """Tactics budget for a preset name. Raises ValueError when the
    name is unknown."""
    preset = get_preset(name)
    if preset is None:
        raise ValueError(_t("unknown_preset_quick_full_deep", "unknown preset: %s (quick/full/deep)") % (name,))
    return preset["tactics"]


def core_vector_ids(vectors):
    """Core vector ids from a matrix vector list (pure).

    ``vectors`` is a list of dicts with "id" and "priority" keys (as
    in data/attack_matrix.json). Returns the ids with priority >=
    CORE_PRIORITY, sorted by id so the result is deterministic.
    """
    ids = [v.get("id") for v in (vectors or [])
           if v.get("id") and v.get("priority", 1) >= CORE_PRIORITY]
    return sorted(ids)


def all_vector_ids(vectors):
    """All vector ids from a matrix vector list (pure).

    Returns every id, highest priority first (ties broken by id, so
    the result is deterministic).
    """
    items = [v for v in (vectors or []) if v.get("id")]
    items.sort(key=lambda v: (-v.get("priority", 1), v.get("id")))
    return [v.get("id") for v in items]


def _load_matrix_vectors():
    """All vectors from data/attack_matrix.json (lazy import so this
    module stays importable without the data files)."""
    from . import matrix as matrix_mod
    return matrix_mod.load_matrix().get("vectors", [])


def preset_vectors(name, plugin_type=None, vectors=None,
                   default_vectors=None):
    """Vector ids for a preset (pure when ``vectors`` /
    ``default_vectors`` are given).

    * "core"    -> core_vector_ids(vectors) (matrix loaded when
      ``vectors`` is None).
    * "default" -> ``default_vectors`` when given, else the per-type
      priority vectors from the matrix.
    * "all"     -> all_vector_ids(vectors) (matrix loaded when
      ``vectors`` is None).

    Raises ValueError for an unknown preset name.
    """
    preset = get_preset(name)
    if preset is None:
        raise ValueError(_t("unknown_preset_quick_full_deep", "unknown preset: %s (quick/full/deep)") % (name,))
    mode = preset["vectors"]
    if mode == "core":
        if vectors is None:
            vectors = _load_matrix_vectors()
        return core_vector_ids(vectors)
    if mode == "all":
        if vectors is None:
            vectors = _load_matrix_vectors()
        return all_vector_ids(vectors)
    # "default": the audit's normal per-type priority vectors.
    if default_vectors is not None:
        return list(default_vectors)
    from . import matrix as matrix_mod
    return matrix_mod.priority_vectors(plugin_type or "other")


def apply_preset(name, plugin_type=None, vectors=None,
                 default_vectors=None):
    """Bundle for one audit run: ``{"name", "tactics", "vectors"}``.

    Raises ValueError for an unknown preset name.
    """
    preset = get_preset(name)
    if preset is None:
        raise ValueError(_t("unknown_preset_quick_full_deep", "unknown preset: %s (quick/full/deep)") % (name,))
    return {
        "name": normalize_preset_choice(name),
        "tactics": preset["tactics"],
        "vectors": preset_vectors(name, plugin_type, vectors=vectors,
                                  default_vectors=default_vectors),
    }
