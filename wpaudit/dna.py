"""wp-audit — cross-plugin learning via DNA profiles (spec #11, P0).

Idea: plugins that look alike break alike. A form plugin built on
Freemius with a dozen AJAX handlers probably has the same weak spots
as the last Freemius form plugin that gave up a finding. This module
records a small "DNA" profile per plugin (framework, libraries,
finding patterns, which tactic families already hit) and, for a new
target, ranks the tactic families that hit on the most similar
plugins first — so the audit starts with the tactics most likely to
work, instead of the generic matrix order.

Similarity is a plain Jaccard index over the sets {framework} +
libs + patterns: shared elements / all elements. No weights, no
magic — the user can read the score and see exactly why two plugins
count as similar.

Store: one JSON file, `hunt/dna.json`, keyed by slug. Every read and
write is defensive: a missing or corrupt store behaves like an empty
one, and a failed write is reported (False) instead of raised, so a
broken store can never break an audit.
"""

import argparse
import datetime
import json
import os

__all__ = [
    "build_dna_profile",
    "record_hit",
    "similarity",
    "prioritize_for_target",
    "load_dna_store",
    "cmd_dna",
    "register_parser",
]

DNA_FILENAME = "dna.json"

# Substring (lowercased path) -> framework / library label. Checked in
# order; the first framework match wins, libraries all accumulate.
_FRAMEWORK_HINTS = (
    ("freemius", "freemius"),
    ("elementor", "elementor"),
    ("woocommerce", "woocommerce"),
    ("react", "react"),
    ("vue", "vue"),
    ("gutenberg", "gutenberg"),
    ("blocks/", "gutenberg"),
    ("jquery", "jquery"),
    ("bootstrap", "bootstrap"),
    ("tailwind", "tailwind"),
)

_LIBRARY_HINTS = (
    ("freemius", "freemius"),
    ("vendor/", "composer"),
    ("composer", "composer"),
    ("react", "react"),
    ("vue", "vue"),
    ("elementor", "elementor"),
    ("woocommerce", "woocommerce"),
    ("gutenberg", "gutenberg"),
    ("jquery", "jquery"),
    ("bootstrap", "bootstrap"),
    ("tailwind", "tailwind"),
    ("monolog", "monolog"),
    ("guzzle", "guzzle"),
    ("phpmailer", "phpmailer"),
    ("firebase", "firebase"),
    ("stripe", "stripe"),
    ("node_modules", "npm"),
)


def _repo_root():
    """Repo root (parent of the wpaudit/ package dir)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _default_store_path():
    """Default DNA store: <repo>/hunt/dna.json."""
    return os.path.join(_repo_root(), "hunt", DNA_FILENAME)


def _collect_paths(static_data):
    """All file paths mentioned in a static.json dict (lowercased)."""
    paths = set()
    if not isinstance(static_data, dict):
        return paths
    for key in ("findings", "entry_points", "sinks"):
        for item in static_data.get(key) or []:
            if isinstance(item, dict) and item.get("file"):
                paths.add(str(item["file"]).lower())
    for item in static_data.get("largest_files") or []:
        if isinstance(item, dict) and item.get("file"):
            paths.add(str(item["file"]).lower())
        elif isinstance(item, str):
            paths.add(item.lower())
    for key in ("first_party", "vendored"):
        for item in static_data.get(key) or []:
            if isinstance(item, str):
                paths.add(item.lower())
    return paths


def build_dna_profile(meta, static_data):
    """Build a DNA profile from fetch meta + static audit data.

    meta: dict from fetch_plugin()/fetch.json (slug, name, version,
    active_installs) — may be partial, everything is optional.
    static_data: dict from static.run_static()/static.json (findings,
    entry_points, sinks, largest_files) — may be partial too.

    Returns:
        {slug, name, version, active_installs, framework, libs[],
         patterns[], vectors_tried[], tactic_families_hit[]}
    framework is guessed from file names / libraries present
    (freemius, react, vue, elementor, woocommerce, gutenberg, ...),
    "plain-php" when nothing matches. patterns are the distinct
    static finding kinds, sorted.
    """
    meta = meta if isinstance(meta, dict) else {}
    static_data = static_data if isinstance(static_data, dict) else {}
    paths = _collect_paths(static_data)
    framework = "plain-php"
    for needle, label in _FRAMEWORK_HINTS:
        if any(needle in path for path in paths):
            framework = label
            break
    libs = sorted({label for needle, label in _LIBRARY_HINTS
                   if any(needle in path for path in paths)})
    patterns = sorted({str(f.get("kind")) for f in
                       (static_data.get("findings") or [])
                       if isinstance(f, dict) and f.get("kind")})
    return {
        "slug": meta.get("slug"),
        "name": meta.get("name") or meta.get("slug"),
        "version": meta.get("version"),
        "active_installs": meta.get("active_installs"),
        "framework": framework,
        "libs": libs,
        "patterns": patterns,
        "vectors_tried": [],
        "tactic_families_hit": [],
    }


def load_dna_store(store_path=None):
    """Load the DNA store ({slug: profile}); {} when missing/corrupt."""
    path = store_path or _default_store_path()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_dna_store(store, store_path=None):
    """Save the DNA store atomically (tmp + replace). False on failure."""
    path = store_path or _default_store_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(store, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def record_hit(slug, tactic_family, dna_profile, store_path=None):
    """Persist a tactic-family hit for one plugin.

    The plugin's DNA profile is stored (or updated) under its slug,
    and tactic_family is added to its tactic_families_hit list
    (once — no duplicates). dna_profile may be a fresh profile from
    build_dna_profile() or None (then only the hit is recorded
    against whatever is already stored). Never raises on IO errors;
    returns True when the store was written, False otherwise.
    """
    try:
        store = load_dna_store(store_path)
        entry = store.get(slug)
        if not isinstance(entry, dict):
            entry = {}
        if isinstance(dna_profile, dict):
            for key in ("name", "version", "active_installs",
                        "framework", "libs", "patterns"):
                if dna_profile.get(key) is not None:
                    entry[key] = dna_profile[key]
        entry["slug"] = slug
        hits = entry.get("tactic_families_hit") or []
        if not isinstance(hits, list):
            hits = []
        if tactic_family and tactic_family not in hits:
            hits.append(tactic_family)
        entry["tactic_families_hit"] = hits
        entry["updated"] = datetime.datetime.now().isoformat(
            timespec="seconds")
        store[slug] = entry
        return _save_dna_store(store, store_path)
    except Exception:
        return False


def _dna_set(profile):
    """The set similarity is computed over: {framework} + libs + patterns."""
    if not isinstance(profile, dict):
        return set()
    out = set()
    if profile.get("framework"):
        out.add("fw:%s" % profile["framework"])
    for lib in profile.get("libs") or []:
        out.add("lib:%s" % lib)
    for pattern in profile.get("patterns") or []:
        out.add("pat:%s" % pattern)
    return out


def similarity(a, b):
    """Jaccard similarity between two DNA profiles (0.0 .. 1.0).

    Shared framework / libs / patterns divided by all of them.
    0.0 when both profiles are empty (no basis to call them similar).
    Pure function — no IO, easy to unit-test.
    """
    set_a = _dna_set(a)
    set_b = _dna_set(b)
    union = set_a | set_b
    if not union:
        return 0.0
    return len(set_a & set_b) / len(union)


def prioritize_for_target(dna_profile, store_path=None):
    """Rank tactic families for a target, learned from similar plugins.

    For every OTHER plugin in the store, compute its similarity to
    the target; each tactic family that hit on that plugin earns
    weight equal to that similarity. Families are returned ordered
    by total weight desc (ties: alphabetical). Plugins with zero
    similarity contribute nothing — a hit on an unrelated plugin
    says nothing about this target.

    Returns an ordered list of tactic family names (possibly empty
    when the store has no similar plugin with hits).
    """
    if not isinstance(dna_profile, dict):
        return []
    store = load_dna_store(store_path)
    target_slug = dna_profile.get("slug")
    weights = {}
    for slug, other in store.items():
        if slug == target_slug:
            continue
        if not isinstance(other, dict):
            continue
        sim = similarity(dna_profile, other)
        if sim <= 0:
            continue
        for family in other.get("tactic_families_hit") or []:
            weights[family] = weights.get(family, 0.0) + sim
    return sorted(weights, key=lambda f: (-weights[f], f))


def _find_audit_dir(slug, audits_dir):
    """Latest audit dir for a slug (audits/<slug>-<version>/)."""
    try:
        from .checkpoint import find_audit_dir
        found = find_audit_dir(audits_dir, slug)
        if found:
            return found
    except ImportError:
        pass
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


def _read_json_quiet(path):
    """Load a JSON dict; {} when missing/unreadable."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def cmd_dna(args):
    """CLI entry: wp-audit dna <slug>.

    Prints the stored DNA profile for the slug (built fresh from the
    latest audit when nothing is stored yet) plus the tactic
    families prioritized for it by similarity to other plugins.
    No network, no lab. Returns an exit code (0 = ok, 2 = no data).
    """
    slug = getattr(args, "slug", None)
    if not slug:
        print("dna: a plugin/theme slug is required.")
        return 2
    audit_dir = getattr(args, "audit_dir", None)
    if not audit_dir:
        audit_dir = _find_audit_dir(
            slug, getattr(args, "audits_dir", "audits"))
    store_path = getattr(args, "store", None)
    store = load_dna_store(store_path)
    profile = store.get(slug)
    if audit_dir:
        meta = _read_json_quiet(os.path.join(audit_dir, "fetch.json"))
        static_data = _read_json_quiet(
            os.path.join(audit_dir, "static.json"))
        fresh = build_dna_profile(meta, static_data)
        fresh["slug"] = slug
        if isinstance(profile, dict):
            # Stored hits survive a rebuild; fresh code facts win.
            for key in ("tactic_families_hit", "vectors_tried"):
                if profile.get(key):
                    fresh[key] = profile[key]
        profile = fresh
    if not isinstance(profile, dict) or not profile.get("slug"):
        print("dna: no DNA profile for %s — run an audit first, or "
              "record a hit with record_hit()." % slug)
        return 2
    print("DNA profile for %s:" % slug)
    print("  framework: %s" % profile.get("framework"))
    print("  libs: %s" % ", ".join(profile.get("libs") or ["-"]))
    print("  patterns: %s" % ", ".join(profile.get("patterns") or ["-"]))
    hits = profile.get("tactic_families_hit") or []
    print("  tactic families that hit here: %s"
          % (", ".join(hits) if hits else "-"))
    ranked = prioritize_for_target(profile, store_path)
    if ranked:
        print("Prioritized tactic families (learned from similar "
              "plugins):")
        for i, family in enumerate(ranked, 1):
            print("  %d. %s" % (i, family))
    else:
        print("No prioritized families yet — the DNA store has no "
              "similar plugin with a recorded hit.")
    return 0


def register_parser(subparsers):
    """Register the `dna` subcommand (coordinator wires it in).

    Wiring snippet for wpaudit/cli.py (do NOT edit cli.py here):
        sub = parser.add_subparsers(dest="command")
        from .dna import register_parser as _reg_dna
        _reg_dna(sub)
        ...
        if opts.command == "dna":
            return dna_mod.cmd_dna(opts)
    """
    parser = subparsers.add_parser(
        "dna", help="show a plugin DNA profile + prioritized tactics")
    parser.add_argument("slug", help="wordpress.org plugin/theme slug")
    parser.add_argument("--audit-dir", default=None,
                        help="audit directory (default: latest audit "
                             "for that slug)")
    parser.add_argument("--audits-dir", default="audits",
                        help="audit history directory")
    parser.add_argument("--store", default=None,
                        help="path file DNA store (default: hunt/dna.json)")
    parser.set_defaults(func=cmd_dna)
    return parser


if __name__ == "__main__":
    # Manual use: python -m wpaudit.dna <slug>
    _parser = argparse.ArgumentParser(description=__doc__)
    _parser.add_argument("slug")
    _parser.add_argument("--audit-dir", default=None)
    _parser.add_argument("--audits-dir", default="audits")
    _parser.add_argument("--store", default=None)
    raise SystemExit(cmd_dna(_parser.parse_args()))
