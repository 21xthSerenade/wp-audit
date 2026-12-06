"""depgraph.py — plugin dependency graph (v1.1, real).

Data sources (all local, from the extracted plugin/theme root):
  1. Plugin readme header "Requires Plugins:" — the WordPress.org
     dependency header (comma-separated slugs, since WP 6.5).
     Also "Requires at least" / "Requires PHP" are version floors,
     not dependencies — do NOT treat them as edges.
  2. composer.json — "require" keys that map to WordPress plugins
     (wpackagist-plugin/*) or libraries; plain PHP libraries count
     as vendored-dependency edges, not plugin edges.
  3. Bundled / vendored libraries — vendor/ and other vendored
     directories, plus well-known bundled JS (jquery, etc.). Each
     vendored library is a node with its version when detectable
     (composer.lock / package.json / version header in the file).

Graph output format (JSON, written next to the audit dir):
  {
    "slug": "example-plugin",
    "nodes": [{"id": "example-plugin", "type": "plugin"},
              {"id": "woocommerce", "type": "plugin"},
              {"id": "guzzlehttp/guzzle", "type": "library",
               "version": "7.5.0"}],
    "edges": [{"from": "example-plugin", "to": "woocommerce",
               "via": "readme Requires Plugins"},
              {"from": "example-plugin", "to": "guzzlehttp/guzzle",
               "via": "composer.json"}],
    "missing": ["woocommerce"]   # declared but not installed in lab
  }

Attack-surface scoring idea (for the audit report, not a verdict):
  - Each declared plugin dependency adds its own attack surface:
    score += 1 per plugin edge, +0.5 per library edge.
  - A MISSING dependency (declared, not installed in the lab) is a
    finding-adjacent warning: the plugin's guarded code paths may
    behave differently without it, and the dependency itself may be
    the softer target ("audit the dependency next").
  - A dependency with a KNOWN CVE in its installed version (from the
    CVE history fetch) raises the plugin's priority in hunt ranking.
  - Cycles (A requires B requires A) are flagged, not scored — they
    usually mean a misread header, not a real cycle.

CLI (v1.1):
  wp-audit depgraph <slug> [--audit-dir DIR] [--root-dir DIR]
      [--plugins-dir DIR] [--out FILE]

--plugins-dir is the lab's wp-content/plugins dir: it is what makes
the "missing" check and the cycle check real. Without it, missing is
[] and the report says the check was skipped (not "nothing missing").

Python 3.8+ stdlib only. Comments in simple English.
"""

import argparse
import json
import os
import re

__all__ = ["cmd_depgraph", "build_depgraph_parser", "build_depgraph"]

# "Requires at least" / "Requires PHP" are version floors, never edges.
_README_REQUIRES_RE = re.compile(
    r"^\s*Requires Plugins:\s*(.+?)\s*$",
    re.IGNORECASE | re.MULTILINE)

# composer.json "require" keys for WordPress plugins.
_WPACKAGIST_RE = re.compile(r"^wpackagist-plugin/(.+)$")

# Vendored directories scanned for bundled libraries.
_VENDOR_DIRS = ("vendor", "lib", "libraries", "includes/vendor")

# Well-known bundled JS libraries (file-name hints, version from the
# file header when present).
_BUNDLED_JS = {
    "jquery": re.compile(r"jquery(?:\.min)?\.js$", re.IGNORECASE),
    "jquery-ui": re.compile(r"jquery-ui(?:\.min)?\.js$", re.IGNORECASE),
    "select2": re.compile(r"select2(?:\.min)?\.js$", re.IGNORECASE),
    "backbone": re.compile(r"backbone(?:\.min)?\.js$", re.IGNORECASE),
    "underscore": re.compile(r"underscore(?:\.min)?\.js$", re.IGNORECASE),
}
_VERSION_HEADER_RE = re.compile(
    r"(?:version|@version)\s*[:=]?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
    re.IGNORECASE)


def _readme_requires_plugins(root_dir):
    """Plugin slugs from the readme 'Requires Plugins:' header."""
    for name in ("readme.txt", "README.txt", "readme.md", "README.md"):
        path = os.path.join(root_dir, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8",
                      errors="ignore") as handle:
                text = handle.read(65536)
        except OSError:
            continue
        match = _README_REQUIRES_RE.search(text)
        if match:
            return [slug.strip().lower() for slug in
                    match.group(1).split(",") if slug.strip()]
    return []


def _composer_requires(root_dir):
    """(plugin_slugs, libraries) from composer.json require keys.

    libraries: list of {"id", "version"} for plain PHP packages.
    composer.lock versions are used when present.
    """
    composer_path = os.path.join(root_dir, "composer.json")
    if not os.path.isfile(composer_path):
        return [], []
    try:
        with open(composer_path, "r", encoding="utf-8") as handle:
            composer = json.load(handle)
    except (OSError, ValueError):
        return [], []
    lock_versions = {}
    lock_path = os.path.join(root_dir, "composer.lock")
    if os.path.isfile(lock_path):
        try:
            with open(lock_path, "r", encoding="utf-8") as handle:
                lock = json.load(handle)
            for package in lock.get("packages", []) or []:
                if package.get("name") and package.get("version"):
                    lock_versions[package["name"]] = package["version"]
        except (OSError, ValueError):
            pass
    requires = composer.get("require") or {}
    if not isinstance(requires, dict):
        return [], []
    plugins = []
    libraries = []
    for name, version in requires.items():
        if name in ("php", "ext-mbstring", "ext-json") \
                or name.startswith("ext-") or name == "php":
            continue
        match = _WPACKAGIST_RE.match(name)
        if match:
            plugins.append(match.group(1).lower())
        else:
            libraries.append({
                "id": name,
                "version": lock_versions.get(name)
                           or (str(version).lstrip("^~>=< ")
                               if version else None),
            })
    return plugins, libraries


def _vendored_libraries(root_dir):
    """Bundled libraries from vendor dirs + well-known bundled JS.

    Returns [{"id", "version", "via"}]. Versions come from
    composer.lock / package.json / file headers when detectable,
    else None (never guessed).
    """
    libraries = []
    seen = set()
    # composer.lock packages (also covers vendor/ without composer.json).
    lock_path = os.path.join(root_dir, "composer.lock")
    if os.path.isfile(lock_path):
        try:
            with open(lock_path, "r", encoding="utf-8") as handle:
                lock = json.load(handle)
            for package in lock.get("packages", []) or []:
                name = package.get("name")
                if name and name not in seen:
                    seen.add(name)
                    libraries.append({"id": name,
                                      "version": package.get("version"),
                                      "via": "composer.lock"})
        except (OSError, ValueError):
            pass
    # package.json dependencies.
    package_path = os.path.join(root_dir, "package.json")
    if os.path.isfile(package_path):
        try:
            with open(package_path, "r", encoding="utf-8") as handle:
                package = json.load(handle)
            for section in ("dependencies", "devDependencies"):
                deps = package.get(section) or {}
                if isinstance(deps, dict):
                    for name, version in deps.items():
                        if name not in seen:
                            seen.add(name)
                            libraries.append({
                                "id": name,
                                "version": str(version).lstrip("^~>=< ")
                                           if version else None,
                                "via": "package.json"})
        except (OSError, ValueError):
            pass
    # Well-known bundled JS files.
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for filename in filenames:
            for lib_id, pattern in _BUNDLED_JS.items():
                if lib_id in seen or not pattern.search(filename):
                    continue
                version = None
                path = os.path.join(dirpath, filename)
                try:
                    with open(path, "r", encoding="utf-8",
                              errors="ignore") as handle:
                        head = handle.read(4096)
                    match = _VERSION_HEADER_RE.search(head)
                    if match:
                        version = match.group(1)
                except OSError:
                    pass
                seen.add(lib_id)
                libraries.append({"id": lib_id, "version": version,
                                  "via": "bundled JS (%s)" % filename})
    return libraries


def _installed_plugins(plugins_dir):
    """Slugs installed in a wp-content/plugins dir (dir names)."""
    if not plugins_dir or not os.path.isdir(plugins_dir):
        return None
    try:
        return {name.lower() for name in os.listdir(plugins_dir)
                if os.path.isdir(os.path.join(plugins_dir, name))}
    except OSError:
        return None


def _readme_requires_of_plugin(plugins_dir, slug):
    """'Requires Plugins' of an installed dependency (for cycle checks)."""
    if not plugins_dir:
        return []
    root = os.path.join(plugins_dir, slug)
    if not os.path.isdir(root):
        return []
    return _readme_requires_plugins(root)


def build_depgraph(root_dir, slug=None, plugins_dir=None):
    """Build the dependency graph for a plugin root dir.

    Returns a graph dict (see the module docstring) with nodes,
    edges, missing, cycles, and an attack_surface_score. "missing"
    is only computed when plugins_dir is given; otherwise it is []
    and "missing_checked" is False (honest: not checked, not clean).
    """
    slug = slug or os.path.basename(os.path.abspath(root_dir))
    readme_plugins = _readme_requires_plugins(root_dir)
    composer_plugins, composer_libs = _composer_requires(root_dir)
    vendored = _vendored_libraries(root_dir)
    # Merge composer libraries + vendored libraries by id.
    libraries = {}
    for lib in composer_libs:
        libraries[lib["id"]] = {"id": lib["id"],
                                "version": lib.get("version"),
                                "via": "composer.json"}
    for lib in vendored:
        if lib["id"] not in libraries:
            libraries[lib["id"]] = lib
    plugin_deps = []
    for dep in readme_plugins + composer_plugins:
        if dep and dep not in plugin_deps and dep != slug.lower():
            plugin_deps.append(dep)
    nodes = [{"id": slug, "type": "plugin"}]
    edges = []
    for dep in plugin_deps:
        nodes.append({"id": dep, "type": "plugin"})
        edges.append({"from": slug, "to": dep,
                      "via": "readme Requires Plugins"
                             if dep in readme_plugins
                             else "composer.json"})
    for lib in libraries.values():
        node = {"id": lib["id"], "type": "library"}
        if lib.get("version"):
            node["version"] = lib["version"]
        nodes.append(node)
        edges.append({"from": slug, "to": lib["id"],
                      "via": lib.get("via") or "vendored"})
    installed = _installed_plugins(plugins_dir)
    missing_checked = installed is not None
    missing = []
    if missing_checked:
        missing = [dep for dep in plugin_deps if dep not in installed]
    cycles = []
    if missing_checked:
        for dep in plugin_deps:
            if dep not in installed:
                continue
            if slug.lower() in _readme_requires_of_plugin(plugins_dir,
                                                          dep):
                cycles.append([slug, dep])
    score = len(plugin_deps) + 0.5 * len(libraries)
    notes = []
    if not plugin_deps and not libraries:
        notes.append("No dependencies declared (no 'Requires Plugins' "
                     "header, no composer.json require, no vendored "
                     "libraries found).")
    if not missing_checked:
        notes.append("Missing-dependency check skipped — pass "
                     "--plugins-dir (lab wp-content/plugins) to check "
                     "which declared plugins are not installed.")
    if missing:
        notes.append("Missing dependencies may change guarded code "
                     "paths — and the dependency itself may be the "
                     "softer target (audit it next).")
    if cycles:
        notes.append("Cycle flagged, not scored — usually a misread "
                     "header, not a real cycle.")
    return {
        "slug": slug,
        "nodes": nodes,
        "edges": edges,
        "missing": missing,
        "missing_checked": missing_checked,
        "cycles": cycles,
        "attack_surface_score": score,
        "notes": notes,
    }


def render_depgraph_md(graph):
    """Render a dependency graph dict as Markdown."""
    lines = ["# Dependency graph — %s" % graph.get("slug", "?"), "",
             "Attack-surface score: %s (report signal, not a verdict)"
             % graph.get("attack_surface_score", 0), ""]
    plugin_count = len([n for n in graph.get("nodes", [])
                        if n.get("type") == "plugin"]) - 1
    lines.append("## Plugin dependencies (%d)" % plugin_count)
    lines.append("")
    plugin_edges = [e for e in graph.get("edges", [])
                    if e.get("to") in {n.get("id") for n in
                                       graph.get("nodes", [])
                                       if n.get("type") == "plugin"}]
    if not plugin_edges:
        lines.append("None declared.")
    else:
        for edge in plugin_edges:
            lines.append("- %s (via %s)" % (edge.get("to"),
                                            edge.get("via")))
    lines.append("")
    lines.append("## Libraries (%d)"
                 % len([n for n in graph.get("nodes", [])
                        if n.get("type") == "library"]))
    lines.append("")
    for node in graph.get("nodes", []):
        if node.get("type") == "library":
            lines.append("- %s%s"
                         % (node.get("id"),
                            (" (%s)" % node["version"])
                            if node.get("version") else ""))
    if not [n for n in graph.get("nodes", [])
            if n.get("type") == "library"]:
        lines.append("None found.")
    lines.append("")
    if graph.get("missing_checked"):
        lines.append("## Missing (declared, not installed in lab)")
        lines.append("")
        missing = graph.get("missing") or []
        if not missing:
            lines.append("None — all declared plugins are installed.")
        else:
            for dep in missing:
                lines.append("- %s — audit the dependency next, and "
                             "expect guarded code paths to behave "
                             "differently without it." % dep)
        lines.append("")
    cycles = graph.get("cycles") or []
    if cycles:
        lines.append("## Cycles (flagged, not scored)")
        lines.append("")
        for cycle in cycles:
            lines.append("- %s" % " requires ".join(cycle))
        lines.append("")
    notes = graph.get("notes") or []
    if notes:
        lines.append("## Notes")
        lines.append("")
        for note in notes:
            lines.append("- %s" % note)
        lines.append("")
    return "\n".join(lines)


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


def _resolve_root_dir(args):
    """Plugin root dir from --root-dir / --audit-dir / slug. Returns (root, audit_dir)."""
    root_dir = getattr(args, "root_dir", None)
    audit_dir = getattr(args, "audit_dir", None)
    slug = getattr(args, "slug", None)
    if root_dir:
        return root_dir, audit_dir
    if audit_dir is None and slug:
        audit_dir = _latest_audit_dir(slug)
    if audit_dir:
        source = os.path.join(audit_dir, "source")
        if os.path.isdir(source):
            return source, audit_dir
        static_path = os.path.join(audit_dir, "static.json")
        if os.path.isfile(static_path):
            try:
                with open(static_path, "r", encoding="utf-8") as handle:
                    static_data = json.load(handle)
                root = static_data.get("root_dir")
                if root and os.path.isdir(root):
                    return root, audit_dir
            except (OSError, ValueError):
                pass
        return None, audit_dir
    return None, audit_dir


def build_depgraph_parser():
    """Argparse parser for `wp-audit depgraph`."""
    parser = argparse.ArgumentParser(prog="wp-audit depgraph")
    parser.add_argument("slug", nargs="?", default=None)
    parser.add_argument("--audit-dir", default=None)
    parser.add_argument("--root-dir", default=None,
                        help="plugin root dir")
    parser.add_argument("--plugins-dir", default=None,
                        help="lab wp-content/plugins dir (missing check)")
    parser.add_argument("--out", default=None)
    return parser


def cmd_depgraph(args):
    """Handler CLI `wp-audit depgraph` (return exit code)."""
    if isinstance(args, (list, tuple)):
        args = build_depgraph_parser().parse_args(list(args))
    root_dir, audit_dir = _resolve_root_dir(args)
    slug = getattr(args, "slug", None)
    if not root_dir:
        print("depgraph: need a plugin root dir (--root-dir), an "
              "audit dir (--audit-dir), or a slug with a previous audit.")
        print("  wp-audit depgraph <slug> [--plugins-dir DIR]")
        return 2
    if not os.path.isdir(root_dir):
        print("depgraph: root dir not found: %s" % root_dir)
        return 2
    graph = build_depgraph(root_dir, slug=slug,
                           plugins_dir=getattr(args, "plugins_dir", None))
    out = getattr(args, "out", None)
    if not out and audit_dir:
        out = os.path.join(audit_dir, "depgraph.json")
    if out:
        try:
            out_dir = os.path.dirname(os.path.abspath(out))
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            with open(out, "w", encoding="utf-8") as handle:
                json.dump(graph, handle, indent=2, ensure_ascii=False)
        except OSError as exc:
            print("depgraph: could not write %s: %s" % (out, exc))
            return 2
    print(render_depgraph_md(graph))
    if out:
        print("Wrote %s" % out)
    return 0


if __name__ == "__main__":
    import sys
    raise SystemExit(cmd_depgraph(sys.argv[1:]))
