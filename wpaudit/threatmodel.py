"""wp-audit — threat-model card per plugin (v1.1, real).

`wp-audit threatmodel <slug>` reads the static analysis results then
builds one threat-model card for that plugin:

- Trust boundaries: which code runs as admin vs as an ordinary
  user (entry point per role: unauthenticated, subscriber,
  contributor, admin), and where that boundary is crossed (e.g. AJAX
  nopriv touching admin options).
- Roles: the lowest role that can reach each entry point.
- Data flows: data flow from user input ($_GET/$_POST/REST body)
  to dangerous sinks (echo, $wpdb->query, move_uploaded_file,
  update_option) — summarized from sinks + entry_points in static.json.
- Crown jewels: the most valuable assets in that plugin — options that
  store tokens/keys (e.g. *_api_key, *_secret, *_token),
  file uploads, and admin capabilities (edit_plugins, install_plugins)
  reachable via the plugin's handlers.

Input: a plugin root dir (static analysis runs on it), an audit dir
holding static.json, or a static.json file directly. When only a slug
is given, the latest audits/<slug>-*/ dir is used.

Output: a threat-model.md file (in the audit dir, or --out FILE)
plus the card printed to stdout.

Python 3.8+ stdlib only. Comments in simple English.
"""

import argparse
import datetime
import json
import os
import re

# Option names that store secrets — crown jewels when a plugin
# writes them from a low-role handler.
_SECRET_OPTION_RE = re.compile(
    r"(api[_-]?key|secret|token|password|passwd|private[_-]?key|"
    r"access[_-]?key|client[_-]?secret|auth[_-]?key)",
    re.IGNORECASE)

# WordPress option functions — used to find crown-jewel option names
# in the plugin source.
_OPTION_CALL_RE = re.compile(
    r"(?:get_option|update_option|delete_option|add_option)\s*\(\s*['\"]([^'\"]+)['\"]")

# Admin capabilities that turn a handler into a privilege-escalation
# path when reachable from a low role.
_ADMIN_CAPS = ("edit_plugins", "install_plugins", "activate_plugins",
               "delete_plugins", "edit_users", "promote_users",
               "manage_options", "update_core", "edit_files",
               "unfiltered_html", "create_users", "remove_users")
_CAP_RE = re.compile(
    r"current_user_can\s*\(\s*['\"]([^'\"]+)['\"]")

# Boundary-crossing sink kinds: a low-role entry point in the same
# file as one of these sinks means unprivileged input reaches a
# privileged operation.
_PRIVILEGED_SINKS = {
    "sink-update-option": "writes a WordPress option",
    "sink-upload": "handles a file upload",
    "sink-sql": "runs a database query",
    "sink-include": "includes a file by path",
    "sink-eval": "evaluates code",
    "sink-unserialize": "unserializes data",
}

_LOW_ROLES = ("unauthenticated", "subscriber", "customer")


def _load_static(source):
    """Accept a static.json dict, file path, or audit dir. Return (data, root_dir)."""
    if isinstance(source, dict):
        return source, source.get("root_dir")
    if isinstance(source, str):
        if os.path.isdir(source):
            candidate = os.path.join(source, "static.json")
            if os.path.isfile(candidate):
                with open(candidate, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
                return data, data.get("root_dir") or os.path.join(
                    source, "source")
            raise ValueError("no static.json in audit dir %s" % source)
        if os.path.isfile(source):
            with open(source, "r", encoding="utf-8") as handle:
                return json.load(handle), None
        # A plugin root dir: run the static analyzer on it.
        if os.path.isdir(source):
            raise ValueError("unreachable")
    raise TypeError("source must be a static.json dict, file, audit dir, "
                    "or plugin root dir")


def _scan_source(root_dir):
    """Scan PHP files for secret option names + admin capabilities.

    Returns {"secret_options": [...], "admin_caps": [...]} — names are
    taken from real code matches, never guessed. Missing root dir
    gives empty lists (not fake data).
    """
    secret_options = set()
    admin_caps = set()
    if not root_dir or not os.path.isdir(root_dir):
        return {"secret_options": [], "admin_caps": []}
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            if not name.lower().endswith(".php"):
                continue
            path = os.path.join(dirpath, name)
            try:
                with open(path, "r", encoding="utf-8",
                          errors="ignore") as handle:
                    text = handle.read()
            except OSError:
                continue
            for option in _OPTION_CALL_RE.findall(text):
                if _SECRET_OPTION_RE.search(option):
                    secret_options.add(option)
            for cap in _CAP_RE.findall(text):
                if cap in _ADMIN_CAPS:
                    admin_caps.add(cap)
    return {"secret_options": sorted(secret_options),
            "admin_caps": sorted(admin_caps)}


def build_threat_model(source):
    """Build a threat-model card from static analysis data.

    `source` is a static.json dict, a static.json file path, an audit
    dir holding static.json, or a plugin root dir (analyzed on the
    spot with static.analyze). Returns a card dict:

      {"slug", "generated_at", "entry_points_by_role": {...},
       "boundary_crossings": [...], "data_flows": [...],
       "crown_jewels": {...}, "attack_surface_score": N,
       "notes": [...]}

    All counts come from the static data; when a section has no data
    it is an empty list with a note saying so — never invented.
    """
    if isinstance(source, str) and os.path.isdir(source) \
            and not os.path.isfile(os.path.join(source, "static.json")):
        # Plugin root dir — run the analyzer.
        from . import static as _static_mod
        static_data = _static_mod.analyze(source)
        root_dir = os.path.abspath(source)
    else:
        static_data, root_dir = _load_static(source)
    slug = static_data.get("slug") or (
        os.path.basename(os.path.abspath(root_dir)) if root_dir else "?")
    entry_points = static_data.get("entry_points") or []
    sinks = static_data.get("sinks") or []

    # --- Roles: lowest role per entry point, grouped -------------------
    by_role = {}
    for entry in entry_points:
        role = str(entry.get("role") or "unauthenticated").strip().lower()
        by_role.setdefault(role, []).append({
            "type": entry.get("type"),
            "name": entry.get("name"),
            "file": entry.get("file"),
            "line": entry.get("line"),
        })
    # --- Boundary crossings: low-role entry + privileged sink, same file
    sinks_by_file = {}
    for sink in sinks:
        sinks_by_file.setdefault(sink.get("file"), []).append(sink)
    crossings = []
    for entry in entry_points:
        role = str(entry.get("role") or "unauthenticated").strip().lower()
        if role not in _LOW_ROLES:
            continue
        for sink in sinks_by_file.get(entry.get("file"), []):
            kind = sink.get("kind")
            if kind in _PRIVILEGED_SINKS:
                crossings.append({
                    "entry": "%s %s" % (entry.get("type"),
                                        entry.get("name")),
                    "entry_role": role,
                    "sink": kind,
                    "file": entry.get("file"),
                    "line": sink.get("line"),
                    "meaning": "%s (%s) reaches a sink that %s"
                               % (entry.get("name"), role,
                                  _PRIVILEGED_SINKS[kind]),
                })
    # --- Data flows: user input -> sink, grouped by file --------------
    flows = []
    for filename, file_sinks in sorted(sinks_by_file.items()):
        entries_here = [e for e in entry_points
                        if e.get("file") == filename]
        if not entries_here:
            continue
        flows.append({
            "file": filename,
            "entry_points": ["%s %s" % (e.get("type"), e.get("name"))
                             for e in entries_here],
            "sinks": sorted({s.get("kind") for s in file_sinks}),
        })
    # --- Crown jewels ---------------------------------------------------
    scanned = _scan_source(root_dir)
    upload_sinks = [s for s in sinks if s.get("kind") == "sink-upload"]
    crown_jewels = {
        "secret_options": scanned["secret_options"],
        "admin_capabilities": scanned["admin_caps"],
        "upload_handlers": sorted({s.get("file") for s in upload_sinks}),
    }
    # Attack-surface score (report signal, not a verdict):
    # +1 per low-role entry point, +2 per boundary crossing,
    # +1 per secret option, +1 per upload handler file.
    low_role_count = sum(len(by_role.get(r, [])) for r in _LOW_ROLES)
    score = (low_role_count + 2 * len(crossings)
             + len(crown_jewels["secret_options"])
             + len(crown_jewels["upload_handlers"]))
    notes = []
    if not entry_points:
        notes.append("No entry points found — the plugin exposes no "
                     "REST/AJAX/admin-post surface in static analysis.")
    if not sinks:
        notes.append("No sinks found — no echo/SQL/upload/include "
                     "sinks recorded.")
    if root_dir and not os.path.isdir(root_dir):
        notes.append("Plugin source dir not available — crown-jewel "
                     "scan skipped (secret options / capabilities "
                     "unknown, not zero).")
    if not scanned["secret_options"] and root_dir \
            and os.path.isdir(root_dir):
        notes.append("No secret option names (*_api_key, *_secret, "
                     "*_token, ...) found in the source.")
    return {
        "slug": slug,
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "entry_points_by_role": by_role,
        "boundary_crossings": crossings,
        "data_flows": flows,
        "crown_jewels": crown_jewels,
        "attack_surface_score": score,
        "notes": notes,
    }


def render_threat_model_md(card):
    """Render a threat-model card dict as Markdown."""
    lines = ["# Threat model — %s" % card.get("slug", "?"), "",
             "Generated: %s" % card.get("generated_at", "?"),
             "Attack-surface score: %d (report signal, not a verdict)"
             % card.get("attack_surface_score", 0), ""]
    lines.append("## Trust boundaries (entry points by role)")
    lines.append("")
    by_role = card.get("entry_points_by_role") or {}
    if not by_role:
        lines.append("No entry points recorded.")
    else:
        for role in sorted(by_role):
            entries = by_role[role]
            lines.append("### %s (%d)" % (role, len(entries)))
            for entry in entries:
                lines.append("- %s `%s` — %s:%s"
                             % (entry.get("type"), entry.get("name"),
                                entry.get("file"), entry.get("line")))
            lines.append("")
    lines.append("## Boundary crossings (low role reaches a privileged sink)")
    lines.append("")
    crossings = card.get("boundary_crossings") or []
    if not crossings:
        lines.append("None found — no low-role entry point shares a file "
                     "with a privileged sink.")
    else:
        for cross in crossings:
            lines.append("- %s — %s (%s:%s)"
                         % (cross.get("meaning"), cross.get("sink"),
                            cross.get("file"), cross.get("line")))
    lines.append("")
    lines.append("## Data flows (input -> sink, by file)")
    lines.append("")
    flows = card.get("data_flows") or []
    if not flows:
        lines.append("No input-to-sink flows recorded.")
    else:
        for flow in flows:
            lines.append("- `%s`: %s -> %s"
                         % (flow.get("file"),
                            ", ".join(flow.get("entry_points") or []),
                            ", ".join(flow.get("sinks") or [])))
    lines.append("")
    lines.append("## Crown jewels")
    lines.append("")
    jewels = card.get("crown_jewels") or {}
    secrets = jewels.get("secret_options") or []
    caps = jewels.get("admin_capabilities") or []
    uploads = jewels.get("upload_handlers") or []
    lines.append("- Secret options: %s"
                 % (", ".join("`%s`" % s for s in secrets)
                    if secrets else "none found"))
    lines.append("- Admin capabilities referenced: %s"
                 % (", ".join("`%s`" % c for c in caps)
                    if caps else "none found"))
    lines.append("- Upload handlers: %s"
                 % (", ".join("`%s`" % u for u in uploads)
                    if uploads else "none found"))
    lines.append("")
    notes = card.get("notes") or []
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


def build_threatmodel_parser():
    """Argparse parser for `wp-audit threatmodel`."""
    parser = argparse.ArgumentParser(prog="wp-audit threatmodel")
    parser.add_argument("slug", nargs="?", default=None,
                        help="plugin slug (latest audit dir is used)")
    parser.add_argument("--audit-dir", default=None,
                        help="audit dir holding static.json")
    parser.add_argument("--root-dir", default=None,
                        help="plugin root dir (static analysis runs on it)")
    parser.add_argument("--static-json", default=None,
                        help="static.json file path")
    parser.add_argument("--out", default=None,
                        help="write threat-model.md here")
    return parser


def cmd_threatmodel(args):
    """Handler CLI `wp-audit threatmodel <slug>` (return exit code)."""
    if isinstance(args, (list, tuple)):
        args = build_threatmodel_parser().parse_args(list(args))
    source = getattr(args, "static_json", None) \
        or getattr(args, "root_dir", None) \
        or getattr(args, "audit_dir", None)
    audit_dir = getattr(args, "audit_dir", None)
    if source is None:
        slug = getattr(args, "slug", None)
        if not slug:
            print("threatmodel: need a slug, --audit-dir, --root-dir, "
                  "or --static-json.")
            print("  wp-audit threatmodel <slug>")
            return 2
        audit_dir = _latest_audit_dir(slug)
        if not audit_dir:
            print("threatmodel: no audit dir found for %s — run an "
                  "audit first or pass --root-dir." % slug)
            return 2
        source = audit_dir
    try:
        card = build_threat_model(source)
    except (ValueError, TypeError, OSError) as exc:
        print("threatmodel: %s" % exc)
        return 2
    out = getattr(args, "out", None)
    if not out and audit_dir:
        out = os.path.join(audit_dir, "threat-model.md")
    if out:
        try:
            out_dir = os.path.dirname(os.path.abspath(out))
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            with open(out, "w", encoding="utf-8") as handle:
                handle.write(render_threat_model_md(card))
        except OSError as exc:
            print("threatmodel: could not write %s: %s" % (out, exc))
            return 2
    print(render_threat_model_md(card))
    if out:
        print("Wrote %s" % out)
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(cmd_threatmodel(sys.argv[1:]))
