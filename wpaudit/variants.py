"""wp-audit variant hunter — find variants of static findings in the same codebase.

Idea (attack-vector-thinking): one static finding almost never stands
alone. When one AJAX handler forgets a capability check, another
handler with the same pattern very likely forgot it too. This module
reuses static.analyze() results (entry point + gate + sink) and, for
each origin finding, looks for ALL other handlers/endpoints/sinks
with the same pattern — then returns variant findings with status
"candidate" and hypothesis/guard/missing_condition filled in, ready
to be proven in the lab.

Python 3.8+ stdlib only. Comments in English so the user can learn
from the code.
"""

import json
import os

from . import static as static_mod

# Static finding kinds whose variants can be hunted, and what to look
# for per kind. "gate" = the gate missing on the origin finding.
_VARIANT_RULES = {
    # AJAX/admin-post handler without a capability check -> other
    # handlers (of any kind) that also lack a capability check.
    "missing-cap-check": {
        "entry_types": ("ajax-auth", "ajax-nopriv", "admin-post",
                        "admin-post-nopriv", "admin-action"),
        "gate_missing": "has_cap_check",
        "label": "other handlers without a capability check",
    },
    # Handler without a nonce -> other handlers that also lack a nonce.
    "missing-nonce": {
        "entry_types": ("ajax-auth", "ajax-nopriv", "admin-post",
                        "admin-post-nopriv", "admin-action"),
        "gate_missing": "has_nonce",
        "label": "other handlers without a nonce check",
    },
    # Public REST route -> other REST routes that are also public.
    "rest-no-perm": {
        "entry_types": ("rest",),
        "gate_missing": "has_permission_callback",
        "label": "other REST routes that are also public",
    },
}

# Sink kinds whose variants can be hunted: another sink with the same
# kind in a different file (or a different line) is a variant candidate.
_SINK_KINDS = {
    "sink-echo", "sink-sql", "sink-unserialize", "sink-include",
    "sink-eval", "sink-upload", "sink-file-put", "sink-ssrf",
    "sink-file-get", "sink-redirect", "sink-update-option",
    "sink-update-user-meta", "sink-create-function", "sink-assert",
}


def _same_entry(a_file, a_line, b_file, b_line):
    """True when two locations point to the same entry point (the origin finding)."""
    return a_file == b_file and a_line == b_line


def _variant_dict(variant_id, origin, title, file, line, snippet,
                  role, kind):
    """Build one variant finding following the ARCHITECTURE.md finding schema."""
    return {
        "id": variant_id,
        "kind": kind,
        "title": title,
        "file": file,
        "line": line,
        "snippet": snippet or "",
        "role": role,
        "nonce": origin.get("nonce", "n/a"),
        "variant_of": origin.get("id", "?"),
        "status": "candidate",
        "hypothesis": (
            "Variant of %s (%s): the same pattern — %s — was found at "
            "another location. If the origin finding is proven, this "
            "variant very likely shares the same root cause."
            % (origin.get("id", "?"), origin.get("title", "?"),
               origin.get("kind", "?"))),
        "guard": "not yet checked dynamically",
        "missing_condition": (
            "needs curl proof from role %s that this location can "
            "really be triggered and cause impact (not just the same "
            "code pattern)." % role),
    }


def find_variants(static_findings, root_dir):
    """Find variants for each static finding inside the root_dir codebase.

    - static_findings: list of findings from static.analyze()
      (ARCHITECTURE.md schema, at minimum id/kind/file/line/role).
    - root_dir: the extracted plugin/theme directory.
    Returns a list of variant findings (ids V1, V2, ...), each with
    variant_of = the origin finding's id and status "candidate".
    When there are no variants, returns [] — that is a valid result,
    not an error (it does not mean the origin finding is safe, only
    that its pattern is unique).
    """
    # One sweep of the codebase (entry point + gate + sink) is reused
    # for all origin findings — much faster than analyze per finding.
    analysis = static_mod.analyze(root_dir)
    entry_points = analysis.get("entry_points", [])
    sinks = analysis.get("sinks", [])

    variants = []
    seen = set()  # (kind, file, line) so variants are not duplicated
    counter = 0

    def _add(variant):
        nonlocal counter
        key = (variant["kind"], variant["file"], variant["line"])
        if key in seen:
            return
        seen.add(key)
        counter += 1
        variant["id"] = "V%d" % counter
        variants.append(variant)

    for origin in static_findings or []:
        kind = origin.get("kind", "")
        rule = _VARIANT_RULES.get(kind)
        if rule is not None:
            gate_missing = rule["gate_missing"]
            for entry in entry_points:
                if entry.get("type") not in rule["entry_types"]:
                    continue
                if _same_entry(origin.get("file"), origin.get("line"),
                               entry.get("file"), entry.get("line")):
                    continue  # this is the origin finding itself, not a variant
                gates = entry.get("gates", {})
                if kind == "rest-no-perm":
                    # Public route = no permission_callback, or
                    # permission_callback = __return_true.
                    is_public = (not gates.get("has_permission_callback")
                                 or gates.get("permission_callback_true"))
                    if not is_public:
                        continue
                elif gates.get(gate_missing):
                    continue  # the gate exists -> not a variant of this pattern
                _add(_variant_dict(
                    "", origin,
                    "Variant %s: %s %s (%s)" % (
                        origin.get("id", "?"), entry.get("type"),
                        entry.get("name"), rule["label"]),
                    entry.get("file"), entry.get("line"),
                    entry.get("snippet", ""), entry.get("role", "subscriber"),
                    kind))
            continue

        if kind in _SINK_KINDS:
            # Another sink with the same kind, in a different file/line.
            # Sinks in vendored code (e.g. Composer ClassLoader) are not
            # the plugin's own surface — do not make them variants, just
            # as static.py does not raise them as findings.
            for sink in sinks:
                if sink.get("kind") != kind:
                    continue
                if static_mod._is_vendored(sink.get("file", "")):
                    continue
                if _same_entry(origin.get("file"), origin.get("line"),
                               sink.get("file"), sink.get("line")):
                    continue
                _add(_variant_dict(
                    "", origin,
                    "Variant %s: another %s sink at %s:%d" % (
                        origin.get("id", "?"), kind,
                        sink.get("file"), sink.get("line")),
                    sink.get("file"), sink.get("line"),
                    sink.get("snippet", ""),
                    origin.get("role", "unauthenticated"), kind))
            continue
        # Other kinds (e.g. H* hypotheses) have no variant rules —
        # skipped silently, not an error.

    return variants


def run_variants(audit_dir, static_json_path, root_dir):
    """Variant hunter orchestration: read static.json -> find variants.

    Writes variants.json to audit_dir and returns a dict:
        {variants: [...], count: n, static_json: ..., root_dir: ...}
    - static_json_path: path to static.json (or another JSON file that
      holds a "findings" key).
    - root_dir: the extracted plugin/theme directory (when None, use
      the root_dir recorded in static.json, relative to audit_dir).
    """
    audit_dir = os.path.abspath(audit_dir)
    os.makedirs(audit_dir, exist_ok=True)
    with open(static_json_path, "r", encoding="utf-8") as fh:
        static_data = json.load(fh)
    findings = static_data.get("findings", [])
    if root_dir is None:
        recorded = static_data.get("root_dir")
        if recorded:
            root_dir = os.path.join(audit_dir, recorded) \
                if not os.path.isabs(recorded) else recorded
        else:
            root_dir = audit_dir
    variants = find_variants(findings, root_dir)
    result = {
        "variants": variants,
        "count": len(variants),
        "static_json": static_json_path,
        "root_dir": root_dir,
        "summary": "%d candidate variants from %d static findings"
                   % (len(variants), len(findings)),
    }
    out_path = os.path.join(audit_dir, "variants.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False)
    result["variants_json"] = out_path
    return result


if __name__ == "__main__":
    # Manual use:
    #   python -m wpaudit.variants <static.json> <root_dir_plugin>
    import sys
    if len(sys.argv) < 3:
        print("usage: python -m wpaudit.variants <static.json> "
              "<root_dir_plugin> [audit_dir]")
        raise SystemExit(2)
    audit_dir = sys.argv[3] if len(sys.argv) > 3 else os.path.dirname(
        os.path.abspath(sys.argv[1]))
    res = run_variants(audit_dir, sys.argv[1], sys.argv[2])
    print(res["summary"])
    for var in res["variants"]:
        print("  %s [variant of %s] %s:%d — %s" % (
            var["id"], var["variant_of"], var["file"], var["line"],
            var["title"]))
    print("Written to %s" % res["variants_json"])
