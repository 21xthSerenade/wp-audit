"""Second-order tracker: map write sink -> read sink per key name.

Idea: a second-order attack happens when a value written by a low-privilege
role in one place is read/executed raw somewhere else (a different context).
This module maps both ends from the code, then builds a CHAIN when the
write and read use the SAME KEY/META NAME.

Write sink (value in):
    update_user_meta / add_user_meta, update_option / add_option,
    update_post_meta / add_post_meta, set_transient / set_site_transient.
Read/execution sink (value used):
    admin screen render (echo/print get_user_meta/get_option/get_post_meta),
    wp_mail (value enters an email template), export (fputcsv / REST response),
    do_shortcode on a stored value.

Precedent: All in One SEO display_name -> breadcrumb label; Duplicate Post
check-changes diff (canary PRIVATE-CANARY-789 leaked after the post went private).

All functions are PURE (read local files only, no network/lab). A chain that
is found has CANDIDATE status: the same key name is not necessarily the same
data flow (false positives possible) — prove it in the lab with a canary from
the second-order class in data/canaries.json before making it a finding.

Python 3.8+ stdlib only. Comments in English.
"""

import json
import os
import re

# --- Write sink: (function name, key argument position, kind) ---
# update_user_meta(user_id, key, value): key = 2nd argument.
# update_option(key, value) / set_transient(key, value): key = 1st argument.
_WRITE_FUNCS = (
    ("update_user_meta", 2, "user-meta"),
    ("add_user_meta", 2, "user-meta"),
    ("update_option", 1, "option"),
    ("add_option", 1, "option"),
    ("update_site_option", 1, "site-option"),
    ("update_post_meta", 2, "post-meta"),
    ("add_post_meta", 2, "post-meta"),
    ("set_transient", 1, "transient"),
    ("set_site_transient", 1, "transient"),
)

# --- Read sink: (function name, key argument position, base kind) ---
_READ_FUNCS = (
    ("get_user_meta", 2, "user-meta"),
    ("get_option", 1, "option"),
    ("get_site_option", 1, "site-option"),
    ("get_post_meta", 2, "post-meta"),
    ("get_transient", 1, "transient"),
    ("get_site_transient", 1, "transient"),
)

# Pola pemakaian read sink di konteks eksekusi (menentukan kind read).
_ECHO_RE = re.compile(r"\b(echo|print)\b")
_WP_MAIL_RE = re.compile(r"\bwp_mail\s*\(")
_FPUTCSV_RE = re.compile(r"\bfputcsv\s*\(")
_DO_SHORTCODE_RE = re.compile(r"\bdo_shortcode\s*\(")
_RETURN_RE = re.compile(r"^\s*return\b")

# Pattern for taking the Nth literal-string argument from a function call.
# Example: update_user_meta( $id, 'my_key', $v ) -> key 'my_key'.
# Keys that are not literal strings (variables/constants) are recorded as None
# and are NOT used to build chains (they cannot be matched safely).
_KEY_ARG_RE = re.compile(r"""['"]([^'"]+)['"]""")


def _php_files(root_dir):
    """Collect all .php files under root_dir, sorted (deterministic)."""
    hasil = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in ("vendor", "node_modules", ".git"))
        for nama in sorted(filenames):
            if nama.endswith(".php"):
                hasil.append(os.path.join(dirpath, nama))
    return hasil


def _relpath(root_dir, path):
    return os.path.relpath(path, root_dir)


def _extract_key(call_text, arg_pos):
    """Take the literal-string key at argument position arg_pos (1-based).

    call_text = the contents of the function call's parentheses (without the
    outer parentheses). Arguments are split on commas naively (commas inside
    nested strings/arrays are not handled — a documented limitation; simple
    patterns like update_option('key', $v) read correctly).
    Return the key name (str) or None when the key is not a literal string.
    """
    parts = call_text.split(",")
    if len(parts) < arg_pos:
        return None
    m = _KEY_ARG_RE.search(parts[arg_pos - 1])
    return m.group(1) if m else None


def _call_args(line, func_name, start):
    """Take the contents of a function call's parentheses from position `start`.

    Handles simple nested parentheses. Return the parenthesis contents (str)
    or "" when the parentheses are unbalanced in this line (multi-line calls
    are not supported — recorded as a limitation).
    """
    i = line.find("(", start)
    if i < 0:
        return ""
    depth = 0
    for j in range(i, len(line)):
        if line[j] == "(":
            depth += 1
        elif line[j] == ")":
            depth -= 1
            if depth == 0:
                return line[i + 1:j]
    return ""


def map_write_read_sinks(root_dir):
    """Map write sinks, read sinks, and second-order chains in plugin code.

    Reads all .php files under ``root_dir`` line by line.

    Returns: dict
        {"writes": [{sink, kind, key, file, line}],
         "reads":  [{sink, kind, key, file, line}],
         "chains": [{write, read, reason}]}
    - "sink": function name (e.g. "update_user_meta", "get_option").
    - "kind": storage type ("user-meta"/"option"/"post-meta"/
      "transient"/"site-option") for writes; for reads the execution
      context is added ("admin-render", "email", "export", "shortcode",
      "rest-response", or "read" when the context is unrecognised).
    - "key": literal-string key/meta name, or None when from a variable.
    - "chains": write+read pairs with the SAME key (and a non-None key),
      with a "reason" (an explanation in English of why this pair is
      worth testing in the lab).

    Limitations (honest): matching is by KEY NAME only — two keys
    with the same name in different contexts can form a fake chain (false
    positive), and flows through variables/constants are not caught (false
    negative). A chain is a hypothesis, not a finding.
    """
    writes = []
    reads = []
    for path in _php_files(root_dir):
        with open(path, encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        rel = _relpath(root_dir, path)
        for lineno, line in enumerate(lines, start=1):
            for func, arg_pos, kind in _WRITE_FUNCS:
                idx = line.find(func + "(")
                if idx < 0:
                    continue
                args = _call_args(line, func, idx)
                writes.append({
                    "sink": func,
                    "kind": kind,
                    "key": _extract_key(args, arg_pos),
                    "file": rel,
                    "line": lineno,
                })
            for func, arg_pos, kind in _READ_FUNCS:
                idx = line.find(func + "(")
                if idx < 0:
                    continue
                args = _call_args(line, func, idx)
                # Decide the execution context from the same line.
                if _ECHO_RE.search(line):
                    konteks = "admin-render"
                elif _WP_MAIL_RE.search(line):
                    konteks = "email"
                elif _FPUTCSV_RE.search(line):
                    konteks = "export"
                elif _DO_SHORTCODE_RE.search(line):
                    konteks = "shortcode"
                elif _RETURN_RE.search(line):
                    konteks = "rest-response"
                else:
                    konteks = "read"
                reads.append({
                    "sink": func,
                    "kind": kind + ":" + konteks,
                    "key": _extract_key(args, arg_pos),
                    "file": rel,
                    "line": lineno,
                })

    chains = []
    for w in writes:
        if not w.get("key"):
            continue
        for r in reads:
            if r.get("key") == w["key"]:
                chains.append({
                    "write": w,
                    "read": r,
                    "reason": (
                        "Key '%s' written via %s (%s:%d) then read via "
                        "%s (%s:%d, context %s). If the value written by a low-privilege "
                        "role is rendered/executed raw on this read path, "
                        "this is second-order. Prove it in the lab with a canary "
                        "(data/canaries.json second-order class)."
                        % (w["key"], w["sink"], w["file"], w["line"],
                           r["sink"], r["file"], r["line"], r["kind"])
                    ),
                })
    return {"writes": writes, "reads": reads, "chains": chains}


def run_second_order(audit_dir, root_dir):
    """Run the second-order mapping and write second_order.json.

    Arguments:
        audit_dir: audit directory (where second_order.json is written).
        root_dir: root of the plugin/theme code being mapped.

    Returns: the map_write_read_sinks() result dict (same as the file contents).
    The file is written to <audit_dir>/second_order.json (created when missing).
    """
    hasil = map_write_read_sinks(root_dir)
    os.makedirs(audit_dir, exist_ok=True)
    path = os.path.join(audit_dir, "second_order.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(hasil, f, indent=2, ensure_ascii=False)
        f.write("\n")
    return hasil


if __name__ == "__main__":
    # Quick manual test: python3 -m wpaudit.second_order <root-plugin> [audit-dir]
    import sys

    root = sys.argv[1] if len(sys.argv) > 1 else "."
    hasil = map_write_read_sinks(root)
    print("writes:", len(hasil["writes"]),
          "| reads:", len(hasil["reads"]),
          "| chains:", len(hasil["chains"]))
    for c in hasil["chains"]:
        print(" ", c["write"]["sink"], "->", c["read"]["sink"],
              "| key:", c["write"]["key"])
    if len(sys.argv) > 2:
        run_second_order(sys.argv[2], root)
        print("written:", os.path.join(sys.argv[2], "second_order.json"))
