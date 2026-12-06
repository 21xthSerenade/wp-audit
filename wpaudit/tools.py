# tools.py — external-tool detection for wp-audit (for report reproducibility).
#
# Reads the inventory from data/tools.json, then checks each tool's
# presence in PATH (or in a directory, for seclists) plus its version.
# Used by the stage3/report modules so the audit report records which
# tools were available while the audit ran — so results are reproducible.
#
# Python 3.8+ stdlib only, no side effects on import.

import json
import os
import shutil
import subprocess

# Location of data/tools.json relative to this file: wpaudit/tools.py -> ../data/
_TOOLS_JSON = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "tools.json")

# Timeout (seconds) for running version_cmd — must not stall the report.
_VERSION_TIMEOUT = 5


def load_inventory(path=None):
    """Load the tool inventory from tools.json.

    Returns a list of tool dicts (name, purpose, version_cmd, install,
    wp_relevance). When the file is missing / broken, returns an empty
    list (not an exception) so the caller can still run with an empty
    fallback list.
    """
    path = path or _TOOLS_JSON
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        tools = data.get("tools", [])
        return tools if isinstance(tools, list) else []
    except (OSError, ValueError):
        return []


def _run_version(version_cmd):
    """Run version_cmd via shell, return the first output line.

    Returns None when the command fails / times out / output is empty.
    """
    if not version_cmd:
        return None
    try:
        result = subprocess.run(
            version_cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=_VERSION_TIMEOUT,
        )
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return None
    out = (result.stdout or "").strip() or (result.stderr or "").strip()
    if not out:
        return None
    # Take the first line only, truncated so it does not flood the report.
    return out.splitlines()[0].strip()[:120]


def _is_present(tool):
    """Check whether the tool is available.

    Default: shutil.which(name). When a tool has a 'check_cmd' (e.g.
    seclists, which is not a binary), run that check_cmd via shell
    (returncode 0 = present).
    """
    check_cmd = tool.get("check_cmd")
    if check_cmd:
        try:
            result = subprocess.run(
                check_cmd,
                shell=True,
                capture_output=True,
                timeout=_VERSION_TIMEOUT,
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, OSError, ValueError):
            return False
    return shutil.which(tool["name"]) is not None


def detect_tools(tools=None):
    """Detect every tool in the inventory.

    Optional argument `tools`: a list of dicts as from load_inventory()
    — when not given, the inventory is loaded from data/tools.json.

    Returns a dict: {name: {"present": bool, "version": str | None}}.
    "version" is only filled in when the tool exists and version_cmd
    produces output.
    """
    if tools is None:
        tools = load_inventory()
    found = {}
    for tool in tools:
        name = tool.get("name")
        if not name:
            continue
        present = _is_present(tool)
        version = _run_version(tool.get("version_cmd")) if present else None
        found[name] = {"present": present, "version": version}
    return found


def tool_versions(tools=None):
    """Tool versions to record in the audit report (reproducibility).

    Same as detect_tools(), but only returns tools that ARE present,
    as {name: version}. Missing tools are not recorded.
    """
    detected = detect_tools(tools)
    return {
        name: info["version"] or "unknown version"
        for name, info in detected.items()
        if info["present"]
    }


if __name__ == "__main__":
    # Manual use: python3 -m wpaudit.tools  (from the repo root)
    import pprint

    pprint.pprint(detect_tools())
