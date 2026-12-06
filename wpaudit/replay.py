"""replay.py — `wp-audit replay <finding-folder>`.

Re-run the curl commands from folder/poc.md (or
folder/manual-test.md) ONE BY ONE, to prove whether a
finding can still be reproduced in the lab right now.

- parse_poc_commands(folder): take the `curl ...` commands from
  ```sh/```bash blocks or from numbered lines with the command in backticks
  (the _render_poc_md format in report.py).
- replay_finding(folder, lab_url=None): run each command via
  utils.run_curl (parsed with shlex — WITHOUT shell=True), compare
  status/marker against what poc.md records.
- cmd_replay(args): CLI entry — print per step + REPRODUCED /
  NOT REPRODUCED, return 0 when reproduced, 1 when not.

Lab-only: a non-localhost lab_url is refused (the same guard as
probes._require_local), and the URL in each command must be localhost too.
"""

import os
import re
import shlex
import tempfile
import urllib.parse

try:
    from .utils import run_curl
except Exception:  # pragma: no cover - utils not written yet by another subagent
    import subprocess

    def run_curl(args, timeout=30):
        """Run curl (args without a leading "curl"). (rc, stdout, stderr)."""
        cmd = ["curl", "-sS", "--max-time", str(timeout)] + list(args)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout + 5)
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired:
            return 124, "", "curl timeout"
        except Exception as exc:
            return 1, "", str(exc)

try:
    from .lab import _require_local
    from .config import LOCAL_HOSTS
except Exception:  # pragma: no cover
    LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

    def _require_local(lab_url):
        host = urllib.parse.urlparse(lab_url).hostname or ""
        if (host.lower() not in LOCAL_HOSTS
                and os.environ.get("WP_AUDIT_ALLOW_REMOTE_LAB") != "1"):
            raise ValueError("lab_url must be localhost, not %r" % host)


def _read_first_existing(folder, names):
    """Read the first file that exists from the name list. Return
    (file_name, contents) or (None, '')."""
    for name in names:
        path = os.path.join(folder, name)
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8",
                          errors="replace") as handle:
                    return name, handle.read()
            except OSError:
                continue
    return None, ""


def _commands_from_text(text):
    """Extract `curl ...` commands from markdown text.

    Recognised sources:
    - ```sh / ```bash / ```shell fence blocks (one command per line,
      continuation lines ending in backslash are joined),
    - numbered lines with the command in backticks: 1. `curl ...`
      (the poc.md format from report.py),
    - plain lines starting with `curl `.
    Command order is preserved; duplicates are NOT dropped (a step may
    repeat the same command with different data).
    """
    commands = []
    in_fence = False
    pending = None  # list of multi-line command lines currently being joined

    def flush_pending():
        nonlocal pending
        if pending is not None:
            commands.append(" ".join(pending).strip())
            pending = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("```"):
            flush_pending()
            in_fence = not in_fence
            continue
        if in_fence:
            stripped = line.strip("`").strip()
            if pending is not None:
                if stripped.endswith("\\"):
                    pending.append(stripped[:-1].strip())
                else:
                    pending.append(stripped)
                    flush_pending()
                continue
            if stripped.startswith("curl "):
                if stripped.endswith("\\"):
                    pending = [stripped[:-1].strip()]
                else:
                    commands.append(stripped)
            continue
        # outside a fence: inline command in backticks
        for match in re.finditer(r"`(curl [^`]+)`", raw_line):
            commands.append(match.group(1).strip())
        if line.startswith("curl "):
            commands.append(line)
    flush_pending()
    return commands


def parse_poc_commands(folder):
    """List the curl commands from a finding folder.

    Look in poc.md first; when there is no command there, look in
    manual-test.md. Return a list of command strings (starting with "curl ").
    """
    _name, text = _read_first_existing(folder, ("poc.md",))
    commands = _commands_from_text(text) if text else []
    if commands:
        return commands
    _name, text = _read_first_existing(folder, ("manual-test.md",))
    return _commands_from_text(text) if text else []


def _parse_expected(folder):
    """Read the expectations recorded in poc.md/manual-test.md.

    Return {"statuses": [...], "markers": [...]}:
    - statuses: numbers from "Expected: HTTP <n>" lines (in order, one
      per step when the count matches the command count).
    - markers: tokens in backticks on lines mentioning "marker" in
      the "Expected results" section (when present).
    When no expectations are recorded, both lists are empty — reproduced
    then means "every step returned returncode 0".
    """
    _name, text = _read_first_existing(folder, ("poc.md", "manual-test.md"))
    statuses = [int(n) for n in
                re.findall(r"Expected:\s*HTTP\s*(\d+)", text)]
    markers = []
    expected_section = ""
    match = re.search(r"## (?:Expected result|Hasil yang diharapkan)(.*?)(?:\n## |\Z)", text,
                      re.DOTALL)
    if match:
        expected_section = match.group(1)
        for line in expected_section.splitlines():
            if "marker" in line.lower():
                markers.extend(re.findall(r"`([^`]+)`", line))
    return {"statuses": statuses, "markers": markers}


def _urls_in_args(args):
    """http(s) URLs appearing in curl arguments."""
    urls = []
    for arg in args:
        if arg.startswith("http://") or arg.startswith("https://"):
            urls.append(arg)
    return urls


def replay_finding(folder, lab_url=None):
    """Re-run all curl commands from a finding folder, ONE BY ONE.

    Return {"steps": [{command, returncode, status, marker_found,
    expected_status, expected_marker, note}], "reproduced": bool, ...}.
    reproduced is True when every step produces the status/marker
    recorded in poc.md; when poc.md records no expectations,
    reproduced = every step has returncode 0.
    Lab-only: a non-localhost lab_url is refused; a command URL that is
    not localhost is refused too (the step is recorded as failed, not run).
    """
    if lab_url:
        _require_local(lab_url)
    commands = parse_poc_commands(folder)
    if not commands:
        return {"steps": [], "reproduced": False,
                "note": ("no curl commands in %s/poc.md or "
                         "manual-test.md" % folder)}
    expected = _parse_expected(folder)
    exp_statuses = expected["statuses"]
    exp_markers = expected["markers"]
    steps = []
    all_ok = True
    for index, command in enumerate(commands):
        step = {"command": command, "returncode": None, "status": None,
                "marker_found": None, "expected_status": None,
                "expected_marker": None, "note": ""}
        # per-step expectations: match in order when the counts line up;
        # a single marker applies to all steps.
        if len(exp_statuses) == len(commands):
            step["expected_status"] = exp_statuses[index]
        if len(exp_markers) == len(commands):
            step["expected_marker"] = exp_markers[index]
        elif len(exp_markers) == 1:
            step["expected_marker"] = exp_markers[0]
        # substitute the {lab} placeholder when lab_url is given
        cmd_text = command.replace("{lab}", (lab_url or "").rstrip("/")) \
            if lab_url else command
        step["command"] = cmd_text
        try:
            args = shlex.split(cmd_text[5:].strip()) \
                if cmd_text.startswith("curl ") else shlex.split(cmd_text)
        except ValueError as exc:
            step["note"] = "command cannot be parsed (shlex): %s" % exc
            steps.append(step)
            all_ok = False
            continue
        # lab-only guard for the URL in this command
        bad_host = None
        for url in _urls_in_args(args):
            host = (urllib.parse.urlparse(url).hostname or "").lower()
            if host not in LOCAL_HOSTS:
                bad_host = host
                break
        if bad_host:
            step["note"] = ("URL is not localhost (%s) — refused, replay "
                            "is for the local lab only" % bad_host)
            steps.append(step)
            all_ok = False
            continue
        # capture body + status like probes.py (without changing the
        # original command except adding -o/-w when missing)
        tmp_fd, tmp_path = tempfile.mkstemp(prefix="wp-audit-replay-",
                                            suffix=".body")
        os.close(tmp_fd)
        run_args = list(args)
        if "-w" not in run_args:
            run_args += ["-o", tmp_path, "-w", "%{http_code}"]
        returncode, stdout, stderr = run_curl(run_args, timeout=35)
        step["returncode"] = returncode
        try:
            status = int(stdout.strip().splitlines()[-1]) \
                if stdout.strip() else 0
        except ValueError:
            status = 0
        step["status"] = status
        try:
            with open(tmp_path, "r", errors="replace") as handle:
                body = handle.read()
        except OSError:
            body = ""
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        if step["expected_marker"]:
            step["marker_found"] = step["expected_marker"] in body
        if stderr:
            step["note"] = stderr[:200]
        # --- reproduced? ---
        if step["expected_status"] is not None:
            if status != step["expected_status"]:
                all_ok = False
        elif returncode != 0:
            all_ok = False
        if step["marker_found"] is False:
            all_ok = False
        steps.append(step)
    return {"steps": steps, "reproduced": all_ok,
            "commands": len(commands),
            "expected": expected}


def cmd_replay(args):
    """CLI entry `wp-audit replay <finding-folder>`.

    args: dict or argparse.Namespace with folder and lab_url (optional).
    Print each step + REPRODUCED / NOT REPRODUCED. Return 0 when
    reproduced, 1 when not (including when the folder has no commands).
    """
    folder = args.get("folder") if isinstance(args, dict) else getattr(args, "folder", None)
    lab_url = args.get("lab_url") if isinstance(args, dict) else getattr(args, "lab_url", None)
    if not folder:
        print("replay: finding folder is required")
        print("  example: wp-audit replay results-example-plugin/low/finding-1")
        return 1
    try:
        result = replay_finding(folder, lab_url=lab_url)
    except ValueError as exc:
        print("replay rejected: %s" % exc)
        return 1
    print("Replay: %s" % folder)
    for number, step in enumerate(result.get("steps") or [], 1):
        exp = ("expected HTTP %s" % step["expected_status"]
               if step["expected_status"] is not None else "without expected")
        marker = ""
        if step["expected_marker"]:
            marker = ", marker %r: %s" % (
                step["expected_marker"],
                "found" if step["marker_found"] else "NOT found")
        print("  [%d] %s" % (number, step["command"]))
        print("      -> HTTP %s (%s), returncode %s%s"
              % (step["status"], exp, step["returncode"], marker))
        if step.get("note"):
            print("      note: %s" % step["note"])
    if result.get("reproduced"):
        print("REPRODUCED")
        return 0
    print("NOT REPRODUCED%s" % (
        " — %s" % result["note"] if result.get("note") else ""))
    return 1


if __name__ == "__main__":
    import sys
    sys.exit(cmd_replay({"folder": sys.argv[1] if len(sys.argv) > 1 else "",
                         "lab_url": sys.argv[2] if len(sys.argv) > 2 else None}))
