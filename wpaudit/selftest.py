"""selftest.py — `wp-audit selftest`: check the tool installation's health.

- `run_selftest(send_test=False, lab_url=None)` -> {"checks": [...],
  "passed": bool}
- `cmd_selftest(args)` -> print results, return 0/1.

Status of each check: "pass" | "fail" | "skip" | "warn".
- "warn" (e.g. external tools incomplete) does NOT fail the selftest.
- "skip" (e.g. Telegram not configured yet) does not fail it either.
- "fail" fails it (passed = False).

Checks run:
  interpreter, core modules importable, data files present + JSON valid,
  external tools, lab reachable, telegram config (+ send test when requested).
"""

import importlib
import json
import os
import sys

# Core modules that must be importable for an audit to run.
CORE_MODULES = (
    "wpaudit.cli",
    "wpaudit.fetch",
    "wpaudit.static",
    "wpaudit.probes",
    "wpaudit.verdict",
    "wpaudit.report",
    "wpaudit.lab",
    "wpaudit.checkpoint",
    "wpaudit.telegram",
    "wpaudit.notify",
)

# Data files that must exist and contain valid JSON.
DATA_FILES = (
    "data/attack_matrix.json",
    "data/probe_library.json",
    "data/patterns.json",
    "data/strict_gate.json",
    "data/skills/skills_index.json",
)

# External tools that must exist for the external tools status to be pass.
REQUIRED_TOOLS = ("curl", "python3")

# Telegram test message (same as TEST_MESSAGE in telegram.py).
TEST_MESSAGE = "wp-audit selftest: Telegram notification working \u2705"


def _repo_root():
    """Repo root: one level above the wpaudit/ package directory."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _check(name, status, detail, fix=""):
    """One check entry: {"name", "status", "detail", "fix"}."""
    return {"name": name, "status": status, "detail": detail, "fix": fix}


def _check_interpreter():
    """Python >= 3.8."""
    version = "%d.%d.%d" % sys.version_info[:3]
    if sys.version_info >= (3, 8):
        return _check("interpreter", "pass", "Python %s" % version)
    return _check("interpreter", "fail",
                  "Python %s too old (needs >= 3.8)" % version,
                  "upgrade Python to 3.8+")


def _check_core_modules():
    """Import each core module one by one; failures are recorded per module."""
    checks = []
    for module_name in CORE_MODULES:
        try:
            importlib.import_module(module_name)
            checks.append(_check("import %s" % module_name, "pass",
                                 "module imports fine"))
        except Exception as exc:
            checks.append(_check(
                "import %s" % module_name, "fail",
                "failed to import: %s: %s" % (type(exc).__name__, exc),
                "check wpaudit/%s.py and its dependencies"
                % module_name.rsplit(".", 1)[-1]))
    return checks


def _check_data_files():
    """Each data file exists + JSON valid."""
    root = _repo_root()
    checks = []
    for rel in DATA_FILES:
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            checks.append(_check("data %s" % rel, "fail",
                                 "file missing: %s" % path,
                                 "restore the data file from the repo (git "
                                 "checkout / re-download)"))
            continue
        try:
            with open(path, "r", encoding="utf-8") as handle:
                json.load(handle)
            checks.append(_check("data %s" % rel, "pass",
                                 "present and JSON valid"))
        except ValueError as exc:
            checks.append(_check("data %s" % rel, "fail",
                                 "invalid JSON: %s" % exc,
                                 "fix %s (check the last comma/bracket)"
                                 % rel))
        except OSError as exc:
            checks.append(_check("data %s" % rel, "fail",
                                 "cannot be read: %s" % exc,
                                 "check permissions on %s" % rel))
    return checks


def _check_external_tools():
    """Detect external tools via wpaudit.tools.detect_tools().

    pass when curl+python3 exist; warn when another tool from the inventory
    is missing (not fail — external tools are only used in stage 3).
    """
    try:
        from . import tools as tools_mod
        detected = tools_mod.detect_tools()
    except Exception as exc:
        return _check("external tools", "warn",
                      "wpaudit.tools module cannot be used: %s" % exc,
                      "check wpaudit/tools.py and data/tools.json")
    missing_required = [t for t in REQUIRED_TOOLS
                        if not detected.get(t, {}).get("present")]
    if missing_required:
        return _check("external tools", "fail",
                      "required tools missing: %s" % ", ".join(missing_required),
                      "install the missing tools: apt install %s"
                      % " ".join(missing_required))
    present = [n for n, info in detected.items() if info.get("present")]
    missing = [n for n, info in detected.items() if not info.get("present")]
    if missing:
        return _check("external tools", "warn",
                      "%d/%d tools present (%s); missing: %s"
                      % (len(present), len(detected), ", ".join(present),
                         ", ".join(missing)),
                      "install missing tools when stage 3 is needed: "
                      "scripts/install-tools.sh")
    return _check("external tools", "pass",
                  "all %d inventory tools present" % len(detected))


def _check_lab(lab_url):
    """Lab reachable? lab_status: wordpress True -> pass."""
    try:
        from .lab import lab_status
        status = lab_status(lab_url)
    except ValueError as exc:
        return _check("lab reachable", "fail",
                      "lab_url refused: %s" % exc,
                      "use a localhost URL (http://127.0.0.1:8080)")
    except Exception as exc:
        return _check("lab reachable", "fail",
                      "failed to check lab %s: %s" % (lab_url, exc),
                      "start the lab: wp-audit lab up")
    if status.get("wordpress"):
        return _check("lab reachable", "pass",
                      "%s: wp-json OK (HTTP %s)"
                      % (lab_url, status.get("http")))
    return _check("lab reachable", "fail",
                  "%s not running / wp-json not OK (HTTP %s)"
                  % (lab_url, status.get("http") or 0),
                  "start the lab: wp-audit lab up")


def _check_telegram(send_test):
    """Telegram configuration + (when requested) sending a test message.

    Not configured -> "skip" (not fail). The test message is ONLY sent
    when configured AND send_test is True.
    """
    try:
        from . import telegram as telegram_mod
    except Exception as exc:
        return _check("telegram config", "skip",
                      "telegram module cannot be imported: %s" % exc,
                      "check wpaudit/telegram.py")
    try:
        token, chat_id = telegram_mod.load_config()
    except Exception as exc:
        return _check("telegram config", "skip",
                      "failed to read Telegram config: %s" % exc,
                      "check ~/.config/wp-audit/telegram.conf")
    if not token or not chat_id:
        return _check(
            "telegram config", "skip",
            "Telegram not configured yet (no token/chat id)",
            "setup: create a bot via @BotFather, fill in "
            "~/.config/wp-audit/telegram.conf (BOT_TOKEN=... and "
            "CHAT_ID=...) mode 0600, or set env WP_AUDIT_TG_TOKEN / "
            "WP_AUDIT_TG_CHAT_ID")
    if not send_test:
        return _check("telegram config", "pass",
                      "token + chat id configured "
                      "(use --send-test to send a test message)")
    try:
        sent = telegram_mod.send_message(TEST_MESSAGE)
    except Exception as exc:
        return _check("telegram test", "fail",
                      "sending the test message raised: %s" % exc,
                      "check the token/chat id and the connection to api.telegram.org")
    if sent:
        return _check("telegram test", "pass",
                      "test message sent to Telegram")
    return _check("telegram test", "fail",
                  "test message failed to send (check telegram.py stderr)",
                  "check the token/chat id and the connection to api.telegram.org")


def run_selftest(send_test=False, lab_url=None):
    """Run all selftests. Return {"checks": [...], "passed": bool}.

    `passed` is False when ANY check is "fail". Statuses "skip" and
    "warn" do not fail it.
    """
    lab_url = lab_url or "http://127.0.0.1:8080"
    checks = []
    steps = [
        _check_interpreter,
        _check_core_modules,   # list
        _check_data_files,     # list
        _check_external_tools,
        lambda: _check_lab(lab_url),
        lambda: _check_telegram(send_test),
    ]
    for step in steps:
        try:
            result = step()
        except Exception as exc:  # safety net: one step crashing -> fail
            result = _check(getattr(step, "__name__", "check"), "fail",
                            "selftest step crash: %s" % exc,
                            "report this bug")
        if isinstance(result, list):
            checks.extend(result)
        else:
            checks.append(result)
    passed = not any(c["status"] == "fail" for c in checks)
    return {"checks": checks, "passed": passed}


def cmd_selftest(args):
    """Handler CLI `wp-audit selftest`.

    Print per check `[PASS]/[FAIL]/[SKIP]` (warn -> `[WARN]`), then
    a summary. Return 0 when all PASS (SKIP/WARN do not fail it),
    1 when there is a FAIL. `args` has `send_test` bool and `lab_url`.
    """
    result = run_selftest(send_test=getattr(args, "send_test", False),
                          lab_url=getattr(args, "lab_url", None))
    labels = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP", "warn": "WARN"}
    counts = {"pass": 0, "fail": 0, "skip": 0, "warn": 0}
    for check in result["checks"]:
        status = check["status"]
        counts[status] = counts.get(status, 0) + 1
        print("[%s] %s — %s" % (labels.get(status, status.upper()),
                                check["name"], check["detail"]))
    print("\nSummary: %d PASS, %d FAIL, %d SKIP, %d WARN"
          % (counts["pass"], counts["fail"], counts["skip"], counts["warn"]))
    failures = [c for c in result["checks"] if c["status"] == "fail"]
    skips = [c for c in result["checks"]
             if c["status"] in ("skip", "warn") and c.get("fix")]
    if failures:
        print("\nWhat needs fixing:")
        for check in failures:
            print("  - %s: %s" % (check["name"], check["fix"]))
    if skips:
        print("\nNotes (not failing):")
        for check in skips:
            print("  - [%s] %s: %s"
                  % (check["status"].upper(), check["name"], check["fix"]))
    print("Selftest %s." % ("PASSED" if result["passed"] else "FAILED"))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    # Manual use: python3 -m wpaudit.selftest [--send-test]
    #   [--lab-url URL]
    import argparse

    parser = argparse.ArgumentParser(prog="wp-audit selftest")
    parser.add_argument("--send-test", action="store_true")
    parser.add_argument("--lab-url", default=None)
    parsed = parser.parse_args()
    raise SystemExit(cmd_selftest(parsed))
