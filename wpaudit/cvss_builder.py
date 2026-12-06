"""CVSS builder wp-audit — build CVSS 3.1 vectors and score the strict gate.

Two modes:
  - Interactive (interactive_builder): numbered menu per metric, suitable
    for the user scoring a finding while reading code — no need to
    memorize vector abbreviations.
  - Non-interactive (build_from_vector): given a full vector, compute
    the score via wpaudit.cvss.score, then check the Patchstack strict
    gate (score >= the user's gate.min_cvss, Attack Complexity matching
    gate.min_ac or any AC when min_ac is "any", or the zero-day flag).

Python 3.8+ stdlib only. English comments so the user can learn from the code.
"""

from .cvss import parse_vector, score, severity

# Strict-gate thresholds (neutral defaults = Patchstack's published bar:
# CVSS 3.1 base score >= 2.0, no Attack Complexity requirement).
# The effective values come from the user's gate.min_cvss / gate.min_ac
# settings (see settings.load_gate_min_cvss / load_gate_min_ac).
GATE_MIN_SCORE = 2.0
GATE_MIN_AC = "any"


def _gate_thresholds():
    """Effective gate thresholds: (min_cvss, min_ac) from user settings."""
    try:
        from .settings import load_gate_min_ac, load_gate_min_cvss
        return load_gate_min_cvss(), load_gate_min_ac()
    except Exception:
        return GATE_MIN_SCORE, GATE_MIN_AC

# Menu per metric: (code, label, [(value, label), ...]).
# Menu order follows the CVSS 3.1 vector order.
_METRICS = [
    ("AV", "Attack Vector — where does the attacker attack from?",
     [("N", "Network — over the network/internet"),
      ("A", "Adjacent — same local network"),
      ("L", "Local — local access to the machine"),
      ("P", "Physical — physical access to the device")]),
    ("AC", "Attack Complexity — how hard is the attack?",
     [("L", "Low — repeatable any time, no special conditions"),
      ("H", "High — needs special conditions / preparation outside "
            "the attacker's control")]),
    ("PR", "Privileges Required — what access rights are needed?",
     [("N", "None — no login"),
      ("L", "Low — needs a normal account (Subscriber/Customer)"),
      ("H", "High — needs a high-privilege account (Admin/Editor)")]),
    ("UI", "User Interaction — does the victim need to click something?",
     [("N", "None — no victim interaction needed"),
      ("R", "Required — victim must click / open something")]),
    ("S", "Scope — does the impact escape the attacked component?",
     [("U", "Unchanged — impact stays in the same component"),
      ("C", "Changed — impact spreads to other components (e.g. sandbox "
            "escape, site takeover via plugin)")]),
    ("C", "Confidentiality — how much data leaks?",
     [("N", "None — no data leaks"),
      ("L", "Low — some data leaks"),
      ("H", "High — all data / critical data leaks")]),
    ("I", "Integrity — how much data can be changed?",
     [("N", "None — nothing can be changed"),
      ("L", "Low — some data can be changed"),
      ("H", "High — all data / critical data can be changed")]),
    ("A", "Availability — how much can the service be disrupted?",
     [("N", "None — service keeps running"),
      ("L", "Low — service partly disrupted"),
      ("H", "High — service totally down")]),
]

_METRIC_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def build_vector(metrics):
    """Build a CVSS 3.1 vector from a metrics dict -> "CVSS:3.1/AV:N/...".

    Raises ValueError when a metric is missing or its value is unknown
    (validated via cvss.parse_vector).
    """
    normalized = {k: str(v).strip().upper() for k, v in metrics.items()}
    text = "/".join("%s:%s" % (k, normalized[k]) for k in _METRIC_ORDER
                    if k in normalized)
    # parse_vector validates completeness + each metric value.
    parsed = parse_vector(text)
    return "CVSS:3.1/" + "/".join(
        "%s:%s" % (k, parsed[k]) for k in _METRIC_ORDER)


def check_gate(vector, zero_day=False):
    """Check the strict gate for one vector.

    Returns a dict {score, severity, gate_pass, gate_reason}:
      - PASS when score >= gate.min_cvss AND AC matches gate.min_ac
        ("any" = any AC passes), OR the zero_day flag is True.
      - Otherwise FAIL, with a reason explaining which requirement
        was not met.
    """
    metrics = parse_vector(vector)
    value = score(vector)
    sev = severity(value)
    min_score, min_ac = _gate_thresholds()
    if zero_day:
        return {"score": value, "severity": sev, "gate_pass": True,
                "gate_reason": "zero-day: passes gate even with score %.1f "
                               "(AC=%s)" % (value, metrics["AC"])}
    ac_ok = min_ac in (None, "", "any") or metrics["AC"] == min_ac
    if value >= min_score and ac_ok:
        return {"score": value, "severity": sev, "gate_pass": True,
                "gate_reason": "score %.1f >= %.1f and AC=%s"
                               % (value, min_score, metrics["AC"])}
    reasons = []
    if value < min_score:
        reasons.append("score %.1f < %.1f" % (value, min_score))
    if not ac_ok:
        reasons.append("AC=%s (gate requires AC=%s)" % (metrics["AC"], min_ac))
    return {"score": value, "severity": sev, "gate_pass": False,
            "gate_reason": "gate failed: " + "; ".join(reasons)}


def build_from_vector(vector, zero_day=False):
    """Non-interactive mode: score one full vector.

    Returns a dict {vector, score, severity, gate_pass,
    gate_reason} and PRINTS its summary to stdout. Raises
    ValueError when the vector is invalid.
    """
    normalized = build_vector(parse_vector(vector))
    gate = check_gate(normalized, zero_day=zero_day)
    result = {"vector": normalized, "zero_day": bool(zero_day),
              "score": gate["score"], "severity": gate["severity"],
              "gate_pass": gate["gate_pass"],
              "gate_reason": gate["gate_reason"]}
    print("Vector  : %s" % normalized)
    print("Score   : %.1f (%s)" % (gate["score"], gate["severity"]))
    print("Gate    : %s — %s"
          % ("PASS" if gate["gate_pass"] else "FAIL", gate["gate_reason"]))
    return result


def _ask_metric(code, question, options):
    """Show one numbered menu, return the chosen value code.

    Returns None when the user presses empty Enter (uses the default
    value = first option) — so the builder stays fast.
    Raises EOFError/KeyboardInterrupt to the caller (handled in
    interactive_builder).
    """
    print("\n%s" % question)
    for idx, (value, label) in enumerate(options, start=1):
        print("  %d) [%s] %s" % (idx, value, label))
    while True:
        raw = input("Choose %s [1-%d, Enter = %s]: "
                    % (code, len(options), options[0][0])).strip()
        if raw == "":
            return options[0][0]
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1][0]
        print("  Unknown choice — type a number 1-%d or Enter."
              % len(options))


def interactive_builder():
    """Interactive mode: ask each metric via a numbered menu, then score.

    Handles EOF (Ctrl-D) and KeyboardInterrupt (Ctrl-C) with a clean
    message and returns None — not a traceback. When done, returns
    the same dict as build_from_vector().
    """
    print("== CVSS builder — answer the 8 questions below ==")
    print("(Ctrl-C / Ctrl-D any time to cancel; Enter = first "
          "choice)")
    metrics = {}
    try:
        for code, question, options in _METRICS:
            metrics[code] = _ask_metric(code, question, options)
    except (EOFError, KeyboardInterrupt):
        print("\nCVSS builder cancelled — no vector was created.")
        return None
    vector = build_vector(metrics)
    zero_day = False
    try:
        raw = input("\nIs this a zero-day finding? [y/N]: ").strip().lower()
        zero_day = raw in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        print("\n(Zero-day answer cancelled — treated as not a zero-day.)")
    print()
    return build_from_vector(vector, zero_day=zero_day)


def cmd_cvss(args):
    """CLI entry point: wp-audit cvss [--vector V] [--zero-day].

    Without --vector, enter interactive mode. Returns an exit code
    (0 = done, 1 = invalid vector).
    """
    vector = getattr(args, "vector", None)
    zero_day = bool(getattr(args, "zero_day", False))
    if vector:
        try:
            build_from_vector(vector, zero_day=zero_day)
        except ValueError as exc:
            print("Invalid vector: %s" % exc)
            return 1
        return 0
    result = interactive_builder()
    return 0 if result is not None else 1


def register_parser(subparsers):
    """Register the `cvss` subcommand on the coordinator argparse parser.

    Wiring snippet (in cli.py, inside build_parser or main):
        sub = parser.add_subparsers(dest="command")
        from .cvss_builder import register_parser as _reg_cvss
        _reg_cvss(sub)
        ...
        if opts.command == "cvss":
            return cvss_builder_mod.cmd_cvss(opts)
    """
    parser = subparsers.add_parser(
        "cvss", help="build & score a CVSS 3.1 vector + check the strict gate")
    parser.add_argument("--vector", metavar="VECTOR", default=None,
                        help="full vector, e.g. "
                             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H "
                             "(without this: interactive mode)")
    parser.add_argument("--zero-day", action="store_true",
                        help="zero-day finding: passes gate even with a "
                             "score below the threshold")
    parser.set_defaults(func=cmd_cvss)
    return parser


if __name__ == "__main__":
    # Manual usage:
    #   python -m wpaudit.cvss_builder --vector AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    #   python -m wpaudit.cvss_builder            (interactive mode)
    import argparse as _argparse
    _p = _argparse.ArgumentParser(description=__doc__)
    _p.add_argument("--vector", default=None)
    _p.add_argument("--zero-day", action="store_true")
    _a = _p.parse_args()
    raise SystemExit(cmd_cvss(_a))
