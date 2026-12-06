"""wp-audit — HackerOne mode + trial-report tracker (P2, tracker REAL).

HackerOne mode (v1.1) adapts the Patchstack hunt to HackerOne programs:
program scope replaces Patchstack scope, and the lab-only role rules
still apply (own test accounts only, no other users data — see the
hackerone-bug-bounty skill).

Already REAL in this v1:
1. ``switch_scope(program)`` — known program scope rules from
~/workspace/hackerone/shortlist-starter.md (snapshot 2026-12-04; scope
is a contract — ALWAYS re-read the program scope tab before hunting,
because scope can change). Scope gate: only WordPress-plugin programs
(example: Automattic) are allowed — Airbnb, PayPal, Shopify, GitLab
and any unknown non-WordPress-plugin program are auto-rejected with
``ProgramOutOfScopeError`` before any scope rules are returned.
2. Trial-report tracker — JSON state with a pooled 3 trial report
allowance, refill, and 90-day pause. These are the HackerOne rules
Corrected on 2026-12-04 ("report quota, at least 1, 2, 3")
— see the trial quota section in shortlist-starter.md.

Tracker rules (from shortlist-starter.md, corrected 2026-12-04):
- Every researcher has an allowance of 3 trial reports, pooled across
ALL programs whose signal requirement they do not meet.
- ``record_spend`` reduces the allowance by 1 and WARNS before using
a slot (especially when 1 remains — the last slot).
- A report reaching Triaged/Resolved -> allowance back to 3
(``record_outcome``).
- Duplicate of a triaged/resolved original (and not previously disclosed)
-> +1, max 3.
- When all 3 are spent with no triage -> 90-day pause from the 3rd
trial report submission.
- Withdrawn/self-closed, Informative / Not Applicable / Spam without
triage first -> no refill.
- Programs can cap open trial reports per researcher at 1 or 2 (not
the default 3) — recorded in PROGRAMS as "trial_cap_per_program".

Default state file: data/hackerone_trials.json in the repo (JSON, holding
a report list + summary). hoshilily initial status (user estimate
2026-12-04): ~2 of 3 remaining — the state file does NOT invent that
number: when the file does not exist yet, the tracker starts from a full
3 and the user is asked to verify the real number in the program submission
page banner (see the note in allowance()).
"""

import json
import os
from datetime import date, timedelta

__all__ = ["PROGRAMS", "WP_PLUGIN_PROGRAMS", "ProgramOutOfScopeError",
           "out_of_scope_message", "is_wp_plugin_program",
           "check_program_scope", "TRIAL_ALLOWANCE", "PAUSE_DAYS",
           "default_trials_path", "switch_scope", "record_spend",
           "record_outcome", "allowance", "cmd_hackerone"]

TRIAL_ALLOWANCE = 3
PAUSE_DAYS = 90

# Known program scope rules (shortlist-starter snapshot, 2026-12-04).
# "scope" here is a summary — NOT a substitute for reading the program
# scope tab on HackerOne before hunting.
PROGRAMS = {
    "automattic": {
        "name": "Automattic",
        "url": "https://hackerone.com/automattic",
        "bounty_range": "$100-$1,000",
        "assets": [
            "WordPress.com", "WooCommerce (plugin + woocommerce.com)",
            "Jetpack (source code, github.com/Automattic/jetpack)",
            "WordPress VIP", "WP Cloud", "Tumblr (*.tumblr.com)",
            "Akismet", "wpscan.com", "Beeper", "Crowdsignal",
            "Any WordPress plugin/theme maintained by Automattic",
        ],
        "out_of_scope_notes": (
            "Read the scope tab end-to-end before hunting; assets outside "
            "the list above are out of scope. Jetpack overlaps with the "
            "Patchstack plan — save it for HackerOne, not Patchstack."),
        "cvss_required": True,
        "trial_cap_per_program": 3,
        "notes": "Program #1 (hoshilily): WordPress skills "
                 "apply directly; small bounties but the first triage "
                 "here unlocks all other programs.",
    },
    "airbnb": {
        "name": "Airbnb",
        "url": "https://hackerone.com/airbnb",
        "bounty_range": "$250-$25,000",
        "assets": ["Airbnb web + API + mobile (see scope tab)"],
        "out_of_scope_notes": "Read the scope tab end-to-end; fastest "
                              "triage on the shortlist (3-5 days).",
        "cvss_required": False,
        "trial_cap_per_program": 3,
        "notes": "Program #2: fast triage, good for the second report "
                 "after the first triage at Automattic.",
    },
    "paypal": {
        "name": "PayPal",
        "url": "https://hackerone.com/paypal",
        "bounty_range": "$50-$30,000",
        "assets": ["PayPal web + API (see scope tab)"],
        "out_of_scope_notes": "Non-disruptive testing only until "
                              "1 Feb 2027.",
        "cvss_required": False,
        "trial_cap_per_program": 3,
        "notes": "Program #3: no disruptive testing before "
                 "1 Feb 2027.",
    },
    "shopify": {
        "name": "Shopify",
        "url": "https://hackerone.com/shopify",
        "bounty_range": "$500-$200,000",
        "assets": ["Shopify web + API (see scope tab)"],
        "out_of_scope_notes": "Read the scope tab end-to-end; average "
                              "payout $500-900.",
        "cvss_required": False,
        "trial_cap_per_program": 3,
        "notes": "Program #4: highest ceiling, moderate average.",
    },
    "gitlab": {
        "name": "GitLab",
        "url": "https://hackerone.com/gitlab",
        "bounty_range": "$100-$35,000",
        "assets": ["GitLab.com + self-managed (see scope tab)"],
        "out_of_scope_notes": "Busiest program (5,041 reports/90 "
                              "days) — save for later.",
        "cvss_required": False,
        "trial_cap_per_program": 3,
        "notes": "Program #5: save until the user has several "
                 "triaged reports + positive signal.",
    },
}

# Outcomes that refill the allowance to 3.
_TRIAGE_OUTCOMES = ("triaged", "resolved")

# WP-plugin-only scope gate (user decision 2026-12-06): HackerOne mode
# in wp-audit covers WordPress plugins that run in the local lab only
# (example: Automattic). Any other program — Airbnb, PayPal, Shopify,
# GitLab, or any unknown non-WordPress-plugin program — is
# AUTO-REJECTED, never silently accepted. A new program is allowed
# only when it is added to WP_PLUGIN_PROGRAMS explicitly AND has its
# scope data in PROGRAMS. The PROGRAMS entries for the rejected
# programs stay below as reference data only; the gate fires before
# any of their scope rules are returned.
WP_PLUGIN_PROGRAMS = ("automattic",)


class ProgramOutOfScopeError(ValueError):
    """Raised when a HackerOne program is out of scope for this tool."""


def out_of_scope_message(program):
    """Clear rejection message for a non-WordPress-plugin program."""
    return ("HackerOne mode in wp-audit covers WordPress plugins that "
            "run in the local lab only (e.g. Automattic). %r is out of "
            "scope for this tool." % program)


def is_wp_plugin_program(program):
    """True only for programs allowed in HackerOne mode."""
    return str(program).strip().lower() in WP_PLUGIN_PROGRAMS


def check_program_scope(program):
    """Raise ProgramOutOfScopeError unless the program is allowed.

    The gate fires before any scope rules are returned or any trial
    report is spent for that program.
    """
    if not is_wp_plugin_program(program):
        raise ProgramOutOfScopeError(out_of_scope_message(program))


def default_trials_path():
    """Default tracker state path (JSON in data/ repo)."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "hackerone_trials.json")


def _load_state(path):
    """Load tracker state; when missing, start from a full allowance of 3.

    NOTE: the starting number 3 is the HackerOne maximum allowance, NOT
    a claim about the user's remainder. The user estimates ~2 remaining
    (2026-12-04) because he has never submitted — verify the real number
    in the program submission page banner before using this tracker as
    the basis for a submit decision.
    """
    if not os.path.isfile(path):
        return {"allowance_max": TRIAL_ALLOWANCE,
                "reports": [], "pause_until": None,
                "note": "New state: starting from a full allowance of 3. "
                        "Verify the real remainder in the HackerOne "
                        "submission page banner (user 2026-12-04 estimate: "
                        "~2 remaining for hoshilily)."}
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        return {"allowance_max": TRIAL_ALLOWANCE, "reports": [],
                "pause_until": None}
    data.setdefault("allowance_max", TRIAL_ALLOWANCE)
    data.setdefault("reports", [])
    data.setdefault("pause_until", None)
    return data


def _save_state(state, path):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return path


def _spent_count(state):
    """Number of trial reports spent and not yet triage-refilled.

    Simple and conservative: each spend = 1; refill only happens via
    record_outcome Triaged/Resolved (allowance back to 3 = all spends
    considered settled) or +1 duplicate. State stores "spent" explicitly
    so the count does not depend on re-guessing from the report history.
    """
    return int(state.get("spent", 0))


def switch_scope(program):
    """Return a program scope rules as a dict (real, from the data above).

    ``program`` slug name (e.g. automattic), case-insensitive. The
    WP-plugin-only scope gate fires first: Airbnb, PayPal, Shopify,
    GitLab and any unknown non-WordPress-plugin program raise
    ProgramOutOfScopeError with a clear message. Raises KeyError only
    when a program is allowed in WP_PLUGIN_PROGRAMS but has no scope
    data in PROGRAMS yet — scope data must be added explicitly after
    reading that program scope tab, never guessed.
    """
    key = str(program).strip().lower()
    check_program_scope(key)
    if key not in PROGRAMS:
        raise KeyError(
            "HackerOne program %r is allowed but has no scope data in "
            "wpaudit/hackerone.py PROGRAMS. Read that program scope tab "
            "first, then add it to PROGRAMS." % program)
    rules = dict(PROGRAMS[key])
    rules["slug"] = key
    rules["trial_allowance_pooled"] = TRIAL_ALLOWANCE
    rules["lab_only_rules"] = (
        "Test only the in-scope assets above, with your own test accounts; "
        "do not touch other users data; do not test third-party "
        "services unless the program calls them in-scope.")
    return rules


def record_spend(program, report_id, state_path=None):
    """Record the use of 1 trial report; return a state dict + warning.

    The WARNING is returned under the "warning" key: when 1 remains before
    this spend (the last slot) the message is firm — the last slot may
    only be used for a high-confidence report. When the allowance is
    already 0 (pause active), the spend is REJECTED (return {"allowed":
    False} and state unchanged) — do not submit during a pause.

    The WP-plugin-only scope gate fires first: spending a trial report
    for a non-WordPress-plugin program raises ProgramOutOfScopeError
    and writes nothing.
    """
    check_program_scope(program)
    path = state_path or default_trials_path()
    state = _load_state(path)
    today = date.today()
    # Pause active? Reject.
    pause_until = state.get("pause_until")
    if pause_until:
        try:
            pause_date = date.fromisoformat(pause_until)
        except ValueError:
            pause_date = None
        if pause_date is not None and today <= pause_date:
            return {"allowed": False, "remaining": 0,
                    "warning": "PAUSE ACTIVE until %s — do not submit "
                               "any trial reports until the pause ends."
                               % pause_until,
                    "state_path": path}
    spent = _spent_count(state)
    remaining_before = TRIAL_ALLOWANCE - spent
    if remaining_before <= 0:
        return {"allowed": False, "remaining": 0,
                "warning": "Trial report allowance is already 0 — spend rejected. "
                           "If this is the 3rd spend without triage, the 90-day "
                           "pause applies.",
                "state_path": path}
    if any(r.get("report_id") == report_id for r in state["reports"]):
        return {"allowed": False, "remaining": remaining_before,
                "warning": "report_id %s already recorded — double spend "
                           "rejected." % report_id,
                "state_path": path}
    state["reports"].append({
        "program": program, "report_id": report_id,
        "spent_at": today.isoformat(), "outcome": "open"})
    spent += 1
    state["spent"] = spent
    remaining = TRIAL_ALLOWANCE - spent
    warning = None
    if remaining == 1:
        warning = ("WARNING: this is the LAST remaining trial report "
                   "slot (1 of 3). Only submit high-confidence reports "
                   "(proven PoC + scope read + Hacktivity duplicate "
                   "check). If this report is not triaged, the 90-day "
                   "pause starts.")
    elif remaining == 0:
        warning = ("WARNING: trial report allowance EXHAUSTED (0 of 3). "
                   "If not a single report is triaged, "
                   "the 90-day pause starts from %s."
                   % today.isoformat())
        # 90-day pause starts from this 3rd spend.
        state["pause_until"] = (today + timedelta(days=PAUSE_DAYS)
                                ).isoformat()
    _save_state(state, path)
    return {"allowed": True, "remaining": remaining, "spent": spent,
            "warning": warning, "state_path": path}


def record_outcome(report_id, outcome, state_path=None,
                   original_triaged=False):
    """Record a report outcome; return a state dict + refill effect.

    ``outcome``: Triaged / Resolved / Duplicate / Informative /
    "Not Applicable" / Spam / Withdrawn / etc (case-insensitive).
    - Triaged/Resolved: allowance back to 3 (spent=0, pause cleared).
    - Duplicate WITH original_triaged=True: +1 (max 3) — spent down by 1;
      when a pause is active and this frees it, the pause is cleared when
      spent is back < 3.
    - Other outcomes without triage first: no refill.
    Raises KeyError when report_id is not in state.
    """
    path = state_path or default_trials_path()
    state = _load_state(path)
    outcome_norm = str(outcome).strip().lower()
    target = None
    for report in state["reports"]:
        if report.get("report_id") == report_id:
            target = report
            break
    if target is None:
        raise KeyError("report_id %s not in the tracker (%s)."
                       % (report_id, path))
    target["outcome"] = outcome
    target["outcome_at"] = date.today().isoformat()
    effect = "no refill"
    if outcome_norm in _TRIAGE_OUTCOMES:
        state["spent"] = 0
        state["pause_until"] = None
        effect = ("REFILL: a Triaged/Resolved report exists — allowance "
                  "back to 3.")
    elif outcome_norm == "duplicate" and original_triaged:
        spent = _spent_count(state)
        if spent > 0:
            state["spent"] = spent - 1
        if _spent_count(state) < TRIAL_ALLOWANCE:
            state["pause_until"] = None
        effect = ("+1: duplicate of a triaged/resolved original — "
                  "allowance up by 1 (max 3).")
    _save_state(state, path)
    remaining = TRIAL_ALLOWANCE - _spent_count(state)
    return {"report_id": report_id, "outcome": outcome,
            "effect": effect, "remaining": remaining,
            "spent": _spent_count(state),
            "pause_until": state.get("pause_until"),
            "state_path": path}


def allowance(state_path=None):
    """Remaining trial report allowance + pause status (dict)."""
    path = state_path or default_trials_path()
    state = _load_state(path)
    today = date.today()
    pause_until = state.get("pause_until")
    paused = False
    if pause_until:
        try:
            paused = today <= date.fromisoformat(pause_until)
        except ValueError:
            paused = False
        if not paused:
            # Pause already over — clear it so it does not linger.
            state["pause_until"] = None
            _save_state(state, path)
            pause_until = None
    remaining = TRIAL_ALLOWANCE - _spent_count(state)
    if paused:
        remaining = 0
    return {"remaining": max(0, remaining),
            "spent": _spent_count(state),
            "allowance_max": TRIAL_ALLOWANCE,
            "paused": paused, "pause_until": pause_until,
            "open_reports": [r for r in state["reports"]
                             if r.get("outcome") == "open"],
            "note": state.get("note", ""),
            "state_path": path}


def cmd_hackerone(args):
    """Handler CLI `wp-audit hackerone ...` (return exit code).

    Sub-commands: `scope <program>` (show scope rules),
    `spend <program> <report_id>` (record 1 spend + warning),
    `outcome <report_id> <outcome> [--original-triaged]` (record outcome),
    `allowance` (show remaining allowance).
    """
    path = getattr(args, "trials", None) or default_trials_path()
    action = getattr(args, "h1_action", None)
    if action == "scope":
        try:
            rules = switch_scope(args.program)
        except (KeyError, ProgramOutOfScopeError) as exc:
            print("hackerone: %s" % exc)
            return 1
        print("Program: %s (%s)" % (rules["name"], rules["url"]))
        print("Bounty: %s | Trial cap/program: %s"
              % (rules["bounty_range"],
                 rules["trial_cap_per_program"]))
        print("In-scope assets:")
        for asset in rules["assets"]:
            print("  - %s" % asset)
        print("Notes: %s" % rules["out_of_scope_notes"])
        print("CVSS required in report: %s" % rules["cvss_required"])
        print("Lab rules: %s" % rules["lab_only_rules"])
        print("WARNING: scope above is a 2026-12-04 snapshot — re-read "
              "the program scope tab before hunting.")
        return 0
    if action == "spend":
        try:
            result = record_spend(args.program, args.report_id,
                                  state_path=path)
        except ProgramOutOfScopeError as exc:
            print("hackerone: %s" % exc)
            return 1
        if not result.get("allowed"):
            print("SPEND REJECTED: %s" % result.get("warning"))
            return 1
        print("Spend recorded: %s / %s (%d of %d remaining)"
              % (args.program, args.report_id, result["remaining"],
                 TRIAL_ALLOWANCE))
        if result.get("warning"):
            print(result["warning"])
        return 0
    if action == "outcome":
        try:
            result = record_outcome(
                args.report_id, args.outcome, state_path=path,
                original_triaged=getattr(args, "original_triaged",
                                         False))
        except KeyError as exc:
            print("hackerone: %s" % exc)
            return 1
        print("Outcome %s -> %s: %s (%d of %d remaining)"
              % (result["report_id"], result["outcome"],
                 result["effect"], result["remaining"], TRIAL_ALLOWANCE))
        return 0
    if action == "allowance":
        info = allowance(state_path=path)
        print("Trial reports hoshilily: %d of %d remaining (%d spent)"
              % (info["remaining"], info["allowance_max"], info["spent"]))
        if info["paused"]:
            print("PAUSE ACTIVE until %s — do not submit."
                  % info["pause_until"])
        for report in info["open_reports"]:
            print("  open: %s / %s (spend %s)"
                  % (report.get("program"), report.get("report_id"),
                     report.get("spent_at")))
        if info.get("note"):
            print("Note: %s" % info["note"])
        return 0
    print("hackerone: unknown sub-command "
          "(scope/spend/outcome/allowance).")
    return 2


if __name__ == "__main__":
    # Demo tracker in a temp file (not real state).
    import tempfile
    _tmp = os.path.join(tempfile.gettempdir(),
                        "h1-trials-demo.json")
    if os.path.exists(_tmp):
        os.remove(_tmp)
    print("initial allowance:", allowance(_tmp))
    print("spend:", record_spend("automattic", "demo-1",
                                  state_path=_tmp))
    print("outcome Triaged:",
          record_outcome("demo-1", "Triaged", state_path=_tmp))
    print("final allowance:", allowance(_tmp))
    os.remove(_tmp)
