"""CVSS 3.1 base score calculator — implementation per the FIRST specification.

Rumus resmi (FIRST CVSS v3.1 Specification, https://www.first.org/cvss/v3.1/specification-document):

    ISS = 1 - [(1 - C) * (1 - I) * (1 - A)]

    Scope Unchanged:  Impact = 6.42 * ISS
    Scope Changed:    Impact = 7.52 * (ISS - 0.029) - 3.25 * (ISS * 0.9731 - 0.02) ** 13

    Exploitability = 8.22 * AV * AC * PR * UI

    Scope Unchanged:  score = Roundup(min(Impact + Exploitability, 10))
    Scope Changed:    score = Roundup(min(1.08 * (Impact + Exploitability), 10))
    When Impact <= 0, score = 0.0.

CORRECTION NOTE: the initial task draft wrote the Scope Unchanged Impact as
``7.52 * (ISS - 0.029) - 3.25 * (ISS - 0.029) ** 15`` — that formula is WRONG
for CVSS 3.1: for the reference vector AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H it
yields 10.0, while the official score is 9.8. This module uses the official
FIRST formulas above, and the self-test below proves all five reference
vectors match.

Roundup = the smallest 1-decimal number >= the input value (e.g. 4.02 -> 4.1,
4.00 -> 4.0). All math uses Decimal so there is no float error
(binary numbers cannot represent 0.1 etc. exactly, and a tiny error near
a .x boundary could shift the rounding result).
"""

from decimal import Decimal, ROUND_CEILING

__all__ = ["score", "severity", "explain", "parse_vector", "roundup"]

# Weight of each metric per the FIRST specification (exact Decimal values).
_AV = {"N": Decimal("0.85"), "A": Decimal("0.62"),
       "L": Decimal("0.55"), "P": Decimal("0.2")}
_AC = {"L": Decimal("0.77"), "H": Decimal("0.44")}
# PR weight depends on Scope.
_PR_UNCHANGED = {"N": Decimal("0.85"), "L": Decimal("0.62"),
                 "H": Decimal("0.27")}
_PR_CHANGED = {"N": Decimal("0.85"), "L": Decimal("0.68"),
               "H": Decimal("0.5")}
_UI = {"N": Decimal("0.85"), "R": Decimal("0.62")}
_CIA = {"N": Decimal("0"), "L": Decimal("0.22"), "H": Decimal("0.56")}

# Labels for explanations (explain()).
_LABELS = {
    "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"},
    "PR": {"N": "None", "L": "Low", "H": "High"},
    "UI": {"N": "None", "R": "Required"},
    "S": {"U": "Unchanged", "C": "Changed"},
    "C": {"N": "None", "L": "Low", "H": "High"},
    "I": {"N": "None", "L": "Low", "H": "High"},
    "A": {"N": "None", "L": "Low", "H": "High"},
}

_METRIC_NAMES = {
    "AV": "Attack Vector", "AC": "Attack Complexity",
    "PR": "Privileges Required", "UI": "User Interaction",
    "S": "Scope", "C": "Confidentiality",
    "I": "Integrity", "A": "Availability",
}

_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_TABLES = {"AV": _AV, "AC": _AC, "UI": _UI, "C": _CIA, "I": _CIA, "A": _CIA}


def roundup(value):
    """CVSS specification Roundup: smallest 1-decimal number >= value.

    Accepts a Decimal (or something convertible to Decimal) and
    returns a Decimal. ROUND_CEILING at 1 decimal is exactly the spec
    definition because our math is exact (Decimal).
    """
    dec = value if isinstance(value, Decimal) else Decimal(str(value))
    return dec.quantize(Decimal("0.1"), rounding=ROUND_CEILING)


def parse_vector(vector):
    """Parse a CVSS 3.1 vector into a metrics dict, e.g. {"AV": "N", ...}.

    Accepts vectors with the ``CVSS:3.1/`` prefix or without one
    (also accepts the ``CVSS:3.0/`` prefix). Raises ValueError when a
    metric is missing or its value is unknown.
    """
    if not isinstance(vector, str) or not vector.strip():
        raise ValueError("empty CVSS vector")
    text = vector.strip()
    # Drop the CVSS:x.y/ prefix when present (case-insensitive).
    if text.upper().startswith("CVSS:"):
        parts = text.split("/", 1)
        if len(parts) == 2:
            text = parts[1]
        else:
            raise ValueError("invalid CVSS vector: %r" % vector)
    metrics = {}
    for item in text.split("/"):
        if ":" not in item:
            raise ValueError("invalid vector part: %r" % item)
        key, val = item.split(":", 1)
        key, val = key.strip().upper(), val.strip().upper()
        if key not in _REQUIRED:
            raise ValueError("unknown CVSS metric: %r" % key)
        if key in metrics:
            raise ValueError("duplicate CVSS metric: %r" % key)
        metrics[key] = val
    missing = [k for k in _REQUIRED if k not in metrics]
    if missing:
        raise ValueError("CVSS vector is missing metrics: %s"
                         % ", ".join(missing))
    # Validate each metric value against the weight tables.
    for key in _REQUIRED:
        if key == "PR":
            allowed = set(_PR_UNCHANGED)  # N/L/H are the same in both Scopes
        elif key == "S":
            allowed = {"U", "C"}
        else:
            allowed = set(_TABLES[key])
        if metrics[key] not in allowed:
            raise ValueError("value %s=%r is invalid (known: %s)"
                             % (key, metrics[key], ", ".join(sorted(allowed))))
    return metrics


def _components(metrics):
    """Compute ISS, Impact, and Exploitability (all Decimal).

    Returns (iss, impact, exploitability).
    """
    scope_changed = metrics["S"] == "C"
    c = _CIA[metrics["C"]]
    i = _CIA[metrics["I"]]
    a = _CIA[metrics["A"]]
    # ISS = 1 - [(1-C) * (1-I) * (1-A)]
    iss = Decimal("1") - ((Decimal("1") - c)
                          * (Decimal("1") - i)
                          * (Decimal("1") - a))
    if scope_changed:
        # Impact = 7.52*(ISS-0.029) - 3.25*(ISS*0.9731-0.02)^13
        impact = (Decimal("7.52") * (iss - Decimal("0.029"))
                  - Decimal("3.25")
                  * (iss * Decimal("0.9731") - Decimal("0.02")) ** 13)
        pr_table = _PR_CHANGED
    else:
        # Impact = 6.42 * ISS (official FIRST formula for Scope Unchanged)
        impact = Decimal("6.42") * iss
        pr_table = _PR_UNCHANGED
    # Exploitability = 8.22 * AV * AC * PR * UI
    exploitability = (Decimal("8.22") * _AV[metrics["AV"]]
                      * _AC[metrics["AC"]] * pr_table[metrics["PR"]]
                      * _UI[metrics["UI"]])
    return iss, impact, exploitability


def score(vector):
    """Compute the CVSS 3.1 base score (float, 1 decimal) from a vector.

    Example: score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") -> 9.8
    """
    metrics = parse_vector(vector)
    iss, impact, exploitability = _components(metrics)
    if impact <= 0:
        return 0.0
    if metrics["S"] == "C":
        raw = min(Decimal("1.08") * (impact + exploitability),
                  Decimal("10"))
    else:
        raw = min(impact + exploitability, Decimal("10"))
    return float(roundup(raw))


def severity(score_value):
    """Severity level from a numeric score (None/Low/Medium/High/Critical)."""
    s = float(score_value)
    if s == 0.0:
        return "None"
    if s <= 3.9:
        return "Low"
    if s <= 6.9:
        return "Medium"
    if s <= 8.9:
        return "High"
    return "Critical"


def explain(vector):
    """Explain the score: break down each metric + components + final score.

    Returns a dict that can be JSON-serialized directly (for verdict.json
    or reports): normalized vector, each metric (value, label,
    weight), ISS, Impact, Exploitability, score, and severity.
    """
    metrics = parse_vector(vector)
    iss, impact, exploitability = _components(metrics)
    value = score(vector)
    scope_changed = metrics["S"] == "C"
    pr_table = _PR_CHANGED if scope_changed else _PR_UNCHANGED
    breakdown = {}
    for key in _REQUIRED:
        if key == "PR":
            weight = float(pr_table[metrics[key]])
        elif key == "S":
            weight = None  # Scope has no numeric weight
        else:
            weight = float(_TABLES[key][metrics[key]])
        breakdown[key] = {
            "name": _METRIC_NAMES[key],
            "value": metrics[key],
            "label": _LABELS[key][metrics[key]],
            "weight": weight,
        }
    normalized = "CVSS:3.1/" + "/".join(
        "%s:%s" % (k, metrics[k]) for k in _REQUIRED)
    return {
        "vector": normalized,
        "metrics": breakdown,
        "iss": float(iss),
        "impact": float(impact),
        "exploitability": float(exploitability),
        "score": value,
        "severity": severity(value),
    }


if __name__ == "__main__":
    # Self-test: vectors whose scores are known from the official FIRST calculator.
    # All must PASS; if any FAIL, the formula is wrong — fix it first.
    _TESTS = [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 4.3),
        ("AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N", 3.1),
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ]
    _failed = 0
    for _vec, _expected in _TESTS:
        _got = score(_vec)
        _ok = _got == _expected
        if not _ok:
            _failed += 1
        print("%s  %-48s -> %.1f (expected %.1f) [%s]"
              % ("PASS" if _ok else "FAIL", _vec, _got, _expected,
                 severity(_got)))
    # One example explanation, so the explain() output is visible.
    print()
    print("Example explain():")
    import json as _json
    print(_json.dumps(explain(_TESTS[0][0]), indent=2))
    if _failed:
        print("\n%d of %d CVSS self-tests FAILED — fix the formula."
              % (_failed, len(_TESTS)))
        raise SystemExit(1)
    print("\nAll %d CVSS self-tests passed." % len(_TESTS))
