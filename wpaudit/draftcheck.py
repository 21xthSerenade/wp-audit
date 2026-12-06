"""Validate a Patchstack-ready draft before submission.

A draft is only submittable when every field Patchstack asks for is
present AND has substance — an empty section, a "[FILL IN ...]"
placeholder, or a "not yet assessed" line is not a field, it is a gap.
This module checks presence and minimum substance; it never invents
missing content and never submits anything.

Public API:
- ``validate_draft(draft)`` — dict of fields -> result dict.
- ``parse_draft_text(text)`` — Markdown draft -> dict of fields.
- ``validate_draft_text(text)`` — Markdown draft -> result dict.
- ``validate_finding_dir(path)`` — finding folder -> result dict.
- ``cmd_draft_check(args)`` — CLI entry, exit 0 valid / 1 invalid / 2 error.
- ``build_draft_check_parser()`` — argparse parser for the subcommand.

Required fields (Patchstack submission): title, description, PoC,
impact, CVSS, affected versions, fixed version. A fixed version may
honestly read "not fixed in <version>" — an unpatched plugin has no
fixed version yet, but the statement must be there.
"""

import argparse
import os
import re

try:
    from . import i18n as _i18n
except ImportError:
    _i18n = None


def _t(key, default):
    """Localised user-facing string; English `default` when i18n is absent."""
    if _i18n is not None:
        try:
            if key in _i18n.STRINGS:
                return _i18n.t(key)
        except Exception:
            pass
    return default


__all__ = ["REQUIRED_FIELDS", "validate_draft", "parse_draft_text",
           "validate_draft_text", "validate_finding_dir",
           "cmd_draft_check", "build_draft_check_parser"]

REQUIRED_FIELDS = ("title", "description", "poc", "impact", "cvss",
                   "affected_versions", "fixed_version")

# Markers that mean "this was never filled in" — any field containing
# one of these is incomplete, however long the text around it is.
_PLACEHOLDERS = ("[fill in", "[paste", "to be described",
                 "not yet assessed", "not assessed yet",
                 "todo", "tbd", "lorem ipsum", "xxx", "[insert")

# Minimum substantive length per field (characters, after stripping).
_MIN_LEN = {"title": 8, "description": 40, "poc": 40, "impact": 20,
            "affected_versions": 3, "fixed_version": 4}

_VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)?(?:\.[a-z0-9]+)?",
                         re.IGNORECASE)
_CVSS_VECTOR_RE = re.compile(r"CVSS:3\.[01]/[A-Z0-9:/.]+", re.IGNORECASE)
_CVSS_SCORE_RE = re.compile(r"(\d+(?:\.\d+)?)")
_FIXED_RE = re.compile(r"fixed\s+(version|in)|not fixed|no fixed version",
                       re.IGNORECASE)


def _text(value):
    """Normalise a field value to stripped text ("" when missing)."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        value = " ".join(str(v) for v in value)
    return str(value).strip()


def _has_placeholder(text):
    lowered = text.lower()
    return any(marker in lowered for marker in _PLACEHOLDERS)


def _check_text_field(field, text, min_len):
    """Return an issue reason string, or None when the field is fine."""
    if not text:
        return "missing (empty)"
    if _has_placeholder(text):
        return "incomplete (still contains a placeholder)"
    if len(text) < min_len:
        return ("too short (%d characters, need at least %d)"
                % (len(text), min_len))
    return None


def _check_title(text):
    if not text:
        return "missing (empty)"
    if _has_placeholder(text):
        return "incomplete (still contains a placeholder)"
    if text.lower() in ("vulnerability", "untitled", "finding"):
        return "incomplete (generic title, no vulnerability named)"
    if len(text) < _MIN_LEN["title"]:
        return ("too short (%d characters, need at least %d)"
                % (len(text), _MIN_LEN["title"]))
    return None


def _check_cvss(value):
    """CVSS must parse as a number in 0.0-10.0, or a CVSS vector.

    Accepts a number, a numeric string ("7.5", "7.5 (High)"), or a
    "CVSS:3.1/..." vector string (the score is derivable from it).
    """
    if value is None:
        return "missing (empty)"
    if isinstance(value, bool):
        return "invalid (not a CVSS score)"
    if isinstance(value, (int, float)):
        if 0.0 <= float(value) <= 10.0:
            return None
        return "invalid (score %.1f outside 0.0-10.0)" % float(value)
    text = _text(value)
    if not text:
        return "missing (empty)"
    if _has_placeholder(text):
        return "incomplete (still contains a placeholder)"
    if _CVSS_VECTOR_RE.search(text):
        return None
    match = _CVSS_SCORE_RE.search(text)
    if match:
        try:
            score = float(match.group(1))
        except ValueError:
            return "invalid (CVSS does not parse as a number)"
        if 0.0 <= score <= 10.0:
            return None
        return "invalid (score %.1f outside 0.0-10.0)" % score
    return "invalid (no CVSS score or vector found)"


def _check_affected_versions(text):
    if not text:
        return "missing (empty)"
    if _has_placeholder(text):
        return "incomplete (still contains a placeholder)"
    if text.strip() in ("?", "-", "unknown", "n/a"):
        return "incomplete (no version given)"
    if not _VERSION_RE.search(text):
        return "invalid (no version number found, e.g. '<= 1.2.3')"
    return None


def _check_fixed_version(text):
    if not text:
        return ("missing (no fixed-version statement — write "
                "'not fixed in <version>' when the plugin is unpatched)")
    if _has_placeholder(text):
        return "incomplete (still contains a placeholder)"
    if len(text) < _MIN_LEN["fixed_version"]:
        return "too short (no usable fixed-version statement)"
    return None


def validate_draft(draft):
    """Validate a draft given as a dict of fields.

    ``draft`` keys: title, description, poc, impact, cvss,
    affected_versions, fixed_version. Returns a dict::

        {"valid": bool,
         "missing": [field names that are missing/incomplete],
         "issues": [{"field": ..., "reason": ...}, ...]}

    ``missing`` names exactly the fields that fail, so a caller can
    report them by name.
    """
    draft = draft or {}
    issues = []
    title_reason = _check_title(_text(draft.get("title")))
    if title_reason:
        issues.append({"field": "title", "reason": title_reason})
    for field in ("description", "poc", "impact"):
        reason = _check_text_field(field, _text(draft.get(field)),
                                   _MIN_LEN[field])
        if reason:
            issues.append({"field": field, "reason": reason})
    cvss_reason = _check_cvss(draft.get("cvss"))
    if cvss_reason:
        issues.append({"field": "cvss", "reason": cvss_reason})
    affected_reason = _check_affected_versions(
        _text(draft.get("affected_versions")))
    if affected_reason:
        issues.append({"field": "affected_versions",
                       "reason": affected_reason})
    fixed_reason = _check_fixed_version(_text(draft.get("fixed_version")))
    if fixed_reason:
        issues.append({"field": "fixed_version", "reason": fixed_reason})
    return {"valid": not issues,
            "missing": [issue["field"] for issue in issues],
            "issues": issues}


def _split_sections(text):
    """Split a Markdown draft into {section title: body} (lowercased)."""
    sections = {}
    current = None
    buf = []
    for line in text.splitlines():
        match = re.match(r"^##\s+(.+?)\s*$", line)
        if match:
            if current is not None:
                sections[current] = "\n".join(buf).strip()
            current = match.group(1).strip().lower()
            buf = []
        elif current is not None:
            buf.append(line)
    if current is not None:
        sections[current] = "\n".join(buf).strip()
    return sections


def parse_draft_text(text):
    """Parse a Markdown Patchstack draft into a field dict.

    Understands the draft layout written by ``verdict.py`` /
    ``report.py``: "# [name version] Title" plus sections Summary,
    Affected, Steps to reproduce, Proof of concept, Impact,
    Remediation. Fields that cannot be found are None.
    """
    text = text or ""
    fields = {name: None for name in REQUIRED_FIELDS}
    # Title: first "# ..." line, minus an optional "[name version]" prefix.
    for line in text.splitlines():
        match = re.match(r"^#\s+(.+?)\s*$", line)
        if match:
            title = match.group(1).strip()
            title = re.sub(r"^\[[^\]]+\]\s*", "", title)
            fields["title"] = title or None
            break
    sections = _split_sections(text)
    summary = sections.get("summary")
    if summary:
        fields["description"] = summary
    steps = sections.get("steps to reproduce") or ""
    evidence = sections.get("proof of concept") or ""
    poc = "\n".join(part for part in (steps, evidence) if part).strip()
    if poc:
        fields["poc"] = poc
    impact = sections.get("impact")
    if impact:
        fields["impact"] = impact
    affected = sections.get("affected") or ""
    if affected:
        # Affected section: "- Version: 1.2.3" style lines.
        version_lines = [line for line in affected.splitlines()
                         if "version" in line.lower()
                         and _VERSION_RE.search(line)]
        fields["affected_versions"] = (
            "; ".join(line.strip("- \t") for line in version_lines)
            or affected)
        # CVSS line: "- CVSS v3.1: 7.5 High (`CVSS:3.1/...`)" or
        # "- CVSS v3.1: not yet assessed".
        cvss_match = re.search(
            r"CVSS\s+v3\.1:\s*([0-9]+(?:\.[0-9]+)?)", affected)
        vector_match = _CVSS_VECTOR_RE.search(affected)
        if cvss_match:
            fields["cvss"] = cvss_match.group(1)
        elif vector_match:
            fields["cvss"] = vector_match.group(0)
    if fields["cvss"] is None:
        # Fallback: a CVSS score/vector anywhere in the draft
        # (e.g. the Impact section's "CVSS v3.1 vector: `...` (score 7.5)").
        vector_match = _CVSS_VECTOR_RE.search(text)
        score_match = re.search(r"score\s+([0-9]+(?:\.[0-9]+)?)", text,
                                re.IGNORECASE)
        if vector_match:
            fields["cvss"] = vector_match.group(0)
        elif score_match:
            fields["cvss"] = score_match.group(1)
    # Fixed version: no dedicated section in the current draft layout,
    # so accept any explicit fixed-version statement in the text.
    for line in text.splitlines():
        if _FIXED_RE.search(line):
            fields["fixed_version"] = line.strip("- \t")
            break
    return fields


def validate_draft_text(text):
    """Validate a Markdown draft; same result shape as validate_draft."""
    return validate_draft(parse_draft_text(text))


def validate_finding_dir(path):
    """Validate the patchstack-draft.md inside a finding folder.

    Returns the usual result dict, plus ``"path"`` (the draft file
    found) and, on error, ``"error"`` instead of a field list.
    """
    if not path:
        return {"valid": False, "missing": list(REQUIRED_FIELDS),
                "issues": [], "error": "no finding directory given"}
    if os.path.isfile(path):
        draft_path = path
    else:
        draft_path = os.path.join(path, "patchstack-draft.md")
        if not os.path.isfile(draft_path):
            return {"valid": False, "missing": list(REQUIRED_FIELDS),
                    "issues": [],
                    "error": "no patchstack-draft.md found in %s" % path}
    try:
        with open(draft_path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        return {"valid": False, "missing": list(REQUIRED_FIELDS),
                "issues": [], "error": "cannot read %s: %s"
                % (draft_path, exc)}
    result = validate_draft_text(text)
    result["path"] = draft_path
    return result


def build_draft_check_parser():
    """Argument parser for `wp-audit draft-check <finding-dir>`."""
    parser = argparse.ArgumentParser(
        prog="wp-audit draft-check",
        description="Validate a Patchstack-ready draft "
                    "(patchstack-draft.md) before submission: every "
                    "required field must be present and substantive. "
                    "Exit 1 when the draft is incomplete.")
    parser.add_argument("finding_dir",
                        help=_t("finding_folder_holding_patchstack_draft", "finding folder holding patchstack-draft.md "
                             "(or the draft file itself)"))
    return parser


def cmd_draft_check(args):
    """CLI entry for `wp-audit draft-check <finding-dir>`.

    Prints the missing fields by name. Returns 0 when the draft is
    valid, 1 when it is incomplete, 2 on usage/file errors.
    """
    finding_dir = getattr(args, "finding_dir", None)
    result = validate_finding_dir(finding_dir)
    if result.get("error"):
        print(_t("draft_check", "draft-check: %s") % result["error"])
        return 2
    print(_t("draft", "Draft: %s") % result.get("path", finding_dir))
    if result["valid"]:
        print(_t("draft_ok_all_required_fields_present_and", "Draft OK: all %d required fields present and substantive.")
              % len(REQUIRED_FIELDS))
        return 0
    print(_t("draft_incomplete_of_required_fields_miss", "Draft INCOMPLETE — %d of %d required fields missing/incomplete:")
          % (len(result["missing"]), len(REQUIRED_FIELDS)))
    for issue in result["issues"]:
        print("  - %s: %s" % (issue["field"], issue["reason"]))
    print(_t("do_not_submit_until_every_field_above_is", "Do not submit until every field above is filled in."))
    return 1
