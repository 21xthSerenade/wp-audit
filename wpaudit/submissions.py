"""wp-audit — Patchstack submission tracker (wpaudit/submissions.py).

The tracker ships CLEAN / EMPTY: the tool bundles NO submission records.
All records live only in the user's own local state file
(``~/.config/wp-audit/submissions.json`` by default, next to the tool
config file) — never in the repo, never committed, never pushed. The
user adds and edits records manually on their own machine; a fresh
install of the tool shows an empty tracker.

Record fields:
- id (int, auto-incremented), slug, version, vuln_class, cvss
- status: draft | submitted | triaged | accepted | rejected | duplicate
- report_id: the Patchstack report ID (optional, set once submitted)
- submitted_date / updated_date: ISO dates (YYYY-MM-DD)
- notes: free text (optional)

Rejection-rate hint (Patchstack cooldown rule): a rejection rate of
50% or more once at least 10 reports have a final decision
(accepted + rejected; duplicates are excluded) means a one-month
cooldown. The rate is computed honestly from the user's own records
only — with fewer than 10 decided reports the summary says so
instead of guessing.

Stdlib only, Python 3.8+ compatible. No network, no lab.
"""

import argparse
import datetime
import json
import os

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


__all__ = ["default_state_path", "STATUSES", "load_records",
           "save_records", "add_record", "list_records",
           "update_record", "rejection_rate", "summary",
           "build_submissions_parser", "cmd_submissions"]

# The user's local state file (outside the repo, next to config.yaml).
DEFAULT_STATE_PATH = os.path.expanduser(
    "~/.config/wp-audit/submissions.json")

# Env var override (mainly so tests can point at a temp file).
STATE_FILE_ENV = "WP_AUDIT_SUBMISSIONS_FILE"

STATUSES = ("draft", "submitted", "triaged", "accepted", "rejected",
            "duplicate")

# Minimum decided reports (accepted + rejected) before the Patchstack
# cooldown rule can apply; duplicates never count toward it.
COOLDOWN_MIN_DECIDED = 10
COOLDOWN_RATE = 0.5


def default_state_path():
    """State file path: env override, else ~/.config/wp-audit/submissions.json."""
    return os.environ.get(STATE_FILE_ENV) or DEFAULT_STATE_PATH


def _today():
    return datetime.date.today().isoformat()


def _validate_record(record):
    """Check one record dict; raise ValueError with a clear message."""
    slug = str(record.get("slug") or "").strip()
    if not slug:
        raise ValueError(_t("submission_needs_a_plugin_slug_slug", "submission needs a plugin slug (--slug)."))
    if record.get("version") is not None:
        str(record["version"])
    status = record.get("status") or "draft"
    if status not in STATUSES:
        raise ValueError(_t("unknown_status_expected_one_of", "unknown status %r (expected one of: %s).")
                         % (status, ", ".join(STATUSES)))
    cvss = record.get("cvss")
    if cvss is not None:
        try:
            cvss = float(cvss)
        except (TypeError, ValueError):
            raise ValueError(_t("cvss_must_be_a_number_0_0_10_0_not", "cvss must be a number 0.0-10.0, not %r.")
                             % (cvss,))
        if not 0.0 <= cvss <= 10.0:
            raise ValueError(_t("cvss_must_be_between_0_0_and_10_0_not", "cvss must be between 0.0 and 10.0, "
                             "not %s.") % cvss)
    return record


def load_records(path=None):
    """Load records from the state file; missing/corrupt file -> [].

    A missing file is the normal fresh-install state (empty tracker).
    A corrupt file is treated as empty too, but the caller is told
    via the returned ``(records, warning)`` pair so the loss is visible.
    Use ``load_records`` (records only) for the simple case.
    """
    path = path or default_state_path()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return [], None
    except (OSError, ValueError) as exc:
        return [], ("cannot read %s (%s); treating tracker as empty."
                    % (path, exc))
    if not isinstance(data, dict) or not isinstance(
            data.get("submissions"), list):
        return [], ("state file %s has an unexpected format; "
                    "treating tracker as empty." % path)
    records = []
    for item in data["submissions"]:
        if isinstance(item, dict) and item.get("slug"):
            records.append(item)
    return records, None


def save_records(records, path=None):
    """Write records to the state file (mode 0600, like the config file).

    Creates the parent directory when needed. Never writes inside
    the repo: the default path is the user's config directory.
    """
    path = path or default_state_path()
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    payload = {"version": 1, "submissions": list(records)}
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # chmod failed (FS does not support it) -> file is still written
    return path


def add_record(records, slug, version=None, vuln_class=None, cvss=None,
               status="draft", report_id=None, submitted_date=None,
               notes=None):
    """Append one record to ``records`` (in memory) and return it.

    The id is max(existing ids) + 1 (starting at 1). ``submitted_date``
    defaults to today. Raises ValueError on bad input.
    """
    if slug is None or not str(slug).strip():
        raise ValueError(_t("submission_needs_a_plugin_slug_slug", "submission needs a plugin slug (--slug)."))
    record = {
        "id": (max([int(r.get("id", 0)) for r in records
                    if isinstance(r.get("id"), int)] or [0]) + 1),
        "slug": str(slug).strip(),
        "version": (str(version).strip() if version else None),
        "vuln_class": (str(vuln_class).strip() if vuln_class else None),
        "cvss": (float(cvss) if cvss is not None else None),
        "status": status or "draft",
        "report_id": (str(report_id).strip() if report_id else None),
        "submitted_date": submitted_date or _today(),
        "updated_date": _today(),
        "notes": (str(notes) if notes else None),
    }
    _validate_record(record)
    records.append(record)
    return record


def list_records(records, status=None, slug=None):
    """Records filtered by status and/or slug (both optional).

    Returns a new list, in id order.
    """
    out = []
    for record in sorted(records, key=lambda r: int(r.get("id", 0))):
        if status and record.get("status") != status:
            continue
        if slug and record.get("slug") != slug:
            continue
        out.append(record)
    return out


def update_record(records, record_id, status=None, report_id=None,
                  cvss=None, notes=None):
    """Update one record by id (in memory) and return it.

    Only the fields given are changed; ``updated_date`` is always
    refreshed. Raises KeyError when the id does not exist and
    ValueError on a bad status/cvss.
    """
    target = None
    for record in records:
        if int(record.get("id", -1)) == int(record_id):
            target = record
            break
    if target is None:
        raise KeyError("submission #%s not found." % record_id)
    if status is not None:
        if status not in STATUSES:
            raise ValueError(_t("unknown_status_expected_one_of", "unknown status %r (expected one of: %s).")
                             % (status, ", ".join(STATUSES)))
        target["status"] = status
    if report_id is not None:
        target["report_id"] = str(report_id).strip() or None
    if cvss is not None:
        try:
            value = float(cvss)
        except (TypeError, ValueError):
            raise ValueError(_t("cvss_must_be_a_number_0_0_10_0_not", "cvss must be a number 0.0-10.0, not %r.")
                             % (cvss,))
        if not 0.0 <= value <= 10.0:
            raise ValueError(_t("cvss_must_be_between_0_0_and_10_0_not", "cvss must be between 0.0 and 10.0, "
                             "not %s.") % value)
        target["cvss"] = value
    if notes is not None:
        target["notes"] = str(notes) or None
    target["updated_date"] = _today()
    return target


def rejection_rate(records):
    """Patchstack cooldown math from the user's own records.

    Returns a dict: decided (accepted + rejected), accepted, rejected,
    duplicates (excluded from the rate), rate (None when fewer than
    COOLDOWN_MIN_DECIDED decided reports), cooldown (bool: rate >= 50%
    with at least COOLDOWN_MIN_DECIDED decided reports).
    """
    accepted = sum(1 for r in records if r.get("status") == "accepted")
    rejected = sum(1 for r in records if r.get("status") == "rejected")
    duplicates = sum(1 for r in records if r.get("status") == "duplicate")
    decided = accepted + rejected
    rate = None
    if decided >= COOLDOWN_MIN_DECIDED:
        rate = rejected / decided
    return {
        "decided": decided,
        "accepted": accepted,
        "rejected": rejected,
        "duplicates": duplicates,
        "rate": rate,
        "cooldown": bool(rate is not None and rate >= COOLDOWN_RATE),
    }


def summary(records):
    """Summary dict: total, counts by status, rejection-rate math."""
    counts = {status: 0 for status in STATUSES}
    for record in records:
        status = record.get("status")
        if status in counts:
            counts[status] += 1
    result = {"total": len(records), "by_status": counts}
    result.update(rejection_rate(records))
    return result


def _format_record(record):
    """One record as a single readable line."""
    parts = ["#%d" % int(record.get("id", 0)),
             "[%s]" % (record.get("status") or "draft"),
             str(record.get("slug") or "?")]
    if record.get("version"):
        parts.append(str(record["version"]))
    if record.get("vuln_class"):
        parts.append("(%s)" % record["vuln_class"])
    if record.get("cvss") is not None:
        parts.append("CVSS %s" % record["cvss"])
    if record.get("report_id"):
        parts.append("report %s" % record["report_id"])
    if record.get("submitted_date"):
        parts.append(record["submitted_date"])
    return " ".join(parts)


def build_submissions_parser():
    """Argument parser for `wp-audit submissions <add|list|update|summary>`."""
    parser = argparse.ArgumentParser(
        prog="wp-audit submissions",
        description="Patchstack submission tracker. Ships empty: records "
                    "live only in the user's local state file "
                    "(~/.config/wp-audit/submissions.json).")
    parser.add_argument("action", choices=["add", "list", "update",
                                           "summary"],
                        help=_t("add_a_record_list_records_update_one_rec", "add a record, list records, update one "
                             "record, or show a summary"))
    parser.add_argument("record_id", nargs="?", default=None,
                        help=_t("record_id_for_update", "record id for `update`"))
    parser.add_argument("--slug", default=None,
                        help=_t("plugin_theme_slug_add_or_filter_for_list", "plugin/theme slug (add, or filter for list)"))
    parser.add_argument("--plugin-version", dest="plugin_version",
                        default=None,
                        help=_t("audited_version_add_named_plugin_version", "audited version (add; named --plugin-version "
                             "because --version prints the tool version)"))
    parser.add_argument("--class", dest="vuln_class", default=None,
                        help=_t("vulnerability_class_e_g_bac_xss_sqli_add", "vulnerability class, e.g. BAC, XSS, SQLi (add)"))
    parser.add_argument("--cvss", default=None, type=float,
                        help=_t("cvss_score_0_0_10_0_add_update", "CVSS score 0.0-10.0 (add/update)"))
    parser.add_argument("--status", default=None,
                        choices=list(STATUSES),
                        help=_t("status_add_update_or_filter_for_list", "status (add/update, or filter for list)"))
    parser.add_argument("--report-id", default=None,
                        help=_t("patchstack_report_id_add_update", "Patchstack report ID (add/update)"))
    parser.add_argument("--date", default=None,
                        help=_t("submission_date_yyyy_mm_dd_add_default_t", "submission date YYYY-MM-DD (add; "
                             "default: today)"))
    parser.add_argument("--notes", default=None,
                        help=_t("free_text_notes_add_update", "free-text notes (add/update)"))
    parser.add_argument("--file", default=None,
                        help=_t("state_file_path_default_config_wp_audit", "state file path (default: "
                             "~/.config/wp-audit/submissions.json)"))
    return parser


def cmd_submissions(args):
    """CLI handler for `wp-audit submissions` (return exit code).

    Reads/writes only the user's local state file. `list` and
    `summary` never create the file; `add` creates it (mode 0600)
    when the first record is added.
    """
    path = getattr(args, "file", None) or default_state_path()
    action = args.action
    records, warning = load_records(path)
    if warning:
        print("submissions: %s" % warning)

    if action == "add":
        try:
            record = add_record(
                records,
                slug=args.slug,
                version=(getattr(args, "plugin_version", None)
                         or getattr(args, "version", None)),
                vuln_class=getattr(args, "vuln_class", None),
                cvss=getattr(args, "cvss", None),
                status=getattr(args, "status", None) or "draft",
                report_id=getattr(args, "report_id", None),
                submitted_date=getattr(args, "date", None),
                notes=getattr(args, "notes", None))
        except ValueError as exc:
            print("submissions: %s" % exc)
            return 2
        save_records(records, path)
        print(_t("added_submission_to", "Added submission #%d to %s") % (record["id"], path))
        print(_format_record(record))
        return 0

    if action == "list":
        found = list_records(records,
                             status=getattr(args, "status", None),
                             slug=getattr(args, "slug", None))
        if not found:
            if not records:
                print(_t("no_submissions_recorded_yet_the_tracker", "No submissions recorded yet. The tracker ships "
                      "empty — add your own records with "
                      "`wp-audit submissions add --slug <slug> ...`. "
                      "Records live only in %s.") % path)
            else:
                print(_t("no_submissions_match_the_filter", "No submissions match the filter."))
            return 0
        print(_t("submissions_record", "Submissions: %s (%d record%s)")
              % (path, len(found), "s" if len(found) != 1 else ""))
        for record in found:
            print(_format_record(record))
        return 0

    if action == "update":
        if args.record_id is None:
            print(_t("submissions_update_needs_a_record_id_wp", "submissions: update needs a record id: "
                  "`wp-audit submissions update <id> --status <status>`."))
            return 2
        try:
            record = update_record(
                records, args.record_id,
                status=getattr(args, "status", None),
                report_id=getattr(args, "report_id", None),
                cvss=getattr(args, "cvss", None),
                notes=getattr(args, "notes", None))
        except (KeyError, ValueError) as exc:
            print("submissions: %s" % exc)
            return 1 if isinstance(exc, KeyError) else 2
        save_records(records, path)
        print(_t("updated_submission", "Updated submission #%d") % record["id"])
        print(_format_record(record))
        return 0

    # action == "summary"
    data = summary(records)
    print(_t("submissions_summary_record", "Submissions summary: %s (%d record%s)")
          % (path, data["total"], "s" if data["total"] != 1 else ""))
    for status in STATUSES:
        print("  %-10s %d" % (status, data["by_status"][status]))
    print(_t("decided_accepted_rejected_duplicates_exc", "Decided (accepted + rejected): %d "
          "(duplicates excluded: %d)")
          % (data["decided"], data["duplicates"]))
    if data["rate"] is None:
        print(_t("rejection_rate_not_enough_decided_report", "Rejection rate: not enough decided reports yet "
              "(%d of %d needed for the cooldown rule).")
              % (data["decided"], COOLDOWN_MIN_DECIDED))
    else:
        print(_t("rejection_rate_rejected_of_decided", "Rejection rate: %.1f%% (%d rejected of %d decided)")
              % (data["rate"] * 100, data["rejected"], data["decided"]))
        if data["cooldown"]:
            print(_t("warning_rejection_rate_is_50_r_more_with", "WARNING: rejection rate is 50% or more with %d decided "
                  "reports — Patchstack applies a one-month cooldown.")
                  % data["decided"])
        else:
            print(_t("no_cooldown_rejection_rate_is_below_50", "No cooldown: rejection rate is below 50%."))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(cmd_submissions(build_submissions_parser().parse_args()))
