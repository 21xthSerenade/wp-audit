"""todo.py — TODO queue / weak-candidate retest reminders (v1.1, real).

Goal
----
Weak candidates (W1–W5 style: static-only, below the strict gate, or
blocked in the lab) should not be forgotten. When a watched plugin
releases a new version — or when a retest date arrives — the user gets a
reminder to re-test the candidate against the new version.

Data
----
- Source of candidates: each audit's static.json / verdict.json
  "weak_candidates" list (id, title, cvss_score, reason) plus the
  ledger entries marked "revisit".
- Store: audits/todo.json — a JSON list of
  {"slug", "version_audited", "candidate_id", "title", "cvss",
   "added_on", "retest_on", "status": "open|done|dropped",
   "note": ""}.
- "retest_on" defaults: weak candidate -> +30 days; ledger revisit
  -> the date written in the ledger entry; a watched plugin's new
  release -> the release date itself (from the watchlist check).

Commands
--------
- `wp-audit todo add <slug> <candidate-id> [--retest-on YYYY-MM-DD]`
  — add one candidate manually.
- `wp-audit todo list [--due]` — list open items, soonest retest
  first; --due shows only items whose retest date has arrived.
- `wp-audit todo done <slug> <candidate-id>` — mark re-tested
  (prompts for the outcome: confirmed -> goes to the normal finding
  flow; still weak -> new retest date; dead -> dropped).
- `wp-audit todo drop <slug> <candidate-id>` — drop with a reason.
- `wp-audit todo collect <slug>` — auto-add the weak candidates of
  the latest audit for the slug (verdict decisions with PARK status
  + static findings below the strict gate).

Reminders
---------
- `due_items()` is the hook for the watchlist check
  (wpaudit/watchlist.py) and the digest (wpaudit/digest.py): when a
  watched plugin releases a new version, any open todo item for that
  slug is flagged "new version available — retest now".
- Never auto-submit or auto-disclose from a reminder — the reminder
  only says "retest this"; the user decides what happens next.

Python 3.8+ stdlib only. Comments in simple English.
"""

import argparse
import datetime
import json
import os

__all__ = ["cmd_todo", "build_todo_parser", "load_todo", "save_todo",
           "add_item", "list_items", "due_items", "mark_done",
           "drop_item", "collect_from_audit"]

# Default retest delay for a weak candidate (days).
DEFAULT_RETEST_DAYS = 30

# Statuses an item can carry.
STATUS_OPEN = "open"
STATUS_DONE = "done"
STATUS_DROPPED = "dropped"


def default_store_path():
    """Default store: audits/todo.json under the repo root."""
    return os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "audits", "todo.json")


def load_todo(store_path=None):
    """Load the todo list (missing file -> empty list).

    Raises ValueError when the file exists but is not a JSON list.
    """
    store_path = store_path or default_store_path()
    if not os.path.isfile(store_path):
        return []
    with open(store_path, "r", encoding="utf-8") as handle:
        try:
            data = json.load(handle)
        except json.JSONDecodeError as exc:
            raise ValueError("todo store %s is not valid JSON: %s"
                             % (store_path, exc))
    if not isinstance(data, list):
        raise ValueError("todo store %s must contain a JSON list, not %s"
                         % (store_path, type(data).__name__))
    return data


def save_todo(items, store_path=None):
    """Write the todo list atomically (temp file + rename)."""
    store_path = store_path or default_store_path()
    directory = os.path.dirname(os.path.abspath(store_path))
    os.makedirs(directory, exist_ok=True)
    tmp_path = store_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(items, handle, indent=2, ensure_ascii=False)
    os.replace(tmp_path, store_path)
    return store_path


def _today():
    """Today as YYYY-MM-DD (UTC)."""
    return datetime.date.today().isoformat()


def _default_retest_on():
    """Default retest date: today + DEFAULT_RETEST_DAYS."""
    return (datetime.date.today()
            + datetime.timedelta(days=DEFAULT_RETEST_DAYS)).isoformat()


def _find(items, slug, candidate_id):
    """Index of the open item for (slug, candidate_id), or None."""
    for index, item in enumerate(items):
        if item.get("slug") == slug \
                and item.get("candidate_id") == candidate_id \
                and item.get("status") == STATUS_OPEN:
            return index
    return None


def add_item(slug, candidate_id, title="", cvss=None,
             version_audited=None, retest_on=None, note="",
             store_path=None):
    """Add one retest reminder. Returns (item, created_bool).

    Adding an already-open (slug, candidate_id) updates its retest
    date / note instead of duplicating it (created=False).
    """
    items = load_todo(store_path)
    retest_on = retest_on or _default_retest_on()
    existing = _find(items, slug, candidate_id)
    if existing is not None:
        items[existing]["retest_on"] = retest_on
        if title:
            items[existing]["title"] = title
        if note:
            items[existing]["note"] = note
        save_todo(items, store_path)
        return items[existing], False
    item = {
        "slug": slug,
        "version_audited": version_audited,
        "candidate_id": candidate_id,
        "title": title,
        "cvss": cvss,
        "added_on": _today(),
        "retest_on": retest_on,
        "status": STATUS_OPEN,
        "note": note,
    }
    items.append(item)
    save_todo(items, store_path)
    return item, True


def list_items(store_path=None, due_only=False, include_closed=False):
    """Open items, soonest retest first.

    --due: only items whose retest date has arrived (retest_on <=
    today). include_closed=True also returns done/dropped items.
    """
    items = load_todo(store_path)
    today = _today()
    selected = []
    for item in items:
        status = item.get("status")
        if status != STATUS_OPEN and not include_closed:
            continue
        if due_only and status == STATUS_OPEN \
                and (item.get("retest_on") or "") > today:
            continue
        selected.append(item)
    selected.sort(key=lambda i: (i.get("retest_on") or "9999-12-31",
                                 i.get("slug") or "",
                                 i.get("candidate_id") or ""))
    return selected


def due_items(store_path=None, today=None):
    """Open items whose retest date has arrived (hook for watchlist/digest).

    `today` overrides the date (YYYY-MM-DD) for tests. Returns the
    due items, soonest retest first.
    """
    items = load_todo(store_path)
    today = today or _today()
    due = [item for item in items
           if item.get("status") == STATUS_OPEN
           and (item.get("retest_on") or "") <= today]
    due.sort(key=lambda i: (i.get("retest_on") or "",
                            i.get("slug") or "",
                            i.get("candidate_id") or ""))
    return due


def mark_done(slug, candidate_id, outcome="still-weak",
              new_retest_on=None, note="", store_path=None):
    """Mark one item re-tested. Returns the updated item or None.

    outcome: "confirmed" (goes to the normal finding flow — the item
    is closed, the finding itself is handled elsewhere), "still-weak"
    (a new open item is created with a fresh retest date),
    "dead" (dropped). The original item is always closed, never
    deleted, so the history stays readable.
    """
    items = load_todo(store_path)
    index = _find(items, slug, candidate_id)
    if index is None:
        return None
    item = items[index]
    if outcome == "still-weak":
        item["status"] = STATUS_DONE
        item["note"] = (note or "re-tested, still weak — re-queued")
        save_todo(items, store_path)
        # Re-queue with a fresh retest date.
        new_item, _created = add_item(
            slug, candidate_id, title=item.get("title") or "",
            cvss=item.get("cvss"),
            version_audited=item.get("version_audited"),
            retest_on=new_retest_on or _default_retest_on(),
            note="re-queued after retest (still weak)",
            store_path=store_path)
        return new_item
    if outcome == "confirmed":
        item["status"] = STATUS_DONE
        item["note"] = (note or "confirmed on retest — handle as a "
                               "normal finding")
    elif outcome == "dead":
        item["status"] = STATUS_DROPPED
        item["note"] = note or "dead on retest — dropped"
    else:
        item["status"] = STATUS_DONE
        item["note"] = note or ("retested (%s)" % outcome)
    save_todo(items, store_path)
    return item


def drop_item(slug, candidate_id, reason="", store_path=None):
    """Drop one item with a reason. Returns the item or None."""
    items = load_todo(store_path)
    index = _find(items, slug, candidate_id)
    if index is None:
        return None
    items[index]["status"] = STATUS_DROPPED
    items[index]["note"] = reason or "dropped"
    save_todo(items, store_path)
    return items[index]


def _latest_audit_dir(slug, audits_dir="audits"):
    """Newest audits/<slug>-*/ dir (by name), or None."""
    try:
        names = sorted(
            d for d in os.listdir(audits_dir)
            if d.startswith(slug + "-")
            and os.path.isdir(os.path.join(audits_dir, d)))
    except OSError:
        return None
    if not names:
        return None
    return os.path.join(audits_dir, names[-1])


def _load_json_file(path):
    """Load JSON; None when missing or broken (never raises)."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def collect_from_audit(slug, audits_dir="audits", store_path=None):
    """Auto-add the weak candidates of the latest audit for a slug.

    Sources: verdict.json decisions with decision PARK (static-only,
    below the strict gate) + static.json findings whose status is
    not CONFIRMED. Returns (added, skipped, audit_dir): added is the
    list of new items, skipped the candidate ids already open.
    """
    audit_dir = _latest_audit_dir(slug, audits_dir)
    if not audit_dir:
        return [], [], None
    verdict = _load_json_file(os.path.join(audit_dir, "verdict.json")) or {}
    static_data = _load_json_file(
        os.path.join(audit_dir, "static.json")) or {}
    version = static_data.get("version") or static_data.get("slug")
    candidates = {}
    for decision in verdict.get("decisions") or []:
        if not isinstance(decision, dict):
            continue
        if str(decision.get("decision") or "").upper() != "PARK":
            continue
        finding_id = decision.get("finding_id")
        if finding_id:
            candidates[finding_id] = {
                "title": decision.get("plugin") or "",
                "cvss": decision.get("cvss_score"),
                "reason": decision.get("rationale") or "",
            }
    for finding in static_data.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        if str(finding.get("status") or "").upper() == "CONFIRMED":
            continue
        finding_id = finding.get("id")
        if finding_id and finding_id not in candidates:
            candidates[finding_id] = {
                "title": finding.get("title") or "",
                "cvss": None,
                "reason": "static-only candidate (%s)"
                          % (finding.get("kind") or "?"),
            }
    added = []
    skipped = []
    for candidate_id, info in sorted(candidates.items()):
        _item, created = add_item(
            slug, candidate_id, title=info["title"], cvss=info["cvss"],
            version_audited=version,
            note=info["reason"][:200], store_path=store_path)
        if created:
            added.append(candidate_id)
        else:
            skipped.append(candidate_id)
    return added, skipped, audit_dir


def build_todo_parser():
    """Argparse parser for `wp-audit todo ...`."""
    parser = argparse.ArgumentParser(prog="wp-audit todo")
    sub = parser.add_subparsers(dest="todo_action")
    add = sub.add_parser("add", help="add a retest reminder")
    add.add_argument("slug")
    add.add_argument("candidate_id")
    add.add_argument("--title", default="")
    add.add_argument("--cvss", type=float, default=None)
    add.add_argument("--version", default=None)
    add.add_argument("--retest-on", default=None)
    add.add_argument("--note", default="")
    add.add_argument("--store-path", default=None)
    listing = sub.add_parser("list", help="list retest reminders")
    listing.add_argument("--due", action="store_true")
    listing.add_argument("--all", action="store_true",
                         help="include done/dropped items")
    listing.add_argument("--store-path", default=None)
    done = sub.add_parser("done", help="mark a reminder re-tested")
    done.add_argument("slug")
    done.add_argument("candidate_id")
    done.add_argument("--outcome", default="still-weak",
                      choices=["confirmed", "still-weak", "dead"])
    done.add_argument("--retest-on", default=None,
                      help="new retest date when outcome is still-weak")
    done.add_argument("--note", default="")
    done.add_argument("--store-path", default=None)
    drop = sub.add_parser("drop", help="drop a reminder")
    drop.add_argument("slug")
    drop.add_argument("candidate_id")
    drop.add_argument("--reason", default="")
    drop.add_argument("--store-path", default=None)
    collect = sub.add_parser(
        "collect", help="auto-add weak candidates from the latest audit")
    collect.add_argument("slug")
    collect.add_argument("--audits-dir", default="audits")
    collect.add_argument("--store-path", default=None)
    return parser


def _print_item(item):
    """One todo item as a single line."""
    cvss = item.get("cvss")
    print("  - %s %s | %s | CVSS %s | retest %s | %s"
          % (item.get("slug"), item.get("candidate_id"),
             item.get("title") or "(no title)",
             cvss if cvss is not None else "-",
             item.get("retest_on") or "-",
             item.get("status")))


def cmd_todo(args):
    """Handler CLI `wp-audit todo` (return exit code)."""
    if isinstance(args, (list, tuple)):
        args = build_todo_parser().parse_args(list(args))
    action = getattr(args, "todo_action", None)
    store_path = getattr(args, "store_path", None)
    if action == "add":
        slug = getattr(args, "slug", None)
        candidate_id = getattr(args, "candidate_id", None)
        if not slug or not candidate_id:
            print("todo add: need <slug> <candidate-id>.")
            return 2
        item, created = add_item(
            slug, candidate_id,
            title=getattr(args, "title", "") or "",
            cvss=getattr(args, "cvss", None),
            version_audited=getattr(args, "version", None),
            retest_on=getattr(args, "retest_on", None),
            note=getattr(args, "note", "") or "",
            store_path=store_path)
        print("todo: %s %s (retest %s)"
              % ("added" if created else "updated",
                 candidate_id, item.get("retest_on")))
        return 0
    if action == "list":
        items = list_items(
            store_path,
            due_only=bool(getattr(args, "due", False)),
            include_closed=bool(getattr(args, "all", False)))
        if not items:
            print("todo: no %sitems."
                  % ("due " if getattr(args, "due", False) else ""))
            return 0
        print("todo: %d item(s), soonest retest first:" % len(items))
        for item in items:
            _print_item(item)
        return 0
    if action == "done":
        slug = getattr(args, "slug", None)
        candidate_id = getattr(args, "candidate_id", None)
        if not slug or not candidate_id:
            print("todo done: need <slug> <candidate-id>.")
            return 2
        item = mark_done(
            slug, candidate_id,
            outcome=getattr(args, "outcome", "still-weak"),
            new_retest_on=getattr(args, "retest_on", None),
            note=getattr(args, "note", "") or "",
            store_path=store_path)
        if item is None:
            print("todo done: no open item for %s %s."
                  % (slug, candidate_id))
            return 2
        print("todo: %s %s -> %s"
              % (slug, candidate_id, item.get("status")))
        if getattr(args, "outcome", "still-weak") == "confirmed":
            print("Confirmed on retest — handle it as a normal finding "
                  "(todo only tracked the reminder).")
        return 0
    if action == "drop":
        slug = getattr(args, "slug", None)
        candidate_id = getattr(args, "candidate_id", None)
        if not slug or not candidate_id:
            print("todo drop: need <slug> <candidate-id>.")
            return 2
        item = drop_item(slug, candidate_id,
                         reason=getattr(args, "reason", "") or "",
                         store_path=store_path)
        if item is None:
            print("todo drop: no open item for %s %s."
                  % (slug, candidate_id))
            return 2
        print("todo: dropped %s %s." % (slug, candidate_id))
        return 0
    if action == "collect":
        slug = getattr(args, "slug", None)
        if not slug:
            print("todo collect: need <slug>.")
            return 2
        added, skipped, audit_dir = collect_from_audit(
            slug, audits_dir=getattr(args, "audits_dir", "audits"),
            store_path=store_path)
        if audit_dir is None:
            print("todo collect: no audit dir found for %s." % slug)
            return 2
        print("todo collect: %s — %d added, %d already open."
              % (audit_dir, len(added), len(skipped)))
        for candidate_id in added:
            print("  + %s" % candidate_id)
        return 0
    print("todo: sub-command needed (add/list/done/drop/collect).")
    print("  wp-audit todo add <slug> <candidate-id> [--retest-on YYYY-MM-DD]")
    print("  wp-audit todo list [--due]")
    print("  wp-audit todo done <slug> <candidate-id> [--outcome confirmed|still-weak|dead]")
    print("  wp-audit todo drop <slug> <candidate-id>")
    print("  wp-audit todo collect <slug>")
    return 2


if __name__ == "__main__":
    raise SystemExit(cmd_todo(build_todo_parser().parse_args()))
