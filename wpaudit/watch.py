"""wp-audit — watch mode (v1.2, real).

Monitor watched targets — when a new version is released or there
is a new disclosure (Patchstack/CVE) for that slug, notify the user
so they can re-audit / check whether their parked findings have been
fixed by the vendor (or have been reported by someone else).

What is real: JSON-based watchlist management (``load_watchlist`` /
``save_watchlist`` / ``add_target`` / ``remove_target``) plus the
check itself (``watch`` / ``check_all``) and the notification
(``notify_watch_results``: Telegram first, system notification as a
best-effort fallback — same order as ``wpaudit.notify``).

How a check works (``watch``):
  * latest version via ``wpaudit.fetch`` (``fetch_plugin`` /
    ``fetch_theme`` — public reads only, no lab);
  * new disclosures via ``fetch_patchstack`` (Patchstack DB entries)
    and ``fetch_cve_history`` (NVD, plus WPScan when a token is
    configured) — reuse, do not re-implement fetchers;
  * a disclosure counts as new when its date is after the stored
    ``last_checked``; a version counts as new when it differs from
    the stored ``last_seen_version``;
  * on a successful check the watchlist is updated
    (``last_seen_version`` / ``last_checked``) and the result dict is
    returned: {"slug", "kind", "new_version", "latest_version",
    "previous_version", "new_disclosures": [...], "checked",
    "error"}.
  * when ANY source fails, the result carries "error" and the
    watchlist is NOT updated for that target — a failed check must
    not swallow disclosures by advancing ``last_checked``.

First-check rule: a target that has never been checked
(``last_seen_version`` and ``last_checked`` both empty) establishes
its baseline — ``new_version`` is False and ``new_disclosures`` is
empty — instead of reporting everything already known as "new".

Format watchlist.json: {"targets": [{"slug": "...", "kind": "plugin",
"added": "YYYY-MM-DD", "last_seen_version": "1.2.3",
"last_checked": "YYYY-MM-DD"}]}.

``wpaudit/watchlist.py`` is a SEPARATE module (weak-candidate
watchlist with ``check``) — do not confuse the two, do not merge
them.

``watch()`` takes optional ``fetchers`` (dict {"meta", "patchstack",
"cve"} of callables) and ``today`` (a datetime.date) so tests can
run it with mocked transport and a fixed date — no network, no lab.
"""

import json
import os
import re
from datetime import date, timedelta

try:  # used as a package
    from . import i18n as _i18n
except ImportError:  # used as a standalone module
    _i18n = None


def _t(key, default):
    """Localised user-facing string; English `default` when i18n is absent.

    The catalog entry is used when present; otherwise the English
    default is returned unchanged (output stays identical).
    """
    if _i18n is not None:
        try:
            if key in _i18n.STRINGS:
                return _i18n.t(key)
        except Exception:
            pass
    return default


__all__ = ["default_watchlist_path", "load_watchlist", "save_watchlist",
           "add_target", "remove_target", "watch", "check_all",
           "notify_watch_results", "cmd_watch"]


def default_watchlist_path():
    """Default watchlist path (user state, in the repo data/)."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "watchlist.json")


def load_watchlist(path=None):
    """Load the watchlist JSON; when the file does not exist yet, return {"targets": []}."""
    path = path or default_watchlist_path()
    if not os.path.isfile(path):
        return {"targets": []}
    with open(path, "r", encoding="utf-8") as fh:
        raw = fh.read()
    if not raw.strip():
        # Empty file (e.g. created by touch): no targets yet, not an error.
        return {"targets": []}
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(
            data.get("targets"), list):
        return {"targets": []}
    return data


def save_watchlist(data, path=None):
    """Save the watchlist JSON (create the directory when needed); return the path."""
    path = path or default_watchlist_path()
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return path


def add_target(slug, kind="plugin", path=None):
    """Add a slug to the watchlist (idempotent); return the watchlist."""
    from datetime import date as _date
    data = load_watchlist(path)
    if not any(t.get("slug") == slug for t in data["targets"]):
        data["targets"].append({
            "slug": slug, "kind": kind,
            "added": _date.today().isoformat(),
            "last_seen_version": None, "last_checked": None})
        save_watchlist(data, path)
    return data


def remove_target(slug, path=None):
    """Remove a slug from the watchlist; return True when something was removed."""
    data = load_watchlist(path)
    before = len(data["targets"])
    data["targets"] = [t for t in data["targets"]
                       if t.get("slug") != slug]
    if len(data["targets"]) != before:
        save_watchlist(data, path)
        return True
    return False


# ---------------------------------------------------------------------------
# Date parsing (Patchstack + CVE dates come in several shapes)
# ---------------------------------------------------------------------------

_RELATIVE_RE = re.compile(
    r"(\d+)\s+(day|days|hour|hours|week|weeks|month|months)\s+ago",
    re.IGNORECASE)
_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)


def _parse_date(value, today=None):
    """Parse a disclosure date to a datetime.date, or None.

    Accepted shapes: "YYYY-MM-DD" (or an ISO datetime starting with
    it), "DD/MM/YYYY" (Patchstack), "yesterday", "just now", and
    "N days/hours/weeks/months ago" (Patchstack relative dates).
    ``today`` is the reference date for relative values (tests pass a
    fixed date); default is date.today(). Unparseable values return
    None — the entry is then never counted as "new" by date.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    ref = today or date.today()
    lowered = text.lower()
    if lowered in ("just now", "now"):
        return ref
    if lowered == "yesterday":
        return ref - timedelta(days=1)
    m = _RELATIVE_RE.search(text)
    if m:
        amount = int(m.group(1))
        unit = m.group(2).lower()
        if unit.startswith("hour"):
            return ref
        if unit.startswith("day"):
            return ref - timedelta(days=amount)
        if unit.startswith("week"):
            return ref - timedelta(weeks=amount)
        if unit.startswith("month"):
            return ref - timedelta(days=30 * amount)
    for fmt in ("%Y-%m-%d", "%d/%m/%Y"):
        try:
            from datetime import datetime as _datetime
            return _datetime.strptime(text[:10], fmt).date()
        except ValueError:
            continue
    return None


def _disclosure_entry(source, ident, title, when, url, today=None):
    """Normalise one disclosure to {source, id, title, date, url}.

    ``when`` is the raw date value (Patchstack "date" or CVE
    "published"); ``date`` is the parsed datetime.date (or None).
    """
    return {
        "source": source,
        "id": ident or "",
        "title": (title or "").strip(),
        "date": _parse_date(when, today=today),
        "url": url or "",
    }


def _default_fetchers():
    """The real fetchers, built lazily from wpaudit.fetch."""
    from . import fetch as fetch_mod

    def _meta(slug, kind):
        if kind == "theme":
            return fetch_mod.fetch_theme(slug)
        return fetch_mod.fetch_plugin(slug)

    return {
        "meta": _meta,
        "patchstack": (lambda slug, kind: fetch_mod.fetch_patchstack(
            slug, kind)),
        "cve": (lambda slug, kind: fetch_mod.fetch_cve_history(
            slug, kind=kind)),
    }


def _nvd_url(cve_id):
    """Canonical NVD detail URL for a CVE id, or "" otherwise."""
    if cve_id and _CVE_ID_RE.fullmatch(str(cve_id).strip()):
        return ("https://nvd.nist.gov/vuln/detail/%s"
                % str(cve_id).strip().upper())
    return ""


def watch(slug, watchlist_path=None, fetchers=None, today=None):
    """Check for a new version / new disclosures for one target.

    ``slug`` must already be in the watchlist (``watch add`` first) —
    raises ValueError otherwise. ``fetchers`` overrides the default
    wpaudit.fetch calls (tests pass mocked callables); ``today``
    overrides date.today() (tests pass a fixed date).

    Returns {"slug", "kind", "new_version", "latest_version",
    "previous_version", "new_disclosures", "checked", "error"} where
    "new_disclosures" is a list of normalised disclosure dicts
    (newest first) and "error" is None on success. On success the
    watchlist is updated (``last_seen_version`` /
    ``last_checked``); on any fetch error the watchlist is left
    untouched and "error" explains why.
    """
    today = today or date.today()
    path = watchlist_path or default_watchlist_path()
    data = load_watchlist(path)
    target = None
    for candidate in data.get("targets", []):
        if candidate.get("slug") == slug:
            target = candidate
            break
    if target is None:
        raise ValueError(
            _t("watch_not_in_watchlist",
               "watch: %s is not in the watchlist — add it first with "
               "`watch add %s`.") % (slug, slug))
    kind = target.get("kind") or "plugin"
    previous_version = target.get("last_seen_version")
    last_checked_raw = target.get("last_checked")
    last_checked = _parse_date(last_checked_raw, today=today)
    first_check = previous_version is None and not last_checked_raw

    fetch = fetchers or _default_fetchers()
    result = {
        "slug": slug, "kind": kind,
        "new_version": False, "latest_version": None,
        "previous_version": previous_version,
        "new_disclosures": [], "checked": today.isoformat(),
        "error": None,
    }

    meta = fetch["meta"](slug, kind)
    if not isinstance(meta, dict):
        result["error"] = "metadata fetch returned no data"
        return result
    if meta.get("error"):
        result["error"] = str(meta["error"])
        return result
    latest = meta.get("version")
    if not latest:
        result["error"] = ("wordpress.org metadata has no version "
                           "for %s" % slug)
        return result
    result["latest_version"] = str(latest)

    ps = fetch["patchstack"](slug, kind)
    if not isinstance(ps, dict):
        result["error"] = "Patchstack fetch returned no data"
        return result
    if ps.get("error"):
        result["error"] = str(ps["error"])
        return result
    cve_list = fetch["cve"](slug, kind)
    if not isinstance(cve_list, list):
        result["error"] = "CVE history fetch returned no data"
        return result

    # Normalise disclosures from both sources, deduplicated by CVE id
    # when one is known (a CVE can appear in both Patchstack and NVD).
    disclosures = []
    seen_keys = set()

    def _add(source, ident, title, when, url):
        entry = _disclosure_entry(source, ident, title, when, url,
                                  today=today)
        cve = _CVE_ID_RE.search(entry["id"] or entry["title"] or "")
        key = ("cve", cve.group(0).upper()) if cve else (
            "src", source, entry["id"] or entry["url"])
        if key in seen_keys:
            return
        seen_keys.add(key)
        disclosures.append(entry)

    for entry in ps.get("entries") or []:
        if not isinstance(entry, dict):
            continue
        _add("patchstack", entry.get("cve_id") or entry.get("url"),
             entry.get("title"), entry.get("date"), entry.get("url"))
    cve_error = None
    for entry in cve_list:
        if not isinstance(entry, dict):
            continue
        if entry.get("error"):
            cve_error = str(entry["error"])
            continue
        ident = entry.get("id") or ""
        _add(entry.get("source") or "cve", ident,
             entry.get("description"), entry.get("published"),
             _nvd_url(ident))
    if cve_error:
        # A failed CVE source must not swallow disclosures by
        # advancing last_checked — report the error, update nothing.
        result["error"] = cve_error
        return result

    if first_check:
        new_version = False
        new_disclosures = []
    else:
        new_version = str(latest) != str(previous_version)
        new_disclosures = [
            entry for entry in disclosures
            if entry["date"] is not None
            and (last_checked is None or entry["date"] > last_checked)]
        new_disclosures.sort(
            key=lambda e: (e["date"], e["id"]), reverse=True)
    result["new_version"] = new_version
    result["new_disclosures"] = new_disclosures

    target["last_seen_version"] = str(latest)
    target["last_checked"] = today.isoformat()
    save_watchlist(data, path)
    return result


def check_all(watchlist_path=None, fetchers=None, today=None):
    """Check every target in the watchlist; return a list of results.

    One target failing (fetch error) does not stop the others — its
    result carries "error" and its watchlist entry is left untouched.
    """
    path = watchlist_path or default_watchlist_path()
    data = load_watchlist(path)
    results = []
    for target in data.get("targets", []):
        slug = target.get("slug")
        if not slug:
            continue
        try:
            results.append(watch(slug, watchlist_path=path,
                                 fetchers=fetchers, today=today))
        except Exception as exc:  # noqa: BLE001 - one target must not stop the rest
            results.append({
                "slug": slug, "kind": target.get("kind") or "plugin",
                "new_version": False, "latest_version": None,
                "previous_version": target.get("last_seen_version"),
                "new_disclosures": [], "checked": None,
                "error": str(exc),
            })
    return results


def _format_watch_message(results):
    """One short message listing the changed targets (Telegram text)."""
    changed = [r for r in results
               if r.get("new_version") or r.get("new_disclosures")]
    lines = [_t("watch_message_header",
                "wp-audit watch: %d target(s) changed")
             % len(changed)]
    for item in changed:
        if item.get("new_version"):
            lines.append(_t("watch_message_new_version",
                            "- %s: new version %s (was %s)")
                         % (item["slug"], item.get("latest_version"),
                            item.get("previous_version") or "?"))
        disclosures = item.get("new_disclosures") or []
        if disclosures:
            lines.append(_t("watch_message_new_disclosures",
                            "- %s: %d new disclosure(s)")
                         % (item["slug"], len(disclosures)))
            for entry in disclosures[:5]:
                lines.append(_t("watch_disclosure_line",
                                "  - [%s] %s (%s)")
                             % (entry.get("source") or "?",
                                entry.get("title") or entry.get("id"),
                                entry["date"].isoformat()
                                if entry.get("date") else "?"))
            if len(disclosures) > 5:
                lines.append(_t("watch_message_more_disclosures",
                                "  - ... and %d more")
                             % (len(disclosures) - 5))
    lines.append(_t("watch_message_footer",
                    "Re-audit these targets / check parked findings."))
    return "\n".join(lines)


def notify_watch_results(results):
    """Notify about changed targets; return "telegram" | "termux" | None.

    Telegram first (``wpaudit.telegram.send_message`` — returns False
    when not configured); system notification
    (``wpaudit.notify.notify_finding``) as a best-effort fallback.
    Returns None when nothing changed or when no channel delivered.
    NEVER raises.
    """
    changed = [r for r in results
               if r.get("new_version") or r.get("new_disclosures")]
    if not changed:
        return None
    text = _format_watch_message(results)
    try:
        from . import telegram as telegram_mod
        if telegram_mod.send_message(text):
            return "telegram"
    except Exception:
        pass
    try:
        from . import notify as notify_mod
        if notify_mod.notify_finding("wp-audit watch", text):
            return "termux"
    except Exception:
        pass
    return None


def _print_result(result):
    """Print one target's check result (per-target report)."""
    slug = result.get("slug")
    if result.get("error"):
        print(_t("watch_check_error", "watch: %s check failed: %s")
              % (slug, result["error"]))
        return
    if result.get("new_version"):
        print(_t("watch_check_new_version",
                 "watch: %s has a new version: %s (was %s)")
              % (slug, result.get("latest_version"),
                 result.get("previous_version") or "?"))
    disclosures = result.get("new_disclosures") or []
    if disclosures:
        print(_t("watch_check_new_disclosures",
                 "watch: %s has %d new disclosure(s)")
              % (slug, len(disclosures)))
        for entry in disclosures:
            print(_t("watch_disclosure_line", "  - [%s] %s (%s)")
                  % (entry.get("source") or "?",
                     entry.get("title") or entry.get("id"),
                     entry["date"].isoformat()
                     if entry.get("date") else "?"))
    if not result.get("new_version") and not disclosures:
        print(_t("watch_check_no_change",
                 "watch: %s — no change (v%s, checked %s)")
              % (slug, result.get("latest_version") or "?",
                 result.get("checked") or "?"))


def cmd_watch(args):
    """CLI handler for `wp-audit watch ...` (returns an exit code).

    Sub-commands: `watch add <slug>`, `watch remove <slug>`,
    `watch list` (default), `watch check [<slug>]` — without a slug
    all targets are checked. A failed check (fetch error, unknown
    slug) returns 1; a clean check returns 0.
    """
    path = getattr(args, "watchlist", None) or default_watchlist_path()
    action = getattr(args, "watch_action", None)
    if action == "add":
        data = add_target(args.slug, path=path)
        print("Added to watchlist (%s): %s"
              % (path, args.slug))
        print("Watched targets: %d"
              % len(data["targets"]))
        return 0
    if action == "remove":
        if remove_target(args.slug, path=path):
            print("Removed from watchlist: %s" % args.slug)
            return 0
        print("watch: %s is not in the watchlist." % args.slug)
        return 1
    if action == "list":
        data = load_watchlist(path)
        if not data["targets"]:
            print("Watchlist is empty (%s)." % path)
            return 0
        for target in data["targets"]:
            print("- %s (%s), last seen v%s, checked %s"
                  % (target.get("slug"), target.get("kind", "plugin"),
                     target.get("last_seen_version") or "?",
                     target.get("last_checked") or "never"))
        return 0
    if action == "check":
        slug = getattr(args, "slug", None)
        if slug:
            try:
                result = watch(slug, watchlist_path=path)
            except ValueError as exc:
                print(str(exc))
                return 1
            _print_result(result)
            results = [result]
        else:
            data = load_watchlist(path)
            if not data["targets"]:
                print(_t("watch_check_empty",
                         "watch check: watchlist is empty — nothing "
                         "to check."))
                return 0
            results = check_all(watchlist_path=path)
            for result in results:
                _print_result(result)
        changed = sum(1 for r in results
                      if r.get("new_version") or r.get("new_disclosures"))
        failed = sum(1 for r in results if r.get("error"))
        if len(results) > 1 or not slug:
            print(_t("watch_check_summary",
                     "watch check: %d target(s), %d changed, %d failed")
                  % (len(results), changed, failed))
        if changed:
            channel = notify_watch_results(results)
            if channel == "telegram":
                print(_t("watch_notify_sent_telegram",
                         "watch: notification sent via Telegram."))
            elif channel == "termux":
                print(_t("watch_notify_sent_termux",
                         "watch: Telegram not configured — notification "
                         "sent via system notification."))
            else:
                print(_t("watch_notify_not_sent",
                         "watch: notification not sent (Telegram not "
                         "configured, no system notification available)."))
        return 1 if failed else 0
    print("watch: unknown sub-command (add/remove/list/check).")
    return 2


if __name__ == "__main__":
    print("watch.py — watch mode is real: load/save watchlist, "
          "watch()/check_all() check versions + disclosures, "
          "notify_watch_results() notifies via Telegram (fallback: "
          "system notification).")
    print("Default watchlist: %s" % default_watchlist_path())
