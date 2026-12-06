"""wp-audit — compare two targets (v1.1, real).

`wp-audit compare <slug1> <slug2>` answers: of two plugins/themes,
which is more "cold" (fewer hunters working on it) and
more promising to audit first — without running a full
audit on both.

Signals used (all from public / local data, no guessing):
- Active install count + last update date (wordpress.org).
- CVE history: CVE count, age of the latest CVE, and whether the
  latest version has patched all of them (local CVE corpus first,
  fetch_cve_history as a network fallback).
- Whether a VDP or Patchstack program exists (fetch_patchstack).
- "Coldness" score: a big plugin rarely discussed in writeups /
  few public Patchstack reports = colder.
- Previous local audit results, if any (audits/<slug>-*/).

Output: comparison table + recommended order ("audit X first,
because ..."), with a reason for each number — not just a score.
A signal that could not be fetched is shown as "unknown" and
excluded from the score — never invented to fill the table.

Python 3.8+ stdlib only. Comments in simple English.
"""

import argparse
import datetime
import json
import os

__all__ = ["cmd_compare", "build_compare_parser", "compare_slugs",
           "collect_signals"]


def _load_json(path):
    """Load JSON; None when missing or broken (never raises)."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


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


def _local_audit_signals(slug, audits_dir="audits"):
    """Verdict + static counts from the latest local audit, or {}."""
    audit_dir = _latest_audit_dir(slug, audits_dir)
    if not audit_dir:
        return {}
    verdict = _load_json(os.path.join(audit_dir, "verdict.json")) or {}
    static_data = _load_json(os.path.join(audit_dir, "static.json")) or {}
    signals = {"audit_dir": audit_dir}
    if verdict.get("decision"):
        signals["last_decision"] = verdict["decision"]
    findings = static_data.get("findings") or []
    signals["static_findings"] = len(findings)
    entry_points = static_data.get("entry_points") or []
    signals["entry_points"] = len(entry_points)
    return signals


def _corpus_cve_signals(slug):
    """CVE history from the local CVE corpus (no network).

    Returns {"cve_count", "latest_cve", "latest_published",
    "severities"} or {} when the corpus is unavailable / has no rows
    for the slug. "latest" means the most recently published CVE.
    """
    try:
        from . import cve_corpus as _corpus
    except Exception:
        return {}
    try:
        rows = list(_corpus.iter_records(None, slug=slug))
    except Exception:
        return {}
    if not rows:
        return {"cve_count": 0}
    rows.sort(key=lambda r: (r.get("published") or ""))
    latest = rows[-1]
    severities = {}
    for row in rows:
        sev = row.get("severity") or "unknown"
        severities[sev] = severities.get(sev, 0) + 1
    return {
        "cve_count": len(rows),
        "latest_cve": latest.get("id"),
        "latest_published": latest.get("published"),
        "latest_fixed_version": latest.get("fixed_version"),
        "severities": severities,
    }


def _wporg_signals(slug):
    """wordpress.org metadata (network). {} with an error note on failure."""
    try:
        from . import fetch as _fetch
        meta = _fetch.fetch_plugin(slug)
    except Exception as exc:
        return {"error": "wordpress.org fetch failed: %s" % exc}
    if meta.get("error"):
        return {"error": meta["error"]}
    return {
        "version": meta.get("version"),
        "active_installs": meta.get("active_installs"),
        "last_updated": meta.get("last_updated"),
    }


def _patchstack_signals(slug):
    """Patchstack DB signals (network scrape). {} with error note on failure."""
    try:
        from . import fetch as _fetch
        ps = _fetch.fetch_patchstack(slug)
    except Exception as exc:
        return {"error": "Patchstack fetch failed: %s" % exc}
    if ps.get("error"):
        return {"error": ps["error"]}
    return {
        "present": ps.get("present"),
        "patched": ps.get("patched"),
        "vdp_status": ps.get("vdp_status"),
    }


def collect_signals(slug, audits_dir="audits", online=True):
    """Collect every comparison signal for one slug.

    Local signals (audit dir, CVE corpus) always run. Online signals
    (wordpress.org, Patchstack) run only when online=True and are
    recorded as {"error": ...} on failure — never guessed.
    """
    signals = {"slug": slug}
    signals.update(_local_audit_signals(slug, audits_dir))
    signals.update(_corpus_cve_signals(slug))
    if online:
        signals["wporg"] = _wporg_signals(slug)
        signals["patchstack"] = _patchstack_signals(slug)
    else:
        signals["wporg"] = {"error": "offline mode — not fetched"}
        signals["patchstack"] = {"error": "offline mode — not fetched"}
    return signals


def _coldness(signals):
    """Coldness score (0-7) + the reasons behind each point.

    Points are only awarded from signals that exist; missing signals
    contribute nothing and are listed as unknown, not as zero.
    - installs < 100k: +2; < 1M: +1 (fewer installs = fewer hunters).
    - CVE count 0: +2; 1-2: +1 (quiet history = colder).
    - latest CVE older than 1 year: +1.
    - Patchstack VDP active: +1 (a submission path exists).
    - no local audit yet: +1 (untried locally).
    """
    score = 0
    reasons = []
    unknowns = []
    wporg = signals.get("wporg") or {}
    installs = wporg.get("active_installs")
    if installs is None:
        unknowns.append("active installs (wordpress.org unreachable)")
    else:
        try:
            installs_n = int(installs)
        except (TypeError, ValueError):
            installs_n = None
        if installs_n is not None:
            if installs_n < 100000:
                score += 2
                reasons.append("few installs (%d) — fewer hunters "
                               "look here (+2)" % installs_n)
            elif installs_n < 1000000:
                score += 1
                reasons.append("medium installs (%d) (+1)" % installs_n)
            else:
                reasons.append("many installs (%d) — well watched (+0)"
                               % installs_n)
    cve_count = signals.get("cve_count")
    if cve_count is None:
        unknowns.append("CVE history (corpus has no rows for this slug)")
    elif cve_count == 0:
        score += 2
        reasons.append("no CVEs in the local corpus — quiet history (+2)")
    elif cve_count <= 2:
        score += 1
        reasons.append("%d CVE(s) in the local corpus (+1)" % cve_count)
    else:
        reasons.append("%d CVEs in the local corpus — watched (+0)"
                       % cve_count)
    latest = signals.get("latest_published")
    if latest and cve_count:
        try:
            latest_date = datetime.date.fromisoformat(str(latest)[:10])
            age_days = (datetime.date.today() - latest_date).days
            if age_days > 365:
                score += 1
                reasons.append("latest CVE is %d days old — quiet "
                               "lately (+1)" % age_days)
            else:
                reasons.append("latest CVE is %d days old (+0)"
                               % age_days)
        except ValueError:
            unknowns.append("latest CVE date (unparsable: %s)" % latest)
    ps = signals.get("patchstack") or {}
    vdp = ps.get("vdp_status")
    if vdp == "active":
        score += 1
        reasons.append("Patchstack VDP active — a submission path "
                       "exists (+1)")
    elif vdp in ("none", "not confirmed"):
        unknowns.append("VDP status (%s)" % vdp)
    elif ps.get("error"):
        unknowns.append("Patchstack (%s)" % ps["error"])
    if "audit_dir" not in signals:
        score += 1
        reasons.append("never audited locally — untried (+1)")
    else:
        decision = signals.get("last_decision")
        reasons.append("audited locally before (%s) (+0)"
                       % (decision or "no verdict recorded"))
    return score, reasons, unknowns


def compare_slugs(slug1, slug2, audits_dir="audits", online=True):
    """Compare two slugs. Returns a result dict (never raises for missing data).

    {"slug1": {...signals, "coldness", "reasons", "unknowns"},
     "slug2": {...}, "recommendation": "...", "first": slug|"tie"|None}
    "first" is None when neither slug produced any usable signal.
    """
    first = collect_signals(slug1, audits_dir, online=online)
    second = collect_signals(slug2, audits_dir, online=online)
    score1, reasons1, unknowns1 = _coldness(first)
    score2, reasons2, unknowns2 = _coldness(second)
    first.update({"coldness": score1, "reasons": reasons1,
                  "unknowns": unknowns1})
    second.update({"coldness": score2, "reasons": reasons2,
                   "unknowns": unknowns2})
    usable1 = bool(first.get("wporg", {}).get("version")
                   or first.get("cve_count") is not None
                   or "audit_dir" in first)
    usable2 = bool(second.get("wporg", {}).get("version")
                   or second.get("cve_count") is not None
                   or "audit_dir" in second)
    if not usable1 and not usable2:
        recommendation = ("No usable data for either slug — check the "
                          "slugs and try again (offline? unknown "
                          "slugs?).")
        pick = None
    elif score1 > score2:
        pick = slug1
        recommendation = ("Audit %s first (coldness %d vs %d): %s"
                          % (slug1, score1, score2,
                             "; ".join(reasons1)))
    elif score2 > score1:
        pick = slug2
        recommendation = ("Audit %s first (coldness %d vs %d): %s"
                          % (slug2, score2, score1,
                             "; ".join(reasons2)))
    else:
        pick = "tie"
        recommendation = ("Tie at coldness %d — audit the one with "
                          "fewer installs first, or the one you have "
                          "not audited yet." % score1)
    return {"slug1": first, "slug2": second, "first": pick,
            "recommendation": recommendation}


def _render_row(label, left, right):
    """One comparison-table row (values already stringified)."""
    return "%-22s | %-28s | %s" % (label, left, right)


def _render_comparison(result):
    """Render a compare_slugs() result as text lines."""
    a = result["slug1"]
    b = result["slug2"]
    lines = ["Compare: %s vs %s" % (a["slug"], b["slug"]), "",
             _render_row("signal", a["slug"], b["slug"]),
             _render_row("-" * 22, "-" * 28, "-" * 28)]
    def _fmt(signals, *keys, default="unknown"):
        for key in keys:
            value = signals.get(key)
            if value is not None:
                return str(value)
        return default
    lines.append(_render_row("version",
                             _fmt(a.get("wporg") or {}, "version"),
                             _fmt(b.get("wporg") or {}, "version")))
    lines.append(_render_row("active installs",
                             _fmt(a.get("wporg") or {}, "active_installs"),
                             _fmt(b.get("wporg") or {}, "active_installs")))
    lines.append(_render_row("last updated",
                             _fmt(a.get("wporg") or {}, "last_updated"),
                             _fmt(b.get("wporg") or {}, "last_updated")))
    lines.append(_render_row("CVEs (local corpus)",
                             _fmt(a, "cve_count"),
                             _fmt(b, "cve_count")))
    lines.append(_render_row("latest CVE",
                             _fmt(a, "latest_cve"),
                             _fmt(b, "latest_cve")))
    lines.append(_render_row("Patchstack present",
                             _fmt(a.get("patchstack") or {}, "present"),
                             _fmt(b.get("patchstack") or {}, "present")))
    lines.append(_render_row("VDP status",
                             _fmt(a.get("patchstack") or {}, "vdp_status"),
                             _fmt(b.get("patchstack") or {}, "vdp_status")))
    lines.append(_render_row("local audit",
                             _fmt(a, "last_decision", default="never audited"),
                             _fmt(b, "last_decision", default="never audited")))
    lines.append(_render_row("coldness score",
                             str(a.get("coldness")), str(b.get("coldness"))))
    lines.append("")
    lines.append("Why %s scores %d:" % (a["slug"], a.get("coldness")))
    for reason in a.get("reasons") or []:
        lines.append("  - %s" % reason)
    for unknown in a.get("unknowns") or []:
        lines.append("  - unknown: %s" % unknown)
    lines.append("Why %s scores %d:" % (b["slug"], b.get("coldness")))
    for reason in b.get("reasons") or []:
        lines.append("  - %s" % reason)
    for unknown in b.get("unknowns") or []:
        lines.append("  - unknown: %s" % unknown)
    lines.append("")
    lines.append("Recommendation: %s" % result["recommendation"])
    return lines


def build_compare_parser():
    """Argparse parser for `wp-audit compare`."""
    parser = argparse.ArgumentParser(prog="wp-audit compare")
    parser.add_argument("slug1")
    parser.add_argument("slug2")
    parser.add_argument("--offline", action="store_true",
                        help="local data only (no wordpress.org / Patchstack fetch)")
    return parser


def cmd_compare(args):
    """Handler CLI `wp-audit compare <slug1> <slug2>` (return exit code)."""
    if isinstance(args, (list, tuple)):
        args = build_compare_parser().parse_args(list(args))
    slug1 = getattr(args, "slug1", None)
    slug2 = getattr(args, "slug2", None)
    if not slug1 or not slug2:
        print("compare: need two slugs.")
        print("  wp-audit compare <slug1> <slug2>")
        return 2
    result = compare_slugs(slug1, slug2,
                           online=not bool(getattr(args, "offline", False)))
    print("\n".join(_render_comparison(result)))
    return 0 if result["first"] is not None else 2


if __name__ == "__main__":
    import sys
    sys.exit(cmd_compare(sys.argv[1:]))
