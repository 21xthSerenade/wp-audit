"""wp-audit — COLD shortlist builder + subsystem hunt (spec update #7).

Two mode:
1. Legacy (seed-based, spec #2): `wp-audit hunt --seeds FILE` or
   `--slugs a,b,c` — evaluation seed with COLD filter, write one file
   markdown. Behavior old kept.
2. Subsystem hunt (spec #7): `wp-audit hunt [--category ...]
   [--count N]` — category based on installs, candidate collected
   from wordpress.org (popular), each candidate filtered BEFORE enter
   shortlist (CVE, disclosure last, patched, changelog, VDP,
   classification cold/fresh/hot), two pool per category (primary +
   fallback), tracking persistent in `hunt/<category>/` + `hunt/state.json`.

Category (active installs):
  low      1K–10K
  medium   10K–50K
  high     50K–500K
  critical 500K to above

Categories only organize candidates. Targets below the configured
minimum installs (hunt.min_installs setting, default 100 = Patchstack
floor) are marked with a visible note in the shortlist, so choosing
one is a deliberate decision, not a silent rule change. The strict
submission gate is unchanged.

Pool:
  primary  — passed filter (COLD): without disclosure for 30+ days,
             without a security-fix release for 30 days, patched < 15.
  fallback — "kicked out" filter, recorded its reasons (HOT: cluster
             disclosure / security-fix fresh; FRESH: new updated
             non-security <30 days, not cold yet; or patched
             high / data not confirmed).
If the primary pool is exhausted (all already shortlisted/audited), shortlist
is built from the fallback (clearly marked + reason). If BOTH pools
already audited all, send a notification "all targets have been audited — already in
audit all" (print + Telegram if configured) — but user still
may still generate (shortlist RE-AUDIT from targets already audited,
sorted from that audited longest ago). Notification this
informative, not blocked.

Status slug (cycle lifecycle):
  candidate   — already evaluated, not yet enters the shortlist where even
  shortlisted — enters the shortlist (used if --no-queue)
  queued      — enters the shortlist AND is queued for audit
  audited     — audit already running (verdict not yet detailed)
  clean       — audit done, NO-FINDING
  finding     — audit done, exists finding (+ severity)
"""

import os
import re
from datetime import datetime, timezone

try:  # used as a package
    from . import fetch as _fetch_mod
except ImportError:  # used as a standalone module
    _fetch_mod = None

try:  # used as a package
    from . import i18n as _i18n
except ImportError:  # used as a standalone module
    _i18n = None


def _exhausted_text():
    """Localized 'all targets have been audited' phrase.

    Falls back to the English literal when the module runs standalone
    (no package import available).
    """
    if _i18n is not None:
        return _i18n.t("hunt_exhausted")
    return "all targets have been audited"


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

__all__ = ["DEFAULT_SEEDS", "EXCLUDED_SLUGS", "CATEGORIES",
           "MIN_AUDIT_INSTALLS", "build_shortlist", "cmd_hunt",
           "mark_audited", "load_state", "save_state",
           "build_category_shortlist", "read_audit_history",
           "apply_hunt_dedupe"]

# COLD defaults (the tool's definition of a quiet target). The
# effective values are the `hunt.max_patched` / `hunt.quiet_days`
# user settings (see settings.load_max_patched / load_quiet_days) —
# each user sets their own; the repo never imposes one.
MIN_INSTALLS = 0
MAX_PATCHED = 15
QUIET_DAYS = 30

# MIN_INSTALLS / MIN_AUDIT_INSTALLS are the neutral defaults (0 = no
# minimum: the install band is chosen by category when building a
# shortlist, and the Patchstack >=100 floor is enforced by the
# submission gate, not here). The effective threshold is the
# `hunt.min_installs` user setting (see settings.load_min_installs) —
# each user sets their own; the repo never imposes one. Targets below
# the threshold are only flagged, never silently dropped.
MIN_AUDIT_INSTALLS = 0


def _min_installs():
    """Effective minimum-installs threshold: the user's setting, else 0."""
    try:
        from .settings import load_min_installs
        return load_min_installs()
    except Exception:
        return MIN_INSTALLS


def _max_patched():
    """Effective COLD max-patched threshold: the user's setting, else 15."""
    try:
        from .settings import load_max_patched
        return load_max_patched()
    except Exception:
        return MAX_PATCHED


def _quiet_days():
    """Effective COLD quiet window in days: the user's setting, else 30."""
    try:
        from .settings import load_quiet_days
        return load_quiet_days()
    except Exception:
        return QUIET_DAYS


def _gate_thresholds():
    """Effective strict-gate thresholds (min_cvss, min_ac) from settings."""
    try:
        from .settings import load_gate_min_cvss, load_gate_min_ac
        return load_gate_min_cvss(), load_gate_min_ac()
    except Exception:
        return 2.0, "any"

# Category hunt based on active installs.
CATEGORIES = {
    "low": {"min": 1000, "max": 10000,
            "label": "Low (1K–10K installs)"},
    "medium": {"min": 10000, "max": 50000,
               "label": "Medium (10K–50K installs)"},
    "high": {"min": 50000, "max": 500000,
             "label": "High (50K–500K installs)"},
    "critical": {"min": 500000, "max": None,
                 "label": "Critical (500K+ installs)"},
}
CATEGORY_ORDER = ["low", "medium", "high", "critical"]
COUNT_CHOICES = [5, 10, 15, 20]

# Bound collection candidate per run (so that one run hunt not
# takes hours: each new candidate = 3 API calls).
MAX_EVALUATE_PER_RUN = 60
MAX_PAGES_PER_RUN = 30
PER_PAGE = 50
# Re-evaluate the same slug, skipped if still fresh (days).
EVAL_FRESH_DAYS = 7

STATE_FILENAME = "state.json"
STATUS_FILENAME = "status.md"

# Default seed: 10 popular plugin slugs that are quiet according to general knowledge
# general + shortlist-6 (alternates). This is ONLY a seed — filter that
# decides passed/not; seed that turn out to be busy will discarded.
DEFAULT_SEEDS = [
    "cookie-notice",          # 800K+, alternates shortlist-6 (0/5)
    "popup-maker",            # 600K+, alternates (0/19, Active VDP)
    "autoptimize",            # 800K+, alternates (0/15)
    "akismet",                # 5M+, alternates (0/3, thin surface)
    "wp-super-cache",         # Automattic, cache — surface wide
    "regenerate-thumbnails",  # utility media popular, surface narrow
    "classic-editor",         # 8M+, 0 vuln known but thin surface
    "disable-xml-rpc",        # utility security small, popular
    "simple-custom-css-js",   # editor CSS/JS — surface XSS/logic
    "wp-mail-smtp",           # popular, thin surface (ever in-rule-out)
]

# Already audited / reported / in-rule-out (shortlist-6, rounds 1-6).
# Seed candidates that exist here go directly to exclusion, not ranking.
# Slugs excluded from hunt candidates by default. The shipped default
# is EMPTY: each user's own audited/reported slugs are tracked per
# user in hunt/state.json — the tool never ships one researcher's
# personal audit history as a default exclusion.
EXCLUDED_SLUGS = []

_SECURITY_WORDS = ("security", "vulnerability", "cve", "fix security",
                   "security fix", "security issue", "security improvement")

# Status that means "already used" (not available for shortlist new).
_USED_STATUSES = ("shortlisted", "queued", "audited", "clean", "finding")
# Status that means "already audited" (for notification exhaustion).
_AUDITED_STATUSES = ("audited", "clean", "finding")


def _parse_int(value):
    """Convert '2,000,000+' / 2000000 / None into an int or None."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    digits = "".join(ch for ch in str(value) if ch.isdigit())
    return int(digits) if digits else None


def _parse_date(value):
    """Parse an ISO date / 'YYYY-MM-DD ...' into a datetime (UTC)."""
    if not value:
        return None
    text = str(value).strip()
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", text)
    if not m:
        return None
    try:
        return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                        tzinfo=timezone.utc)
    except ValueError:
        return None


def _today_str():
    return datetime.now(timezone.utc).date().isoformat()


def _in_band(installs, category):
    """True if installs fall in the category band (None = unknown)."""
    if installs is None:
        return False
    band = CATEGORIES[category]
    if installs < band["min"]:
        return False
    if band["max"] is not None and installs >= band["max"]:
        return False
    return True


def _default_fetch(slug, kind="plugin"):
    """fetch_fn default: metadata + Patchstack + history CVE (fetch.py)."""
    if _fetch_mod is None:
        raise ImportError(_t("fetch_not_available_provide_fetch_fn", 'wpaudit.fetch not available — provide fetch_fn own to build_shortlist().'))
    if kind == "theme":
        meta = _fetch_mod.fetch_theme(slug)
    else:
        meta = _fetch_mod.fetch_plugin(slug)
    ps = _fetch_mod.fetch_patchstack(slug, kind=kind)
    cves = _fetch_mod.fetch_cve_history(slug, kind=kind)
    return {"meta": meta, "patchstack": ps, "cves": cves}


def _default_query(kind, page, per_page):
    """default query_fn: list of popular wordpress.org (fetch.py)."""
    if _fetch_mod is None:
        raise ImportError(_t("fetch_not_available_provide_query_fn", 'wpaudit.fetch not available — provide query_fn own.'))
    return _fetch_mod.query_popular(kind=kind, page=page,
                                    per_page=per_page)


# ---------------------------------------------------------------------------
# Hunt dedupe against audit history (no repeat targets for no reason)
# ---------------------------------------------------------------------------

def _version_key(version):
    """Normalize a version string into a comparable tuple, or None.

    "1.10.0" > "1.9.0" (numeric segments compare numerically, not
    lexicographically). "?" / None / "" -> None (unknown). A trailing
    pre-release tag ("1.2.3-beta1") sorts below the release itself.
    """
    if version is None:
        return None
    text = str(version).strip()
    if not text or text == "?":
        return None
    prerelease = ""
    if "-" in text:
        text, prerelease = text.split("-", 1)
    parts = []
    for segment in text.split("."):
        segment = segment.strip()
        if not segment:
            continue
        if segment.isdigit():
            parts.append((0, int(segment), ""))
        else:
            m = re.match(r"(\d+)(.*)$", segment)
            if m:
                parts.append((0, int(m.group(1)), m.group(2)))
            else:
                parts.append((1, 0, segment))
    if not parts:
        return None
    # A release (no tag) sorts above any pre-release of the same number.
    return (tuple(parts), 0 if prerelease else 1, prerelease)


def _read_json_file(path):
    """Read a small JSON file; None on any failure."""
    import json
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def read_audit_history(audits_dir="audits"):
    """Read the audit history (same source as `wp-audit list`/`history`).

    Scans ``audits/<slug>-<version>/audit.json`` and returns
    {slug: {"version", "date", "decision"}} for the LATEST audit of
    each slug (latest by date, then by version). ``results-*``
    folders are finding containers, not audit directories, and are
    skipped. A missing/empty directory means no history (empty dict).
    """
    history = {}
    try:
        names = sorted(os.listdir(audits_dir))
    except OSError:
        return history
    for name in names:
        if name.startswith("results-"):
            continue
        path = os.path.join(audits_dir, name)
        if not os.path.isdir(path):
            continue
        audit = _read_json_file(os.path.join(path, "audit.json")) or {}
        plugin = audit.get("plugin") or {}
        if isinstance(plugin, dict):
            slug = plugin.get("slug") or name
            version = plugin.get("version")
        else:
            slug = name
            version = audit.get("version")
        verdict_data = audit.get("verdict") or {}
        decision = None
        if isinstance(verdict_data, dict):
            decision = verdict_data.get("decision")
        date = ((audit.get("generated_at") or "")[:10]
                or audit.get("audit_date") or audit.get("date") or "")
        entry = {"version": version or None, "date": date or None,
                 "decision": decision}
        prev = history.get(slug)
        if prev is None:
            history[slug] = entry
            continue
        # Latest wins: newer date first, then higher version.
        if (entry["date"] or "") > (prev["date"] or ""):
            history[slug] = entry
        elif (entry["date"] or "") == (prev["date"] or ""):
            new_key = _version_key(entry["version"])
            old_key = _version_key(prev["version"])
            if new_key is not None and (old_key is None
                                        or new_key > old_key):
                history[slug] = entry
    return history


def _default_version_fetch(slug, kind="plugin"):
    """Latest released version from wordpress.org (meta only, 1 call).

    Returns the version string, or None when the fetch fails or the
    version is missing. Never raises.
    """
    if _fetch_mod is None:
        return None
    try:
        if kind == "theme":
            meta = _fetch_mod.fetch_theme(slug)
        else:
            meta = _fetch_mod.fetch_plugin(slug)
    except Exception:
        return None
    if not isinstance(meta, dict) or meta.get("error"):
        return None
    version = meta.get("version")
    return str(version).strip() if version else None


def apply_hunt_dedupe(picks, history, version_fetch_fn=None,
                      re_audit=False):
    """Drop picks already audited at the latest released version.

    ``picks`` = list of select_shortlist dicts {slug, record, source}.
    ``history`` = read_audit_history() output {slug: {version, date,
    decision}}. ``version_fetch_fn(slug, kind)`` returns the latest
    released version string (or None when unknown); the default fetches
    wordpress.org metadata (one call per audited slug, only for slugs
    that ARE in history — never-audited slugs cost no call).

    Returns (kept, skipped):
      kept    — picks to shortlist; a kept pick that IS in history gets
                "dedupe_note" explaining why (new version / forced /
                unknown version) and its record version is refreshed to
                the latest release when known.
      skipped — dicts {slug, record, source, reason, audited_version,
                latest_version, audited_date}.

    Rules:
      never audited            -> keep, no note.
      audited + same version   -> skip ("already audited at vX on DATE").
      audited + newer version  -> keep as a re-audit candidate.
      audited + older version  -> skip (audited version is newer than
                                  the latest release — nothing new).
      audited version unknown  -> keep with a note (cannot compare).
      latest version unknown   -> KEEP with a note, never skip silently:
                                  a failed fetch must not hide a target.
      re_audit=True            -> keep everything audited, with a note.
    """
    fetch_fn = version_fetch_fn or _default_version_fetch
    kept = []
    skipped = []
    for pick in picks:
        slug = pick.get("slug")
        record = pick.get("record") or {}
        entry = history.get(slug) if history else None
        if entry is None:
            kept.append(pick)
            continue
        audited_version = entry.get("version")
        audited_date = entry.get("date")
        if re_audit:
            pick["dedupe_note"] = (
                "re-audit forced by --re-audit (audited at v%s%s)"
                % (audited_version or "?",
                   " on %s" % audited_date if audited_date else ""))
            kept.append(pick)
            continue
        audited_key = _version_key(audited_version)
        if audited_key is None:
            pick["dedupe_note"] = (
                "audited version unknown — included, verify at audit time")
            kept.append(pick)
            continue
        try:
            latest_version = fetch_fn(slug, record.get("kind") or "plugin")
        except Exception:
            latest_version = None
        if latest_version is None:
            pick["dedupe_note"] = (
                "latest version unknown (version fetch failed) — "
                "included, verify at audit time")
            pick["dedupe_unknown_version"] = True
            kept.append(pick)
            continue
        latest_key = _version_key(latest_version)
        if latest_key is None:
            pick["dedupe_note"] = (
                "latest version %r could not be compared — included, "
                "verify at audit time" % latest_version)
            pick["dedupe_unknown_version"] = True
            kept.append(pick)
            continue
        if latest_key > audited_key:
            pick["dedupe_note"] = (
                "re-audit: new version %s since audited v%s%s"
                % (latest_version, audited_version,
                   " on %s" % audited_date if audited_date else ""))
            # Refresh the stale record version so the shortlist shows
            # the version that will actually be audited.
            record["version"] = latest_version
            kept.append(pick)
            continue
        if latest_key == audited_key:
            reason = ("already audited at version %s%s — same as the "
                      "latest release, nothing new to audit"
                      % (audited_version,
                         " on %s" % audited_date if audited_date else ""))
        else:
            reason = ("audited version %s is newer than the latest "
                      "release %s — nothing new to audit"
                      % (audited_version, latest_version))
        skipped.append({"slug": slug, "record": record,
                        "source": pick.get("source"),
                        "reason": reason,
                        "audited_version": audited_version,
                        "latest_version": latest_version,
                        "audited_date": audited_date})
    return kept, skipped


# ---------------------------------------------------------------------------
# Evaluate a candidate (COLD filter + cold/fresh/hot classification)
# ---------------------------------------------------------------------------

def _evaluate_seed(slug, data, category=None, kind="plugin"):
    """Apply the COLD filter to one candidate; return the result dict.

    ``category`` None = legacy rule (installs >= the configured
    minimum). If the category given, installs must fall in the band
    of that category; being below the minimum becomes a FLAG
    (below_min_installs), not a filter.

    Key result: slug, kind, category, name, version, installs,
    patched, total_bugs, cve_count, last_disclosure, vdp, passed
    (passed to primary), classification (cold/fresh/hot), pool
    (primary/fallback), filter_reason, below_min_installs, reasons, warnings.

    Classification:
      hot   — disclosure cluster in the last 30 days OR a security-fix
              release fresh (<30 days). Comes from the fallback.
      fresh — last updated <30 days (not security-fix): version
              new, not cold yet. Comes from the fallback.
      cold  — without disclosure for 30+ days, without security-fix release
              30 day, patched low. The only one that enter primary.
    """
    meta = data.get("meta") or {}
    ps = data.get("patchstack") or {}
    cves = data.get("cves") or []
    reasons = []
    warnings = []
    passed = True

    name = meta.get("name") or slug
    version = meta.get("version") or "?"
    installs = _parse_int(meta.get("active_installs"))
    patched = ps.get("patched")
    present = ps.get("present")
    vdp = ps.get("vdp_status") or "not confirmed"
    min_installs = _min_installs()
    below_min_installs = installs is not None and installs < min_installs

    # History CVE: count + disclosure last + CVSS highest
    # (for ranking focus severity spec #8: target that its history
    # only below the enabled severity ranked lower).
    now = datetime.now(timezone.utc)
    cve_count = 0
    max_cve_cvss = None
    last_disclosure = None
    last_disclosure_dt = None
    recent = []
    cve_error = False
    for entry in cves:
        if not isinstance(entry, dict):
            continue
        if entry.get("error"):
            cve_error = True
            continue
        cve_count += 1
        try:
            cvss_value = float(entry.get("cvss"))
        except (TypeError, ValueError):
            cvss_value = None
        if cvss_value is not None and (max_cve_cvss is None
                                       or cvss_value > max_cve_cvss):
            max_cve_cvss = cvss_value
        pub = _parse_date(entry.get("published"))
        if pub is not None:
            if last_disclosure_dt is None or pub > last_disclosure_dt:
                last_disclosure_dt = pub
                last_disclosure = pub.date().isoformat()
            if (now - pub).days <= _quiet_days():
                recent.append(entry.get("id") or "cve-without-id")
    total_bugs = present if isinstance(present, int) else cve_count

    # Changelog: security words in the latest release changelog.
    changelog = (meta.get("changelog") or "")[:3000].lower()
    hit = [w for w in _SECURITY_WORDS if w in changelog]
    updated = _parse_date(meta.get("last_updated"))
    updated_recent = (updated is not None
                      and (now - updated).days <= _quiet_days())
    security_fix_fresh = bool(hit) and updated_recent

    # Classification cold/fresh/hot.
    if recent or security_fix_fresh:
        classification = "hot"
    elif updated_recent:
        classification = "fresh"
    else:
        classification = "cold"

    # Lab profile need (v1.2 auto lab profiles): detected at
    # hunt/shortlist time from the metadata already fetched
    # (tags/categories when present, else slug/name/description).
    # Stage 1 confirms it from the target's Requires Plugins header.
    try:
        from . import profiles as _profiles_mod
        detected_profiles = _profiles_mod.detect_profiles(slug, meta)
    except Exception:
        detected_profiles = []
    if meta.get("error"):
        return {"slug": slug, "kind": kind, "category": category,
                "name": name, "version": version, "installs": installs,
                "patched": patched, "total_bugs": total_bugs,
                "cve_count": cve_count,
                "max_cve_cvss": max_cve_cvss,
                "last_disclosure": last_disclosure, "vdp": vdp,
                "passed": False, "classification": "hot",
                "pool": "fallback", "below_min_installs": below_min_installs,
                "profile": detected_profiles,
                "filter_reason": "metadata wordpress.org failed: %s"
                                 % meta["error"],
                "reasons": ["metadata wordpress.org failed: %s"
                            % meta["error"]],
                "warnings": []}
    if slug in EXCLUDED_SLUGS:
        return {"slug": slug, "kind": kind, "category": category,
                "name": name, "version": version, "installs": installs,
                "patched": patched, "total_bugs": total_bugs,
                "cve_count": cve_count,
                "max_cve_cvss": max_cve_cvss,
                "last_disclosure": last_disclosure, "vdp": vdp,
                "passed": False, "classification": classification,
                "pool": "fallback", "below_min_installs": below_min_installs,
                "profile": detected_profiles,
                "filter_reason": "already audited / reported / "
                                 "in-rule-out (exclusion list)",
                "reasons": ["already audited / reported / in-rule-out "
                            "(exclusion list)"],
                "warnings": []}

    # 1) Installs: band category, or >= the configured minimum (legacy).
    if installs is None:
        passed = False
        reasons.append(_t("active_installs_unknown", 'active_installs unknown'))
    elif category is not None:
        if not _in_band(installs, category):
            passed = False
            reasons.append(_t("installs_outside_band", 'installs %d outside the band %s')
                           % (installs, CATEGORIES[category]["label"]))
        else:
            reasons.append("installs %d falls in the band %s"
                           % (installs, CATEGORIES[category]["label"]))
    elif installs < min_installs:
        passed = False
        reasons.append("installs %d < %d" % (installs, min_installs))
    else:
        reasons.append("installs %d >= %d" % (installs, min_installs))
    if below_min_installs:
        warnings.append(_t("installs_below_minimum", 'installs %d below your minimum %d — info only, not a block')
                        % (installs, min_installs))

    # 2) Patched below the configured maximum.
    if patched is None:
        warnings.append(_t("patched_count_patchstack_not_confirmed", 'patched count Patchstack not confirmed (scrape failed) — assume it does not pass the COLD filter until checked manually'))
        passed = False
        reasons.append(_t("patched_not_confirmed", 'patched not confirmed'))
    elif patched >= _max_patched():
        passed = False
        reasons.append("patched %d >= %d (too busy)"
                       % (patched, _max_patched()))
    else:
        reasons.append("patched %d < %d" % (patched, _max_patched()))

    # 3) Changelog trap: security words in the latest release changelog.
    if hit:
        if security_fix_fresh:
            passed = False
            reasons.append(_t("latest_changelog_mentions_security", 'the latest release changelog mentions security (%s) and release %s — release security-fix fresh')
                           % (", ".join(hit), meta.get("last_updated")))
        else:
            warnings.append(_t("changelog_mention_security_s_but_release", 'changelog mention security (%s), but release last %s (more than %d days ago)')
                            % (", ".join(hit), meta.get("last_updated"),
                               _quiet_days()))

    # 4) Disclosure cluster in the quiet window (from history CVE/NVD).
    if recent:
        passed = False
        reasons.append(_t("disclosure_cluster_in_the_last_d_days_s", 'disclosure cluster in the last %d days: %s')
                       % (_quiet_days(), ", ".join(recent[:5])))
    elif cve_error:
        warnings.append(_t("history_cve_incomplete", "history CVE not complete (one source failed) — disclosure cluster last 30 days 'not confirmed', check manual before audit"))

    # 5) Classification: only COLD enters primary.
    if classification == "hot":
        passed = False
        reasons.append("HOT: %s"
                       % ("disclosure cluster fresh: "
                          + ", ".join(recent[:3]) if recent
                          else "fresh security-fix release (<30 days)"))
    elif classification == "fresh":
        passed = False
        reasons.append(_t("fresh_last_updated_s_30_days", 'FRESH: last updated %s (<30 days, non-security) — not cold yet')
                       % meta.get("last_updated"))
    else:
        reasons.append(_t("cold_without_disclosure_for_30_days_with", 'COLD: without disclosure for 30+ days, without security-fix release 30 day'))

    if ps.get("error"):
        warnings.append("Patchstack: %s" % ps["error"])

    pool = "primary" if passed else "fallback"
    filter_reason = None if passed else "; ".join(reasons)
    return {"slug": slug, "kind": kind, "category": category,
            "name": name, "version": version, "installs": installs,
            "patched": patched, "total_bugs": total_bugs,
            "cve_count": cve_count, "max_cve_cvss": max_cve_cvss,
            "last_disclosure": last_disclosure, "vdp": vdp,
            "passed": passed, "classification": classification,
            "pool": pool, "below_min_installs": below_min_installs,
            "profile": detected_profiles,
            "filter_reason": filter_reason, "reasons": reasons,
            "warnings": warnings}


# ---------------------------------------------------------------------------
# State persistent (hunt/state.json + hunt/<category>/)
# ---------------------------------------------------------------------------

def _state_path(hunt_dir):
    return os.path.join(hunt_dir, STATE_FILENAME)


def _empty_state():
    return {"version": 1, "updated": _today_str(), "slugs": {},
            "shortlists": []}


def load_state(hunt_dir):
    """Read hunt/state.json (empty dict if it does not yet exist / is broken)."""
    path = _state_path(hunt_dir)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json_load(fh)
        if isinstance(data, dict) and isinstance(data.get("slugs"), dict):
            return data
    except (OSError, ValueError):
        pass
    return _empty_state()


def json_load(fh):
    """json.load small — separated so that load_state easy tested."""
    import json
    return json.load(fh)


def save_state(hunt_dir, state):
    """Write state.json atomically (.tmp + os.replace)."""
    import json
    os.makedirs(hunt_dir, exist_ok=True)
    state["updated"] = _today_str()
    path = _state_path(hunt_dir)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
    return path


def _record_from_evaluation(ev):
    """Build / update the slug record in state from the evaluation result."""
    return {
        "kind": ev.get("kind") or "plugin",
        "category": ev.get("category"),
        "status": "candidate",
        "severity": None,
        "name": ev.get("name"),
        "version": ev.get("version"),
        "installs": ev.get("installs"),
        "patched": ev.get("patched"),
        "total_bugs": ev.get("total_bugs"),
        "cve_count": ev.get("cve_count"),
        "max_cve_cvss": ev.get("max_cve_cvss"),
        "last_disclosure": ev.get("last_disclosure"),
        "vdp": ev.get("vdp"),
        "classification": ev.get("classification"),
        "pool": ev.get("pool"),
        "profile": list(ev.get("profile") or []),
        "filter_reason": ev.get("filter_reason"),
        "below_min_installs": bool(ev.get("below_min_installs",
                                          ev.get("below_100k"))),
        "first_seen": _today_str(),
        "last_evaluated": _today_str(),
        "last_shortlist": None,
        "shortlists": [],
        "audited_at": None,
    }


def _update_record(record, ev):
    """Update record that already present with evaluation new (status +
    history shortlist + audited_at kept)."""
    keep = ("status", "severity", "first_seen", "last_shortlist",
            "shortlists", "audited_at")
    kept = {k: record.get(k) for k in keep}
    record.update(_record_from_evaluation(ev))
    record.update(kept)
    # last_evaluated always from the latest evaluation.
    record["last_evaluated"] = _today_str()
    return record


def _record_is_fresh(record):
    """True if the evaluation record is still fresh (< EVAL_FRESH_DAYS)."""
    seen = _parse_date(record.get("last_evaluated"))
    if seen is None:
        return False
    return (datetime.now(timezone.utc) - seen).days < EVAL_FRESH_DAYS


def _evaluation_from_record(slug, record):
    """Build the evaluation dict from the state record (without re-fetching)."""
    profile = record.get("profile")
    if not isinstance(profile, list):
        # State written before v1.2 has no profile — re-detect from
        # the slug/name alone (no network, no re-fetch).
        try:
            from . import profiles as _profiles_mod
            profile = _profiles_mod.detect_profiles(
                slug, {"slug": slug, "name": record.get("name")})
        except Exception:
            profile = []
    return {
        "slug": slug, "kind": record.get("kind") or "plugin",
        "category": record.get("category"),
        "name": record.get("name") or slug,
        "version": record.get("version") or "?",
        "installs": record.get("installs"),
        "patched": record.get("patched"),
        "total_bugs": record.get("total_bugs"),
        "cve_count": record.get("cve_count") or 0,
        "max_cve_cvss": record.get("max_cve_cvss"),
        "last_disclosure": record.get("last_disclosure"),
        "vdp": record.get("vdp") or "not confirmed",
        "passed": record.get("pool") == "primary",
        "classification": record.get("classification") or "cold",
        "pool": record.get("pool") or "fallback",
        "below_min_installs": bool(record.get("below_min_installs",
                                             record.get("below_100k"))),
        "profile": list(profile),
        "filter_reason": record.get("filter_reason"),
        "reasons": ([record["filter_reason"]]
                    if record.get("filter_reason") else ["COLD"]),
        "warnings": [],
        "from_state": True,
    }


# ---------------------------------------------------------------------------
# Collection candidate from wordpress.org
# ---------------------------------------------------------------------------

def gather_candidates(category, kind, want_primary, fetch_fn=None,
                      query_fn=None, state=None,
                      max_evaluate=MAX_EVALUATE_PER_RUN,
                      max_pages=MAX_PAGES_PER_RUN, log_fn=None):
    """Collect + evaluation candidate in band category.

    Browse the popular wordpress.org list (descending install order),
    filter band installs, skips slug that already audited /
    in-exclusion / its evaluation still fresh (use record state),
    then evaluate slug new until primary that found reach
    ``want_primary`` or bound (max_evaluate / max_pages) reached.

    Return (evaluated, pages_scanned): evaluated = list dict
    evaluation (new + from state); pages_scanned = count page
    popular ones that were read. State is NOT written here — the caller that
    save (save_state) after selection.

    ``log_fn`` (optional, one line per call) receives live progress:
    one line per freshly evaluated candidate, plus one line per page
    scanned that yielded no new evaluation (the silent-paging case,
    e.g. the low band paging through thousands of too-big plugins).
    Without it the gather phase — up to 60 evaluations x 3 API calls
    — runs minutes with zero output, which reads as stuck.
    """
    fetch_fn = fetch_fn or _default_fetch
    query_fn = query_fn or _default_query
    state = state if state is not None else _empty_state()
    slugs_state = state.get("slugs", {})
    band = CATEGORIES[category]
    evaluated = []
    primary_found = 0
    evaluated_count = 0
    pages_scanned = 0
    stop_paging = False

    for page in range(1, max_pages + 1):
        if primary_found >= want_primary or \
                evaluated_count >= max_evaluate:
            break
        try:
            items = query_fn(kind, page, PER_PAGE)
        except Exception:
            break
        pages_scanned = page
        if not items:
            break
        evaluated_before_page = evaluated_count
        for item in items:
            if primary_found >= want_primary or \
                    evaluated_count >= max_evaluate:
                break
            slug = (item or {}).get("slug")
            if not slug:
                continue
            installs = _parse_int(item.get("active_installs"))
            # Popular list in descending install order — once already below
            # band minimum, page next only smaller again.
            if installs is not None and installs < band["min"]:
                stop_paging = True
                break
            if not _in_band(installs, category):
                continue
            if slug in EXCLUDED_SLUGS:
                continue
            record = slugs_state.get(slug)
            if record is not None:
                if record.get("status") in _AUDITED_STATUSES:
                    continue  # already audited — not candidate new
                if record.get("category") != category:
                    # Slug move category (installs changes): update
                    # its category, but re-evaluate if needed.
                    pass
                if _record_is_fresh(record):
                    ev = _evaluation_from_record(slug, record)
                    ev["category"] = category
                    evaluated.append(ev)
                    if ev.get("pool") == "primary":
                        primary_found += 1
                    continue
            # New evaluation (3 API calls: meta + Patchstack + CVE).
            try:
                data = fetch_fn(slug, kind)
            except Exception as exc:
                data = {"meta": {"slug": slug, "error": str(exc)},
                        "patchstack": {}, "cves": []}
            ev = _evaluate_seed(slug, data, category=category, kind=kind)
            evaluated.append(ev)
            evaluated_count += 1
            if ev.get("pool") == "primary":
                primary_found += 1
            if log_fn is not None:
                log_fn("[shortlist] evaluating %s — %d evaluated, "
                       "%d primary" % (slug, evaluated_count, primary_found))
            # Save to state (new record / update).
            if record is not None:
                _update_record(record, ev)
                record["category"] = category
            else:
                slugs_state[slug] = _record_from_evaluation(ev)
        if log_fn is not None and evaluated_count == evaluated_before_page:
            # A page with no new evaluation is silent otherwise (all
            # items out of band, already audited, or fresh in state).
            log_fn("[shortlist] page %d scanned — %d evaluated, "
                   "%d primary" % (page, evaluated_count, primary_found))
        if stop_paging:
            break
    return evaluated, pages_scanned


# ---------------------------------------------------------------------------
# Shortlist selection from pool (primary -> fallback -> pending -> re-audit)
# ---------------------------------------------------------------------------

def _rank_key(record, focus=None):
    """COLD ranking: patched fewest first, then largest installs.

    Spec #8 (severity focus): a target whose CVE history is ONLY below
    the enabled severity (e.g. max CVE Low while Low is OFF)
    gets penalty and ranked lower (tuple first 1
    vs 0). Without CVE history (max_cve_cvss None) there is no penalty —
    missing data does not mean bad.
    """
    patched = record.get("patched")
    installs = record.get("installs") or 0
    penalty = 0
    if focus is not None:
        max_cvss = record.get("max_cve_cvss")
        if isinstance(max_cvss, (int, float)):
            try:
                from . import settings as _settings_mod
                key = _settings_mod.severity_key_for_score(max_cvss)
                if not _settings_mod.is_in_focus(key, focus):
                    penalty = 1
            except Exception:
                penalty = 0
    return (penalty, patched if isinstance(patched, int) else 999,
            -installs)


def select_shortlist(category, count, state, focus=None, exclude=None):
    """Choose `count` targets from the category pool.

    Order: primary (candidate) -> fallback (candidate) -> pending
    (shortlisted/queued, not yet being audited) -> re-audit (already audited,
    longest ago first). Return (picks, flags) — picks = list
    dict {slug, record, source} with source either one from
    "primary" / "fallback" / "pending" / "re-audit"; flags =
    {"used_fallback": bool, "used_pending": bool, "used_reaudit": bool,
    "exhausted": bool} — exhausted is True if the second pool is already
    being audited (picks come from re-audit).

    ``focus`` (dict severity, spec #8): used _rank_key — target
    whose CVE history is only below the enabled severity
    ranked lower inside each pool.

    ``exclude`` (set of slugs, optional): slugs never picked — used by
    the hunt-dedupe backfill loop so a skipped slug is not picked
    again in the next round.
    """
    slugs_state = state.get("slugs", {})
    excluded = set(exclude or [])
    in_category = {s: r for s, r in slugs_state.items()
                   if r.get("category") == category
                   and s not in excluded}

    def _pick(pool, statuses, limit):
        cands = [(s, r) for s, r in in_category.items()
                 if r.get("pool") == pool
                 and r.get("status") in statuses]
        cands.sort(key=lambda sr: _rank_key(sr[1], focus))
        return cands[:limit]

    def _pick(pool, statuses, limit):
        cands = [(s, r) for s, r in in_category.items()
                 if r.get("pool") == pool
                 and r.get("status") in statuses]
        cands.sort(key=lambda sr: _rank_key(sr[1], focus))
        return cands[:limit]

    picks = []
    flags = {"used_fallback": False, "used_pending": False,
             "used_reaudit": False, "exhausted": False}
    remaining = count

    primary = _pick("primary", ("candidate",), remaining)
    for slug, record in primary:
        picks.append({"slug": slug, "record": record,
                      "source": "primary"})
    remaining = count - len(picks)

    if remaining > 0:
        fallback = _pick("fallback", ("candidate",), remaining)
        if fallback:
            flags["used_fallback"] = True
        for slug, record in fallback:
            picks.append({"slug": slug, "record": record,
                          "source": "fallback"})
        remaining = count - len(picks)

    if remaining > 0:
        pending = [(s, r) for s, r in in_category.items()
                   if r.get("status") in ("shortlisted", "queued")]
        pending.sort(key=lambda sr: _rank_key(sr[1], focus))
        pending = pending[:remaining]
        if pending:
            flags["used_pending"] = True
        for slug, record in pending:
            picks.append({"slug": slug, "record": record,
                          "source": "pending"})
        remaining = count - len(picks)

    if remaining > 0:
        audited = [(s, r) for s, r in in_category.items()
                   if r.get("status") in _AUDITED_STATUSES]
        # Audited longest ago first (re-audit).
        audited.sort(key=lambda sr: sr[1].get("audited_at") or "")
        audited = audited[:remaining]
        if audited:
            flags["used_reaudit"] = True
            # Both pools are already fully audited (no candidate /
            # pending remaining) — notification exhaustion.
            flags["exhausted"] = True
        for slug, record in audited:
            picks.append({"slug": slug, "record": record,
                          "source": "re-audit"})
        remaining = count - len(picks)

    return picks, flags


def _next_shortlist_name(hunt_dir, category):
    """Name file shortlist next: shortlist-YYYY-MM-DD-NN.md."""
    folder = os.path.join(hunt_dir, category)
    today = _today_str()
    existing = []
    try:
        existing = os.listdir(folder)
    except OSError:
        pass
    n = 1
    for name in existing:
        if name.startswith("shortlist-" + today + "-"):
            try:
                num = int(name[len("shortlist-" + today + "-"):-3])
                n = max(n, num + 1)
            except ValueError:
                pass
    return "shortlist-%s-%02d.md" % (today, n)


def _banner_rules_text():
    """One-line rules summary for shortlist banners (all values dynamic)."""
    min_cvss, min_ac = _gate_thresholds()
    ac_part = " AC:%s" % min_ac if min_ac in ("L", "H") else ""
    return _t("rules_min_installs_gate", "Rules: **%d+ active installs minimum** (your hunt.min_installs "
        "setting), strict gate: CVSS >= %.1f%s (or Zero Day), lab only, "
        "Unauthenticated / Subscriber / Customer roles only. Strict mode "
        "applies.") % (_min_installs(), min_cvss, ac_part)


def _render_category_shortlist(category, picks, flags, date_str,
                               pages_scanned, evaluated_count, skipped=None):
    """Render markdown shortlist category (with pool + below-minimum flag)."""
    band = CATEGORIES[category]
    lines = [
        "# Hunt — Shortlist %s (%s)" % (category, band["label"]),
        "",
        "Built: %s. Research only — no downloads, no audits, no "
        "submissions, no vendor contact." % date_str,
        "",
        _banner_rules_text(),
        "",
        "**Category hunt only organizes candidates — it never changes "
        "the rules.** Targets below the configured minimum are marked "
        "⚠ BELOW MINIMUM below; choosing one is a deliberate decision.",
        "",
        "**Theme: COLD (quiet).** COLD = without disclosure for %d+ days, "
        "without a security-fix release for %d days, patched < %d. HOT (cluster "
        "disclosure / security-fix fresh) and FRESH (new updated "
        "<%d days) comes from the fallback pool." % (_quiet_days(),
                                                     _quiet_days(),
                                                     _max_patched(),
                                                     _quiet_days()),
        "",
    ]
    if flags.get("used_fallback"):
        lines.append(_t("fallback_pool_used_primary_pool_not", '> ⚠ **Fallback pool used:** primary pool not enough to fill shortlist — entry fallback marked below along with its filter reason.'))
        lines.append("")
    if flags.get("used_pending"):
        lines.append(_t("pending_used_note", '> ℹ **Pending used:** exists target that already entered the shortlist/queue before but not yet being audited — they inserted again so that not forgotten.'))
        lines.append("")
    if flags.get("exhausted"):
        lines.append("> 🔔 **" + _exhausted_text() + ":** "
                     "second pool category this already audited all. "
                     "Shortlist below is **RE-AUDIT** "
                     "(target that already audited, longest ago first). "
                     "Generating again is still allowed — this notice, "
                     "not blocked.")
        lines.append("")
    lines.append(_t("targets", "## Targets (%d)") % len(picks))
    lines.append("")
    lines.append("| # | Plugin | Installs | Version | Patched | CVE | Last "
                 "disclosure | VDP | Class | Profile | Pool | Note |")
    lines.append("|---|--------|----------|---------|---------|-----|---------"
                 "----------|-----|-------|---------|------|------|")
    for i, pick in enumerate(picks, 1):
        r = pick["record"]
        note_parts = []
        profile_text = ",".join(r.get("profile") or []) or "-"
        if r.get("below_min_installs", r.get("below_100k")):
            note_parts.append(_t("below_min_installs_choose_deliberately", '⚠ Below your minimum installs — choose deliberately'))
        if pick["source"] == "fallback":
            note_parts.append("FALLBACK: %s"
                              % (r.get("filter_reason") or "filter"))
        elif pick["source"] == "pending":
            note_parts.append(_t("already_shortlisted_note", 'already in-shortlist previously, not yet being audited'))
        elif pick["source"] == "re-audit":
            note_parts.append(_t("re_audit_already_audited_s_s", 'RE-AUDIT — already audited %s (%s)')
                              % (r.get("audited_at") or "?",
                                 r.get("status") or "?"))
        if pick.get("dedupe_note"):
            note_parts.append(pick["dedupe_note"])
        lines.append("| %d | %s (`%s`) | %s | %s | %s | %s | %s | %s | "
                     "%s | %s | %s | %s |"
                     % (i, r.get("name") or pick["slug"], pick["slug"],
                        r.get("installs") if r.get("installs") is not None
                        else "?",
                        r.get("version") or "?",
                        r.get("patched") if r.get("patched") is not None
                        else "?",
                        r.get("cve_count") if r.get("cve_count") is not None
                        else "?",
                        r.get("last_disclosure") or "-",
                        r.get("vdp") or "?",
                        (r.get("classification") or "?").upper(),
                        profile_text,
                        pick["source"],
                        "; ".join(note_parts) if note_parts else "-"))
    lines.append("")
    if skipped:
        lines.append(_t("skipped_by_hunt_dedupe_2", "## Skipped by hunt dedupe (%d)") % len(skipped))
        lines.append("")
        lines.append("Already audited at the latest released version — "
                     "no new version, no re-audit. Use `--re-audit` to "
                     "include them anyway.")
        lines.append("")
        for item in skipped:
            lines.append("- `%s`: %s" % (item["slug"], item["reason"]))
        lines.append("")
    lines.append(_t("queue_run_audit_one_per_one", '## Queue — run audit one-per-one'))
    lines.append("")
    slugs = [p["slug"] for p in picks]
    if slugs:
        lines.append("```sh")
        lines.append("wp-audit queue run %s" % ",".join(slugs))
        lines.append("```")
        lines.append("")
        lines.append(_t("or_one_by_one_one_plugin_per_run", 'Or one-by-one (one-plugin-per-run):'))
        lines.append("")
        for slug in slugs:
            lines.append("- `wp-audit %s`" % slug)
        lines.append("")
    lines.append(_t("collection_notes", '## Collection notes'))
    lines.append("")
    lines.append(_t("collection_pages_read", '- Page popular wordpress.org that read: %d; candidate evaluated run this: %d.')
                 % (pages_scanned, evaluated_count))
    lines.append("- Re-verify fresh at audit time — versions move fast.")
    lines.append("- Audit ONE plugin per run, full audit (static + "
                 "dynamic lab PoC, or manual PoC in Indonesian if "
                 "blocked), report it, then STOP and wait go-ahead "
                 "The user before plugin next.")
    lines.append("")
    return "\n".join(lines)


def _render_status_ledger(category, state):
    """Render hunt/<category>/status.md — ledger status per slug."""
    band = CATEGORIES[category]
    slugs_state = state.get("slugs", {})
    rows = [(s, r) for s, r in slugs_state.items()
            if r.get("category") == category]
    rows.sort(key=lambda sr: _rank_key(sr[1]))
    lines = [
        "# Hunt — Status %s (%s)" % (category, band["label"]),
        "",
        "Updated: %s. Mirror state.json (machine-readable) — file this "
        "that read human." % _today_str(),
        "",
        "Status: candidate (evaluated, not yet enters the shortlist) | "
        "shortlisted | queued | audited | clean | finding (+ severity).",
        "",
        "| Slug | Status | Severity | Pool | Class | Profile | Installs | "
        "Version | Patched | CVE | Last shortlist |",
        "|------|--------|----------|------|-------|---------|----------|-----"
        "----|-----|-----|----------------|",
    ]
    for slug, r in rows:
        lines.append("| `%s` | %s | %s | %s | %s | %s | %s | %s | %s | "
                     "%s | %s |"
                     % (slug, r.get("status") or "?",
                        r.get("severity") or "-",
                        r.get("pool") or "?",
                        (r.get("classification") or "?").upper(),
                        ",".join(r.get("profile") or []) or "-",
                        r.get("installs") if r.get("installs") is not None
                        else "?",
                        r.get("version") or "?",
                        r.get("patched") if r.get("patched") is not None
                        else "?",
                        r.get("cve_count") if r.get("cve_count") is not None
                        else "?",
                        r.get("last_shortlist") or "-"))
    lines.append("")
    lines.append(_t("fallback_reasons", '## Fallback reasons'))
    lines.append("")
    any_fallback = False
    for slug, r in rows:
        if r.get("pool") == "fallback" and r.get("filter_reason"):
            any_fallback = True
            lines.append("- `%s`: %s" % (slug, r["filter_reason"]))
    if not any_fallback:
        lines.append(_t("no_fallback_entry_in_this_category", '(no fallback entry in this category)'))
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Build shortlist category (subsystem hunt spec #7)
# ---------------------------------------------------------------------------

def _notify_exhausted(category):
    """Pool-exhaustion notification: print + Telegram if configured.

    Informative only — never blocks shortlist generation.
    """
    msg = ("wp-audit hunt: category %s — %s, already in "
           "audit all (primary + fallback pool already audited all). "
           "Shortlist RE-AUDIT still created."
           % (category, _exhausted_text()))
    print(msg)
    try:
        from . import telegram as _tg
        if _tg.telegram_available():
            _tg.send_message(msg)
    except Exception:
        pass


def _shortlist_log_line(slug, record, outcome, reason):
    """One fixed-format shortlist log line (GUI job log, B5).

    ``[shortlist] <slug> | installs=<n> | patched=<n> | <CLASS> |
    <PICKED|SKIPPED> (<reason>)`` — one line per candidate evaluated.
    """
    record = record or {}
    installs = record.get("installs")
    installs = installs if isinstance(installs, int) else "?"
    patched = record.get("patched")
    patched = patched if isinstance(patched, int) else "?"
    classification = str(record.get("classification") or "?").upper()
    return ("[shortlist] %s | installs=%s | patched=%s | %s | %s (%s)"
            % (slug, installs, patched, classification, outcome, reason))


def build_category_shortlist(category, count, kind="plugin",
                             hunt_dir="hunt", fetch_fn=None,
                             query_fn=None, no_queue=False,
                             max_evaluate=MAX_EVALUATE_PER_RUN,
                             max_pages=MAX_PAGES_PER_RUN, focus=None,
                             audits_dir="audits", re_audit=False,
                             version_fetch_fn=None, history=None,
                             log_fn=None):
    """Build one category shortlist; return the result dict.

    Step: load state -> collect + evaluation candidate new ->
    choose from pool (primary -> fallback -> pending -> re-audit) ->
    hunt dedupe against audit history (skip slugs already audited at
    the latest released version, backfilling the freed slots from the
    pool) -> write file shortlist + status ledger -> update state
    (status queued/shortlisted + history) -> return the summary.

    ``audits_dir`` is the audit history directory (same source as
    `wp-audit list` / `wp-audit history`); ``history`` injects a
    pre-read history dict (tests). ``version_fetch_fn(slug, kind)``
    returns the latest released version (default: wordpress.org
    metadata, one call per audited slug). ``re_audit`` forces
    already-audited slugs back in (CLI flag --re-audit).
    ``log_fn`` (optional callable taking one line) receives the
    fixed-format shortlist log (stage headers, one line per
    candidate evaluated, summary line) for the GUI job log. The
    CLI never passes it, so CLI output is unchanged.

    Dict result: {"category", "count", "file", "picks": [...],
    "skipped": [...], "flags", "pages_scanned", "evaluated",
    "queue_command"}. flags gains "dedupe_skipped" (count),
    "dedupe_reaudit" (kept picks that are re-audits on a new version),
    "dedupe_unknown" (kept picks whose latest version could not be
    fetched) and "dedupe_skipped_all" (True when every candidate was
    skipped by dedupe and the shortlist is empty).
    """
    if category not in CATEGORIES:
        raise ValueError(_t("category_not_known_s_choose_s", 'category not known: %s (choose: %s)')
                         % (category, ", ".join(CATEGORY_ORDER)))
    if count < 1:
        raise ValueError(_t("count_must_be_at_least_1", 'count must >= 1'))
    if focus is None:
        try:
            from . import settings as _settings_mod
            focus = _settings_mod.load_focus()
        except Exception:
            focus = None
    if log_fn is not None:
        log_fn("[shortlist] stage: gather — category %s, count %d, "
               "kind %s" % (category, count, kind))
    state = load_state(hunt_dir)
    # Over-gather by a small margin: dedupe below may skip picks, and
    # the freed slots are backfilled from the pool — without extra
    # candidates there would be nothing to backfill from. Surplus
    # candidates stay in state as fresh records for the next run.
    evaluated, pages_scanned = gather_candidates(
        category, kind, count + 5, fetch_fn=fetch_fn, query_fn=query_fn,
        state=state, max_evaluate=max_evaluate, max_pages=max_pages,
        log_fn=log_fn)
    if log_fn is not None:
        # The dedupe below fetches the latest version for every
        # audited pick (one WP.org call each) — silent without this.
        log_fn("[shortlist] stage: dedupe — %d evaluated, checking "
               "against audit history" % len(evaluated))
    if history is None:
        history = read_audit_history(audits_dir)
    # Dedupe with backfill: a skipped pick frees its slot for the next
    # best candidate from the pool, so the shortlist still fills up.
    # Bounded rounds — each round either fills the shortlist or
    # exhausts the pool.
    kept = []
    skipped_all = []
    excluded = set()
    flags = {"used_fallback": False, "used_pending": False,
             "used_reaudit": False, "exhausted": False}
    for _ in range(5):
        picks, round_flags = select_shortlist(
            category, count - len(kept), state, focus, exclude=excluded)
        for key in flags:
            flags[key] = flags[key] or bool(round_flags.get(key))
        if not picks:
            break
        kept_new, skipped_new = apply_hunt_dedupe(
            picks, history, version_fetch_fn=version_fetch_fn,
            re_audit=re_audit)
        kept.extend(kept_new)
        skipped_all.extend(skipped_new)
        excluded.update(s["slug"] for s in skipped_new)
        excluded.update(p["slug"] for p in kept_new)
        if len(kept) >= count:
            break
        if not skipped_new:
            break  # pool exhausted — nothing more to backfill from
    picks = kept
    # Profile field for every pick (v1.2): records written before
    # v1.2 have no profile — re-detect from slug/name alone (pure,
    # no network) so the shortlist still shows the needed profile.
    try:
        from . import profiles as _profiles_mod
        for _pick in picks:
            _rec = _pick.get("record") or {}
            if not _rec.get("profile"):
                _rec["profile"] = _profiles_mod.detect_profiles(
                    _pick.get("slug"),
                    {"slug": _pick.get("slug"),
                     "name": _rec.get("name")})
    except Exception:
        pass
    flags["dedupe_skipped"] = len(skipped_all)
    flags["dedupe_reaudit"] = sum(
        1 for p in kept
        if (p.get("dedupe_note") or "").startswith("re-audit"))
    flags["dedupe_unknown"] = sum(
        1 for p in kept if p.get("dedupe_unknown_version"))
    flags["dedupe_skipped_all"] = (not picks and bool(skipped_all))
    if log_fn is not None:
        # Fixed-format job log: stage header, one line per candidate
        # evaluated, summary line. Picks that came from the audited
        # (re-audit) pool were never freshly evaluated, so they get
        # their line from the pick record itself.
        log_fn("[shortlist] stage: select — category %s, count %d"
               % (category, count))
        picked = {p.get("slug"): p for p in picks}
        skipped = {s.get("slug"): s for s in skipped_all}
        seen = set()
        for ev in evaluated:
            slug = ev.get("slug")
            if not slug or slug in seen:
                continue
            seen.add(slug)
            if slug in picked:
                source = picked[slug].get("source") or "primary"
                note = picked[slug].get("dedupe_note")
                reason = ("picked from %s" % source) + (
                    " — %s" % note if note else "")
                log_fn(_shortlist_log_line(
                    slug, ev, "PICKED", reason))
            elif slug in skipped:
                log_fn(_shortlist_log_line(
                    slug, ev, "SKIPPED",
                    skipped[slug].get("reason") or "dedupe"))
            else:
                log_fn(_shortlist_log_line(
                    slug, ev, "SKIPPED",
                    "not selected — pool rank below cutoff"))
        for slug, pick in picked.items():
            if slug in seen:
                continue
            seen.add(slug)
            record = pick.get("record") or {}
            note = pick.get("dedupe_note")
            reason = ("picked from %s" % (pick.get("source")
                                          or "re-audit")) + (
                " — %s" % note if note else "")
            log_fn(_shortlist_log_line(slug, record, "PICKED", reason))
        for slug, entry in skipped.items():
            if slug in seen:
                continue
            seen.add(slug)
            log_fn(_shortlist_log_line(
                slug, entry.get("record") or {}, "SKIPPED",
                entry.get("reason") or "dedupe"))
        log_fn("[shortlist] summary: evaluated=%d pages=%d "
               "dedupe_skipped=%d picks=%d"
               % (len(evaluated), pages_scanned,
                  len(skipped_all), len(picks)))
    if flags.get("exhausted") and picks:
        _notify_exhausted(category)

    # Write the shortlist file + ledger status.
    folder = os.path.join(hunt_dir, category)
    os.makedirs(folder, exist_ok=True)
    filename = _next_shortlist_name(hunt_dir, category)
    filepath = os.path.join(folder, filename)
    date_str = _today_str()
    markdown = _render_category_shortlist(
        category, picks, flags, date_str, pages_scanned, len(evaluated),
        skipped=skipped_all)
    with open(filepath, "w", encoding="utf-8") as fh:
        fh.write(markdown)

    # Update state: picks enter the queue (queued) / shortlisted.
    new_status = "shortlisted" if no_queue else "queued"
    for pick in picks:
        record = state["slugs"].get(pick["slug"])
        if record is None:
            continue
        # Re-audit picks: their status returned so queued (will being audited
        # again) — previous audit history is still recorded in
        # shortlists + old audited_at is overwritten when the audit is done.
        record["status"] = new_status
        record["last_shortlist"] = filename
        history = record.get("shortlists") or []
        if filename not in history:
            history.append(filename)
        record["shortlists"] = history
    state["shortlists"].append({
        "file": os.path.join(category, filename),
        "category": category, "kind": kind, "date": date_str,
        "count_requested": count, "count": len(picks),
        "slugs": [p["slug"] for p in picks],
        "used_fallback": bool(flags.get("used_fallback")),
        "used_reaudit": bool(flags.get("used_reaudit")),
        "dedupe_skipped": len(skipped_all),
        "dedupe_skipped_slugs": [s["slug"] for s in skipped_all],
        "re_audit": bool(re_audit),
    })
    save_state(hunt_dir, state)
    with open(os.path.join(folder, STATUS_FILENAME), "w",
              encoding="utf-8") as fh:
        fh.write(_render_status_ledger(category, state))

    slugs = [p["slug"] for p in picks]
    return {"category": category, "kind": kind, "count": len(picks),
            "count_requested": count, "file": filepath,
            "filename": filename, "picks": picks,
            "skipped": skipped_all, "flags": flags,
            "pages_scanned": pages_scanned,
            "evaluated": len(evaluated),
            "queue_command": ("wp-audit queue run " + ",".join(slugs)
                              if slugs else "")}


def mark_audited(slug, kind="plugin", status="audited", severity=None,
                 hunt_dir="hunt"):
    """Update status slug in hunt state after audit done.

    Called (guarded, try/except) from run_full_audit. Only
    update the record that ALREADY exists in state — audit above slug that
    is not a hunt candidate does not pollute state. Return True if
    record updated.
    """
    state = load_state(hunt_dir)
    record = state.get("slugs", {}).get(slug)
    if record is None:
        return False
    record["status"] = status
    if severity:
        record["severity"] = severity
    record["audited_at"] = _today_str()
    save_state(hunt_dir, state)
    return True


# ---------------------------------------------------------------------------
# Interactive (prompt category + count)
# ---------------------------------------------------------------------------

def _prompt_category():
    """Ask for the category interactively; return the category slug."""
    print(_t("choose_category_prompt", 'Choose a category (based on active installs):'))
    for i, key in enumerate(CATEGORY_ORDER, 1):
        band = CATEGORIES[key]
        below = ("  ⚠ below your minimum — choose deliberately"
                 if band["max"] is not None and band["max"] <= _min_installs()
                 else "")
        print("  %d. %-9s %s%s" % (i, key, band["label"], below))
    while True:
        answer = input(_t("category_1_4", "Category [1-4]: ")).strip()
        if answer in CATEGORY_ORDER:
            return answer
        try:
            idx = int(answer)
            if 1 <= idx <= len(CATEGORY_ORDER):
                return CATEGORY_ORDER[idx - 1]
        except ValueError:
            pass
        print(_t("choice_not_known", 'Choice not known — type 1-4 or name category.'))


def _prompt_count():
    """Ask count target (TOTAL in shortlist); return int."""
    print(_t("how_many_targets_prompt", 'How many targets in this shortlist? (TOTAL plugin/themes, not count list)'))
    print(_t("5_10_15_20_custom_free_form_number", "  5 / 10 / 15 / 20 / Custom (free-form number)"))
    while True:
        answer = input(_t("count_prompt", 'Count [5]: ')).strip()
        if not answer:
            return 5
        try:
            n = int(answer)
            if n >= 1:
                return n
        except ValueError:
            pass
        print(_t("enter_a_number", 'Enter a number >= 1 (e.g. 5, 10, 15, 20, or 7).'))


# ---------------------------------------------------------------------------
# Handler CLI `wp-audit hunt`
# ---------------------------------------------------------------------------

def cmd_hunt(args):
    """Handler CLI `wp-audit hunt` (return exit code).

    Mode new (subsystem spec #7):
      wp-audit hunt [--category low|medium|high|critical]
                    [--count N] [--kind plugin|theme] [--no-queue]
                    [--hunt-dir DIR] [--re-audit]
    Without --category/--count and stdin is a tty -> interactive (ask
    category then count). Without a tty -> --category + --count are required.
    Hunt dedupe: slugs already audited at the latest released version
    are skipped (reason listed in the shortlist file); a newer version
    since the last audit makes the slug a re-audit candidate.
    --re-audit forces already-audited slugs back in.
    Mode legacy (seed-based):
      wp-audit hunt --seeds FILE | --slugs a,b,c [--out PATH]
      [--re-audit]
    Subcommand:
      wp-audit hunt status [category]   — show the pool + status
      wp-audit hunt mark <slug> <status> [--severity S]
    """
    # Subcommand prioritized (handled cli.py via rest[0], but
    # also supported if called directly).
    sub = getattr(args, "subcommand", None)
    if sub == "status":
        return _cmd_status(getattr(args, "category", None),
                           getattr(args, "hunt_dir", "hunt") or "hunt")
    if sub == "mark":
        return _cmd_mark(args)

    seeds_file = getattr(args, "seeds", None)
    slugs_arg = getattr(args, "slugs", None)
    if seeds_file or slugs_arg:
        return _cmd_legacy(args)

    category = getattr(args, "category", None)
    count = getattr(args, "count", None)
    kind = getattr(args, "kind", None) or "plugin"
    hunt_dir = getattr(args, "hunt_dir", None) or "hunt"
    no_queue = bool(getattr(args, "no_queue", False))
    re_audit = bool(getattr(args, "re_audit", False))
    # Override focus severity per-run (--severity medium+).
    focus = None
    severity_flag = getattr(args, "severity", None)
    if severity_flag:
        try:
            from . import settings as _settings_mod
            focus = _settings_mod.parse_severity_flag(severity_flag)
        except ValueError as exc:
            print("hunt: %s" % exc)
            return 2

    import sys
    if category is None or count is None:
        if not sys.stdin.isatty():
            print(_t("hunt_need_category_count", 'hunt: need --category and --count (mode non-interactive).'))
            print(_t("hunt_example", 'Example: wp-audit hunt --category high --count 5'))
            return 2
        if category is None:
            category = _prompt_category()
        if count is None:
            count = _prompt_count()
    if category not in CATEGORIES:
        print(_t("hunt_category_not_known_s_choose_s", 'hunt: category not known: %s (choose: %s)')
              % (category, ", ".join(CATEGORY_ORDER)))
        return 2
    if kind not in ("plugin", "theme"):
        print(_t("hunt_kind_not_known_s_plugin_theme", 'hunt: kind not known: %s (plugin/theme)') % kind)
        return 2
    try:
        count = int(count)
        if count < 1:
            raise ValueError
    except (TypeError, ValueError):
        print(_t("hunt_count_must_be_a_number_1", 'hunt: count must be a number >= 1.'))
        return 2

    print(_t("hunt_category_target_kind", "hunt: category %s (%s), %d target, kind=%s ...")
          % (category, CATEGORIES[category]["label"], count, kind))
    try:
        result = build_category_shortlist(
            category, count, kind=kind, hunt_dir=hunt_dir,
            no_queue=no_queue, focus=focus, re_audit=re_audit)
    except Exception as exc:
        print(_t("hunt_failed_s", 'hunt failed: %s') % exc)
        return 1
    print(_t("shortlist_written_to_s", 'Shortlist written to %s') % result["file"])
    print(_t("hunt_target_counts", 'Target: %d / %d requested (page popular read: %d, candidate evaluated: %d)')
          % (result["count"], result["count_requested"],
             result["pages_scanned"], result["evaluated"]))
    if result["flags"].get("dedupe_skipped"):
        print(_t("dedupe_already_audited_at_the_latest_ver", "Dedupe: %d already audited at the latest version — "
              "skipped (see the shortlist file); use --re-audit to "
              "include them anyway.")
              % result["flags"]["dedupe_skipped"])
    if result["flags"].get("dedupe_reaudit"):
        print(_t("dedupe_re_audit_candidate_s_with_a_new_v", "Dedupe: %d re-audit candidate(s) with a new version "
              "since the last audit.")
              % result["flags"]["dedupe_reaudit"])
    if result["flags"].get("dedupe_unknown"):
        print(_t("dedupe_candidate_s_included_with_unknown", "Dedupe: %d candidate(s) included with unknown latest "
              "version (fetch failed) — verify at audit time.")
              % result["flags"]["dedupe_unknown"])
    if not result["picks"] and result["flags"].get("dedupe_skipped"):
        print(_t("nothing_new_to_audit_in_this_category_ev", "Nothing new to audit in this category — every candidate "
              "was already audited at the latest version."))
    for i, pick in enumerate(result["picks"], 1):
        r = pick["record"]
        flag = ""
        if r.get("below_min_installs", r.get("below_100k")):
            flag += " ⚠ BELOW MINIMUM"
        if pick["source"] != "primary":
            flag += " [%s]" % pick["source"].upper()
        print("%d. %s (`%s`) — %s installs, %s patched, %s, %s%s"
              % (i, r.get("name") or pick["slug"], pick["slug"],
                 r.get("installs") if r.get("installs") is not None
                 else "?",
                 r.get("patched") if r.get("patched") is not None
                 else "?",
                 (r.get("classification") or "?").upper(),
                 r.get("version") or "?", flag))
    if result["flags"].get("used_fallback"):
        print(_t("note_fallback_pool_used", 'Note: fallback pool used (primary not enough) — see the reason for each entry in the shortlist file.'))
    if result["flags"].get("exhausted"):
        print(_t("note_shortlist_this_re_audit", "Note: %s (shortlist this RE-AUDIT).")
              % _exhausted_text())
    if result["queue_command"]:
        print(_t("queue_for_audit", 'Queue for audit:'))
        print("  %s" % result["queue_command"])
    return 0


def _cmd_status(category, hunt_dir):
    """Show the pool + status per category (or one category)."""
    state = load_state(hunt_dir)
    cats = [category] if category else CATEGORY_ORDER
    for cat in cats:
        if cat not in CATEGORIES:
            print(_t("category_not_known_s", "category not known: %s") % cat)
            return 2
        rows = [(s, r) for s, r in state.get("slugs", {}).items()
                if r.get("category") == cat]
        primary_avail = sum(1 for _, r in rows
                            if r.get("pool") == "primary"
                            and r.get("status") == "candidate")
        fallback_avail = sum(1 for _, r in rows
                             if r.get("pool") == "fallback"
                             and r.get("status") == "candidate")
        audited = sum(1 for _, r in rows
                      if r.get("status") in _AUDITED_STATUSES)
        queued = sum(1 for _, r in rows
                     if r.get("status") in ("queued", "shortlisted"))
        print(_t("hunt_pool_stats_fmt", '%s (%s): %d recorded | primary available: %d | fallback available: %d | queue: %d | already audited: %d')
              % (cat, CATEGORIES[cat]["label"], len(rows),
                 primary_avail, fallback_avail, queued, audited))
        for slug, r in sorted(rows, key=lambda sr: _rank_key(sr[1])):
            print("  %-28s %-11s %-8s %-6s %s installs"
                  % (slug, r.get("status") or "?",
                     r.get("pool") or "?",
                     (r.get("classification") or "?").upper(),
                     r.get("installs") if r.get("installs") is not None
                     else "?"))
    return 0


def _cmd_mark(args):
    """Set a slug's status manually: hunt mark <slug> <status>."""
    slug = getattr(args, "slug", None)
    status = getattr(args, "status", None)
    severity = getattr(args, "severity", None)
    hunt_dir = getattr(args, "hunt_dir", None) or "hunt"
    allowed = ("candidate", "shortlisted", "queued", "audited",
               "clean", "finding")
    if not slug or status not in allowed:
        print(_t("hunt_mark_usage", 'hunt mark: use `wp-audit hunt mark <slug> <candidate|shortlisted|queued|audited|clean|finding> [--severity low|medium|high|critical|zero-day]`'))
        return 2
    state = load_state(hunt_dir)
    record = state.get("slugs", {}).get(slug)
    if record is None:
        print(_t("hunt_mark_not_recorded", 'hunt mark: `%s` not yet recorded in hunt state.') % slug)
        return 1
    record["status"] = status
    if severity:
        record["severity"] = severity
    if status in _AUDITED_STATUSES:
        record["audited_at"] = _today_str()
    save_state(hunt_dir, state)
    print(_t("hunt_mark", "hunt mark: `%s` -> %s%s")
          % (slug, status, (" (%s)" % severity) if severity else ""))
    return 0


# ---------------------------------------------------------------------------
# Mode legacy (seed-based, spec #2) — kept
# ---------------------------------------------------------------------------

def _render_shortlist(results, ranked, date_str, skipped=None):
    """Render markdown shortlist style shortlist-6.md."""
    lines = [
        "# Patchstack Hunt — Shortlist (wp-audit hunt)",
        "",
        _t("built_research_only_no_downloads_no_audi", "Built: %s. Research only — no downloads, no audits, no "
        "submissions, no vendor contact.") % date_str,
        _banner_rules_text(),
        "",
        _t("theme_cold_quiet_target_with_history_pat", "**Theme: COLD (quiet).** Target with history Patchstack "
        "thin (patched < %d), without security-fix release and without "
        "disclosure cluster in the last %d days. Re-verify fresh at "
        "audit time — versions move fast.") % (_max_patched(), _quiet_days()),
        "",
        _t("exclusions_audited_reported_or_ruled_out", "## Exclusions (audited, reported, or ruled out)"),
        "",
        (", ".join(sorted(EXCLUDED_SLUGS)) + "." if EXCLUDED_SLUGS
         else "(none — audited slugs are tracked per user in hunt/state.json)"),
        "",
        _t("ranked_list", "## Ranked list"),
        "",
    ]
    if not ranked:
        lines.append(_t("no_candidates_passed_cold_filter", 'No candidates passed the COLD filter from the given seed — see the evaluation table in below for its reason.'))
        lines.append("")
    else:
        lines.append("| # | Plugin | Installs | Latest version | "
                     "Patchstack present/patched | VDP | Why it's COLD |")
        lines.append("|---|--------|----------|----------------|----------------"
                     "---------------|-----|---------------|")
        for i, item in enumerate(ranked, 1):
            lines.append("| %d | %s (`%s`) | %s | %s | %s / %s | %s | %s |"
                         % (i, item["name"], item["slug"],
                            item["installs"] if item["installs"] is not None
                            else "?",
                            item["version"],
                            item.get("total_bugs", "?"), item["patched"],
                            item["vdp"],
                            "; ".join(item["reasons"])))
        lines.append("")
    lines.append(_t("evaluation_each_seed", '## Evaluation each seed (including that failed filter)'))
    lines.append("")
    lines.append(_t("seed_table_header", '| Slug | Installs | Patched | VDP | Passed? | Reason |'))
    lines.append("|------|----------|---------|-----|--------|--------|")
    for item in results:
        lines.append("| `%s` | %s | %s | %s | %s | %s |"
                     % (item["slug"],
                        item["installs"] if item["installs"] is not None
                        else "?",
                        item["patched"] if item["patched"] is not None
                        else "?",
                        item["vdp"],
                        _t("yes", "YES") if item["passed"] else _t("no", "NO"),
                        "; ".join(item["reasons"])))
    lines.append("")
    if skipped:
        lines.append(_t("skipped_by_hunt_dedupe", "## Skipped by hunt dedupe"))
        lines.append("")
        lines.append("Already audited at the latest released version — "
                     "no new version, no re-audit. Use `--re-audit` to "
                     "include them anyway.")
        lines.append("")
        for item in skipped:
            lines.append("- **%s** (`%s`): %s"
                         % (item["record"].get("name") or item["slug"],
                            item["slug"], item["reason"]))
        lines.append("")
    lines.append(_t("rejected_this_round", "## Rejected this round"))
    lines.append("")
    for item in results:
        if not item["passed"]:
            lines.append("- **%s** (`%s`): %s"
                         % (item["name"], item["slug"],
                            "; ".join(item["reasons"])))
    for item in results:
        for warning in item["warnings"]:
            lines.append("- Warning %s: %s" % (item["slug"], warning))
    lines.append("")
    lines.append(_t("workflow_reminder_one_plugin_per_run", "## Workflow reminder (one-plugin-per-run)"))
    lines.append("")
    lines.append("Audit ONE plugin per run, full audit (static + dynamic "
                 "lab PoC, or manual PoC in Indonesian if blocked), "
                 "report it, then STOP and wait for The user's go-ahead "
                 "before the next plugin.")
    lines.append("")
    return "\n".join(lines)


def build_shortlist(seed_slugs, out_path, fetch_fn=None,
                    audits_dir="audits", re_audit=False, history=None):
    """Build a shortlist from a seed slug; write markdown; return the dict.

    ``seed_slugs`` list slug (if empty, use DEFAULT_SEEDS).
    ``fetch_fn(slug)`` -> {"meta":..., "patchstack":..., "cves":...};
    by default uses wpaudit.fetch. ``out_path`` destination markdown file
    (directory created if needed). Hunt dedupe applies to the ranked
    list the same way as in the category flow (audit history from
    ``audits_dir``; the already-fetched seed version is the latest
    version, so no extra fetch is needed); ``re_audit`` forces
    already-audited slugs back in. ``history`` injects a pre-read
    history dict (tests).

    Dict result: {"date", "seeds", "ranked": [...], "rejected": [...],
    "skipped": [...], "out_path"} — ranked ordered patched naik,
    installs drops.
    """
    seeds = list(seed_slugs) if seed_slugs else list(DEFAULT_SEEDS)
    fetch_fn = fetch_fn or _default_fetch
    results = []
    for slug in seeds:
        slug = slug.strip()
        if not slug:
            continue
        try:
            data = fetch_fn(slug)
        except Exception as exc:  # fetch failed total for seed this
            data = {"meta": {"slug": slug, "error": str(exc)},
                    "patchstack": {}, "cves": []}
        results.append(_evaluate_seed(slug, data))

    ranked = [r for r in results if r["passed"]]
    # COLD ranking: patched fewest first, then largest installs.
    ranked.sort(key=lambda r: (r["patched"] if r["patched"] is not None
                               else 999,
                               -(r["installs"] or 0)))
    rejected = [r for r in results if not r["passed"]]
    # Hunt dedupe: the seed version already fetched IS the latest
    # version, so the version lookup costs no extra call.
    if history is None:
        history = read_audit_history(audits_dir)
    versions = {r["slug"]: r.get("version") for r in results}
    dedupe_picks = [{"slug": r["slug"], "record": r, "source": "primary"}
                    for r in ranked]
    kept, skipped = apply_hunt_dedupe(
        dedupe_picks, history,
        version_fetch_fn=lambda slug, kind="plugin": versions.get(slug),
        re_audit=re_audit)
    ranked = [p["record"] for p in kept]
    for pick in kept:
        if pick.get("dedupe_note"):
            item = pick["record"]
            item["reasons"] = (list(item.get("reasons") or [])
                               + [pick["dedupe_note"]])
    date_str = _today_str()
    markdown = _render_shortlist(results, ranked, date_str, skipped=skipped)
    if out_path:
        directory = os.path.dirname(os.path.abspath(out_path))
        os.makedirs(directory, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(markdown)
    return {"date": date_str, "seeds": seeds, "ranked": ranked,
            "rejected": rejected, "skipped": skipped,
            "out_path": out_path}


def _read_seeds_file(path):
    """Read seeds from a file (one slug per line, '#' = comment)."""
    slugs = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                slugs.append(line.split()[0])
    return slugs


def _cmd_legacy(args):
    """Path legacy: --seeds FILE or --slugs a,b,c."""
    seeds = list(DEFAULT_SEEDS)
    seeds_file = getattr(args, "seeds", None)
    slugs_arg = getattr(args, "slugs", None)
    if seeds_file:
        try:
            seeds = _read_seeds_file(seeds_file)
        except OSError as exc:
            print(_t("hunt_cannot_read_s_s", 'hunt: cannot read %s: %s') % (seeds_file, exc))
            return 1
    elif slugs_arg:
        seeds = [s.strip() for s in slugs_arg.split(",") if s.strip()]
    out_path = getattr(args, "out", None) or "shortlist-wp-audit.md"
    re_audit = bool(getattr(args, "re_audit", False))
    print(_t("hunt_evaluating_seeds", 'hunt: evaluating %d seeds (COLD filter) ...') % len(seeds))
    result = build_shortlist(seeds, out_path, re_audit=re_audit)
    print(_t("shortlist_written_to_s", 'Shortlist written to %s') % out_path)
    print(_t("passed_seeds_count", 'Passed: %d / %d seed') % (len(result["ranked"]), len(seeds)))
    for i, item in enumerate(result["ranked"], 1):
        print("%d. %s (`%s`) — %s installs, %s patched, v%s"
              % (i, item["name"], item["slug"], item["installs"],
                 item["patched"], item["version"]))
    for item in result["rejected"]:
        print("   x %s: %s" % (item["slug"], "; ".join(item["reasons"])))
    for item in result.get("skipped") or []:
        print("   dedupe skip %s: %s" % (item["slug"], item["reason"]))
    return 0


if __name__ == "__main__":
    # Demo: 3 seed real (without writing file if called directly
    # from module — write to /tmp so that not pollute repo).
    import sys
    _seeds = sys.argv[1:] or ["cookie-notice", "tablepress", "redirection"]
    _result = build_shortlist(_seeds, "/tmp/shortlist-demo.md")
    print("Passed: %d, rejected: %d"
          % (len(_result["ranked"]), len(_result["rejected"])))
    for _item in _result["ranked"]:
        print("  OK  %s (%s installs, %s patched)"
              % (_item["slug"], _item["installs"], _item["patched"]))
    for _item in _result["rejected"]:
        print("  NO %s: %s" % (_item["slug"],
                                   "; ".join(_item["reasons"])))
