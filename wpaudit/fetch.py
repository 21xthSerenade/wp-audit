"""wp-audit — fetch stage: wordpress.org metadata, Patchstack, CVE.

All functions here only READ public data. Nothing touches the lab
or live sites. One source failing (e.g. a broken Patchstack scrape
or NVD rate limit) is recorded in the result dict, not raised as an
exception — the audit must still be able to continue with status "not confirmed".
"""

import html
import json
import os
import re
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from . import config
from .utils import http_get

# Security keywords in the latest release changelog (changelog trap:
# Patchstack may lag behind in recording the newest security release).
_SECURITY_WORDS = config.SECURITY_CHANGELOG_KEYWORDS


# ---------------------------------------------------------------------------
# WordPress.org API v1.2
# ---------------------------------------------------------------------------

def _wporg_info(base_url, action, slug):
    """Call the wordpress.org info API (GET first, POST when GET fails).

    Return the raw JSON result dict, or {"error": ...} on failure.
    """
    # GET: request[slug] parameter in the query string.
    query = urllib.parse.urlencode({"action": action, "request[slug]": slug})
    status, body = http_get(base_url + "?" + query, timeout=config.HTTP_TIMEOUT)
    data = None
    if status == 200:
        try:
            data = json.loads(body)
        except ValueError:
            data = None
    if not isinstance(data, dict) or data.get("slug") != slug:
        # GET failed / did not return the requested slug — try POST,
        # because API 1.2 officially takes request as POST fields.
        post_body = urllib.parse.urlencode(
            {"action": action, "request[slug]": slug}
        ).encode("utf-8")
        req = urllib.request.Request(
            base_url,
            data=post_body,
            headers={
                "User-Agent": config.USER_AGENT,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=config.HTTP_TIMEOUT) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception as exc:
            return {"error": "wordpress.org %s failed (GET %s, POST %s): %s"
                    % (action, status, "failed", exc)}
    if not isinstance(data, dict):
        return {"error": "wordpress.org %s: response is not a JSON object" % action}
    if data.get("error"):
        return {"error": "wordpress.org: %s" % data["error"]}
    return data


def _normalize_meta(raw, kind):
    """Filter the fields the audit uses from the raw wordpress.org response."""
    sections = raw.get("sections") or {}
    if not isinstance(sections, dict):
        sections = {}
    changelog = sections.get("changelog") or ""
    # A changelog can be HTML — strip tags so keywords are easy to find.
    changelog_text = re.sub(r"<[^>]+>", " ", changelog)
    changelog_text = re.sub(r"\s+", " ", changelog_text).strip()
    # Names from wordpress.org can contain HTML entities (e.g.
    # &#8211;) — decode so they display cleanly in reports.
    name = raw.get("name")
    if isinstance(name, str):
        name = html.unescape(re.sub(r"<[^>]+>", " ", name)).strip()
    return {
        "kind": kind,
        "slug": raw.get("slug"),
        "name": name,
        "version": raw.get("version"),
        "author": raw.get("author"),
        "requires": raw.get("requires"),
        "tested": raw.get("tested"),
        "requires_php": raw.get("requires_php"),
        "active_installs": raw.get("active_installs"),
        "last_updated": raw.get("last_updated"),
        "download_link": raw.get("download_link"),
        "homepage": raw.get("homepage"),
        "changelog": changelog_text,
        "error": raw.get("error"),
    }


def fetch_plugin(slug):
    """Plugin metadata from the wordpress.org API v1.2 (including download_link)."""
    raw = _wporg_info(config.WPORG_PLUGIN_API, "plugin_information", slug)
    if raw.get("error"):
        return {"kind": "plugin", "slug": slug, "error": raw["error"]}
    return _normalize_meta(raw, "plugin")


def fetch_theme(slug):
    """Theme metadata from the wordpress.org API v1.2 (same as fetch_plugin)."""
    raw = _wporg_info(config.WPORG_THEME_API, "theme_information", slug)
    if raw.get("error"):
        return {"kind": "theme", "slug": slug, "error": raw["error"]}
    return _normalize_meta(raw, "theme")


def query_popular(kind="plugin", page=1, per_page=50, browse="popular"):
    """List of popular plugins/themes from the wordpress.org API v1.2.

    Used by `wp-audit hunt` to collect candidates in one installs band.
    Returns a list of dicts {slug, name, version,
    active_installs, last_updated} (may be empty on failure — the caller
    decides continue/stop, do NOT raise).

    The query API (action query_plugins / query_themes) returns
    {"plugins": [...]} / {"themes": [...]}; each item already carries
    slug + active_installs + last_updated.
    """
    base = (config.WPORG_PLUGIN_API if kind == "plugin"
            else config.WPORG_THEME_API)
    action = ("query_plugins" if kind == "plugin" else "query_themes")
    key = ("plugins" if kind == "plugin" else "themes")
    query = urllib.parse.urlencode({
        "action": action,
        "request[browse]": browse,
        "request[per_page]": per_page,
        "request[page]": page,
    })
    status, body = http_get(base + "?" + query, timeout=config.HTTP_TIMEOUT)
    data = None
    if status == 200:
        try:
            data = json.loads(body)
        except ValueError:
            data = None
    if not isinstance(data, dict) or not isinstance(data.get(key), list):
        # GET failed — try POST (API 1.2 officially takes POST fields).
        post_body = urllib.parse.urlencode({
            "action": action,
            "request[browse]": browse,
            "request[per_page]": per_page,
            "request[page]": page,
        }).encode("utf-8")
        req = urllib.request.Request(
            base,
            data=post_body,
            headers={
                "User-Agent": config.USER_AGENT,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req,
                                       timeout=config.HTTP_TIMEOUT) as resp:
                data = json.loads(resp.read().decode("utf-8",
                                                     errors="replace"))
        except Exception:
            return []
    items = data.get(key) if isinstance(data, dict) else None
    if not isinstance(items, list):
        return []
    out = []
    for item in items:
        if not isinstance(item, dict) or not item.get("slug"):
            continue
        item_name = item.get("name") or item.get("slug")
        if isinstance(item_name, str):
            item_name = html.unescape(
                re.sub(r"<[^>]+>", " ", item_name)).strip()
        out.append({
            "slug": item.get("slug"),
            "name": item_name,
            "version": item.get("version"),
            "active_installs": item.get("active_installs"),
            "last_updated": item.get("last_updated"),
        })
    return out


# ---------------------------------------------------------------------------
# Patchstack Vulnerability Database (scrape — NO public API)
# ---------------------------------------------------------------------------

# Entry links on a Patchstack plugin/theme page look like:
#   /database/wordpress/plugin/<slug>/vulnerability/<slugified-title>
# The link text carries title + affected versions + publication date, e.g.
#   "Contributor+ Stored XSS vulnerability < 4.3.6 11/11/2026"
#   "Race Condition vulnerability 11.0.0-11.2.2 13/11/2026"
#   "Shop Manager+ Customer Password Disclosure vulnerability < 11.3.1 1 day ago"
# The list page shows the full history (checked: 51/51 entries for
# Elementor, 50/50 for WooCommerce) — no pagination was observed, but
# the caller still compares the parsed count against present+patched
# and flags entries_partial when they disagree.
_ANCHOR_RE = re.compile(
    r'<a\s[^>]*?href="([^"]+)"[^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL)
_ENTRY_HREF_RE = re.compile(
    r"/database/wordpress/(?:plugin|theme)/[^/\"?#]+/vulnerability/"
    r"[^/\"?#]+", re.IGNORECASE)
_ENTRY_DATE_RE = re.compile(
    r"(\d{1,2}/\d{1,2}/\d{4}"
    r"|\d+\s+(?:day|days|hour|hours|week|weeks|month|months)\s+ago"
    r"|just now|yesterday)\s*$", re.IGNORECASE)
_ENTRY_VERSION_RE = re.compile(
    r"(<=|>=|<|>|≤|≥)?\s*"
    r"(\d+(?:\.\d+){0,3}(?:\s*-\s*\d+(?:\.\d+){0,3})?)\s*$")
_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)


def _parse_patchstack_entry_text(text, url):
    """Parse one Patchstack history entry's link text.

    Returns a dict {title, class, affected, date, url, cve_id} or None
    when the text carries neither an affected version nor a date —
    such a link is not recognizably a history entry, so it is skipped
    rather than guessed at.
    """
    text = html.unescape(re.sub(r"<[^>]+>", " ", text or ""))
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return None
    cve_match = _CVE_ID_RE.search(text)
    cve_id = cve_match.group(0).upper() if cve_match else None
    # A trailing "(CVE-...)" reference sits after the date — drop it
    # before the date/version are stripped from the end.
    if cve_id:
        text = re.sub(r"\(\s*%s\s*\)\s*$" % re.escape(cve_id), "",
                      text, flags=re.IGNORECASE).strip()
    date = ""
    m = _ENTRY_DATE_RE.search(text)
    if m:
        date = m.group(1)
        text = text[:m.start()].strip()
    affected = ""
    m = _ENTRY_VERSION_RE.search(text)
    if m:
        operator = (m.group(1) or "").replace("≤", "<=").replace("≥", ">=")
        affected = (operator + m.group(2)).strip()
        text = text[:m.start()].strip()
    if not affected and not date:
        return None
    title = text
    return {
        "title": title,
        "class": title,
        "affected": affected,
        "date": date,
        "url": url,
        "cve_id": cve_id,
    }


def parse_patchstack_entries(html_text, slug, kind="plugin"):
    """Parse the vulnerability-history entries off a Patchstack DB page.

    Pure function (no network) — takes the raw page HTML, returns a list
    of entry dicts {title, class, affected, date, url, cve_id}, in page
    order (newest first), deduplicated by entry URL. Links that are not
    vulnerability entries are ignored; a link text with no version and
    no date is skipped, never invented. Returns [] when the page has no
    recognizable entry links (markup may have changed) — the caller
    must fall back to count-only and say so.
    """
    if not html_text:
        return []
    base = "https://patchstack.com"
    entries = []
    seen = set()
    for href, inner in _ANCHOR_RE.findall(html_text):
        if not _ENTRY_HREF_RE.search(href):
            continue
        url = urllib.parse.urljoin(base, href.strip())
        if url in seen:
            continue
        entry = _parse_patchstack_entry_text(inner, url)
        if entry is None:
            continue
        seen.add(url)
        entries.append(entry)
    return entries


def fetch_patchstack(slug, kind="plugin"):
    """Scrape the Patchstack DB page for one plugin/theme.

    WARNING: Patchstack provides NO public API, so this function relies
    on their page HTML patterns. This scraper is FRAGILE — when
    Patchstack changes markup, the present/patched counts and VDP status
    can be wrong or missing. Therefore:
      - when the scrape fails, return a dict with an "error" key and
        vdp_status "not confirmed" — do NOT crash, let the audit continue
        and record the status as unconfirmed;
      - NEVER guess the VDP status from missing data.

    Returns a dict: slug, kind, url, present (int|None),
    patched (int|None), vdp_status ("active"|"none"|"not confirmed"),
    entries (list of {title, class, affected, date, url, cve_id} parsed
    from the vulnerability-history list), entries_partial (True when the
    page lists fewer entries than present+patched — the rest may be
    paginated or hidden), entries_error (when the entry list could not
    be parsed at all — the duplicate check then falls back to
    count-only), error (when present).
    """
    if kind == "theme":
        url = config.PATCHSTACK_THEME_URL.format(slug=slug)
    else:
        url = config.PATCHSTACK_PLUGIN_URL.format(slug=slug)
    result = {
        "slug": slug,
        "kind": kind,
        "url": url,
        "present": None,
        "patched": None,
        "vdp_status": "not confirmed",
        "entries": [],
        "entries_partial": False,
    }
    status, html = http_get(url, timeout=config.HTTP_TIMEOUT)
    if status == 0:
        result["error"] = "Patchstack unreachable: %s" % html
        return result
    if status == 404:
        result["error"] = "Patchstack: page %s not found (404) — " \
            "plugin/theme may not be in their database yet" % url
        return result
    if status != 200:
        result["error"] = "Patchstack: HTTP %s" % status
        return result

    text = re.sub(r"<[^>]+>", " ", html)          # strip HTML tags
    text = re.sub(r"\s+", " ", text)              # tidy whitespace
    # Vulnerability count: the page shows "N present M patched" near
    # the plugin title. This paired pattern is tried first, because a
    # loose pattern ("N vulnerabilities") risks catching other numbers —
    # e.g. a year from a date in the history table ("15/05/2007
    # Vulnerabilities" was once read as present=2007).
    m = re.search(r"(\d[\d,]*)\s+present\s+(\d[\d,]*)\s+patched",
                  text, re.IGNORECASE)
    if m:
        try:
            result["present"] = int(m.group(1).replace(",", ""))
            result["patched"] = int(m.group(2).replace(",", ""))
        except ValueError:
            pass
    if result["present"] is None:
        m = re.search(r"(\d[\d,]*)\s+present", text, re.IGNORECASE)
        if m:
            try:
                result["present"] = int(m.group(1).replace(",", ""))
            except ValueError:
                pass
    if result["patched"] is None:
        m = re.search(r"(\d[\d,]*)\s+patched", text, re.IGNORECASE)
        if m:
            try:
                result["patched"] = int(m.group(1).replace(",", ""))
            except ValueError:
                pass
    # VDP status: the label appears right after "WordPress Plugin/Theme"
    # in the page header ("WordPress Plugin No VDP ..."). This anchored
    # pattern is used — a free "Active VDP" search across the whole page
    # once gave a false positive because the footer menu contains the
    # phrase "Active VDP directory".
    m = re.search(r"WordPress\s+(?:Plugin|Theme)\s+(No\s+VDP|Active\s+VDP)",
                  text, re.IGNORECASE)
    if m:
        label = re.sub(r"\s+", " ", m.group(1)).lower()
        result["vdp_status"] = "active" if label == "active vdp" else "none"
    # Vulnerability-history entries: the actual list, not just the counts.
    # Parsed from the raw HTML (anchors), before the text was stripped.
    entries = parse_patchstack_entries(html, slug, kind=kind)
    result["entries"] = entries
    total = (result["present"] or 0) + (result["patched"] or 0)
    if entries and total and len(entries) < total:
        # The page lists fewer entries than the recorded counts — the
        # rest may be paginated or hidden. Say so; do not pretend the
        # list is complete.
        result["entries_partial"] = True
    if not entries and total:
        result["entries_error"] = (
            "Patchstack: entry list could not be parsed from the page "
            "HTML (%d recorded entries) — markup may have changed; "
            "duplicate check falls back to counts only" % total)
    # When no pattern matches, stay "not confirmed" — do not guess.
    if result["present"] is None and result["patched"] is None \
            and result["vdp_status"] == "not confirmed":
        result["error"] = "Patchstack: scrape pattern does not match the " \
            "current page HTML — counts & VDP status unconfirmed " \
            "(markup may have changed)"
    return result


# ---------------------------------------------------------------------------
# CVE history: NVD (+ WPScan when a token exists)
# ---------------------------------------------------------------------------

def _nvd_cvss(vuln):
    """Get the CVSS 3.1 score from one NVD entry (when present)."""
    metrics = vuln.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData") or {}
            return data.get("baseScore")
    return None


def _fetch_nvd(slug):
    """Search CVEs in NVD API v2 by keyword = slug.

    Without an API key, NVD limits to 5 requests / 30 seconds — on 403/429,
    return a list with one dict {"error": ...} with a clear message, so the
    caller knows the data is incomplete (not "no CVEs"). With a key in env
    NVD_API_KEY, the limit rises and the header is sent.
    """
    params = {"keywordSearch": slug, "resultsPerPage": 50}
    url = config.NVD_API_BASE + "?" + urllib.parse.urlencode(params)
    headers = {}
    api_key = os.environ.get("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    status, body = http_get(url, timeout=config.HTTP_TIMEOUT, headers=headers)
    if status in (403, 429):
        return [{"error": "NVD rate limit / access denied (HTTP %s). "
                          "Without an API key NVD limits to 5 requests/30 seconds; "
                          "wait a moment then retry, or set env "
                          "NVD_API_KEY." % status}]
    if status == 0:
        return [{"error": "NVD unreachable: %s" % body}]
    if status != 200:
        return [{"error": "NVD: HTTP %s" % status}]
    try:
        data = json.loads(body)
    except ValueError:
        return [{"error": "NVD: response is not JSON"}]
    out = []
    for item in data.get("vulnerabilities") or []:
        cve = item.get("cve") or {}
        desc = ""
        for d in cve.get("descriptions") or []:
            if d.get("lang") == "en":
                desc = d.get("value") or ""
                break
        out.append({
            "id": cve.get("id"),
            "published": cve.get("published"),
            "description": desc,
            "cvss": _nvd_cvss(cve),
            "source": "nvd",
        })
    return out


def _fetch_wpscan(slug, kind, token):
    """Search WPScan API v3 entries — only when a token is given.

    A token is NEVER required: without one this function returns an empty
    list and the audit still runs with NVD data only.
    """
    base = config.WPSCAN_PLUGIN_URL if kind == "plugin" \
        else config.WPSCAN_THEME_URL
    url = base.format(slug=slug)
    headers = {"Authorization": "Token token=%s" % token}
    status, body = http_get(url, timeout=config.HTTP_TIMEOUT, headers=headers)
    if status in (401, 403):
        return [{"error": "WPScan: token rejected (HTTP %s) — check WPSCAN_TOKEN"
                          % status}]
    if status == 404:
        return []  # slug not in WPScan — not an error
    if status == 0:
        return [{"error": "WPScan unreachable: %s" % body}]
    if status != 200:
        return [{"error": "WPScan: HTTP %s" % status}]
    try:
        data = json.loads(body)
    except ValueError:
        return [{"error": "WPScan: response is not JSON"}]
    out = []
    for vuln in data.get("vulnerabilities") or []:
        # Primary ID: CVE from references when present, otherwise the WPScan ID.
        cve_id = None
        for ref in vuln.get("references") or []:
            m = re.search(r"CVE-\d{4}-\d+", ref.get("url") or "",
                          re.IGNORECASE)
            if m:
                cve_id = m.group(0).upper()
                break
        out.append({
            "id": cve_id or ("wpscan-%s" % vuln.get("id")),
            "published": vuln.get("published_date"),
            "description": vuln.get("title") or "",
            "cvss": (vuln.get("cvss") or {}).get("score"),
            "source": "wpscan",
            "fixed_in": vuln.get("fixed_in"),
        })
    return out


def fetch_cve_history(slug, token=None, kind="plugin"):
    """CVE history: NVD always, WPScan only when a token is available.

    The token comes from the argument, or from env WPSCAN_TOKEN when empty.
    Returns a list of dicts {id, published, description, cvss, source}.
    When one source fails, its entry is an {"error": ...} inside the list
    so the caller knows the data is incomplete.
    """
    token = token or os.environ.get("WPSCAN_TOKEN")
    results = _fetch_nvd(slug)
    if token:
        results.extend(_fetch_wpscan(slug, kind, token))
    return results


# ---------------------------------------------------------------------------
# Freshness gate — warnings before the audit starts
# ---------------------------------------------------------------------------

def _parse_last_updated(value):
    """Parse a wordpress.org last_updated date (several formats)."""
    if not value:
        return None
    value = value.strip()
    for fmt in ("%Y-%m-%d %I:%M%p %Z", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    # Fallback: take the first 10 characters YYYY-MM-DD when they match.
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", value)
    if m:
        try:
            return datetime(int(m.group(1)), int(m.group(2)),
                            int(m.group(3)), tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def freshness_gate(meta, ps, exclude_slugs=None):
    """List of target eligibility warnings (hunt rules + strict mode).

    These are WARNINGS, not a hard stop — unless the slug is in exclude_slugs
    (already audited). The final decision stays with the user.
    The exclude_slugs argument: a list of already-audited slugs, supplied
    by the caller (e.g. from the ledger) — this function does NOT read the
    shortlist file itself, to stay deterministic and easy to test.
    """
    warnings = []
    slug = meta.get("slug")
    if meta.get("error"):
        warnings.append("wordpress.org metadata failed to fetch: %s"
                        % meta["error"])
        return warnings  # without metadata, other gates cannot be scored
    if not meta.get("version"):
        warnings.append("latest version cannot be confirmed from "
                        "wordpress.org — the audit must not run before "
                        "the version is confirmed")
    if not meta.get("download_link"):
        warnings.append("no download_link — plugin/theme may be "
                        "closed on wordpress.org (fails the publicly "
                        "available rule)")
    # Age of the latest release (> 3 years = outside the Patchstack window).
    updated = _parse_last_updated(meta.get("last_updated"))
    if updated is None:
        warnings.append("last_updated date unreadable: %r"
                        % meta.get("last_updated"))
    else:
        age_days = (datetime.now(timezone.utc) - updated).days
        if age_days > config.MAX_LAST_UPDATED_DAYS:
            warnings.append("last updated %s (%d days ago, > 3 "
                            "years) — outside the Patchstack eligibility window"
                            % (meta.get("last_updated"), age_days))
    # Changelog trap: the latest release patches security — Patchstack may
    # lag behind in recording it, so that class risks duplicates / already fixed.
    changelog_head = (meta.get("changelog") or "")[:2000].lower()
    hit = [w for w in _SECURITY_WORDS if w in changelog_head]
    if hit:
        warnings.append("latest release changelog contains security words "
                        "(%s) — possibly a security release; check first whether "
                        "the fix is complete before auditing" % ", ".join(hit))
    # Below the user's configured minimum installs = warning (not a
    # hard stop; Patchstack itself accepts >= 100).
    try:
        from .settings import load_min_installs
        _min_installs = load_min_installs()
    except Exception:
        _min_installs = config.MIN_ACTIVE_INSTALLS
    installs = meta.get("active_installs")
    if isinstance(installs, int) and installs < _min_installs:
        warnings.append("active_installs %d < %d (below your hunt "
                        "minimum) — still auditable"
                        % (installs, _min_installs))
    # Patchstack VDP status.
    if isinstance(ps, dict):
        if ps.get("error"):
            warnings.append("Patchstack unconfirmed: %s" % ps["error"])
        elif ps.get("vdp_status") == "none":
            warnings.append("No VDP on Patchstack — Contributor and higher "
                            "roles out of scope; fallback is vendor "
                            "disclosure, not Patchstack")
        elif ps.get("vdp_status") == "not confirmed":
            warnings.append("Patchstack VDP status unconfirmed — "
                            "do not rely on the Contributor role before a "
                            "manual check")
    # Already audited (list supplied by the caller).
    if exclude_slugs and slug in set(exclude_slugs):
        warnings.append("slug %s already audited (exclusion list) — "
                        "skip, do not re-audit without a reason" % slug)
    return warnings
