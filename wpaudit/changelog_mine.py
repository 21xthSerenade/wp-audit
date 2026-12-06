"""wp-audit — changelog mining + silent-fix hunter (spec #11, P0).

Idea: when a vendor quietly fixes a security bug, the changelog often
says "security improvements" or "hardened" without naming a CVE.
That is a lead: the fix itself shows exactly which code was wrong,
and the same bug often survives in a sibling handler or endpoint
(a variant) that the vendor did NOT touch.

Two layers:
  1. mine_changelog() — pure text mining, no network. Splits a
     changelog into per-version sections, flags the versions that
     mention security keywords, and marks a version as a suspected
     silent fix when keywords appear but no CVE id is named.
  2. hunt_silent_fixes() — for each suspected version, diffs it
     against the previous version (DOWNLOADS both zips — never call
     this from VM tests, only on the phone) and runs the variant
     hunter over the security-relevant hunks. Any failure (download,
     diff, variants) is recorded on the lead as a note, never raised.

Changelog input comes from fetch.py: fetch_plugin() returns a dict
with a "changelog" field (plain text, HTML tags already stripped).
"""

import argparse
import json
import os
import re
import shutil
import tempfile

__all__ = [
    "SECURITY_KEYWORDS",
    "CVE_RE",
    "mine_changelog",
    "hunt_silent_fixes",
    "cmd_changelog",
    "register_parser",
]

# Security keywords (spec #11) plus obvious variants. Matching is
# word-based, not plain substring, so "auth" never matches "author".
SECURITY_KEYWORDS = [
    "security", "fixed", "fix", "hardened", "harden", "escape",
    "sanitize", "sanitise", "capability", "permission", "privilege",
    "nonce", "csrf", "xss", "injection", "vulnerability", "vulnerable",
    "auth", "bypass",
    # Obvious variants (same family, worth the same flag).
    "sanitized", "sanitised", "sanitization", "sanitisation",
    "hardening", "escaping", "patched", "fixes", "authorization",
    "authorisation", "authentication", "authenticated", "sqli",
    "ssrf", "idor", "rce", "disclosure", "leak", "validation",
]

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# Generic fix words ("fix", "fixed", "fixes") appear in almost every
# changelog entry — they are worth RECORDING but they alone never make
# a version a silent-fix suspect. A suspect needs at least one STRONG
# (security-specific) keyword; otherwise every routine bugfix release
# would be flagged and the signal would be useless.
_GENERIC_FIX_WORDS = {"fix", "fixed", "fixes"}
STRONG_KEYWORDS = [kw for kw in SECURITY_KEYWORDS
                   if kw not in _GENERIC_FIX_WORDS]

# Per-keyword match patterns (word boundaries, common inflections).
# Keywords without a special entry match as a plain word, optionally
# plural ("permissions" still counts as "permission").
_KEYWORD_PATTERNS = {
    "fix": r"\bfix(?:e[sd]|ing|es)?\b",
    "fixed": r"\bfixed\b",
    "fixes": r"\bfixes\b",
    "auth": r"\bauth(?:entication|orization|orisation|enticated)?\b",
    "sanitize": r"\bsanitiz(?:e|ed|ing|ation)\b",
    "sanitise": r"\bsanitis(?:e|ed|ing|ation)\b",
    "sanitized": r"\bsanitized\b",
    "sanitised": r"\bsanitised\b",
    "sanitization": r"\bsanitization\b",
    "sanitisation": r"\bsanitisation\b",
    "escape": r"\bescap(?:e|ed|ing)\b",
    "escaping": r"\bescaping\b",
    "harden": r"\bharden(?:ed|ing|s)?\b",
    "hardened": r"\bhardened\b",
    "hardening": r"\bhardening\b",
    "vulnerability": r"\bvulnerabilit(?:y|ies)\b",
    "vulnerable": r"\bvulnerable\b",
    "authorization": r"\bauthori[sz]ation\b",
    "authorisation": r"\bauthorisation\b",
    "authentication": r"\bauthentication\b",
    "authenticated": r"\bauthenticated\b",
}
_COMPILED_KEYWORDS = []
for _kw in SECURITY_KEYWORDS:
    _pat = _KEYWORD_PATTERNS.get(_kw)
    if _pat is None:
        _pat = r"\b%s(?:s|es)?\b" % re.escape(_kw)
    _COMPILED_KEYWORDS.append((_kw, re.compile(_pat, re.IGNORECASE)))

# Version headers in a plain-text changelog. WordPress.org changelogs
# usually use "= 1.2.3 =" (mediawiki style); other shapes are covered
# as a fallback. The version part must look like a dotted number so a
# line like "= Changelog =" never becomes a version.
_VERSION_HEADER_RES = (
    re.compile(r"^=+\s*v?(\d+(?:\.\d+){1,3}[A-Za-z0-9.\-]*)\s*=+\s*$",
               re.MULTILINE),
    re.compile(r"^#{1,4}\s*v?(\d+(?:\.\d+){1,3}[A-Za-z0-9.\-]*)\b",
               re.MULTILINE),
    re.compile(r"^[Vv]ersion\s+v?(\d+(?:\.\d+){1,3}[A-Za-z0-9.\-]*)\b",
               re.MULTILINE),
    re.compile(r"^(\d+(?:\.\d+){1,3}[A-Za-z0-9.\-]*)\s*[-–—]\s*\d{4}-\d{2}-\d{2}",
               re.MULTILINE),
)

# diff.py maps a security hunk to one of these change types; each one
# points back at the kind of bug the fix removed, so the variant
# hunter can look for the same pattern elsewhere.
_HUNK_KIND = {
    "cap-check": "missing-cap-check",
    "nonce": "missing-nonce",
    "sanitization": "sink-echo",
    "escaping": "sink-echo",
    "sql": "sink-sql",
}


def _split_versions(changelog_text):
    """Split changelog text into [(version, section_text)].

    Sections come back in file order (newest first for wordpress.org).
    Text before the first version header becomes ("unversioned", ...).
    When no header matches at all, the whole text is one section
    called "unknown".
    """
    text = changelog_text or ""
    headers = []  # (start_index, version)
    for pattern in _VERSION_HEADER_RES:
        for match in pattern.finditer(text):
            headers.append((match.start(), match.group(1)))
        if headers:
            break  # first matching header style wins, no mixing
    if not headers:
        return [("unknown", text)]
    headers.sort()
    # Same start index twice (two patterns matched one line) -> keep
    # the first only.
    seen_starts = set()
    unique = []
    for start, version in headers:
        if start in seen_starts:
            continue
        seen_starts.add(start)
        unique.append((start, version))
    sections = []
    if unique[0][0] > 0:
        head = text[:unique[0][0]].strip()
        if head:
            sections.append(("unversioned", head))
    for i, (start, version) in enumerate(unique):
        end = unique[i + 1][0] if i + 1 < len(unique) else len(text)
        sections.append((version, text[start:end]))
    return sections


def _keywords_in(section_text):
    """Security keywords found in one section (in SECURITY_KEYWORDS order)."""
    found = []
    for keyword, pattern in _COMPILED_KEYWORDS:
        if pattern.search(section_text):
            found.append(keyword)
    return found


def _snippet_for(section_text, keywords):
    """First line mentioning a keyword, trimmed to ~200 chars."""
    for line in section_text.splitlines():
        stripped = line.strip(" =#*-\t")
        if not stripped:
            continue
        lowered = stripped.lower()
        if any(kw.lower() in lowered for kw in keywords):
            snippet = re.sub(r"\s+", " ", stripped).strip()
            return snippet[:200]
    return ""


def mine_changelog(changelog_text, version=None):
    """Mine a changelog for security mentions.

    Returns a list of dicts, one per version that mentions at least
    one security keyword (versions without any keyword are skipped):
        {version, keywords_found[], snippet,
         silent_fix_suspected: bool}
    silent_fix_suspected is True when security keywords appear but
    no CVE id (CVE-YYYY-NNNN) is named in that version's section —
    the vendor fixed something security-related without saying what.
    When the text has no version headers, the single entry uses the
    `version` argument (or "unknown").
    """
    entries = []
    for ver, section in _split_versions(changelog_text):
        keywords = _keywords_in(section)
        if not keywords:
            continue
        label = ver
        if label in ("unknown", "unversioned") and version:
            label = version
        entries.append({
            "version": label,
            "keywords_found": keywords,
            "snippet": _snippet_for(section, keywords),
            # Suspect only when a STRONG security keyword appears but
            # no CVE is named (generic "fix" alone never suspects).
            "silent_fix_suspected": (
                CVE_RE.search(section) is None
                and any(kw in STRONG_KEYWORDS for kw in keywords)),
        })
    return entries


def hunt_silent_fixes(slug, fetch_data, audit_dir=None):
    """Hunt variants of silently-fixed bugs for one plugin/theme.

    WARNING: this DOWNLOADS zips (diff_versions) — run it on the
    phone lab only, never from VM tests. Unit-test mine_changelog()
    instead, or call this with stubbed diff/variants functions.

    fetch_data: dict from fetch_plugin()/fetch.json (needs "changelog";
    "version" is only used as a label fallback) or a raw changelog
    string.
    audit_dir: when given, diff work files stay under
    <audit_dir>/silent-fix-work for inspection; otherwise a temp dir
    is used and removed afterwards.

    Returns a list of leads:
        {version, previous_version, keywords, diff_files[],
         variant_candidates[], note}
    A lead always comes back — even when the diff or the variant hunt
    fails, with a clear "diff unavailable" / "variants unavailable"
    note and empty lists. Never raises.
    """
    leads = []
    try:
        if isinstance(fetch_data, dict):
            # fetch.json nests the changelog under meta (see fetch.py).
            changelog = fetch_data.get("changelog") or ""
            if not changelog:
                meta = fetch_data.get("meta") or {}
                if isinstance(meta, dict):
                    changelog = meta.get("changelog") or ""
        elif isinstance(fetch_data, str):
            changelog = fetch_data
        else:
            changelog = ""
    except Exception:
        changelog = ""
    try:
        sections = _split_versions(changelog)
        entries = mine_changelog(changelog)
    except Exception as exc:  # mining must never crash the caller
        return [{
            "version": None, "previous_version": None, "keywords": [],
            "diff_files": [], "variant_candidates": [],
            "note": "changelog mining failed: %s" % exc,
        }]
    # Full version order (newest first) so the "previous" version is
    # the one directly below the suspected fix, even when it has no
    # security keywords of its own.
    ordered_versions = [ver for ver, _ in sections]
    for entry in entries:
        if not entry["silent_fix_suspected"]:
            continue
        ver = entry["version"]
        lead = {
            "version": ver,
            "previous_version": None,
            "keywords": entry["keywords_found"],
            "diff_files": [],
            "variant_candidates": [],
            "note": "",
        }
        leads.append(lead)
        if ver in ("unknown", "unversioned"):
            lead["note"] = ("version unknown — cannot diff without a "
                            "version number")
            continue
        try:
            idx = ordered_versions.index(ver)
        except ValueError:
            lead["note"] = "version %s not found in changelog order" % ver
            continue
        if idx + 1 >= len(ordered_versions):
            lead["note"] = ("no older version in changelog to diff "
                            "against")
            continue
        prev = ordered_versions[idx + 1]
        if prev in ("unknown", "unversioned"):
            lead["note"] = ("previous version has no number — cannot "
                            "diff")
            continue
        lead["previous_version"] = prev

        # --- diff the two versions (downloads both zips) ---
        # One try/finally for the whole per-lead work: the temp work
        # dir must survive until the variant hunt has read the NEW
        # version out of it, and must be removed afterwards.
        work_dir = None
        own_tmp = False
        try:
            from . import diff as diff_mod
            if audit_dir:
                work_dir = os.path.join(audit_dir, "silent-fix-work",
                                        "%s-%s" % (prev, ver))
                os.makedirs(work_dir, exist_ok=True)
            else:
                work_dir = tempfile.mkdtemp(prefix="wp-audit-silent-")
                own_tmp = True
            result = diff_mod.diff_versions(slug, prev, ver,
                                            work_dir=work_dir)
            if result.get("error"):
                lead["note"] = "diff unavailable: %s" % result["error"]
                continue
            lead["diff_files"] = result.get("files_changed") or []
            hunks = result.get("security_hunks") or []
            if not hunks:
                lead["note"] = ("diff ok, but no security-relevant "
                                "hunk found — the fix may be in "
                                "text/docs, or the silent fix is not "
                                "a code gate change")
                continue

            # --- variant hunt over the fixed hunks ---
            # Each security hunk becomes a pseudo-origin finding
            # whose kind is the bug the fix removed;
            # find_variants() then looks for the same pattern
            # elsewhere in the NEW version.
            try:
                from . import variants as variants_mod
                origins = []
                for hunk in hunks:
                    kind = _HUNK_KIND.get(hunk.get("change_type"),
                                          "sink-echo")
                    origins.append({
                        "id": "HUNK",
                        "kind": kind,
                        "title": "silently fixed %s in %s:%s" % (
                            hunk.get("change_type"), hunk.get("file"),
                            hunk.get("line")),
                        "file": hunk.get("file"),
                        "line": hunk.get("line"),
                        "snippet": hunk.get("snippet", ""),
                        "role": "unauthenticated",
                        "nonce": "n/a",
                    })
                new_root = os.path.join(work_dir, "new-%s" % ver)
                lead["variant_candidates"] = variants_mod.find_variants(
                    origins, new_root)
            except ImportError:
                lead["note"] = ("diff ok (%d security hunks), but "
                                "variant hunt unavailable: "
                                "wpaudit.variants not importable"
                                % len(hunks))
            except Exception as exc:
                lead["note"] = ("diff ok (%d security hunks), but "
                                "variant hunt failed: %s"
                                % (len(hunks), exc))
        except ImportError:
            lead["note"] = "diff unavailable: wpaudit.diff not importable"
        except Exception as exc:
            lead["note"] = "diff unavailable: %s" % exc
        finally:
            if own_tmp and work_dir:
                shutil.rmtree(work_dir, ignore_errors=True)
    return leads


def _find_audit_dir(slug, audits_dir):
    """Latest audit dir for a slug (audits/<slug>-<version>/)."""
    try:
        from .checkpoint import find_audit_dir
        found = find_audit_dir(audits_dir, slug)
        if found:
            return found
    except ImportError:
        pass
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


def cmd_changelog(args):
    """CLI entry: wp-audit changelog <slug>.

    Mines the cached changelog (latest audit's fetch.json) and prints
    suspected silent fixes. No network, no lab. Returns an exit code
    (0 = ok, 2 = no cached changelog found).
    """
    slug = getattr(args, "slug", None)
    if not slug:
        print("changelog: a plugin/theme slug is required.")
        return 2
    audit_dir = getattr(args, "audit_dir", None)
    if not audit_dir:
        audit_dir = _find_audit_dir(
            slug, getattr(args, "audits_dir", "audits"))
    if not audit_dir:
        print("changelog: no audit found for %s — run an audit first."
              % slug)
        return 2
    fetch_path = os.path.join(audit_dir, "fetch.json")
    try:
        with open(fetch_path, "r", encoding="utf-8") as handle:
            fetch_data = json.load(handle)
    except (OSError, ValueError):
        print("changelog: no fetch.json in %s — run an audit first."
              % audit_dir)
        return 2
    changelog = None
    version = None
    if isinstance(fetch_data, dict):
        # fetch.json nests the changelog under meta (see fetch.py);
        # accept a top-level "changelog" too for hand-made files.
        meta = fetch_data.get("meta") or {}
        changelog = (fetch_data.get("changelog")
                     or (meta.get("changelog") if isinstance(meta, dict)
                         else None))
        version = (fetch_data.get("version")
                   or (meta.get("version") if isinstance(meta, dict)
                       else None))
    if not changelog:
        print("changelog: no changelog text cached for %s." % slug)
        return 2
    entries = mine_changelog(changelog, version=version)
    if not entries:
        print("changelog: no security keywords found in %s changelog."
              % slug)
        return 0
    print("Changelog security mentions for %s (%s):" % (slug, audit_dir))
    for entry in entries:
        flag = ("SILENT-FIX SUSPECTED" if entry["silent_fix_suspected"]
                else "documented (CVE named)")
        print("  %s  [%s]" % (entry["version"], flag))
        print("      keywords: %s" % ", ".join(entry["keywords_found"]))
        if entry["snippet"]:
            print("      snippet: %s" % entry["snippet"])
    suspected = [e for e in entries if e["silent_fix_suspected"]]
    if suspected:
        print("Tip: run the silent-fix hunt (phone only, it downloads "
              "zips) to diff these versions and look for variants of "
              "the silently-fixed bug.")
    return 0


def register_parser(subparsers):
    """Register the `changelog` subcommand (coordinator wires it in).

    Wiring snippet for wpaudit/cli.py (do NOT edit cli.py here):
        sub = parser.add_subparsers(dest="command")
        from .changelog_mine import register_parser as _reg_changelog
        _reg_changelog(sub)
        ...
        if opts.command == "changelog":
            return changelog_mod.cmd_changelog(opts)
    """
    parser = subparsers.add_parser(
        "changelog", help="mine the cached changelog for silent fixes")
    parser.add_argument("slug", help="slug plugin/tema wordpress.org")
    parser.add_argument("--audit-dir", default=None,
                        help="direktori audit (default: audit terbaru "
                             "untuk slug itu)")
    parser.add_argument("--audits-dir", default="audits",
                        help="direktori riwayat audit")
    parser.set_defaults(func=cmd_changelog)
    return parser


if __name__ == "__main__":
    # Manual use: python -m wpaudit.changelog_mine <slug>
    _parser = argparse.ArgumentParser(description=__doc__)
    _parser.add_argument("slug")
    _parser.add_argument("--audit-dir", default=None)
    _parser.add_argument("--audits-dir", default="audits")
    raise SystemExit(cmd_changelog(_parser.parse_args()))
