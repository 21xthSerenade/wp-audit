"""Evaluation strict gate Patchstack and verdict above a finding.

One item gate failed = must not submit (strict-mode.md). Decision:

- SUBMIT-CANDIDATE   — all technical gates passed. Report draft created, but
                       still DRAFT: submit ONLY after the user's manual
                       approval. This tool NEVER submits on its own.
- PARK               — finding saved in ledger for discussed again
                       (static-only, not yet proven, or wait window
                       duplicate cold / approval). Decision this ALSO
                       that used if same-day duplicate check find
                       a possible duplicate (see duplicate_check()).
- DISCLOSE-TO-VENDOR — finding lab-CONFIRMED and with real impact, but path
                       Patchstack closed (below threshold / role in
                       outside scope / match pattern never-submit / No VDP).
                       Direct vendor disclosure: disclosure directly to
                       vendor for changelog credit. The user who finally
                       decides to disclose or just park it.
- SKIP               — discard: a possible duplicate that is already certain,
                       or a chain already proven dead (dead). Match pattern
                       never-submit just NOT enough to SKIP if
                       its findings are genuine and lab-CONFIRMED — the ledger is actually
                       the place for findings like that (see FooGallery /
                       LearnPress / Rank Math, all of which are PARKED).

How to use (see ARCHITECTURE.md)::

    verdict = evaluate(finding, meta, ps, cvss_score,
                       cvss_vector="AV:N/...", dynamic_evidence={...},
                       duplicate_notes={...})

``finding`` follows the finding schema in ARCHITECTURE.md, plus keys
optional: ``substantive_impact`` (bool), ``zero_day`` (bool),
``user_approved`` (bool), ``never_submit`` (id pattern NS-xx or True),
``description`` / ``impact`` (text free), ``suggested_fix`` (text).
``meta`` from fetch.json, ``ps`` from fetch_patchstack (key ``vdp`` /
``mvdp``, ``freshness_warnings``). ``dynamic_evidence`` is a dict
``{"status": "confirmed"|"not-confirmed"|"blocked"|"dead", ...}`` or
string status; if empty, ``finding["status"]`` is used.
``duplicate_notes`` is a dict ``{"checked": bool,
"likely_duplicate": bool, "entries": [...]}`` or string note.
"""

import json
import os
from datetime import date

try:  # used as a package (wp-audit/wpaudit/...)
    from .cvss import parse_vector, severity
except ImportError:  # used as module lepas (python3 verdict.py)
    from cvss import parse_vector, severity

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

__all__ = ["evaluate", "draft_patchstack_report", "load_gate",
           "duplicate_check", "cross_check_corpus",
           "out_of_scope_warnings", "confidence_for", "bug_type_for"]

# Roles that are always in scope for the standard Patchstack program.
_STANDARD_ROLES = ("unauthenticated", "subscriber", "customer")

# Finding kind / pattern name -> explicit vulnerability class (bug type).
# One canonical mapping: static.py and jsmine.py set ``finding["bug_type"]``
# from it at construction time, evaluate() fills it in for findings that
# arrive without one, and report.py falls back to it when rendering.
# Tokens are matched against "kind + title" (the title carries the
# pattern name, e.g. "Sink sink-file-op-var ..."), most specific first:
# a shared sink kind can cover two classes — kind "sink-phar" is used
# both for real Phar deserialization and for plain file operations
# (pattern sink-file-op-var), so the pattern token must win over the kind.
_BUG_TYPE_BY_TOKEN = (
    ("sink-update-user-meta",
     "Privilege Escalation (Arbitrary User Meta Update)"),
    ("sink-update-option",
     "Broken Access Control (Arbitrary Option Update)"),
    ("sink-file-op", "Path Traversal / Arbitrary File Operation"),
    ("sink-file-put", "Arbitrary File Write"),
    ("sink-file-get",
     "Local File Inclusion / SSRF (File Read from Variable)"),
    ("sink-remote-user-url", "Server-Side Request Forgery (SSRF)"),
    ("sink-header-location", "Open Redirect / Header Injection"),
    ("sink-sql", "SQL Injection (SQLi)"),
    ("sink-echo", "Cross-Site Scripting (XSS)"),
    ("sink-unserialize", "PHP Object Injection (Unserialize)"),
    ("sink-eval", "Remote Code Execution (RCE) via eval()"),
    ("sink-create-function",
     "Remote Code Execution (RCE) via create_function()"),
    ("sink-assert", "Remote Code Execution (RCE) via assert()"),
    ("sink-command-exec",
     "Remote Code Execution (RCE) via Shell Command Execution"),
    ("sink-exec",
     "Remote Code Execution (RCE) via Shell Command Execution"),
    ("sink-include", "Local/Remote File Inclusion (LFI/RFI)"),
    ("sink-phar", "PHP Object Injection via Phar Deserialization"),
    ("sink-zip", "Path Traversal via Zip Slip"),
    ("sink-xml", "XML External Entity Injection (XXE)"),
    ("sink-csv", "CSV Injection (Formula Injection)"),
    ("sink-exif", "Information Disclosure via Image Metadata"),
    ("sink-redirect", "Open Redirect"),
    ("sink-upload", "Unrestricted File Upload"),
    ("sink-dom", "DOM-Based Cross-Site Scripting (DOM XSS)"),
    ("sink-ssrf", "Server-Side Request Forgery (SSRF)"),
    ("js-vuln-lib", "Vulnerable JavaScript Library"),
    ("js-logic-flaw", "Business Logic Flaw (Client-Side)"),
    ("js-sourcemap", "Information Disclosure (Source Map Exposure)"),
    ("js-sensitive-data", "Sensitive Data Exposure"),
    ("js-secret", "Sensitive Data Exposure (Exposed Secret)"),
    ("js-open-redirect", "Open Redirect"),
    ("missing-cap-check",
     "Broken Access Control (Missing Capability Check)"),
    ("missing-nonce", "Cross-Site Request Forgery (CSRF)"),
    ("rest-no-perm",
     "Broken Access Control (REST Route Without Permission Callback)"),
)

# Generic class words, for kinds this mapping has never seen (e.g. a
# future static pass inventing a new kind name). Checked only when no
# token above matched.
_BUG_TYPE_BY_WORD = (
    ("info-disclosure", "Information Disclosure"),
    ("idor", "Broken Object Level Authorization (IDOR)"),
    ("bola", "Broken Object Level Authorization (BOLA)"),
    ("csrf", "Cross-Site Request Forgery (CSRF)"),
    ("xss", "Cross-Site Scripting (XSS)"),
    ("sqli", "SQL Injection (SQLi)"),
    ("ssrf", "Server-Side Request Forgery (SSRF)"),
    ("rce", "Remote Code Execution (RCE)"),
)


def bug_type_for(kind, title=None):
    """Explicit vulnerability class for a finding kind, or None.

    ``kind`` is the machine kind (``missing-cap-check``, ``sink-sql``,
    ``js-secret``, ...); ``title`` is the finding title, which carries
    the pattern name for sink findings. Returns None when the class
    cannot be derived — callers must then show a "[FILL IN ...]"
    placeholder, never guess a class.
    """
    text = " ".join(str(v) for v in (kind, title) if v).lower()
    if not text.strip():
        return None
    for token, label in _BUG_TYPE_BY_TOKEN:
        if token in text:
            return label
    for word, label in _BUG_TYPE_BY_WORD:
        if word in text:
            return label
    return None

# Machine-kind mapping (finding schema) to never-submit patterns, so that
# verdict.py can recognizes pattern general without must given label manual.
_KIND_TO_NEVER_SUBMIT = {
    "csv-injection": "NS-17",
    "formula-injection": "NS-17",
    "open-redirect": "NS-18",
    "full-path-disclosure": "NS-19",
    "captcha-bypass": "NS-20",
    "blind-ssrf": "NS-21",
    "payment-bypass": "NS-04",
    "race-condition": "NS-12",
    "private-post-disclosure": "NS-23",
}


def _gate_path():
    """Location data/strict_gate.json relative against repo this."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "strict_gate.json")


def load_gate():
    """Load strict_gate.json; if the file is missing, return the default gate.

    The shipped file carries the neutral thresholds (min_cvss 2.0,
    min_ac "any", min_installs 100 = Patchstack's published bar).
    A user's own gate settings (gate.min_cvss / gate.min_ac in their
    personal config) override the file's thresholds when they differ
    from the repo defaults.
    """
    try:
        with open(_gate_path(), "r", encoding="utf-8") as fh:
            gate = json.load(fh)
    except (OSError, ValueError):
        gate = {
            "thresholds": {"min_cvss": 2.0, "min_ac": "any",
                           "min_installs": 100},
            "never_submit": [],
            "roles_in_scope": {"standard": list(_STANDARD_ROLES),
                               "mvdp_extra": ["contributor"]},
            "checks": [],
        }
    try:
        from .settings import (DEFAULT_GATE_MIN_AC, DEFAULT_GATE_MIN_CVSS,
                               load_gate_min_ac, load_gate_min_cvss)
        thresholds = gate.setdefault("thresholds", {})
        if load_gate_min_cvss() != DEFAULT_GATE_MIN_CVSS:
            thresholds["min_cvss"] = load_gate_min_cvss()
        if load_gate_min_ac() != DEFAULT_GATE_MIN_AC:
            thresholds["min_ac"] = load_gate_min_ac()
    except Exception:
        pass
    return gate


def confidence_for(finding, dynamic_evidence=None, static_signals=1):
    """Confidence level for one finding: "confirmed" / "probable" /
    "possible" (spec #9, P0).

    - "confirmed": lab evidence exists with status CONFIRMED. The
      status is read from ``dynamic_evidence`` (dict with a "status"
      key, or a plain status string); when no dynamic evidence is
      given, the finding's own "status" is used (evaluate() passes the
      normalised evidence, which already falls back to the finding
      status — so both paths agree).
    - "probable": a static finding with >= 2 corroborating signals
      (e.g. sink + missing guard in the same handler — pass the count
      as ``static_signals``), OR a matching probe was planned but not
      confirmed (finding/dynamic_evidence carries "probe_planned").
    - "possible": a single static signal only — one pattern matched,
      nothing corroborates it yet.

    This never changes the strict-gate DECISION (SUBMIT-CANDIDATE /
    PARK / ...): confidence is extra information on the finding, not a
    gate item. A "possible" finding can still be PARKED and a
    "confirmed" one can still be PARKED (e.g. below the CVSS gate).
    """
    evidence = _normalise_evidence(dynamic_evidence, finding or {})
    status = str(evidence.get("status") or "").strip().lower()
    if status == "confirmed":
        return "confirmed"
    # A matching probe was planned but not (yet) confirmed.
    probe_planned = False
    for src in (evidence, finding or {}):
        if isinstance(src, dict) and src.get("probe_planned") is True:
            probe_planned = True
    if probe_planned:
        return "probable"
    try:
        signals = int(static_signals)
    except (TypeError, ValueError):
        signals = 1
    if signals >= 2:
        return "probable"
    return "possible"


def _static_signal_count(finding):
    """Count corroborating static signals on a finding (best effort).

    One point per independent piece of static evidence present:
    snippet, hypothesis, guard, missing_condition. Minimum 1 (the
    finding itself is one signal). Used by evaluate() when no explicit
    count is passed — callers with a better count (e.g. the static
    analyser counting matched vectors) should pass static_signals
    explicitly to confidence_for() instead.
    """
    finding = finding or {}
    count = 0
    for key in ("snippet", "hypothesis", "guard", "missing_condition"):
        if finding.get(key):
            count += 1
    return max(1, count)


def _is_mvdp(ps):
    """True if the plugin is confirmed as an mVDP member (from Patchstack data)."""
    if not isinstance(ps, dict):
        return False
    if ps.get("mvdp") is True:
        return True
    vdp = str(ps.get("vdp") or "").strip().lower()
    return vdp in ("mvdp", "active-mvdp", "active mvdp", "m-vdp")


def _parse_int(value):
    """Convert '2,000,000+' / 2000000 / None into an int or None."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    digits = "".join(ch for ch in str(value) if ch.isdigit())
    return int(digits) if digits else None


def _normalise_evidence(dynamic_evidence, finding):
    """Normalize the dynamic evidence shape into a dict with key 'status'."""
    if isinstance(dynamic_evidence, str):
        evidence = {"status": dynamic_evidence}
    elif isinstance(dynamic_evidence, dict):
        evidence = dict(dynamic_evidence)
    else:
        evidence = {}
    if "status" not in evidence:
        # Falls returned to status finding (candidate/confirmed/dead/weak).
        evidence["status"] = finding.get("status") or "candidate"
    evidence["status"] = str(evidence["status"]).strip().lower()
    return evidence


def _check_lab_confirmed(evidence):
    status = evidence.get("status", "")
    if status == "confirmed":
        return "PASS", _t("verdict_pass_proven_in_lab_confirmed", 'Proven in lab (CONFIRMED).')
    if status == "blocked":
        return "FAIL", (_t("verdict_fail_dynamic_evidence_blocked_finding", 'Dynamic evidence BLOCKED — finding not yet proven or refuted; park as static-only.'))
    if status == "dead":
        return "FAIL", _t("verdict_fail_chain_proven_dead", 'Chain proven dead in lab (dead).')
    return "FAIL", (_t("verdict_fail_not_yet_confirmed", 'Not yet CONFIRMED in the lab (status: %s) — static-only.')
                    % (status or "unknown"))


def _check_substantive_impact(finding, evidence):
    # Explicit flag from the dynamic phase / finding takes precedence over everything.
    for src in (evidence, finding):
        if src.get("substantive_impact") is True:
            return "PASS", _t("verdict_pass_evidence_shows_real_impact", 'Evidence shows real impact.')
        if src.get("substantive_impact") is False:
            return "FAIL", _t("verdict_fail_impact_declared_not_substantive", 'Impact declared not substantive.')
    # Without an explicit flag, this gate fails closed: an impact that is not
    # declared same its danger with impact that not present.
    return "FAIL", (_t("verdict_fail_substantive_impact_not_yet", 'Substantive impact not yet declared/proven — the substantive_impact contents on the dynamic evidence.'))


def _check_cvss(finding, cvss_score, cvss_vector, gate):
    threshold = gate.get("thresholds", {})
    min_cvss = threshold.get("min_cvss", 2.0)
    min_ac = threshold.get("min_ac", "any")
    if finding.get("zero_day") is True:
        return ("PASS", "Zero Day (meets guideline 22.4) — "
                        "threshold CVSS not valid.")
    if cvss_score is None:
        return "FAIL", _t("verdict_fail_score_cvss_not_yet", 'Score CVSS not yet counted.')
    ac = None
    if cvss_vector:
        try:
            ac = parse_vector(cvss_vector).get("AC")
        except ValueError as exc:
            return "FAIL", _t("verdict_fail_cvss_vector_not_valid", 'CVSS vector not valid: %s') % exc
    if ac is None:
        return ("FAIL", _t("verdict_fail_attack_complexity_unknown_vector", 'Attack Complexity unknown (vector not included) — cannot passed gate.'))
    ac_ok = min_ac in (None, "", "any") or ac == min_ac
    if float(cvss_score) >= float(min_cvss) and ac_ok:
        return ("PASS", _t("verdict_pass_cvss_above_threshold", 'CVSS %.1f >= %.1f with AC %s.')
                % (float(cvss_score), float(min_cvss), ac))
    return ("FAIL", _t("verdict_fail_cvss_below_threshold", 'CVSS %.1f / AC %s — need >= %.1f with AC %s.')
            % (float(cvss_score), ac, float(min_cvss), min_ac))


def _check_role(finding, ps, gate):
    role = str(finding.get("role") or "").strip().lower()
    if not role:
        return "FAIL", _t("verdict_fail_role_attacker_not_declared", 'Role attacker not declared on finding.')
    standard = gate.get("roles_in_scope", {}).get(
        "standard", list(_STANDARD_ROLES))
    if role in standard:
        return "PASS", _t("verdict_pass_role_in_scope_standard", 'Role %s in scope standard.') % role
    extra = gate.get("roles_in_scope", {}).get("mvdp_extra", ["contributor"])
    if role in extra:
        if _is_mvdp(ps):
            return "PASS", _t("verdict_pass_role_in_scope_mvdp", "Role %s in scope because plugin mVDP.") % role
        return ("FAIL", _t("verdict_fail_role_only_if_mvdp", 'Role %s is only in scope if the plugin is mVDP — mVDP not confirmed.') % role)
    return ("FAIL", _t("verdict_fail_role_out_of_scope", 'Role %s out of scope (need Admin/Author/Editor or higher).') % role)


def _check_eligibility(meta, gate):
    threshold = gate.get("thresholds", {})
    # Spec #8 (relaxed rules): minimum installs for the submission
    # gate is the gate threshold (default 100 = Patchstack minimum).
    # Being below the user's configured hunt minimum only adds an
    # info note to a PASS — never a FAIL.
    min_installs = threshold.get("min_installs", 100)
    problems = []
    installs = _parse_int((meta or {}).get("active_installs"))
    if installs is None:
        problems.append(_t("count_installs_unknown", 'count installs unknown'))
    elif installs < int(min_installs):
        problems.append("installs %d < %d" % (installs, int(min_installs)))
    version = (meta or {}).get("version")
    latest = (meta or {}).get("latest_version")
    is_latest = (meta or {}).get("is_latest")
    if is_latest is False or (latest and version and version != latest):
        problems.append(_t("version_not_latest", 'version %s is not the latest (%s)')
                        % (version, latest))
    elif is_latest is None and not latest:
        problems.append(_t("status_latest_version_not_confirmed", 'status latest version not confirmed'))
    updated = (meta or {}).get("last_updated")
    if updated:
        try:
            year = int(str(updated)[:4])
            if date.today().year - year > 3:
                problems.append(_t("last_updated_over_3_years", 'last updated %s (> 3 year)') % updated)
        except ValueError:
            problems.append(_t("last_updated_unreadable", 'date last_updated cannot read: %s')
                            % updated)
    else:
        problems.append(_t("last_updated_date_not_available", 'last_updated date not available'))
    if problems:
        return "FAIL", _t("verdict_fail_eligibility_failed", 'Eligibility failed: ') + "; ".join(problems) + "."
    note = ""
    try:
        from .settings import load_min_installs
        _min_installs = load_min_installs()
    except Exception:
        _min_installs = 0
    if installs is not None and installs < _min_installs:
        # Info only (spec #8): below the user's configured minimum,
        # but still passed the gate — severity focus decides.
        note = (" (below your minimum %d installs — info only, still "
                "passed gate)" % _min_installs)
    return ("PASS", _t("verdict_pass_latest_version_installs", 'Latest version, %s installs, updated %s.%s')
            % (installs, updated, note))


def _check_duplicate(duplicate_notes):
    if duplicate_notes is None:
        return ("FAIL", _t("verdict_fail_duplicate_check_not_run", 'Duplicate check not yet run — required in day on the same day as the submit decision.'))
    if isinstance(duplicate_notes, dict):
        if duplicate_notes.get("likely_duplicate") is True:
            entries = duplicate_notes.get("entries") or []
            detail = "; ".join(str(e) for e in entries[:3])
            return ("FAIL", _t("verdict_fail_possible_duplicate", 'Possible duplicate: %s')
                    % (detail or "same class + version range found."))
        if duplicate_notes.get("checked") is True:
            when = duplicate_notes.get("checked_date") or "today"
            return ("PASS", _t("verdict_pass_duplicate_check_no_entry", 'Duplicate check %s: no entry with the same class + version range.') % when)
        return "FAIL", _t("verdict_fail_duplicate_check_not_done", "Duplicate check not yet done (checked=false).")
    text = str(duplicate_notes).strip()
    lowered = text.lower()
    if "no duplicates" in lowered or "no duplicate" in lowered:
        return "PASS", "Duplicate check: %s" % text
    return "FAIL", _t("verdict_fail_duplicate_check_not_convincing", 'Duplicate check not convincing: %s') % text


def _match_never_submit(finding, gate):
    """Return entry never-submit that match, or None."""
    entries = gate.get("never_submit", [])
    by_id = {e.get("id"): e for e in entries if e.get("id")}
    # 1. Explicit label from the static/dynamic phase (most trustworthy).
    explicit = finding.get("never_submit")
    if explicit is True:
        return {"id": "NS-?", "pattern": "marked never-submit",
                "rule": "label manual"}
    if isinstance(explicit, str) and explicit in by_id:
        return by_id[explicit]
    # 2. Mapping kind machine -> pattern.
    kind = str(finding.get("kind") or "").strip().lower()
    if kind in _KIND_TO_NEVER_SUBMIT:
        matched = by_id.get(_KIND_TO_NEVER_SUBMIT[kind])
        if matched:
            return matched
    # 3. Matching phrase typical on kind + title + description.
    haystack = " ".join([
        kind,
        str(finding.get("title") or ""),
        str(finding.get("description") or ""),
        str(finding.get("impact") or ""),
    ]).lower()
    for entry in entries:
        for keyword in entry.get("keywords", []):
            if keyword and keyword.lower() in haystack:
                return entry
    return None


def _check_never_submit(finding, gate):
    matched = _match_never_submit(finding, gate)
    if matched:
        return ("FAIL", _t("verdict_fail_match_pattern_never_submit", 'Match pattern never-submit %s: %s (%s).')
                % (matched.get("id"), matched.get("pattern"),
                   matched.get("rule", "")))
    return "PASS", _t("verdict_pass_no_never_submit_pattern", 'Does not match a never-submit pattern.')


def _check_freshness(meta, ps):
    warnings = []
    for src in (ps, meta):
        if isinstance(src, dict):
            warnings.extend(src.get("freshness_warnings") or [])
    if warnings:
        return ("FAIL", "Warning freshness: " + "; ".join(warnings) + ".")
    return "PASS", _t("verdict_pass_latest_version_without_disclosure", 'Latest version, without disclosure cluster last 30 days.')


def _check_approval(finding):
    if finding.get("user_approved") is True:
        return "PASS", _t("verdict_pass_user_approved_submission", 'The user approved this submission.')
    return ("FAIL", _t("verdict_fail_user_approval_missing", "The user's manual approval for this draft is not yet present — required before submit whatever."))


def _class_keywords(finding):
    """Word key class finding for matching duplicate (letters small)."""
    words = set()
    kind = str(finding.get("kind") or "").replace("-", " ").replace("_", " ")
    for word in (kind + " " + str(finding.get("title") or "")).lower().split():
        word = word.strip(".,;:()[]\"'")
        if len(word) >= 4:
            words.add(word)
    # Word general that not distinguish class — discard so that not false positive.
    words -= {"via", "with", "post", "user", "wordpress", "plugin", "theme",
              "allows", "attacker", "vulnerability", "arbitrary"}
    return words


def _version_in_affected(version, affected_text):
    """True if the audited version falls in the affected range (or is unknown).

    Recognizes general patterns: "≤1.2.3", "<=1.2.3", "<1.2.3", "1.0.0 - 1.2.3",
    "up to 1.2.3", "through 1.2.3". If there is no version info in the entry,
    return True (conservative — strict mode is more afraid of duplicates than
    slipping through than a false alarm that still can checked manually).
    """
    if not version or not affected_text:
        return True
    text = str(affected_text)
    import re
    numbers = re.findall(r"\d+(?:\.\d+){1,3}", text)
    if not numbers:
        return True
    try:
        audited = tuple(int(x) for x in str(version).split("."))
    except ValueError:
        return True

    def _as_tuple(raw):
        try:
            return tuple(int(x) for x in raw.split("."))
        except ValueError:
            return None

    lowered = text.lower()
    # Range "a - b": duplicate if audited <= b.
    if "-" in text and len(numbers) >= 2:
        upper = _as_tuple(numbers[1])
        if upper is not None:
            return audited <= upper
    # Upper bound "≤ / <= / < / up to / through x": duplicate if audited <= x.
    if any(tok in lowered for tok in ("≤", "<=", "<", "up to", "through",
                                      "before", "earlier than")):
        upper = _as_tuple(numbers[0])
        if upper is not None:
            return audited <= upper
    # Without an operator: duplicate if the version is the same as the one mentioned.
    return any(_as_tuple(n) == audited for n in numbers)


def _load_corpus_records(slug):
    """Corpus rows keyed to one slug (list) — raises when the corpus
    cannot be read. Kept as a tiny seam so tests can monkeypatch it
    instead of touching the real on-disk corpus."""
    try:
        from . import cve_corpus
    except ImportError:  # used as a standalone module
        import cve_corpus
    # iter_records needs an explicit DB path (None is not accepted);
    # _db_path() resolves the shipped data dir.
    return list(cve_corpus.iter_records(cve_corpus._db_path(),
                                        slug=slug))


def _corpus_tables():
    """(CWE_TO_CLASS, KEYWORD_TO_CLASS) from cve_corpus, or ({}, ())
    when the module is unavailable — class matching is then skipped
    and only CVE-ID matching still runs."""
    try:
        from . import cve_corpus
    except ImportError:  # used as a standalone module
        try:
            import cve_corpus
        except ImportError:
            return {}, ()
    return (getattr(cve_corpus, "CWE_TO_CLASS", {}),
            getattr(cve_corpus, "KEYWORD_TO_CLASS", ()))


def _entry_bug_class(entry_text):
    """Bug class of one Patchstack entry title, using the same
    CWE/keyword tables as the corpus classifier.

    Hyphens are normalized to spaces on both sides first, so "Cross
    Site Scripting" matches the "cross-site scripting" keyword.
    Returns "other" when nothing matches — a class of "other" never
    counts as a class match (only a CVE-ID match can then link it).
    """
    import re
    text = (entry_text or "").lower().replace("-", " ")
    cwe_to_class, keyword_to_class = _corpus_tables()
    cwe = re.search(r"CWE-\d+", text, re.IGNORECASE)
    if cwe and cwe_to_class.get(cwe.group(0).upper()):
        return cwe_to_class[cwe.group(0).upper()]
    for keyword, cls in keyword_to_class:
        if keyword.replace("-", " ") in text:
            return cls
    return "other"


def _corpus_link(record):
    """Best link for one corpus record: first source link, else the
    NVD detail page for a CVE id, else empty."""
    for source in record.get("sources") or []:
        link = (source or {}).get("link") or ""
        if link:
            return link
    record_id = (record.get("id") or "").upper()
    if record_id.startswith("CVE-"):
        return "https://nvd.nist.gov/vuln/detail/%s" % record_id
    return ""


def cross_check_corpus(slug, entries, version, corpus_records=None):
    """Match Patchstack entries against local CVE corpus records.

    ``entries`` is a list of Patchstack entry dicts (title/class/
    affected/url/cve_id) or plain strings. ``corpus_records`` is an
    iterable of corpus record dicts (as yielded by
    ``cve_corpus.iter_records``); when None, the real corpus is loaded
    for ``slug`` — that load may raise (missing/corrupt DB) and the
    caller must handle it.

    A corpus record matches an entry when EITHER:
      - the CVE IDs are identical (strong match), OR
      - the bug classes agree AND the audited version falls in the
        record's vulnerable range (``fixed_version`` when present,
        else the version range named in the record description).

    Returns a list with one dict per entry that has at least one
    corpus match: {entry, url, cve_id, corpus: [{id, title,
    fixed_version, link, match ("cve-id" | "class+version"),
    version ("confirmed" | "unknown")}]}. Entries with no corpus
    match are left out — absence of a corpus match is NOT proof of
    absence, it only means this corpus holds nothing for that entry.
    """
    import re
    if corpus_records is None:
        corpus_records = _load_corpus_records(slug)
    records = [r for r in corpus_records if isinstance(r, dict)]
    out = []
    for entry in entries or []:
        if isinstance(entry, dict):
            title = (entry.get("title") or entry.get("class") or "")
            url = entry.get("url") or entry.get("link") or ""
            entry_cve = (entry.get("cve_id") or "")
            if not entry_cve:
                found = re.search(r"CVE-\d{4}-\d+", title,
                                  re.IGNORECASE)
                entry_cve = found.group(0).upper() if found else ""
        else:
            title, url, entry_cve = str(entry), "", ""
            found = re.search(r"CVE-\d{4}-\d+", title, re.IGNORECASE)
            entry_cve = found.group(0).upper() if found else ""
        entry_class = _entry_bug_class(title)
        matches = []
        for record in records:
            record_id = (record.get("id") or "").upper()
            fixed = record.get("fixed_version") or ""
            if fixed:
                version_text = "<" + str(fixed)
            else:
                version_text = record.get("description") or ""
            if entry_cve and record_id and entry_cve == record_id:
                kind = "cve-id"
            elif (entry_class != "other"
                    and record.get("bug_class") == entry_class
                    and _version_in_affected(version, version_text)):
                kind = "class+version"
            else:
                continue
            if fixed:
                version_state = ("confirmed" if _version_in_affected(
                    version, "<" + str(fixed)) else "unknown")
            else:
                version_state = "unknown"
            matches.append({
                "id": record.get("id") or "",
                "title": (record.get("title") or "")[:160],
                "fixed_version": fixed,
                "link": _corpus_link(record),
                "match": kind,
                "version": version_state,
            })
        if matches:
            out.append({"entry": title[:200], "url": url,
                        "cve_id": entry_cve or None,
                        "corpus": matches})
    return out


def duplicate_check(slug, finding, fetch_fn, corpus_records=None):
    """Same-day duplicate check before finalizing a finding (REQUIRED).

    Re-query the Patchstack DB + CVE feed on the finalization date via
    ``fetch_fn`` (a callable owned by fetch.py — this module does not know how
    its scrape). ``fetch_fn(slug, finding)`` must return a dict
    with key ``"patchstack"`` and/or ``"cve"`` containing a list of entries;
    each entry is a dict (``title``/``class``/``affected``/``url``/
    ``cve_id``) or a string. Patchstack entries are the ACTUAL entries
    parsed off the DB page (see ``fetch.parse_patchstack_entries``), not
    just a count. The dict may also carry ``"patchstack_entries_partial"``
    (the page listed fewer entries than the recorded counts) and
    ``"patchstack_entries_error"`` (the entry list could not be parsed
    at all — the check then falls back to count-only and says so).
    May also return a plain list (considered one source).

    ``corpus_records`` is an optional iterable of local CVE corpus
    records for ``slug`` (as yielded by ``cve_corpus.iter_records``);
    when None, the real corpus is loaded — a load failure is recorded
    as ``corpus_error`` and the check continues without it. Each
    Patchstack match is cross-checked against the corpus (see
    ``cross_check_corpus``) and matching CVE records are attached to
    the match under ``"corpus"``.

    Return a dict recorded in verdict.json::

        {"date": "2026-12-06", "sources": ["patchstack", "cve"],
         "result": "clear" | "possible-duplicate",
         "matches": [{"source", "entry", "affected", "shared_keywords",
                      "url", "cve_id", "corpus": [...]}],
         "entries_checked": <int>, "corpus_checked": <bool>,
         "corpus_matches": <int>,
         "fetch_error": "..." (if the fetch fails),
         "entries_error": "..." (if the entry list could not be parsed),
         "entries_partial": <bool>, "corpus_error": "..."}

    ``"possible-duplicate"`` if there is an entry with the same class AND
    version range that overlaps (or range unknown).
    If the fetch fails, the result is still "clear" BUT ``fetch_error`` is filled —
    the CLI must display that warning, and a manual check is still
    required before submit (public checks cannot prove there is no
    private duplicate).
    """
    import re
    today = date.today().isoformat()
    result = {"date": today, "sources": [], "result": "clear",
              "matches": [], "entries_checked": 0,
              "corpus_checked": False, "corpus_matches": 0}
    try:
        raw = fetch_fn(slug, finding)
    except Exception as exc:  # noqa: BLE001 — external fetch may fail
        result["fetch_error"] = ("fetch duplicate check failed: %s — "
                                 "check manual in Patchstack/WPScan/NVD "
                                 "required before submit." % exc)
        result["sources"] = ["patchstack", "cve"]
        return result
    if isinstance(raw, dict):
        sources = raw
    elif isinstance(raw, list):
        sources = {"patchstack": raw}
    else:
        sources = {}
    if sources.get("patchstack_entries_partial"):
        result["entries_partial"] = True
    entries_error = sources.get("patchstack_entries_error")
    if entries_error:
        result["entries_error"] = str(entries_error)
    keywords = _class_keywords(finding)
    version = finding.get("version")
    patchstack_entries = []
    for source_name in ("patchstack", "cve"):
        entries = sources.get(source_name) or []
        if entries:
            result["sources"].append(source_name)
        if source_name == "patchstack":
            patchstack_entries = entries
            result["entries_checked"] = len(entries)
        for entry in entries:
            if isinstance(entry, dict):
                # Join the text fields, dropping exact repeats (the
                # Patchstack parser sets title == class, so a naive
                # join would print the title twice).
                parts = []
                for key in ("title", "class", "type", "summary",
                            "description", "id"):
                    value = str(entry.get(key) or "").strip()
                    if value and value not in parts:
                        parts.append(value)
                entry_text = " ".join(parts)
                title = (entry.get("title") or entry.get("class")
                         or entry_text)
                affected = (entry.get("affected")
                            or entry.get("affected_versions")
                            or entry.get("versions") or "")
                if not affected and entry.get("fixed_in"):
                    # A "fixed in X" bound means vulnerable below X.
                    affected = "<" + str(entry.get("fixed_in"))
                url = entry.get("url") or entry.get("link") or ""
                cve_id = entry.get("cve_id") or ""
                if not cve_id:
                    found = re.search(r"CVE-\d{4}-\d+", entry_text,
                                      re.IGNORECASE)
                    cve_id = found.group(0).upper() if found else ""
            else:
                entry_text, affected = str(entry), ""
                title = entry_text
                url, cve_id = "", ""
                found = re.search(r"CVE-\d{4}-\d+", entry_text,
                                  re.IGNORECASE)
                if found:
                    cve_id = found.group(0).upper()
            entry_words = set(entry_text.lower().split())
            # Same class = a class keyword exists that overlaps.
            shared = keywords & entry_words
            kind = str(finding.get("kind") or "").replace("-", " ")
            kind_match = kind and kind in entry_text.lower()
            if not (shared or kind_match):
                continue
            if _version_in_affected(version, affected):
                result["matches"].append({
                    "source": source_name,
                    "title": str(title).strip()[:200],
                    "entry": entry_text.strip()[:200],
                    "affected": str(affected)[:120],
                    "shared_keywords": sorted(shared),
                    "url": url,
                    "cve_id": cve_id or None,
                    "corpus": [],
                })
    # Cross-check the Patchstack matches against the local CVE corpus.
    # A corpus failure never fails the check — it is recorded and the
    # Patchstack matches stand on their own.
    if patchstack_entries:
        corpus_error = None
        records = corpus_records
        if records is None:
            try:
                records = _load_corpus_records(slug)
            except Exception as exc:  # noqa: BLE001 — DB may be missing
                records = []
                corpus_error = ("local CVE corpus could not be read: %s"
                                % exc)
        if corpus_error:
            result["corpus_error"] = corpus_error
        else:
            result["corpus_checked"] = True
            try:
                corpus_hits = cross_check_corpus(
                    slug, patchstack_entries, version,
                    corpus_records=records)
            except Exception as exc:  # noqa: BLE001 — never fail the gate
                corpus_hits = []
                result["corpus_error"] = ("CVE corpus cross-check "
                                          "failed: %s" % exc)
                result["corpus_checked"] = False
            by_entry = {}
            for hit in corpus_hits:
                by_entry[(hit.get("entry") or "")[:200]] = hit
                result["corpus_matches"] += len(hit.get("corpus") or [])
            for match in result["matches"]:
                if match.get("source") != "patchstack":
                    continue
                hit = by_entry.get((match.get("title") or "")[:200])
                if hit:
                    match["corpus"] = hit.get("corpus") or []
    if result["matches"]:
        result["result"] = "possible-duplicate"
    if not result["sources"]:
        result["sources"] = ["patchstack", "cve"]
    return result


def out_of_scope_warnings(finding, ps, cvss_score=None, cvss_vector=None):
    """Warning out-of-scope automatic for one finding (list string).

    Used by evaluate() so that each finding carries its warning list
    own — not only FAIL in tabel gate. Rule: payment bypass and
    private-post disclosure is only warned about if the plugin is NOT mVDP
    (in mVDP both in scope); Contributor+ without mVDP and role
    Admin/Author/Editor always warned; CVSS below threshold
    and AC High also.
    """
    warnings = []
    gate = load_gate()
    threshold = gate.get("thresholds", {})
    min_cvss = float(threshold.get("min_cvss", 2.0))
    min_ac = threshold.get("min_ac", "any")
    kind = str(finding.get("kind") or "").strip().lower()
    haystack = " ".join([kind, str(finding.get("title") or ""),
                         str(finding.get("description") or ""),
                         str(finding.get("impact") or "")]).lower()
    mvdp = _is_mvdp(ps)
    if not mvdp and ("payment bypass" in haystack
                     or "price tamper" in haystack
                     or kind == "payment-bypass"):
        warnings.append(_t("payment_bypass_outside_mvdp", 'Payment bypass outside mVDP — Patchstack not process class this outside mVDP.'))
    if not mvdp and ("private post" in haystack
                     or "private-post" in haystack
                     or "draft post" in haystack
                     or kind == "private-post-disclosure"):
        warnings.append(_t("private_post_disclosure_outside_mvdp", 'Private-post / draft-post disclosure outside mVDP — Patchstack not process class this outside mVDP.'))
    role = str(finding.get("role") or "").strip().lower()
    if role == "contributor" and not mvdp:
        warnings.append(_t("contributor_without_mvdp_warning", 'Contributor+ without mVDP — role out of scope program standard Patchstack.'))
    if role in ("author", "editor", "admin"):
        warnings.append(_t("role_out_of_scope_warning", 'Role %s out of scope — need role Admin/Author/Editor.') % role)
    if cvss_score is not None and float(cvss_score) < min_cvss:
        warnings.append(_t("cvss_below_threshold", 'CVSS %.1f below threshold %.1f.')
                        % (float(cvss_score), min_cvss))
    if cvss_vector:
        try:
            ac = parse_vector(cvss_vector).get("AC")
            if ac == "H" and min_ac == "L":
                warnings.append(_t("attack_complexity_high_warning", 'Attack Complexity High — gate need AC Low.'))
        except ValueError:
            pass
    return warnings


def draft_patchstack_report(finding, meta, ps, cvss_score, cvss_vector,
                            dynamic_evidence=None):
    """Patchstack report framework (in English), marked DRAFT.

    Follows references/report-templates.md. This is ONLY a draft — approval
    manual The user required before whatever sent, and tool this never
    submit own.
    """
    name = (meta or {}).get("name") or (meta or {}).get("slug") or "Plugin"
    version = (meta or {}).get("version") or "?"
    slug = (meta or {}).get("slug") or "?"
    title = finding.get("title") or "Vulnerability"
    role = finding.get("role") or "?"
    bug_type = (finding.get("bug_type")
                or bug_type_for(finding.get("kind"),
                                finding.get("title")))
    evidence = _normalise_evidence(dynamic_evidence, finding)
    sev = severity(cvss_score) if cvss_score is not None else "?"
    vector = cvss_vector or finding.get("cvss_vector") or ""
    chain = "%s:%s" % (finding.get("file") or "?",
                       finding.get("line") or "?")
    steps = evidence.get("steps") or finding.get("steps") or []
    if isinstance(steps, str):
        steps = [steps]
    steps_text = "\n".join("%d. %s" % (n + 1, s)
                           for n, s in enumerate(steps))
    if not steps_text:
        steps_text = ("1. [FILL IN THE REPRODUCTION STEPS FROM THE LAB PoC — "
                      "do not submit before step this complete]")
    fix = (finding.get("suggested_fix")
           or "Add a capability check (current_user_can) and a nonce check "
              "on the affected handler, and escape output on render.")
    # Fixed-version statement (required by `wp-audit draft-check`):    # use a real fixed version when the finding carries one; otherwise
    # state honestly that the audited version is not fixed and no
    # fixed version has been released yet. Never invent a version.
    fixed_version = str(finding.get("fixed_version") or "").strip()
    if fixed_version:
        fixed_line = "- Fixed version: %s" % fixed_version
    elif version and version != "?":
        fixed_line = ("- Fixed version: not fixed in %s — no fixed "
                      "version has been released yet." % version)
    else:
        fixed_line = ("- Fixed version: not fixed in the audited "
                      "version — no fixed version has been released yet.")
    # Bug type in the Affected section (workstream F): only when known.
    # A placeholder here would fail `wp-audit draft-check`, and the
    # class is derivable from kind/title in almost all cases anyway.
    affected_lines = [
        "- Plugin: %s (slug: `%s`)" % (name, slug),
        "- Version: %s" % version,
        "- File/line: `%s`" % chain,
    ]
    if bug_type:
        affected_lines.append("- Bug type: %s" % bug_type)
    affected_lines.append(
        "- CVSS v3.1: %.1f %s (`%s`)"
        % (float(cvss_score), sev, vector) if cvss_score is not None
        else "- CVSS v3.1: not yet assessed")
    affected_lines.append(fixed_line)
    lines = [
        "> **DRAFT — DO NOT SUBMIT.** This report framework was created by "
        "wp-audit and MUST be approved by the user manually before being sent "
        "to Patchstack. Tool this never submit own.",
        "",
        "# [%s %s] %s" % (name, version, title),
        "",
        "## Summary",
        "",
        "%s in %s %s allows a %s attacker to %s."
        % (title, name, version, role,
           (finding.get("impact") or "achieve an impact to be described "
            "from the lab proof").strip()),
        "",
        "## Affected",
        "",
        *affected_lines,
        "",
        "## Preconditions",
        "",
        "- WordPress with %s %s installed and activated." % (name, version),
        "- Attacker role: %s." % role,
        "- Nonce: %s." % (finding.get("nonce") or "n/a"),
        "",
        "## Steps to reproduce",
        "",
        steps_text,
        "",
        "## Proof of concept",
        "",
        (evidence.get("evidence")
         or "[PASTE LAB EVIDENCE HERE — HTTP response / DB rows / "
            "screenshot that shows impact, with marker "
            "unique visible]"),
        "",
        "## Impact",
        "",
        (finding.get("impact")
         or "To be described from the lab proof."),
        "",
        "CVSS v3.1 vector: `%s` (score %.1f, %s)."
        % (vector, float(cvss_score), sev) if cvss_score is not None
        else "CVSS v3.1 vector: not yet assessed.",
        "",
        "## Remediation",
        "",
        fix,
        "",
    ]
    return "\n".join(lines)


def evaluate(finding, meta, ps, cvss_score, cvss_vector=None,
             dynamic_evidence=None, duplicate_notes=None,
             duplicate_check_result=None):
    """Evaluate the strict gate for one finding; return the verdict dict.

    ``cvss_vector`` may be empty if the score is already counted elsewhere,
    but the CVSS gate needs AC from the vector — without a vector, that gate FAILS.
    ``duplicate_notes`` is the duplicate-check result (dict/str), not
    a promise to check: without a check result, the duplicate gate FAILS.
    ``duplicate_check_result`` is dict result ``duplicate_check()``
    (same-day, before finalization): if its result
    ``"possible-duplicate"``, the decision is forced down to PARK + warning,
    whatever the other gates return (except a finding already dead → SKIP).

    Result dict containing the verdict per finding + ``warnings`` (warning
    out-of-scope automatic) + ``duplicate_check`` (result check same-day)
    + ``draft_report`` (Patchstack draft, DRAFT only).
    """
    finding = finding or {}
    meta = meta or {}
    ps = ps or {}
    gate = load_gate()
    if cvss_vector is None:
        cvss_vector = finding.get("cvss_vector")
    if cvss_score is None:
        cvss_score = finding.get("cvss_score")
    evidence = _normalise_evidence(dynamic_evidence, finding)
    # Confidence (spec #9, P0): informational only — it never changes
    # the strict-gate decision below. Set on BOTH the decision dict and
    # the finding dict (evaluate receives the finding dict, so mutating
    # it lets callers/reporters read the confidence off the finding).
    confidence = confidence_for(
        finding, dynamic_evidence=evidence,
        static_signals=_static_signal_count(finding))
    finding["confidence"] = confidence
    # Bug type (workstream F): explicit vulnerability class on the
    # finding itself, so the finding-folder renderers can show it
    # without re-deriving it. Only fills in when missing — a caller
    # that already set bug_type keeps its value.
    if not finding.get("bug_type"):
        derived = bug_type_for(finding.get("kind"),
                               finding.get("title"))
        if derived:
            finding["bug_type"] = derived
    warnings = out_of_scope_warnings(finding, ps, cvss_score, cvss_vector)
    if isinstance(duplicate_check_result, dict):
        dup_error = duplicate_check_result.get("fetch_error")
        if dup_error:
            warnings.append(dup_error)
        entries_error = duplicate_check_result.get("entries_error")
        if entries_error:
            warnings.append(entries_error)
        if duplicate_check_result.get("entries_partial"):
            warnings.append(
                "Patchstack entry list is partial — the page lists "
                "fewer entries than the recorded counts, so the "
                "duplicate check may have missed entries; check "
                "manually in Patchstack before submit.")
        corpus_error = duplicate_check_result.get("corpus_error")
        if corpus_error:
            warnings.append(corpus_error)

    # Gate duplicate: result same-day check takes precedence over duplicate_notes.
    if isinstance(duplicate_check_result, dict):
        if duplicate_check_result.get("result") == "possible-duplicate":
            matches = duplicate_check_result.get("matches") or []
            detail = "; ".join(
                (m.get("entry", "")
                 + (" <%s>" % m["url"] if m.get("url") else ""))
                for m in matches[:2])
            dup_gate = ("FAIL", "Likely duplicate (check same-day %s): %s"
                        % (duplicate_check_result.get("date"), detail))
        else:
            checked = duplicate_check_result.get("entries_checked") or 0
            note = ("Same-day duplicate check %s: clear."
                    % duplicate_check_result.get("date"))
            if checked:
                note += (" (%d Patchstack entries checked, %d CVE "
                         "corpus matches attached; corpus %s.)"
                         % (checked,
                            duplicate_check_result.get("corpus_matches")
                            or 0,
                            "checked" if duplicate_check_result.get(
                                "corpus_checked") else "not checked"))
            dup_gate = ("PASS", note)
    else:
        dup_gate = _check_duplicate(duplicate_notes)

    checks = []
    # Order following strict-mode.md (lab -> impact -> CVSS -> role ->
    # eligibility -> duplicate -> never-submit -> freshness -> approval).
    results = {
        "lab_confirmed": _check_lab_confirmed(evidence),
        "substantive_impact": _check_substantive_impact(finding, evidence),
        "cvss_threshold": _check_cvss(finding, cvss_score, cvss_vector,
                                      gate),
        "role_in_scope": _check_role(finding, ps, gate),
        "eligibility": _check_eligibility(meta, gate),
        "duplicate_check": dup_gate,
        "never_submit": _check_never_submit(finding, gate),
        "freshness": _check_freshness(meta, ps),
        "user_approval": _check_approval(finding),
    }
    labels = {c.get("id"): c.get("item", c.get("id"))
              for c in gate.get("checks", [])}
    for item_id, (result, note) in results.items():
        checks.append({"item": item_id,
                       "label": labels.get(item_id, item_id),
                       "result": result, "note": note})
    failed = {c["item"] for c in checks if c["result"] == "FAIL"}
    approved = finding.get("user_approved") is True
    lab_ok = "lab_confirmed" not in failed
    impact_ok = "substantive_impact" not in failed
    # Technical gates = all except approval (approval is a step in the
    # process after the draft, not a property of the finding — but still recorded as FAIL
    # in tabel if not yet exists).
    technical_failed = failed - {"user_approval"}

    name = meta.get("name") or meta.get("slug") or "plugin"
    if not technical_failed:
        decision = "SUBMIT-CANDIDATE"
        if approved:
            rationale = (_t("all_gates_passed_user_approved", 'All strict-gate items passed and the user already approved this submission — the draft below is ready sent manual to Patchstack.'))
        else:
            rationale = (_t("all_gates_passed_submit_candidate", 'All technical gates passed — this finding is a submit candidate submit. The draft below is still a DRAFT: DO NOT submit before the user approves it manually. Tool this never submit own.'))
    elif "duplicate_check" in failed and isinstance(
            duplicate_notes, dict) and duplicate_notes.get(
                "likely_duplicate") is True:
        decision = "SKIP"
        rationale = (_t("likely_duplicate_existing_report", 'Likely duplicate of a report that already exists — submit only waste quota and time. Discard.'))
    elif lab_ok and impact_ok and technical_failed <= {"freshness"}:
        decision = "PARK"
        rationale = (_t("lab_confirmed_finding_freshness_warning", 'Lab-CONFIRMED finding with real impact, but there is warning freshness (e.g. disclosure cluster new / release security-fix fresh). Park in ledger and revisit again after window duplicate cold.'))
    elif lab_ok and impact_ok:
        decision = "DISCLOSE-TO-VENDOR"
        rationale = (_t("lab_confirmed_finding_vendor_disclosure", "Lab-CONFIRMED finding with real impact, but path Patchstack closed (%s). Direct vendor disclosure to vendor %s for changelog credit — not submit to Patchstack. The user decides finally disclose or just park it in the ledger.")
                     % (", ".join(sorted(technical_failed)), name))
    elif (finding.get("status") or evidence.get("status")) == "dead":
        decision = "SKIP"
        rationale = _t("chain_proven_dead_in_lab_not_finding", 'Chain proven dead in lab — not finding.')
    else:
        decision = "PARK"
        rationale = (_t("finding_not_yet_passed_strict_gate", 'Finding has not yet passed the strict gate (%s) and not yet proven full in lab. Park in ledger as static-only — not proven, not refuted — for discussed again later.')
                     % ", ".join(sorted(technical_failed)))

    # Same-day duplicate check takes precedence over everything: a possible
    # a duplicate forces the decision down to PARK + warning — except
    # its findings are really already dead (SKIP stays SKIP).
    dup_possible = (isinstance(duplicate_check_result, dict)
                    and duplicate_check_result.get("result")
                    == "possible-duplicate")
    if dup_possible and decision != "SKIP":
        decision = "PARK"
        rationale = (_t("same_day_duplicate_possible", 'Same-day duplicate check finds a possible duplicate (%s) — decision lowered to PARK. Do not submit before match this checked manual in Patchstack/WPScan/NVD.')
                     % duplicate_check_result.get("date"))
        warnings.append(_t("possible_duplicate_same_day_check_s", 'Possible duplicate (same-day check %s) — decision lowered to PARK.')
                        % duplicate_check_result.get("date"))

    return {
        "finding_id": finding.get("id"),
        "plugin": name,
        "version": meta.get("version"),
        "decision": decision,
        "rationale": rationale,
        "confidence": confidence,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "severity": (severity(cvss_score)
                     if cvss_score is not None else None),
        "approved": approved,
        "approval_required": True,
        "checks_passed": sum(1 for c in checks if c["result"] == "PASS"),
        "checks_failed": sum(1 for c in checks if c["result"] == "FAIL"),
        "gate": checks,
        "warnings": warnings,
        "duplicate_check": duplicate_check_result,
        "draft_report": draft_patchstack_report(
            finding, meta, ps, cvss_score, cvss_vector, evidence),
    }


if __name__ == "__main__":
    # Demo fast: three finding example, each one decision.
    _meta = {"name": "Example Plugin", "slug": "example-plugin",
             "version": "1.0.0", "latest_version": "1.0.0",
             "is_latest": True, "active_installs": 200000,
             "last_updated": "2026-11-01"}
    _ps = {"vdp": "none", "mvdp": False, "present": 0, "patched": 3}
    _dup_ok = {"checked": True, "likely_duplicate": False,
               "checked_date": "2026-12-06"}
    _cases = [
        ("Submit candidate (all passed, no approval yet)",
         {"id": "S1", "kind": "missing-cap-check",
          "title": "Subscriber+ Arbitrary Option Update via REST",
          "file": "includes/api.php", "line": 42, "role": "subscriber",
          "nonce": "obtainable", "status": "confirmed",
          "cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
          "cvss_score": 8.8, "substantive_impact": True,
          "impact": "Subscriber can overwrite site options.",
          "suggested_fix": "Add current_user_can('manage_options')."},
         {"status": "confirmed", "substantive_impact": True},
         _dup_ok, 8.8),
        ("Below threshold (W1 Duplicate Post)",
         {"id": "W1", "kind": "private-post-disclosure",
          "title": "Contributor+ Private-Post Disclosure via check-changes",
          "file": "check-changes-handler.php", "line": 10,
          "role": "contributor", "nonce": "obtainable",
          "status": "confirmed",
          "cvss_vector": "AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
          "cvss_score": 3.1, "substantive_impact": True,
          "impact": "Contributor reads a now-private original post."},
         {"status": "confirmed", "substantive_impact": True},
         _dup_ok, 3.1),
        ("Static-only (not yet PoC)",
         {"id": "S2", "kind": "missing-nonce",
          "title": "Unauthenticated Settings Reset",
          "file": "includes/admin.php", "line": 77,
          "role": "unauthenticated", "nonce": "none",
          "status": "candidate",
          "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
          "cvss_score": 7.5},
         None, None, 7.5),
    ]
    for _label, _f, _ev, _dup, _score in _cases:
        _v = evaluate(_f, _meta, _ps, _score,
                      dynamic_evidence=_ev, duplicate_notes=_dup)
        print("=" * 70)
        print(_label)
        print("Decision: %s" % _v["decision"])
        print("Rationale: %s" % _v["rationale"])
        for _c in _v["gate"]:
            print("  [%s] %-20s %s"
                  % (_c["result"], _c["item"], _c["note"]))
        for _w in _v["warnings"]:
            print("  WARNING: %s" % _w)

    # Demo duplicate_check(): stub fetch_fn as if Patchstack return
    # entry of the same class on a version range that overlaps.
    print("=" * 70)
    print("Same-day duplicate check (stub fetch_fn)")

    def _stub_fetch(slug, finding):
        return {
            "patchstack": [
                {"title": "Duplicate Post <= 4.6 - Contributor+ Missing "
                          "Authorization to Arbitrary Post Duplication",
                 "class": "missing authorization",
                 "affected": "<= 4.6"},
            ],
            "cve": [],
        }

    _w1 = dict(_cases[1][1])  # W1 Duplicate Post, version 4.7
    _w1["version"] = "4.7"
    _dup_result = duplicate_check("duplicate-post", _w1, _stub_fetch)
    print("Check result: %s (date %s, source %s)"
          % (_dup_result["result"], _dup_result["date"],
             ",".join(_dup_result["sources"])))
    for _m in _dup_result["matches"]:
        print("  match: [%s] %s" % (_m["source"], _m["entry"]))
    # The entry above attacks version <= 4.6, whereas the audit is on 4.7:
    # NO overlap, so the result must be clear.
    _v2 = evaluate(_w1, _meta, _ps, 3.1, dynamic_evidence=_cases[1][2],
                   duplicate_check_result=_dup_result)
    print("Decision with check clear: %s" % _v2["decision"])

    # Variant: audit in version 4.5 (still in range <= 4.6) -> duplicate.
    _w1_old = dict(_w1)
    _w1_old["version"] = "4.5"
    _dup_result2 = duplicate_check("duplicate-post", _w1_old, _stub_fetch)
    print("Check result (version 4.5): %s"
          % _dup_result2["result"])
    _v3 = evaluate(_w1_old, _meta, _ps, 3.1,
                   dynamic_evidence=_cases[1][2],
                   duplicate_check_result=_dup_result2)
    print("Decision with a possible duplicate: %s" % _v3["decision"])
    print("Rationale: %s" % _v3["rationale"])
