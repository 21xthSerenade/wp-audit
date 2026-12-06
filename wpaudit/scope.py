"""scope.py — Patchstack scope filter for findings (code, not just data).

Rules enforced here (source: strict-mode.md + strict_gate.json):
  (a) payment bypass / price tampering OUT outside mVDP
  (b) private/draft post disclosure OUT outside mVDP, except
      extremely_sensitive=True
  (c) Contributor+ roles (contributor/author/editor/admin) OUT except
      when the plugin is confirmed mVDP
  (d) a finding must carry the `duplicate_check` field (filled in by the
      verdict stage); when empty -> a "duplicate-check pending" warning

Used by the verdict/report stage before a finding enters a submittable draft.
This function NEVER touches the network and NEVER decides submission — the final
decision stays with the user.
"""

# Roles always in standard Patchstack scope.
STANDARD_ROLES = {"unauthenticated", "subscriber", "customer"}

# Roles needing confirmed mVDP (contributor) or never
# in scope (author/editor/admin — no low-priv attacker).
OUT_OF_SCOPE_ROLES = {"contributor", "author", "editor", "admin"}

# Class (a) keywords: payment bypass / price tampering.
_PAYMENT_KEYWORDS = (
    "payment bypass", "payment-bypass", "price tampering",
    "price-tampering", "membership bypass", "bypass pembayaran",
    "pembayaran", "price manipulation",
)

# Class (b) keywords: private/draft post disclosure.
_PRIVATE_KEYWORDS = (
    "private post", "private-post", "private-post disclosure",
    "draft post", "draft-post", "unpublished course",
    "unpublished post", "private content",
)

# meta/ps dict keys indicating confirmed mVDP.
_MVDP_KEYS = ("mvdp", "mvdP", "mVDP", "has_mvdp", "in_mvdp",
              "mvdp_confirmed")


def is_mvdp(meta, ps):
    """True when the plugin is a confirmed mVDP member (from meta or ps)."""
    for source in (meta, ps):
        if not isinstance(source, dict):
            continue
        for key in _MVDP_KEYS:
            if source.get(key) is True:
                return True
        # Patchstack sometimes writes vdp as the string "mVDP"/"mvdp".
        vdp = source.get("vdp")
        if isinstance(vdp, str) and vdp.strip().lower() in ("mvdp", "mvdP"):
            return True
    return False


def _finding_text(finding):
    """Small text (kind + title + hypothesis) for keyword matching."""
    parts = []
    for key in ("kind", "title", "hypothesis", "description"):
        value = finding.get(key)
        if isinstance(value, str):
            parts.append(value)
    return " ".join(parts).lower()


def scope_check(finding, meta, ps):
    """A finding's scope verdict.

    Return {"in_scope": bool, "reason": str} (+ extra flag
    "duplicate_check_pending": True when rule (d) is the blocker).
    Check order: (a) payment -> (b) private/draft -> (c) role -> (d) duplicate.
    """
    finding = finding or {}
    meta = meta or {}
    ps = ps or {}
    mvdp = is_mvdp(meta, ps)
    text = _finding_text(finding)
    role = str(finding.get("role") or "").strip().lower()

    # (a) payment bypass / price tampering — OUT outside mVDP.
    if any(keyword in text for keyword in _PAYMENT_KEYWORDS):
        if not mvdp:
            return {
                "in_scope": False,
                "reason": ("payment bypass / price tampering outside mVDP "
                           "(Patchstack does not process this class outside "
                           "mVDP)"),
            }

    # (b) private/draft post disclosure — OUT outside mVDP, except
    # when the finding is marked extremely_sensitive (exceptional impact,
    # decided manually — default False).
    if any(keyword in text for keyword in _PRIVATE_KEYWORDS):
        if finding.get("extremely_sensitive") is True:
            pass  # passes rule (b), move on to the next check
        elif not mvdp:
            return {
                "in_scope": False,
                "reason": ("private/draft post disclosure outside mVDP "
                           "(Patchstack does not process this class outside "
                           "mVDP)"),
            }

    # (c) Contributor+ roles — OUT unless mVDP is confirmed.
    if role in OUT_OF_SCOPE_ROLES:
        if not mvdp:
            return {
                "in_scope": False,
                "reason": ("role %s (Contributor+) outside mVDP — "
                           "standard Patchstack only accepts "
                           "Unauthenticated / Subscriber / Customer" % role),
            }

    # (d) duplicate check must be filled in (filled in by the verdict stage).
    # When empty, do not silently pass it: return the warning as the reason.
    duplicate_check = finding.get("duplicate_check")
    if not duplicate_check:
        return {
            "in_scope": False,
            "reason": ("duplicate-check pending: duplicate check "
                       "(Patchstack/WPScan/NVD/changelog) not run yet "
                       "or not recorded in finding.duplicate_check"),
            "duplicate_check_pending": True,
        }

    return {
        "in_scope": True,
        "reason": ("in Patchstack scope (role %s%s, duplicate check: %s)"
                   % (role or "?",
                      ", confirmed mVDP" if mvdp else "",
                      duplicate_check)),
    }


def probe_scope(probe, mvdp_confirmed=False):
    """Scope label for one probe from probe_library.json.

    Return (scope, scope_reason) with scope one of:
    "in-scope" | "out-of-scope" | "never-submit".
    """
    declared = (probe or {}).get("scope", "in-scope")
    role = str((probe or {}).get("role") or "").strip().lower()
    note = (probe or {}).get("scope_note") or ""

    if declared == "never-submit":
        return "never-submit", note or "Patchstack never-submit class"
    if declared == "out-of-scope-mvdp-only" or role in OUT_OF_SCOPE_ROLES:
        if mvdp_confirmed:
            return "in-scope", "mVDP confirmed — in scope"
        return "out-of-scope", "Contributor+ without mVDP"
    return "in-scope", note or "Unauthenticated/Subscriber/Customer roles"


if __name__ == "__main__":
    contoh = {"id": "S1", "kind": "payment-bypass",
              "title": "Unauthenticated payment bypass",
              "role": "unauthenticated", "duplicate_check": "checked"}
    print(scope_check(contoh, {}, {"mvdp": False}))
    print(scope_check(contoh, {}, {"mvdp": True}))
    print(scope_check({"kind": "info-disclosure",
                       "title": "Private post disclosure",
                       "role": "unauthenticated"}, {}, {}))
