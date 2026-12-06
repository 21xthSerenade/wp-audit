"""chains.py — combine two weak findings into one escalation chain (P1).

Two findings each below the strict gate sometimes chain into bigger
impact: read data then write, store a payload then trigger it,
or a second-order effect only visible at the second step.

- propose_chains(findings, probe_results): propose chains from a
  findings list (static/dynamic) based on kind-pair rules.
- test_chain(chain, lab_url, cookies, context): run the chain steps
  end-to-end in the lab (first probe then second, using the first
  result as input to the second when its variables exist).
- prove_impact(finding, lab_url, cookies, context): for a CONFIRMED
  finding of type stored-xss/second-order, check whether the
  marker/canary shows as executed in the victim context (dummy admin).
  HONEST: when it cannot be proven automatically, proven=False + a
  reason — do not claim.

Lab-only + dummy accounts only. NEVER raise because one chain
failed — failures are recorded in the result.
"""

import json
import os
import tempfile

try:
    from .lab import _require_local
except Exception:  # pragma: no cover
    import urllib.parse

    def _require_local(lab_url):
        host = urllib.parse.urlparse(lab_url).hostname or ""
        if host.lower() not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("lab_url must be localhost, not %r" % host)

try:
    from .utils import run_curl
except Exception:  # pragma: no cover
    import subprocess

    def run_curl(args, timeout=30):
        cmd = ["curl", "-sS", "--max-time", str(timeout)] + list(args)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout + 5)
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired:
            return 124, "", "curl timeout"
        except Exception as exc:
            return 1, "", str(exc)

try:
    from .probes import run_plan
except Exception:  # pragma: no cover - probes cannot be imported yet
    run_plan = None


# Kind-pair rules -> escalation. Pair order does not matter.
_CHAIN_RULES = [
    {
        "pair": ("info-disclosure", "missing-cap-check"),
        "description": ("Read sensitive data via info-disclosure, then "
                        "use that data (id/nonce) to write via an "
                        "endpoint without a cap-check."),
        "escalation": "read data then write",
    },
    {
        "pair": ("stored-xss", "missing-cap-check"),
        "description": ("Store an XSS payload via an endpoint without "
                        "a cap-check, then the payload executes when the "
                        "victim (admin) opens the page that renders it."),
        "escalation": "store payload then trigger",
    },
    {
        "pair": ("second-order", "info-disclosure"),
        "description": ("A value stored in the first step changes "
                        "meaning in the second step (second-order), then "
                        "leaks to a role that should not see it via "
                        "info-disclosure."),
        "escalation": "second-order chain",
    },
]


def _finding_kind(finding):
    """Machine kind of a finding: the kind field, or guessed from the title/kind text."""
    if not isinstance(finding, dict):
        return ""
    kind = str(finding.get("kind") or "").strip().lower()
    if kind:
        return kind
    text = ("%s %s" % (finding.get("title") or "",
                       finding.get("id") or "")).lower()
    for candidate in ("info-disclosure", "stored-xss", "second-order",
                      "missing-cap-check", "missing-nonce", "idor",
                      "sqli", "csrf"):
        if candidate in text:
            return candidate
    return ""


def _is_low(finding):
    """True when a finding counts as Low: severity Low, or CVSS < 4.0,
    or kind info-disclosure without a score (this class is almost always Low)."""
    if not isinstance(finding, dict):
        return False
    severity = str(finding.get("severity") or "").strip().lower()
    if severity == "low":
        return True
    score = finding.get("cvss_score")
    if isinstance(score, (int, float)):
        return score < 4.0
    return _finding_kind(finding) == "info-disclosure"


def _is_confirmed(finding, probe_results):
    """True when this finding is confirmed in the probe results (when probe
    data exists). When probe_results is empty/None, return True —
    confirmation filtering is left to the caller (the chain is marked
    needs_confirmation).
    """
    if not probe_results:
        return True
    finding_id = finding.get("id") if isinstance(finding, dict) else None
    for result in probe_results:
        if not isinstance(result, dict):
            continue
        if result.get("id") == finding_id and result.get("verdict") == "CONFIRMED":
            return True
        # probe result referring to this finding via static_ref
        if finding_id and finding_id in (result.get("static_ref") or []) \
                and result.get("verdict") == "CONFIRMED":
            return True
    return False


def propose_chains(findings, probe_results):
    """Propose chains from a findings list. Return a list of chains
    {findings: [id1, id2], description, escalation, rule, needs_confirmation}.

    One chain per finding pair matching one rule (the same two findings
    are not proposed twice). When probe_results is given, only pairs
    where BOTH findings are CONFIRMED are proposed; when there is no
    probe data, chains are still proposed but marked
    needs_confirmation=True (not yet proven — do not claim).
    """
    findings = [f for f in (findings or []) if isinstance(f, dict)]
    chains = []
    seen_pairs = set()
    for rule in _CHAIN_RULES:
        kind_a, kind_b = rule["pair"]
        group_a = [f for f in findings if _finding_kind(f) == kind_a]
        group_b = [f for f in findings if _finding_kind(f) == kind_b]
        for first in group_a:
            for second in group_b:
                if first is second:
                    continue
                pair = tuple(sorted([str(first.get("id")),
                                     str(second.get("id"))]))
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                confirmed = (_is_confirmed(first, probe_results)
                             and _is_confirmed(second, probe_results))
                if probe_results and not confirmed:
                    continue
                chains.append({
                    "findings": [first.get("id"), second.get("id")],
                    "description": rule["description"],
                    "escalation": rule["escalation"],
                    "rule": "%s + %s" % (kind_a, kind_b),
                    "needs_confirmation": bool(probe_results is None
                                               or not probe_results),
                })
    return chains


def test_chain(chain, lab_url, cookies, context):
    """Run the chain steps end-to-end in the lab.

    chain["steps"]: list of probes (dict) — first step then second, with
    depends_on/variables when the second step uses the first result.
    Return {"chain", "steps": [...probe results...], "escalated": bool,
    "evidence": ...}. escalated is True ONLY when the second step
    produces impact the first step alone does not have
    (verdict CONFIRMED on the second step while the first step is not
    CONFIRMED, or a new vulnerable marker appears on the second step).
    When the chain has no steps, return escalated=False + a reason
    (do not pretend to test).
    """
    _require_local(lab_url)
    steps = (chain or {}).get("steps") or []
    chain_id = (chain or {}).get("findings") or (chain or {}).get("id")
    if not steps:
        return {"chain": chain_id, "steps": [], "escalated": False,
                "evidence": ("chain without probe steps — cannot be tested "
                             "automatically; write steps first (probe dicts "
                             "with depends_on/variables)")}
    if run_plan is None:
        return {"chain": chain_id, "steps": [], "escalated": False,
                "evidence": "wpaudit.probes cannot be imported — chain cannot be tested"}
    audit_dir = tempfile.mkdtemp(prefix="wp-audit-chain-")
    try:
        run_plan(lab_url, steps, [], audit_dir, cookies=cookies,
                 context=context)
        with open(os.path.join(audit_dir, "dynamic.json"), "r",
                  encoding="utf-8") as handle:
            step_results = json.load(handle).get("probes", [])
    except Exception as exc:
        return {"chain": chain_id, "steps": [], "escalated": False,
                "evidence": "failed to run chain: %s" % exc}
    finally:
        try:
            for name in ("dynamic.json", "manual-test.md", "probes.log"):
                path = os.path.join(audit_dir, name)
                if os.path.exists(path):
                    os.unlink(path)
            os.rmdir(audit_dir)
        except OSError:
            pass
    if not step_results:
        return {"chain": chain_id, "steps": [], "escalated": False,
                "evidence": "no probe results from the chain"}
    first = step_results[0]
    last = step_results[-1]
    first_impact = (first.get("verdict") == "CONFIRMED"
                    or bool(first.get("vulnerable_marker_found")))
    last_impact = (last.get("verdict") == "CONFIRMED"
                   or bool(last.get("vulnerable_marker_found")))
    escalated = bool(last_impact and not first_impact)
    evidence = {
        "first_step": {"id": first.get("id"),
                            "verdict": first.get("verdict"),
                            "status": first.get("status_code")},
        "last_step": {"id": last.get("id"),
                             "verdict": last.get("verdict"),
                             "status": last.get("status_code"),
                             "marker": last.get("vulnerable_marker_found")},
        "explanation": ("the second step causes impact the first step "
                       "alone does not have"
                       if escalated else
                       "no escalation: the second step adds no impact "
                       "beyond the first step"),
    }
    return {"chain": chain_id, "steps": step_results,
            "escalated": escalated, "evidence": evidence}


def prove_impact(finding, lab_url, cookies, context):
    """Prove the impact of a CONFIRMED finding of type stored-xss/second-order
    in the victim context (dummy admin).

    Fetch the victim page/context (finding["victim_url"] /
    finding["context_url"] / context["victim_url"]) with the admin cookie,
    then check whether the finding marker/canary shows up there.
    Return {"finding_id", "proven": bool, "evidence": ...}.
    HONEST: when the finding type is not stored-xss/second-order, there is
    no victim URL, no marker, or the admin cookie is not available —
    proven=False + a reason (do not claim impact that is not visible).
    """
    _require_local(lab_url)
    finding_id = finding.get("id") if isinstance(finding, dict) else None
    kind = _finding_kind(finding or {})
    if kind not in ("stored-xss", "second-order"):
        return {"finding_id": finding_id, "proven": False,
                "evidence": ("prove_impact is only for stored-xss / "
                             "second-order, not kind %r" % kind)}
    status = str((finding or {}).get("status") or
                 (finding or {}).get("verdict") or "").lower()
    if status and status != "confirmed":
        return {"finding_id": finding_id, "proven": False,
                "evidence": ("finding not yet CONFIRMED (status %r) — "
                             "prove it in the lab first before prove_impact"
                             % status)}
    victim_url = ((finding or {}).get("victim_url")
                  or (finding or {}).get("context_url")
                  or (context or {}).get("victim_url"))
    if not victim_url:
        return {"finding_id": finding_id, "proven": False,
                "evidence": ("no victim context URL (victim_url) — "
                             "cannot be proven automatically; open the "
                             "victim page manually as the dummy admin and "
                             "look for the marker")}
    marker = ((finding or {}).get("marker") or (finding or {}).get("canary")
              or (finding or {}).get("vulnerable_marker")
              or (context or {}).get("marker"))
    if not marker:
        return {"finding_id": finding_id, "proven": False,
                "evidence": ("no finding marker/canary — nothing to "
                             "look for on the victim page")}
    admin_jar = (cookies or {}).get("admin") or (cookies or {}).get("administrator")
    if not admin_jar:
        return {"finding_id": finding_id, "proven": False,
                "evidence": ("admin cookie not available — victim context "
                             "cannot be fetched; provide cookies "
                             "{'admin': <jar>}")}
    if victim_url.startswith("{lab}"):
        victim_url = victim_url.replace("{lab}", lab_url.rstrip("/"))
    args = ["-X", "GET"]
    if os.path.exists(str(admin_jar)):
        args += ["--cookie", str(admin_jar), "--cookie-jar", str(admin_jar)]
    else:
        args += ["-H", "Cookie: %s" % admin_jar]
    args.append(victim_url)
    returncode, stdout, stderr = run_curl(args, timeout=35)
    body = stdout or ""
    proven = marker in body
    return {
        "finding_id": finding_id,
        "proven": proven,
        "evidence": {
            "victim_url": victim_url,
            "marker": marker,
            "marker_visible": proven,
            "curl_returncode": returncode,
            "body_snippet": body[:500],
            "explanation": ("marker visible on the victim page (admin) — "
                           "impact proven in the victim context"
                           if proven else
                           "marker NOT visible on the victim page — "
                           "impact not yet proven (payload may not be "
                           "stored yet, wrong victim page, or the admin "
                           "session expired)"),
        },
    }


if __name__ == "__main__":
    demo = [
        {"id": "F1", "kind": "info-disclosure", "cvss_score": 3.1},
        {"id": "F2", "kind": "missing-cap-check", "cvss_score": 5.3},
    ]
    print(json.dumps(propose_chains(demo, None), indent=2,
                     ensure_ascii=False))
