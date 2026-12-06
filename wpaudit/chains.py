"""chains.py — gabungkan dua temuan lemah jadi satu rantai eskalasi (P1).

Dua temuan yang masing-masing di bawah strict gate kadang berantai menjadi
dampak yang lebih besar: baca data lalu tulis, simpan payload lalu picu,
atau second-order yang baru terlihat di langkah kedua.

- propose_chains(findings, probe_results): usulkan chain dari daftar
  temuan (statis/dinamis) berdasarkan aturan pasangan kind.
- test_chain(chain, lab_url, cookies, context): jalankan langkah chain
  end-to-end di lab (probe pertama lalu kedua, memakai hasil pertama
  sebagai input kedua bila ada variabelnya).
- prove_impact(finding, lab_url, cookies, context): untuk temuan
  CONFIRMED bertipe stored-xss/second-order, cek apakah marker/canary
  terlihat tereksekusi di konteks korban (dummy admin). JUJUR: bila
  tidak bisa dibuktikan otomatis, proven=False + alasan — jangan klaim.

Lab-only + dummy accounts only. TIDAK PERNAH raise karena satu chain
gagal — kegagalan dicatat di hasil.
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
            raise ValueError("lab_url harus localhost, bukan %r" % host)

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
except Exception:  # pragma: no cover - probes belum bisa diimpor
    run_plan = None


# Aturan pasangan kind -> eskalasi. Urutan pasangan tidak penting.
_CHAIN_RULES = [
    {
        "pair": ("info-disclosure", "missing-cap-check"),
        "description": ("Baca data sensitif lewat info-disclosure, lalu "
                        "pakai data itu (id/nonce) untuk menulis lewat "
                        "endpoint tanpa cap-check."),
        "escalation": "baca data lalu tulis",
    },
    {
        "pair": ("stored-xss", "missing-cap-check"),
        "description": ("Simpan payload XSS lewat endpoint tanpa "
                        "cap-check, lalu payload tereksekusi saat korban "
                        "(admin) membuka halaman yang merendernya."),
        "escalation": "simpan payload lalu picu",
    },
    {
        "pair": ("second-order", "info-disclosure"),
        "description": ("Nilai yang disimpan di langkah pertama berubah "
                        "makna di langkah kedua (second-order), lalu bocor "
                        "ke peran yang tidak seharusnya lewat "
                        "info-disclosure."),
        "escalation": "rantai second-order",
    },
]


def _finding_kind(finding):
    """Kind mesin temuan: field kind, atau tebak dari judul/kind teks."""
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
    """True bila temuan tergolong Low: severity Low, atau CVSS < 4.0,
    atau kind info-disclosure tanpa skor (kelas ini hampir selalu Low)."""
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
    """True bila temuan ini terkonfirmasi di hasil probe (bila ada data
    probe). Bila probe_results kosong/None, kembalikan True — penyaringan
    konfirmasi diserahkan ke pemanggil (chain ditandai needs_confirmation).
    """
    if not probe_results:
        return True
    finding_id = finding.get("id") if isinstance(finding, dict) else None
    for result in probe_results:
        if not isinstance(result, dict):
            continue
        if result.get("id") == finding_id and result.get("verdict") == "CONFIRMED":
            return True
        # hasil probe yang merujuk temuan ini lewat static_ref
        if finding_id and finding_id in (result.get("static_ref") or []) \
                and result.get("verdict") == "CONFIRMED":
            return True
    return False


def propose_chains(findings, probe_results):
    """Usulkan chain dari daftar temuan. Kembalikan list chain
    {findings: [id1, id2], description, escalation, rule, needs_confirmation}.

    Satu chain per pasangan temuan yang cocok dengan satu aturan (dua
    temuan yang sama tidak diusulkan dua kali). Bila probe_results
    diberikan, hanya pasangan yang KEDUA temuannya CONFIRMED yang
    diusulkan; bila tidak ada data probe, chain tetap diusulkan tapi
    ditandai needs_confirmation=True (belum terbukti — jangan klaim).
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
    """Jalankan langkah-langkah chain end-to-end di lab.

    chain["steps"]: list probe (dict) — langkah pertama lalu kedua, dengan
    depends_on/variables bila langkah kedua memakai hasil pertama.
    Kembalikan {"chain", "steps": [...hasil probe...], "escalated": bool,
    "evidence": ...}. escalated True HANYA bila langkah kedua
    menghasilkan dampak yang langkah pertama sendiri tidak punya
    (verdict CONFIRMED di langkah kedua sementara langkah pertama bukan
    CONFIRMED, atau marker rentan baru muncul di langkah kedua).
    Bila chain tidak punya steps, kembalikan escalated=False + alasan
    (jangan pura-pura menguji).
    """
    _require_local(lab_url)
    steps = (chain or {}).get("steps") or []
    chain_id = (chain or {}).get("findings") or (chain or {}).get("id")
    if not steps:
        return {"chain": chain_id, "steps": [], "escalated": False,
                "evidence": ("chain tanpa langkah probe — tidak bisa diuji "
                             "otomatis; tulis steps (probe dict dengan "
                             "depends_on/variables) dulu")}
    if run_plan is None:
        return {"chain": chain_id, "steps": [], "escalated": False,
                "evidence": "wpaudit.probes tidak bisa diimpor — chain tidak bisa diuji"}
    audit_dir = tempfile.mkdtemp(prefix="wp-audit-chain-")
    try:
        run_plan(lab_url, steps, [], audit_dir, cookies=cookies,
                 context=context)
        with open(os.path.join(audit_dir, "dynamic.json"), "r",
                  encoding="utf-8") as handle:
            step_results = json.load(handle).get("probes", [])
    except Exception as exc:
        return {"chain": chain_id, "steps": [], "escalated": False,
                "evidence": "gagal menjalankan chain: %s" % exc}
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
                "evidence": "tidak ada hasil probe dari chain"}
    first = step_results[0]
    last = step_results[-1]
    first_impact = (first.get("verdict") == "CONFIRMED"
                    or bool(first.get("vulnerable_marker_found")))
    last_impact = (last.get("verdict") == "CONFIRMED"
                   or bool(last.get("vulnerable_marker_found")))
    escalated = bool(last_impact and not first_impact)
    evidence = {
        "langkah_pertama": {"id": first.get("id"),
                            "verdict": first.get("verdict"),
                            "status": first.get("status_code")},
        "langkah_terakhir": {"id": last.get("id"),
                             "verdict": last.get("verdict"),
                             "status": last.get("status_code"),
                             "marker": last.get("vulnerable_marker_found")},
        "penjelasan": ("langkah kedua menimbulkan dampak yang langkah "
                       "pertama sendiri tidak punya"
                       if escalated else
                       "tidak ada eskalasi: langkah kedua tidak menambah "
                       "dampak di luar langkah pertama"),
    }
    return {"chain": chain_id, "steps": step_results,
            "escalated": escalated, "evidence": evidence}


def prove_impact(finding, lab_url, cookies, context):
    """Buktikan dampak temuan CONFIRMED bertipe stored-xss/second-order
    di konteks korban (dummy admin).

    Ambil halaman/konteks korban (finding["victim_url"] /
    finding["context_url"] / context["victim_url"]) dengan cookie admin,
    lalu cek apakah marker/canary temuan terlihat di sana.
    Kembalikan {"finding_id", "proven": bool, "evidence": ...}.
    JUJUR: bila jenis temuan bukan stored-xss/second-order, tidak ada
    URL korban, tidak ada marker, atau cookie admin tidak tersedia —
    proven=False + alasan (jangan klaim dampak yang tidak terlihat).
    """
    _require_local(lab_url)
    finding_id = finding.get("id") if isinstance(finding, dict) else None
    kind = _finding_kind(finding or {})
    if kind not in ("stored-xss", "second-order"):
        return {"finding_id": finding_id, "proven": False,
                "evidence": ("prove_impact hanya untuk stored-xss / "
                             "second-order, bukan kind %r" % kind)}
    status = str((finding or {}).get("status") or
                 (finding or {}).get("verdict") or "").lower()
    if status and status != "confirmed":
        return {"finding_id": finding_id, "proven": False,
                "evidence": ("temuan belum CONFIRMED (status %r) — "
                             "buktikan dulu di lab sebelum prove_impact"
                             % status)}
    victim_url = ((finding or {}).get("victim_url")
                  or (finding or {}).get("context_url")
                  or (context or {}).get("victim_url"))
    if not victim_url:
        return {"finding_id": finding_id, "proven": False,
                "evidence": ("tidak ada URL konteks korban (victim_url) — "
                             "tidak bisa dibuktikan otomatis; buka halaman "
                             "korban manual sebagai admin dummy dan cari "
                             "markernya")}
    marker = ((finding or {}).get("marker") or (finding or {}).get("canary")
              or (finding or {}).get("vulnerable_marker")
              or (context or {}).get("marker"))
    if not marker:
        return {"finding_id": finding_id, "proven": False,
                "evidence": ("tidak ada marker/canary temuan — tidak ada "
                             "yang bisa dicari di halaman korban")}
    admin_jar = (cookies or {}).get("admin") or (cookies or {}).get("administrator")
    if not admin_jar:
        return {"finding_id": finding_id, "proven": False,
                "evidence": ("cookie admin tidak tersedia — konteks korban "
                             "tidak bisa diambil; sediakan cookies "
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
            "marker_terlihat": proven,
            "curl_returncode": returncode,
            "potongan_body": body[:500],
            "penjelasan": ("marker terlihat di halaman korban (admin) — "
                           "dampak terbukti di konteks korban"
                           if proven else
                           "marker TIDAK terlihat di halaman korban — "
                           "dampak belum terbukti (mungkin payload belum "
                           "tersimpan, halaman korban salah, atau sesi "
                           "admin kedaluwarsa)"),
        },
    }


if __name__ == "__main__":
    demo = [
        {"id": "F1", "kind": "info-disclosure", "cvss_score": 3.1},
        {"id": "F2", "kind": "missing-cap-check", "cvss_score": 5.3},
    ]
    print(json.dumps(propose_chains(demo, None), indent=2,
                     ensure_ascii=False))
