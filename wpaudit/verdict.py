"""Evaluasi strict gate Patchstack dan vonis atas sebuah temuan.

Satu item gate gagal = tidak boleh submit (strict-mode.md). Keputusan:

- SUBMIT-CANDIDATE   — semua gate teknis lolos. Draf laporan dibuat, tapi
                       tetap DRAFT: submit HANYA setelah persetujuan manual
                       Arief. Tool ini TIDAK PERNAH submit sendiri.
- PARK               — temuan disimpan di ledger untuk dibahas lagi
                       (static-only, belum terbukti, atau menunggu jendela
                       duplikat dingin / persetujuan). Keputusan ini JUGA
                       yang dipakai bila same-day duplicate check menemukan
                       kemungkinan duplikat (lihat duplicate_check()).
- DISCLOSE-TO-VENDOR — temuan lab-CONFIRMED dan berdampak nyata, tapi jalur
                       Patchstack tertutup (di bawah threshold / role di
                       luar scope / cocok pola never-submit / No VDP).
                       Jalur Zephyr: disclosure langsung ke vendor untuk
                       changelog credit. Arief yang memutuskan akhirnya
                       disclose atau parkir saja.
- SKIP               — buang: kemungkinan duplikat yang sudah pasti,
                       atau rantai sudah terbukti mati (dead). Cocok pola
                       never-submit saja TIDAK cukup untuk SKIP bila
                       temuannya genuine dan lab-CONFIRMED — ledger justru
                       tempatnya temuan seperti itu (lihat FooGallery /
                       LearnPress / Rank Math yang semuanya PARKED).

Cara pakai (lihat ARCHITECTURE.md)::

    verdict = evaluate(finding, meta, ps, cvss_score,
                       cvss_vector="AV:N/...", dynamic_evidence={...},
                       duplicate_notes={...})

``finding`` mengikuti skema temuan di ARCHITECTURE.md, ditambah kunci
opsional: ``substantive_impact`` (bool), ``zero_day`` (bool),
``user_approved`` (bool), ``never_submit`` (id pola NS-xx atau True),
``description`` / ``impact`` (teks bebas), ``suggested_fix`` (teks).
``meta`` dari fetch.json, ``ps`` dari fetch_patchstack (kunci ``vdp`` /
``mvdp``, ``freshness_warnings``). ``dynamic_evidence`` berupa dict
``{"status": "confirmed"|"not-confirmed"|"blocked"|"dead", ...}`` atau
string status; bila kosong, dipakai ``finding["status"]``.
``duplicate_notes`` berupa dict ``{"checked": bool,
"likely_duplicate": bool, "entries": [...]}`` atau string catatan.
"""

import json
import os
from datetime import date

try:  # dipakai sebagai paket (wp-audit/wpaudit/...)
    from .cvss import parse_vector, severity
except ImportError:  # dipakai sebagai modul lepas (python3 verdict.py)
    from cvss import parse_vector, severity

__all__ = ["evaluate", "draft_patchstack_report", "load_gate",
           "duplicate_check", "out_of_scope_warnings", "confidence_for"]

# Role yang selalu dalam scope program standar Patchstack.
_STANDARD_ROLES = ("unauthenticated", "subscriber", "customer")

# Pemetaan kind mesin (skema temuan) ke pola never-submit, supaya
# verdict.py bisa mengenali pola umum tanpa harus diberi label manual.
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
    """Lokasi data/strict_gate.json relatif terhadap repo ini."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "strict_gate.json")


def load_gate():
    """Muat strict_gate.json; bila file hilang, kembalikan gate bawaan."""
    try:
        with open(_gate_path(), "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {
            "thresholds": {"min_cvss": 6.5, "min_ac": "L",
                           "min_installs": 100},
            "never_submit": [],
            "roles_in_scope": {"standard": list(_STANDARD_ROLES),
                               "mvdp_extra": ["contributor"]},
            "checks": [],
        }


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
    """True bila plugin terkonfirmasi anggota mVDP (dari data Patchstack)."""
    if not isinstance(ps, dict):
        return False
    if ps.get("mvdp") is True:
        return True
    vdp = str(ps.get("vdp") or "").strip().lower()
    return vdp in ("mvdp", "active-mvdp", "active mvdp", "m-vdp")


def _parse_int(value):
    """Ubah '2,000,000+' / 2000000 / None menjadi int atau None."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    digits = "".join(ch for ch in str(value) if ch.isdigit())
    return int(digits) if digits else None


def _normalise_evidence(dynamic_evidence, finding):
    """Samakan bentuk bukti dinamis menjadi dict dengan kunci 'status'."""
    if isinstance(dynamic_evidence, str):
        evidence = {"status": dynamic_evidence}
    elif isinstance(dynamic_evidence, dict):
        evidence = dict(dynamic_evidence)
    else:
        evidence = {}
    if "status" not in evidence:
        # Jatuh kembali ke status temuan (candidate/confirmed/dead/weak).
        evidence["status"] = finding.get("status") or "candidate"
    evidence["status"] = str(evidence["status"]).strip().lower()
    return evidence


def _check_lab_confirmed(evidence):
    status = evidence.get("status", "")
    if status == "confirmed":
        return "PASS", "Terbukti di lab (CONFIRMED)."
    if status == "blocked":
        return "FAIL", ("Bukti dinamis BLOCKED — temuan belum terbukti "
                        "maupun terbantah; parkir sebagai static-only.")
    if status == "dead":
        return "FAIL", "Rantai terbukti mati di lab (dead)."
    return "FAIL", ("Belum CONFIRMED di lab (status: %s) — static-only."
                    % (status or "tidak diketahui"))


def _check_substantive_impact(finding, evidence):
    # Bendera eksplisit dari fase dinamis / temuan menang atas segalanya.
    for src in (evidence, finding):
        if src.get("substantive_impact") is True:
            return "PASS", "Bukti menunjukkan dampak nyata."
        if src.get("substantive_impact") is False:
            return "FAIL", "Dampak dinyatakan tidak substantif."
    # Tanpa bendera eksplisit, gate ini gagal tertutup: dampak yang tidak
    # dinyatakan sama berbahayanya dengan dampak yang tidak ada.
    return "FAIL", ("Dampak substantif belum dinyatakan/dibuktikan — "
                    "isi substantive_impact pada bukti dinamis.")


def _check_cvss(finding, cvss_score, cvss_vector, gate):
    threshold = gate.get("thresholds", {})
    min_cvss = threshold.get("min_cvss", 6.5)
    min_ac = threshold.get("min_ac", "L")
    if finding.get("zero_day") is True:
        return ("PASS", "Zero Day (memenuhi guideline 22.4) — "
                        "threshold CVSS tidak berlaku.")
    if cvss_score is None:
        return "FAIL", "Skor CVSS belum dihitung."
    ac = None
    if cvss_vector:
        try:
            ac = parse_vector(cvss_vector).get("AC")
        except ValueError as exc:
            return "FAIL", "Vektor CVSS tidak valid: %s" % exc
    if ac is None:
        return ("FAIL", "Attack Complexity tidak diketahui (vektor "
                        "tidak disertakan) — tidak bisa lolos gate.")
    if float(cvss_score) >= float(min_cvss) and ac == min_ac:
        return ("PASS", "CVSS %.1f >= %.1f dengan AC %s."
                % (float(cvss_score), float(min_cvss), ac))
    return ("FAIL", "CVSS %.1f / AC %s — butuh >= %.1f dengan AC %s."
            % (float(cvss_score), ac, float(min_cvss), min_ac))


def _check_role(finding, ps, gate):
    role = str(finding.get("role") or "").strip().lower()
    if not role:
        return "FAIL", "Role penyerang tidak dinyatakan pada temuan."
    standard = gate.get("roles_in_scope", {}).get(
        "standard", list(_STANDARD_ROLES))
    if role in standard:
        return "PASS", "Role %s dalam scope standar." % role
    extra = gate.get("roles_in_scope", {}).get("mvdp_extra", ["contributor"])
    if role in extra:
        if _is_mvdp(ps):
            return "PASS", "Role %s dalam scope karena plugin mVDP." % role
        return ("FAIL", "Role %s hanya dalam scope bila plugin mVDP — "
                        "mVDP tidak terkonfirmasi." % role)
    return ("FAIL", "Role %s di luar scope (butuh Admin/Author/Editor "
                    "atau lebih tinggi)." % role)


def _check_eligibility(meta, gate):
    threshold = gate.get("thresholds", {})
    # Spec #8 (relaxed rules): minimum installs untuk gate submission
    # adalah 100 (minimum Patchstack), BUKAN preferensi 100K/50K Arief.
    # Di bawah 100K hanya catatan info di pesan PASS — bukan FAIL.
    min_installs = threshold.get("min_installs", 100)
    problems = []
    installs = _parse_int((meta or {}).get("active_installs"))
    if installs is None:
        problems.append("jumlah installs tidak diketahui")
    elif installs < int(min_installs):
        problems.append("installs %d < %d" % (installs, int(min_installs)))
    version = (meta or {}).get("version")
    latest = (meta or {}).get("latest_version")
    is_latest = (meta or {}).get("is_latest")
    if is_latest is False or (latest and version and version != latest):
        problems.append("versi %s bukan terbaru (%s)"
                        % (version, latest))
    elif is_latest is None and not latest:
        problems.append("status versi terbaru tidak terkonfirmasi")
    updated = (meta or {}).get("last_updated")
    if updated:
        try:
            year = int(str(updated)[:4])
            if date.today().year - year > 3:
                problems.append("terakhir diupdate %s (> 3 tahun)" % updated)
        except ValueError:
            problems.append("tanggal last_updated tidak bisa dibaca: %s"
                            % updated)
    else:
        problems.append("tanggal last_updated tidak tersedia")
    if problems:
        return "FAIL", "Eligibility gagal: " + "; ".join(problems) + "."
    note = ""
    if installs is not None and installs < 100000:
        # Info saja (spec #8): di bawah preferensi 100K Arief, tapi
        # tetap lolos gate — fokus severity yang menentukan.
        note = (" (di bawah preferensi 100K Arief — info saja, tetap "
                "lolos gate)")
    return ("PASS", "Versi terbaru, %s installs, diupdate %s.%s"
            % (installs, updated, note))


def _check_duplicate(duplicate_notes):
    if duplicate_notes is None:
        return ("FAIL", "Duplicate check belum dijalankan — wajib di hari "
                        "yang sama dengan keputusan submit.")
    if isinstance(duplicate_notes, dict):
        if duplicate_notes.get("likely_duplicate") is True:
            entries = duplicate_notes.get("entries") or []
            detail = "; ".join(str(e) for e in entries[:3])
            return ("FAIL", "Kemungkinan duplikat: %s"
                    % (detail or "kelas + rentang versi sama ditemukan."))
        if duplicate_notes.get("checked") is True:
            when = duplicate_notes.get("checked_date") or "hari ini"
            return ("PASS", "Duplicate check %s: tidak ada entri dengan "
                            "kelas + rentang versi yang sama." % when)
        return "FAIL", "Duplicate check belum selesai (checked=false)."
    text = str(duplicate_notes).strip()
    lowered = text.lower()
    if "tidak ada duplikat" in lowered or "no duplicate" in lowered:
        return "PASS", "Duplicate check: %s" % text
    return "FAIL", "Duplicate check tidak meyakinkan: %s" % text


def _match_never_submit(finding, gate):
    """Kembalikan entri never-submit yang cocok, atau None."""
    entries = gate.get("never_submit", [])
    by_id = {e.get("id"): e for e in entries if e.get("id")}
    # 1. Label eksplisit dari fase statis/dinamis (paling bisa dipercaya).
    explicit = finding.get("never_submit")
    if explicit is True:
        return {"id": "NS-?", "pattern": "ditandai never-submit",
                "rule": "label manual"}
    if isinstance(explicit, str) and explicit in by_id:
        return by_id[explicit]
    # 2. Pemetaan kind mesin -> pola.
    kind = str(finding.get("kind") or "").strip().lower()
    if kind in _KIND_TO_NEVER_SUBMIT:
        matched = by_id.get(_KIND_TO_NEVER_SUBMIT[kind])
        if matched:
            return matched
    # 3. Pencocokan frasa khas pada kind + judul + deskripsi.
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
        return ("FAIL", "Cocok pola never-submit %s: %s (%s)."
                % (matched.get("id"), matched.get("pattern"),
                   matched.get("rule", "")))
    return "PASS", "Tidak cocok dengan pola never-submit."


def _check_freshness(meta, ps):
    warnings = []
    for src in (ps, meta):
        if isinstance(src, dict):
            warnings.extend(src.get("freshness_warnings") or [])
    if warnings:
        return ("FAIL", "Peringatan freshness: " + "; ".join(warnings) + ".")
    return "PASS", "Versi terbaru, tanpa klaster disclosure 30 hari terakhir."


def _check_approval(finding):
    if finding.get("user_approved") is True:
        return "PASS", "Arief menyetujui submission ini."
    return ("FAIL", "Belum ada persetujuan manual Arief untuk draf ini — "
                    "wajib sebelum submit apa pun.")


def _class_keywords(finding):
    """Kata kunci kelas temuan untuk pencocokan duplikat (huruf kecil)."""
    words = set()
    kind = str(finding.get("kind") or "").replace("-", " ").replace("_", " ")
    for word in (kind + " " + str(finding.get("title") or "")).lower().split():
        word = word.strip(".,;:()[]\"'")
        if len(word) >= 4:
            words.add(word)
    # Kata umum yang tidak membedakan kelas — buang supaya tidak false positive.
    words -= {"via", "with", "post", "user", "wordpress", "plugin", "theme",
              "allows", "attacker", "vulnerability", "arbitrary"}
    return words


def _version_in_affected(version, affected_text):
    """True bila versi audit masuk rentang affected (atau tak diketahui).

    Mengenali pola umum: "≤1.2.3", "<=1.2.3", "<1.2.3", "1.0.0 - 1.2.3",
    "up to 1.2.3", "through 1.2.3". Bila tidak ada info versi pada entri,
    kembalikan True (konservatif — strict mode lebih takut duplikat yang
    lolos daripada false alarm yang masih bisa dicek manual).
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
    # Rentang "a - b": duplikat bila audited <= b.
    if "-" in text and len(numbers) >= 2:
        upper = _as_tuple(numbers[1])
        if upper is not None:
            return audited <= upper
    # Batas atas "≤ / <= / < / up to / through x": duplikat bila audited <= x.
    if any(tok in lowered for tok in ("≤", "<=", "<", "up to", "through",
                                      "before", "earlier than")):
        upper = _as_tuple(numbers[0])
        if upper is not None:
            return audited <= upper
    # Tanpa operator: duplikat bila versinya sama dengan yang disebut.
    return any(_as_tuple(n) == audited for n in numbers)


def duplicate_check(slug, finding, fetch_fn):
    """Same-day duplicate check sebelum finalisasi finding (WAJIB).

    Query ulang Patchstack DB + feed CVE pada tanggal finalisasi lewat
    ``fetch_fn`` (callable milik fetch.py — modul ini tidak tahu cara
    scrape-nya). ``fetch_fn(slug, finding)`` harus mengembalikan dict
    dengan kunci ``"patchstack"`` dan/atau ``"cve"`` berisi list entri;
    tiap entri berupa dict (``title``/``class``/``affected``) atau string.
    Boleh juga mengembalikan list polos (dianggap satu sumber).

    Mengembalikan dict yang dicatat di verdict.json::

        {"date": "2026-12-06", "sources": ["patchstack", "cve"],
         "result": "clear" | "possible-duplicate",
         "matches": [...], "fetch_error": "..." (bila fetch gagal)}

    ``"possible-duplicate"`` bila ada entri dengan kelas yang sama DAN
    rentang versi yang tumpang tindih (atau rentang tak diketahui).
    Bila fetch gagal, result tetap "clear" TAPI ``fetch_error`` terisi —
    CLI wajib menampilkan peringatan itu, dan cek manual tetap wajib
    sebelum submit (cek publik tidak bisa membuktikan tidak ada
    duplikat privat).
    """
    today = date.today().isoformat()
    result = {"date": today, "sources": [], "result": "clear",
              "matches": []}
    try:
        raw = fetch_fn(slug, finding)
    except Exception as exc:  # noqa: BLE001 — fetch eksternal boleh gagal
        result["fetch_error"] = ("fetch duplicate check gagal: %s — "
                                 "cek manual di Patchstack/WPScan/NVD "
                                 "wajib sebelum submit." % exc)
        result["sources"] = ["patchstack", "cve"]
        return result
    if isinstance(raw, dict):
        sources = raw
    elif isinstance(raw, list):
        sources = {"patchstack": raw}
    else:
        sources = {}
    keywords = _class_keywords(finding)
    version = finding.get("version")
    for source_name in ("patchstack", "cve"):
        entries = sources.get(source_name) or []
        if entries:
            result["sources"].append(source_name)
        for entry in entries:
            if isinstance(entry, dict):
                entry_text = " ".join(str(entry.get(k) or "") for k in
                                      ("title", "class", "type", "summary"))
                affected = (entry.get("affected")
                            or entry.get("affected_versions")
                            or entry.get("versions") or "")
            else:
                entry_text, affected = str(entry), ""
            entry_words = set(entry_text.lower().split())
            # Kelas sama = ada kata kunci kelas yang tumpang tindih.
            shared = keywords & entry_words
            kind = str(finding.get("kind") or "").replace("-", " ")
            kind_match = kind and kind in entry_text.lower()
            if not (shared or kind_match):
                continue
            if _version_in_affected(version, affected):
                result["matches"].append({
                    "source": source_name,
                    "entry": entry_text.strip()[:200],
                    "affected": str(affected)[:120],
                    "shared_keywords": sorted(shared),
                })
    if result["matches"]:
        result["result"] = "possible-duplicate"
    if not result["sources"]:
        result["sources"] = ["patchstack", "cve"]
    return result


def out_of_scope_warnings(finding, ps, cvss_score=None, cvss_vector=None):
    """Peringatan out-of-scope otomatis untuk satu temuan (list string).

    Dipakai evaluate() supaya tiap finding membawa daftar warning-nya
    sendiri — bukan cuma FAIL di tabel gate. Aturan: payment bypass dan
    private-post disclosure hanya diperingatkan bila plugin BUKAN mVDP
    (di mVDP keduanya dalam scope); Contributor+ tanpa mVDP dan role
    Admin/Author/Editor selalu diperingatkan; CVSS di bawah threshold
    dan AC High juga.
    """
    warnings = []
    gate = load_gate()
    threshold = gate.get("thresholds", {})
    min_cvss = float(threshold.get("min_cvss", 6.5))
    kind = str(finding.get("kind") or "").strip().lower()
    haystack = " ".join([kind, str(finding.get("title") or ""),
                         str(finding.get("description") or ""),
                         str(finding.get("impact") or "")]).lower()
    mvdp = _is_mvdp(ps)
    if not mvdp and ("payment bypass" in haystack
                     or "price tamper" in haystack
                     or kind == "payment-bypass"):
        warnings.append("Payment bypass di luar mVDP — Patchstack tidak "
                        "memproses kelas ini di luar mVDP.")
    if not mvdp and ("private post" in haystack
                     or "private-post" in haystack
                     or "draft post" in haystack
                     or kind == "private-post-disclosure"):
        warnings.append("Private-post / draft-post disclosure di luar mVDP "
                        "— Patchstack tidak memproses kelas ini di luar "
                        "mVDP.")
    role = str(finding.get("role") or "").strip().lower()
    if role == "contributor" and not mvdp:
        warnings.append("Contributor+ tanpa mVDP — role di luar scope "
                        "program standar Patchstack.")
    if role in ("author", "editor", "admin"):
        warnings.append("Role %s di luar scope — butuh role Admin/Author/"
                        "Editor." % role)
    if cvss_score is not None and float(cvss_score) < min_cvss:
        warnings.append("CVSS %.1f di bawah threshold %.1f."
                        % (float(cvss_score), min_cvss))
    if cvss_vector:
        try:
            ac = parse_vector(cvss_vector).get("AC")
            if ac == "H":
                warnings.append("Attack Complexity High — gate butuh AC Low.")
        except ValueError:
            pass
    return warnings


def draft_patchstack_report(finding, meta, ps, cvss_score, cvss_vector,
                            dynamic_evidence=None):
    """Kerangka laporan Patchstack (Bahasa Inggris), ditandai DRAFT.

    Mengikuti references/report-templates.md. Ini HANYA draf — persetujuan
    manual Arief wajib sebelum apa pun dikirim, dan tool ini tidak pernah
    submit sendiri.
    """
    name = (meta or {}).get("name") or (meta or {}).get("slug") or "Plugin"
    version = (meta or {}).get("version") or "?"
    slug = (meta or {}).get("slug") or "?"
    title = finding.get("title") or "Vulnerability"
    role = finding.get("role") or "?"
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
        steps_text = ("1. [ISI LANGKAH REPRODUKSI DARI PoC LAB — "
                      "jangan submit sebelum langkah ini lengkap]")
    fix = (finding.get("suggested_fix")
           or "Add a capability check (current_user_can) and a nonce check "
              "on the affected handler, and escape output on render.")
    lines = [
        "> **DRAFT — DO NOT SUBMIT.** Kerangka laporan ini dibuat oleh "
        "wp-audit dan WAJIB disetujui Arief secara manual sebelum dikirim "
        "ke Patchstack. Tool ini tidak pernah submit sendiri.",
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
        "- Plugin: %s (slug: `%s`)" % (name, slug),
        "- Version: %s" % version,
        "- File/line: `%s`" % chain,
        "- CVSS v3.1: %.1f %s (`%s`)"
        % (float(cvss_score), sev, vector) if cvss_score is not None
        else "- CVSS v3.1: belum dinilai",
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
         or "[TEMPEL BUKTI LAB DI SINI — respons HTTP / baris DB / "
            "tangkapan layar yang menunjukkan dampak, dengan marker "
            "unik terlihat]"),
        "",
        "## Impact",
        "",
        (finding.get("impact")
         or "To be described from the lab proof."),
        "",
        "CVSS v3.1 vector: `%s` (score %.1f, %s)."
        % (vector, float(cvss_score), sev) if cvss_score is not None
        else "CVSS v3.1 vector: belum dinilai.",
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
    """Evaluasi strict gate untuk satu temuan; kembalikan dict verdict.

    ``cvss_vector`` boleh kosong bila skor sudah dihitung di tempat lain,
    tapi gate CVSS butuh AC dari vektor — tanpa vektor, gate itu FAIL.
    ``duplicate_notes`` adalah hasil cek duplikat (dict/str), bukan
    janji untuk mengecek: tanpa hasil cek, gate duplicate FAIL.
    ``duplicate_check_result`` adalah dict hasil ``duplicate_check()``
    (same-day, sebelum finalisasi): bila result-nya
    ``"possible-duplicate"``, keputusan dipaksa turun ke PARK + warning,
    apa pun hasil gate lainnya (kecuali temuan sudah mati → SKIP).

    Dict hasil berisi verdict per finding ini + ``warnings`` (peringatan
    out-of-scope otomatis) + ``duplicate_check`` (hasil cek same-day)
    + ``draft_report`` (draf Patchstack, DRAFT saja).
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
    warnings = out_of_scope_warnings(finding, ps, cvss_score, cvss_vector)
    if isinstance(duplicate_check_result, dict):
        dup_error = duplicate_check_result.get("fetch_error")
        if dup_error:
            warnings.append(dup_error)

    # Gate duplicate: hasil same-day check menang atas duplicate_notes.
    if isinstance(duplicate_check_result, dict):
        if duplicate_check_result.get("result") == "possible-duplicate":
            matches = duplicate_check_result.get("matches") or []
            detail = "; ".join(m.get("entry", "") for m in matches[:2])
            dup_gate = ("FAIL", "Kemungkinan duplikat (cek same-day %s): %s"
                        % (duplicate_check_result.get("date"), detail))
        else:
            dup_gate = ("PASS", "Same-day duplicate check %s: clear."
                        % duplicate_check_result.get("date"))
    else:
        dup_gate = _check_duplicate(duplicate_notes)

    checks = []
    # Urutan mengikuti strict-mode.md (lab -> dampak -> CVSS -> role ->
    # eligibility -> duplikat -> never-submit -> freshness -> approval).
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
    # Gate teknis = semua kecuali persetujuan (persetujuan adalah langkah
    # proses setelah draf, bukan sifat temuan — tapi tetap dicatat FAIL
    # di tabel bila belum ada).
    technical_failed = failed - {"user_approval"}

    name = meta.get("name") or meta.get("slug") or "plugin"
    if not technical_failed:
        decision = "SUBMIT-CANDIDATE"
        if approved:
            rationale = ("Semua item strict gate lolos dan Arief sudah "
                         "menyetujui submission ini — draf di bawah siap "
                         "dikirim manual ke Patchstack.")
        else:
            rationale = ("Semua gate teknis lolos — temuan ini kandidat "
                         "submit. Draf di bawah masih DRAFT: JANGAN submit "
                         "sebelum Arief menyetujuinya secara manual. Tool "
                         "ini tidak pernah submit sendiri.")
    elif "duplicate_check" in failed and isinstance(
            duplicate_notes, dict) and duplicate_notes.get(
                "likely_duplicate") is True:
        decision = "SKIP"
        rationale = ("Kemungkinan duplikat dari laporan yang sudah ada — "
                     "submit hanya membuang kuota dan waktu. Buang.")
    elif lab_ok and impact_ok and technical_failed <= {"freshness"}:
        decision = "PARK"
        rationale = ("Temuan lab-CONFIRMED dan berdampak nyata, tapi ada "
                     "peringatan freshness (mis. klaster disclosure baru / "
                     "rilis security-fix segar). Parkir di ledger dan "
                     "kunjungi lagi setelah jendela duplikat dingin.")
    elif lab_ok and impact_ok:
        decision = "DISCLOSE-TO-VENDOR"
        rationale = ("Temuan lab-CONFIRMED dan berdampak nyata, tapi jalur "
                     "Patchstack tertutup (%s). Jalur Zephyr: disclosure "
                     "langsung ke vendor %s untuk changelog credit — "
                     "bukan submit ke Patchstack. Arief memutuskan "
                     "akhirnya disclose atau parkir saja di ledger."
                     % (", ".join(sorted(technical_failed)), name))
    elif (finding.get("status") or evidence.get("status")) == "dead":
        decision = "SKIP"
        rationale = "Rantai terbukti mati di lab — bukan temuan."
    else:
        decision = "PARK"
        rationale = ("Temuan belum lolos strict gate (%s) dan belum "
                     "terbukti penuh di lab. Parkir di ledger sebagai "
                     "static-only — tidak terbukti, tidak terbantah — "
                     "untuk dibahas lagi nanti."
                     % ", ".join(sorted(technical_failed)))

    # Same-day duplicate check menang atas segalanya: kemungkinan
    # duplikat memaksa keputusan turun ke PARK + peringatan — kecuali
    # temuannya memang sudah mati (SKIP tetap SKIP).
    dup_possible = (isinstance(duplicate_check_result, dict)
                    and duplicate_check_result.get("result")
                    == "possible-duplicate")
    if dup_possible and decision != "SKIP":
        decision = "PARK"
        rationale = ("Same-day duplicate check menemukan kemungkinan "
                     "duplikat (%s) — keputusan diturunkan ke PARK. "
                     "Jangan submit sebelum kecocokan ini diperiksa "
                     "manual di Patchstack/WPScan/NVD."
                     % duplicate_check_result.get("date"))
        warnings.append("Kemungkinan duplikat (cek same-day %s) — "
                        "keputusan diturunkan ke PARK."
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
    # Demo cepat: tiga temuan contoh, masing-masing satu keputusan.
    _meta = {"name": "Contoh Plugin", "slug": "contoh-plugin",
             "version": "1.0.0", "latest_version": "1.0.0",
             "is_latest": True, "active_installs": 200000,
             "last_updated": "2026-11-01"}
    _ps = {"vdp": "none", "mvdp": False, "present": 0, "patched": 3}
    _dup_ok = {"checked": True, "likely_duplicate": False,
               "checked_date": "2026-12-06"}
    _cases = [
        ("Kandidat submit (semua lolos, belum approval)",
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
        ("Di bawah threshold (W1 Duplicate Post)",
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
        ("Static-only (belum PoC)",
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
        print("Keputusan: %s" % _v["decision"])
        print("Rationale: %s" % _v["rationale"])
        for _c in _v["gate"]:
            print("  [%s] %-20s %s"
                  % (_c["result"], _c["item"], _c["note"]))
        for _w in _v["warnings"]:
            print("  PERINGATAN: %s" % _w)

    # Demo duplicate_check(): stub fetch_fn seolah Patchstack mengembalikan
    # entri kelas yang sama pada rentang versi yang tumpang tindih.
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

    _w1 = dict(_cases[1][1])  # W1 Duplicate Post, versi 4.7
    _w1["version"] = "4.7"
    _dup_result = duplicate_check("duplicate-post", _w1, _stub_fetch)
    print("Hasil cek: %s (tanggal %s, sumber %s)"
          % (_dup_result["result"], _dup_result["date"],
             ",".join(_dup_result["sources"])))
    for _m in _dup_result["matches"]:
        print("  cocok: [%s] %s" % (_m["source"], _m["entry"]))
    # Entri di atas menyerang versi <= 4.6, sedangkan audit di 4.7:
    # TIDAK tumpang tindih, jadi hasilnya harus clear.
    _v2 = evaluate(_w1, _meta, _ps, 3.1, dynamic_evidence=_cases[1][2],
                   duplicate_check_result=_dup_result)
    print("Keputusan dengan cek clear: %s" % _v2["decision"])

    # Varian: audit di versi 4.5 (masih dalam rentang <= 4.6) -> duplikat.
    _w1_old = dict(_w1)
    _w1_old["version"] = "4.5"
    _dup_result2 = duplicate_check("duplicate-post", _w1_old, _stub_fetch)
    print("Hasil cek (versi 4.5): %s"
          % _dup_result2["result"])
    _v3 = evaluate(_w1_old, _meta, _ps, 3.1,
                   dynamic_evidence=_cases[1][2],
                   duplicate_check_result=_dup_result2)
    print("Keputusan dengan kemungkinan duplikat: %s" % _v3["decision"])
    print("Rationale: %s" % _v3["rationale"])
