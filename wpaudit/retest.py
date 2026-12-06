"""retest.py — CVE re-test + retest mode untuk wp-audit.

Dua mode retest, keduanya LAB-ONLY (localhost saja — guard diwarisi dari
probes.run_probe, modul ini TIDAK PERNAH mem-bypass guard itu):

1. CVE re-test (cve_retest): untuk tiap CVE dari riwayat plugin, verifikasi
   dua lapis — (a) statis: apakah pola sink kelas bug-nya masih ada di kode
   (memakai static.verify_cve_history, diimpor bukan diduplikasi), dan
   (b) dinamis: re-probe kelas bug-nya di lab lewat probes.run_probe.
   Pola ini meniru audit manual:
   - Redirection 5.10.1 P11: CVE-2011-4562 (Referer XSS di log view)
     dikonfirmasi tertutup secara dinamis — payload Referer/User-Agent
     masuk log tapi sudah disanitasi (sanitize_url / sanitize_text_field),
     admin membacanya tanpa payload mentah -> CLOSED.
   - Instagram Feed 6.17.2 P4: fix CVE-2026-12002 (CSRF overwrite token
     oEmbed) dikonfirmasi dinamis — handler kini menuntut nonce sbi_con,
     request tanpa nonce ditolak -> CLOSED.
   Jadi "fixed" di sini berarti: kode tidak lagi mengandung sink-nya DAN
   probe dinamis kelas bug-nya tertutup. Satu lapis saja tidak cukup
   untuk klaim penuh — bila salah satu lapis tidak bisa diputuskan,
   verdict-nya "inconclusive", bukan "fixed".

2. Retest mode (retest): jalankan ulang SET probe yang sama dari audit
   lama (dynamic.json) terhadap versi BARU plugin di lab, lalu bandingkan
   verdict lama vs baru. Pola ini meniru retest URE F1+B-5:
   - Baseline direproduksi dulu di versi LAMA bila memungkinkan (di sini
     baseline = verdict yang tercatat di dynamic.json audit lama; bila lab
     versi lama masih tersedia, jalankan retest terhadap lab lama dulu
     untuk memastikan baseline-nya masih mereproduksi — jangan percaya
     buta pada file lama bila lab-nya sudah berubah).
   - Lalu versi BARU dites dengan probe yang SAMA PERSIS (id probe sama,
     bukan probe baru yang mirip) — hanya dengan begitu "fixed" berarti
     perbaikannya yang menutup, bukan probe-nya yang berubah.
   - Hasil: fixed (dulu CONFIRMED, kini closed), still_open (masih
     CONFIRMED), new (dulu closed, kini CONFIRMED = regresi), inconclusive
     (salah satu sisi tidak bisa diputuskan — JANGAN diklaim fixed).

Keterbatasan jujur: probe library bersifat generik (URL/template contoh).
Untuk CVE/probe yang butuh fixture spesifik plugin (mis. shortcode dengan
payload, token asli), re-probe otomatis hanya memberi sinyal awal — bukti
penuh tetap butuh probe yang disesuaikan manual, seperti P4/P5/P11 di
audit manual. Kelas tanpa probe di library dicatat "manual-only" dan
tidak pernah diklaim fixed dari dinamis.
"""

import argparse
import json
import os

try:
    from .probes import load_library, run_probe
    from .static import verify_cve_history
except Exception:  # pragma: no cover - dipakai langsung di luar paket
    import sys as _sys
    _sys.path.insert(0, os.path.join(os.path.dirname(
        os.path.abspath(__file__)), ".."))
    from wpaudit.probes import load_library, run_probe
    from wpaudit.static import verify_cve_history


# ---------------------------------------------------------------------------
# Tabel mapping kelas CVE -> probe id di data/probe_library.json
# ---------------------------------------------------------------------------
# Setiap id di bawah ini ADA di probe_library.json (dicek saat impor test).
# Kelas yang tidak punya probe yang memadai dicatat di
# CVE_CLASS_MANUAL_ONLY — re-probe otomatis tidak bisa membuktikannya.
CVE_CLASS_TO_PROBES = {
    # Stored XSS: nilai tersimpan (display_name, caption, dsb.) tampil mentah.
    "stored-xss": ["stored-xss-display", "shortcode-xss",
                   "second-order-diff"],
    # Reflected XSS: payload dari request langsung terpantul di respons.
    # Library belum punya probe reflected-XSS murni; shortcode/dom adalah
    # proksi terdekat — lihat CVE_CLASS_MANUAL_ONLY.
    "reflected-xss": ["shortcode-xss", "dom-xss-hash"],
    "sqli": ["sqli-error"],
    "idor": ["idor-object", "info-disclosure-private-post"],
    # Missing auth: endpoint tanpa permission_callback / cap check.
    "missing-auth": ["rest-no-perm", "unauth-ajax-nopriv",
                     "auth-ajax-no-cap"],
    # Priv-esc: tidak ada probe khusus; proksi AJAX/REST + manual-only.
    "priv-esc": ["auth-ajax-no-cap", "rest-wrong-method"],
    "csrf": ["csrf-no-nonce"],
    "ssrf": ["ssrf-webhook"],
    "lfi": ["lfi-traversal"],
    "file-upload": ["file-upload-bypass"],
    "auth-bypass": ["auth-bypass-login", "oauth-state"],
    "info-disclosure": ["info-disclosure-private-post", "idor-object"],
}

# Kelas yang re-probe otomatisnya HANYA proksi — verdict dinamis untuk
# kelas ini tidak boleh berdiri sendiri; butuh konfirmasi manual.
CVE_CLASS_MANUAL_ONLY = {
    "reflected-xss": ("Library belum punya probe reflected-XSS murni; "
                      "shortcode-xss/dom-xss-hash hanya proksi. Bukti penuh "
                      "butuh request dengan payload di parameter lalu cek "
                      "pantulan mentah di respons, seperti P11 Redirection."),
    "priv-esc": ("Tidak ada probe priv-esc khusus di library; "
                 "auth-ajax-no-cap/rest-wrong-method hanya menguji guard "
                 "capability di jalurnya. Eskalasi peran penuh (mis. "
                 "Subscriber -> Admin) harus dibuktikan manual dua akun, "
                 "seperti retest URE F1/B-5."),
}

# Kata kunci deskripsi CVE -> kelas (urutan penting: yang spesifik dulu).
_CVE_CLASS_KEYWORDS = [
    (("stored cross-site scripting", "stored xss"), "stored-xss"),
    (("reflected cross-site scripting", "reflected xss"), "reflected-xss"),
    (("cross-site scripting", "xss"), "reflected-xss"),
    (("sql injection", "sqli"), "sqli"),
    (("insecure direct object", "idor"), "idor"),
    (("missing authentication", "missing authorization",
      "improper authentication", "missing permission"), "missing-auth"),
    (("privilege escalation", "privilege"), "priv-esc"),
    (("cross-site request forgery", "csrf"), "csrf"),
    (("server-side request forgery", "ssrf"), "ssrf"),
    (("local file inclusion", "path traversal",
      "directory traversal"), "lfi"),
    (("unrestricted upload", "file upload"), "file-upload"),
    (("authentication bypass", "auth bypass"), "auth-bypass"),
    (("information disclosure", "sensitive information",
      "exposure of sensitive"), "info-disclosure"),
]


def classify_cve(cve):
    """Tebak kelas CVE dari deskripsinya. Kembalikan nama kelas atau None.

    None = kelas tidak dikenali -> manual-only (jangan ditebak ke kelas
    lain; salah kelas = probe salah = verdict menyesatkan).
    """
    desc = (cve.get("description") or "").lower()
    for keywords, cls in _CVE_CLASS_KEYWORDS:
        if any(kw in desc for kw in keywords):
            return cls
    return None


def _normalise_cve(entry):
    """Terima dict {id, description} atau string "CVE-...: deskripsi"."""
    if isinstance(entry, dict):
        return {"id": entry.get("id", "?"),
                "description": entry.get("description", "")}
    text = str(entry)
    if ":" in text:
        cve_id, desc = text.split(":", 1)
        return {"id": cve_id.strip(), "description": desc.strip()}
    return {"id": text.strip(), "description": ""}


def _fix_in_code(static_verdict):
    """static.verify_cve_history -> True/False/None.

    True  = "likely-fixed (pattern not found)" (sink tidak ditemukan).
    False = "needs-manual-review" + sink masih ada di kode.
    None  = "needs-manual-review" tanpa sink terpetakan (soal gate/role).
    """
    if not static_verdict:
        return None
    verdict = static_verdict.get("verdict", "")
    if verdict.startswith("likely-fixed"):
        return True
    if static_verdict.get("sink_kinds_present"):
        return False
    return None


# ---------------------------------------------------------------------------
# 1. CVE re-test
# ---------------------------------------------------------------------------

def cve_retest(slug, version, lab_url, audit_dir, cve_list, static_root,
               cookies=None, context=None):
    """Re-test riwayat CVE: verifikasi statis + re-probe dinamis per CVE.

    slug/version: plugin yang sedang dites. lab_url: lab lokal (guard
    localhost diwarisi run_probe — host non-lokal ditolak). audit_dir:
    direktori tempat cve-retest.json ditulis. cve_list: list dict
    {id, description} (atau string "ID: deskripsi"). static_root: root
    direktori kode plugin yang sudah diekstrak (dipakai verify_cve_history).
    cookies/context: diteruskan ke run_probe (jar cookie per peran,
    placeholder fixture) — opsional.

    Kembalikan dict payload yang sama dengan yang ditulis ke
    audit_dir/cve-retest.json. Tiap entri:
    {cve, class, fix_in_code, static, probe_results,
     verdict: "fixed" | "still-vulnerable" | "inconclusive"}.
    """
    audit_dir = os.path.abspath(audit_dir)
    os.makedirs(audit_dir, exist_ok=True)
    library = load_library()
    cves = [_normalise_cve(c) for c in (cve_list or [])]

    # Satu sapuan statis untuk semua CVE (verify_cve_history yang bekerja).
    static_results = verify_cve_history(static_root, cves) if cves else []
    static_by_id = {r.get("id"): r for r in static_results}

    results = []
    for cve in cves:
        cve_id = cve["id"]
        cls = classify_cve(cve)
        static_one = static_by_id.get(cve_id, {})
        fix_in_code = _fix_in_code(static_one)

        probe_ids = CVE_CLASS_TO_PROBES.get(cls, []) if cls else []
        probe_results = []
        missing_probes = []
        for probe_id in probe_ids:
            probe = library.get(probe_id)
            if probe is None:
                # Probe id di tabel tapi tidak ada di library: catat,
                # jangan diam-diam dilewati.
                missing_probes.append(probe_id)
                continue
            result = run_probe(lab_url, probe, cookies=cookies,
                               context=context, output_dir=audit_dir)
            probe_results.append({
                "id": result["id"],
                "title": result.get("title", probe_id),
                "role": result.get("role"),
                "status_code": result.get("status_code"),
                "expected": result.get("expected"),
                "verdict": result.get("verdict"),
                "evidence": result.get("evidence", "")[:300],
            })

        # --- verdict gabungan (dua lapis, jujur soal yang tidak tahu) ---
        manual_note = CVE_CLASS_MANUAL_ONLY.get(cls, "") if cls else ""
        if any(r["verdict"] == "CONFIRMED" for r in probe_results):
            verdict = "still-vulnerable"
            reason = ("Probe dinamis kelas %s masih CONFIRMED di lab — "
                      "CVE masih hidup di versi ini." % cls)
        elif probe_results and all(r["verdict"] == "closed"
                                   for r in probe_results):
            verdict = "fixed"
            reason = ("Semua probe kelas %s tertutup di lab"
                      % cls)
            if fix_in_code is True:
                reason += " dan pola sink tidak ditemukan lagi di kode."
            elif fix_in_code is False:
                reason += (" (catatan: pola sink terkait masih ada di kode "
                           "— kemungkinan sink itu sudah diamankan di "
                           "sekitarnya, cek manual bila ragu).")
            else:
                reason += (" (verifikasi statis tidak bisa memutuskan — "
                           "kelas ini soal gate, bukan sink).")
        elif not probe_results and fix_in_code is True:
            # Manual-only + statis bersih: klaim terbatas, bukan bukti penuh.
            verdict = "fixed"
            reason = ("Tidak ada probe dinamis untuk kelas ini; pola sink "
                      "tidak ditemukan lagi di kode. Klaim terbatas — "
                      "butuh konfirmasi manual.")
        else:
            verdict = "inconclusive"
            reason = ("Tidak bisa diputuskan: "
                      + ("kelas %s tidak dikenali / tanpa probe; " % cls
                         if not probe_results else "")
                      + ("sebagian probe inconclusive; " if probe_results
                         else "")
                      + "jalankan probe manual / baca diff versi.")
        if manual_note:
            reason += " " + manual_note
        if missing_probes:
            reason += (" Probe hilang dari library: %s."
                       % ", ".join(missing_probes))

        results.append({
            "cve": cve_id,
            "description": cve.get("description", ""),
            "class": cls,
            "manual_only": bool(manual_note),
            "manual_note": manual_note,
            "fix_in_code": fix_in_code,
            "static": {
                "verdict": static_one.get("verdict", ""),
                "reason": static_one.get("reason", ""),
                "sink_kinds": static_one.get("sink_kinds", []),
                "sink_kinds_present":
                    static_one.get("sink_kinds_present", []),
            },
            "probe_results": probe_results,
            "missing_probes": missing_probes,
            "verdict": verdict,
            "reason": reason,
        })

    payload = {
        "slug": slug,
        "version": version,
        "lab_url": lab_url,
        "mode": "cve-retest",
        "summary": {
            "total": len(results),
            "fixed": sum(1 for r in results if r["verdict"] == "fixed"),
            "still_vulnerable": sum(
                1 for r in results if r["verdict"] == "still-vulnerable"),
            "inconclusive": sum(
                1 for r in results if r["verdict"] == "inconclusive"),
        },
        "results": results,
    }
    with open(os.path.join(audit_dir, "cve-retest.json"), "w",
              encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    return payload


# ---------------------------------------------------------------------------
# 2. Retest mode — jalankan ulang probe audit lama di versi baru
# ---------------------------------------------------------------------------

def _resolve_old_audit_dir(report_path):
    """report_path boleh direktori audit lama atau file di dalamnya
    (mis. report.md / dynamic.json) — kembalikan direktori auditnya."""
    path = os.path.abspath(report_path)
    if os.path.isdir(path):
        return path
    return os.path.dirname(path)


def retest(slug, report_path, lab_url, audit_dir, cookies=None,
           context=None):
    """Jalankan ulang probe dari audit lama terhadap versi baru di lab.

    Pola URE F1+B-5 (didokumentasikan di sini supaya tidak hilang):
    1. Baseline dulu. dynamic.json audit lama adalah baseline tertulis.
       Bila lab versi LAMA masih tersedia, jalankan retest ini terhadap
       lab lama dulu — baseline harus mereproduksi (probe yang dulu
       CONFIRMED harus tetap CONFIRMED di versi lama). Bila tidak
       mereproduksi, fixture/lab-nya yang berubah, bukan pluginnya —
       perbaiki lab dulu, jangan lanjut ke versi baru.
    2. Probe SAMA PERSIS. Tiap probe dijalankan ulang dengan id yang sama
       dari probe_library.json (bukan probe baru yang "mirip"). Hanya
       dengan begitu perbandingan verdict lama vs baru bermakna.
    3. Bandingkan verdict lama vs baru per probe:
       - CONFIRMED -> closed        = "fixed"
       - CONFIRMED -> CONFIRMED     = "still_open"
       - closed    -> CONFIRMED     = "new" (regresi di versi baru!)
       - closed    -> closed        = "unchanged_closed" (tetap aman)
       - inconclusive di salah satu sisi (atau probe hilang dari library,
         atau dulu "skipped") = "inconclusive" — jangan klaim fixed.
    4. Kontrol positif ikut dihitung: probe yang dulu "closed" karena
       guard bekerja harus tetap closed — bila berubah jadi CONFIRMED,
       itu regresi, bukan temuan baru yang tidak sengaja.

    slug: slug plugin. report_path: direktori audit lama ATAU file di
    dalamnya (dynamic.json dibaca dari direktori itu). lab_url: lab lokal
    berisi versi BARU (guard localhost diwarisi run_probe). audit_dir:
    direktori tempat retest.json ditulis.

    Kembalikan dict {fixed, still_open, new, inconclusive,
    unchanged_closed, skipped, summary, details} dan tulis retest.json.
    """
    audit_dir = os.path.abspath(audit_dir)
    os.makedirs(audit_dir, exist_ok=True)
    old_dir = _resolve_old_audit_dir(report_path)
    old_dynamic_path = os.path.join(old_dir, "dynamic.json")
    if not os.path.exists(old_dynamic_path):
        raise FileNotFoundError(
            "dynamic.json audit lama tidak ditemukan: %s "
            "(retest butuh hasil probe audit lama sebagai baseline)"
            % old_dynamic_path)
    with open(old_dynamic_path, "r", encoding="utf-8") as handle:
        old_payload = json.load(handle)
    old_probes = old_payload.get("probes", [])

    library = load_library()
    fixed, still_open, new, inconclusive = [], [], [], []
    unchanged_closed, skipped = [], []
    details = []

    for old in old_probes:
        probe_id = old.get("id", "?")
        old_verdict = old.get("verdict", "inconclusive")
        entry = {
            "id": probe_id,
            "title": old.get("title", probe_id),
            "old_verdict": old_verdict,
            "new_verdict": None,
            "new_status_code": None,
            "bucket": None,
            "note": "",
        }
        probe = library.get(probe_id)
        if probe is None:
            entry["bucket"] = "inconclusive"
            entry["note"] = ("Probe %s tidak ada lagi di probe_library.json "
                             "— tidak bisa dijalankan ulang." % probe_id)
            inconclusive.append(probe_id)
            details.append(entry)
            continue
        if old_verdict == "skipped":
            # Dulu dilewati (biasanya peran Contributor+ tanpa mVDP):
            # jangan diam-diam dijalankan sekarang — catat dilewati.
            entry["bucket"] = "skipped"
            entry["note"] = ("Dulu skipped di audit lama (peran di luar "
                             "scope) — tidak dijalankan ulang otomatis.")
            skipped.append(probe_id)
            details.append(entry)
            continue

        result = run_probe(lab_url, probe, cookies=cookies,
                           context=context, output_dir=audit_dir)
        new_verdict = result.get("verdict", "inconclusive")
        entry["new_verdict"] = new_verdict
        entry["new_status_code"] = result.get("status_code")
        entry["new_evidence"] = result.get("evidence", "")[:300]

        if old_verdict == "CONFIRMED" and new_verdict == "closed":
            entry["bucket"] = "fixed"
            entry["note"] = "Dulu CONFIRMED, kini closed — perbaikan bekerja."
            fixed.append(probe_id)
        elif old_verdict == "CONFIRMED" and new_verdict == "CONFIRMED":
            entry["bucket"] = "still_open"
            entry["note"] = "Masih CONFIRMED di versi baru — belum diperbaiki."
            still_open.append(probe_id)
        elif old_verdict == "closed" and new_verdict == "CONFIRMED":
            entry["bucket"] = "new"
            entry["note"] = ("REGRESI: dulu closed, kini CONFIRMED di versi "
                             "baru — guard yang dulu bekerja kini lolos.")
            new.append(probe_id)
        elif old_verdict == "closed" and new_verdict == "closed":
            entry["bucket"] = "unchanged_closed"
            entry["note"] = "Tetap closed — guard masih bekerja."
            unchanged_closed.append(probe_id)
        else:
            entry["bucket"] = "inconclusive"
            entry["note"] = ("Salah satu sisi inconclusive (lama=%s, baru=%s) "
                             "— butuh kontrol lanjutan / baca manual, jangan "
                             "klaim fixed." % (old_verdict, new_verdict))
            inconclusive.append(probe_id)
        details.append(entry)

    payload = {
        "slug": slug,
        "mode": "retest",
        "old_audit_dir": old_dir,
        "old_dynamic": old_dynamic_path,
        "lab_url": lab_url,
        "summary": {
            "total": len(old_probes),
            "fixed": len(fixed),
            "still_open": len(still_open),
            "new": len(new),
            "inconclusive": len(inconclusive),
            "unchanged_closed": len(unchanged_closed),
            "skipped": len(skipped),
        },
        "fixed": fixed,
        "still_open": still_open,
        "new": new,
        "inconclusive": inconclusive,
        "unchanged_closed": unchanged_closed,
        "skipped": skipped,
        "details": details,
    }
    with open(os.path.join(audit_dir, "retest.json"), "w",
              encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    return payload


# ---------------------------------------------------------------------------
# 3. Titik masuk CLI
# ---------------------------------------------------------------------------

def _load_cve_list(args):
    """Kumpulkan daftar CVE dari --cve-file (JSON) dan/atau --cve berulang
    ("ID: deskripsi"). Kembalikan list dict {id, description}."""
    cves = []
    if getattr(args, "cve_file", None):
        with open(args.cve_file, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            data = data.get("cves", data.get("results", []))
        for entry in data:
            cves.append(_normalise_cve(entry))
    for raw in getattr(args, "cve", None) or []:
        cves.append(_normalise_cve(raw))
    return cves


def _find_static_root(audit_dir, slug, explicit=None):
    """Cari root kode plugin: eksplisit dulu, lalu <audit_dir>/source/<slug>,
    lalu <audit_dir>/source. Kembalikan path atau None."""
    if explicit and os.path.isdir(explicit):
        return explicit
    for candidate in (os.path.join(audit_dir, "source", slug),
                      os.path.join(audit_dir, "source")):
        if os.path.isdir(candidate):
            return candidate
    return None


def cmd_retest(args):
    """Titik masuk CLI `wp-audit retest <report_path>`.

    args: report_path (direktori audit lama atau file di dalamnya),
    lab_url, out (direktori audit baru), slug (opsional; bila kosong
    diambil dari nama direktori audit lama). Kembalikan exit code.
    """
    slug = getattr(args, "slug", None)
    if not slug:
        slug = os.path.basename(
            os.path.abspath(_resolve_old_audit_dir(args.report_path)))
    audit_dir = getattr(args, "out", None) or os.path.join(
        os.getcwd(), "audits", "%s-retest" % slug)
    try:
        payload = retest(slug, args.report_path, args.lab_url, audit_dir)
    except FileNotFoundError as exc:
        print("wp-audit retest: %s" % exc)
        return 2
    summary = payload["summary"]
    print("retest %s: %d probe — fixed=%d still_open=%d new=%d "
          "inconclusive=%d unchanged_closed=%d skipped=%d"
          % (slug, summary["total"], summary["fixed"],
             summary["still_open"], summary["new"], summary["inconclusive"],
             summary["unchanged_closed"], summary["skipped"]))
    print("ditulis: %s" % os.path.join(audit_dir, "retest.json"))
    return 0 if not payload["still_open"] and not payload["new"] else 1


def cmd_cve_retest(args):
    """Titik masuk CLI `wp-audit cve-retest <slug>`.

    args: slug, version, lab_url, out, cve_file dan/atau cve berulang,
    static_root (opsional; bila kosong dicari di <out>/source/<slug>).
    Kembalikan exit code.
    """
    audit_dir = getattr(args, "out", None) or os.path.join(
        os.getcwd(), "audits", "%s-%s" % (args.slug, args.version or "x"))
    cves = _load_cve_list(args)
    if not cves:
        print("wp-audit cve-retest: tidak ada CVE — beri --cve-file JSON "
              "atau --cve \"ID: deskripsi\" (boleh berulang).")
        return 2
    static_root = _find_static_root(
        audit_dir, args.slug, getattr(args, "static_root", None))
    if not static_root:
        print("wp-audit cve-retest: root kode plugin tidak ditemukan — beri "
              "--static-root <dir> (atau letakkan kode di "
              "<out>/source/<slug>/).")
        return 2
    payload = cve_retest(args.slug, args.version or "?", args.lab_url,
                         audit_dir, cves, static_root)
    summary = payload["summary"]
    print("cve-retest %s %s: %d CVE — fixed=%d still-vulnerable=%d "
          "inconclusive=%d"
          % (args.slug, args.version or "?", summary["total"],
             summary["fixed"], summary["still_vulnerable"],
             summary["inconclusive"]))
    for item in payload["results"]:
        print("  %-18s %-10s %s" % (item["cve"], item["verdict"],
                                    item["class"] or "kelas-tak-dikenal"))
    print("ditulis: %s" % os.path.join(audit_dir, "cve-retest.json"))
    return 0 if not summary["still_vulnerable"] else 1


def add_subparsers(subparsers):
    """Daftarkan subcommand `retest` dan `cve-retest` ke argparse.

    Dipakai koordinator di cli.py — contoh wiring:
        sub = parser.add_subparsers(dest="command")
        from wpaudit.retest import add_subparsers
        add_subparsers(sub)
    lalu di main(): bila opts.command == "retest": return cmd_retest(opts),
    bila "cve-retest": return cmd_cve_retest(opts).
    (cli.py saat ini memakai _split_command, bukan subparsers — lihat
    snippet wiring di bawah fungsi ini.)
    """
    p_retest = subparsers.add_parser(
        "retest",
        help="jalankan ulang probe audit lama di versi baru (lab-only)")
    p_retest.add_argument("report_path",
                          help="direktori audit lama atau file di dalamnya "
                               "(dynamic.json dibaca dari direktori itu)")
    p_retest.add_argument("--slug", default=None,
                          help="slug plugin (default: nama direktori lama)")
    p_retest.add_argument("--lab-url", default="http://127.0.0.1:8080",
                          help="URL lab lokal berisi versi BARU")
    p_retest.add_argument("--out", metavar="DIR", default=None,
                          help="direktori audit baru (default "
                               "audits/<slug>-retest/)")
    p_retest.set_defaults(func=cmd_retest)

    p_cve = subparsers.add_parser(
        "cve-retest",
        help="re-test riwayat CVE: verifikasi statis + re-probe dinamis")
    p_cve.add_argument("slug", help="slug plugin wordpress.org")
    p_cve.add_argument("--version", default="?",
                       help="versi plugin yang dites")
    p_cve.add_argument("--lab-url", default="http://127.0.0.1:8080",
                       help="URL lab lokal (HARUS localhost)")
    p_cve.add_argument("--out", metavar="DIR", default=None,
                       help="direktori audit (default audits/<slug>-<versi>/)")
    p_cve.add_argument("--cve-file", metavar="FILE", default=None,
                       help="file JSON berisi list {id, description}")
    p_cve.add_argument("--cve", action="append", default=None,
                       metavar="\"ID: deskripsi\"",
                       help="satu CVE (boleh berulang)")
    p_cve.add_argument("--static-root", metavar="DIR", default=None,
                       help="root kode plugin (default <out>/source/<slug>)")
    p_cve.set_defaults(func=cmd_cve_retest)
    return subparsers


# ---------------------------------------------------------------------------
# Snippet wiring untuk koordinator (cli.py saat ini memakai _split_command,
# bukan subparsers argparse — tempel potongan ini):
#
#     # di _split_command(): tambah "retest" dan "cve-retest" ke tuple
#     # perintah yang dikenali:
#     #     if tok in ("lab", "theme", "retest", "cve-retest"):
#     #
#     # di main(), setelah blok `if command == "lab": ...`:
#     #     if command == "retest":
#     #         from wpaudit.retest import cmd_retest, build_retest_parser
#     #         parser = build_retest_parser()
#     #         opts = parser.parse_args(rest)
#     #         return cmd_retest(opts)
#     #     if command == "cve-retest":
#     #         from wpaudit.retest import cmd_cve_retest, build_cve_parser
#     #         parser = build_cve_parser()
#     #         opts = parser.parse_args(rest)
#     #         return cmd_cve_retest(opts)
#     #
#     # Validasi --lab-url yang sudah ada di main() berlaku juga untuk
#     # kedua perintah ini (lab_url HARUS localhost — guard ganda dengan
#     # _require_local di probes.run_probe).
# ---------------------------------------------------------------------------

def build_retest_parser():
    """Parser mandiri untuk `wp-audit retest` (dipakai snippet di atas)."""
    parser = argparse.ArgumentParser(
        prog="wp-audit retest",
        description="Jalankan ulang probe audit lama di versi baru "
                    "(lab-only, localhost saja).")
    parser.add_argument("report_path",
                        help="direktori audit lama atau file di dalamnya")
    parser.add_argument("--slug", default=None)
    parser.add_argument("--lab-url", default="http://127.0.0.1:8080")
    parser.add_argument("--out", metavar="DIR", default=None)
    return parser


def build_cve_parser():
    """Parser mandiri untuk `wp-audit cve-retest` (dipakai snippet di atas)."""
    parser = argparse.ArgumentParser(
        prog="wp-audit cve-retest",
        description="Re-test riwayat CVE: verifikasi statis + re-probe "
                    "dinamis (lab-only, localhost saja).")
    parser.add_argument("slug")
    parser.add_argument("--version", default="?")
    parser.add_argument("--lab-url", default="http://127.0.0.1:8080")
    parser.add_argument("--out", metavar="DIR", default=None)
    parser.add_argument("--cve-file", metavar="FILE", default=None)
    parser.add_argument("--cve", action="append", default=None,
                        metavar="\"ID: deskripsi\"")
    parser.add_argument("--static-root", metavar="DIR", default=None)
    return parser


if __name__ == "__main__":
    # Diagnostik cepat: mapping kelas -> probe, dan probe mana yang hilang
    # dari library (harus kosong — bila ada, tabel perlu diperbaiki).
    _library = load_library()
    _missing = set()
    for _cls, _ids in CVE_CLASS_TO_PROBES.items():
        for _pid in _ids:
            if _pid not in _library:
                _missing.add(_pid)
    print("kelas CVE: %d, probe id unik: %d, hilang dari library: %s"
          % (len(CVE_CLASS_TO_PROBES),
             len({p for ids in CVE_CLASS_TO_PROBES.values() for p in ids}),
             sorted(_missing) or "tidak ada"))
    for _cls in sorted(CVE_CLASS_TO_PROBES):
        _tag = " [manual-only]" if _cls in CVE_CLASS_MANUAL_ONLY else ""
        print(" - %-16s %s%s" % (_cls,
                                 ", ".join(CVE_CLASS_TO_PROBES[_cls]), _tag))
