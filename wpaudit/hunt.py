"""wp-audit — pembangun shortlist SEPI + subsistem hunt (spec update #7).

Dua mode:
1. Legacy (seed-based, spec #2): `wp-audit hunt --seeds FILE` atau
   `--slugs a,b,c` — evaluasi seed dengan filter SEPI, tulis satu file
   markdown. Perilaku lama dipertahankan.
2. Subsistem hunt (spec #7): `wp-audit hunt [--category ...]
   [--count N]` — kategori berdasarkan installs, kandidat dikumpulkan
   dari wordpress.org (popular), tiap kandidat difilter SEBELUM masuk
   shortlist (CVE, disclosure terakhir, patched, changelog, VDP,
   klasifikasi cold/fresh/hot), dua pool per kategori (primary +
   fallback), pelacakan persisten di `hunt/<kategori>/` + `hunt/state.json`.

Kategori (active installs):
  low      1K–10K        (di bawah aturan audit 100K+ — ditandai jelas)
  medium   10K–50K       (di bawah aturan audit 100K+ — ditandai jelas)
  high     50K–500K
  critical 500K ke atas

Aturan audit Arief (100K+ installs, round 4+) TIDAK berubah: kategori
hunt hanya mengorganisasi kandidat. Target di bawah 100K installs
ditandai dengan catatan yang terlihat di shortlist, supaya memilihnya
adalah keputusan sadar, bukan perubahan aturan diam-diam. Strict
submission gate juga tidak berubah.

Pool:
  primary  — lolos filter (COLD/SEPI): tanpa disclosure 30+ hari,
             tanpa security-fix release 30 hari, patched < 15.
  fallback — "ketendang" filter, dicatat alasannya (HOT: klaster
             disclosure / security-fix segar; FRESH: baru diupdate
             non-security <30 hari, belum dingin; atau patched
             tinggi / data tak terkonfirmasi).
Bila primary habis (semua sudah shortlisted/audited), shortlist
dibangun dari fallback (ditandai jelas + alasan). Bila KEDUA pool
sudah diaudit semua, beri notifikasi "has been audit all — sudah di
audit semua" (print + Telegram bila terkonfigurasi) — tapi user tetap
boleh generate (shortlist RE-AUDIT dari target yang sudah diaudit,
diurutkan dari yang paling lama diauditnya). Notifikasi ini
informatif, bukan blokir.

Status slug (siklus hidup):
  candidate   — sudah dievaluasi, belum masuk shortlist mana pun
  shortlisted — masuk shortlist (dipakai bila --no-queue)
  queued      — masuk shortlist DAN diantrekan untuk audit
  audited     — audit sudah jalan (vonis belum dirinci)
  clean       — audit selesai, NO-FINDING
  finding     — audit selesai, ada finding (+ severity)
"""

import os
import re
from datetime import datetime, timezone

try:  # dipakai sebagai paket
    from . import fetch as _fetch_mod
except ImportError:  # dipakai sebagai modul lepas
    _fetch_mod = None

__all__ = ["DEFAULT_SEEDS", "EXCLUDED_SLUGS", "CATEGORIES",
           "MIN_AUDIT_INSTALLS", "build_shortlist", "cmd_hunt",
           "mark_audited", "load_state", "save_state",
           "build_category_shortlist"]

# Aturan SEPI (lihat shortlist-6.md "How sepi was measured").
MIN_INSTALLS = 100000
MAX_PATCHED = 15
QUIET_DAYS = 30

# Aturan audit Arief (round 4+): audit hanya untuk 100K+ installs.
# Hunt TIDAK mengubah aturan ini — target di bawahnya hanya ditandai.
MIN_AUDIT_INSTALLS = 100000

# Kategori hunt berdasarkan active installs.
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

# Batas pengumpulan kandidat per run (supaya satu run hunt tidak
# memakan waktu berjam-jam: tiap kandidat baru = 3 panggilan API).
MAX_EVALUATE_PER_RUN = 60
MAX_PAGES_PER_RUN = 30
PER_PAGE = 50
# Evaluasi ulang slug yang sama dilewati bila masih segar (hari).
EVAL_FRESH_DAYS = 7

STATE_FILENAME = "state.json"
STATUS_FILENAME = "status.md"

# Seed default: 10 slug plugin populer yang tenang menurut pengetahuan
# umum + shortlist-6 (alternates). Ini HANYA seed — filter yang
# memutuskan lolos/tidak; seed yang ternyata ramai akan terbuang.
DEFAULT_SEEDS = [
    "cookie-notice",          # 800K+, alternates shortlist-6 (0/5)
    "popup-maker",            # 600K+, alternates (0/19, Active VDP)
    "autoptimize",            # 800K+, alternates (0/15)
    "akismet",                # 5M+, alternates (0/3, surface tipis)
    "wp-super-cache",         # Automattic, cache — surface luas
    "regenerate-thumbnails",  # utilitas media populer, surface sempit
    "classic-editor",         # 8M+, 0 vuln dikenal tapi surface tipis
    "disable-xml-rpc",        # utilitas keamanan kecil, populer
    "simple-custom-css-js",   # editor CSS/JS — surface XSS/logic
    "wp-mail-smtp",           # populer, surface tipis (pernah di-rule-out)
]

# Sudah diaudit / dilaporkan / di-rule-out (shortlist-6, rounds 1-6).
# Kandidat seed yang ada di sini langsung masuk exclusion, bukan ranking.
EXCLUDED_SLUGS = [
    "elementor", "wpforms", "seo-by-rank-math", "mailchimp-for-wp",
    "duplicator", "litespeed-cache", "fluentform", "ninja-forms",
    "all-in-one-seo-pack", "wordpress-seo", "wp-members",
    "page-and-post-clone", "ai-engine", "foogallery",
    "woocommerce-weight-based-shipping", "ultimate-member", "give",
    "essential-addons-for-elementor", "nextgen-gallery", "tutor",
    "forminator", "learnpress", "all-in-one-wp-migration",
    "updraftplus", "profilepress", "user-role-editor",
    "zephyr-project-manager", "simple-membership", "imagify",
    "woocommerce", "contact-form-7", "royal-elementor-addons",
    "w3-total-cache", "lifterlms", "google-site-kit",
    "duplicate-post", "redirection", "instagram-feed", "tablepress",
]

_SECURITY_WORDS = ("security", "vulnerability", "cve", "fix security",
                   "security fix", "security issue", "security improvement")

# Status yang berarti "sudah dipakai" (tidak tersedia untuk shortlist baru).
_USED_STATUSES = ("shortlisted", "queued", "audited", "clean", "finding")
# Status yang berarti "sudah diaudit" (untuk notifikasi kehabisan).
_AUDITED_STATUSES = ("audited", "clean", "finding")


def _parse_int(value):
    """Ubah '2,000,000+' / 2000000 / None menjadi int atau None."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    digits = "".join(ch for ch in str(value) if ch.isdigit())
    return int(digits) if digits else None


def _parse_date(value):
    """Parse tanggal ISO / 'YYYY-MM-DD ...' menjadi datetime (UTC)."""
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
    """True bila installs masuk band kategori (None = tidak diketahui)."""
    if installs is None:
        return False
    band = CATEGORIES[category]
    if installs < band["min"]:
        return False
    if band["max"] is not None and installs >= band["max"]:
        return False
    return True


def _default_fetch(slug, kind="plugin"):
    """fetch_fn bawaan: metadata + Patchstack + riwayat CVE (fetch.py)."""
    if _fetch_mod is None:
        raise ImportError("wpaudit.fetch tidak tersedia — beri fetch_fn "
                          "sendiri ke build_shortlist().")
    if kind == "theme":
        meta = _fetch_mod.fetch_theme(slug)
    else:
        meta = _fetch_mod.fetch_plugin(slug)
    ps = _fetch_mod.fetch_patchstack(slug, kind=kind)
    cves = _fetch_mod.fetch_cve_history(slug, kind=kind)
    return {"meta": meta, "patchstack": ps, "cves": cves}


def _default_query(kind, page, per_page):
    """query_fn bawaan: daftar populer wordpress.org (fetch.py)."""
    if _fetch_mod is None:
        raise ImportError("wpaudit.fetch tidak tersedia — beri query_fn "
                          "sendiri.")
    return _fetch_mod.query_popular(kind=kind, page=page,
                                    per_page=per_page)


# ---------------------------------------------------------------------------
# Evaluasi kandidat (filter SEPI + klasifikasi cold/fresh/hot)
# ---------------------------------------------------------------------------

def _evaluate_seed(slug, data, category=None, kind="plugin"):
    """Terapkan filter SEPI ke satu kandidat; kembalikan dict hasil.

    ``category`` None = aturan legacy (installs >= 100K). Bila kategori
    diberikan, installs harus masuk band kategori itu; aturan 100K+
    berubah menjadi FLAG (below_100k), bukan filter.

    Kunci hasil: slug, kind, category, name, version, installs,
    patched, total_bugs, cve_count, last_disclosure, vdp, passed
    (lolos ke primary), classification (cold/fresh/hot), pool
    (primary/fallback), filter_reason, below_100k, reasons, warnings.

    Klasifikasi:
      hot   — klaster disclosure 30 hari terakhir ATAU security-fix
              release segar (<30 hari). Masuk fallback.
      fresh — terakhir diupdate <30 hari (bukan security-fix): versi
              baru, belum dingin. Masuk fallback.
      cold  — tanpa disclosure 30+ hari, tanpa security-fix release
              30 hari, patched rendah. Satu-satunya yang masuk primary.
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
    below_100k = installs is not None and installs < MIN_AUDIT_INSTALLS

    # Riwayat CVE: hitung + disclosure terakhir + CVSS tertinggi
    # (untuk ranking fokus severity spec #8: target yang riwayatnya
    # hanya di bawah severity yang diaktifkan berperingkat lebih rendah).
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
            if (now - pub).days <= QUIET_DAYS:
                recent.append(entry.get("id") or "cve-tanpa-id")
    total_bugs = present if isinstance(present, int) else cve_count

    # Changelog: kata keamanan di changelog rilis terbaru.
    changelog = (meta.get("changelog") or "")[:3000].lower()
    hit = [w for w in _SECURITY_WORDS if w in changelog]
    updated = _parse_date(meta.get("last_updated"))
    updated_recent = (updated is not None
                      and (now - updated).days <= QUIET_DAYS)
    security_fix_fresh = bool(hit) and updated_recent

    # Klasifikasi cold/fresh/hot.
    if recent or security_fix_fresh:
        classification = "hot"
    elif updated_recent:
        classification = "fresh"
    else:
        classification = "cold"

    if meta.get("error"):
        return {"slug": slug, "kind": kind, "category": category,
                "name": name, "version": version, "installs": installs,
                "patched": patched, "total_bugs": total_bugs,
                "cve_count": cve_count,
                "max_cve_cvss": max_cve_cvss,
                "last_disclosure": last_disclosure, "vdp": vdp,
                "passed": False, "classification": "hot",
                "pool": "fallback", "below_100k": below_100k,
                "filter_reason": "metadata wordpress.org gagal: %s"
                                 % meta["error"],
                "reasons": ["metadata wordpress.org gagal: %s"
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
                "pool": "fallback", "below_100k": below_100k,
                "filter_reason": "sudah diaudit / dilaporkan / "
                                 "di-rule-out (daftar exclusion)",
                "reasons": ["sudah diaudit / dilaporkan / di-rule-out "
                            "(daftar exclusion)"],
                "warnings": []}

    # 1) Installs: band kategori, atau >= 100K (legacy).
    if installs is None:
        passed = False
        reasons.append("active_installs tidak diketahui")
    elif category is not None:
        if not _in_band(installs, category):
            passed = False
            reasons.append("installs %d di luar band %s"
                           % (installs, CATEGORIES[category]["label"]))
        else:
            reasons.append("installs %d masuk band %s"
                           % (installs, CATEGORIES[category]["label"]))
    elif installs < MIN_INSTALLS:
        passed = False
        reasons.append("installs %d < %d" % (installs, MIN_INSTALLS))
    else:
        reasons.append("installs %d >= %d" % (installs, MIN_INSTALLS))
    if below_100k:
        warnings.append("installs %d DI BAWAH 100K — aturan audit 100K+; "
                        "memilih target ini adalah keputusan sadar, bukan "
                        "perubahan aturan" % installs)

    # 2) Patched < 15.
    if patched is None:
        warnings.append("patched count Patchstack tidak terkonfirmasi "
                        "(scrape gagal) — anggap tidak lolos filter sepi "
                        "sampai dicek manual")
        passed = False
        reasons.append("patched tidak terkonfirmasi")
    elif patched >= MAX_PATCHED:
        passed = False
        reasons.append("patched %d >= %d (terlalu ramai)"
                       % (patched, MAX_PATCHED))
    else:
        reasons.append("patched %d < %d" % (patched, MAX_PATCHED))

    # 3) Jebakan changelog: kata keamanan di changelog rilis terbaru.
    if hit:
        if security_fix_fresh:
            passed = False
            reasons.append("changelog rilis terbaru menyebut keamanan "
                           "(%s) dan rilis %s — rilis security-fix segar"
                           % (", ".join(hit), meta.get("last_updated")))
        else:
            warnings.append("changelog menyebut keamanan (%s), tapi rilis "
                            "terakhir %s (lebih dari %d hari lalu)"
                            % (", ".join(hit), meta.get("last_updated"),
                               QUIET_DAYS))

    # 4) Klaster disclosure 30 hari terakhir (dari riwayat CVE/NVD).
    if recent:
        passed = False
        reasons.append("klaster disclosure %d hari terakhir: %s"
                       % (QUIET_DAYS, ", ".join(recent[:5])))
    elif cve_error:
        warnings.append("riwayat CVE tidak lengkap (satu sumber gagal) — "
                        "klaster disclosure 30 hari terakhir 'not "
                        "confirmed', cek manual sebelum audit")

    # 5) Klasifikasi: hanya COLD yang masuk primary.
    if classification == "hot":
        passed = False
        reasons.append("HOT: %s"
                       % ("klaster disclosure segar: "
                          + ", ".join(recent[:3]) if recent
                          else "security-fix release segar (<30 hari)"))
    elif classification == "fresh":
        passed = False
        reasons.append("FRESH: terakhir diupdate %s (<30 hari, "
                       "non-security) — belum dingin"
                       % meta.get("last_updated"))
    else:
        reasons.append("COLD/SEPI: tanpa disclosure 30+ hari, tanpa "
                       "security-fix release 30 hari")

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
            "pool": pool, "below_100k": below_100k,
            "filter_reason": filter_reason, "reasons": reasons,
            "warnings": warnings}


# ---------------------------------------------------------------------------
# State persisten (hunt/state.json + hunt/<kategori>/)
# ---------------------------------------------------------------------------

def _state_path(hunt_dir):
    return os.path.join(hunt_dir, STATE_FILENAME)


def _empty_state():
    return {"version": 1, "updated": _today_str(), "slugs": {},
            "shortlists": []}


def load_state(hunt_dir):
    """Baca hunt/state.json (dict kosong bila belum ada / rusak)."""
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
    """json.load kecil — dipisah supaya load_state mudah diuji."""
    import json
    return json.load(fh)


def save_state(hunt_dir, state):
    """Tulis state.json secara atomik (.tmp + os.replace)."""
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
    """Bangun / perbarui record slug di state dari hasil evaluasi."""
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
        "filter_reason": ev.get("filter_reason"),
        "below_100k": bool(ev.get("below_100k")),
        "first_seen": _today_str(),
        "last_evaluated": _today_str(),
        "last_shortlist": None,
        "shortlists": [],
        "audited_at": None,
    }


def _update_record(record, ev):
    """Perbarui record yang sudah ada dengan evaluasi baru (status +
    riwayat shortlist + audited_at dipertahankan)."""
    keep = ("status", "severity", "first_seen", "last_shortlist",
            "shortlists", "audited_at")
    kept = {k: record.get(k) for k in keep}
    record.update(_record_from_evaluation(ev))
    record.update(kept)
    # last_evaluated selalu dari evaluasi terbaru.
    record["last_evaluated"] = _today_str()
    return record


def _record_is_fresh(record):
    """True bila evaluasi record masih segar (< EVAL_FRESH_DAYS)."""
    seen = _parse_date(record.get("last_evaluated"))
    if seen is None:
        return False
    return (datetime.now(timezone.utc) - seen).days < EVAL_FRESH_DAYS


def _evaluation_from_record(slug, record):
    """Bangun dict evaluasi dari record state (tanpa fetch ulang)."""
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
        "below_100k": bool(record.get("below_100k")),
        "filter_reason": record.get("filter_reason"),
        "reasons": ([record["filter_reason"]]
                    if record.get("filter_reason") else ["COLD/SEPI"]),
        "warnings": [],
        "from_state": True,
    }


# ---------------------------------------------------------------------------
# Pengumpulan kandidat dari wordpress.org
# ---------------------------------------------------------------------------

def gather_candidates(category, kind, want_primary, fetch_fn=None,
                      query_fn=None, state=None,
                      max_evaluate=MAX_EVALUATE_PER_RUN,
                      max_pages=MAX_PAGES_PER_RUN):
    """Kumpulkan + evaluasi kandidat dalam band kategori.

    Menelusuri daftar populer wordpress.org (urut installs menurun),
    menyaring band installs, melewati slug yang sudah diaudit /
    di-exclusion / evaluasinya masih segar (pakai record state),
    lalu mengevaluasi slug baru sampai primary yang ditemukan mencapai
    ``want_primary`` atau batas (max_evaluate / max_pages) tercapai.

    Mengembalikan (evaluated, pages_scanned): evaluated = list dict
    evaluasi (baru + dari state); pages_scanned = jumlah halaman
    populer yang dibaca. State TIDAK ditulis di sini — pemanggil yang
    menyimpan (save_state) setelah selection.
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
        for item in items:
            if primary_found >= want_primary or \
                    evaluated_count >= max_evaluate:
                break
            slug = (item or {}).get("slug")
            if not slug:
                continue
            installs = _parse_int(item.get("active_installs"))
            # Daftar populer urut installs menurun — bila sudah di bawah
            # band minimum, halaman berikutnya hanya lebih kecil lagi.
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
                    continue  # sudah diaudit — bukan kandidat baru
                if record.get("category") != category:
                    # Slug pindah kategori (installs berubah): update
                    # kategorinya, tapi evaluasi ulang bila perlu.
                    pass
                if _record_is_fresh(record):
                    ev = _evaluation_from_record(slug, record)
                    ev["category"] = category
                    evaluated.append(ev)
                    if ev.get("pool") == "primary":
                        primary_found += 1
                    continue
            # Evaluasi baru (3 panggilan API: meta + Patchstack + CVE).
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
            # Simpan ke state (record baru / perbarui).
            if record is not None:
                _update_record(record, ev)
                record["category"] = category
            else:
                slugs_state[slug] = _record_from_evaluation(ev)
        if stop_paging:
            break
    return evaluated, pages_scanned


# ---------------------------------------------------------------------------
# Pemilihan shortlist dari pool (primary -> fallback -> pending -> re-audit)
# ---------------------------------------------------------------------------

def _rank_key(record, focus=None):
    """Ranking SEPI: patched paling sedikit dulu, lalu installs terbesar.

    Spec #8 (fokus severity): target yang riwayat CVE-nya HANYA di
    bawah severity yang diaktifkan (mis. max CVE Low padahal Low OFF)
    mendapat penalti dan berperingkat lebih rendah (tuple pertama 1
    vs 0). Tanpa riwayat CVE (max_cve_cvss None) tidak ada penalti —
    tidak ada data bukan berarti jelek.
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


def select_shortlist(category, count, state, focus=None):
    """Pilih `count` target dari pool kategori.

    Urutan: primary (candidate) -> fallback (candidate) -> pending
    (shortlisted/queued, belum diaudit) -> re-audit (sudah diaudit,
    paling lama dulu). Mengembalikan (picks, flags) — picks = list
    dict {slug, record, source} dengan source salah satu dari
    "primary" / "fallback" / "pending" / "re-audit"; flags =
    {"used_fallback": bool, "used_pending": bool, "used_reaudit": bool,
    "exhausted": bool} — exhausted True bila kedua pool sudah
    diaudit semua (picks berasal dari re-audit).

    ``focus`` (dict severity, spec #8): dipakai _rank_key — target
    yang riwayat CVE-nya hanya di bawah severity yang diaktifkan
    berperingkat lebih rendah di dalam tiap pool.
    """
    slugs_state = state.get("slugs", {})
    in_category = {s: r for s, r in slugs_state.items()
                   if r.get("category") == category}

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
        # Paling lama diaudit dulu (re-audit).
        audited.sort(key=lambda sr: sr[1].get("audited_at") or "")
        audited = audited[:remaining]
        if audited:
            flags["used_reaudit"] = True
            # Kedua pool sudah diaudit semua (tidak ada candidate /
            # pending tersisa) — notifikasi kehabisan.
            flags["exhausted"] = True
        for slug, record in audited:
            picks.append({"slug": slug, "record": record,
                          "source": "re-audit"})
        remaining = count - len(picks)

    return picks, flags


def _next_shortlist_name(hunt_dir, category):
    """Nama file shortlist berikutnya: shortlist-YYYY-MM-DD-NN.md."""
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


def _render_category_shortlist(category, picks, flags, date_str,
                               pages_scanned, evaluated_count):
    """Render markdown shortlist kategori (dengan pool + flag <100K)."""
    band = CATEGORIES[category]
    lines = [
        "# Hunt — Shortlist %s (%s)" % (category, band["label"]),
        "",
        "Built: %s. Research only — no downloads, no audits, no "
        "submissions, no vendor contact." % date_str,
        "",
        "Rules: **100,000+ active installs only untuk audit** (round 4+), "
        "severity Medium/High/Critical/Zero Day (Low only if CVSS >8.5 "
        "or Zero Day), lab only, Unauthenticated / Subscriber / Customer "
        "roles only. Strict mode applies.",
        "",
        "**Kategori hunt hanya mengorganisasi kandidat — bukan perubahan "
        "aturan.** Target di bawah 100K installs ditandai "
        "⚠ DI BAWAH 100K di bawah ini; memilihnya adalah keputusan "
        "sadar.",
        "",
        "**Theme: SEPI (quiet).** COLD = tanpa disclosure 30+ hari, "
        "tanpa security-fix release 30 hari, patched < 15. HOT (klaster "
        "disclosure / security-fix segar) dan FRESH (baru diupdate "
        "<30 hari) masuk fallback pool.",
        "",
    ]
    if flags.get("used_fallback"):
        lines.append("> ⚠ **Fallback pool dipakai:** primary pool tidak "
                     "cukup untuk mengisi shortlist — entri fallback "
                     "ditandai di bawah beserta alasan filter-nya.")
        lines.append("")
    if flags.get("used_pending"):
        lines.append("> ℹ **Pending dipakai:** ada target yang sudah "
                     "masuk shortlist/antrean sebelumnya tapi belum "
                     "diaudit — mereka dimasukkan lagi supaya tidak "
                     "terlupakan.")
        lines.append("")
    if flags.get("exhausted"):
        lines.append("> 🔔 **has been audit all — sudah di audit semua:** "
                     "kedua pool kategori ini sudah diaudit semua. "
                     "Shortlist di bawah ini adalah **RE-AUDIT** "
                     "(target yang sudah diaudit, paling lama dulu). "
                     "Generate lagi tetap boleh — ini pemberitahuan, "
                     "bukan blokir.")
        lines.append("")
    lines.append("## Targets (%d)" % len(picks))
    lines.append("")
    lines.append("| # | Plugin | Installs | Version | Patched | CVE | Last "
                 "disclosure | VDP | Class | Pool | Note |")
    lines.append("|---|--------|----------|---------|---------|-----|---------"
                 "----------|-----|-------|------|------|")
    for i, pick in enumerate(picks, 1):
        r = pick["record"]
        note_parts = []
        if r.get("below_100k"):
            note_parts.append("⚠ DI BAWAH 100K — aturan audit 100K+; "
                              "pilih secara sadar")
        if pick["source"] == "fallback":
            note_parts.append("FALLBACK: %s"
                              % (r.get("filter_reason") or "filter"))
        elif pick["source"] == "pending":
            note_parts.append("sudah di-shortlist sebelumnya, belum "
                              "diaudit")
        elif pick["source"] == "re-audit":
            note_parts.append("RE-AUDIT — sudah diaudit %s (%s)"
                              % (r.get("audited_at") or "?",
                                 r.get("status") or "?"))
        lines.append("| %d | %s (`%s`) | %s | %s | %s | %s | %s | %s | "
                     "%s | %s | %s |"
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
                        pick["source"],
                        "; ".join(note_parts) if note_parts else "-"))
    lines.append("")
    lines.append("## Queue — jalankan audit satu-per-satu")
    lines.append("")
    slugs = [p["slug"] for p in picks]
    if slugs:
        lines.append("```sh")
        lines.append("wp-audit queue run %s" % ",".join(slugs))
        lines.append("```")
        lines.append("")
        lines.append("Atau satu-per-satu (one-plugin-per-run):")
        lines.append("")
        for slug in slugs:
            lines.append("- `wp-audit %s`" % slug)
        lines.append("")
    lines.append("## Catatan pengumpulan")
    lines.append("")
    lines.append("- Halaman populer wordpress.org yang dibaca: %d; "
                 "kandidat dievaluasi run ini: %d."
                 % (pages_scanned, evaluated_count))
    lines.append("- Re-verify fresh at audit time — versions move fast.")
    lines.append("- Audit ONE plugin per run, full audit (static + "
                 "dynamic lab PoC, atau manual PoC Bahasa Indonesia bila "
                 "diblokir), report it, lalu STOP dan tunggu go-ahead "
                 "Arief sebelum plugin berikutnya.")
    lines.append("")
    return "\n".join(lines)


def _render_status_ledger(category, state):
    """Render hunt/<kategori>/status.md — ledger status per slug."""
    band = CATEGORIES[category]
    slugs_state = state.get("slugs", {})
    rows = [(s, r) for s, r in slugs_state.items()
            if r.get("category") == category]
    rows.sort(key=lambda sr: _rank_key(sr[1]))
    lines = [
        "# Hunt — Status %s (%s)" % (category, band["label"]),
        "",
        "Diperbarui: %s. Cermin state.json (machine-readable) — file ini "
        "yang dibaca manusia." % _today_str(),
        "",
        "Status: candidate (dievaluasi, belum masuk shortlist) | "
        "shortlisted | queued | audited | clean | finding (+ severity).",
        "",
        "| Slug | Status | Severity | Pool | Class | Installs | Version | "
        "Patched | CVE | Last shortlist |",
        "|------|--------|----------|------|-------|----------|---------|-----"
        "----|-----|----------------|",
    ]
    for slug, r in rows:
        lines.append("| `%s` | %s | %s | %s | %s | %s | %s | %s | %s | "
                     "%s |"
                     % (slug, r.get("status") or "?",
                        r.get("severity") or "-",
                        r.get("pool") or "?",
                        (r.get("classification") or "?").upper(),
                        r.get("installs") if r.get("installs") is not None
                        else "?",
                        r.get("version") or "?",
                        r.get("patched") if r.get("patched") is not None
                        else "?",
                        r.get("cve_count") if r.get("cve_count") is not None
                        else "?",
                        r.get("last_shortlist") or "-"))
    lines.append("")
    lines.append("## Alasan fallback")
    lines.append("")
    any_fallback = False
    for slug, r in rows:
        if r.get("pool") == "fallback" and r.get("filter_reason"):
            any_fallback = True
            lines.append("- `%s`: %s" % (slug, r["filter_reason"]))
    if not any_fallback:
        lines.append("(tidak ada entri fallback di kategori ini)")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Build shortlist kategori (subsistem hunt spec #7)
# ---------------------------------------------------------------------------

def _notify_exhausted(category):
    """Notifikasi kehabisan pool: print + Telegram bila terkonfigurasi.

    Informatif saja — tidak pernah memblokir generate shortlist.
    """
    msg = ("wp-audit hunt: kategori %s — has been audit all, sudah di "
           "audit semua (primary + fallback pool sudah diaudit semua). "
           "Shortlist RE-AUDIT tetap dibuat." % category)
    print(msg)
    try:
        from . import telegram as _tg
        if _tg.telegram_available():
            _tg.send_message(msg)
    except Exception:
        pass


def build_category_shortlist(category, count, kind="plugin",
                             hunt_dir="hunt", fetch_fn=None,
                             query_fn=None, no_queue=False,
                             max_evaluate=MAX_EVALUATE_PER_RUN,
                             max_pages=MAX_PAGES_PER_RUN, focus=None):
    """Bangun satu shortlist kategori; kembalikan dict hasil.

    Langkah: muat state -> kumpulkan + evaluasi kandidat baru ->
    pilih dari pool (primary -> fallback -> pending -> re-audit) ->
    tulis file shortlist + status ledger -> perbarui state (status
    queued/shortlisted + riwayat) -> kembalikan ringkasan.

    Dict hasil: {"category", "count", "file", "picks": [...], "flags",
    "pages_scanned", "evaluated", "queue_command"}.
    """
    if category not in CATEGORIES:
        raise ValueError("kategori tidak dikenal: %s (pilih: %s)"
                         % (category, ", ".join(CATEGORY_ORDER)))
    if count < 1:
        raise ValueError("count harus >= 1")
    if focus is None:
        try:
            from . import settings as _settings_mod
            focus = _settings_mod.load_focus()
        except Exception:
            focus = None
    state = load_state(hunt_dir)
    evaluated, pages_scanned = gather_candidates(
        category, kind, count, fetch_fn=fetch_fn, query_fn=query_fn,
        state=state, max_evaluate=max_evaluate, max_pages=max_pages)
    picks, flags = select_shortlist(category, count, state, focus)
    if flags.get("exhausted"):
        _notify_exhausted(category)

    # Tulis file shortlist + status ledger.
    folder = os.path.join(hunt_dir, category)
    os.makedirs(folder, exist_ok=True)
    filename = _next_shortlist_name(hunt_dir, category)
    filepath = os.path.join(folder, filename)
    date_str = _today_str()
    markdown = _render_category_shortlist(
        category, picks, flags, date_str, pages_scanned, len(evaluated))
    with open(filepath, "w", encoding="utf-8") as fh:
        fh.write(markdown)

    # Perbarui state: picks masuk antrean (queued) / shortlisted.
    new_status = "shortlisted" if no_queue else "queued"
    for pick in picks:
        record = state["slugs"].get(pick["slug"])
        if record is None:
            continue
        # Re-audit picks: statusnya kembali jadi queued (akan diaudit
        # ulang) — riwayat audit sebelumnya tetap tercatat di
        # shortlists + audited_at lama tertimpa saat audit selesai.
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
    })
    save_state(hunt_dir, state)
    with open(os.path.join(folder, STATUS_FILENAME), "w",
              encoding="utf-8") as fh:
        fh.write(_render_status_ledger(category, state))

    slugs = [p["slug"] for p in picks]
    return {"category": category, "kind": kind, "count": len(picks),
            "count_requested": count, "file": filepath,
            "filename": filename, "picks": picks, "flags": flags,
            "pages_scanned": pages_scanned,
            "evaluated": len(evaluated),
            "queue_command": ("wp-audit queue run " + ",".join(slugs)
                              if slugs else "")}


def mark_audited(slug, kind="plugin", status="audited", severity=None,
                 hunt_dir="hunt"):
    """Perbarui status slug di hunt state setelah audit selesai.

    Dipanggil (guarded, try/except) dari run_full_audit. Hanya
    memperbarui record yang SUDAH ada di state — audit atas slug yang
    bukan kandidat hunt tidak mengotori state. Mengembalikan True bila
    record diperbarui.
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
# Interaktif (prompt kategori + jumlah)
# ---------------------------------------------------------------------------

def _prompt_category():
    """Tanya kategori secara interaktif; kembalikan slug kategori."""
    print("Pilih kategori (berdasarkan active installs):")
    for i, key in enumerate(CATEGORY_ORDER, 1):
        band = CATEGORIES[key]
        below = ("  ⚠ di bawah 100K — pilih secara sadar"
                 if band["max"] is not None and band["max"] <= 100000
                 else "")
        print("  %d. %-9s %s%s" % (i, key, band["label"], below))
    while True:
        answer = input("Kategori [1-4]: ").strip()
        if answer in CATEGORY_ORDER:
            return answer
        try:
            idx = int(answer)
            if 1 <= idx <= len(CATEGORY_ORDER):
                return CATEGORY_ORDER[idx - 1]
        except ValueError:
            pass
        print("Pilihan tidak dikenal — ketik 1-4 atau nama kategori.")


def _prompt_count():
    """Tanya jumlah target (TOTAL dalam shortlist); kembalikan int."""
    print("Berapa target dalam shortlist ini? (TOTAL plugin/tema, "
          "bukan jumlah list)")
    print("  5 / 10 / 15 / 20 / Custom (angka bebas)")
    while True:
        answer = input("Jumlah [5]: ").strip()
        if not answer:
            return 5
        try:
            n = int(answer)
            if n >= 1:
                return n
        except ValueError:
            pass
        print("Masukkan angka >= 1 (mis. 5, 10, 15, 20, atau 7).")


# ---------------------------------------------------------------------------
# Handler CLI `wp-audit hunt`
# ---------------------------------------------------------------------------

def cmd_hunt(args):
    """Handler CLI `wp-audit hunt` (return exit code).

    Mode baru (subsistem spec #7):
      wp-audit hunt [--category low|medium|high|critical]
                    [--count N] [--kind plugin|theme] [--no-queue]
                    [--hunt-dir DIR]
    Tanpa --category/--count dan stdin tty -> interaktif (tanya
    kategori lalu jumlah). Tanpa tty -> wajib --category + --count.
    Mode legacy (seed-based):
      wp-audit hunt --seeds FILE | --slugs a,b,c [--out PATH]
    Subcommand:
      wp-audit hunt status [kategori]   — tampilkan pool + status
      wp-audit hunt mark <slug> <status> [--severity S]
    """
    # Subcommand didahulukan (ditangani cli.py lewat rest[0], tapi
    # dukung juga bila dipanggil langsung).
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
    # Override fokus severity per-run (--severity medium+).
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
            print("hunt: butuh --category dan --count (mode non-interaktif).")
            print("Contoh: wp-audit hunt --category high --count 5")
            return 2
        if category is None:
            category = _prompt_category()
        if count is None:
            count = _prompt_count()
    if category not in CATEGORIES:
        print("hunt: kategori tidak dikenal: %s (pilih: %s)"
              % (category, ", ".join(CATEGORY_ORDER)))
        return 2
    if kind not in ("plugin", "theme"):
        print("hunt: kind tidak dikenal: %s (plugin/theme)" % kind)
        return 2
    try:
        count = int(count)
        if count < 1:
            raise ValueError
    except (TypeError, ValueError):
        print("hunt: count harus angka >= 1.")
        return 2

    print("hunt: kategori %s (%s), %d target, kind=%s ..."
          % (category, CATEGORIES[category]["label"], count, kind))
    try:
        result = build_category_shortlist(
            category, count, kind=kind, hunt_dir=hunt_dir,
            no_queue=no_queue, focus=focus)
    except Exception as exc:
        print("hunt gagal: %s" % exc)
        return 1
    print("Shortlist ditulis ke %s" % result["file"])
    print("Target: %d / %d diminta (halaman populer dibaca: %d, "
          "kandidat dievaluasi: %d)"
          % (result["count"], result["count_requested"],
             result["pages_scanned"], result["evaluated"]))
    for i, pick in enumerate(result["picks"], 1):
        r = pick["record"]
        flag = ""
        if r.get("below_100k"):
            flag += " ⚠ DI BAWAH 100K"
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
        print("Catatan: fallback pool dipakai (primary tidak cukup) — "
              "lihat alasan tiap entri di file shortlist.")
    if result["flags"].get("exhausted"):
        print("Catatan: has been audit all — sudah di audit semua "
              "(shortlist ini RE-AUDIT).")
    if result["queue_command"]:
        print("Queue untuk audit:")
        print("  %s" % result["queue_command"])
    return 0


def _cmd_status(category, hunt_dir):
    """Tampilkan pool + status per kategori (atau satu kategori)."""
    state = load_state(hunt_dir)
    cats = [category] if category else CATEGORY_ORDER
    for cat in cats:
        if cat not in CATEGORIES:
            print("kategori tidak dikenal: %s" % cat)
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
        print("%s (%s): %d tercatat | primary tersedia: %d | "
              "fallback tersedia: %d | antrean: %d | sudah diaudit: %d"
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
    """Set status slug secara manual: hunt mark <slug> <status>."""
    slug = getattr(args, "slug", None)
    status = getattr(args, "status", None)
    severity = getattr(args, "severity", None)
    hunt_dir = getattr(args, "hunt_dir", None) or "hunt"
    allowed = ("candidate", "shortlisted", "queued", "audited",
               "clean", "finding")
    if not slug or status not in allowed:
        print("hunt mark: pakai `wp-audit hunt mark <slug> "
              "<candidate|shortlisted|queued|audited|clean|finding> "
              "[--severity low|medium|high|critical|zero-day]`")
        return 2
    state = load_state(hunt_dir)
    record = state.get("slugs", {}).get(slug)
    if record is None:
        print("hunt mark: `%s` belum tercatat di hunt state." % slug)
        return 1
    record["status"] = status
    if severity:
        record["severity"] = severity
    if status in _AUDITED_STATUSES:
        record["audited_at"] = _today_str()
    save_state(hunt_dir, state)
    print("hunt mark: `%s` -> %s%s"
          % (slug, status, (" (%s)" % severity) if severity else ""))
    return 0


# ---------------------------------------------------------------------------
# Mode legacy (seed-based, spec #2) — dipertahankan
# ---------------------------------------------------------------------------

def _render_shortlist(results, ranked, date_str):
    """Render markdown shortlist gaya shortlist-6.md."""
    lines = [
        "# Patchstack Hunt — Shortlist (wp-audit hunt)",
        "",
        "Built: %s. Research only — no downloads, no audits, no "
        "submissions, no vendor contact." % date_str,
        "Rules: **100,000+ active installs only**, severity "
        "Medium/High/Critical/Zero Day (Low only if CVSS >8.5 or Zero "
        "Day), lab only, Unauthenticated / Subscriber / Customer roles "
        "only. Strict mode applies.",
        "",
        "**Theme: SEPI (quiet).** Target dengan riwayat Patchstack "
        "tipis (patched < 15), tanpa security-fix release dan tanpa "
        "klaster disclosure dalam %d hari terakhir. Re-verify fresh at "
        "audit time — versions move fast." % QUIET_DAYS,
        "",
        "## Exclusions (audited, reported, or ruled out)",
        "",
        ", ".join(sorted(EXCLUDED_SLUGS)) + ".",
        "",
        "## Ranked list",
        "",
    ]
    if not ranked:
        lines.append("Tidak ada kandidat yang lolos filter SEPI dari "
                     "seed yang diberikan — lihat tabel evaluasi di "
                     "bawah untuk alasannya.")
        lines.append("")
    else:
        lines.append("| # | Plugin | Installs | Latest version | "
                     "Patchstack present/patched | VDP | Why it's sepi |")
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
    lines.append("## Evaluasi tiap seed (termasuk yang gagal filter)")
    lines.append("")
    lines.append("| Slug | Installs | Patched | VDP | Lolos? | Alasan |")
    lines.append("|------|----------|---------|-----|--------|--------|")
    for item in results:
        lines.append("| `%s` | %s | %s | %s | %s | %s |"
                     % (item["slug"],
                        item["installs"] if item["installs"] is not None
                        else "?",
                        item["patched"] if item["patched"] is not None
                        else "?",
                        item["vdp"],
                        "YA" if item["passed"] else "TIDAK",
                        "; ".join(item["reasons"])))
    lines.append("")
    lines.append("## Rejected this round")
    lines.append("")
    for item in results:
        if not item["passed"]:
            lines.append("- **%s** (`%s`): %s"
                         % (item["name"], item["slug"],
                            "; ".join(item["reasons"])))
    for item in results:
        for warning in item["warnings"]:
            lines.append("- Peringatan %s: %s" % (item["slug"], warning))
    lines.append("")
    lines.append("## Workflow reminder (one-plugin-per-run)")
    lines.append("")
    lines.append("Audit ONE plugin per run, full audit (static + dynamic "
                 "lab PoC, or manual PoC in Indonesian if blocked), "
                 "report it, then STOP and wait for Arief's go-ahead "
                 "before the next plugin.")
    lines.append("")
    return "\n".join(lines)


def build_shortlist(seed_slugs, out_path, fetch_fn=None):
    """Bangun shortlist dari seed slug; tulis markdown; kembalikan dict.

    ``seed_slugs`` list slug (bila kosong, pakai DEFAULT_SEEDS).
    ``fetch_fn(slug)`` -> {"meta":..., "patchstack":..., "cves":...};
    default memakai wpaudit.fetch. ``out_path`` file markdown tujuan
    (direktori dibuat bila perlu).

    Dict hasil: {"date", "seeds", "ranked": [...], "rejected": [...],
    "out_path"} — ranked terurut patched naik, installs turun.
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
        except Exception as exc:  # fetch gagal total untuk seed ini
            data = {"meta": {"slug": slug, "error": str(exc)},
                    "patchstack": {}, "cves": []}
        results.append(_evaluate_seed(slug, data))

    ranked = [r for r in results if r["passed"]]
    # Ranking SEPI: patched paling sedikit dulu, lalu installs terbesar.
    ranked.sort(key=lambda r: (r["patched"] if r["patched"] is not None
                               else 999,
                               -(r["installs"] or 0)))
    rejected = [r for r in results if not r["passed"]]
    date_str = _today_str()
    markdown = _render_shortlist(results, ranked, date_str)
    if out_path:
        directory = os.path.dirname(os.path.abspath(out_path))
        os.makedirs(directory, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(markdown)
    return {"date": date_str, "seeds": seeds, "ranked": ranked,
            "rejected": rejected, "out_path": out_path}


def _read_seeds_file(path):
    """Baca seed dari file (satu slug per baris, '#' = komentar)."""
    slugs = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                slugs.append(line.split()[0])
    return slugs


def _cmd_legacy(args):
    """Jalur legacy: --seeds FILE atau --slugs a,b,c."""
    seeds = list(DEFAULT_SEEDS)
    seeds_file = getattr(args, "seeds", None)
    slugs_arg = getattr(args, "slugs", None)
    if seeds_file:
        try:
            seeds = _read_seeds_file(seeds_file)
        except OSError as exc:
            print("hunt: tidak bisa membaca %s: %s" % (seeds_file, exc))
            return 1
    elif slugs_arg:
        seeds = [s.strip() for s in slugs_arg.split(",") if s.strip()]
    out_path = getattr(args, "out", None) or "shortlist-wp-audit.md"
    print("hunt: mengevaluasi %d seed (filter SEPI) ..." % len(seeds))
    result = build_shortlist(seeds, out_path)
    print("Shortlist ditulis ke %s" % out_path)
    print("Lolos: %d / %d seed" % (len(result["ranked"]), len(seeds)))
    for i, item in enumerate(result["ranked"], 1):
        print("%d. %s (`%s`) — %s installs, %s patched, v%s"
              % (i, item["name"], item["slug"], item["installs"],
                 item["patched"], item["version"]))
    for item in result["rejected"]:
        print("   x %s: %s" % (item["slug"], "; ".join(item["reasons"])))
    return 0


if __name__ == "__main__":
    # Demo: 3 seed nyata (tanpa menulis file bila dipanggil langsung
    # dari modul — tulis ke /tmp supaya tidak mengotori repo).
    import sys
    _seeds = sys.argv[1:] or ["cookie-notice", "tablepress", "redirection"]
    _result = build_shortlist(_seeds, "/tmp/shortlist-demo.md")
    print("Lolos: %d, ditolak: %d"
          % (len(_result["ranked"]), len(_result["rejected"])))
    for _item in _result["ranked"]:
        print("  OK  %s (%s installs, %s patched)"
              % (_item["slug"], _item["installs"], _item["patched"]))
    for _item in _result["rejected"]:
        print("  TIDAK %s: %s" % (_item["slug"],
                                   "; ".join(_item["reasons"])))
