"""wp-audit — tahap fetch: metadata wordpress.org, Patchstack, CVE.

Semua fungsi di sini hanya MEMBACA data publik. Tidak ada yang menyentuh
lab atau situs live. Kegagalan satu sumber (mis. scrape Patchstack pecah
atau NVD rate limit) dicatat di dict hasil, bukan dilempar sebagai
exception — audit harus tetap bisa lanjut dengan status "not confirmed".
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

# Kata kunci keamanan di changelog rilis terbaru (jebakan changelog:
# Patchstack bisa ketinggalan mencatat rilis keamanan terbaru).
_SECURITY_WORDS = config.SECURITY_CHANGELOG_KEYWORDS


# ---------------------------------------------------------------------------
# WordPress.org API v1.2
# ---------------------------------------------------------------------------

def _wporg_info(base_url, action, slug):
    """Panggil API info wordpress.org (GET dulu, POST bila GET gagal).

    Mengembalikan dict mentah hasil JSON, atau {"error": ...} bila gagal.
    """
    # GET: parameter request[slug] di query string.
    query = urllib.parse.urlencode({"action": action, "request[slug]": slug})
    status, body = http_get(base_url + "?" + query, timeout=config.HTTP_TIMEOUT)
    data = None
    if status == 200:
        try:
            data = json.loads(body)
        except ValueError:
            data = None
    if not isinstance(data, dict) or data.get("slug") != slug:
        # GET gagal / tidak mengembalikan slug yang diminta — coba POST,
        # karena API 1.2 secara resmi memakai request sebagai POST field.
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
            return {"error": "wordpress.org %s gagal (GET %s, POST %s): %s"
                    % (action, status, "gagal", exc)}
    if not isinstance(data, dict):
        return {"error": "wordpress.org %s: respons bukan JSON object" % action}
    if data.get("error"):
        return {"error": "wordpress.org: %s" % data["error"]}
    return data


def _normalize_meta(raw, kind):
    """Saring field yang dipakai audit dari respons mentah wordpress.org."""
    sections = raw.get("sections") or {}
    if not isinstance(sections, dict):
        sections = {}
    changelog = sections.get("changelog") or ""
    # Changelog bisa berupa HTML — buang tag supaya keyword mudah dicari.
    changelog_text = re.sub(r"<[^>]+>", " ", changelog)
    changelog_text = re.sub(r"\s+", " ", changelog_text).strip()
    # Nama dari wordpress.org bisa mengandung HTML entities (mis.
    # &#8211;) — decode supaya tampil bersih di laporan.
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
    """Metadata plugin dari wordpress.org API v1.2 (termasuk download_link)."""
    raw = _wporg_info(config.WPORG_PLUGIN_API, "plugin_information", slug)
    if raw.get("error"):
        return {"kind": "plugin", "slug": slug, "error": raw["error"]}
    return _normalize_meta(raw, "plugin")


def fetch_theme(slug):
    """Metadata tema dari wordpress.org API v1.2 (setara fetch_plugin)."""
    raw = _wporg_info(config.WPORG_THEME_API, "theme_information", slug)
    if raw.get("error"):
        return {"kind": "theme", "slug": slug, "error": raw["error"]}
    return _normalize_meta(raw, "theme")


def query_popular(kind="plugin", page=1, per_page=50, browse="popular"):
    """Daftar plugin/tema populer dari wordpress.org API v1.2.

    Dipakai `wp-audit hunt` untuk mengumpulkan kandidat dalam satu band
    installs. Mengembalikan list dict {slug, name, version,
    active_installs, last_updated} (bisa kosong bila gagal — pemanggil
    yang memutuskan lanjut/berhenti, JANGAN raise).

    API query (action query_plugins / query_themes) mengembalikan
    {"plugins": [...]} / {"themes": [...]}; tiap item sudah membawa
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
        # GET gagal — coba POST (API 1.2 resmi memakai POST field).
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
# Patchstack Vulnerability Database (scrape — TIDAK ada API publik)
# ---------------------------------------------------------------------------

def fetch_patchstack(slug, kind="plugin"):
    """Scrape halaman Patchstack DB untuk satu plugin/tema.

    PERINGATAN: Patchstack TIDAK menyediakan API publik, jadi fungsi ini
    mengandalkan pola HTML halaman mereka. Scraper ini RAPUH — bila
    Patchstack mengubah markup, hitungan present/patched dan status VDP
    bisa salah atau hilang. Karena itu:
      - bila scrape gagal, kembalikan dict dengan kunci "error" dan
        vdp_status "not confirmed" — JANGAN crash, biarkan audit lanjut
        dan catat statusnya sebagai tidak terkonfirmasi;
      - JANGAN pernah menebak status VDP dari ketiadaan data.

    Mengembalikan dict: slug, kind, url, present (int|None),
    patched (int|None), vdp_status ("active"|"none"|"not confirmed"),
    error (bila ada).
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
    }
    status, html = http_get(url, timeout=config.HTTP_TIMEOUT)
    if status == 0:
        result["error"] = "Patchstack tidak bisa dijangkau: %s" % html
        return result
    if status == 404:
        result["error"] = "Patchstack: halaman %s tidak ditemukan (404) — " \
            "plugin/tema mungkin belum ada di database mereka" % url
        return result
    if status != 200:
        result["error"] = "Patchstack: HTTP %s" % status
        return result

    text = re.sub(r"<[^>]+>", " ", html)          # buang tag HTML
    text = re.sub(r"\s+", " ", text)              # rapikan whitespace
    # Jumlah kerentanan: halaman menampilkan "N present M patched" di
    # dekat judul plugin. Pola berpasangan ini yang dipakai dulu, karena
    # pola longgar ("N vulnerabilities") rawan menangkap angka lain —
    # mis. tahun dari tanggal di tabel riwayat ("15/05/2007
    # Vulnerabilities" pernah terbaca sebagai present=2007).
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
    # Status VDP: labelnya muncul tepat setelah "WordPress Plugin/Theme"
    # di header halaman ("WordPress Plugin No VDP ..."). Pola berjangkar
    # ini yang dipakai — pencarian bebas "Active VDP" di seluruh halaman
    # pernah false positive karena menu footer mengandung frasa
    # "Active VDP directory".
    m = re.search(r"WordPress\s+(?:Plugin|Theme)\s+(No\s+VDP|Active\s+VDP)",
                  text, re.IGNORECASE)
    if m:
        label = re.sub(r"\s+", " ", m.group(1)).lower()
        result["vdp_status"] = "active" if label == "active vdp" else "none"
    # Bila tidak ada pola yang cocok, tetap "not confirmed" — jangan tebak.
    if result["present"] is None and result["patched"] is None \
            and result["vdp_status"] == "not confirmed":
        result["error"] = "Patchstack: pola scrape tidak cocok dengan HTML " \
            "halaman saat ini — hitungan & status VDP tidak terkonfirmasi " \
            "(mungkin markup berubah)"
    return result


# ---------------------------------------------------------------------------
# Riwayat CVE: NVD (+ WPScan bila token ada)
# ---------------------------------------------------------------------------

def _nvd_cvss(vuln):
    """Ambil skor CVSS 3.1 dari satu entri NVD (bila ada)."""
    metrics = vuln.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData") or {}
            return data.get("baseScore")
    return None


def _fetch_nvd(slug):
    """Cari CVE di NVD API v2 berdasarkan keyword = slug.

    Tanpa API key, NVD membatasi 5 request / 30 detik — bila kena 403/429,
    kembalikan list berisi satu dict {"error": ...} dengan pesan yang
    jelas, supaya pemanggil tahu datanya tidak lengkap (bukan "tidak ada
    CVE"). Dengan key di env NVD_API_KEY, limit naik dan header dikirim.
    """
    params = {"keywordSearch": slug, "resultsPerPage": 50}
    url = config.NVD_API_BASE + "?" + urllib.parse.urlencode(params)
    headers = {}
    api_key = os.environ.get("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key
    status, body = http_get(url, timeout=config.HTTP_TIMEOUT, headers=headers)
    if status in (403, 429):
        return [{"error": "NVD rate limit / akses ditolak (HTTP %s). "
                          "Tanpa API key NVD membatasi 5 request/30 detik; "
                          "tunggu sebentar lalu ulangi, atau isi env "
                          "NVD_API_KEY." % status}]
    if status == 0:
        return [{"error": "NVD tidak bisa dijangkau: %s" % body}]
    if status != 200:
        return [{"error": "NVD: HTTP %s" % status}]
    try:
        data = json.loads(body)
    except ValueError:
        return [{"error": "NVD: respons bukan JSON"}]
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
    """Cari entri WPScan API v3 — hanya bila token diberikan.

    Token TIDAK PERNAH wajib: tanpa token fungsi ini mengembalikan list
    kosong dan audit tetap jalan dengan data NVD saja.
    """
    base = config.WPSCAN_PLUGIN_URL if kind == "plugin" \
        else config.WPSCAN_THEME_URL
    url = base.format(slug=slug)
    headers = {"Authorization": "Token token=%s" % token}
    status, body = http_get(url, timeout=config.HTTP_TIMEOUT, headers=headers)
    if status in (401, 403):
        return [{"error": "WPScan: token ditolak (HTTP %s) — cek WPSCAN_TOKEN"
                          % status}]
    if status == 404:
        return []  # slug tidak ada di WPScan — bukan error
    if status == 0:
        return [{"error": "WPScan tidak bisa dijangkau: %s" % body}]
    if status != 200:
        return [{"error": "WPScan: HTTP %s" % status}]
    try:
        data = json.loads(body)
    except ValueError:
        return [{"error": "WPScan: respons bukan JSON"}]
    out = []
    for vuln in data.get("vulnerabilities") or []:
        # ID utama: CVE dari references bila ada, kalau tidak pakai ID WPScan.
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
    """Riwayat CVE: NVD selalu, WPScan hanya bila token tersedia.

    Token diambil dari argumen, kalau kosong dari env WPSCAN_TOKEN.
    Mengembalikan list dict {id, published, description, cvss, source}.
    Bila satu sumber gagal, entrinya berupa {"error": ...} di dalam list
    supaya pemanggil tahu datanya tidak lengkap.
    """
    token = token or os.environ.get("WPSCAN_TOKEN")
    results = _fetch_nvd(slug)
    if token:
        results.extend(_fetch_wpscan(slug, kind, token))
    return results


# ---------------------------------------------------------------------------
# Freshness gate — peringatan sebelum audit dimulai
# ---------------------------------------------------------------------------

def _parse_last_updated(value):
    """Parse tanggal last_updated wordpress.org (beberapa format)."""
    if not value:
        return None
    value = value.strip()
    for fmt in ("%Y-%m-%d %I:%M%p %Z", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    # Fallback: ambil 10 karakter pertama YYYY-MM-DD bila cocok.
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})", value)
    if m:
        try:
            return datetime(int(m.group(1)), int(m.group(2)),
                            int(m.group(3)), tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def freshness_gate(meta, ps, exclude_slugs=None):
    """Daftar peringatan kelayakan target (aturan hunt Arief + strict mode).

    Ini PERINGATAN, bukan hard stop — kecuali slug ada di exclude_slugs
    (sudah pernah diaudit). Keputusan akhir tetap di tangan Arief.
    Argumen exclude_slugs: daftar slug yang sudah diaudit, disuplai
    pemanggil (mis. dari ledger) — fungsi ini TIDAK membaca file shortlist
    sendiri supaya tetap deterministik dan mudah dites.
    """
    warnings = []
    slug = meta.get("slug")
    if meta.get("error"):
        warnings.append("metadata wordpress.org gagal diambil: %s"
                        % meta["error"])
        return warnings  # tanpa metadata, gate lain tidak bisa dinilai
    if not meta.get("version"):
        warnings.append("versi terbaru tidak bisa dikonfirmasi dari "
                        "wordpress.org — audit tidak boleh jalan sebelum "
                        "versi dipastikan")
    if not meta.get("download_link"):
        warnings.append("tidak ada download_link — plugin/tema mungkin "
                        "closed di wordpress.org (gagal aturan publicly "
                        "available)")
    # Umur rilis terakhir (> 3 tahun = di luar jendela Patchstack).
    updated = _parse_last_updated(meta.get("last_updated"))
    if updated is None:
        warnings.append("tanggal last_updated tidak bisa dibaca: %r"
                        % meta.get("last_updated"))
    else:
        age_days = (datetime.now(timezone.utc) - updated).days
        if age_days > config.MAX_LAST_UPDATED_DAYS:
            warnings.append("terakhir diperbarui %s (%d hari lalu, > 3 "
                            "tahun) — di luar jendela eligibility Patchstack"
                            % (meta.get("last_updated"), age_days))
    # Jebakan changelog: rilis terbaru menambal keamanan — Patchstack bisa
    # ketinggalan mencatatnya, jadi kelas itu rawan duplikat / sudah fix.
    changelog_head = (meta.get("changelog") or "")[:2000].lower()
    hit = [w for w in _SECURITY_WORDS if w in changelog_head]
    if hit:
        warnings.append("changelog rilis terbaru mengandung kata keamanan "
                        "(%s) — kemungkinan rilis keamanan; cek dulu apakah "
                        "fix-nya lengkap sebelum audit" % ", ".join(hit))
    # Aturan hunt Arief: < 50.000 installs = peringatan (bukan hard stop;
    # Patchstack sendiri menerima >= 100, tapi hunt menargetkan > 50K).
    installs = meta.get("active_installs")
    if isinstance(installs, int) and installs < config.MIN_ACTIVE_INSTALLS:
        warnings.append("active_installs %d < %d (aturan hunt Arief) — "
                        "tetap bisa diaudit, tapi di bawah target hunt"
                        % (installs, config.MIN_ACTIVE_INSTALLS))
    # Status VDP Patchstack.
    if isinstance(ps, dict):
        if ps.get("error"):
            warnings.append("Patchstack tidak terkonfirmasi: %s" % ps["error"])
        elif ps.get("vdp_status") == "none":
            warnings.append("No VDP di Patchstack — peran Contributor ke "
                            "atas out of scope; fallback-nya vendor "
                            "disclosure, bukan Patchstack")
        elif ps.get("vdp_status") == "not confirmed":
            warnings.append("status VDP Patchstack tidak terkonfirmasi — "
                            "jangan andalkan peran Contributor sebelum dicek "
                            "manual")
    # Sudah pernah diaudit (daftar disuplai pemanggil).
    if exclude_slugs and slug in set(exclude_slugs):
        warnings.append("slug %s sudah pernah diaudit (daftar exclusion) — "
                        "lewati, jangan audit ulang tanpa alasan" % slug)
    return warnings
