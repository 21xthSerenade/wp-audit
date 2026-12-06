"""wp-audit — audit dependensi JavaScript vendored (via OSV API).

Plugin WordPress sering membundel library JS lama (jQuery, lodash,
moment, dsb.) langsung di dalam folder plugin — versi lama itu bisa
punya CVE yang sudah diketahui. Modul ini:

1. Memindai file .js di root plugin, mendeteksi library yang dikenal
   dari nama file + pola versi di header/komentar file.
2. Menanyakan tiap library+versi ke OSV API (https://api.osv.dev/v1/query,
   POST JSON, tanpa API key, timeout 15 detik).
3. Mengembalikan {"libraries": [...], "vulns": [...]} — tiap vuln OSV
   diubah jadi 1 lead Stage 3 oleh deps_to_leads().

Batasan yang JUJUR:
- Hanya library yang dikenal (lihat KNOWN_LIBS) + versi yang bisa
  dibaca dari header/nama file yang diperiksa. Library tanpa versi
  yang terbaca TIDAK dikueri (dicatat di libraries dengan version None).
- OSV butuh jaringan. Bila tidak ada jaringan / OSV gagal, fungsi
  mengembalikan {"libraries": [...], "vulns": [], "error": "..."} —
  BUKAN crash, dan 0 leads. "Tidak ada vuln" di sini artinya "tidak
  bisa memeriksa", bukan "aman" — pemanggil harus membedakannya lewat
  field "error".
- OSV ecosystem yang dipakai: "npm" (semua library di daftar ini ada
  di npm dengan nama yang sama).

Python 3.8+ stdlib saja (urllib). Komentar Bahasa Indonesia.
"""

import http.client
import json
import os
import re
import time
import urllib.error
import urllib.request

# OSV API — tanpa API key, POST JSON.
OSV_URL = "https://api.osv.dev/v1/query"
OSV_TIMEOUT = 15  # detik

# Direktori yang dilewati (bukan kode plugin yang di-ship).
_SKIP_DIRS = {".git", ".svn", "node_modules", "tests", "test", "__pycache__"}

# Library JS yang dikenal: nama file + pola versi di header.
# - "file": substring yang harus ada di nama file (lowercase).
# - "header": pola regex (dengan 1 group = versi) di 4KB pertama file.
# - "osv_name": nama paket di OSV (ecosystem npm).
KNOWN_LIBS = {
    "jquery": {
        "file": "jquery",
        "header": [r"jQuery JavaScript Library v([\d.]+)",
                   r"jQuery v([\d.]+)"],
        "filename_version": r"jquery[.-]([\d.]+)",
        "osv_name": "jquery",
    },
    "lodash": {
        "file": "lodash",
        "header": [r"[Ll]odash v([\d.]+)"],
        "filename_version": r"lodash[.-]([\d.]+)",
        "osv_name": "lodash",
    },
    "moment": {
        "file": "moment",
        "header": [r"Moment\.js v([\d.]+)"],
        "filename_version": r"moment[.-]([\d.]+)",
        "osv_name": "moment",
    },
    "underscore": {
        "file": "underscore",
        "header": [r"Underscore\.js ([\d.]+)"],
        "filename_version": r"underscore[.-]([\d.]+)",
        "osv_name": "underscore",
    },
    "backbone": {
        "file": "backbone",
        "header": [r"Backbone\.js ([\d.]+)"],
        "filename_version": r"backbone[.-]([\d.]+)",
        "osv_name": "backbone",
    },
    "react": {
        "file": "react",
        "header": [r"React v([\d.]+)"],
        "filename_version": r"react[.-]([\d.]+)",
        "osv_name": "react",
    },
}

# Catatan lead (sama seperti stage3.LEAD_NOTE — disalin ke sini supaya
# modul ini tidak mengimpor stage3 dan menimbulkan circular import).
_LEAD_NOTE = ("Scanner leads are NOT findings — confirm with a Stage 2 "
              "probe first.")


def _detect_in_file(path, fname):
    """Deteksi library + versi dari satu file .js.

    Mengembalikan (nama_lib, versi_atau_None) atau (None, None).
    Versi dicari dulu di header file (4KB pertama), lalu di nama file.
    """
    low = fname.lower()
    for name, spec in KNOWN_LIBS.items():
        if spec["file"] not in low:
            continue
        version = None
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                head = fh.read(4096)
        except OSError:
            head = ""
        for pat in spec["header"]:
            m = re.search(pat, head)
            if m:
                version = m.group(1)
                break
        if not version:
            m = re.search(spec["filename_version"], low)
            if m:
                version = m.group(1)
        return name, version
    return None, None


def _query_osv(package, version):
    """Tanya satu library+versi ke OSV API.

    Mengembalikan list vuln mentah (dict OSV) atau [] bila tidak ada.
    Raise urllib.error.URLError / ValueError bila jaringan / respons
    gagal — pemanggil yang mengubahnya jadi field "error".
    """
    payload = json.dumps({
        "package": {"name": package, "ecosystem": "npm"},
        "version": version,
    }).encode("utf-8")
    # Header eksplisit: "Connection: close" — tanpa header ini egress
    # proxy VM memotong respons di ~28-30KB (IncompleteRead). Meski
    # begitu pemotongan masih terjadi sesekali (proxy tidak stabil),
    # jadi query diulang sampai 3x; bila sebagian respons (partial)
    # ternyata JSON lengkap, partial itu dipakai.
    req = urllib.request.Request(
        OSV_URL, data=payload,
        headers={"Content-Type": "application/json",
                 "User-Agent": "wp-audit/1.0",
                 "Accept-Encoding": "identity",
                 "Connection": "close"})
    last_exc = None
    for _attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=OSV_TIMEOUT) as resp:
                data = json.load(resp)
            return data.get("vulns") or []
        except http.client.IncompleteRead as exc:
            last_exc = exc
            try:
                data = json.loads(exc.partial)
                return data.get("vulns") or []
            except ValueError:
                pass  # partial terpotong di tengah JSON — coba lagi
            time.sleep(0.5)
        except urllib.error.HTTPError as exc:
            # 400/429/5xx dari OSV (atau proxy) — query ini idempotent,
            # jadi aman diulang. 4xx lain (mis. 404) langsung gagal.
            last_exc = exc
            if exc.code in (400, 429, 500, 502, 503, 504):
                time.sleep(0.5)
                continue
            raise
    raise last_exc


def _cvss_to_hint(vuln):
    """Petakan severity OSV (skor CVSS) ke severity_hint lead.

    Field "score" OSV bisa berupa angka ("6.1") ATAU vektor CVSS
    ("CVSS:3.1/AV:N/...") — vektor dihitung skornya lewat
    wpaudit.cvss.score(). Bila tidak ada skor sama sekali, default
    "medium" (perlu dicek manual).
    """
    best = 0.0
    for sev in vuln.get("severity") or []:
        if not isinstance(sev, dict):
            continue
        raw = sev.get("score")
        if raw is None:
            continue
        score = 0.0
        try:
            score = float(raw)
        except (TypeError, ValueError):
            if isinstance(raw, str) and raw.startswith("CVSS:"):
                try:
                    from . import cvss as cvss_mod
                    # Skor base saja: buang metrik temporal (E/RL/RC)
                    # yang membuat cvss.score() menolak vektor.
                    base = "/".join(
                        p for p in raw.split("/")
                        if not p.startswith(("E:", "RL:", "RC:")))
                    score = cvss_mod.score(base)
                except Exception:
                    score = 0.0
        best = max(best, score)
    if best >= 7.0:
        return "high", best
    if best >= 4.0:
        return "medium", best
    if best > 0:
        return "low", best
    return "medium", 0.0  # tanpa skor: anggap medium (perlu dicek manual)


def audit_js_deps(root_dir, query_osv=True):
    """Audit library JS vendored di `root_dir`.

    Mengembalikan dict:
        {"libraries": [{"name", "version", "file", "ecosystem"}],
         "vulns": [{"library", "version", "id", "summary",
                    "aliases": [...], "severity_hint", "cvss_score"}],
         "error": "..."}   # hanya bila OSV gagal / tak terjangkau

    - `query_osv=False`: hanya deteksi library, tanpa tanya OSV
      (untuk tes offline / lab tanpa jaringan).
    - Bila root_dir tidak ada: {"libraries": [], "vulns": [],
      "error": "root_dir tidak ditemukan: ..."}.
    """
    root_dir = os.path.abspath(root_dir) if root_dir else ""
    if not os.path.isdir(root_dir):
        return {"libraries": [], "vulns": [],
                "error": "root_dir tidak ditemukan: %s" % root_dir}
    libraries = []
    seen = set()
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fname in filenames:
            if not fname.endswith(".js"):
                continue
            path = os.path.join(dirpath, fname)
            name, version = _detect_in_file(path, fname)
            if not name:
                continue
            key = (name, version)
            if key in seen:
                continue
            seen.add(key)
            libraries.append({
                "name": name,
                "version": version,
                "file": os.path.relpath(path, root_dir),
                "ecosystem": "npm",
            })
    result = {"libraries": libraries, "vulns": []}
    if not query_osv:
        return result
    # Tanya OSV per library yang versinya diketahui.
    for lib in libraries:
        if not lib.get("version"):
            continue
        spec = KNOWN_LIBS[lib["name"]]
        try:
            vulns = _query_osv(spec["osv_name"], lib["version"])
        except Exception as exc:  # jaringan/OSV gagal -> error, bukan crash
            result["error"] = ("OSV tidak terjangkau: %s" % exc)
            return result
        for vuln in vulns:
            hint, score = _cvss_to_hint(vuln)
            result["vulns"].append({
                "library": lib["name"],
                "version": lib["version"],
                "id": vuln.get("id") or "?",
                "summary": (vuln.get("summary") or vuln.get("details")
                            or "")[:500],
                "aliases": vuln.get("aliases") or [],
                "severity_hint": hint,
                "cvss_score": score if score > 0 else None,
            })
    return result


def deps_to_leads(result, target=""):
    """Ubah hasil audit_js_deps() menjadi list lead format Stage 3.

    Tiap vuln OSV = 1 lead (status selalu "lead", bukan finding).
    Bila result berisi "error" atau tidak ada vuln -> list kosong.
    """
    leads = []
    for vuln in (result or {}).get("vulns") or []:
        aliases = vuln.get("aliases") or []
        # Utamakan alias CVE (lebih dikenal) daripada alias lain.
        ref = next((a for a in aliases if a.startswith("CVE-")),
                   aliases[0] if aliases else vuln.get("id") or "?")
        leads.append({
            "tool": "deps-osv",
            "target": target,
            "title": ("OSV: %s %s rentan (%s)"
                       % (vuln.get("library"), vuln.get("version"), ref)),
            "evidence": ("%s %s — %s: %s"
                         % (vuln.get("library"), vuln.get("version"),
                            vuln.get("id"), vuln.get("summary") or ""))[:500],
            "severity_hint": vuln.get("severity_hint") or "medium",
            "status": "lead",
            "needs_probe": "manual",
            "note": _LEAD_NOTE,
        })
    return leads


if __name__ == "__main__":
    import sys
    # Tes cepat manual: python3 -m wpaudit.deps <root_dir>
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    result = audit_js_deps(root)
    print("library: %s" % result["libraries"])
    print("vuln: %d  error: %s" % (len(result["vulns"]),
                                    result.get("error")))
    for lead in deps_to_leads(result):
        print("  [deps-osv] %s" % lead["title"])
