"""wp-audit — cek versi WordPress lab vs terbaru (P2, implementasi NYATA).

Lab audit harus jalan di WordPress yang tidak ketinggalan jauh dari
rilis stabil terbaru: temuan pada WP lab yang sudah tua bisa jadi
sudah di-fix di core (false positive), atau sebaliknya perilaku lab
tidak lagi mewakili instalasi nyata.

Fungsi ``check_lab_wp(lab_url)`` NYATA (bukan stub):
1. Ambil versi lab dari <meta name="generator" content="WordPress
   X.Y.Z"> di halaman depan lab (cara paling andal tanpa login —
   endpoint /wp-json/ tidak mengembalikan nomor versi core).
2. Ambil versi stabil terbaru dari wordpress.org core version check
   API (https://api.wordpress.org/core/version-check/1.7/).
3. Bandingkan; kembalikan dict + daftar peringatan bila lab
   ketinggalan (minor ketinggalan = peringatan, major ketinggalan =
   peringatan keras — audit tetap boleh jalan, tapi catat di laporan).

Bila lab mati / tidak terjangkau / versi tidak bisa dibaca, fungsi
ini mengembalikan peringatan bersih (lab_reachable=False), BUKAN
crash — pemanggil (cli.py) yang memutuskan lanjut atau berhenti.
Hanya memakai HTTP GET publik + GET ke lab lokal; tidak pernah login
atau menulis apa pun ke lab.
"""

import json
import re
import urllib.request

try:  # dipakai sebagai paket
    from .utils import http_get
except ImportError:  # dipakai sebagai modul lepas
    from utils import http_get

__all__ = ["check_lab_wp", "cmd_wpcore"]

# API version check core wordpress.org (publik, tanpa key).
WP_CORE_VERSION_CHECK_URL = \
    "https://api.wordpress.org/core/version-check/1.7/"

# Pola <meta name="generator" content="WordPress 7.1.5"> di HTML depan.
_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s+'
    r'([\d.]+)["\']', re.IGNORECASE)
_GENERATOR_RE_ALT = re.compile(
    r'<meta[^>]+content=["\']WordPress\s+([\d.]+)["\'][^>]+name=["\']'
    r'generator["\']', re.IGNORECASE)


def _version_tuple(version):
    """Ubah '7.1.5' menjadi (7, 1, 5) untuk perbandingan; None bila gagal."""
    if not version:
        return None
    try:
        return tuple(int(x) for x in str(version).strip().split("."))
    except ValueError:
        return None


def _fetch_latest_wp_version():
    """Versi stabil WP terbaru dari wordpress.org; None bila gagal."""
    status, body = http_get(WP_CORE_VERSION_CHECK_URL, timeout=20)
    if status != 200:
        return None, "wordpress.org version-check: HTTP %s" % status
    try:
        data = json.loads(body)
    except ValueError:
        return None, "wordpress.org version-check: respons bukan JSON"
    offers = data.get("offers") or []
    for offer in offers:
        if isinstance(offer, dict) and offer.get("response") == "upgrade":
            version = offer.get("current") or offer.get("version")
            if version:
                return version, None
    # Fallback: tawarkan "latest" apa pun yang ada.
    if offers and isinstance(offers[0], dict):
        version = offers[0].get("current") or offers[0].get("version")
        if version:
            return version, None
    return None, "wordpress.org version-check: tidak ada tawaran upgrade"


def _fetch_lab_version(lab_url):
    """Versi WP lab dari meta generator halaman depan; None bila gagal."""
    url = lab_url.rstrip("/") + "/"
    status, body = http_get(url, timeout=10)
    if status == 0:
        return None, "lab tidak terjangkau (%s)" % body
    if status != 200:
        return None, "lab mengembalikan HTTP %s" % status
    for pattern in (_GENERATOR_RE, _GENERATOR_RE_ALT):
        match = pattern.search(body)
        if match:
            return match.group(1), None
    # Generator bisa dimatikan (security hardening) — coba /wp-json/
    # sebagai bukti WP jalan, walau versinya tidak bisa dibaca.
    status_json, body_json = http_get(lab_url.rstrip("/") + "/wp-json/",
                                      timeout=10)
    if status_json == 200 and "namespaces" in body_json:
        return None, ("lab jalan (WP terdeteksi lewat /wp-json/), tapi "
                      "meta generator dimatikan — versi tidak bisa dibaca "
                      "tanpa login")
    return None, ("server HTTP jalan di %s tapi BUKAN WordPress (tidak "
                  "ada meta generator, /wp-json/ tidak merespons sebagai "
                  "WP) — lab belum jalan" % lab_url)


def check_lab_wp(lab_url):
    """Cek versi WP lab vs terbaru; kembalikan dict (tidak pernah raise).

    Dict: {"lab_url", "lab_reachable": bool, "lab_version": str|None,
    "latest_version": str|None, "up_to_date": bool|None,
    "behind_by": str|None ("patch"/"minor"/"major"/None),
    "warnings": [str, ...]}.
    """
    lab_url = (lab_url or "").rstrip("/")
    result = {"lab_url": lab_url, "lab_reachable": False,
              "lab_version": None, "latest_version": None,
              "up_to_date": None, "behind_by": None, "warnings": []}

    # Versi terbaru diambil dulu supaya hasilnya tetap berguna walau
    # lab mati (lab_reachable=False tapi latest_version terisi).
    latest, latest_error = _fetch_latest_wp_version()
    if latest is not None:
        result["latest_version"] = latest
    else:
        result["warnings"].append(
            "Versi WP terbaru tidak bisa dikonfirmasi: %s. Perbandingan "
            "versi dilewati — lab tetap bisa dipakai." % latest_error)

    lab_version, lab_error = _fetch_lab_version(lab_url)
    if lab_error and lab_version is None:
        # Bedakan "lab mati" dari "lab jalan tapi versi tak terbaca".
        if ("tidak terjangkau" in lab_error or "HTTP" in lab_error
                or "BUKAN WordPress" in lab_error):
            result["warnings"].append(
                "Lab WordPress tidak terjangkau / tidak jalan di %s: %s. "
                "Nyalakan lab dulu (`wp-audit lab up`) sebelum audit "
                "dinamis." % (lab_url, lab_error))
            return result
        result["lab_reachable"] = True
        result["warnings"].append(lab_error)
    else:
        result["lab_reachable"] = True
        result["lab_version"] = lab_version

    if result["latest_version"] is None:
        return result  # warning soal versi terbaru sudah dicatat di atas

    if result["lab_version"] is None:
        return result  # sudah ada warning soal versi tak terbaca

    lab_t = _version_tuple(result["lab_version"])
    latest_t = _version_tuple(latest)
    if lab_t is None or latest_t is None:
        result["warnings"].append(
            "Versi tidak bisa dibandingkan (lab %s vs terbaru %s)."
            % (result["lab_version"], latest))
        return result
    # Samakan panjang tuple (7.1 vs 7.1.0).
    length = max(len(lab_t), len(latest_t))
    lab_t = lab_t + (0,) * (length - len(lab_t))
    latest_t = latest_t + (0,) * (length - len(latest_t))
    if lab_t >= latest_t:
        result["up_to_date"] = True
        return result
    result["up_to_date"] = False
    if lab_t[0] < latest_t[0]:
        behind = "major"
    elif len(lab_t) > 1 and lab_t[1] < latest_t[1]:
        behind = "minor"
    else:
        behind = "patch"
    result["behind_by"] = behind
    if behind == "major":
        result["warnings"].append(
            "PERINGATAN KERAS: lab WP %s ketinggalan MAJOR dari versi "
            "terbaru %s — hasil audit dinamis bisa tidak mewakili "
            "instalasi nyata. Update lab dulu sebelum audit penting."
            % (result["lab_version"], latest))
    elif behind == "minor":
        result["warnings"].append(
            "Lab WP %s ketinggalan minor dari versi terbaru %s — "
            "pertimbangkan update lab sebelum audit."
            % (result["lab_version"], latest))
    else:
        result["warnings"].append(
            "Lab WP %s ketinggalan patch dari versi terbaru %s."
            % (result["lab_version"], latest))
    return result


def cmd_wpcore(args):
    """Handler CLI `wp-audit wpcore` (return exit code).

    --lab-url URL (default http://127.0.0.1:8080). Cetak versi lab vs
    terbaru + peringatan. Exit 0 bila lab jalan (walau ketinggalan),
    1 bila lab tidak terjangkau.
    """
    lab_url = getattr(args, "lab_url", None) or "http://127.0.0.1:8080"
    result = check_lab_wp(lab_url)
    print("Lab WordPress: %s" % lab_url)
    print("  Terjangkau    : %s" % ("ya" if result["lab_reachable"]
                                    else "TIDAK"))
    print("  Versi lab     : %s" % (result["lab_version"] or "?"))
    print("  Versi terbaru : %s" % (result["latest_version"] or "?"))
    if result["up_to_date"] is True:
        print("  Status        : up to date")
    elif result["up_to_date"] is False:
        print("  Status        : ketinggalan (%s)" % result["behind_by"])
    for warning in result["warnings"]:
        print("  PERINGATAN: %s" % warning)
    return 0 if result["lab_reachable"] else 1


if __name__ == "__main__":
    # Demo: lab VM yang mati (harus peringatan bersih, bukan crash).
    import sys
    _url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
    print(check_lab_wp(_url))
