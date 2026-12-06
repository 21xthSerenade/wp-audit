"""Enumerasi permukaan serangan dari kode plugin/tema (statis, tanpa jaringan).

Modul ini menjawab pertanyaan "apa saja yang bisa dipanggil penyerang?"
SEBELUM probe dinamis dijalankan:

- ``enumerate_ajax_actions``  : semua aksi ``wp_ajax_`` / ``wp_ajax_nopriv_``.
- ``enumerate_rest_routes``   : semua ``register_rest_route`` beserta method,
  callback, dan permission_callback-nya.
- ``harvest_nonces_from_text``: panen nonce WordPress (10 hex) dari HTML/JS.
- ``build_rest_matrix_plan``  : rencana route x method x role (vector
  rest-method-role-matrix).
- ``build_ajax_plan``         : rencana aksi x (nonce hilang/tidak valid) x role
  (vector ajax-enumeration).
- ``build_mass_assignment_plan``: rencana kirim param ekstra ke tiap endpoint
  (vector mass-assignment-extra-params).

Semua fungsi di sini MURNI: hanya membaca file lokal / string, tanpa I/O
jaringan dan tanpa menyentuh lab. Yang butuh lab hanyalah MENJALANKAN rencana
yang dihasilkan (itu tugas probes.py, bukan modul ini).

Python 3.8+ stdlib saja. Komentar Bahasa Indonesia.
"""

import os
import re

# Peran yang masih dalam scope Patchstack standar untuk probe dinamis.
# Contributor+ hanya didokumentasikan out-of-scope bila tanpa mVDP.
DEFAULT_ROLES = ("unauthenticated", "subscriber", "customer")

# Method HTTP yang diuji di matriks REST (PATCH diperlakukan seperti PUT).
MATRIX_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")

# Pemetaan konstanta WP_REST_Server ke method HTTP.
# CREATABLE = POST, READABLE = GET, EDITABLE = PUT/PATCH, DELETABLE = DELETE.
_METHOD_CONSTANTS = {
    "READABLE": ["GET"],
    "CREATABLE": ["POST"],
    "EDITABLE": ["PUT", "PATCH"],
    "DELETABLE": ["DELETE"],
    "ALLMETHODS": ["GET", "POST", "PUT", "PATCH", "DELETE"],
}

# Parameter ekstra untuk uji mass assignment (field internal yang tidak boleh
# ditulis peran rendah). Nilainya sengaja mencolok supaya mudah dikenali di
# respons / GET ulang objek.
MASS_ASSIGNMENT_PARAMS = {
    "role": "administrator",
    "status": "publish",
    "author": "1",
    "is_admin": "1",
    "capabilities": '{"administrator":true}',
}

# Pola add_action wp_ajax_ / wp_ajax_nopriv_.
# Grup 1: "nopriv_" bila ada. Grup 2: nama aksi. Grup 3: callback mentah
# (string 'fungsi', array('Kelas','method'), [$this,'method'], atau closure).
_AJAX_RE = re.compile(
    r"""add_action\s*\(\s*['"]wp_ajax_(nopriv_)?([A-Za-z0-9_\-]+)['"]\s*,\s*"""
    r"""(.{0,120}?)\)""",
    re.DOTALL,
)

# Pola register_rest_route( 'namespace', '/route', ... ).
_REST_ROUTE_RE = re.compile(
    r"""register_rest_route\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]""")

# Di dalam blok args sebuah route: 'methods' => 'POST' / array('GET','POST') /
# WP_REST_Server::READABLE (bisa digabung dengan |).
_METHODS_RE = re.compile(
    r"""['"]methods['"]\s*=>\s*"""
    r"""(?:array\s*\(|\[)?\s*([^\)\]\n]{0,200})""")
_METHOD_TOKEN_RE = re.compile(
    r"""WP_REST_Server::(READABLE|CREATABLE|EDITABLE|DELETABLE|ALLMETHODS)"""
    r"""|['"](GET|POST|PUT|PATCH|DELETE|HEAD)['"]""")

# 'callback' => 'fungsi' / array('Kelas','method') / [$this,'method'].
_CALLBACK_RE = re.compile(
    r"""['"]callback['"]\s*=>\s*"""
    r"""(?:['"]([A-Za-z0-9_\\:]+)['"]"""
    r"""|(?:array\s*\(|\[)\s*(?:['"]([A-Za-z0-9_\\]+)['"]|\$this)\s*,\s*['"]([A-Za-z0-9_]+)['"]"""
    r"""|function\s*\()""")

# 'permission_callback' => ... (nilai mentah, dipotong 160 karakter; bentuk
# array diurai terpisah di _parse_permission supaya 'can_manage' terbaca).
_PERMISSION_RE = re.compile(
    r"""['"]permission_callback['"]\s*=>\s*([^\n]{0,160})""")

# Nonce WordPress = 10 karakter hex (huruf kecil). Dipakai di hidden field
# (_wpnonce), localized script, dan wpApiSettings.
_NONCE_LABELED_RE = re.compile(
    r"""(?:nonce|_wpnonce|wp_rest)["']?\s*[:=]\s*["']?([0-9a-f]{10})\b""")
_NONCE_HEX_RE = re.compile(r"""\b[0-9a-f]{10}\b""")


def _php_files(root_dir):
    """Kumpulkan semua file .php di bawah root_dir, terurut (deterministik).

    File di bawah direktori vendor/node_modules dilewati: itu kode pihak
    ketiga, bukan permukaan plugin sendiri.
    """
    hasil = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in ("vendor", "node_modules", ".git"))
        for nama in sorted(filenames):
            if nama.endswith(".php"):
                hasil.append(os.path.join(dirpath, nama))
    return hasil


def _relpath(root_dir, path):
    """Path relatif terhadap root plugin (dipakai di laporan)."""
    return os.path.relpath(path, root_dir)


def _line_number(text, pos):
    """Nomor baris (1-based) untuk posisi karakter di dalam teks."""
    return text.count("\n", 0, pos) + 1


def _callback_name(raw):
    """Normalisasi callback mentah jadi satu string.

    'fungsi' -> 'fungsi'; array('Kelas','method') -> 'Kelas::method';
    [$this,'method'] -> '$this->method'; closure -> '{closure}'.
    Bila tidak dikenali, kembalikan potongan mentahnya (dipotong 80 karakter).
    """
    raw = (raw or "").strip()
    if not raw:
        return ""
    if raw.startswith("function"):
        return "{closure}"
    m = re.match(r"""['"]([A-Za-z0-9_\\:]+)['"]""", raw)
    if m:
        return m.group(1)
    m = re.match(
        r"""(?:array\s*\(|\[)\s*(?:['"]([A-Za-z0-9_\\]+)['"]|\$this)\s*,\s*"""
        r"""['"]([A-Za-z0-9_]+)['"]""", raw)
    if m:
        kelas = m.group(1) or "$this"
        if kelas == "$this":
            return "$this->" + m.group(2)
        return kelas + "::" + m.group(2)
    return raw[:80]


def enumerate_ajax_actions(root_dir):
    """Enumerasi semua aksi AJAX dari kode plugin/tema.

    Membaca pola ``add_action('wp_ajax_<aksi>' | 'wp_ajax_nopriv_<aksi>', ...)``
    di semua file .php di bawah ``root_dir``.

    Returns: list dict, terurut (file, baris):
        {"action": str, "nopriv": bool, "callback": str,
         "file": str (relatif), "line": int}
    ``nopriv`` True berarti aksi bisa dipanggil TANPA login (pre-auth) \u2014
    permukaan paling bernilai. ``callback`` "{closure}" berarti handler-nya
    closure inline (badannya ada di baris-baris setelah add_action).
    """
    hasil = []
    for path in _php_files(root_dir):
        with open(path, encoding="utf-8", errors="ignore") as f:
            text = f.read()
        for m in _AJAX_RE.finditer(text):
            hasil.append({
                "action": m.group(2),
                "nopriv": bool(m.group(1)),
                "callback": _callback_name(m.group(3)),
                "file": _relpath(root_dir, path),
                "line": _line_number(text, m.start()),
            })
    return hasil


def _parse_methods(block):
    """Ambil daftar method HTTP dari blok args sebuah route.

    Mengenali 'GET'/'POST'/... harfiah, array method, dan konstanta
    WP_REST_Server::*. Bila tidak ditemukan, kembalikan ["GET"] sebagai
    tebakan aman (route REST default-nya GET) dan pemanggil harus
    memverifikasi manual.
    """
    m = _METHODS_RE.search(block)
    if not m:
        return ["GET"]
    methods = []
    for token in _METHOD_TOKEN_RE.finditer(m.group(1)):
        if token.group(1):  # konstanta WP_REST_Server::*
            methods.extend(_METHOD_CONSTANTS[token.group(1)])
        elif token.group(2):
            methods.append(token.group(2))
    # Buang duplikat tapi pertahankan urutan.
    seen = []
    for method in methods:
        if method not in seen:
            seen.append(method)
    return seen or ["GET"]


def _parse_callback(block):
    """Ambil nama callback handler dari blok args sebuah route."""
    m = _CALLBACK_RE.search(block)
    if not m:
        return ""
    if m.group(0).rstrip().endswith("function(") or "function(" in m.group(0):
        return "{closure}"
    if m.group(1):
        return m.group(1)
    if m.group(2) or m.group(3):
        kelas = m.group(2)
        if kelas:
            return kelas + "::" + (m.group(3) or "")
        return "$this->" + (m.group(3) or "")
    return ""


def _parse_permission(block):
    """Ambil nilai permission_callback dari blok args sebuah route.

    "" = tidak ditemukan (route memakai default WP = butuh login, tapi tetap
    harus diverifikasi); "__return_true" = route publik tanpa auth;
    array('Kelas','method') / [$this,'method'] dinormalisasi jadi
    'Kelas::method' / '$this->method'; closure -> '{closure}'.
    """
    m = _PERMISSION_RE.search(block)
    if not m:
        return ""
    raw = m.group(1).strip()
    if raw.startswith("function"):
        return "{closure}"
    arr = re.match(
        r"""(?:array\s*\(|\[)\s*(?:['"]([A-Za-z0-9_\\]+)['"]|\$this)\s*,\s*"""
        r"""['"]([A-Za-z0-9_]+)['"]""", raw)
    if arr:
        if arr.group(1):
            return arr.group(1) + "::" + arr.group(2)
        return "$this->" + arr.group(2)
    s = re.match(r"""['"]([A-Za-z0-9_\\:]+)['"]""", raw)
    if s:
        return s.group(1)
    # Fallback: potong di koma/kurung pertama.
    return re.split(r"[,\)\]]", raw)[0].strip()[:80]


def enumerate_rest_routes(root_dir):
    """Enumerasi semua REST route dari kode plugin/tema.

    Membaca pola ``register_rest_route('namespace', '/route', ...)`` di semua
    file .php. Untuk tiap route, blok args setelahnya (sampai
    register_rest_route berikutnya atau 3000 karakter) dipindai untuk
    'methods', 'callback', dan 'permission_callback'.

    Returns: list dict, terurut (file, baris):
        {"namespace": str, "route": str, "methods": [str],
         "callback": str, "permission_callback": str,
         "file": str (relatif), "line": int}
    Keterbatasan (jujur): route yang didaftarkan dengan variabel (bukan string
    harfiah) atau dengan array multi-endpoint yang kompleks hanya terbaca
    sebagian \u2014 hasilnya kandidat untuk dicek manual di /wp-json/ index.
    """
    hasil = []
    for path in _php_files(root_dir):
        with open(path, encoding="utf-8", errors="ignore") as f:
            text = f.read()
        matches = list(_REST_ROUTE_RE.finditer(text))
        for i, m in enumerate(matches):
            akhir = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            # Blok args dibatasi 3000 karakter supaya tidak makan route berikut.
            block = text[m.end():min(akhir, m.end() + 3000)]
            hasil.append({
                "namespace": m.group(1),
                "route": m.group(2),
                "methods": _parse_methods(block),
                "callback": _parse_callback(block),
                "permission_callback": _parse_permission(block),
                "file": _relpath(root_dir, path),
                "line": _line_number(text, m.start()),
            })
    return hasil


def harvest_nonces_from_text(text):
    """Panen nonce WordPress dari teks HTML/JS (dashboard, localized script).

    Nonce WP = 10 karakter hex. Dua tahap: (1) nilai yang berlabel nonce /
    _wpnonce / wp_rest; (2) pola 10-hex lain di teks (mis. di wpApiSettings
    tanpa label). Hasil unik, urutan kemunculan dipertahankan.

    Returns: list str (bisa kosong bila halaman tidak memuat nonce).

    Catatan: tahap (2) heuristik \u2014 string 10-hex lain (mis. potongan hash)
    bisa ikut kepanen (false positive). Nonce yang dipanen BUKAN bukti rentan;
    buktinya adalah probe reuse (nonce dari konteks A lolos di konteks B).
    """
    hasil = []
    for m in _NONCE_LABELED_RE.finditer(text):
        if m.group(1) not in hasil:
            hasil.append(m.group(1))
    for m in _NONCE_HEX_RE.finditer(text):
        if m.group(0) not in hasil:
            hasil.append(m.group(0))
    return hasil


def _route_url(namespace, route):
    """Bangun url_template REST dari namespace + route.

    Placeholder regex WP (?P<id>[\\d]+) diubah jadi {id} supaya engine bisa
    mengisinya dari fixture (mis. {post_id})."""
    url = "/wp-json/" + namespace.strip("/") + "/" + route.strip("/")
    url = re.sub(r"\(\?P<([A-Za-z0-9_]+)>[^)]+\)", r"{\1}", url)
    return "{lab}" + url


def build_rest_matrix_plan(routes, roles=DEFAULT_ROLES):
    """Bangun rencana probe matriks: tiap route x tiap method x tiap role.

    Argumen:
        routes: list dict dari enumerate_rest_routes().
        roles: tuple peran penyerang (default unauthenticated/subscriber/
            customer; JANGAN tambahkan contributor+ tanpa mVDP terkonfirmasi).

    Returns: list dict probe siap jalan (satu dict = satu sel matriks):
        {"vector_id": "rest-method-role-matrix",
         "probe_id": "rest-matrix-<method>",
         "method": str, "role": str,
         "url_template": "{lab}/wp-json/<namespace><route>",
         "expected_status": 401, "expected_marker": "rest_forbidden",
         "route": str, "namespace": str}
    Probe ini template generik: engine (probes.py) yang mengisi cookie per
    role dan menilai respons terhadap expected_status/marker.
    """
    rencana = []
    for route in routes:
        url = _route_url(route.get("namespace", ""), route.get("route", ""))
        for method in route.get("methods") or ["GET"]:
            for role in roles:
                rencana.append({
                    "vector_id": "rest-method-role-matrix",
                    "probe_id": "rest-matrix-" + method.lower(),
                    "method": method,
                    "role": role,
                    "url_template": url,
                    "expected_status": 401,
                    "expected_marker": "rest_forbidden",
                    "route": route.get("route", ""),
                    "namespace": route.get("namespace", ""),
                })
    return rencana


def build_ajax_plan(actions, roles=DEFAULT_ROLES):
    """Bangun rencana probe AJAX: tiap aksi x (nonce hilang/tidak valid) x role.

    Argumen:
        actions: list dict dari enumerate_ajax_actions().
        roles: tuple peran penyerang (default scope Patchstack standar).
            Aksi nopriv juga diuji sebagai unauthenticated; aksi auth diuji
            sebagai subscriber/customer (unauthenticated tetap dicoba sebagai
            kontrol negatif \u2014 harus 0/-1).

    Returns: list dict probe siap jalan:
        {"vector_id": "ajax-enumeration",
         "probe_id": "ajax-enum-missing-nonce" | "ajax-enum-invalid-nonce",
         "method": "POST", "role": str,
         "url_template": "{lab}/wp-admin/admin-ajax.php",
         "data": "action=<aksi>[&_wpnonce=0000000000]",
         "expected_status": 403, "expected_marker": "-1",
         "action": str, "nopriv": bool, "nonce": "missing" | "invalid"}
    """
    rencana = []
    for aksi in actions:
        for role in roles:
            # Aksi auth tidak perlu diuji sebagai unauthenticated dengan nonce
            # (sudah pasti 0), tapi tetap dicoba sekali sebagai kontrol negatif.
            for varian, data in (
                ("missing", "action=" + aksi["action"]),
                ("invalid", "action=" + aksi["action"] + "&_wpnonce=0000000000"),
            ):
                rencana.append({
                    "vector_id": "ajax-enumeration",
                    "probe_id": "ajax-enum-" + varian + "-nonce",
                    "method": "POST",
                    "role": role,
                    "url_template": "{lab}/wp-admin/admin-ajax.php",
                    "data": data,
                    "expected_status": 403,
                    "expected_marker": "-1",
                    "action": aksi["action"],
                    "nopriv": aksi.get("nopriv", False),
                    "nonce": varian,
                })
    return rencana


def build_mass_assignment_plan(endpoints):
    """Bangun rencana probe mass assignment: tiap endpoint + param ekstra.

    Argumen:
        endpoints: list dict, tiap dict minimal punya "url_template" dan
            "method" (mis. dari enumerate_rest_routes() yang diubah jadi
            {"url_template": "{lab}/wp-json/...", "method": "POST",
            "role": "subscriber"}). Bila "role" tidak ada, dipakai
            "subscriber".

    Returns: list dict probe siap jalan:
        {"vector_id": "mass-assignment-extra-params",
         "probe_id": "mass-assignment-role" / "mass-assignment-extra-fields",
         "method": str, "role": str, "url_template": str,
         "data": str (JSON berisi param ekstra),
         "extra_params": {nama: nilai}, "expected_status": 401,
         "expected_marker": "rest_forbidden"}
    Dua varian per endpoint: (1) hanya role=administrator (tajam, mudah
    dinilai); (2) semua param ekstra sekaligus (luas, bila lolos diurai
    satu per satu secara manual).
    """
    import json as _json

    rencana = []
    for ep in endpoints:
        url = ep.get("url_template") or ep.get("url") or ""
        method = ep.get("method", "POST")
        role = ep.get("role", "subscriber")
        for probe_id, params in (
            ("mass-assignment-role", {"role": MASS_ASSIGNMENT_PARAMS["role"]}),
            ("mass-assignment-extra-fields", dict(MASS_ASSIGNMENT_PARAMS)),
        ):
            rencana.append({
                "vector_id": "mass-assignment-extra-params",
                "probe_id": probe_id,
                "method": method,
                "role": role,
                "url_template": url,
                "data": _json.dumps(params),
                "extra_params": params,
                "expected_status": 401,
                "expected_marker": "rest_forbidden",
            })
    return rencana


if __name__ == "__main__":
    # Uji cepat manual: python3 -m wpaudit.enum <root-plugin>
    import sys

    root = sys.argv[1] if len(sys.argv) > 1 else "."
    aksi = enumerate_ajax_actions(root)
    route = enumerate_rest_routes(root)
    print("aksi AJAX:", len(aksi))
    for a in aksi:
        print(" ", a)
    print("route REST:", len(route))
    for r in route:
        print(" ", r)
    print("rencana matriks:", len(build_rest_matrix_plan(route)))
    print("rencana AJAX:", len(build_ajax_plan(aksi)))
