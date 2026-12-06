"""wp-audit — konfigurasi & konstanta global.

Semua nilai di sini statis dan aman disimpan di repo. Satu-satunya
pengecualian adalah password dummy lab di DUMMY_USERS: itu BUKAN rahasia,
hanya akun tes lokal yang tidak pernah dipakai ke host non-lokal.
"""

# URL lab WordPress lokal (VM / Termux). HARUS localhost — cli.py menolak
# host lain sebelum audit dinamis apa pun dijalankan.
LAB_URL = "http://127.0.0.1:8080"

# Host yang diizinkan untuk semua operasi lab/dinamis. Di luar daftar ini
# tool menolak — jangan pernah arahkan probe ke situs live.
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

# Akun dummy untuk lab lokal saja.
# PERINGATAN: password di bawah ini LAB-ONLY — akun tes di WordPress lokal
# Arief (dummy data, tidak ada data asli). Jangan pernah dipakai untuk
# login ke situs live mana pun, dan jangan pernah disalin ke konfigurasi
# lain. Format: username -> (role, password).
DUMMY_USERS = {
    "labadmin": ("administrator", "lab-admin-pass"),
    "labsub": ("subscriber", "lab-sub-pass"),
    "labcust": ("customer", "lab-cust-pass"),
    "labcontrib": ("contributor", "lab-contrib-pass"),
    "labauthor": ("author", "lab-author-pass"),
    "labeditor": ("editor", "lab-editor-pass"),
}

# --- Sumber data eksternal (baca-saja, tanpa API key wajib) -----------------

# WordPress.org API v1.2 — endpoint info plugin & tema.
WPORG_PLUGIN_API = "https://api.wordpress.org/plugins/info/1.2/"
WPORG_THEME_API = "https://api.wordpress.org/themes/info/1.2/"
WPORG_PLUGIN_DOWNLOAD = "https://downloads.wordpress.org/plugin/{slug}.{version}.zip"
WPORG_THEME_DOWNLOAD = "https://downloads.wordpress.org/theme/{slug}.{version}.zip"

# Patchstack Vulnerability Database — TIDAK punya API publik.
# fetch.py hanya melakukan scrape halaman HTML; rapuh, bisa pecah bila
# mereka ubah markup. Kegagalan scrape tidak boleh menggagalkan audit.
PATCHSTACK_DB_BASE = "https://patchstack.com/database"
PATCHSTACK_PLUGIN_URL = PATCHSTACK_DB_BASE + "/wordpress/plugin/{slug}"
PATCHSTACK_THEME_URL = PATCHSTACK_DB_BASE + "/wordpress/theme/{slug}"

# NVD API v2 — tanpa key boleh dipakai tapi rate limit ketat
# (5 request / 30 detik). Dengan key (env NVD_API_KEY) limit naik.
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# WPScan API v3 — hanya dipakai bila token diberikan (argumen / env
# WPSCAN_TOKEN). Token TIDAK PERNAH wajib.
WPSCAN_API_BASE = "https://wpscan.com/api/v3"
WPSCAN_PLUGIN_URL = WPSCAN_API_BASE + "/plugins/{slug}"
WPSCAN_THEME_URL = WPSCAN_API_BASE + "/themes/{slug}"

# --- Jaringan ----------------------------------------------------------------

# Timeout default (detik) untuk HTTP GET ke sumber data publik.
HTTP_TIMEOUT = 20
# Timeout default (detik) untuk satu panggilan curl ke lab.
CURL_TIMEOUT = 30

USER_AGENT = "wp-audit/0.1.0 (21xthSerenade; lab-only WordPress security audit)"

# --- Aturan hunt Arief (strict mode) -----------------------------------------
# Batas bawah installs versi aturan hunt (lebih ketat dari Patchstack yang
# hanya mensyaratkan >= 100). Di bawah angka ini = peringatan, bukan hard
# stop — keputusan akhir tetap di tangan Arief.
MIN_ACTIVE_INSTALLS = 50000
# Plugin dianggap basi bila tidak diperbarui lebih lama dari ini.
MAX_LAST_UPDATED_DAYS = 3 * 365
# Kata kunci di changelog rilis terbaru yang menandakan rilis keamanan
# (jebakan: Patchstack bisa ketinggalan mencatat rilis terbaru).
SECURITY_CHANGELOG_KEYWORDS = ("security", "vulnerability", "cve", "fix security")
