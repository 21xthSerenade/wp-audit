"""lab.py — interaksi dengan lab WordPress lokal (LAB-ONLY).

Semua fungsi di sini HANYA bicara dengan localhost. lab_url yang host-nya
bukan localhost ditolak dengan ValueError — jangan pernah arahkan ke situs
live. Akun dan password di sini semuanya dummy lab.

Pola yang dipakai mengikuti audit manual sebelumnya:
- login via POST wp-login.php; 302 dari wp-login.php = login SUKSES (bukan gagal)
- cookie disimpan di file jar (cookies-<user>.txt), dicek isinya mengandung
  `wordpress_logged_in`
- REST nonce diambil dari `wpApiSettings` di /wp-admin/index.php
- fixture memakai marker unik WP-AUDIT-CANARY-* supaya gampang dilacak
"""

import http.cookiejar
import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request

# LOCAL_HOSTS diambil dari config.py bila sudah ada (pemilik fetch/cli);
# fallback lokal supaya modul ini tetap bisa diimpor/dites mandiri.
try:
    from .config import LOCAL_HOSTS
except Exception:  # pragma: no cover - config belum ditulis subagent lain
    LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

# Marker fixture — dipakai juga oleh probes sebagai canary.
CANARY_PUBLIC = "WP-AUDIT-CANARY-PUBLIC"
CANARY_PRIVATE = "WP-AUDIT-CANARY-PRIVATE"
CANARY_DRAFT = "WP-AUDIT-CANARY-DRAFT"

# Langkah manual terakhir bila install_plugin gagal (dibaca pemanggil).
LAST_MANUAL_STEPS = ""


def _require_local(lab_url):
    """Tolak lab_url yang host-nya bukan localhost. Kembalikan (host, base).

    Safety lock (spec update #5): guard ini default menolak host
    non-localhost. Satu-satunya jalan membuka adalah flag env
    ``WP_AUDIT_ALLOW_REMOTE_LAB=1`` — yang HANYA dipasang oleh CLI
    setelah pengguna memberi ``--allow-remote-lab`` DAN mengonfirmasi
    prompt interaktif. Jangan pernah pasang env itu secara manual untuk
    target yang bukan lab milik sendiri.
    """
    parsed = urllib.parse.urlparse(lab_url)
    host = (parsed.hostname or "").lower()
    if (host not in LOCAL_HOSTS
            and os.environ.get("WP_AUDIT_ALLOW_REMOTE_LAB") != "1"):
        raise ValueError(
            "lab_url harus localhost (127.0.0.1/localhost/::1), "
            "bukan %r — wp-audit hanya boleh menyerang lab lokal" % host
        )
    if parsed.scheme not in ("http", "https"):
        raise ValueError("lab_url harus http(s), bukan %r" % parsed.scheme)
    return host, lab_url.rstrip("/")


def _opener_with_jar(jar_path=None):
    """Opener urllib dengan cookie jar (Mozilla format, cocok untuk curl)."""
    jar = http.cookiejar.MozillaCookieJar()
    if jar_path and os.path.exists(jar_path):
        try:
            jar.load(jar_path, ignore_discard=True, ignore_expires=True)
        except Exception:
            pass  # jar rusak/kosong -> mulai dari jar kosong
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar))
    opener.addheaders = [("User-Agent", "wp-audit/0.1 (lab-only)")]
    return opener, jar


def _http(opener, url, data=None, headers=None, timeout=20):
    """GET/POST sederhana. Kembalikan (status, body_teks). 0 bila gagal total.

    Redirect TIDAK diikuti otomatis di sini (kita butuh melihat 302 login),
    jadi pasang handler yang tidak mengikuti redirect.
    """
    req = urllib.request.Request(url, data=data)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", "replace")
        except Exception:
            body = ""
        return exc.code, body
    except Exception:
        return 0, ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Handler yang menolak mengikuti redirect — 302 tetap terlihat."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener_no_redirect(jar_path=None):
    jar = http.cookiejar.MozillaCookieJar()
    if jar_path and os.path.exists(jar_path):
        try:
            jar.load(jar_path, ignore_discard=True, ignore_expires=True)
        except Exception:
            pass
    opener = urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPCookieProcessor(jar))
    opener.addheaders = [("User-Agent", "wp-audit/0.1 (lab-only)")]
    return opener, jar


def _pgrep(pattern):
    """True bila ada proses yang cmdline-nya cocok pola (mesin yang sama).

    Bila pgrep tidak tersedia/gagal -> None (unknown, bukan False).
    """
    if shutil.which("pgrep") is None:
        return None
    try:
        proc = subprocess.run(["pgrep", "-f", pattern],
                              capture_output=True, timeout=10)
        return proc.returncode == 0
    except Exception:
        return None


def lab_status(lab_url):
    """Cek lab. Kembalikan {"http", "wordpress", "mariadb", "php"}.

    - http: status HTTP GET ke lab_url (0 bila tidak terjangkau)
    - wordpress: True bila GET {lab_url}/wp-json/ mengembalikan 200
    - mariadb/php: hasil pgrep di mesin yang sama; None bila tidak bisa
      dicek (mis. pgrep tidak ada / lab jalan di mesin lain) -> "unknown".
    JANGAN crash bila lab mati.
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    opener, _jar = _opener_with_jar()
    try:
        status, _body = _http(opener, base + "/", timeout=5)
    except Exception:
        status = 0
    wordpress = False
    try:
        rest_status, _body = _http(opener, base + "/wp-json/", timeout=5)
        wordpress = rest_status == 200
    except Exception:
        wordpress = False
    return {
        "http": status,
        "wordpress": wordpress,
        "mariadb": _pgrep("mysqld_safe"),
        "php": _pgrep(r"php -S"),
    }


def wp_login(lab_url, username, password, cookie_dir):
    """Login ke wp-login.php, simpan cookie ke jar, kembalikan path jar.

    POST log/pwd + testcookie. 302 dari wp-login.php = login SUKSES.
    Verifikasi: isi jar mengandung `wordpress_logged_in`, bila tidak ada
    -> raise ValueError (password salah / lab mati).
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    os.makedirs(cookie_dir, exist_ok=True)
    jar_path = os.path.join(cookie_dir, "cookies-%s.txt" % username)
    opener, jar = _opener_no_redirect(jar_path)
    payload = urllib.parse.urlencode({
        "log": username,
        "pwd": password,
        "wp-submit": "Log In",
        "redirect_to": base + "/wp-admin/",
        "testcookie": "1",
    }).encode("utf-8")
    status, _body = _http(
        opener, base + "/wp-login.php", data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=20)
    # Simpan jar apa pun hasilnya — berguna untuk debugging.
    try:
        jar.save(jar_path, ignore_discard=True, ignore_expires=True)
    except Exception:
        pass
    # 302 = redirect ke /wp-admin/ = login sukses; 200 = form login lagi = gagal.
    logged_in = False
    if os.path.exists(jar_path):
        with open(jar_path, "r", errors="replace") as handle:
            logged_in = "wordpress_logged_in" in handle.read()
    if status not in (302, 303) or not logged_in:
        raise ValueError(
            "login gagal untuk user %r (HTTP %s, cookie wordpress_logged_in "
            "%s ditemukan) — cek username/password dan lab" % (
                username, status, "sudah" if logged_in else "tidak"))
    return jar_path


def _rest_nonce(lab_url, jar_path):
    """Ambil REST nonce (X-WP-Nonce) dari wpApiSettings di /wp-admin/index.php."""
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    opener, _jar = _opener_with_jar(jar_path)
    _status, body = _http(opener, base + "/wp-admin/index.php", timeout=20)
    match = re.search(
        r"wpApiSettings\s*=\s*\{[^}]*?\"nonce\"\s*:\s*\"([^\"]+)\"", body)
    if not match:
        match = re.search(r'"nonce"\s*:\s*"([A-Za-z0-9]+)"', body)
    if not match:
        raise ValueError(
            "tidak bisa mengambil REST nonce dari /wp-admin/index.php — "
            "apakah cookie admin valid dan user punya akses wp-admin?")
    return match.group(1)


def _rest(lab_url, jar_path, method, path, payload=None):
    """Satu panggilan REST WP dengan cookie + nonce. Kembalikan (status, json/dict)."""
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    nonce = _rest_nonce(lab_url, jar_path)
    opener, _jar = _opener_with_jar(jar_path)
    headers = {"X-WP-Nonce": nonce, "Content-Type": "application/json"}
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(base + path, data=data, method=method)
    for key, value in headers.items():
        req.add_header(key, value)
    try:
        with opener.open(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", "replace")
            return exc.code, json.loads(raw) if raw else {}
        except Exception:
            return exc.code, {}
    except Exception:
        return 0, {}


def _cookie_jar_path(admin_cookies):
    """Terima cookie admin sebagai path jar (str) atau dict {role: path}."""
    if isinstance(admin_cookies, str):
        return admin_cookies
    if isinstance(admin_cookies, dict):
        for key in ("admin", "administrator"):
            if key in admin_cookies:
                return admin_cookies[key]
        if admin_cookies:
            return next(iter(admin_cookies.values()))
    raise ValueError("admin_cookies harus path file jar atau dict role->jar")


def ensure_user(lab_url, admin_cookies, username, role, password):
    """Buat user dummy bila belum ada, reuse bila sudah ada.

    Kembalikan {"username", "id", "created": bool}.
    """
    _require_local(lab_url)
    jar_path = _cookie_jar_path(admin_cookies)
    query = urllib.parse.urlencode({"search": username, "context": "edit"})
    status, users = _rest(lab_url, jar_path, "GET",
                          "/wp-json/wp/v2/users?" + query)
    if status == 200 and isinstance(users, list):
        for user in users:
            if user.get("slug") == username or user.get("name") == username:
                return {"username": username, "id": user["id"],
                        "created": False}
    status, created = _rest(lab_url, jar_path, "POST", "/wp-json/wp/v2/users", {
        "username": username,
        "email": "%s@lab.local" % username,
        "password": password,
        "roles": [role],
    })
    if status in (200, 201) and isinstance(created, dict) and "id" in created:
        return {"username": username, "id": created["id"], "created": True}
    raise ValueError(
        "gagal membuat user %r (role %s): HTTP %s %s" % (
            username, role, status, created))


def _find_post_by_marker(lab_url, jar_path, marker, post_type="posts"):
    """Cari fixture lewat REST search. Kembalikan id atau None."""
    query = urllib.parse.urlencode({"search": marker, "per_page": 10})
    status, items = _rest(lab_url, jar_path, "GET",
                          "/wp-json/wp/v2/%s?%s" % (post_type, query))
    if status == 200 and isinstance(items, list):
        for item in items:
            content = ""
            if isinstance(item.get("content"), dict):
                content = item["content"].get("rendered", "")
            title = ""
            if isinstance(item.get("title"), dict):
                title = item["title"].get("rendered", "")
            if marker in content or marker in title:
                return item["id"]
    return None


def ensure_fixtures(lab_url, admin_cookies):
    """Buat (atau reuse) fixture canary. Kembalikan id tiap fixture.

    {"public_post": id, "private_post": id, "draft_post": id, "page": id,
     "created": {"public_post": bool, ...}}
    """
    _require_local(lab_url)
    jar_path = _cookie_jar_path(admin_cookies)
    specs = [
        ("public_post", "posts", CANARY_PUBLIC, "publish"),
        ("private_post", "posts", CANARY_PRIVATE, "private"),
        ("draft_post", "posts", CANARY_DRAFT, "draft"),
        ("page", "pages", "WP-AUDIT-CANARY-PAGE", "publish"),
    ]
    result = {}
    created = {}
    for key, post_type, marker, status_wanted in specs:
        found = _find_post_by_marker(lab_url, jar_path, marker, post_type)
        if found is not None:
            result[key] = found
            created[key] = False
            continue
        status, item = _rest(lab_url, jar_path, "POST",
                             "/wp-json/wp/v2/%s" % post_type, {
                                 "title": "wp-audit fixture %s" % marker,
                                 "content": "<p>%s — konten dummy lab, "
                                            "bukan data asli.</p>" % marker,
                                 "status": status_wanted,
                             })
        if status in (200, 201) and isinstance(item, dict) and "id" in item:
            result[key] = item["id"]
            created[key] = True
        else:
            raise ValueError(
                "gagal membuat fixture %s (%s): HTTP %s %s" % (
                    key, marker, status, item))
    result["created"] = created
    return result


def _admin_nonce_from_page(lab_url, jar_path, page_path, action):
    """Ambil _wpnonce untuk satu action dari halaman wp-admin.

    Mencari tautan `...action=<action>...&_wpnonce=<hex>` di HTML halaman.
    """
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    opener, _jar = _opener_with_jar(jar_path)
    _status, body = _http(opener, base + page_path, timeout=20)
    pattern = re.compile(
        r"action=" + re.escape(action) + r"[^\"' ]*?_wpnonce=([a-f0-9]{10,})")
    match = pattern.search(body)
    if match:
        return match.group(1)
    # fallback: nonce field umum di form halaman itu
    match = re.search(r'name="_wpnonce"\s+value="([a-f0-9]{10,})"', body)
    if match:
        return match.group(1)
    return None


def _multipart_body(fields, file_field, filename, file_bytes):
    """Bangun body multipart/form-data manual (stdlib saja)."""
    boundary = "----wp-audit-boundary-7d3f9a1c"
    chunks = []
    for name, value in fields.items():
        chunks.append(("--%s\r\nContent-Disposition: form-data; "
                       "name=\"%s\"\r\n\r\n%s\r\n" % (boundary, name, value)
                       ).encode("utf-8"))
    chunks.append((
        "--%s\r\nContent-Disposition: form-data; name=\"%s\"; "
        "filename=\"%s\"\r\nContent-Type: application/zip\r\n\r\n"
        % (boundary, file_field, filename)).encode("utf-8"))
    chunks.append(file_bytes)
    chunks.append(("\r\n--%s--\r\n" % boundary).encode("utf-8"))
    return b"".join(chunks), "multipart/form-data; boundary=" + boundary


def install_plugin(lab_url, admin_cookies, zip_path):
    """Upload + aktivasi plugin dari zip lokal. Kembalikan True/False.

    Bila langkah otomatis gagal: kembalikan False dan CETAK langkah manual
    yang harus dijalankan Arief di wp-admin (jangan crash, jangan pura-pura
    berhasil). Langkah manual yang sama disimpan di LAST_MANUAL_STEPS.
    """
    global LAST_MANUAL_STEPS
    _require_local(lab_url)
    base = lab_url.rstrip("/")
    jar_path = _cookie_jar_path(admin_cookies)
    zip_name = os.path.basename(zip_path)
    slug = zip_name[:-4] if zip_name.endswith(".zip") else zip_name
    manual = (
        "Langkah manual install plugin %s di lab %s:\n"
        "  1. Buka %s/wp-admin/plugin-install.php?tab=upload\n"
        "  2. Upload file %s\n"
        "  3. Klik Install Now, lalu Activate Plugin\n"
        "  4. Pastikan plugin muncul di %s/wp-admin/plugins.php" % (
            slug, base, base, zip_path, base))
    LAST_MANUAL_STEPS = manual
    try:
        with open(zip_path, "rb") as handle:
            zip_bytes = handle.read()
    except OSError as exc:
        print("install_plugin gagal: tidak bisa membaca %s (%s)" % (zip_path, exc))
        print(manual)
        return False
    try:
        # 1. nonce upload dari halaman update.php?action=upload-plugin
        nonce = _admin_nonce_from_page(
            lab_url, jar_path, "/wp-admin/update.php?action=upload-plugin",
            "upload-plugin")
        if not nonce:
            print("install_plugin gagal: nonce upload tidak ditemukan.")
            print(manual)
            return False
        # 2. POST multipart ke update.php
        opener, _jar = _opener_with_jar(jar_path)
        body, content_type = _multipart_body(
            {"_wpnonce": nonce, "_wp_http_referer": "/wp-admin/update.php?action=upload-plugin"},
            "pluginzip", zip_name, zip_bytes)
        status, resp_body = _http(
            opener,
            base + "/wp-admin/update.php?action=upload-plugin&_wpnonce=" + nonce,
            data=body, headers={"Content-Type": content_type}, timeout=60)
        if status != 200 or "successfully installed" not in resp_body.lower():
            print("install_plugin gagal di langkah upload (HTTP %s)." % status)
            print(manual)
            return False
        # 3. cari slug plugin yang terpasang + nonce aktivasi di halaman plugins
        _status, plugins_body = _http(
            opener, base + "/wp-admin/plugins.php", timeout=20)
        # tebak file utama: <slug>/<slug>.php dulu, bila ada di halaman
        main_file = None
        for candidate in ("%s/%s.php" % (slug, slug), "%s/plugin.php" % slug):
            if candidate in plugins_body:
                main_file = candidate
                break
        if main_file is None:
            # fallback: cari pola plugin=<slug>/... di tautan aktivasi
            match = re.search(
                r"plugin=(" + re.escape(slug) + r"/[^\"'&]+)[^\"']*?"
                r"_wpnonce=([a-f0-9]{10,})", plugins_body)
            if not match:
                print("install_plugin: upload OK tapi file utama %s tidak "
                      "ditemukan di plugins.php — aktivasi manual." % slug)
                print(manual)
                return False
            main_file = urllib.parse.unquote(match.group(1))
            activate_nonce = match.group(2)
        else:
            activate_nonce = _admin_nonce_from_page(
                lab_url, jar_path, "/wp-admin/plugins.php", "activate")
        if not activate_nonce:
            print("install_plugin: upload OK tapi nonce aktivasi tidak "
                  "ditemukan — aktivasi manual.")
            print(manual)
            return False
        # 4. aktivasi
        activate_url = (base + "/wp-admin/plugins.php?action=activate&plugin="
                        + urllib.parse.quote(main_file, safe="/")
                        + "&_wpnonce=" + activate_nonce)
        status, _body = _http(opener, activate_url, timeout=20)
        if status in (200, 302):
            return True
        print("install_plugin gagal di langkah aktivasi (HTTP %s)." % status)
        print(manual)
        return False
    except Exception as exc:  # jangan crash pemanggil
        print("install_plugin gagal: %s" % exc)
        print(manual)
        return False


if __name__ == "__main__":
    import sys
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
    print(json.dumps(lab_status(url), indent=2))
