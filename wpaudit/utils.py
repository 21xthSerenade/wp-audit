"""wp-audit — utilitas kecil bersama (stdlib saja).

Dipakai semua modul: HTTP GET sederhana, pemanggilan curl sekali jalan,
hash file, dan pencatatan langkah ke progress.log.
"""

import hashlib
import subprocess
import urllib.error
import urllib.request
from datetime import datetime

from . import config


def http_get(url, timeout=20, headers=None):
    """GET satu URL, kembalikan (status:int, body:str).

    - Menghormati proxy dari environment (http_proxy/https_proxy) lewat
      urllib default — penting di VM yang internetnya lewat egress proxy.
    - Bila gagal (timeout, DNS, koneksi ditolak, HTTP error), kembalikan
      status 0 dan body berisi pesan error — pemanggil yang memutuskan
      apakah itu fatal atau cukup dicatat. JANGAN raise di sini.
    """
    hdrs = {"User-Agent": config.USER_AGENT}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, body
    except urllib.error.HTTPError as exc:
        # HTTP error (404/403/429/...) tetap membawa body yang berguna.
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return exc.code, body
    except Exception as exc:  # timeout, URLError, dll.
        return 0, "http_get gagal untuk %s: %s" % (url, exc)


def run_curl(args, timeout=30):
    """Jalankan SATU perintah curl, kembalikan (returncode, stdout, stderr).

    - `args` adalah list argumen (tanpa "curl" di depan) — TANPA shell=True,
      jadi tidak ada injeksi shell lewat payload.
    - Dipakai probes.py: satu curl per panggilan, satu payload per probe.
      Jangan pernah membungkus banyak payload dalam satu file script.
    """
    cmd = ["curl", "-sS", "--max-time", str(timeout)] + list(args)
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout + 5
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "curl timeout setelah %d detik" % timeout
    except FileNotFoundError:
        return 127, "", "curl tidak ditemukan di PATH"
    except Exception as exc:
        return 1, "", "run_curl gagal: %s" % exc


def download_binary(url, path, retries=5, timeout=60):
    """Unduh file biner (zip) dengan retry + resume via HTTP Range.

    Pelajaran dari pengujian: unduhan zip besar via urllib sekali jalan
    tidak stabil lewat egress proxy VM (IncompleteRead di tengah jalan).
    Fungsi ini: coba sampai `retries` kali; bila unduhan terpotong,
    lanjutkan dari byte terakhir dengan header `Range: bytes=<n>-`
    (bila server mendukung; bila tidak, mulai dari awal lagi).
    Kembalikan path file yang sudah lengkap. Raise OSError/URLError
    bila semua percobaan gagal.
    """
    import http.client
    import os
    import urllib.error
    import urllib.request
    import zipfile

    # Bila file sudah ada dan merupakan zip yang valid, pakai ulang
    # (audit dir sudah terikat ke satu versi, jadi zip di sini milik
    # versi itu). File unduhan yang terpotong gagal tes ini.
    if os.path.exists(path) and zipfile.is_zipfile(path):
        return path
    downloaded = 0
    if os.path.exists(path):
        downloaded = os.path.getsize(path)
    attempt = 0
    while attempt < retries:
        attempt += 1
        headers = {"User-Agent": config.USER_AGENT}
        mode = "ab" if downloaded > 0 else "wb"
        if downloaded > 0:
            headers["Range"] = "bytes=%d-" % downloaded
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                # Server yang tidak mendukung Range menjawab 200 + isi penuh
                # — dalam hal itu mulai dari awal, bukan append.
                if resp.status == 200 and downloaded > 0:
                    downloaded = 0
                    mode = "wb"
                # Verifikasi panjang: Content-Length adalah janji server.
                # Bila koneksi putus diam-diam (proxy menutup tanpa error),
                # read() bisa mengembalikan b"" lebih awal dan file
                # terpotong lolos tanpa exception — karena itu bandingkan
                # jumlah byte yang diterima dengan yang dijanjikan.
                start_offset = downloaded
                length = resp.getheader("Content-Length")
                try:
                    expected_total = (start_offset + int(length)
                                      if length is not None else None)
                except ValueError:
                    expected_total = None
                with open(path, mode) as fh:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        fh.write(chunk)
                        downloaded += len(chunk)
                if (expected_total is not None
                        and downloaded != expected_total):
                    raise OSError(
                        "download terpotong: %d/%d byte diterima untuk %s"
                        % (downloaded, expected_total, url))
                # Validasi isi: zip yang terpotong lolos dari tes panjang
                # bila server tidak mengirim Content-Length (chunked) —
                # is_zipfile memeriksa end-of-central-directory, jadi
                # file terpotong gagal di sini dan dicoba lagi.
                if not zipfile.is_zipfile(path):
                    raise OSError(
                        "download bukan zip valid (kemungkinan terpotong): "
                        "%s" % url)
            return path
        except urllib.error.HTTPError as exc:
            # 416 = Range di luar ukuran file -> file sebenarnya sudah lengkap.
            if exc.code == 416 and os.path.exists(path):
                if zipfile.is_zipfile(path):
                    return path
                # File rusak tapi server bilang sudah lengkap: hapus dan
                # unduh ulang dari awal (resume tidak bisa memperbaiki
                # file yang rusak di tengah).
                try:
                    os.remove(path)
                except OSError:
                    pass
                downloaded = 0
                if attempt >= retries:
                    raise OSError(
                        "download_binary gagal: file rusak dan server "
                        "mengembalikan 416 untuk %s" % url)
                continue
            raise OSError(
                "download_binary gagal: HTTP %s untuk %s"
                % (exc.code, url))
        except (urllib.error.URLError, ConnectionError, OSError,
                http.client.IncompleteRead,
                http.client.HTTPException) as exc:
            # IncompleteRead BUKAN subclass URLError (verifikasi:
            # issubclass(IncompleteRead, URLError) == False) — karena itu
            # ditangkap eksplisit di sini. Simpan progres dan coba lagi
            # (resume) pada percobaan berikutnya.
            try:
                downloaded = os.path.getsize(path)
            except OSError:
                downloaded = 0
            if attempt >= retries:
                raise OSError(
                    "download_binary gagal setelah %d percobaan (%s): %s"
                    % (retries, url, exc))
    return path


def sha256_file(path):
    """Hitung SHA-256 sebuah file (baca per chunk, hemat memori)."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Warna output (spec #8) + disk-space guard (spec #8)
# ---------------------------------------------------------------------------

_COLORS = {
    "red": "31", "green": "32", "yellow": "33", "blue": "34",
    "cyan": "36", "bold": "1", "dim": "2",
}


def colors_enabled():
    """True bila warna ANSI boleh dipakai: stdout tty + NO_COLOR tidak diset
    + TERM bukan 'dumb'. Di Termux, warna membuat output jauh lebih mudah
    dibaca; saat output di-pipe ke file, warna dimatikan otomatis."""
    import os
    import sys
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    try:
        return sys.stdout.isatty()
    except Exception:
        return False


def color_text(text, *styles):
    """Bungkus teks dengan kode ANSI (tanpa efek bila warna mati)."""
    if not styles or not colors_enabled():
        return text
    codes = ";".join(_COLORS.get(s, "") for s in styles if s in _COLORS)
    if not codes:
        return text
    return "\x1b[%sm%s\x1b[0m" % (codes, text)


def check_disk_space(path, min_free_mb=200, hard_min_mb=50):
    """Disk-space guard sebelum unduh/ekstrak (spec #8).

    Mengembalikan (ok, free_mb, message_key_or_None):
    - free >= min_free_mb -> (True, free, None)
    - hard_min_mb <= free < min_free_mb -> (True, free, "disk_low_warn")
    - free < hard_min_mb -> (False, free, "disk_low_stop")
    Path yang tidak ada / tidak bisa dicek -> (True, -1, None) supaya
    audit tidak mati hanya karena guard-nya sendiri gagal.
    """
    import shutil
    try:
        usage = shutil.disk_usage(path)
        free_mb = usage.free // (1024 * 1024)
    except Exception:
        return True, -1, None
    if free_mb < hard_min_mb:
        return False, free_mb, "disk_low_stop"
    if free_mb < min_free_mb:
        return True, free_mb, "disk_low_warn"
    return True, free_mb, None


def log_step(log_path, text, quiet=False):
    """Tulis "[HH:MM:SS] text" ke progress.log (append) + print ke stdout.

    Dipakai cli.py di tiap pergantian tahap, supaya Arief bisa mengikuti
    jalannya audit secara live dari log maupun terminal.
    Bila quiet=True (flag --quiet), tulis ke file saja tanpa print —
    untuk scripting. Isi log tetap verbose (simple English).
    """
    line = "[%s] %s" % (datetime.now().strftime("%H:%M:%S"), text)
    if not quiet:
        print(line, flush=True)
    try:
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError as exc:
        # Log gagal ditulis bukan alasan menggagalkan audit — cukup tampilkan.
        if not quiet:
            print("[log] tidak bisa menulis %s: %s" % (log_path, exc),
                  flush=True)
