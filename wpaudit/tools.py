# tools.py — deteksi tool eksternal wp-audit (untuk reproducibility laporan).
#
# Membaca inventaris dari data/tools.json, lalu mengecek keberadaan tiap tool
# di PATH (atau direktori, untuk seclists) plus versinya. Dipakai modul
# stage3/report supaya laporan audit mencatat tool apa saja yang tersedia
# saat audit berjalan — jadi hasil bisa direproduksi.
#
# Python 3.8+ stdlib saja, tanpa efek samping saat diimpor.

import json
import os
import shutil
import subprocess

# Lokasi data/tools.json relatif terhadap file ini: wpaudit/tools.py -> ../data/
_TOOLS_JSON = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "tools.json")

# Timeout (detik) untuk menjalankan version_cmd — jangan sampai laporan macet.
_VERSION_TIMEOUT = 5


def load_inventory(path=None):
    """Muat inventaris tool dari tools.json.

    Return list dict tool (name, purpose, version_cmd, install, wp_relevance).
    Bila file tidak ada / rusak, return list kosong (bukan exception) supaya
    pemanggil tetap bisa jalan dengan daftar fallback kosong.
    """
    path = path or _TOOLS_JSON
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        tools = data.get("tools", [])
        return tools if isinstance(tools, list) else []
    except (OSError, ValueError):
        return []


def _run_version(version_cmd):
    """Jalankan version_cmd via shell, kembalikan baris pertama output.

    Return None bila perintah gagal / timeout / output kosong.
    """
    if not version_cmd:
        return None
    try:
        hasil = subprocess.run(
            version_cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=_VERSION_TIMEOUT,
        )
    except (subprocess.TimeoutExpired, OSError, ValueError):
        return None
    out = (hasil.stdout or "").strip() or (hasil.stderr or "").strip()
    if not out:
        return None
    # Ambil baris pertama saja, potong supaya tidak membanjiri laporan.
    return out.splitlines()[0].strip()[:120]


def _is_present(tool):
    """Cek apakah tool tersedia.

    Default: shutil.which(nama). Bila tool punya 'check_cmd' (mis. seclists
    yang bukan binary), jalankan check_cmd itu via shell (returncode 0 = ada).
    """
    check_cmd = tool.get("check_cmd")
    if check_cmd:
        try:
            hasil = subprocess.run(
                check_cmd,
                shell=True,
                capture_output=True,
                timeout=_VERSION_TIMEOUT,
            )
            return hasil.returncode == 0
        except (subprocess.TimeoutExpired, OSError, ValueError):
            return False
    return shutil.which(tool["name"]) is not None


def detect_tools(tools=None):
    """Deteksi semua tool di inventaris.

    Argumen opsional `tools`: list dict seperti dari load_inventory() — bila
    tidak diberi, inventaris dimuat dari data/tools.json.

    Return dict: {nama: {"present": bool, "version": str | None}}.
    "version" hanya diisi bila tool ada dan version_cmd menghasilkan output.
    """
    if tools is None:
        tools = load_inventory()
    hasil = {}
    for tool in tools:
        nama = tool.get("name")
        if not nama:
            continue
        ada = _is_present(tool)
        versi = _run_version(tool.get("version_cmd")) if ada else None
        hasil[nama] = {"present": ada, "version": versi}
    return hasil


def tool_versions(tools=None):
    """Versi tool untuk dicatat di laporan audit (reproducibility).

    Sama seperti detect_tools(), tapi hanya mengembalikan tool yang ADA,
    dalam bentuk {nama: versi}. Tool yang tidak ada tidak dicatat.
    """
    deteksi = detect_tools(tools)
    return {
        nama: info["version"] or "versi tidak diketahui"
        for nama, info in deteksi.items()
        if info["present"]
    }


if __name__ == "__main__":
    # Pemakaian manual: python3 -m wpaudit.tools  (dari root repo)
    import pprint

    pprint.pprint(detect_tools())
