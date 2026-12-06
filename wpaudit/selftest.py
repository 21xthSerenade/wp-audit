"""selftest.py — `wp-audit selftest`: cek kesehatan instalasi tool.

- `run_selftest(send_test=False, lab_url=None)` -> {"checks": [...],
  "passed": bool}
- `cmd_selftest(args)` -> cetak hasil, return 0/1.

Status tiap check: "pass" | "fail" | "skip" | "warn".
- "warn" (mis. tool eksternal tidak lengkap) TIDAK menggagalkan selftest.
- "skip" (mis. Telegram belum dikonfigurasi) juga tidak menggagalkan.
- "fail" menggagalkan (passed = False).

Check yang dijalankan:
  interpreter, modul inti bisa diimpor, data files ada + JSON valid,
  external tools, lab reachable, telegram config (+ kirim tes bila diminta).
"""

import importlib
import json
import os
import sys

# Modul inti yang wajib bisa diimpor agar audit jalan.
CORE_MODULES = (
    "wpaudit.cli",
    "wpaudit.fetch",
    "wpaudit.static",
    "wpaudit.probes",
    "wpaudit.verdict",
    "wpaudit.report",
    "wpaudit.lab",
    "wpaudit.checkpoint",
    "wpaudit.telegram",
    "wpaudit.notify",
)

# File data yang wajib ada dan berisi JSON valid.
DATA_FILES = (
    "data/attack_matrix.json",
    "data/probe_library.json",
    "data/patterns.json",
    "data/strict_gate.json",
    "data/skills/skills_index.json",
)

# Tool eksternal yang wajib ada supaya status external tools = pass.
REQUIRED_TOOLS = ("curl", "python3")

# Pesan tes Telegram (sama seperti TEST_MESSAGE di telegram.py).
TEST_MESSAGE = "wp-audit selftest: notifikasi Telegram jalan \u2705"


def _repo_root():
    """Root repo: satu level di atas direktori paket wpaudit/."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _check(name, status, detail, fix=""):
    """Satu entri check: {"name", "status", "detail", "fix"}."""
    return {"name": name, "status": status, "detail": detail, "fix": fix}


def _check_interpreter():
    """Python >= 3.8."""
    version = "%d.%d.%d" % sys.version_info[:3]
    if sys.version_info >= (3, 8):
        return _check("interpreter", "pass", "Python %s" % version)
    return _check("interpreter", "fail",
                  "Python %s terlalu lama (butuh >= 3.8)" % version,
                  "upgrade Python ke 3.8+")


def _check_core_modules():
    """Impor tiap modul inti satu per satu; kegagalan dicatat per modul."""
    checks = []
    for module_name in CORE_MODULES:
        try:
            importlib.import_module(module_name)
            checks.append(_check("import %s" % module_name, "pass",
                                 "modul bisa diimpor"))
        except Exception as exc:
            checks.append(_check(
                "import %s" % module_name, "fail",
                "gagal diimpor: %s: %s" % (type(exc).__name__, exc),
                "periksa file wpaudit/%s.py dan dependensinya"
                % module_name.rsplit(".", 1)[-1]))
    return checks


def _check_data_files():
    """Tiap file data ada + JSON valid."""
    root = _repo_root()
    checks = []
    for rel in DATA_FILES:
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            checks.append(_check("data %s" % rel, "fail",
                                 "file tidak ada: %s" % path,
                                 "pulihkan file data dari repo (git "
                                 "checkout / unduh ulang)"))
            continue
        try:
            with open(path, "r", encoding="utf-8") as handle:
                json.load(handle)
            checks.append(_check("data %s" % rel, "pass",
                                 "ada dan JSON valid"))
        except ValueError as exc:
            checks.append(_check("data %s" % rel, "fail",
                                 "JSON tidak valid: %s" % exc,
                                 "perbaiki %s (cek koma/kurung terakhir)"
                                 % rel))
        except OSError as exc:
            checks.append(_check("data %s" % rel, "fail",
                                 "tidak bisa dibaca: %s" % exc,
                                 "periksa permission %s" % rel))
    return checks


def _check_external_tools():
    """Deteksi tool eksternal via wpaudit.tools.detect_tools().

    pass bila curl+python3 ada; warn bila tool lain dari inventaris
    tidak ada (bukan fail — tool eksternal hanya dipakai tahap 3).
    """
    try:
        from . import tools as tools_mod
        detected = tools_mod.detect_tools()
    except Exception as exc:
        return _check("external tools", "warn",
                      "modul wpaudit.tools tidak bisa dipakai: %s" % exc,
                      "periksa wpaudit/tools.py dan data/tools.json")
    missing_required = [t for t in REQUIRED_TOOLS
                        if not detected.get(t, {}).get("present")]
    if missing_required:
        return _check("external tools", "fail",
                      "tool wajib hilang: %s" % ", ".join(missing_required),
                      "instal tool yang hilang: apt install %s"
                      % " ".join(missing_required))
    present = [n for n, info in detected.items() if info.get("present")]
    missing = [n for n, info in detected.items() if not info.get("present")]
    if missing:
        return _check("external tools", "warn",
                      "%d/%d tool ada (%s); tidak ada: %s"
                      % (len(present), len(detected), ", ".join(present),
                         ", ".join(missing)),
                      "instal tool yang hilang bila butuh tahap 3: "
                      "scripts/install-tools.sh")
    return _check("external tools", "pass",
                  "semua %d tool inventaris ada" % len(detected))


def _check_lab(lab_url):
    """Lab reachable? lab_status: wordpress True -> pass."""
    try:
        from .lab import lab_status
        status = lab_status(lab_url)
    except ValueError as exc:
        return _check("lab reachable", "fail",
                      "lab_url ditolak: %s" % exc,
                      "pakai URL localhost (http://127.0.0.1:8080)")
    except Exception as exc:
        return _check("lab reachable", "fail",
                      "gagal mengecek lab %s: %s" % (lab_url, exc),
                      "nyalakan lab: wp-audit lab up")
    if status.get("wordpress"):
        return _check("lab reachable", "pass",
                      "%s: wp-json OK (HTTP %s)"
                      % (lab_url, status.get("http")))
    return _check("lab reachable", "fail",
                  "%s tidak jalan / wp-json tidak OK (HTTP %s)"
                  % (lab_url, status.get("http") or 0),
                  "nyalakan lab: wp-audit lab up")


def _check_telegram(send_test):
    """Konfigurasi Telegram + (bila diminta) kirim pesan tes.

    Tidak terkonfigurasi -> "skip" (bukan fail). Pesan tes HANYA dikirim
    bila terkonfigurasi DAN send_test True.
    """
    try:
        from . import telegram as telegram_mod
    except Exception as exc:
        return _check("telegram config", "skip",
                      "modul telegram tidak bisa diimpor: %s" % exc,
                      "periksa wpaudit/telegram.py")
    try:
        token, chat_id = telegram_mod.load_config()
    except Exception as exc:
        return _check("telegram config", "skip",
                      "gagal membaca config Telegram: %s" % exc,
                      "periksa ~/.config/wp-audit/telegram.conf")
    if not token or not chat_id:
        return _check(
            "telegram config", "skip",
            "Telegram belum dikonfigurasi (token/chat id tidak ada)",
            "setup: buat bot via @BotFather, isi "
            "~/.config/wp-audit/telegram.conf (BOT_TOKEN=... dan "
            "CHAT_ID=...) mode 0600, atau set env WP_AUDIT_TG_TOKEN / "
            "WP_AUDIT_TG_CHAT_ID")
    if not send_test:
        return _check("telegram config", "pass",
                      "token + chat id terkonfigurasi "
                      "(pakai --send-test untuk kirim pesan tes)")
    try:
        sent = telegram_mod.send_message(TEST_MESSAGE)
    except Exception as exc:
        return _check("telegram test", "fail",
                      "pengiriman pesan tes melempar: %s" % exc,
                      "periksa token/chat id dan koneksi ke api.telegram.org")
    if sent:
        return _check("telegram test", "pass",
                      "pesan tes terkirim ke Telegram")
    return _check("telegram test", "fail",
                  "pesan tes gagal terkirim (cek stderr telegram.py)",
                  "periksa token/chat id dan koneksi ke api.telegram.org")


def run_selftest(send_test=False, lab_url=None):
    """Jalankan semua selftest. Kembalikan {"checks": [...], "passed": bool}.

    `passed` False bila ada SATU pun check "fail". Status "skip" dan
    "warn" tidak menggagalkan.
    """
    lab_url = lab_url or "http://127.0.0.1:8080"
    checks = []
    steps = [
        _check_interpreter,
        _check_core_modules,   # list
        _check_data_files,     # list
        _check_external_tools,
        lambda: _check_lab(lab_url),
        lambda: _check_telegram(send_test),
    ]
    for step in steps:
        try:
            result = step()
        except Exception as exc:  # pengaman: satu step crash -> fail
            result = _check(getattr(step, "__name__", "check"), "fail",
                            "selftest step crash: %s" % exc,
                            "laporkan bug ini")
        if isinstance(result, list):
            checks.extend(result)
        else:
            checks.append(result)
    passed = not any(c["status"] == "fail" for c in checks)
    return {"checks": checks, "passed": passed}


def cmd_selftest(args):
    """Handler CLI `wp-audit selftest`.

    Cetak per check `[PASS]/[FAIL]/[SKIP]` (warn -> `[WARN]`), lalu
    ringkasan. Return 0 bila semua PASS (SKIP/WARN tidak menggagalkan),
    1 bila ada FAIL. `args` punya `send_test` bool dan `lab_url`.
    """
    result = run_selftest(send_test=getattr(args, "send_test", False),
                          lab_url=getattr(args, "lab_url", None))
    labels = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP", "warn": "WARN"}
    counts = {"pass": 0, "fail": 0, "skip": 0, "warn": 0}
    for check in result["checks"]:
        status = check["status"]
        counts[status] = counts.get(status, 0) + 1
        print("[%s] %s — %s" % (labels.get(status, status.upper()),
                                check["name"], check["detail"]))
    print("\nRingkasan: %d PASS, %d FAIL, %d SKIP, %d WARN"
          % (counts["pass"], counts["fail"], counts["skip"], counts["warn"]))
    failures = [c for c in result["checks"] if c["status"] == "fail"]
    skips = [c for c in result["checks"]
             if c["status"] in ("skip", "warn") and c.get("fix")]
    if failures:
        print("\nYang perlu diperbaiki:")
        for check in failures:
            print("  - %s: %s" % (check["name"], check["fix"]))
    if skips:
        print("\nCatatan (tidak menggagalkan):")
        for check in skips:
            print("  - [%s] %s: %s"
                  % (check["status"].upper(), check["name"], check["fix"]))
    print("Selftest %s." % ("LULUS" if result["passed"] else "GAGAL"))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    # Pemakaian manual: python3 -m wpaudit.selftest [--send-test]
    #   [--lab-url URL]
    import argparse

    parser = argparse.ArgumentParser(prog="wp-audit selftest")
    parser.add_argument("--send-test", action="store_true")
    parser.add_argument("--lab-url", default=None)
    parsed = parser.parse_args()
    raise SystemExit(cmd_selftest(parsed))
