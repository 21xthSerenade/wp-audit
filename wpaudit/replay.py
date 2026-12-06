"""replay.py — `wp-audit replay <finding-folder>`.

Menjalankan ulang perintah curl dari folder/poc.md (atau
folder/manual-test.md) SATU PER SATU, untuk membuktikan apakah sebuah
finding masih bisa direproduksi di lab saat ini.

- parse_poc_commands(folder): ambil perintah `curl ...` dari blok
  ```sh/```bash maupun dari baris bernomor dengan perintah dalam backtick
  (format _render_poc_md di report.py).
- replay_finding(folder, lab_url=None): jalankan tiap perintah via
  utils.run_curl (parse dengan shlex — TANPA shell=True), bandingkan
  status/marker dengan yang tercatat di poc.md.
- cmd_replay(args): entry CLI — cetak per langkah + REPRODUCED /
  NOT REPRODUCED, return 0 bila reproduced, 1 bila tidak.

Lab-only: lab_url non-localhost ditolak (guard yang sama seperti
probes._require_local), dan URL di tiap perintah juga harus localhost.
"""

import os
import re
import shlex
import tempfile
import urllib.parse

try:
    from .utils import run_curl
except Exception:  # pragma: no cover - utils belum ditulis subagent lain
    import subprocess

    def run_curl(args, timeout=30):
        """Jalankan curl (args tanpa "curl" di depan). (rc, stdout, stderr)."""
        cmd = ["curl", "-sS", "--max-time", str(timeout)] + list(args)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout + 5)
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired:
            return 124, "", "curl timeout"
        except Exception as exc:
            return 1, "", str(exc)

try:
    from .lab import _require_local
    from .config import LOCAL_HOSTS
except Exception:  # pragma: no cover
    LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

    def _require_local(lab_url):
        host = urllib.parse.urlparse(lab_url).hostname or ""
        if (host.lower() not in LOCAL_HOSTS
                and os.environ.get("WP_AUDIT_ALLOW_REMOTE_LAB") != "1"):
            raise ValueError("lab_url harus localhost, bukan %r" % host)


def _read_first_existing(folder, names):
    """Baca file pertama yang ada dari daftar nama. Kembalikan
    (nama_file, isi) atau (None, '')."""
    for name in names:
        path = os.path.join(folder, name)
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8",
                          errors="replace") as handle:
                    return name, handle.read()
            except OSError:
                continue
    return None, ""


def _commands_from_text(text):
    """Ekstrak perintah `curl ...` dari teks markdown.

    Sumber yang dikenali:
    - blok fence ```sh / ```bash / ```shell (satu perintah per baris,
      baris lanjutan diakhiri backslash digabung),
    - baris bernomor dengan perintah dalam backtick: 1. `curl ...`
      (format poc.md dari report.py),
    - baris polos yang diawali `curl `.
    Urutan perintah dipertahankan; duplikat TIDAK dibuang (langkah bisa
    mengulang perintah yang sama dengan data berbeda).
    """
    commands = []
    in_fence = False
    pending = None  # list baris perintah multi-baris yang sedang digabung

    def flush_pending():
        nonlocal pending
        if pending is not None:
            commands.append(" ".join(pending).strip())
            pending = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("```"):
            flush_pending()
            in_fence = not in_fence
            continue
        if in_fence:
            stripped = line.strip("`").strip()
            if pending is not None:
                if stripped.endswith("\\"):
                    pending.append(stripped[:-1].strip())
                else:
                    pending.append(stripped)
                    flush_pending()
                continue
            if stripped.startswith("curl "):
                if stripped.endswith("\\"):
                    pending = [stripped[:-1].strip()]
                else:
                    commands.append(stripped)
            continue
        # di luar fence: perintah inline dalam backtick
        for match in re.finditer(r"`(curl [^`]+)`", raw_line):
            commands.append(match.group(1).strip())
        if line.startswith("curl "):
            commands.append(line)
    flush_pending()
    return commands


def parse_poc_commands(folder):
    """List perintah curl dari folder finding.

    Cari dulu di poc.md; bila tidak ada perintah di sana, cari di
    manual-test.md. Kembalikan list string perintah (diawali "curl ").
    """
    _name, text = _read_first_existing(folder, ("poc.md",))
    commands = _commands_from_text(text) if text else []
    if commands:
        return commands
    _name, text = _read_first_existing(folder, ("manual-test.md",))
    return _commands_from_text(text) if text else []


def _parse_expected(folder):
    """Baca ekspektasi yang tercatat di poc.md/manual-test.md.

    Kembalikan {"statuses": [...], "markers": [...]}:
    - statuses: angka dari baris "Expected: HTTP <n>" (berurutan, satu
      per langkah bila jumlahnya cocok dengan jumlah perintah).
    - markers: token dalam backtick di baris yang menyebut "marker" di
      bagian "Hasil yang diharapkan" (bila ada).
    Bila tidak ada ekspektasi tercatat, kedua list kosong — reproduced
    lalu berarti "semua langkah returncode 0".
    """
    _name, text = _read_first_existing(folder, ("poc.md", "manual-test.md"))
    statuses = [int(n) for n in
                re.findall(r"Expected:\s*HTTP\s*(\d+)", text)]
    markers = []
    expected_section = ""
    match = re.search(r"## Hasil yang diharapkan(.*?)(?:\n## |\Z)", text,
                      re.DOTALL)
    if match:
        expected_section = match.group(1)
        for line in expected_section.splitlines():
            if "marker" in line.lower():
                markers.extend(re.findall(r"`([^`]+)`", line))
    return {"statuses": statuses, "markers": markers}


def _urls_in_args(args):
    """URL http(s) yang muncul di argumen curl."""
    urls = []
    for arg in args:
        if arg.startswith("http://") or arg.startswith("https://"):
            urls.append(arg)
    return urls


def replay_finding(folder, lab_url=None):
    """Jalankan ulang semua perintah curl dari folder finding, SATU PER SATU.

    Kembalikan {"steps": [{command, returncode, status, marker_found,
    expected_status, expected_marker, note}], "reproduced": bool, ...}.
    reproduced True bila semua langkah menghasilkan status/marker yang
    sama seperti yang tercatat di poc.md; bila poc.md tidak mencatat
    expected apa pun, reproduced = semua langkah returncode 0.
    Lab-only: lab_url non-localhost ditolak; URL perintah yang bukan
    localhost juga ditolak (langkah dicatat gagal, bukan dijalankan).
    """
    if lab_url:
        _require_local(lab_url)
    commands = parse_poc_commands(folder)
    if not commands:
        return {"steps": [], "reproduced": False,
                "note": ("tidak ada perintah curl di %s/poc.md atau "
                         "manual-test.md" % folder)}
    expected = _parse_expected(folder)
    exp_statuses = expected["statuses"]
    exp_markers = expected["markers"]
    steps = []
    all_ok = True
    for index, command in enumerate(commands):
        step = {"command": command, "returncode": None, "status": None,
                "marker_found": None, "expected_status": None,
                "expected_marker": None, "note": ""}
        # ekspektasi per langkah: cocokkan berurutan bila jumlahnya pas;
        # satu marker tunggal berlaku untuk semua langkah.
        if len(exp_statuses) == len(commands):
            step["expected_status"] = exp_statuses[index]
        if len(exp_markers) == len(commands):
            step["expected_marker"] = exp_markers[index]
        elif len(exp_markers) == 1:
            step["expected_marker"] = exp_markers[0]
        # substitusi placeholder {lab} bila lab_url diberikan
        cmd_text = command.replace("{lab}", (lab_url or "").rstrip("/")) \
            if lab_url else command
        step["command"] = cmd_text
        try:
            args = shlex.split(cmd_text[5:].strip()) \
                if cmd_text.startswith("curl ") else shlex.split(cmd_text)
        except ValueError as exc:
            step["note"] = "perintah tidak bisa diparse (shlex): %s" % exc
            steps.append(step)
            all_ok = False
            continue
        # guard lab-only untuk URL di perintah ini
        bad_host = None
        for url in _urls_in_args(args):
            host = (urllib.parse.urlparse(url).hostname or "").lower()
            if host not in LOCAL_HOSTS:
                bad_host = host
                break
        if bad_host:
            step["note"] = ("URL bukan localhost (%s) — ditolak, replay "
                            "hanya untuk lab lokal" % bad_host)
            steps.append(step)
            all_ok = False
            continue
        # tangkap body + status seperti probes.py (tanpa mengubah perintah
        # asli selain menambahkan -o/-w bila belum ada)
        tmp_fd, tmp_path = tempfile.mkstemp(prefix="wp-audit-replay-",
                                            suffix=".body")
        os.close(tmp_fd)
        run_args = list(args)
        if "-w" not in run_args:
            run_args += ["-o", tmp_path, "-w", "%{http_code}"]
        returncode, stdout, stderr = run_curl(run_args, timeout=35)
        step["returncode"] = returncode
        try:
            status = int(stdout.strip().splitlines()[-1]) \
                if stdout.strip() else 0
        except ValueError:
            status = 0
        step["status"] = status
        try:
            with open(tmp_path, "r", errors="replace") as handle:
                body = handle.read()
        except OSError:
            body = ""
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        if step["expected_marker"]:
            step["marker_found"] = step["expected_marker"] in body
        if stderr:
            step["note"] = stderr[:200]
        # --- reproduced? ---
        if step["expected_status"] is not None:
            if status != step["expected_status"]:
                all_ok = False
        elif returncode != 0:
            all_ok = False
        if step["marker_found"] is False:
            all_ok = False
        steps.append(step)
    return {"steps": steps, "reproduced": all_ok,
            "commands": len(commands),
            "expected": expected}


def cmd_replay(args):
    """Entry CLI `wp-audit replay <finding-folder>`.

    args: dict atau argparse.Namespace dengan folder dan lab_url (opsional).
    Cetak tiap langkah + REPRODUCED / NOT REPRODUCED. Kembalikan 0 bila
    reproduced, 1 bila tidak (termasuk bila folder tidak punya perintah).
    """
    folder = args.get("folder") if isinstance(args, dict) else getattr(args, "folder", None)
    lab_url = args.get("lab_url") if isinstance(args, dict) else getattr(args, "lab_url", None)
    if not folder:
        print("replay: folder finding harus diisi")
        print("  contoh: wp-audit replay results-contoh-plugin/low/finding-1")
        return 1
    try:
        result = replay_finding(folder, lab_url=lab_url)
    except ValueError as exc:
        print("replay ditolak: %s" % exc)
        return 1
    print("Replay: %s" % folder)
    for number, step in enumerate(result.get("steps") or [], 1):
        exp = ("expected HTTP %s" % step["expected_status"]
               if step["expected_status"] is not None else "tanpa expected")
        marker = ""
        if step["expected_marker"]:
            marker = ", marker %r: %s" % (
                step["expected_marker"],
                "ketemu" if step["marker_found"] else "TIDAK ketemu")
        print("  [%d] %s" % (number, step["command"]))
        print("      -> HTTP %s (%s), returncode %s%s"
              % (step["status"], exp, step["returncode"], marker))
        if step.get("note"):
            print("      note: %s" % step["note"])
    if result.get("reproduced"):
        print("REPRODUCED")
        return 0
    print("NOT REPRODUCED%s" % (
        " — %s" % result["note"] if result.get("note") else ""))
    return 1


if __name__ == "__main__":
    import sys
    sys.exit(cmd_replay({"folder": sys.argv[1] if len(sys.argv) > 1 else "",
                         "lab_url": sys.argv[2] if len(sys.argv) > 2 else None}))
