"""wp-audit — Stage 3: audit dengan external tools (scanner leads ONLY).

Tahap ini berjalan SETELAH Stage 2 (probe dinamis). Ia menjalankan
scanner eksternal (wpscan, nuclei, ffuf, sqlmap, nikto, whatweb,
wafw00f, gobuster, nmap, dirsearch, semgrep) terhadap LAB LOKAL SAJA — tidak
pernah ke situs live — lalu mem-parse output mereka menjadi LEADS.

ATURAN PALING PENTING (juga tertulis di tiap lead):
    Scanner leads are NOT findings — confirm with a Stage 2 probe first.
Artinya: lead dari scanner TIDAK PERNAH otomatis jadi finding.
Lead hanya memberi petunjuk ("coba probe X"), dan hanya probe Stage 2
yang lab-confirmed yang boleh masuk verdict/report sebagai finding.

Format stage3.json (ditulis ke audit_dir oleh run_stage3):
    {
      "lab_url": "http://127.0.0.1:8080",
      "started_at": "2026-12-06T02:10:00",   # ISO local time
      "finished_at": "...",
      "duration_seconds": 12.3,
      "tools": {                              # hasil detect_tools()
        "wpscan": {"available": true, "path": "/usr/bin/wpscan",
                   "version": "3.8.27", "reason": null},
        "nuclei": {"available": false, "path": null, "version": null,
                   "reason": "tidak ditemukan di PATH"}
      },
      "results": [                            # satu entri per tool
        {"tool": "wpscan", "status": "completed",   # completed | skipped |
         "reason": null,                            #   timeout | error
         "duration_seconds": 8.1,
         "command": ["wpscan", "--url", "...", ...],
         "returncode": 0,
         "output_excerpt": "...",   # maks 2000 karakter stdout+stderr
         "leads": [ ... ]}           # leads dari tool ini
      ],
      "leads": [ ... ],               # gabungan semua leads
      "counts": {"tools_available": 2, "tools_skipped": 8,
                 "leads_total": 3, "leads_by_tool": {"wpscan": 2, ...}}
    }

Format satu lead:
    {
      "tool": "wpscan",
      "target": "http://127.0.0.1:8080",
      "title": "Plugin FooGallery 2.4.1 terdeteksi kedaluwarsa",
      "evidence": "...",              # maks 500 karakter, dari output tool
      "severity_hint": "low",         # low | medium | high | info
      "status": "lead",               # SELALU "lead", bukan "finding"
      "needs_probe": "rest-no-perm",  # id template probe di
                                      # data/probe_library.json yang bisa
                                      # mengonfirmasi, atau "manual"
      "note": "Scanner leads are NOT findings — confirm with a Stage 2
               probe first."
    }

Batasan keamanan & sopan santun:
- Lab-only guard: lab_url yang host-nya bukan localhost ditolak dengan
  ValueError (pakai config.LOCAL_HOSTS, sama seperti probes.py).
- Timeout ketat per tool (maks 120 detik, default 60); satu tool per
  panggilan subprocess (bukan batch script berisi banyak scan).
- Rate limit: throttle / delay / thread=1 di tiap tool, supaya lab HP
  (Termux) tidak dibanjiri.
- sqlmap HANYA bila suspected_sqli diberikan (URL + parameter spesifik
  dari temuan statis) — tidak pernah scan buta.
- nuclei HANYA template WordPress (http/vulnerabilities/wordpress/ dan
  http/exposures/wordpress/ bila direktori template ada, kalau tidak
  fallback ke http/technologies/wordpress/), bukan seluruh template.
- semgrep memindai KODE plugin (bukan lab) dengan ruleset
  data/semgrep-wp.yml; hasilnya tetap LEADS, bukan findings.
- ffuf memakai wordlist kecil: data/wordlists/ bila ada, kalau tidak
  wordlist inline minimal (20 kata umum) — JANGAN download wordlist
  besar.
- Tool yang tidak ada di PATH -> status "skipped" dengan alasan jelas,
  BUKAN error — audit tetap jalan tanpa tool itu.

Python 3.8+ stdlib saja. Komentar Bahasa Indonesia.
"""

import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
from datetime import datetime

from . import config

# --- Aturan lead-bukan-finding (disalin ke tiap lead) ------------------------
LEAD_NOTE = ("Scanner leads are NOT findings — confirm with a Stage 2 "
             "probe first.")

# Timeout maksimum per tool (detik) — tidak boleh dilewati.
MAX_TOOL_TIMEOUT = 120
DEFAULT_TOOL_TIMEOUT = 60

# Panjang maksimum evidence satu lead dan excerpt output satu tool.
MAX_EVIDENCE_CHARS = 500
MAX_OUTPUT_EXCERPT = 2000

# --- Definisi tool -----------------------------------------------------------
# version_cmd: perintah untuk mengambil versi tool (untuk dicatat di
# stage3.json). command: builder argumen scan (dibuat per tool di bawah).
TOOL_DEFS = {
    "wpscan": {
        "version_cmd": ["--version"],
        "hint": "wpscan --enumerate vp --url <lab> --throttle",
    },
    "nuclei": {
        "version_cmd": ["-version"],
        "hint": "nuclei -u <lab> -t http/vulnerabilities/wordpress/ "
                "-t http/exposures/wordpress/ -rl 10",
    },
    "semgrep": {
        "version_cmd": ["--version"],
        "hint": "semgrep --config data/semgrep-wp.yml --json <root_dir>",
    },
    "ffuf": {
        "version_cmd": ["-V"],
        "hint": "ffuf -u <lab>/FUZZ -w <wordlist> -mc 200,301,302,403",
    },
    "sqlmap": {
        "version_cmd": ["--version"],
        "hint": "sqlmap -u <url> -p <param> --batch --level 1 --risk 1",
    },
    "nikto": {
        "version_cmd": ["-Version"],
        "hint": "nikto -h <lab> -Tuning 1",
    },
    "whatweb": {
        "version_cmd": ["--version"],
        "hint": "whatweb <lab>",
    },
    "wafw00f": {
        "version_cmd": ["--version"],
        "hint": "wafw00f <lab>",
    },
    "gobuster": {
        "version_cmd": ["version"],
        "hint": "gobuster dir -u <lab> -w <wordlist> -t 5",
    },
    "nmap": {
        "version_cmd": ["--version"],
        "hint": "nmap -sV -p 80,443,8080 <host>",
    },
    "dirsearch": {
        "version_cmd": ["--version"],
        "hint": "dirsearch -u <lab> -t 5",
    },
}

# Wordlist inline minimal untuk ffuf/gobuster/dirsearch (20 kata umum
# path WordPress). Dipakai hanya bila data/wordlists/ tidak ada — JANGAN
# download wordlist besar (Seclists dsb.) untuk scan lab.
INLINE_WORDLIST = [
    "wp-admin", "wp-login.php", "wp-config.php", "wp-content",
    "wp-includes", "wp-json", "wp-cron.php", "xmlrpc.php",
    "readme.html", "license.txt", "uploads", "plugins", "themes",
    "admin-ajax.php", "wp-signup.php", ".htaccess", "robots.txt",
    "sitemap.xml", "feed", "author",
]

# Pola kata kunci -> id template probe (data/probe_library.json) yang
# bisa mengonfirmasi lead. Bila tidak ada yang cocok -> "manual".
_PROBE_KEYWORDS = [
    (("sql", "injection", "sqli"), "sqli-error"),
    (("xss", "cross-site scripting", "cross site scripting"), "stored-xss-display"),
    (("rest", "wp-json"), "rest-no-perm"),
    (("ajax", "admin-ajax", "nopriv"), "unauth-ajax-nopriv"),
    (("upload",), "file-upload-bypass"),
    (("lfi", "traversal", "path traversal", "include"), "lfi-traversal"),
    (("ssrf", "server-side request forgery"), "ssrf-webhook"),
    (("idor", "object level", "broken access"), "idor-object"),
    (("csrf", "nonce"), "csrf-no-nonce"),
    (("auth", "bypass", "login"), "auth-bypass-login"),
    (("private", "disclosure", "expos"), "info-disclosure-private-post"),
]


def _probe_for_lead(text):
    """Tebak id template probe dari teks lead; "manual" bila tak cocok.

    Pencocokan memakai word boundary (\\b...) supaya "rest" tidak
    cocok dengan kata "inteRESTing" — hanya "REST"/"REST API" dsb.
    """
    low = text.lower()
    for keywords, probe_id in _PROBE_KEYWORDS:
        for keyword in keywords:
            if re.search(r"\b" + re.escape(keyword) + r"\b", low):
                return probe_id
    return "manual"


def _make_lead(tool, target, title, evidence, severity_hint="info"):
    """Bangun satu lead dengan format standar (status selalu "lead")."""
    return {
        "tool": tool,
        "target": target,
        "title": title.strip(),
        "evidence": (evidence or "").strip()[:MAX_EVIDENCE_CHARS],
        "severity_hint": severity_hint,
        "status": "lead",
        "needs_probe": _probe_for_lead(title + " " + (evidence or "")),
        "note": LEAD_NOTE,
    }


# Catatan satu baris saat WPScan dilewati karena tidak ada token
# (spec #8). Dipakai sebagai reason di stage3.json + dicetak CLI.
WPSCAN_NO_TOKEN_NOTE = ("WPScan skipped — no API token configured "
                        "(free tier is 25/day)")


def _resolve_throttle(throttle):
    """Tentukan throttling Stage 3.

    Eksplisit True/False menang. None = otomatis: True hanya bila
    env WP_AUDIT_ALLOW_REMOTE_LAB=1 (lab remote via --allow-remote-lab
    + confirmation prompt di CLI); lab localhost selalu False
    (spec #8: tanpa rate limit di localhost).
    """
    if throttle is not None:
        return bool(throttle)
    return os.environ.get("WP_AUDIT_ALLOW_REMOTE_LAB") == "1"


def _resolve_wpscan_token():
    """Token WPScan: env WPSCAN_TOKEN dulu, lalu file config tool.

    Mengembalikan string token atau "" (kosong = tidak terkonfigurasi).
    Token TIDAK PERNAH dicetak/dilog di sini.
    """
    token = os.environ.get("WPSCAN_TOKEN") or ""
    if token:
        return token
    try:
        from .toolconfig import load_tool_config
        return load_tool_config().get("wpscan_token") or ""
    except Exception:
        return ""


def _validate_lab_url(lab_url):
    """Tolak lab_url non-localhost dengan ValueError (lab-only guard).

    Sama aturannya dengan cli.validate_lab_url, ditulis ulang di sini
    supaya stage3 bisa dipakai tanpa mengimpor cli. Safety lock
    (spec update #5): env WP_AUDIT_ALLOW_REMOTE_LAB=1 — yang hanya
    dipasang CLI setelah --allow-remote-lab + konfirmasi — membuka guard
    ini untuk lab remote milik sendiri.
    """
    parsed = urllib.parse.urlparse(lab_url)
    host = (parsed.hostname or "").lower()
    if (host not in config.LOCAL_HOSTS
            and os.environ.get("WP_AUDIT_ALLOW_REMOTE_LAB") != "1"):
        raise ValueError(
            "lab-url ditolak: host %r bukan localhost. Stage 3 hanya "
            "boleh memindai lab lokal (%s). Jangan pernah arahkan "
            "scanner ke situs live."
            % (host, ", ".join(sorted(config.LOCAL_HOSTS))))
    if parsed.scheme not in ("http", "https"):
        raise ValueError("lab-url ditolak: skema %r tidak didukung "
                         "(pakai http://...)" % parsed.scheme)
    return lab_url.rstrip("/")


# ---------------------------------------------------------------------------
# Deteksi tool
# ---------------------------------------------------------------------------

def detect_tools(tools=None):
    """Deteksi tool eksternal yang tersedia di PATH.

    - `tools`: daftar nama tool yang dicek (default: semua TOOL_DEFS).
    - Bila modul `wpaudit.tools` ada (pemilik: subagent install-tools),
      pakai detect_tools() dari sana; bila belum ada, implementasi di
      sini via shutil.which + version_cmd per tool.
    - Mengembalikan dict nama -> {"available", "path", "version",
      "reason"}; tool yang tidak ada -> available False + alasan jelas.
    """
    names = list(tools) if tools else list(TOOL_DEFS)
    # Coba delegasikan ke wpaudit.tools bila modul itu sudah ditulis.
    # Kontrak tools.detect_tools(): menerima list dict inventaris
    # ({"name", "version_cmd", ...}) dan mengembalikan
    # {nama: {"present": bool, "version": str | None}}.
    try:
        from . import tools as tools_mod
        if hasattr(tools_mod, "detect_tools"):
            inventory = []
            for name in names:
                definition = TOOL_DEFS.get(name)
                if definition is None:
                    continue
                inventory.append({
                    "name": name,
                    "version_cmd": name + " " + " ".join(
                        definition["version_cmd"]),
                })
            detected = tools_mod.detect_tools(inventory)
            # Normalisasi ke format stage3: available/path/version/reason.
            out = {}
            for name in names:
                info = detected.get(name) or {}
                available = bool(info.get("present"))
                out[name] = {
                    "available": available,
                    "path": shutil.which(name) if available else None,
                    "version": info.get("version"),
                    "reason": None if available
                    else "tidak ditemukan di PATH (belum terinstal?)",
                }
            return out
    except ImportError:
        pass  # modul tools belum ada — deteksi sendiri di bawah
    except Exception:
        pass  # delegasi gagal — fallback ke deteksi sendiri

    out = {}
    for name in names:
        definition = TOOL_DEFS.get(name)
        if definition is None:
            out[name] = {"available": False, "path": None, "version": None,
                         "reason": "tool tidak dikenal wp-audit"}
            continue
        path = shutil.which(name)
        if not path:
            out[name] = {"available": False, "path": None, "version": None,
                         "reason": "tidak ditemukan di PATH "
                                   "(belum terinstal?)"}
            continue
        version = None
        try:
            proc = subprocess.run(
                [path] + definition["version_cmd"],
                capture_output=True, text=True, timeout=15)
            text = (proc.stdout + "\n" + proc.stderr).strip()
            # Ambil baris pertama yang mengandung angka versi.
            for line in text.splitlines():
                if re.search(r"\d+\.\d+", line):
                    version = line.strip()[:120]
                    break
            version = version or (text.splitlines()[0][:120]
                                  if text else "tidak diketahui")
        except Exception as exc:
            version = "tidak bisa dibaca: %s" % exc
        out[name] = {"available": True, "path": path,
                     "version": version, "reason": None}
    return out


# ---------------------------------------------------------------------------
# Runner umum (satu tool per panggilan subprocess)
# ---------------------------------------------------------------------------

def _run_tool(name, argv, timeout=DEFAULT_TOOL_TIMEOUT):
    """Jalankan satu tool, kembalikan (returncode, stdout, stderr, durasi).

    - argv = list argumen lengkap (termasuk nama tool di depan).
    - Tanpa shell=True — tidak ada injeksi shell lewat argumen.
    - Timeout ketat: bila lewat, returncode 124 + stderr berisi pesan.
    """
    timeout = min(timeout, MAX_TOOL_TIMEOUT)
    start = time.time()
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr, time.time() - start
    except subprocess.TimeoutExpired:
        return (124, "", "timeout: %s tidak selesai dalam %d detik"
                % (name, timeout), time.time() - start)
    except FileNotFoundError:
        return (127, "", "%s tidak ditemukan di PATH" % name,
                time.time() - start)
    except Exception as exc:
        return (1, "", "gagal menjalankan %s: %s" % (name, exc),
                time.time() - start)


def _seclists_wordlist():
    """Cari wordlist SecLists kecil (common.txt) bila terinstal.

    Lokasi yang dicek: ~/seclists dan /usr/share/seclists
    (Discovery/Web-Content/common.txt). Mengembalikan path atau None.
    """
    for base in (os.path.join(os.path.expanduser("~"), "seclists"),
                 "/usr/share/seclists"):
        path = os.path.join(base, "Discovery", "Web-Content", "common.txt")
        if os.path.isfile(path):
            return path
    return None


def _wordlist_path(audit_dir):
    """Cari wordlist kecil di data/wordlists/, kalau tidak ada buat
    wordlist inline di audit_dir (file sementara, ikut tersimpan).

    Urutan: data/wordlists/ (repo) -> SecLists common.txt -> inline.
    JANGAN download wordlist besar (Seclists dsb.) untuk scan lab.
    Wordlist hasil panen (wordlists.py) TIDAK dicari di sini — Stage 3
    memanennya dulu dan mengoper path-nya langsung ke _run_ffuf.
    """
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates = []
    wl_dir = os.path.join(repo_root, "data", "wordlists")
    if os.path.isdir(wl_dir):
        for fname in sorted(os.listdir(wl_dir)):
            if fname.endswith((".txt", ".lst")):
                candidates.append(os.path.join(wl_dir, fname))
    if candidates:
        return candidates[0], False  # wordlist repo, bukan inline
    seclists = _seclists_wordlist()
    if seclists:
        return seclists, False  # SecLists, bukan inline
    path = os.path.join(audit_dir, "stage3-wordlist.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(INLINE_WORDLIST) + "\n")
    return path, True


def _rest_targets(lab_url, static_summary):
    """Bangun daftar target fuzz (maks 3) dari ringkasan statis.

    - Entry REST -> fuzz segmen terakhir route wp-json.
    - Entry AJAX -> fuzz nilai `action` di admin-ajax.php.
    - Bila tidak ada entry point -> fuzz path umum di root lab.
    """
    targets = []
    entries = []
    if static_summary:
        entries = static_summary.get("entry_points") or []
    for entry in entries:
        if len(targets) >= 3:
            break
        etype = (entry.get("type") or entry.get("kind") or "").lower()
        name = (entry.get("name") or "").strip()
        if not name:
            continue
        if "rest" in etype:
            # Route REST: "namespace/v1/thing" -> fuzz segmen terakhir.
            parts = name.strip("/").split("/")
            base = "/".join(parts[:-1]) if len(parts) > 1 else name
            targets.append(lab_url + "/wp-json/" + base + "/FUZZ")
        elif "ajax" in etype:
            targets.append(lab_url + "/wp-admin/admin-ajax.php"
                           "?action=FUZZ")
    if not targets:
        targets.append(lab_url + "/FUZZ")
    return targets


# ---------------------------------------------------------------------------
# Parser output per tool -> leads
# ---------------------------------------------------------------------------

def _parse_wpscan(tool, target, output):
    """Parse output wpscan (teks atau JSON) menjadi leads."""
    leads = []
    text = output or ""
    # Bila output JSON (wpscan --format json), ambil dari struktur.
    parsed = None
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except ValueError:
            parsed = None
    if isinstance(parsed, dict):
        for section in ("plugins", "themes"):
            for _slug, info in (parsed.get(section) or {}).items():
                vulns = info.get("vulnerabilities") or []
                for vuln in vulns:
                    title = vuln.get("title") or "Kerentanan %s" % section
                    leads.append(_make_lead(
                        tool, target, title,
                        "WPScan: %s — %s" % (
                            _slug, vuln.get("references", {}).get("url")
                            or vuln.get("title") or ""),
                        "medium"))
                if info.get("outdated"):
                    leads.append(_make_lead(
                        tool, target,
                        "%s %s kedaluwarsa (versi terbaru %s)"
                        % (section, _slug,
                           info.get("latest_version") or "?"),
                        "WPScan: %s versi %s, terbaru %s"
                        % (_slug, info.get("version") or "?",
                           info.get("latest_version") or "?"),
                        "low"))
        # Enumerasi user: tiap username yang terekspos = 1 lead info
        # (username enumeration membantu brute-force / author disclosure).
        for _user, uinfo in (parsed.get("users") or {}).items():
            found_by = ""
            if isinstance(uinfo, dict):
                found_by = uinfo.get("found_by") or ""
            leads.append(_make_lead(
                tool, target,
                "Pengguna WordPress terekspos: %s" % _user,
                "WPScan: user %s ditemukan (%s)"
                % (_user, found_by or "enumerasi"),
                "info"))
        return leads
    # Parse teks: baris "[+] ..." dan blok "Vulnerabilities".
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        low = line.lower()
        if "vulnerab" in low or "outdated" in low or "interesting" in low:
            title = re.sub(r"^\[\+\]\s*", "", line)
            title = re.sub(r"\s*\[.*\]\s*$", "", title)
            leads.append(_make_lead(tool, target, title, line, "low"))
    return leads


def _parse_nuclei(tool, target, output):
    """Parse output nuclei (satu temuan per baris) menjadi leads."""
    leads = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        # Format JSONL: {"template-id": ..., "info": {"name", "severity"}}
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except ValueError:
                obj = None
            if isinstance(obj, dict):
                info = obj.get("info") or {}
                name = info.get("name") or obj.get("template-id") or "nuclei"
                sev = (info.get("severity") or "info").lower()
                leads.append(_make_lead(
                    tool, target, "[nuclei] %s" % name,
                    "%s (%s) — %s" % (obj.get("template-id") or name,
                                      obj.get("matched-at") or target,
                                      info.get("description") or ""),
                    sev if sev in ("low", "medium", "high", "critical")
                    else "info"))
                continue
        # Format teks: "[template-id] [protocol] [severity] url"
        m = re.match(r"^\[([^\]]+)\]\s*(?:\[([^\]]+)\])?\s*"
                     r"(?:\[([^\]]+)\])?\s*(.*)$", line)
        if m and ("http" in line.lower() or "wordpress" in line.lower()
                  or m.group(1)):
            tpl = m.group(1)
            sev = (m.group(3) or "info").lower()
            leads.append(_make_lead(
                tool, target, "[nuclei] %s" % tpl, line,
                sev if sev in ("low", "medium", "high", "critical")
                else "info"))
    return leads


def _parse_ffuf(tool, target, output):
    """Parse output ffuf JSON (-of json) atau teks menjadi leads."""
    leads = []
    stripped = (output or "").strip()
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            for item in data.get("results") or []:
                url = item.get("url") or target
                status = item.get("status")
                leads.append(_make_lead(
                    tool, target,
                    "Path ditemukan: %s (HTTP %s)"
                    % (url.replace(target, "") or "/", status),
                    "ffuf: %s -> HTTP %s, panjang %s, kata %s"
                    % (url, status, item.get("length"),
                       item.get("words")),
                    "info"))
            return leads
        except ValueError:
            pass
    for line in (output or "").splitlines():
        m = re.search(r"(\S+)\s+\[Status:\s*(\d+)", line)
        if m:
            leads.append(_make_lead(
                tool, target, "Path ditemukan: %s (HTTP %s)"
                % (m.group(1), m.group(2)), line.strip(), "info"))
    return leads


def _parse_sqlmap(tool, target, output):
    """Parse output sqlmap: hanya lead bila ada parameter injectable."""
    leads = []
    text = output or ""
    if re.search(r"is vulnerable|injectable|parameter .* is .* inject",
                 text, re.IGNORECASE):
        snippet = ""
        for line in text.splitlines():
            if re.search(r"vulnerable|injectable|parameter", line,
                         re.IGNORECASE):
                snippet = line.strip()
                break
        leads.append(_make_lead(
            tool, target,
            "sqlmap: parameter terindikasi SQL injection",
            snippet or text[:MAX_EVIDENCE_CHARS], "high"))
    return leads


def _parse_generic(tool, target, output, keywords=("vulnerab", "exposed",
                                                    "interesting", "found")):
    """Parser generik (nikto/whatweb/wafw00f/gobuster/nmap/dirsearch):
    tiap baris menarik jadi satu lead info."""
    leads = []
    for line in (output or "").splitlines():
        line = line.strip()
        if not line:
            continue
        low = line.lower()
        if any(k in low for k in keywords):
            leads.append(_make_lead(tool, target, line, line, "info"))
    return leads


def _parse_nmap(tool, target, output):
    """Parse nmap: tiap port terbuka jadi satu lead info."""
    leads = []
    for line in (output or "").splitlines():
        m = re.match(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)", line.strip())
        if m:
            leads.append(_make_lead(
                tool, target,
                "Port terbuka: %s/%s (%s)" % (m.group(1), m.group(2),
                                              m.group(3)),
                line.strip(), "info"))
    return leads


_SEMGREP_SEVERITY = {"ERROR": "medium", "WARNING": "low", "INFO": "info"}


def _parse_semgrep(tool, target, output):
    """Parse output semgrep JSON (--json) menjadi leads.

    1 temuan semgrep = 1 lead (file:line dari hasil). Severity semgrep
    (ERROR/WARNING/INFO) dipetakan ke hint lead; needs_probe ditebak
    dari id aturan (mis. wp-echo-superglobal -> stored-xss-display).
    Bila output bukan JSON (semgrep gagal / versi lama), kembalikan
    list kosong — pemanggil mencatatnya sebagai error, bukan crash.
    """
    leads = []
    stripped = (output or "").strip()
    if not stripped.startswith("{"):
        return leads
    try:
        data = json.loads(stripped)
    except ValueError:
        return leads
    for item in data.get("results") or []:
        check_id = item.get("check_id") or "semgrep"
        # check_id bentuk "data/semgrep-wp.yml.wp-echo-superglobal" —
        # ambil segmen terakhir sebagai id aturan.
        rule_id = check_id.split(".")[-1]
        extra = item.get("extra") or {}
        path = item.get("path") or "?"
        start = item.get("start") or {}
        line = start.get("line") or "?"
        message = extra.get("message") or ""
        severity = (extra.get("severity") or "INFO").upper()
        lead = _make_lead(
            tool, target,
            "[semgrep] %s — %s:%s" % (rule_id, path, line),
            "%s: %s" % (rule_id, message),
            _SEMGREP_SEVERITY.get(severity, "info"))
        # needs_probe dari id aturan (lebih tepat daripada tebak kata
        # umum): wp-echo-superglobal pasti soal XSS, dst.
        if "echo" in rule_id or "xss" in rule_id:
            lead["needs_probe"] = "stored-xss-display"
        elif "sql" in rule_id or "db-" in rule_id:
            lead["needs_probe"] = "sqli-error"
        elif "upload" in rule_id:
            lead["needs_probe"] = "file-upload-bypass"
        elif "include" in rule_id:
            lead["needs_probe"] = "lfi-traversal"
        elif "unserialize" in rule_id:
            lead["needs_probe"] = "manual"
        leads.append(lead)
    return leads


# Peta tool -> fungsi parser.
_PARSERS = {
    "wpscan": _parse_wpscan,
    "nuclei": _parse_nuclei,
    "ffuf": _parse_ffuf,
    "sqlmap": _parse_sqlmap,
    "nikto": _parse_generic,
    "whatweb": _parse_generic,
    "wafw00f": _parse_generic,
    "gobuster": _parse_generic,
    "nmap": _parse_nmap,
    "dirsearch": _parse_generic,
    "semgrep": _parse_semgrep,
}


# ---------------------------------------------------------------------------
# Runner per tool
# ---------------------------------------------------------------------------

def _run_wpscan(lab_url, detected, static_summary, throttle=False,
                token=None):
    """wpscan ringan: enumerate plugin & versi saja.

    Spec #8: lab localhost = TANPA --throttle; --throttle hanya bila
    throttle=True (lab remote via --allow-remote-lab). Tanpa token,
    fungsi ini TIDAK dipanggil (run_stage3 melewati wpscan dengan
    catatan satu baris — free tier hanya 25 req/hari). Token TIDAK
    BOLEH bocor ke stage3.json — pemanggil meredaksi --api-token
    (lihat _redact_argv).
    """
    argv = ["wpscan", "--url", lab_url, "--enumerate", "vp", "--no-update"]
    if throttle:
        argv += ["--throttle"]
    slug = None
    if static_summary:
        slug = static_summary.get("slug")
    if slug:
        # --plugins <slug> hanya bila tool mendukungnya; bila gagal,
        # wpscan tetap jalan tanpa opsi itu (ditangani di caller).
        argv += ["--plugins", slug]
    token = token or os.environ.get("WPSCAN_TOKEN")
    if token:
        argv += ["--api-token", token]
    return argv


def _nuclei_wp_template_dirs():
    """Direktori template WordPress nuclei (bila sudah di-update).

    Mengembalikan daftar direktori yang ADA di disk, dari:
      ~/nuclei-templates/http/vulnerabilities/wordpress/
      ~/nuclei-templates/http/exposures/wordpress/
    Kosong bila template belum diunduh (butuh `nuclei -update-templates`
    dulu) — pemanggil lalu memakai fallback default.
    """
    base = os.path.join(os.path.expanduser("~"), "nuclei-templates",
                        "http")
    dirs = []
    for sub in (os.path.join("vulnerabilities", "wordpress"),
                os.path.join("exposures", "wordpress")):
        path = os.path.join(base, sub)
        if os.path.isdir(path):
            dirs.append(path)
    return dirs


def _run_nuclei(lab_url, detected, throttle=False):
    """nuclei: HANYA template WordPress.

    Spec #8: lab localhost = TANPA -rl (rate limit); -rl 10 hanya bila
    throttle=True (lab remote). Bila direktori template WordPress ada
    (vulnerabilities + exposures), pakai -t ke tiap direktori itu;
    bila belum ada (template belum di-update), fallback ke
    -t http/technologies/wordpress/ seperti sebelumnya — scan tetap
    jalan, tidak error.
    """
    argv = ["nuclei", "-u", lab_url]
    wp_dirs = _nuclei_wp_template_dirs()
    if wp_dirs:
        for path in wp_dirs:
            argv += ["-t", path]
    else:
        argv += ["-t", "http/technologies/wordpress/"]
    if throttle:
        argv += ["-rl", "10"]
    argv += ["-silent"]
    return argv


def _semgrep_ruleset_path():
    """Path ruleset data/semgrep-wp.yml (None bila file belum ada)."""
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(repo_root, "data", "semgrep-wp.yml")
    return path if os.path.isfile(path) else None


def _run_semgrep(root_dir):
    """semgrep dengan ruleset wp-audit terhadap KODE plugin (bukan lab).

    Mengembalikan argv atau None bila root_dir / ruleset tidak ada
    (pemanggil mengubahnya jadi "skipped" dengan alasan).
    """
    if not root_dir or not os.path.isdir(root_dir):
        return None
    ruleset = _semgrep_ruleset_path()
    if ruleset is None:
        return None
    return ["semgrep", "--config", ruleset, "--json", "--quiet",
            "--timeout", "30", root_dir]


def _run_ffuf(lab_url, detected, static_summary, audit_dir,
              wordlist=None, throttle=False):
    """ffuf terhadap endpoint REST/AJAX dari ringkasan statis.

    - `wordlist`: path wordlist hasil panen (wordlists.py) bila ada;
      kalau None, pakai _wordlist_path() (repo -> SecLists -> inline).
    - Spec #8: lab localhost = TANPA rate limit (-t/-rate hanya bila
      throttle=True, yaitu lab remote via --allow-remote-lab).
    """
    if not wordlist:
        wordlist, _inline = _wordlist_path(audit_dir)
    targets = _rest_targets(lab_url, static_summary)
    # Satu target per panggilan (aturan: satu tool per panggilan) —
    # target pertama dipakai di sini; target lain diulang caller bila
    # mau (run_stage3 memanggil sekali per tool, jadi ambil target 1).
    argv = ["ffuf", "-u", targets[0], "-w", wordlist,
            "-mc", "200,301,302,403"]
    if throttle:
        argv += ["-t", "1", "-rate", "10"]
    argv += ["-timeout", "5", "-o", os.path.join(audit_dir,
                                                "stage3-ffuf.json"),
             "-of", "json", "-s"]
    return argv


def _run_sqlmap(suspected_sqli):
    """sqlmap HANYA bila suspected_sqli diberikan (URL+parameter)."""
    if not suspected_sqli:
        return None
    url = suspected_sqli.get("url")
    param = suspected_sqli.get("parameter")
    if not url or not param:
        return None
    return ["sqlmap", "-u", url, "-p", param, "--batch",
            "--level", "1", "--risk", "1", "--threads", "1"]


def _run_light(name, lab_url, audit_dir):
    """Perintah ringan untuk tool sisanya (satu target lab, timeout
    ketat, rate limit). Mengembalikan argv atau None bila tidak
    relevan."""
    if name == "nikto":
        return ["nikto", "-h", lab_url, "-Tuning", "1", "-maxtime", "60s"]
    if name == "whatweb":
        return ["whatweb", lab_url]
    if name == "wafw00f":
        return ["wafw00f", lab_url]
    if name == "gobuster":
        wordlist, _inline = _wordlist_path(audit_dir)
        return ["gobuster", "dir", "-u", lab_url, "-w", wordlist,
                "-t", "5", "-q", "--timeout", "5s"]
    if name == "nmap":
        host = urllib.parse.urlparse(lab_url).hostname or "127.0.0.1"
        return ["nmap", "-sV", "-p", "80,443,8080", host]
    if name == "dirsearch":
        return ["dirsearch", "-u", lab_url, "-t", "5", "--max-time", "60",
                "-q"]
    return None


def _redact_argv(argv):
    """Salinan argv dengan nilai rahasia disamarkan untuk stage3.json.

    Saat ini yang disamarkan: nilai setelah --api-token (token WPScan).
    Token TIDAK BOLEH tersimpan di file laporan.
    """
    out = []
    hide_next = False
    for arg in argv or []:
        if hide_next:
            out.append("***")
            hide_next = False
        elif arg == "--api-token":
            out.append(arg)
            hide_next = True
        else:
            out.append(arg)
    return out


def _resolve_root_dir(static_summary, audit_dir):
    """Ambil root_dir plugin dari static_summary (relatif thd audit_dir
    bila bukan absolut). Mengembalikan path absolut atau None."""
    if not static_summary:
        return None
    root = static_summary.get("root_dir")
    if not root:
        return None
    if not os.path.isabs(root):
        root = os.path.join(audit_dir, root)
    root = os.path.abspath(root)
    return root if os.path.isdir(root) else None


# ---------------------------------------------------------------------------
# Entry point utama
# ---------------------------------------------------------------------------

def run_stage3(lab_url, audit_dir, static_summary=None, suspected_sqli=None,
               tools=None, throttle=None):
    """Jalankan Stage 3 terhadap lab lokal, tulis stage3.json.

    - `lab_url`: HARUS localhost — selain itu ValueError.
    - `audit_dir`: direktori audit (dibuat bila belum ada); stage3.json
      ditulis di sini.
    - `static_summary`: dict hasil static.analyze() (opsional) — dipakai
      untuk target ffuf dan slug wpscan.
    - `suspected_sqli`: dict {"url", "parameter"} dari temuan statis
      (opsional) — sqlmap HANYA jalan bila ini diberikan.
    - `tools`: daftar nama tool yang dijalankan (default: semua TOOL_DEFS).
    - `throttle`: None = otomatis — False untuk lab localhost (TANPA
      rate limit, spec #8: lab di localhost tidak perlu throttling),
      True bila --allow-remote-lab dipakai (safety: lab remote
      otomatis di-throttle + sudah ada confirmation prompt di CLI).
    - Mengembalikan dict yang sama dengan isi stage3.json.
    - Tool yang tidak ada -> "skipped" dengan alasan, bukan error.
    - WPScan: AUTO-SKIP bila tidak ada token terkonfigurasi (free tier
      WPScan hanya 25 req/hari) — satu baris catatan, bukan error.
    - Scanner leads TIDAK PERNAH jadi finding otomatis — semua hasil
      berstatus "lead" dan harus dikonfirmasi probe Stage 2 dulu.
    """
    lab_url = _validate_lab_url(lab_url)
    throttle = _resolve_throttle(throttle)
    os.makedirs(audit_dir, exist_ok=True)
    started = datetime.now()
    t0 = time.time()

    names = list(tools) if tools else list(TOOL_DEFS)
    detected = detect_tools(names)

    # --- WPScan auto-skip (spec #8): cek token di awal Stage 3. -------
    # Token dari env WPSCAN_TOKEN atau file config tool; bila tidak ada,
    # wpscan dilewati dengan satu baris catatan (bukan error, bukan
    # prompt loop). Free tier WPScan hanya 25 request/hari — jangan
    # buang kuota dengan percobaan tanpa token.
    wpscan_token = _resolve_wpscan_token()
    wpscan_skipped_no_token = ("wpscan" in names and not wpscan_token)

    # --- Langkah baru (spec update #6, best-effort): panen wordlist ---
    # Bila static_summary membawa root_dir plugin, panen token dari
    # kode (route REST, aksi AJAX, option, shortcode, field form) untuk
    # dipakai ffuf. Gagal -> wordlist_info None, ffuf pakai fallback
    # biasa; Stage 3 TIDAK PERNAH crash karena langkah ini.
    root_dir = _resolve_root_dir(static_summary, audit_dir)
    wordlist_info = None
    harvested_wordlist = None
    if root_dir:
        try:
            from . import wordlists as wordlists_mod
            wordlist_info = wordlists_mod.harvest_wordlist(
                root_dir, audit_dir=audit_dir)
            if wordlist_info.get("count"):
                harvested_wordlist = wordlist_info["path"]
        except Exception as exc:  # best-effort: catat, lanjut tanpa panen
            wordlist_info = {"count": 0, "path": None, "sources": {},
                             "error": "panen wordlist gagal: %s" % exc}

    results = []
    all_leads = []
    for name in names:
        info = detected.get(name, {})
        if not info.get("available"):
            results.append({
                "tool": name, "status": "skipped",
                "reason": info.get("reason") or "tidak tersedia",
                "duration_seconds": 0.0, "command": None,
                "returncode": None, "output_excerpt": "", "leads": [],
            })
            continue

        # --- Bangun perintah per tool (ringan, lab-only) ----------------
        # Lab localhost = TANPA rate limit (spec #8). Throttling hanya
        # aktif bila throttle=True (lab remote via --allow-remote-lab).
        argv = None
        skip_reason = None
        if name == "wpscan" and wpscan_skipped_no_token:
            skip_reason = WPSCAN_NO_TOKEN_NOTE
        elif name == "wpscan":
            argv = _run_wpscan(lab_url, info, static_summary,
                               throttle=throttle, token=wpscan_token)
        elif name == "nuclei":
            argv = _run_nuclei(lab_url, info, throttle=throttle)
        elif name == "ffuf":
            argv = _run_ffuf(lab_url, info, static_summary, audit_dir,
                             wordlist=harvested_wordlist,
                             throttle=throttle)
        elif name == "semgrep":
            # semgrep memindai KODE plugin (root_dir), bukan lab_url.
            argv = _run_semgrep(root_dir)
            if argv is None:
                if root_dir is None:
                    skip_reason = ("dilewati: semgrep butuh root_dir "
                                   "plugin dari static_summary")
                elif _semgrep_ruleset_path() is None:
                    skip_reason = ("dilewati: ruleset "
                                   "data/semgrep-wp.yml tidak ditemukan")
                else:
                    skip_reason = "dilewati: root_dir tidak ditemukan"
        elif name == "sqlmap":
            if not suspected_sqli:
                skip_reason = ("dilewati: sqlmap hanya jalan bila ada "
                               "suspected_sqli (URL+parameter dari "
                               "temuan statis)")
            else:
                argv = _run_sqlmap(suspected_sqli)
                if argv is None:
                    skip_reason = ("dilewati: suspected_sqli tidak "
                                   "lengkap (butuh url + parameter)")
        else:
            argv = _run_light(name, lab_url, audit_dir)
            if argv is None:
                skip_reason = "dilewati: tidak relevan untuk target ini"

        if skip_reason:
            results.append({
                "tool": name, "status": "skipped", "reason": skip_reason,
                "duration_seconds": 0.0, "command": None,
                "returncode": None, "output_excerpt": "", "leads": [],
            })
            continue

        # --- Jalankan satu tool, parse output jadi leads ------------------
        returncode, stdout, stderr, duration = _run_tool(
            name, argv, timeout=DEFAULT_TOOL_TIMEOUT)
        output = (stdout or "") + ("\n" + stderr if stderr else "")
        # ffuf (-s, -of json) menulis hasil ke FILE stage3-ffuf.json,
        # bukan stdout — baca file itu untuk parsing bila ada.
        if name == "ffuf":
            ffuf_out = os.path.join(audit_dir, "stage3-ffuf.json")
            try:
                with open(ffuf_out, "r", encoding="utf-8") as fh:
                    file_output = fh.read()
                if file_output.strip():
                    output = file_output
            except OSError:
                pass
        parser = _PARSERS.get(name, _parse_generic)
        try:
            leads = parser(name, lab_url, output)
        except Exception as exc:  # parser tidak boleh menggagalkan stage
            leads = []
            output += "\n[stage3] parser %s gagal: %s" % (name, exc)
        if returncode == 124:
            status = "timeout"
            reason = ("timeout setelah %d detik (maks %d)"
                      % (DEFAULT_TOOL_TIMEOUT, MAX_TOOL_TIMEOUT))
        elif returncode == 127:
            status = "error"
            reason = "tool tidak ditemukan saat dijalankan"
        elif returncode != 0 and not leads:
            # Banyak scanner keluar non-zero saat menemukan sesuatu ATAU
            # saat gagal — bila tidak ada lead yang bisa diparse, catat
            # sebagai error supaya tidak disangka bersih.
            status = "error"
            reason = "keluar dengan kode %d" % returncode
        else:
            status = "completed"
            reason = None
        all_leads.extend(leads)
        results.append({
            "tool": name, "status": status, "reason": reason,
            "duration_seconds": round(duration, 2),
            # Token (mis. WPSCAN_TOKEN) disamarkan sebelum disimpan.
            "command": _redact_argv(argv), "returncode": returncode,
            "output_excerpt": output[:MAX_OUTPUT_EXCERPT],
            "leads": leads,
        })

    # --- Langkah baru (spec update #6, best-effort): audit dep JS ------
    # Bila root_dir diketahui, periksa library JS vendored via OSV API
    # (deps.py). Tiap vuln OSV = 1 lead. Gagal/tanpa jaringan -> catat
    # di stage3.json sebagai skipped, BUKAN crash. Bukan tool scanner
    # jaringan lab — tidak memindai lab_url, hanya membaca kode + OSV.
    deps_info = None
    if root_dir:
        try:
            from . import deps as deps_mod
            deps_result = deps_mod.audit_js_deps(root_dir)
            deps_leads = deps_mod.deps_to_leads(deps_result, lab_url)
            deps_info = {
                "libraries": deps_result.get("libraries") or [],
                "vulns_found": len(deps_result.get("vulns") or []),
                "error": deps_result.get("error"),
            }
            if deps_result.get("error"):
                results.append({
                    "tool": "deps-osv", "status": "skipped",
                    "reason": deps_result["error"],
                    "duration_seconds": 0.0, "command": None,
                    "returncode": None, "output_excerpt": "",
                    "leads": [],
                })
            else:
                all_leads.extend(deps_leads)
                results.append({
                    "tool": "deps-osv", "status": "completed",
                    "reason": None, "duration_seconds": 0.0,
                    "command": ["osv-api-query", "npm"],
                    "returncode": 0, "output_excerpt": "",
                    "leads": deps_leads,
                })
        except Exception as exc:  # best-effort: catat, lanjut
            deps_info = {"libraries": [], "vulns_found": 0,
                         "error": "audit dep JS gagal: %s" % exc}
            results.append({
                "tool": "deps-osv", "status": "skipped",
                "reason": deps_info["error"],
                "duration_seconds": 0.0, "command": None,
                "returncode": None, "output_excerpt": "", "leads": [],
            })

    finished = datetime.now()
    data = {
        "lab_url": lab_url,
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": finished.isoformat(timespec="seconds"),
        "duration_seconds": round(time.time() - t0, 2),
        "throttle": throttle,
        "wpscan_skipped_no_token": wpscan_skipped_no_token,
        "tools": detected,
        "results": results,
        "leads": all_leads,
        # Langkah baru spec update #6 (best-effort, boleh None).
        "wordlist": wordlist_info,
        "deps": deps_info,
        "counts": {
            "tools_available": sum(1 for i in detected.values()
                                   if i.get("available")),
            "tools_skipped": sum(1 for r in results
                                 if r["status"] == "skipped"),
            "leads_total": len(all_leads),
            "leads_by_tool": dict(
                {
                    name: len([l for l in all_leads if l["tool"] == name])
                    for name in names
                },
                **({"deps-osv": len(
                    [l for l in all_leads if l["tool"] == "deps-osv"])}
                   if any(l["tool"] == "deps-osv" for l in all_leads)
                   else {})),
        },
        "_notes": ("Stage 3 hanya menghasilkan LEADS dari scanner. "
                   "Scanner leads are NOT findings — confirm with a "
                   "Stage 2 probe first. Lead hanya boleh jadi finding "
                   "bila probe Stage 2 mengonfirmasinya di lab."),
    }
    with open(os.path.join(audit_dir, "stage3.json"), "w",
              encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    return data


# ---------------------------------------------------------------------------
# Snippet wiring argparse untuk koordinator (cli.py)
# ---------------------------------------------------------------------------
# Tempel di build_parser() (cli.py), setelah parser.add_argument("--out"...):
#
#     parser.add_argument("--stage3", action="store_true",
#                         help="jalankan Stage 3 (scanner eksternal, "
#                              "leads only) setelah dynamic")
#     parser.add_argument("--stage3-tools", default=None,
#                         help="daftar tool Stage 3 dipisah koma, mis. "
#                              "wpscan,nuclei (default: semua yang ada)")
#
# Tempel di run_full_audit(), setelah Tahap 4 (dynamic), sebelum Tahap 5:
#
#     # --- Tahap 4b: Stage 3 (scanner eksternal, leads only) -------------
#     if getattr(opts, "stage3", False) and not opts.static_only:
#         try:
#             from . import stage3 as stage3_mod
#             log_step(log_path, "stage3: scanner eksternal ke lab %s ..."
#                      % lab_url)
#             tools = None
#             if getattr(opts, "stage3_tools", None):
#                 tools = [t.strip() for t in
#                          opts.stage3_tools.split(",") if t.strip()]
#             suspected = None
#             for f in (static_data or {}).get("findings", []):
#                 if f.get("kind") in ("sink-sql", "sqli"):
#                     suspected = {"url": lab_url, "parameter": "id"}
#                     break
#             stage3_data = stage3_mod.run_stage3(
#                 lab_url, out_dir, static_summary=static_data,
#                 suspected_sqli=suspected, tools=tools)
#             log_step(log_path, "stage3 selesai: %d leads dari %d tool"
#                      % (stage3_data["counts"]["leads_total"],
#                         stage3_data["counts"]["tools_available"]))
#         except ImportError:
#             log_step(log_path, "stage3 DILEWATI: modul wpaudit.stage3 "
#                      "belum tersedia")
#         except Exception as exc:
#             log_step(log_path, "stage3 GAGAL: %s" % exc)
#
# Tempel juga perintah mandiri di main() via _split_command() (opsional):
#   wp-audit stage3 --out DIR [--lab-url URL] [--tools wpscan,nuclei]
#   -> stage3_mod.run_stage3(lab_url, out_dir, tools=tools)
#   -> print ringkasan leads + exit 0.


if __name__ == "__main__":
    import sys
    # Tes cepat manual (VM-only): python3 -m wpaudit.stage3 <lab_url> <dir>
    url = sys.argv[1] if len(sys.argv) > 1 else config.LAB_URL
    out = sys.argv[2] if len(sys.argv) > 2 else "audits/stage3-manual"
    data = run_stage3(url, out)
    print("Stage 3: %d leads, %d tool tersedia, %d dilewati"
          % (data["counts"]["leads_total"],
             data["counts"]["tools_available"],
             data["counts"]["tools_skipped"]))
    for lead in data["leads"]:
        print("  [%s] %s (probe: %s)" % (lead["tool"], lead["title"],
                                         lead["needs_probe"]))
