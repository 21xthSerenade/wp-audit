"""fuzz.py — STUB v1.1 (P2): fuzzing sistematis ala ffuf — BELUM DIIMPLEMENTASI.

STATUS JUJUR: modul ini HANYA berisi perencanaan (plan_fuzz, nyata) dan
desain. Fungsi eksekusi fuzz_rest() / fuzz_ajax() / fuzz_params() sengaja
melempar NotImplementedError("v1.1 — stub"). Jangan klaim fuzzing sudah
jalan sebelum fungsi-fungsi itu ditulis dan dites di lab.

Desain (target v1.1)
--------------------
Gaya ffuf: satu wordlist -> banyak request, tapi dibatasi ketat karena
targetnya lab lokal WordPress, bukan situs live.

1. Sumber target — SELALU dari static.json (bukan tebakan):
   - entry_points type "rest"     -> GET/POST /wp-json/<namespace>/<route>
   - entry_points type "ajax-*"   -> POST /wp-admin/admin-ajax.php?action=<nama>
   - entry_points type "admin-post*" -> POST /wp-admin/admin-post.php?action=<nama>
   - sinks di file yang sama      -> petunjuk kelas payload
     (sink-sql -> payload SQLi, sink-echo -> XSS, sink-unserialize -> PHP
     object injection, sink-upload -> nama file / ekstensi).

2. Sumber wordlist — file lokal di data/wordlists/ (BELUM ADA di repo):
   - params.txt    — nama parameter umum WP (id, post_id, user_id, file, ...)
   - sqli.txt      — payload SQLi klasik (' OR 1=1 --, UNION SELECT, ...)
   - xss.txt       — payload XSS (<script>, "><img onerror=...>, ...)
   - traversal.txt — ../, ..%2f, /etc/passwd, ...
   - filenames.txt — ekstensi & nama file untuk upload (shell.php, .htaccess)
   Wordlist TIDAK diunduh otomatis dari internet — Arief yang menambahkan
   file-nya ke data/wordlists/, atau tool memakai daftar bawaan kecil yang
   ditulis eksplisit di kode (bukan hasil generate AI saat runtime).

3. Batas keamanan (lab-only, wajib):
   - lab_url HARUS localhost (config.LOCAL_HOSTS) — sama seperti probes.py.
   - Maksimum MAX_REQUESTS_PER_MINUTE request/menit (default 60) — jeda
     antar request, jangan banjiri lab sendiri sampai MariaDB/PHP macet.
   - Maksimum MAX_REQUESTS_PER_TARGET per target (default 200) — berhenti
     bila sudah cukup bukti, jangan brute force tanpa ujung.
   - Hanya role unauthenticated / subscriber / customer (sesuai aturan
     hunt Arief) — tidak pernah memakai kredensial admin untuk fuzzing.
   - Satu request per panggilan (pola utils.run_curl / probes.run_probe),
     bukan script berisi banyak payload sekaligus.
   - Hasil yang menarik (status berubah, panjang respons berubah drastis,
     kata kunci error) dicatat ke dynamic.json sebagai kandidat — BUKAN
     otomatis dianggap temuan; tetap butuh konfirmasi manual / probe
     lanjutan seperti biasa.

4. Alur v1.1 yang direncanakan:
   plan_fuzz(static.json)          -> FuzzPlan (sudah nyata di v1.0)
   fuzz_rest(lab_url, plan, ...)   -> jalankan target REST (TODO v1.1)
   fuzz_ajax(lab_url, plan, ...)   -> jalankan target AJAX (TODO v1.1)
   fuzz_params(lab_url, plan, ...) -> fuzz nama parameter (TODO v1.1)

Contoh FuzzPlan (hasil plan_fuzz untuk plugin dengan 1 route REST):
    {
      "version": "v1.1-stub-plan",
      "generated_at": "2026-12-06T...",
      "targets": [
        {
          "kind": "rest",
          "method": "GET",
          "route": "/wp-json/myplugin/v1/items",
          "role": "unauthenticated",
          "file": "includes/api.php",
          "line": 42,
          "params": ["id"],
          "payload_classes": ["idor", "sqli"],
          "wordlist": "data/wordlists/params.txt",
          "max_requests": 200
        },
        {
          "kind": "ajax",
          "method": "POST",
          "action": "myplugin_save",
          "url": "/wp-admin/admin-ajax.php?action=myplugin_save",
          "role": "subscriber",
          "file": "includes/ajax.php",
          "line": 17,
          "params": [],
          "payload_classes": ["missing-nonce", "missing-cap-check"],
          "wordlist": "data/wordlists/params.txt",
          "max_requests": 200
        }
      ],
      "wordlists_needed": ["data/wordlists/params.txt"],
      "limits": {"max_requests_per_minute": 60,
                 "max_requests_per_target": 200},
      "notes": ["..."]
    }

Catatan: plan_fuzz TIDAK mengirim request apa pun — hanya menyusun
rencana dari static.json. Aman dijalankan di mana saja (VM-only).
"""

import datetime
import json
import os

# Batas keamanan fuzzing (lihat docstring modul). Jangan naikkan tanpa
# alasan — lab Arief jalan di HP (Termux), gampang macet bila dibanjiri.
MAX_REQUESTS_PER_MINUTE = 60
MAX_REQUESTS_PER_TARGET = 200

# Direktori wordlist (relatif terhadap root repo). File-nya BELUM ADA —
# plan_fuzz hanya MENYEBUT nama file yang dibutuhkan, bukan membacanya.
WORDLIST_DIR = os.path.join("data", "wordlists")
WORDLIST_PARAMS = os.path.join(WORDLIST_DIR, "params.txt")
WORDLIST_SQLI = os.path.join(WORDLIST_DIR, "sqli.txt")
WORDLIST_XSS = os.path.join(WORDLIST_DIR, "xss.txt")
WORDLIST_TRAVERSAL = os.path.join(WORDLIST_DIR, "traversal.txt")
WORDLIST_FILENAMES = os.path.join(WORDLIST_DIR, "filenames.txt")

# Kelas payload yang dipakai untuk tiap jenis sink (petunjuk, bukan bukti).
# Dipakai plan_fuzz untuk menandai target dengan kelas yang relevan.
_SINK_TO_PAYLOADS = {
    "sink-sql": ["sqli"],
    "sink-echo": ["xss"],
    "sink-unserialize": ["php-object-injection"],
    "sink-upload": ["upload-bypass"],
    "sink-include": ["lfi", "traversal"],
    "sink-eval": ["code-injection"],
    "sink-redirect": ["open-redirect"],
}

# Parameter umum WordPress yang layak dicoba bila static.json tidak
# menyebut nama parameter eksplisit (daftar kecil, eksplisit, lab-only).
_COMMON_PARAMS = ["id", "post_id", "user_id", "file", "path", "url",
                  "page", "action", "nonce", "post", "term_id"]


def _load_static(static_json):
    """Terima dict static.json atau path file-nya. Kembalikan dict."""
    if isinstance(static_json, dict):
        return static_json
    if isinstance(static_json, str):
        with open(static_json, "r", encoding="utf-8") as handle:
            return json.load(handle)
    raise TypeError("static_json harus dict atau path file JSON, "
                    "bukan %r" % type(static_json).__name__)


def _payload_classes_for_file(static_data, filename):
    """Kelas payload dari sink yang ditemukan di file yang sama."""
    classes = set()
    for sink in static_data.get("sinks", []):
        if sink.get("file") == filename:
            classes.update(_SINK_TO_PAYLOADS.get(sink.get("kind"), []))
    return sorted(classes)


def _params_for_entry(static_data, entry):
    """Tebak parameter relevan: sink di file yang sama -> pakai daftar umum.

    static.json saat ini tidak menyimpan nama parameter per entry point,
    jadi plan hanya menandai parameter umum yang layak dicoba — fuzz_params
    v1.1 nanti yang menguji satu per satu dan mencatat mana yang dikenali
    endpoint (respons berubah).
    """
    if _payload_classes_for_file(static_data, entry.get("file")):
        return list(_COMMON_PARAMS)
    return []


def plan_fuzz(static_json):
    """Susun rencana fuzz dari static.json — TANPA mengirim request.

    Mengembalikan dict FuzzPlan (lihat contoh di docstring modul):
    daftar target REST/AJAX/admin-post + parameter + kelas payload +
    wordlist yang dibutuhkan + batas rate limit. Bila static.json tidak
    punya entry point sama sekali, targets kosong dan notes menjelaskan
    kenapa (bukan rencana palsu).
    """
    static_data = _load_static(static_json)
    targets = []
    wordlists_needed = set()
    for entry in static_data.get("entry_points", []):
        kind = entry.get("type", "")
        name = entry.get("name", "")
        filename = entry.get("file", "")
        role = entry.get("role", "unauthenticated")
        payload_classes = _payload_classes_for_file(static_data, filename)
        params = _params_for_entry(static_data, entry)
        base = {
            "role": role,
            "file": filename,
            "line": entry.get("line"),
            "params": params,
            "payload_classes": payload_classes,
            "wordlist": WORDLIST_PARAMS,
            "max_requests": MAX_REQUESTS_PER_TARGET,
        }
        if kind == "rest":
            # name untuk REST biasanya "namespace/route" (lihat static.py).
            route = name if name.startswith("/") else "/" + name
            targets.append(dict(base, kind="rest", method="GET",
                                route="/wp-json" + route))
            wordlists_needed.add(WORDLIST_PARAMS)
        elif kind in ("ajax-auth", "ajax-nopriv"):
            targets.append(dict(
                base, kind="ajax", method="POST", action=name,
                url="/wp-admin/admin-ajax.php?action=" + name,
                payload_classes=sorted(set(payload_classes)
                                       | {"missing-nonce",
                                          "missing-cap-check"})))
            wordlists_needed.add(WORDLIST_PARAMS)
        elif kind in ("admin-post", "admin-post-nopriv", "admin-action"):
            targets.append(dict(
                base, kind="admin-post", method="POST", action=name,
                url="/wp-admin/admin-post.php?action=" + name,
                payload_classes=sorted(set(payload_classes)
                                       | {"missing-nonce",
                                          "missing-cap-check"})))
            wordlists_needed.add(WORDLIST_PARAMS)
        else:
            # Entry point jenis lain (mis. "init") — bukan target fuzz
            # langsung, tapi dicatat supaya tidak hilang diam-diam.
            targets.append(dict(base, kind="other-" + kind, method="?",
                                note="bukan target fuzz langsung"))
    notes = []
    if not targets:
        notes.append("static.json tidak memuat entry point — tidak ada "
                     "target fuzz. Jalankan audit statis dulu / plugin ini "
                     "tidak mengekspos REST/AJAX/admin-post.")
    if wordlists_needed:
        notes.append(
            "Wordlist yang dibutuhkan belum ada di repo (%s) — buat file "
            "di data/wordlists/ sebelum menjalankan fuzz v1.1."
            % ", ".join(sorted(wordlists_needed)))
    notes.append("STUB v1.1: rencana ini belum dieksekusi — fuzz_rest / "
                 "fuzz_ajax / fuzz_params masih NotImplementedError.")
    return {
        "version": "v1.1-stub-plan",
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "targets": targets,
        "wordlists_needed": sorted(wordlists_needed),
        "limits": {"max_requests_per_minute": MAX_REQUESTS_PER_MINUTE,
                   "max_requests_per_target": MAX_REQUESTS_PER_TARGET},
        "notes": notes,
    }


def fuzz_rest(lab_url, plan, cookies=None):
    """TODO v1.1 — STUB: jalankan fuzz terhadap target REST di plan.

    Rencana: untuk tiap target kind "rest", kirim request satu per satu
    (run_probe / run_curl), variasikan parameter dari wordlist params.txt
    + payload per kelas, patuhi MAX_REQUESTS_PER_MINUTE, catat respons
    yang anomali. Saat ini sengaja belum diimplementasikan.
    """
    raise NotImplementedError(
        "v1.1 — stub: fuzz_rest() belum diimplementasikan. Jalankan "
        "plan_fuzz() dulu untuk melihat rencana, lalu tunggu v1.1.")


def fuzz_ajax(lab_url, plan, cookies=None):
    """TODO v1.1 — STUB: jalankan fuzz terhadap target AJAX di plan.

    Rencana: POST ke admin-ajax.php?action=<nama> per target kind "ajax",
    variasikan parameter + payload, patuhi rate limit, catat anomali.
    Saat ini sengaja belum diimplementasikan.
    """
    raise NotImplementedError(
        "v1.1 — stub: fuzz_ajax() belum diimplementasikan. Jalankan "
        "plan_fuzz() dulu untuk melihat rencana, lalu tunggu v1.1.")


def fuzz_params(lab_url, plan, cookies=None):
    """TODO v1.1 — STUB: fuzz nama parameter (parameter discovery).

    Rencana: untuk tiap target, coba satu per satu nama parameter dari
    wordlist params.txt (nilai dummy yang tidak berbahaya, mis. "1"),
    bandingkan respons dengan baseline tanpa parameter — parameter yang
    mengubah respons dicatat sebagai "dikenali endpoint". Saat ini sengaja
    belum diimplementasikan.
    """
    raise NotImplementedError(
        "v1.1 — stub: fuzz_params() belum diimplementasikan. Jalankan "
        "plan_fuzz() dulu untuk melihat rencana, lalu tunggu v1.1.")


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else None
    if not path:
        print("pemakaian: python -m wpaudit.fuzz <static.json>")
        sys.exit(2)
    print(json.dumps(plan_fuzz(path), indent=2, ensure_ascii=False))
