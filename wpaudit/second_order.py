"""Pelacak second-order: petakan write sink -> read sink per nama key.

Gagasan: serangan second-order terjadi bila nilai yang ditulis peran rendah
di satu tempat dibaca/dieksekusi mentah di tempat lain (konteks berbeda).
Modul ini memetakan kedua ujungnya dari kode, lalu merangkai CHAIN bila
write dan read memakai NAMA KEY/META YANG SAMA.

Write sink (nilai masuk):
    update_user_meta / add_user_meta, update_option / add_option,
    update_post_meta / add_post_meta, set_transient / set_site_transient.
Read/execution sink (nilai dipakai):
    render layar admin (echo/print get_user_meta/get_option/get_post_meta),
    wp_mail (nilai masuk template email), export (fputcsv / respons REST),
    do_shortcode pada nilai tersimpan.

Preseden: All in One SEO display_name -> breadcrumb label; Duplicate Post
check-changes diff (canary PRIVATE-CANARY-789 bocor setelah post jadi privat).

Semua fungsi MURNI (baca file lokal saja, tanpa jaringan/lab). Chain yang
ditemukan berstatus KANDIDAT: nama key yang sama belum tentu aliran data yang
sama (false positive mungkin) \u2014 buktikan di lab dengan canary dari
data/canaries.json kelas second-order sebelum dijadikan temuan.

Python 3.8+ stdlib saja. Komentar Bahasa Indonesia.
"""

import json
import os
import re

# --- Write sink: (nama fungsi, posisi argumen key, kind) ---
# update_user_meta(user_id, key, value): key = argumen ke-2.
# update_option(key, value) / set_transient(key, value): key = argumen ke-1.
_WRITE_FUNCS = (
    ("update_user_meta", 2, "user-meta"),
    ("add_user_meta", 2, "user-meta"),
    ("update_option", 1, "option"),
    ("add_option", 1, "option"),
    ("update_site_option", 1, "site-option"),
    ("update_post_meta", 2, "post-meta"),
    ("add_post_meta", 2, "post-meta"),
    ("set_transient", 1, "transient"),
    ("set_site_transient", 1, "transient"),
)

# --- Read sink: (nama fungsi, posisi argumen key, kind dasar) ---
_READ_FUNCS = (
    ("get_user_meta", 2, "user-meta"),
    ("get_option", 1, "option"),
    ("get_site_option", 1, "site-option"),
    ("get_post_meta", 2, "post-meta"),
    ("get_transient", 1, "transient"),
    ("get_site_transient", 1, "transient"),
)

# Pola pemakaian read sink di konteks eksekusi (menentukan kind read).
_ECHO_RE = re.compile(r"\b(echo|print)\b")
_WP_MAIL_RE = re.compile(r"\bwp_mail\s*\(")
_FPUTCSV_RE = re.compile(r"\bfputcsv\s*\(")
_DO_SHORTCODE_RE = re.compile(r"\bdo_shortcode\s*\(")
_RETURN_RE = re.compile(r"^\s*return\b")

# Pola ambil argumen string harfiah ke-N dari pemanggilan fungsi.
# Contoh: update_user_meta( $id, 'my_key', $v ) -> key 'my_key'.
# Key yang bukan string harfiah (variabel/konstanta) dicatat sebagai None
# dan TIDAK dipakai untuk merangkai chain (tidak bisa dicocokkan aman).
_KEY_ARG_RE = re.compile(r"""['"]([^'"]+)['"]""")


def _php_files(root_dir):
    """Kumpulkan semua file .php di bawah root_dir, terurut (deterministik)."""
    hasil = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in ("vendor", "node_modules", ".git"))
        for nama in sorted(filenames):
            if nama.endswith(".php"):
                hasil.append(os.path.join(dirpath, nama))
    return hasil


def _relpath(root_dir, path):
    return os.path.relpath(path, root_dir)


def _extract_key(call_text, arg_pos):
    """Ambil key string harfiah pada posisi argumen ke-arg_pos (1-based).

    call_text = isi kurung pemanggilan fungsi (tanpa kurung luar).
    Argumen dipisah koma secara sederhana (tidak menangani koma di dalam
    string/array bersarang \u2014 keterbatasan yang didokumentasikan; pola
    sederhana seperti update_option('key', $v) terbaca benar).
    Return nama key (str) atau None bila key bukan string harfiah.
    """
    parts = call_text.split(",")
    if len(parts) < arg_pos:
        return None
    m = _KEY_ARG_RE.search(parts[arg_pos - 1])
    return m.group(1) if m else None


def _call_args(line, func_name, start):
    """Ambil isi kurung pemanggilan fungsi mulai dari posisi `start`.

    Menangani kurung bersarang sederhana. Return isi kurung (str) atau ""
    bila kurung tidak berimbang dalam baris ini (pemanggilan multi-baris
    tidak didukung \u2014 dicatat sebagai keterbatasan).
    """
    i = line.find("(", start)
    if i < 0:
        return ""
    depth = 0
    for j in range(i, len(line)):
        if line[j] == "(":
            depth += 1
        elif line[j] == ")":
            depth -= 1
            if depth == 0:
                return line[i + 1:j]
    return ""


def map_write_read_sinks(root_dir):
    """Petakan write sink, read sink, dan chain second-order di kode plugin.

    Membaca semua file .php di bawah ``root_dir`` baris demi baris.

    Returns: dict
        {"writes": [{sink, kind, key, file, line}],
         "reads":  [{sink, kind, key, file, line}],
         "chains": [{write, read, reason}]}
    - "sink": nama fungsi (mis. "update_user_meta", "get_option").
    - "kind": jenis penyimpanan ("user-meta"/"option"/"post-meta"/
      "transient"/"site-option") untuk write; untuk read ditambah konteks
      eksekusi ("admin-render", "email", "export", "shortcode",
      "rest-response", atau "read" bila konteks tidak dikenali).
    - "key": nama key/meta string harfiah, atau None bila dari variabel.
    - "chains": pasangan write+read dengan key SAMA (dan key bukan None),
      beserta "reason" (penjelasan Bahasa Indonesia kenapa pasangan ini
      layak dites di lab).

    Keterbatasan (jujur): pencocokan berbasis NAMA KEY saja \u2014 dua key
    bernama sama di konteks berbeda bisa membentuk chain palsu (false
    positive), dan aliran lewat variabel/konstanta tidak tertangkap (false
    negative). Chain = hipotesis, bukan temuan.
    """
    writes = []
    reads = []
    for path in _php_files(root_dir):
        with open(path, encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        rel = _relpath(root_dir, path)
        for lineno, line in enumerate(lines, start=1):
            for func, arg_pos, kind in _WRITE_FUNCS:
                idx = line.find(func + "(")
                if idx < 0:
                    continue
                args = _call_args(line, func, idx)
                writes.append({
                    "sink": func,
                    "kind": kind,
                    "key": _extract_key(args, arg_pos),
                    "file": rel,
                    "line": lineno,
                })
            for func, arg_pos, kind in _READ_FUNCS:
                idx = line.find(func + "(")
                if idx < 0:
                    continue
                args = _call_args(line, func, idx)
                # Tentukan konteks eksekusi dari baris yang sama.
                if _ECHO_RE.search(line):
                    konteks = "admin-render"
                elif _WP_MAIL_RE.search(line):
                    konteks = "email"
                elif _FPUTCSV_RE.search(line):
                    konteks = "export"
                elif _DO_SHORTCODE_RE.search(line):
                    konteks = "shortcode"
                elif _RETURN_RE.search(line):
                    konteks = "rest-response"
                else:
                    konteks = "read"
                reads.append({
                    "sink": func,
                    "kind": kind + ":" + konteks,
                    "key": _extract_key(args, arg_pos),
                    "file": rel,
                    "line": lineno,
                })

    chains = []
    for w in writes:
        if not w.get("key"):
            continue
        for r in reads:
            if r.get("key") == w["key"]:
                chains.append({
                    "write": w,
                    "read": r,
                    "reason": (
                        "Key '%s' ditulis lewat %s (%s:%d) lalu dibaca lewat "
                        "%s (%s:%d, konteks %s). Bila nilai yang ditulis peran "
                        "rendah dirender/dieksekusi mentah di jalur baca ini, "
                        "ini second-order. Buktikan di lab dengan canary "
                        "(data/canaries.json kelas second-order)."
                        % (w["key"], w["sink"], w["file"], w["line"],
                           r["sink"], r["file"], r["line"], r["kind"])
                    ),
                })
    return {"writes": writes, "reads": reads, "chains": chains}


def run_second_order(audit_dir, root_dir):
    """Jalankan pemetaan second-order dan tulis second_order.json.

    Argumen:
        audit_dir: direktori audit (tempat second_order.json ditulis).
        root_dir: root kode plugin/tema yang dipetakan.

    Returns: dict hasil map_write_read_sinks() (sama dengan isi file).
    File ditulis ke <audit_dir>/second_order.json (dibuat bila belum ada).
    """
    hasil = map_write_read_sinks(root_dir)
    os.makedirs(audit_dir, exist_ok=True)
    path = os.path.join(audit_dir, "second_order.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(hasil, f, indent=2, ensure_ascii=False)
        f.write("\n")
    return hasil


if __name__ == "__main__":
    # Uji cepat manual: python3 -m wpaudit.second_order <root-plugin> [audit-dir]
    import sys

    root = sys.argv[1] if len(sys.argv) > 1 else "."
    hasil = map_write_read_sinks(root)
    print("writes:", len(hasil["writes"]),
          "| reads:", len(hasil["reads"]),
          "| chains:", len(hasil["chains"]))
    for c in hasil["chains"]:
        print(" ", c["write"]["sink"], "->", c["read"]["sink"],
              "| key:", c["write"]["key"])
    if len(sys.argv) > 2:
        run_second_order(sys.argv[2], root)
        print("ditulis:", os.path.join(sys.argv[2], "second_order.json"))
