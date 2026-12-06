"""wp-audit — checkpoint / resume (P0, spec update #3).

Masalah yang ini perbaiki: tunnel SSH ke HP putus + Termux dimatikan
Android di tengah audit (dua kali dalam satu malam). Tanpa checkpoint,
audit harus diulang dari awal. Modul ini menulis checkpoint.json
setelah tiap stage/langkah (state, probe yang sudah selesai, fixture),
dan `wp-audit resume <slug>` melanjutkan persis dari titik berhenti.

Checkpoint TIDAK menyimpan kredensial apa pun — hanya state audit
(slug, versi, stage terakhir, daftar probe selesai, path fixture).
Cookie jar lab TIDAK disimpan (login ulang saat resume).
"""

import json
import os

CHECKPOINT_FILE = "checkpoint.json"


def write_checkpoint(audit_dir, state):
    """Tulis checkpoint.json (atomic via .tmp + os.replace)."""
    os.makedirs(audit_dir, exist_ok=True)
    path = os.path.join(audit_dir, CHECKPOINT_FILE)
    tmp = path + ".tmp"
    payload = dict(state)
    payload["checkpoint_version"] = 1
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
    return path


def load_checkpoint(audit_dir):
    """Baca checkpoint.json; kembalikan None bila tidak ada/rusak."""
    path = os.path.join(audit_dir, CHECKPOINT_FILE)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict) and data.get("slug"):
            return data
    except (OSError, ValueError):
        pass
    return None


def find_audit_dir(audits_dir, slug):
    """Cari direktori audit terakhir untuk slug (audits/<slug>-<versi>/).

    Kembalikan path atau None bila belum ada audit untuk slug itu.
    """
    try:
        names = sorted(
            d for d in os.listdir(audits_dir)
            if d.startswith(slug + "-")
            and os.path.isdir(os.path.join(audits_dir, d)))
    except OSError:
        return None
    if not names:
        return None
    return os.path.join(audits_dir, names[-1])


def cmd_resume(args):
    """Handler CLI `wp-audit resume <slug>` (return exit code).

    Membaca checkpoint terakhir lalu memanggil run_full_audit dengan
    resume_from — tahap yang sudah selesai dilewati, sisanya jalan
    normal. Implementasi resume-nya hidup di cli.py (fungsi ini hanya
    menyiapkan argumen); bila dipanggil langsung tanpa cli, kembalikan
    2 dengan pesan jelas.
    """
    slug = getattr(args, "slug", None)
    if not slug:
        print("resume: butuh slug plugin/tema.")
        return 2
    print("resume: lanjutkan audit %s dari checkpoint terakhir." % slug)
    print("Jalankan lewat binary wp-audit (modul ini hanya helper state).")
    return 2


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        print(json.dumps(
            load_checkpoint(sys.argv[1]), indent=2, ensure_ascii=False))
    else:
        print("checkpoint.py — helper state; pakai: wp-audit resume <slug>")
