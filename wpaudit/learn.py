"""wp-audit — mode belajar (STUB v1.1).

DESAIN (belum diimplementasikan — target v1.1):
    `wp-audit learn <slug>` menjalankan audit seperti biasa, tapi di
    setiap langkah ia MENJELASKAN dalam Bahasa Indonesia apa yang sedang
    terjadi dan kenapa:

    - Tiap vector di attack matrix: apa kerentanannya, kenapa kelas itu
      berbahaya di WordPress, dan contoh pola kode yang dicari.
    - Tiap probe dinamis: apa yang diuji, respons seperti apa yang
      menandakan rentan vs aman, dan cara membaca hasilnya.
    - Tiap temuan: rantai sebab-akibat (root -> guard -> missing
      condition) dengan bahasa awam, plus apa yang harus dipelajari
      selanjutnya (mis. "baca tentang capability check di WP").

    Tujuannya: Arief belajar taktik sambil menonton log audit berjalan
    (bukan sekadar menerima laporan akhir). Penjelasan memakai data
    yang sudah ada — attack_matrix.json, probe_library.json, dan
    references/audit-checklists.md — tanpa AI dan tanpa API eksternal.

    cmd_learn() di bawah dengan sengaja hanya mencetak pesan v1.1 dan
    mengembalikan exit code 2 — JANGAN pura-pura menjalankan audit
    sambil menjelaskan.
"""

# v1.1 — belum diimplementasikan.


def cmd_learn(args):
    """Handler CLI `wp-audit learn <slug>` (stub v1.1)."""
    print("v1.1 — mode belajar (wp-audit learn) belum diimplementasikan")
    return 2


if __name__ == "__main__":
    import sys
    sys.exit(cmd_learn(sys.argv[1:]))
