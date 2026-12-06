"""wp-audit — bandingkan dua target (STUB v1.1).

DESAIN (belum diimplementasikan — target v1.1):
    `wp-audit compare <slug1> <slug2>` menjawab: dari dua plugin/tema,
    mana yang lebih "sepi" (lebih sedikit hunter yang menggarapnya) dan
    lebih menjanjikan untuk diaudit duluan — tanpa menjalankan audit
    penuh pada keduanya.

    Sinyal yang dipakai (semuanya dari data publik / lokal, tanpa
    menebak):
    - Jumlah instal aktif + tanggal update terakhir (wordpress.org).
    - Riwayat CVE: jumlah CVE, umur CVE terakhir, dan apakah versi
      terbaru sudah menambal semuanya (fetch_cve_history).
    - Ada/tidaknya VDP atau program Patchstack (fetch_patchstack).
    - Skor "kesepian": plugin besar tapi jarang dibahas di writeup /
      sedikit laporan Patchstack publik = lebih sepi.
    - Hasil audit lokal sebelumnya, bila ada (audits/<slug>-*/).

    Output: tabel perbandingan + rekomendasi urutan ("audit X dulu,
    karena ..."), dengan alasan tiap angka — bukan sekadar skor.

    cmd_compare() di bawah dengan sengaja hanya mencetak pesan v1.1 dan
    mengembalikan exit code 2 — JANGAN pura-pura membandingkan dengan
    angka karangan.
"""

# v1.1 — belum diimplementasikan.


def cmd_compare(args):
    """Handler CLI `wp-audit compare <slug1> <slug2>` (stub v1.1)."""
    print("v1.1 — perbandingan target (wp-audit compare) belum "
          "diimplementasikan")
    return 2


if __name__ == "__main__":
    import sys
    sys.exit(cmd_compare(sys.argv[1:]))
