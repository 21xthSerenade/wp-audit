"""wp-audit — threat-model card per plugin (STUB v1.1).

DESAIN (belum diimplementasikan — target v1.1):
    `wp-audit threatmodel <slug>` membaca hasil static.analyze() lalu
    menyusun satu kartu threat model untuk plugin itu:

    - Trust boundaries: mana kode yang jalan sebagai admin vs sebagai
      pengguna biasa (entry point per role: unauthenticated, subscriber,
      contributor, admin), dan di mana batas itu ditembus (mis. AJAX
      nopriv yang menyentuh option admin).
    - Roles: peran terendah yang bisa mencapai tiap entry point.
    - Data flows: aliran data dari input user ($_GET/$_POST/REST body)
      ke sink berbahaya (echo, $wpdb->query, move_uploaded_file,
      update_option) — diringkas dari sinks + entry_points static.json.
    - Crown jewels: aset paling berharga di plugin itu — options yang
      menyimpan token/kunci (mis. *_api_key, *_secret, *_token),
      file upload, dan kemampuan admin (edit_plugins, install_plugins)
      yang bisa dicapai lewat handler plugin.

    Output: satu bagian di report.md + file threat-model.md di audit_dir.

    Fungsi build_threat_model() di bawah dengan sengaja melempar
    NotImplementedError("v1.1") — JANGAN pura-pura mengembalikan kartu
    kosong atau kartu palsu. cmd_threatmodel() mencetak pesan v1.1 dan
    mengembalikan exit code 2.
"""

# v1.1 — belum diimplementasikan.


def build_threat_model(root_dir):
    """Bangun threat-model card dari kode plugin di `root_dir`.

    v1.1 — belum diimplementasikan.
    """
    raise NotImplementedError(
        "v1.1 — threat-model card belum diimplementasikan")


def cmd_threatmodel(args):
    """Handler CLI `wp-audit threatmodel <slug>` (stub v1.1)."""
    print("v1.1 — threat-model card belum diimplementasikan "
          "(wp-audit threatmodel)")
    return 2


if __name__ == "__main__":
    import sys
    sys.exit(cmd_threatmodel(sys.argv[1:]))
