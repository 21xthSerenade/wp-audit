"""scope.py — filter scope Patchstack untuk temuan (kode, bukan sekadar data).

Aturan yang ditegakkan di sini (sumber: strict-mode.md + strict_gate.json):
  (a) payment bypass / price tampering OUT di luar mVDP
  (b) private/draft post disclosure OUT di luar mVDP, kecuali
      extremely_sensitive=True
  (c) peran Contributor+ (contributor/author/editor/admin) OUT kecuali
      plugin terkonfirmasi mVDP
  (d) temuan harus membawa field `duplicate_check` (diisi tahap verdict);
      bila kosong -> peringatan "duplicate-check pending"

Dipakai tahap verdict/report sebelum sebuah temuan masuk draf submittable.
Fungsi ini TIDAK menyentuh jaringan dan TIDAK memutuskan submit — keputusan
akhir tetap di tangan Arief.
"""

# Peran yang selalu dalam scope Patchstack standar.
STANDARD_ROLES = {"unauthenticated", "subscriber", "customer"}

# Peran yang butuh mVDP terkonfirmasi (contributor) atau tidak pernah
# dalam scope (author/editor/admin — tidak ada penyerang low-priv).
OUT_OF_SCOPE_ROLES = {"contributor", "author", "editor", "admin"}

# Kata kunci kelas (a): payment bypass / price tampering.
_PAYMENT_KEYWORDS = (
    "payment bypass", "payment-bypass", "price tampering",
    "price-tampering", "membership bypass", "bypass pembayaran",
    "pembayaran", "price manipulation",
)

# Kata kunci kelas (b): private/draft post disclosure.
_PRIVATE_KEYWORDS = (
    "private post", "private-post", "private-post disclosure",
    "draft post", "draft-post", "unpublished course",
    "unpublished post", "private content",
)

# Kunci dict meta/ps yang menandakan mVDP terkonfirmasi.
_MVDP_KEYS = ("mvdp", "mvdP", "mVDP", "has_mvdp", "in_mvdp",
              "mvdp_confirmed")


def is_mvdp(meta, ps):
    """True bila plugin terkonfirmasi anggota mVDP (dari meta atau ps)."""
    for source in (meta, ps):
        if not isinstance(source, dict):
            continue
        for key in _MVDP_KEYS:
            if source.get(key) is True:
                return True
        # Patchstack kadang menulis vdp sebagai string "mVDP"/"mvdp".
        vdp = source.get("vdp")
        if isinstance(vdp, str) and vdp.strip().lower() in ("mvdp", "mvdP"):
            return True
    return False


def _finding_text(finding):
    """Teks kecil (kind + title + hypothesis) untuk pencocokan kata kunci."""
    parts = []
    for key in ("kind", "title", "hypothesis", "description"):
        value = finding.get(key)
        if isinstance(value, str):
            parts.append(value)
    return " ".join(parts).lower()


def scope_check(finding, meta, ps):
    """Nilai scope sebuah temuan.

    Kembalikan {"in_scope": bool, "reason": str} (+ flag tambahan
    "duplicate_check_pending": True bila aturan (d) yang memblokir).
    Urutan cek: (a) payment -> (b) private/draft -> (c) peran -> (d) duplikat.
    """
    finding = finding or {}
    meta = meta or {}
    ps = ps or {}
    mvdp = is_mvdp(meta, ps)
    text = _finding_text(finding)
    role = str(finding.get("role") or "").strip().lower()

    # (a) payment bypass / price tampering — OUT di luar mVDP.
    if any(keyword in text for keyword in _PAYMENT_KEYWORDS):
        if not mvdp:
            return {
                "in_scope": False,
                "reason": ("payment bypass / price tampering di luar mVDP "
                           "(Patchstack tidak memproses kelas ini di luar "
                           "mVDP)"),
            }

    # (b) private/draft post disclosure — OUT di luar mVDP, kecuali
    # temuan ditandai extremely_sensitive (dampak luar biasa, diputuskan
    # manual — default False).
    if any(keyword in text for keyword in _PRIVATE_KEYWORDS):
        if finding.get("extremely_sensitive") is True:
            pass  # lolos aturan (b), lanjut ke cek berikutnya
        elif not mvdp:
            return {
                "in_scope": False,
                "reason": ("private/draft post disclosure di luar mVDP "
                           "(Patchstack tidak memproses kelas ini di luar "
                           "mVDP)"),
            }

    # (c) peran Contributor+ — OUT kecuali mVDP terkonfirmasi.
    if role in OUT_OF_SCOPE_ROLES:
        if not mvdp:
            return {
                "in_scope": False,
                "reason": ("role %s (Contributor+) di luar mVDP — "
                           "Patchstack standar hanya menerima "
                           "Unauthenticated / Subscriber / Customer" % role),
            }

    # (d) duplicate check wajib terisi (diisi tahap verdict). Bila kosong,
    # jangan loloskan diam-diam: kembalikan peringatan sebagai alasan.
    duplicate_check = finding.get("duplicate_check")
    if not duplicate_check:
        return {
            "in_scope": False,
            "reason": ("duplicate-check pending: cek duplikat "
                       "(Patchstack/WPScan/NVD/changelog) belum dijalankan "
                       "atau belum dicatat di finding.duplicate_check"),
            "duplicate_check_pending": True,
        }

    return {
        "in_scope": True,
        "reason": ("dalam scope Patchstack (role %s%s, duplicate check: %s)"
                   % (role or "?",
                      ", mVDP terkonfirmasi" if mvdp else "",
                      duplicate_check)),
    }


def probe_scope(probe, mvdp_confirmed=False):
    """Label scope untuk satu probe dari probe_library.json.

    Kembalikan (scope, scope_reason) dengan scope salah satu dari:
    "in-scope" | "out-of-scope" | "never-submit".
    """
    declared = (probe or {}).get("scope", "in-scope")
    role = str((probe or {}).get("role") or "").strip().lower()
    note = (probe or {}).get("scope_note") or ""

    if declared == "never-submit":
        return "never-submit", note or "kelas never-submit Patchstack"
    if declared == "out-of-scope-mvdp-only" or role in OUT_OF_SCOPE_ROLES:
        if mvdp_confirmed:
            return "in-scope", "mVDP confirmed — in scope"
        return "out-of-scope", "Contributor+ tanpa mVDP"
    return "in-scope", note or "peran Unauthenticated/Subscriber/Customer"


if __name__ == "__main__":
    contoh = {"id": "S1", "kind": "payment-bypass",
              "title": "Unauthenticated payment bypass",
              "role": "unauthenticated", "duplicate_check": "checked"}
    print(scope_check(contoh, {}, {"mvdp": False}))
    print(scope_check(contoh, {}, {"mvdp": True}))
    print(scope_check({"kind": "info-disclosure",
                       "title": "Private post disclosure",
                       "role": "unauthenticated"}, {}, {}))
