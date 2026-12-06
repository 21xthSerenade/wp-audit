"""sessions.py — cookie jar per role + auto re-login + isolasi sesi.

Satu jar per role/username, supaya sesi Subscriber tidak tercampur dengan
sesi Customer atau Admin saat probe differential/control pair dijalankan.
Dipakai probes.py (cookies per role) dan chains.py (konteks korban admin).

Aturan:
- JANGAN PERNAH raise karena satu role gagal — kembalikan None dan catat
  alasannya di self.errors[role]. Pemanggil yang memutuskan lanjut/tidak.
- JANGAN login ulang bila jar masih ada dan masih mengandung cookie
  wordpress_logged_in yang belum kedaluwarsa (cek isi file jar).
- Lab-only: semua login lewat lab.wp_login (yang menolak non-localhost).
"""

import os
import time

try:
    from .lab import wp_login, ensure_user
except Exception:  # pragma: no cover - lab belum bisa diimpor
    def wp_login(*args, **kwargs):
        raise RuntimeError("lab.wp_login tidak tersedia")

    def ensure_user(*args, **kwargs):
        raise RuntimeError("lab.ensure_user tidak tersedia")


def _jar_path_for(cookie_dir, username):
    """Path jar mengikuti konvensi lab.wp_login: cookies-<user>.txt."""
    return os.path.join(cookie_dir, "cookies-%s.txt" % username)


def _cookie_not_expired(jar_path, cookie_name="wordpress_logged_in"):
    """True bila file jar mengandung cookie bernama cookie_name yang belum
    kedaluwarsa. Format jar Mozilla: tiap baris cookie punya kolom
    expires (kolom ke-5, epoch). Bila baris tidak bisa diparse, anggap
    cookie masih berlaku bila namanya ada (fallback jujur — login ulang
    tetap terjadi bila WP menolak cookie itu nanti)."""
    try:
        with open(jar_path, "r", errors="replace") as handle:
            content = handle.read()
    except OSError:
        return False
    if cookie_name not in content:
        return False
    now = int(time.time())
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) >= 7 and fields[5] == cookie_name:
            try:
                expires = int(fields[4])
            except ValueError:
                return True  # expiry tidak bisa dibaca — anggap masih ada
            if expires == 0:
                return True  # session cookie (tanpa expiry)
            return expires > now
    # nama cookie ada tapi barisnya tidak terparse sebagai format Mozilla —
    # anggap masih login (verifikasi akhir tetap di tangan WP saat dipakai)
    return True


class SessionStore:
    """Simpan cookie jar per role. Satu instance = satu lab."""

    def __init__(self, lab_url, cookie_dir):
        self.lab_url = lab_url
        self.cookie_dir = cookie_dir
        self.errors = {}   # role -> alasan kegagalan terakhir
        self._jars = {}    # role -> path jar terakhir yang berhasil
        self._admin_jar = None

    def set_admin_jar(self, jar):
        """Set jar admin (dipakai ensure_role untuk membuat user baru)."""
        self._admin_jar = jar
        return jar

    def is_logged_in(self, jar_path):
        """True bila file jar ada dan mengandung cookie wordpress_logged_in
        yang belum kedaluwarsa. False untuk jar yang tidak ada/rusak."""
        if not jar_path or not os.path.exists(str(jar_path)):
            return False
        return _cookie_not_expired(str(jar_path))

    def get_jar(self, role, username, password):
        """Kembalikan path jar untuk (role, username).

        Login via lab.wp_login HANYA bila jar belum ada atau cookie
        wordpress_logged_in-nya sudah tidak ada/kedaluwarsa. Bila login
        gagal (lab mati, password salah, user belum ada) -> None dan
        alasan dicatat di self.errors[role]. TIDAK PERNAH raise.
        """
        role = str(role or "").strip().lower()
        jar_path = _jar_path_for(self.cookie_dir, username)
        if self.is_logged_in(jar_path):
            self._jars[role] = jar_path
            return jar_path
        try:
            jar_path = wp_login(self.lab_url, username, password,
                                self.cookie_dir)
        except Exception as exc:
            self.errors[role] = ("login gagal untuk user %r: %s"
                                 % (username, exc))
            return None
        if not self.is_logged_in(jar_path):
            self.errors[role] = ("login tampak berhasil tapi cookie "
                                 "wordpress_logged_in tidak ditemukan di "
                                 "jar %r" % jar_path)
            return None
        self.errors.pop(role, None)
        self._jars[role] = jar_path
        return jar_path

    def ensure_role(self, role, username, password):
        """Kembalikan path jar untuk role; buat user dummy bila perlu.

        Alur: coba get_jar dulu (reuse bila sudah login). Bila gagal dan
        admin jar sudah diset via set_admin_jar, buat user via
        lab.ensure_user lalu coba login sekali lagi. Bila admin jar belum
        diset, user tidak bisa dibuat — kembalikan None + alasan.
        TIDAK PERNAH raise.
        """
        role = str(role or "").strip().lower()
        jar = self.get_jar(role, username, password)
        if jar:
            return jar
        if not self._admin_jar:
            self.errors[role] = ("user %r belum ada / login gagal dan "
                                 "admin jar belum diset — panggil "
                                 "set_admin_jar dulu supaya user bisa "
                                 "dibuat" % username)
            return None
        try:
            ensure_user(self.lab_url, self._admin_jar, username, role,
                        password)
        except Exception as exc:
            self.errors[role] = ("gagal membuat user %r (role %s): %s"
                                 % (username, role, exc))
            return None
        # user dibuat (atau sudah ada) — coba login sekali lagi
        jar = self.get_jar(role, username, password)
        if jar:
            return jar
        if role not in self.errors:
            self.errors[role] = ("login tetap gagal setelah user %r dibuat"
                                 % username)
        return None

    def invalidate(self, role):
        """Hapus jar role supaya login berikutnya login ulang dari nol.
        Kembalikan True bila ada file yang dihapus, False bila tidak ada."""
        role = str(role or "").strip().lower()
        jar_path = self._jars.pop(role, None)
        removed = False
        if jar_path and os.path.exists(jar_path):
            try:
                os.unlink(jar_path)
                removed = True
            except OSError as exc:
                self.errors[role] = "gagal menghapus jar %r: %s" % (jar_path, exc)
                return False
        return removed

    def jars(self):
        """Dict role -> path jar yang saat ini tersimpan (salinan)."""
        return dict(self._jars)


if __name__ == "__main__":
    import sys
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
    store = SessionStore(url, "/tmp/wp-audit-cookies")
    print("is_logged_in(jar palsu):",
          store.is_logged_in("/tmp/wp-audit-cookies/cookies-tidakada.txt"))
    print("get_jar(lab mati):",
          store.get_jar("subscriber", "labsub", "labsub-dummy"))
    print("errors:", store.errors)
