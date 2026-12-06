"""sessions.py — cookie jar per role + auto re-login + isolation session.

One jar per role/username, so that session Subscriber not mixed with
session Customer or Admin when probe differential/control pair run.
Used by probes.py (cookies per role) and chains.py (admin victim context).

Rule:
- NEVER raise because one role failed — return None and record
  its reasons in self.errors[role]. Caller that decides continue/not.
- DO NOT log in again if the jar still exists and still contain cookie
  wordpress_logged_in that not yet expired (check contents file jar).
- Lab-only: all logins via lab.wp_login (which rejects non-localhost).
"""

import os
import time

try:
    from .lab import wp_login, ensure_user
except Exception:  # pragma: no cover - lab cannot be imported yet
    def wp_login(*args, **kwargs):
        raise RuntimeError(_t("lab_wp_login_not_available", 'lab.wp_login not available'))

    def ensure_user(*args, **kwargs):
        raise RuntimeError(_t("lab_ensure_user_not_available", 'lab.ensure_user not available'))


try:  # used as a package
    from . import i18n as _i18n
except ImportError:  # used as a standalone module
    _i18n = None


def _t(key, default):
    """Localised user-facing string; English `default` when i18n is absent.

    The catalog entry is used when present; otherwise the English
    default is returned unchanged (output stays identical).
    """
    if _i18n is not None:
        try:
            if key in _i18n.STRINGS:
                return _i18n.t(key)
        except Exception:
            pass
    return default


def _jar_path_for(cookie_dir, username):
    """Path jar following convention lab.wp_login: cookies-<user>.txt."""
    return os.path.join(cookie_dir, "cookies-%s.txt" % username)


def _cookie_not_expired(jar_path, cookie_name="wordpress_logged_in"):
    """True if the jar file contains a cookie named cookie_name that not yet
    expired. Format jar Mozilla: each line cookie has column
    expires (5th column, epoch). If a line cannot be parsed, assume
    the cookie is still valid if its name exists (honest fallback — re-login
    still happens if WP reject cookie that later)."""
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
                return True  # expiry cannot read — assume still exists
            if expires == 0:
                return True  # session cookie (without expiry)
            return expires > now
    # name cookie exists but its lines not parsed as format Mozilla —
    # assume still login (verification end still in hands WP when used)
    return True


class SessionStore:
    """Save the cookie jar per role. One instance = one lab."""

    def __init__(self, lab_url, cookie_dir):
        self.lab_url = lab_url
        self.cookie_dir = cookie_dir
        self.errors = {}   # role -> reason failure last
        self._jars = {}    # role -> path jar last that succeeded
        self._admin_jar = None

    def set_admin_jar(self, jar):
        """Set the admin jar (used by ensure_role to create a new user)."""
        self._admin_jar = jar
        return jar

    def is_logged_in(self, jar_path):
        """True if the jar file exists and contains the wordpress_logged_in cookie
        that not yet expired. False for jar that not present/broken."""
        if not jar_path or not os.path.exists(str(jar_path)):
            return False
        return _cookie_not_expired(str(jar_path))

    def get_jar(self, role, username, password):
        """Return path jar for (role, username).

        Login via lab.wp_login ONLY if the jar is not yet present or cookie
        wordpress_logged_in is no longer present/expired. If login
        failed (lab dead, wrong password, user does not exist yet) -> None and
        reason recorded in self.errors[role]. NEVER raises.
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
            self.errors[role] = (_t("login_failed_for_user_r_s", 'login failed for user %r: %s')
                                 % (username, exc))
            return None
        if not self.is_logged_in(jar_path):
            self.errors[role] = (_t("login_appears_succeeded_but_cookie", 'login appears succeeded but cookie wordpress_logged_in not found in jar %r') % jar_path)
            return None
        self.errors.pop(role, None)
        self._jars[role] = jar_path
        return jar_path

    def ensure_role(self, role, username, password):
        """Return the jar path for a role; create a dummy user if needed.

        Alur: try get_jar first (reuse once already login). If it fails and
        the admin jar is already set via set_admin_jar; create the user via
        lab.ensure_user then try login once again. If admin jar not yet
        set, user cannot created — return None + reason.
        NEVER raises.
        """
        role = str(role or "").strip().lower()
        jar = self.get_jar(role, username, password)
        if jar:
            return jar
        if not self._admin_jar:
            self.errors[role] = (_t("user_does_not_exist_login_failed", 'user %r does not exist yet / login failed and admin jar not set yet — call set_admin_jar first so that user can created') % username)
            return None
        try:
            ensure_user(self.lab_url, self._admin_jar, username, role,
                        password)
        except Exception as exc:
            self.errors[role] = (_t("failed_to_create_user", 'failed to create user %r (role %s): %s')
                                 % (username, role, exc))
            return None
        # user created (or already present) — try login once again
        jar = self.get_jar(role, username, password)
        if jar:
            return jar
        if role not in self.errors:
            self.errors[role] = (_t("login_still_failed_after_create", 'login still failed after user %r created')
                                 % username)
        return None

    def invalidate(self, role):
        """Delete the role jar so that the next login starts again from scratch.
        Return True if present file that deleted, False if there is none."""
        role = str(role or "").strip().lower()
        jar_path = self._jars.pop(role, None)
        removed = False
        if jar_path and os.path.exists(jar_path):
            try:
                os.unlink(jar_path)
                removed = True
            except OSError as exc:
                self.errors[role] = _t("failed_delete_jar_r_s", 'failed delete jar %r: %s') % (jar_path, exc)
                return False
        return removed

    def jars(self):
        """Dict role -> path jar that when this stored (copy)."""
        return dict(self._jars)


if __name__ == "__main__":
    import sys
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
    store = SessionStore(url, "/tmp/wp-audit-cookies")
    print("is_logged_in(jar fake):",
          store.is_logged_in("/tmp/wp-audit-cookies/cookies-nonexistent.txt"))
    print("get_jar(lab dead):",
          store.get_jar("subscriber", "labsub", "labsub-dummy"))
    print("errors:", store.errors)
