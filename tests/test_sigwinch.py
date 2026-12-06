"""Unit tests for the SIGWINCH redraw in wpaudit/menu.py.

Covers: the resize flag set/cleared by the handler, the
interruptible read returning "resize" without a keypress (and a
real key when input is ready), and — via a pty child — the full
path: a terminal resize redraws the menu at the NEW size with no
keypress, and the previous SIGWINCH handler is restored when the
menu exits.

Run:  python3 -m unittest tests.test_sigwinch -v   (from repo root)
"""

import fcntl
import os
import pty
import select
import signal
import struct
import sys
import termios
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import wpaudit.menu as menu_mod
from wpaudit.menu import MenuItem


def _read_available(fd, needle, timeout=5.0):
    """Read from ``fd`` until ``needle`` appears or ``timeout``."""
    buf = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if needle in buf:
            return buf
        ready, _, _ = select.select([fd], [], [], 0.1)
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
    return buf


class TestResizeFlag(unittest.TestCase):
    def test_handler_sets_flag_and_take_clears_it(self):
        menu_mod._take_resize_pending()  # clear any stale flag
        self.assertFalse(menu_mod._take_resize_pending())
        menu_mod._on_sigwinch(signal.SIGWINCH, None)
        self.assertTrue(menu_mod._take_resize_pending())
        # Taking it twice: the second take finds nothing.
        self.assertFalse(menu_mod._take_resize_pending())

    def test_read_returns_resize_without_a_keypress(self):
        read_end, write_end = os.pipe()
        try:
            menu_mod._on_sigwinch(signal.SIGWINCH, None)
            self.assertEqual(
                menu_mod._read_key_or_resize(read_end), "resize")
        finally:
            os.close(read_end)
            os.close(write_end)

    def test_read_returns_a_real_key_when_input_is_ready(self):
        read_end, write_end = os.pipe()
        try:
            os.write(write_end, b"j")
            self.assertEqual(
                menu_mod._read_key_or_resize(read_end), "down")
            os.write(write_end, b"q")
            self.assertEqual(
                menu_mod._read_key_or_resize(read_end), "quit")
        finally:
            os.close(read_end)
            os.close(write_end)

    def test_read_returns_eof_on_closed_fd(self):
        read_end, write_end = os.pipe()
        os.close(write_end)
        os.close(read_end)
        # A closed fd makes select raise: the menu ends ("eof")
        # instead of spinning forever.
        self.assertEqual(menu_mod._read_key_or_resize(read_end), "eof")


@unittest.skipUnless(hasattr(os, "fork") and hasattr(pty, "openpty"),
                     "needs os.fork + pty")
class TestPtyResizeRedraw(unittest.TestCase):
    def test_resize_redraws_at_new_size_without_keypress(self):
        master, slave = pty.openpty()
        # Start the pty at 120x50.
        fcntl.ioctl(slave, termios.TIOCSWINSZ,
                    struct.pack("HHHH", 50, 120, 0, 0))
        pid = os.fork()
        if pid == 0:  # child: run the menu on the slave tty
            try:
                os.close(master)
                os.setsid()
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
                os.dup2(slave, 0)
                os.dup2(slave, 1)
                os.dup2(slave, 2)
                if slave > 2:
                    os.close(slave)
                # A marker handler: run_menu must restore it on exit.
                marker = lambda signum, frame: None
                signal.signal(signal.SIGWINCH, marker)
                items = [MenuItem("One", {"command": "one"}),
                         MenuItem("Two", {"command": "two"})]
                title = lambda w, h: "SIZE %dx%d" % (w, h)
                result = menu_mod.run_menu(items, title=title)
                ok = (result == {"quit": True}
                      and signal.getsignal(signal.SIGWINCH) is marker)
                os._exit(0 if ok else 1)
            except Exception:
                os._exit(2)
        os.close(slave)
        try:
            # Initial frame at 120x50, with no keypress.
            buf = _read_available(master, b"SIZE 120x50", timeout=5.0)
            self.assertIn(b"SIZE 120x50", buf,
                          "no initial 120x50 frame: %r" % buf[-500:])
            # Resize the terminal: the kernel sends SIGWINCH to the
            # foreground process group.  No key is pressed.
            fcntl.ioctl(master, termios.TIOCSWINSZ,
                        struct.pack("HHHH", 30, 60, 0, 0))
            buf = _read_available(master, b"SIZE 60x30", timeout=3.0)
            if b"SIZE 60x30" not in buf:
                # Signal-delivery quirk fallback: deliver SIGWINCH
                # directly.  The frame must still show the NEW size
                # (the winsize change itself already took effect),
                # proving the redraw path, not a keypress.
                os.kill(pid, signal.SIGWINCH)
                buf = _read_available(master, b"SIZE 60x30", timeout=3.0)
            self.assertIn(b"SIZE 60x30", buf,
                          "menu did not redraw at 60x30 after resize: "
                          "%r" % buf[-500:])
            # Quit cleanly with one keypress.
            os.write(master, b"q")
            deadline = time.time() + 5.0
            status = None
            while time.time() < deadline:
                done, status = os.waitpid(pid, os.WNOHANG)
                if done == pid:
                    break
                time.sleep(0.05)
            self.assertIsNotNone(status, "menu child did not exit")
            self.assertTrue(os.WIFEXITED(status),
                            "menu child did not exit normally")
            self.assertEqual(os.WEXITSTATUS(status), 0,
                             "menu child failed (result or handler "
                             "not restored)")
        finally:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                os.waitpid(pid, 0)
            except OSError:
                pass
            os.close(master)


if __name__ == "__main__":
    unittest.main()
