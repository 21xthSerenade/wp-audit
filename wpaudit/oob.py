"""oob.py — lab-local OOB listener for blind SSRF / XSS / XXE (spec #10).

A tiny HTTP server that records every request it receives, so a blind
probe can be proven: the plugin is given the listener URL as a
callback, and a hit carrying the canary proves the server made an
outbound request. Same idea as wpaudit/collaborator.py, but as a
reusable class with canary matching and an optional JSON hits file.

LOCALHOST ONLY: binds 127.0.0.1 on an ephemeral port (port 0). Any
other host is refused with ValueError. Never used against a
non-localhost target. All comments in simple English.
Python 3.8+ stdlib only (http.server).
"""

import json
import os
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_LOCALHOST = "127.0.0.1"

# Cap on the body read/stored per hit (the listener must not be flooded).
_MAX_BODY_BYTES = 65536


def _make_handler(listener):
    """Build a request handler that records hits on `listener`."""

    class Handler(BaseHTTPRequestHandler):
        # Keep stderr clean: no access log.
        def log_message(self, *args):
            pass

        def _record_and_reply(self):
            length = 0
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            body = ""
            if length > 0:
                raw = self.rfile.read(min(length, _MAX_BODY_BYTES))
                body = raw.decode("utf-8", errors="replace")
            listener._record(self.command, self.path, self.headers, body)
            payload = b"wp-audit-oob-ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        do_GET = _record_and_reply
        do_POST = _record_and_reply
        do_PUT = _record_and_reply
        do_PATCH = _record_and_reply
        do_DELETE = _record_and_reply
        do_HEAD = _record_and_reply

    return Handler


class OOBListener:
    """Lab-local out-of-band listener.

    Usage:
        listener = OOBListener()
        listener.start()
        url = listener.callback_url("CANARY-foo-0123ABCD")
        ... hand `url` to the lab plugin as a callback ...
        fired = listener.check_hits("CANARY-foo-0123ABCD")
        listener.stop()
    """

    def __init__(self, host=_LOCALHOST, port=0, hits_file=None):
        if host != _LOCALHOST:
            raise ValueError(
                "OOB listener is localhost-only, got host %r" % (host,))
        if not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be 0-65535, got %r" % (port,))
        self.host = host
        self._requested_port = port
        self.hits_file = hits_file
        self._hits = []
        self._lock = threading.Lock()
        self._server = None
        self._thread = None
        self.port = 0
        self.url = ""

    def start(self):
        """Start listening (idempotent — a second call is a no-op).
        Returns the base URL, e.g. http://127.0.0.1:54321."""
        if self._server is not None:
            return self.url
        server = ThreadingHTTPServer(
            (self.host, self._requested_port), _make_handler(self))
        server.daemon_threads = True
        self._server = server
        self.port = server.server_address[1]
        self.url = "http://%s:%d" % (self.host, self.port)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._thread = thread
        return self.url

    def stop(self):
        """Stop listening and free the port. Safe to call twice.
        Recorded hits stay readable after stop."""
        server = self._server
        if server is None:
            return
        try:
            server.shutdown()
        finally:
            server.server_close()
            self._server = None
            thread = self._thread
            if thread is not None:
                thread.join(timeout=5)
                self._thread = None

    def _record(self, method, path, headers, body):
        """Store one hit (called by the HTTP handler thread)."""
        hit = {
            "method": method,
            "path": path,
            "headers": dict(headers),
            "body": body,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        with self._lock:
            self._hits.append(hit)
            if self.hits_file:
                self._save_hits_locked()

    def _save_hits_locked(self):
        """Write hits to the JSON file (caller must hold the lock)."""
        if not self.hits_file:
            return
        try:
            directory = os.path.dirname(os.path.abspath(self.hits_file))
            os.makedirs(directory, exist_ok=True)
            tmp = self.hits_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(list(self._hits), handle, indent=2,
                          ensure_ascii=False)
            os.replace(tmp, self.hits_file)
        except OSError:
            pass  # a failed hits file must never break the listener

    def hits(self):
        """A copy of all recorded hits (list of dicts)."""
        with self._lock:
            return list(self._hits)

    def callback_url(self, path=""):
        """Full callback URL for a path, e.g. .../CANARY-foo-0123ABCD.
        The listener must be started first (ValueError otherwise)."""
        if self._server is None:
            raise ValueError("listener is not started — call start() first")
        path = str(path or "").lstrip("/")
        base = self.url.rstrip("/")
        return "%s/%s" % (base, path) if path else base

    def check_hits(self, canary):
        """Hits whose path, body, or headers contain `canary`."""
        if not canary:
            return []
        needle = str(canary)
        matched = []
        for hit in self.hits():
            haystacks = [hit.get("path", ""), hit.get("body", "")]
            haystacks.extend("%s: %s" % (k, v)
                             for k, v in hit.get("headers", {}).items())
            if any(needle in str(h) for h in haystacks):
                matched.append(hit)
        return matched

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()
        return False


if __name__ == "__main__":
    import urllib.request
    with OOBListener() as listener:
        url = listener.callback_url("CANARY-demo-0123ABCD")
        print("listener:", listener.url)
        print("GET", url, "->",
              urllib.request.urlopen(url, timeout=5).status)
        print("hits:", len(listener.hits()))
        print("canary fired:",
              len(listener.check_hits("CANARY-demo-0123ABCD")) == 1)
