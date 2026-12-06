"""Local lab collaborator listener for SSRF probes (blind SSRF).

Used by SSRF probes (vector ssrf-collaborator): the engine starts this
listener, gives its URL as {collaborator_url} to the plugin handler
suspected of SSRF (oEmbed, import-by-URL, webhook, preview link), then
checks whether the lab server makes an outbound request to the listener
\u2014 and what data comes along (path, headers, body).

Security (LAB-ONLY):
- ONLY binds 127.0.0.1. start_listener() refuses to bind to any other
  address; there is no host parameter the caller can change.
- This listener must NOT be exposed to the internet or any other network.
- Only requests that ARRIVE at the lab own listener are recorded (the lab
  server calling the collaborator URL). No outbound requests to live sites.

Hit contents: {"path", "headers", "body", "time"} \u2014 enough to prove
SSRF + see what data got exfiltrated (e.g. a token in a header, a path
carrying internal data).

Python 3.8+ stdlib only (http.server in a thread). English comments.
"""

import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# The only allowed host. Do not change: the collaborator listener
# is a local-lab decoy, not a public service.
_LOCALHOST = "127.0.0.1"

# Body limit read/stored per hit (so the listener is not flooded).
_MAX_BODY_BYTES = 65536


class CollaboratorReceiver:
    """Listener result container: hit list + server/thread handles.

    Attributes:
        hits: list of dicts {"path", "headers", "body", "time"} (arrival order).
        url: listener URL (e.g. "http://127.0.0.1:54321").
        port: the port actually used (when started with port=0,
            the OS picks a random port).
        server / thread: internal handles (used by stop_listener).
    Thread-safe: hits are protected by a lock because the handler runs in
    a separate thread per request (ThreadingHTTPServer).
    """

    def __init__(self):
        self.hits = []
        self.lock = threading.Lock()
        self.url = ""
        self.port = 0
        self.server = None
        self.thread = None

    def record(self, path, headers, body):
        """Store one hit (called by the HTTP handler)."""
        with self.lock:
            self.hits.append({
                "path": path,
                "headers": dict(headers),
                "body": body,
                "time": datetime.now(timezone.utc).isoformat(),
            })

    def to_json(self):
        """Return all hits as a JSON string (for the audit report)."""
        with self.lock:
            return json.dumps(list(self.hits), indent=2, ensure_ascii=False)


def _make_handler(receiver):
    """Create an HTTP handler that records each request to the receiver."""

    class Handler(BaseHTTPRequestHandler):
        # Do not write access logs to stderr (audits need clean output).
        def log_message(self, *args):
            pass

        def _catat_dan_jawab(self):
            panjang = 0
            try:
                panjang = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                panjang = 0
            body = ""
            if panjang > 0:
                raw = self.rfile.read(min(panjang, _MAX_BODY_BYTES))
                body = raw.decode("utf-8", errors="replace")
            receiver.record(self.path, self.headers, body)
            # Plain 200 reply: enough to prove the request arrived.
            payload = b"wp-audit-collaborator-ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        do_GET = _catat_dan_jawab
        do_POST = _catat_dan_jawab
        do_PUT = _catat_dan_jawab
        do_PATCH = _catat_dan_jawab
        do_DELETE = _catat_dan_jawab
        do_HEAD = _catat_dan_jawab

    return Handler


def start_listener(port=0):
    """Start the collaborator listener on 127.0.0.1 (background thread).

    Arguments:
        port: the requested port. 0 = let the OS pick a free port
            (recommended, avoids conflicts). Ports outside 0-65535
            are rejected (ValueError).

    Returns: (url, receiver) \u2014 url is used as {collaborator_url}
        in SSRF probes; receiver.hits holds all incoming requests.

    Raises:
        ValueError: when the port is outside 0-65535.
        OSError: when the port is already in use / cannot be bound.
    Security: ALWAYS binds to 127.0.0.1; there is no way to ask for
    another host through this function.
    """
    if not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError("port must be 0-65535, given: %r" % (port,))
    receiver = CollaboratorReceiver()
    server = ThreadingHTTPServer(
        (_LOCALHOST, port), _make_handler(receiver))
    server.daemon_threads = True
    receiver.server = server
    receiver.port = server.server_address[1]
    receiver.url = "http://%s:%d" % (_LOCALHOST, receiver.port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    receiver.thread = thread
    return receiver.url, receiver


def stop_listener(receiver):
    """Stop the listener and free its port.

    Argument: receiver from start_listener(). Safe to call twice
    (the second call does nothing). After stopping, receiver.hits
    can still be read for the report.
    """
    server = getattr(receiver, "server", None)
    if server is None:
        return
    try:
        server.shutdown()
    finally:
        server.server_close()
        receiver.server = None
        thread = getattr(receiver, "thread", None)
        if thread is not None:
            thread.join(timeout=5)
            receiver.thread = None


if __name__ == "__main__":
    # Quick manual test: python3 -m wpaudit.collaborator
    # Start the listener, print its URL, wait for Enter, then print hits.
    url, receiver = start_listener()
    print("listener running at:", url)
    print("curl that URL, then press Enter...")
    try:
        input()
    except EOFError:
        pass
    print("hits recorded:", len(receiver.hits))
    print(receiver.to_json())
    stop_listener(receiver)
    print("listener stopped.")
