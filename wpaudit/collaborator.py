"""Listener collaborator lab-lokal untuk probe SSRF (blind SSRF).

Dipakai probe SSRF (vector ssrf-collaborator): engine menyalakan listener
ini, memberikan URL-nya sebagai {collaborator_url} ke handler plugin yang
diduga SSRF (oEmbed, import-by-URL, webhook, preview link), lalu memeriksa
apakah server lab melakukan outbound request ke listener tersebut \u2014 dan
data apa yang ikut terkirim (path, header, body).

Keamanan (LAB-ONLY):
- HANYA bind 127.0.0.1. start_listener() menolak bind ke alamat lain; tidak
  ada parameter host yang bisa diubah pemanggil.
- Listener ini TIDAK boleh diekspos ke internet atau ke jaringan lain.
- Yang dicatat hanya request yang MASUK ke listener lab sendiri (server lab
  yang memanggil URL collaborator). Tidak ada request keluar ke situs live.

Isi hit: {"path", "headers", "body", "time"} \u2014 cukup untuk membuktikan
SSRF + melihat data yang ter-exfiltrasi (mis. token di header, path yang
memuat data internal).

Python 3.8+ stdlib saja (http.server dalam thread). Komentar Bahasa Indonesia.
"""

import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Host satu-satunya yang diizinkan. Jangan diubah: listener collaborator
# adalah umpan lab-lokal, bukan layanan publik.
_LOCALHOST = "127.0.0.1"

# Batas body yang dibaca/disimpan per hit (supaya listener tidak dibanjiri).
_MAX_BODY_BYTES = 65536


class CollaboratorReceiver:
    """Penampung hasil listener: daftar hit + handle server/thread.

    Atribut:
        hits: list dict {"path", "headers", "body", "time"} (urutan datang).
        url: URL listener (mis. "http://127.0.0.1:54321").
        port: port yang benar-benar dipakai (bila start dengan port=0,
            port dipilih OS secara acak).
        server / thread: handle internal (dipakai stop_listener).
    Thread-safe: hits dilindungi lock karena handler berjalan di thread
    terpisah per request (ThreadingHTTPServer).
    """

    def __init__(self):
        self.hits = []
        self.lock = threading.Lock()
        self.url = ""
        self.port = 0
        self.server = None
        self.thread = None

    def record(self, path, headers, body):
        """Simpan satu hit (dipanggil handler HTTP)."""
        with self.lock:
            self.hits.append({
                "path": path,
                "headers": dict(headers),
                "body": body,
                "time": datetime.now(timezone.utc).isoformat(),
            })

    def to_json(self):
        """Kembalikan semua hit sebagai string JSON (untuk laporan audit)."""
        with self.lock:
            return json.dumps(list(self.hits), indent=2, ensure_ascii=False)


def _make_handler(receiver):
    """Buat handler HTTP yang mencatat tiap request ke receiver."""

    class Handler(BaseHTTPRequestHandler):
        # Jangan tulis log akses ke stderr (audit butuh output bersih).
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
            # Jawab 200 polos: cukup untuk membuktikan request sampai.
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
    """Nyalakan listener collaborator di 127.0.0.1 (thread latar).

    Argumen:
        port: port yang diminta. 0 = biarkan OS memilih port bebas
            (disarankan, menghindari bentrok). Port di luar 0-65535
            ditolak (ValueError).

    Returns: (url, receiver) \u2014 url dipakai sebagai {collaborator_url}
        di probe SSRF; receiver.hits berisi semua request yang masuk.

    Raises:
        ValueError: bila port di luar rentang 0-65535.
        OSError: bila port sudah dipakai / tidak bisa di-bind.
    Keamanan: bind SELALU ke 127.0.0.1; tidak ada cara meminta host lain
    lewat fungsi ini.
    """
    if not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError("port harus 0-65535, diberi: %r" % (port,))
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
    """Matikan listener dan bebaskan port-nya.

    Argumen: receiver dari start_listener(). Aman dipanggil dua kali
    (panggilan kedua tidak melakukan apa-apa). Setelah stop, receiver.hits
    tetap bisa dibaca untuk laporan.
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
    # Uji cepat manual: python3 -m wpaudit.collaborator
    # Nyalakan listener, cetak URL-nya, tunggu Enter, lalu cetak hit.
    url, receiver = start_listener()
    print("listener jalan di:", url)
    print("curl ke URL itu, lalu tekan Enter...")
    try:
        input()
    except EOFError:
        pass
    print("hit tercatat:", len(receiver.hits))
    print(receiver.to_json())
    stop_listener(receiver)
    print("listener berhenti.")
