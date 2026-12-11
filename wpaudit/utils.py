"""wp-audit — small shared utilities (stdlib only).

Used by all modules: a simple HTTP GET, one-shot curl calls,
file hashing, and step logging to progress.log.
"""

import hashlib
import subprocess
import urllib.error
import urllib.request
from datetime import datetime

from . import config


def http_get(url, timeout=20, headers=None):
    """GET one URL, return (status:int, body:str).

    - Respects proxies from the environment (http_proxy/https_proxy)
      via the urllib default — important on a VM whose internet goes
      through an egress proxy.
    - On failure (timeout, DNS, connection refused, HTTP error),
      returns status 0 and a body holding the error message — the
      caller decides whether that is fatal or just worth logging.
      Do NOT raise here.
    """
    hdrs = {"User-Agent": config.USER_AGENT}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status, body
    except urllib.error.HTTPError as exc:
        # An HTTP error (404/403/429/...) still carries a useful body.
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return exc.code, body
    except Exception as exc:  # timeout, URLError, etc.
        return 0, "http_get failed for %s: %s" % (url, exc)


def run_curl(args, timeout=30):
    """Run ONE curl command, return (returncode, stdout, stderr).

    - `args` is a list of arguments (without "curl" in front) — WITHOUT
      shell=True, so there is no shell injection via payloads.
    - Used by probes.py: one curl per call, one payload per probe.
      Never wrap many payloads in a single script file.
    """
    cmd = ["curl", "-sS", "--max-time", str(timeout)] + list(args)
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout + 5
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "curl timed out after %d seconds" % timeout
    except FileNotFoundError:
        return 127, "", "curl not found in PATH"
    except Exception as exc:
        return 1, "", "run_curl failed: %s" % exc


def download_binary(url, path, retries=5, timeout=60):
    """Download a binary file (zip) with retry + resume via HTTP Range.

    Lesson from testing: large zip downloads via one-shot urllib are
    unstable through the VM egress proxy (IncompleteRead mid-download).
    This function: try up to `retries` times; when a download is cut
    off, resume from the last byte with the header `Range: bytes=<n>-`
    (when the server supports it; otherwise start over).
    Returns the path of the completed file. Raises OSError/URLError
    when every attempt fails.
    """
    import http.client
    import os
    import urllib.error
    import urllib.request
    import zipfile

    # When the file already exists and is a valid zip, reuse it
    # (the audit dir is already bound to one version, so the zip here
    # belongs to that version). A truncated download fails this test.
    if os.path.exists(path) and zipfile.is_zipfile(path):
        return path
    downloaded = 0
    if os.path.exists(path):
        downloaded = os.path.getsize(path)
    attempt = 0
    total_attempts = 0
    # Progress-aware retries: a download cut at 500841/502191 bytes is
    # nearly done; giving up after 5 truncations and skipping the
    # slug-mismatch check wastes that progress. Attempts that grow
    # the file do not count against the retry limit, bounded by a
    # hard cap so a drip-feed server cannot loop forever.
    max_total_attempts = max(retries * 5, retries)
    while attempt < retries and total_attempts < max_total_attempts:
        attempt += 1
        total_attempts += 1
        size_before = downloaded
        headers = {"User-Agent": config.USER_AGENT}
        mode = "ab" if downloaded > 0 else "wb"
        if downloaded > 0:
            headers["Range"] = "bytes=%d-" % downloaded
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                # A server that does not support Range answers 200 +
                # full content — in that case start over, not append.
                if resp.status == 200 and downloaded > 0:
                    downloaded = 0
                    mode = "wb"
                # Length check: Content-Length is the server's promise.
                # When a connection drops silently (proxy closes without
                # an error), read() can return b"" early and a truncated
                # file slips through without an exception — so compare
                # the bytes received against the promised amount.
                start_offset = downloaded
                length = resp.getheader("Content-Length")
                try:
                    expected_total = (start_offset + int(length)
                                      if length is not None else None)
                except ValueError:
                    expected_total = None
                with open(path, mode) as fh:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        fh.write(chunk)
                        downloaded += len(chunk)
                if (expected_total is not None
                        and downloaded != expected_total):
                    raise OSError(
                        "download truncated: %d/%d bytes received for %s"
                        % (downloaded, expected_total, url))
                # Content check: a truncated zip passes the length
                # test when the server sends no Content-Length (chunked)
                # — is_zipfile checks the end-of-central-directory, so
                # a truncated file fails here and is retried.
                if not zipfile.is_zipfile(path):
                    raise OSError(
                        "download is not a valid zip (possibly truncated): "
                        "%s" % url)
            return path
        except urllib.error.HTTPError as exc:
            # 416 = Range beyond the file size -> the file is actually complete.
            if exc.code == 416 and os.path.exists(path):
                if zipfile.is_zipfile(path):
                    return path
                # File is corrupt but the server says it is complete:
                # delete it and re-download from scratch (resume cannot
                # fix a file that is corrupt in the middle).
                try:
                    os.remove(path)
                except OSError:
                    pass
                downloaded = 0
                if attempt >= retries:
                    raise OSError(
                        "download_binary failed: corrupt file and server "
                        "returned 416 for %s" % url)
                continue
            raise OSError(
                "download_binary failed: HTTP %s for %s"
                % (exc.code, url))
        except (urllib.error.URLError, ConnectionError, OSError,
                http.client.IncompleteRead,
                http.client.HTTPException) as exc:
            # IncompleteRead is NOT a URLError subclass (verified:
            # issubclass(IncompleteRead, URLError) == False) — so it is
            # caught explicitly here. Save progress and retry (resume)
            # on the next attempt.
            try:
                downloaded = os.path.getsize(path)
            except OSError:
                downloaded = 0
            if downloaded > size_before:
                # Made progress before the cut: resume again without
                # burning a retry (hard cap above still applies).
                attempt -= 1
            if attempt >= retries or \
                    total_attempts >= max_total_attempts:
                raise OSError(
                    "download_binary failed after %d attempts (%s): %s"
                    % (total_attempts, url, exc))
    return path


def sha256_file(path):
    """Compute the SHA-256 of a file (read per chunk, memory-light)."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Output colors (spec #8) + disk-space guard (spec #8)
# ---------------------------------------------------------------------------

_COLORS = {
    "red": "31", "green": "32", "yellow": "33", "blue": "34",
    "cyan": "36", "bold": "1", "dim": "2",
}


def colors_enabled():
    """True when ANSI colors may be used: stdout is a tty + NO_COLOR
    is unset + TERM is not 'dumb'. On a color-capable terminal, colors
    make output much easier to read; when output is piped to a file, colors turn off
    automatically."""
    import os
    import sys
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    try:
        return sys.stdout.isatty()
    except Exception:
        return False


def color_text(text, *styles):
    """Wrap text with ANSI codes (no effect when colors are off)."""
    if not styles or not colors_enabled():
        return text
    codes = ";".join(_COLORS.get(s, "") for s in styles if s in _COLORS)
    if not codes:
        return text
    return "\x1b[%sm%s\x1b[0m" % (codes, text)


def check_disk_space(path, min_free_mb=200, hard_min_mb=50):
    """Disk-space guard before download/extract (spec #8).

    Returns (ok, free_mb, message_key_or_None):
    - free >= min_free_mb -> (True, free, None)
    - hard_min_mb <= free < min_free_mb -> (True, free, "disk_low_warn")
    - free < hard_min_mb -> (False, free, "disk_low_stop")
    A path that does not exist / cannot be checked -> (True, -1, None)
    so the audit does not die just because the guard itself failed.
    """
    import shutil
    try:
        usage = shutil.disk_usage(path)
        free_mb = usage.free // (1024 * 1024)
    except Exception:
        return True, -1, None
    if free_mb < hard_min_mb:
        return False, free_mb, "disk_low_stop"
    if free_mb < min_free_mb:
        return True, free_mb, "disk_low_warn"
    return True, free_mb, None


def log_step(log_path, text, quiet=False):
    """Write "[HH:MM:SS] text" to progress.log (append) + print to stdout.

    Used by cli.py at every stage change, so the user can follow the
    audit live from the log or the terminal.
    When quiet=True (the --quiet flag), write to the file only, without
    printing — for scripting. Log content stays verbose (simple
    English).
    """
    line = "[%s] %s" % (datetime.now().strftime("%H:%M:%S"), text)
    if not quiet:
        print(line, flush=True)
    try:
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError as exc:
        # A log that fails to write is no reason to fail the audit — just show it.
        if not quiet:
            print("[log] cannot write %s: %s" % (log_path, exc),
                  flush=True)
