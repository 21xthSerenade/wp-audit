"""resources.py — resource guard for the low-memory machine (spec #10).

The low-memory machine (the user's lab) has about 3.5 GB RAM. A mass-probe run that
eats all RAM or fills the disk kills the lab mid-audit, so the runner
checks free RAM/disk before starting and pauses (after a checkpoint)
when resources run low.

Pure reads only: /proc/meminfo + shutil.disk_usage. No writes, no
network, safe to call on the VM too. All comments in simple English.
Python 3.8+ stdlib only.
"""

import os
import shutil

# The low-memory machine has ~3.5 GB RAM — record the constraint here so every
# caller sizes its batches against the same number.
LOW_RAM_MB = 3584

# Defaults: pause when less than 512 MB RAM or 200 MB disk is free.
DEFAULT_MIN_FREE_RAM_MB = 512
DEFAULT_MIN_FREE_DISK_MB = 200


def _free_ram_mb():
    """Free RAM in MB from /proc/meminfo (Linux). Returns None when
    the value cannot be read (non-Linux, no permission). Prefers
    MemAvailable, falls back to MemFree."""
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as handle:
            info = {}
            for line in handle:
                parts = line.split(":")
                if len(parts) == 2:
                    try:
                        info[parts[0].strip()] = int(
                            parts[1].strip().split()[0])
                    except (ValueError, IndexError):
                        continue
    except OSError:
        return None
    # Values in /proc/meminfo are KiB.
    for key in ("MemAvailable", "MemFree"):
        if key in info:
            return info[key] / 1024.0
    return None


def check_resources(min_free_ram_mb=DEFAULT_MIN_FREE_RAM_MB,
                    min_free_disk_mb=DEFAULT_MIN_FREE_DISK_MB,
                    path="."):
    """Check free RAM and disk against minimums.

    Returns (ok, report dict). ok is True only when BOTH checks pass
    (or a value is unknown — unknown degrades gracefully to ok=True
    with a note, it never blocks a run on its own).
    """
    free_ram = _free_ram_mb()
    try:
        usage = shutil.disk_usage(path)
        free_disk = usage.free / (1024.0 * 1024.0)
    except OSError:
        free_disk = None
    ram_ok = free_ram is None or free_ram >= min_free_ram_mb
    disk_ok = free_disk is None or free_disk >= min_free_disk_mb
    report = {
        "free_ram_mb": (None if free_ram is None else round(free_ram, 1)),
        "free_disk_mb": (None if free_disk is None else round(free_disk, 1)),
        "min_free_ram_mb": min_free_ram_mb,
        "min_free_disk_mb": min_free_disk_mb,
        "low_ram_mb": LOW_RAM_MB,
        "ram_ok": ram_ok,
        "disk_ok": disk_ok,
        "path": path,
        "note": "",
    }
    if free_ram is None:
        report["note"] = ("RAM unknown (not Linux /proc/meminfo) — "
                          "RAM check skipped")
    elif not ram_ok:
        report["note"] = ("low RAM: %.1f MB free, need %d MB"
                          % (free_ram, min_free_ram_mb))
    if free_disk is None:
        report["note"] += ("; disk unknown — disk check skipped"
                           if report["note"] else
                           "disk unknown — disk check skipped")
    elif not disk_ok:
        report["note"] += ("; low disk: %.1f MB free, need %d MB"
                           % (free_disk, min_free_disk_mb))
    return (ram_ok and disk_ok), report


def guard_or_pause(min_free_ram_mb=DEFAULT_MIN_FREE_RAM_MB,
                   min_free_disk_mb=DEFAULT_MIN_FREE_DISK_MB,
                   path="."):
    """One-call guard for the runner: "ok" to continue, "pause" when
    resources are low (caller checkpoints and pauses the run)."""
    ok, _report = check_resources(min_free_ram_mb, min_free_disk_mb, path)
    return "ok" if ok else "pause"


if __name__ == "__main__":
    ok, report = check_resources()
    print("low-RAM limit: %d MB" % LOW_RAM_MB)
    print("ok=%s free_ram=%s MB free_disk=%s MB note=%r"
          % (ok, report["free_ram_mb"], report["free_disk_mb"],
             report["note"]))
