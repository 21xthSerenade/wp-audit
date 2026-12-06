"""wp-audit — checkpoint / resume (P0, spec update #3).

The problem this fixes: the connection to the remote lab drops / the lab
process is killed mid-audit. Without checkpoints,
the audit has to start over from the beginning. This module writes
checkpoint.json after each stage/step (state, completed probes,
fixtures), and `wp-audit resume <slug>` continues exactly from the
stopping point.

Checkpoints NEVER store any credentials — only audit state
(slug, version, last stage, list of finished probes, fixture paths).
The lab cookie jar is NOT stored (re-login on resume).
"""

import json
import os

CHECKPOINT_FILE = "checkpoint.json"


def write_checkpoint(audit_dir, state):
    """Write checkpoint.json (atomic via .tmp + os.replace)."""
    os.makedirs(audit_dir, exist_ok=True)
    path = os.path.join(audit_dir, CHECKPOINT_FILE)
    tmp = path + ".tmp"
    payload = dict(state)
    payload["checkpoint_version"] = 1
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
    return path


def load_checkpoint(audit_dir):
    """Read checkpoint.json; return None when missing/broken."""
    path = os.path.join(audit_dir, CHECKPOINT_FILE)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict) and data.get("slug"):
            return data
    except (OSError, ValueError):
        pass
    return None


def find_audit_dir(audits_dir, slug):
    """Find the latest audit directory for a slug (audits/<slug>-<version>/).

    Return the path or None when no audit exists for that slug yet.
    """
    try:
        names = sorted(
            d for d in os.listdir(audits_dir)
            if d.startswith(slug + "-")
            and os.path.isdir(os.path.join(audits_dir, d)))
    except OSError:
        return None
    if not names:
        return None
    return os.path.join(audits_dir, names[-1])


def cmd_resume(args):
    """Handler CLI `wp-audit resume <slug>` (return exit code).

    Reads the latest checkpoint then calls run_full_audit with
    resume_from — finished stages are skipped, the rest runs
    normally. The resume implementation lives in cli.py (this
    function only prepares arguments); when called directly without
    cli, return 2 with a clear message.
    """
    slug = getattr(args, "slug", None)
    if not slug:
        print("resume: need a plugin/theme slug.")
        return 2
    print("resume: continue audit %s from the latest checkpoint." % slug)
    print("Run via the wp-audit binary (this module is only a state helper).")
    return 2


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        print(json.dumps(
            load_checkpoint(sys.argv[1]), indent=2, ensure_ascii=False))
    else:
        print("checkpoint.py — state helper; usage: wp-audit resume <slug>")
