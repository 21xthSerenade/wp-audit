"""wp-audit — command-line interface (CLI).

Command:
    wp-audit <slug>              full plugin audit (4 stages)
    wp-audit theme <slug>        audit themes
    wp-audit --static-only       without the dynamic phase (without a lab)
    wp-audit --dry-run           show the audit plan without execution
    wp-audit --quiet             log verbose to file only (for scripting)
    wp-audit --recheck <slug>    re-check freshness + probes after a version bump
    wp-audit resume <slug>       resume an interrupted audit (checkpoint)
    wp-audit list                audit history (target, version, verdict, date)
    wp-audit queue plan|run ...  queue of many targets, one by one
    wp-audit diff <slug> <old> <new>   patch-diff of two versions
    wp-audit cvss [--vector V]   interactive CVSS builder
    wp-audit retest <report>     re-test old audit probes on a new version
    wp-audit cve-retest <slug>   re-test an old CVE fix (code + probe)
    wp-audit lab up [--profile NAME]|status|snapshot|restore
    wp-audit ledger [show <id>]  see findings parked in the ledger
    wp-audit hunt                build a COLD shortlist automatically
    wp-audit stats               audit scoreboard (generic)
    wp-audit round-report [dir]  one-round summary markdown (targets, findings, parked, clean)
    wp-audit disclose ...        vendor disclosure email draft (direct vendor disclosure)
    wp-audit hackerone ...       mode HackerOne + trial-report tracker
    wp-audit watch|updatedb      watchlist (real) | updatedb --refresh rebuilds the CVE corpus
    wp-audit wpcore [verify]    check the lab WP version vs the latest;
                                 'verify' checks core files vs the
                                 official wordpress.org checksums
    wp-audit stage3              run Stage 3 (external tools, lab-only)
    wp-audit multisite [slug]    multisite checks (network-admin paths,
                                 subsite isolation, cross-subsite leaks),
                                 lab-only
    wp-audit notify              test system notification
    wp-audit --version / --help

Four-stage audit (spec update #3):
    Stage 1 — Static (code audit, patch-diff, attack-vector matrix,
              exploit hypothesis, probe planning)
    Stage 2 — Dynamic (lab probes, single curl, one by one)
    Stage 3 — External tools (wpscan/nuclei/ffuf/etc., lab-only; the result
              LEADS only — not findings until confirmed by a Stage 2 probe)
    Stage 4 — Retest (only if a finding exists: finding probes repeated to
              confirm reproducibility, then verdict + final draft)

Other stage modules are imported LAZILY inside functions — so that
`wp-audit --version` and `lab status` still run even if a module
does not yet exist.
"""

import argparse
import datetime
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse

from . import __version__, config
from .utils import http_get, log_step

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

# Repo directory = parent of the wpaudit/ package (where lab/lab-up.sh lives).
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Command token first that recognized _split_command (other than slug plugin).
COMMANDS = ("lab", "theme", "diff", "cvss", "retest", "cve-retest",
            "ledger", "hunt", "stats", "disclose", "watch", "updatedb",
            "update-db", "hackerone", "queue", "wpcore", "list", "resume", "notify",
            "stage3", "settings", "init", "update", "completions",
            "clean", "backup", "watchlist", "bisect", "autopilot",
            "digest", "doctor", "guard", "credit", "cve-probes", "depgraph",
            "results", "hotspots", "diff-audit", "vault", "h1-ready",
            "bounty", "changelog", "dna", "session", "note", "todo",
            "sync", "skillgap", "pdf", "fuzz", "threatmodel", "multisite",
            "draft-check", "round-report", "submissions", "gui")


# ---------------------------------------------------------------------------
# Util small
# ---------------------------------------------------------------------------

def _ns(**kwargs):
    """Build an argparse.Namespace from keyword args (for cmd_* modules)."""
    return argparse.Namespace(**kwargs)


def _say(text, quiet=False):
    """Print to stdout except when quiet."""
    if not quiet:
        print(text, flush=True)


def _log(log_path, text, quiet=False):
    """Log verbose (simple English) to progress.log + stdout (except when quiet)."""
    log_step(log_path, text, quiet=quiet)


def _now_iso():
    return datetime.datetime.now().isoformat(timespec="seconds")


def _today():
    return datetime.date.today().isoformat()


def _hotspot_log_line(hotspot):
    """One log line for a hotspot row: file + line + score + reasons.

    rank_hotspots() returns one row per (file, line), so the line
    number is part of the identity — two hotspots in the same file at
    different lines with equal scores must not print identically.
    """
    return _t("hotspot_score", "Hotspot: %s:%s (score %s) — %s") % (
        hotspot.get("file"), hotspot.get("line"),
        hotspot.get("risk_score"),
        ", ".join((hotspot.get("reasons") or [])[:2]))


# ---------------------------------------------------------------------------
# Validation --lab-url
# ---------------------------------------------------------------------------

def validate_lab_url(url, allow_remote=False):
    """Make sure the lab URL points to a local host; reject other hosts.

    Safety lock (spec update #5): host non-localhost is rejected by default. If it really is your own remote lab, run with
    ``--allow-remote-lab`` AND interactive confirmation prompt — without
    both, the tool rejects. If confirmed, flag env
    ``WP_AUDIT_ALLOW_REMOTE_LAB=1`` is set for this process only,
    so that the localhost guard in the probes/lab modules opens too.
    Return the already-normalized URL (without a trailing slash).
    Raise ValueError with a clear message if rejected/cancelled.
    """
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if host not in config.LOCAL_HOSTS:
        if not allow_remote:
            raise ValueError(
                _t("lab_url_rejected_host_not_localhost_dyna", "lab-url rejected: host %r not localhost. "
                "Dynamic audits may only go to the local lab (%s). "
                "If this is really your own remote lab, run "
                "again with --allow-remote-lab and its confirmation prompt. "
                "Never point probes at a live site.")
                % (host or url, ", ".join(sorted(config.LOCAL_HOSTS))))
        print(_t("warning_lab_url_r_is_not_localhost", 'WARNING: lab-url %r is not localhost.') % url)
        print(_t("dynamic_probes_will_be_sent_to_that_host", 'Dynamic probes will be sent to that host. Make sure this is your own lab, NOT a live site.'))
        try:
            from . import i18n as _i18n
            answer = input(_i18n.t("confirm_yes_prompt")).strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer not in ("yes", "y"):
            raise ValueError(
                _t("cancelled_remote_lab_not_confirmed", "Cancelled: remote lab not confirmed."))
        os.environ["WP_AUDIT_ALLOW_REMOTE_LAB"] = "1"
    if parsed.scheme not in ("http", "https"):
        raise ValueError(_t("lab_url_rejected_scheme_r_not_supported", 'lab-url rejected: scheme %r not supported (use http://...)') % parsed.scheme)
    return url.rstrip("/")


# ---------------------------------------------------------------------------
# Slug-mismatch warning (zip/URL/slug audits)
# ---------------------------------------------------------------------------

def _confirm_slug_mismatch(info):
    """Print the loud mismatch banner and ask for confirmation.

    The banner is printed with plain print — always visible, never
    silenced by --quiet, because auditing the wrong code is a safety
    matter. The user must type YES to continue, exactly like the
    --allow-remote-lab confirmation. Anything else, EOF (piped /
    scripted stdin), or Ctrl-C raises ValueError: a non-interactive
    run aborts instead of auditing code it did not ask for.
    """
    from . import zipinput as _zip_mod
    for line in _zip_mod.format_slug_mismatch_banner(info):
        print(line, flush=True)
    try:
        from . import i18n as _i18n
        answer = input(_i18n.t("confirm_yes_prompt")).strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer not in ("yes", "y"):
        raise ValueError(
            _t("cancelled_slug_mismatch_not_confirmed_re", "Cancelled: slug mismatch not confirmed — refusing to "
            "audit code whose folder %r does not match %s.")
            % (info.get("folder") or info.get("derived_slug"),
               ("requested slug %r" % info["requested"])
               if info.get("requested")
               else ("the %s name %r" % (info.get("kind") or "plugin",
                                         info.get("header_name")))))


def _check_slug_mismatch(zip_path, requested_slug=None):
    """Warn loudly when a zip's top-level folder does not match the
    requested slug / the plugin-theme name in its headers.

    No-op (returns the check info dict) when the names agree. On a
    mismatch the banner is printed and confirmation is required (see
    _confirm_slug_mismatch). Returns the info dict from
    zipinput.slug_mismatch_info in every case (mismatch False when
    the names agree, True + user confirmed when it returns after a
    warning).
    """
    from . import zipinput as _zip_mod
    info = _zip_mod.slug_mismatch_info(zip_path, requested_slug)
    if not info["mismatch"]:
        return info
    _confirm_slug_mismatch(info)
    return info


# ---------------------------------------------------------------------------
# Command lab
# ---------------------------------------------------------------------------

def _lab_script_path():
    return os.path.join(REPO_ROOT, "lab", "lab-up.sh")


def lab_up(lab_url):
    """Start lab via lab/lab-up.sh (idempotent, print OK! if running)."""
    script = _lab_script_path()
    if not os.path.isfile(script):
        print(_t("lab_up_script_missing", 'lab up: script %s does not exist yet (the lab module is not yet written) — the lab cannot be started from here.') % script)
        return 1
    print(_t("running_script", 'Running %s ...') % script)
    try:
        proc = subprocess.run(
            ["bash", script], capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        print(_t("lab_up_timeout", 'lab up: timeout — the lab-up.sh script did not finish within 5 minutes.'))
        return 1
    print(proc.stdout, end="")
    if proc.stderr:
        print(proc.stderr, end="", file=sys.stderr)
    return proc.returncode


def lab_up_profile(lab_url, profile, wp_dir=None):
    """Pre-install a lab profile after `lab up` (lab-only).

    Prints the profile plan, logs in as the lab admin (needed for the
    wp-admin upload fallback when wp-cli is missing), then installs
    through wpaudit.lab_profiles.install_profile — which calls the
    existing compat.install_plugin_dependency / lab.install_plugin
    functions. Returns 0 when every profile item installed, 1 when
    any item failed, 2 for an unknown profile name.
    """
    from . import lab_profiles as profiles_mod
    try:
        plan = profiles_mod.profile_plan(profile)
    except ValueError as exc:
        print("lab up --profile: %s" % exc)
        return 2
    print(_t("lab_profile", "Lab profile %s:") % profile)
    for line in plan:
        print("  %s" % line)
    wp_dir = wp_dir or _default_wp_dir()
    cookie_dir = tempfile.mkdtemp(prefix="wp-audit-lab-profile-")
    admin_jar = _lab_admin_login(lab_url, cookie_dir)
    if admin_jar is None:
        print(_t("lab_up_profile_lab_admin_login_failed_pl", "lab up --profile: lab admin login failed — plugin "
              "installs that need the wp-admin upload path cannot run "
              "(wp-cli installs still work)."))
    result = profiles_mod.install_profile(
        profile, lab_url, wp_dir=wp_dir, admin_cookies=admin_jar)
    for slug in result["installed"]:
        print(_t("profile_ok", "  profile: %s ... OK") % slug)
    for step in result["steps"]:
        if step["ok"]:
            print(_t("profile_ok", "  profile: %s ... OK") % step["step"])
    if result["skipped"]:
        for item in result["skipped"]:
            print(_t("profile_skipped", "  profile: %s ... skipped (%s)")
                  % (item["item"], item["detail"]))
    if result["failed"]:
        for item in result["failed"]:
            print(_t("profile_failed", "  profile: %s ... FAILED (%s)")
                  % (item["item"], item["detail"]))
        print(_t("lab_up_profile_profile_not_fully_install", "lab up --profile: profile %s NOT fully installed — "
              "see the FAILED lines above.") % profile)
        return 1
    print(_t("lab_up_profile_profile_installed_ok", "lab up --profile: profile %s installed OK.") % profile)
    return 0


def lab_status(lab_url):
    """Check the lab status without starting anything; print the result."""
    try:
        from . import lab as lab_mod
        status = lab_mod.lab_status(lab_url)
        print("Status lab %s:" % lab_url)
        for key in ("mariadb", "php", "wordpress", "http"):
            print(_t("lab_status_line_fmt", '  %-10s: %s') % (key, status.get(key, _t("unknown", "unknown"))))
        return 0 if status.get("wordpress") else 1
    except ImportError:
        pass
    except Exception as exc:
        print(_t("lab_status_check_failed", 'lab status: the lab module failed to check: %s') % exc)
        return 1
    script = _lab_script_path()
    if os.path.isfile(script):
        try:
            proc = subprocess.run(
                ["bash", script, "status"], capture_output=True, text=True,
                timeout=60)
            print(proc.stdout, end="")
            if proc.stderr:
                print(proc.stderr, end="", file=sys.stderr)
            return proc.returncode
        except Exception as exc:
            print(_t("lab_status_script_failed", 'lab status: script failed: %s') % exc)
            return 1
    print(_t("lab_status_module_lab_script_missing", 'lab status: module lab & script lab-up.sh not yet available — minimal HTTP probe to %s') % lab_url)
    status, _body = http_get(lab_url, timeout=5)
    if status == 0:
        print(_t("http_unreachable_lab_not_running", '  http      : unreachable (lab VM not running)'))
        print(_t("mariadb_unknown", '  mariadb   : unknown'))
        print(_t("php_unknown", '  php       : unknown'))
        print(_t("wordpress_not_running", '  wordpress : not running'))
        return 1
    print("  http      : %s" % status)
    print(_t("mariadb_unknown_module_lab_missing", '  mariadb   : unknown (module lab not yet available)'))
    print(_t("php_unknown_module_lab_not_yet_available", '  php       : unknown (module lab not yet available)'))
    print(_t("wordpress_status", '  wordpress : %s') % (_t("likely_running", "likely running") if status == 200
                                else _t("unknown", "unknown")))
    return 0 if status == 200 else 1


# ---------------------------------------------------------------------------
# JSON + dedup + tool versions
# ---------------------------------------------------------------------------

def _write_json(path, data):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)


def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def dedupe_findings(findings):
    """Merge findings of the same kind in one run into ONE finding.

    Dedup key: (kind, file). If two findings have the same kind + file that
    same (e.g. missing-cap-check in the same handler via two vectors),
    merge: snippets merged (max 3, unique), all vectors recorded,
    merged_from records the merged id. If only one finding per
    key, return it as-is.
    """
    grouped = {}
    order = []
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        key = (finding.get("kind") or "?",
               finding.get("file") or "?")
        if key not in grouped:
            grouped[key] = dict(finding)
            grouped[key]["vectors"] = list(
                finding.get("vectors") or
                ([finding.get("vector_id")] if finding.get("vector_id")
                 else []))
            grouped[key]["merged_from"] = []
            order.append(key)
            continue
        base = grouped[key]
        for vector in (finding.get("vectors") or
                       ([finding.get("vector_id")]
                        if finding.get("vector_id") else [])):
            if vector and vector not in base["vectors"]:
                base["vectors"].append(vector)
        if finding.get("id") and finding["id"] != base.get("id"):
            base["merged_from"].append(finding["id"])
        snippet = finding.get("snippet")
        if snippet and snippet not in (base.get("snippet") or ""):
            base["snippet"] = ((base.get("snippet") or "") + "\n---\n"
                               + snippet)
    return [grouped[key] for key in order]


def _collect_tool_versions():
    """Collect the versions of the tools used (reproducibility).

    Python + curl always recorded; tool external (wpscan, nuclei, ffuf,
    ...) recorded if the tools.py module is available. Never fails —
    if it cannot be read, fill in "unknown".
    """
    versions = {"python": sys.version.split()[0]}
    try:
        proc = subprocess.run(["curl", "--version"],
                              capture_output=True, text=True, timeout=10)
        versions["curl"] = (proc.stdout.splitlines() or ["?"])[0]
    except Exception:
        versions["curl"] = "unknown"
    try:
        from . import tools as tools_mod
        versions.update(tools_mod.tool_versions())
    except Exception:
        pass
    return versions


def _extract_log_excerpt(log_path, keywords, max_lines=12):
    """Quote progress.log lines that mention either keyword.

    Used to fill finding["log_excerpt"] so that the folder level
    self-contained (spec update #3): each finding carries log evidence
    that is relevant to it.
    """
    try:
        with open(log_path, "r", encoding="utf-8",
                  errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return ""
    hits = [ln for ln in lines
            if any(kw and kw in ln for kw in keywords)]
    return "\n".join(hits[-max_lines:])


# ---------------------------------------------------------------------------
# wp-audit list
# ---------------------------------------------------------------------------

def list_audits(audits_dir="audits"):
    """Show the audit history (target, version, verdict, date)."""
    rows = []
    try:
        names = sorted(os.listdir(audits_dir))
    except OSError:
        names = []
    for name in names:
        path = os.path.join(audits_dir, name)
        if not os.path.isdir(path):
            continue
        # The results-<slug>/ folder is not the audit directory (finding container).
        if name.startswith("results-"):
            continue
        audit = _read_json(os.path.join(path, "audit.json")) or {}
        verdict = _read_json(os.path.join(path, "verdict.json")) or {}
        # audit.json nested: plugin{slug,version}, verdict{decision},
        # generated_at (ISO). Fallback to shape flat old if present.
        plugin = audit.get("plugin") or {}
        if isinstance(plugin, dict):
            slug = plugin.get("slug") or name
            version = plugin.get("version") or "?"
        else:
            slug = name
            version = audit.get("version") or "?"
        verdict_data = audit.get("verdict") or {}
        decision = (verdict_data.get("decision")
                    if isinstance(verdict_data, dict) else None) \
            or audit.get("verdict") or verdict.get("decision") or "?"
        if isinstance(decision, dict):
            decision = decision.get("decision", "?")
        date = ((audit.get("generated_at") or "")[:10]
                or audit.get("audit_date") or audit.get("date") or "?")
        rows.append((slug, version, str(decision), str(date)))
    if not rows:
        print(_t("no_audit_in_yet", 'No audit in %s yet.') % audits_dir)
        print(_t("run_audit_hint", 'Run: wp-audit <slug-plugin>'))
        return 0
    print(_t("audit_list_header_fmt", '%-28s %-12s %-20s %s') % (_t("label_target", "Target"), _t("label_version", "Version"), _t("label_verdict", "Verdict"), _t("label_date", "Date")))
    print("-" * 76)
    for slug, version, decision, date in rows:
        print("%-28s %-12s %-20s %s" % (slug, version, decision, date))
    print("")
    print(_t("total_audit", "Total: %d audit.") % len(rows))
    return 0


# ---------------------------------------------------------------------------
# --recheck
# ---------------------------------------------------------------------------

def recheck(slug, opts):
    """Re-check freshness + probes after a version bump.

    - Take the latest metadata; compare the version with the last audit.
    - SAME version: re-run the old audit probes (retest) + check for duplicates
      + update the verdict/report in the same directory.
    - Version BUMPED: run the full audit to the new directory, record the bump.
    Return exit code.
    """
    from . import checkpoint as checkpoint_mod
    from . import fetch as fetch_mod
    quiet = bool(getattr(opts, "quiet", False))
    lab_url = validate_lab_url(opts.lab_url)
    audits_dir = getattr(opts, "audits_dir", None) or "audits"
    audit_dir = checkpoint_mod.find_audit_dir(audits_dir, slug)
    if not audit_dir:
        _say(_t("recheck_no_audit_yet", 'recheck: no audit yet for %s — run the full audit first: wp-audit %s') % (slug, slug), quiet)
        return 2
    old_fetch = _read_json(os.path.join(audit_dir, "fetch.json")) or {}
    old_meta = old_fetch.get("meta") or {}
    old_version = old_meta.get("version") or "?"
    _say(_t("recheck_version_audit_last", 'recheck %s: version audit last %s') % (slug, old_version),
         quiet)
    meta = fetch_mod.fetch_plugin(slug)
    if meta.get("error"):
        _say(_t("recheck_metadata_failed", 'recheck failed: metadata cannot be retrieved: %s')
             % meta["error"], quiet)
        return 1
    new_version = meta.get("version") or "?"
    if new_version != old_version:
        _say(_t("version_bump_run_full_audit", 'Version bump: %s -> %s. Run audit full to directory new.') % (old_version, new_version), quiet)
        return run_full_audit(slug, "plugin", opts)
    _say(_t("same_version_rerun_probes", 'Same version (%s). Re-running the old audit probes...')
         % new_version, quiet)
    try:
        from . import retest as retest_mod
        result = retest_mod.retest(slug, audit_dir, lab_url, audit_dir)
        _say(_t("recheck_done_s", 'recheck done: %s') % result.get("summary", result), quiet)
        return 0
    except ImportError:
        _say(_t("recheck_module_retest_not_yet_available", 'recheck: module retest not yet available.'), quiet)
        return 1
    except Exception as exc:
        _say(_t("recheck_failed_s", 'recheck failed: %s') % exc, quiet)
        return 1

# ---------------------------------------------------------------------------
# Pipeline audit 4 stage
# ---------------------------------------------------------------------------

_DECISION_RANK = {"SUBMIT-CANDIDATE": 4, "DISCLOSE-TO-VENDOR": 3,
                  "PARK": 2, "SKIP": 1}


def _overall_decision(decisions):
    """Decision overall: that strongest from decision per finding."""
    best = None
    best_rank = 0
    for decision in decisions or []:
        rank = _DECISION_RANK.get(decision, 0)
        if rank > best_rank:
            best_rank = rank
            best = decision
    return best or "NO-FINDING"


def _unique_out_dir(base):
    """If the audit directory is already present (audit done previously),
    add suffix -2, -3, ... so that audit new not overwrite old."""
    if not os.path.exists(base):
        return base
    n = 2
    while os.path.exists("%s-%d" % (base, n)):
        n += 1
    return "%s-%d" % (base, n)


def _lab_admin_login(lab_url, cookie_dir):
    """Login admin lab, return path jar cookie or None.

    Order: env WP_AUDIT_LAB_ADMIN_USER/PASS (default admin/labadmin123 —
    dummy password for the low-memory lab that already known), then account dummy
    ``labadmin`` from config.DUMMY_USERS. All of this is LAB-ONLY.
    """
    from . import lab as lab_mod
    candidates = []
    user = os.environ.get("WP_AUDIT_LAB_ADMIN_USER") or "admin"
    pwd = os.environ.get("WP_AUDIT_LAB_ADMIN_PASS") or "labadmin123"
    candidates.append((user, pwd))
    lab_user, lab_pass = config.DUMMY_USERS.get(
        "labadmin", ("labadmin", "lab-admin-pass"))
    if (lab_user, lab_pass) not in candidates:
        candidates.append((lab_user, lab_pass))
    for username, password in candidates:
        try:
            return lab_mod.wp_login(lab_url, username, password, cookie_dir)
        except Exception:
            continue
    return None


def _save_checkpoint(out_dir, slug, kind, version, completed, stage,
                     extra=None):
    """Write a checkpoint after one stage is done (resume/checkpoint)."""
    from . import checkpoint as checkpoint_mod
    state = {"slug": slug, "kind": kind, "version": version,
             "out_dir": os.path.abspath(out_dir),
             "stage": stage,
             "completed_stages": sorted(completed),
             "updated": _now_iso()}
    if extra:
        state.update(extra)
    try:
        checkpoint_mod.write_checkpoint(out_dir, state)
    except Exception:
        pass
    return state


def _append_stage_summary(report_path, stages, tool_versions):
    """Add per-stage summary + tool versions to the end of report.md."""
    lines = ["", "## Stage summary", "",
             "| Stage | Seconds | Counts |",
             "|-------|---------|--------|"]
    for entry in stages:
        counts = entry.get("counts") or {}
        counts_text = ", ".join("%s=%s" % (k, v)
                                for k, v in sorted(counts.items()))
        lines.append("| %s | %.1f | %s |"
                     % (entry.get("stage", "?"),
                        entry.get("seconds", 0.0), counts_text or "-"))
    lines.append("")
    lines.append("## Tool versions")
    lines.append("")
    for name in sorted(tool_versions):
        lines.append("- %s: %s" % (name, tool_versions[name]))
    lines.append("")
    lines.append(_t("no_results_folder_clean_note", '_No results folder = clean: if there is none folder `results-<slug>/`, audit this find 0 finding._'))
    lines.append("")
    try:
        with open(report_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
    except OSError:
        pass


def _timebox_hit(deadline, out_dir, slug, kind, version, completed,
                 stage):
    """True if --max-time expires: save the checkpoint + tell the user.

    The caller must `return 2` if this is True (clean stop,
    resumable via `wp-audit resume <slug>`).
    """
    if deadline is None or time.time() < deadline:
        return False
    try:
        _save_checkpoint(out_dir, slug, kind, version, completed, stage)
    except Exception:
        pass
    print(_t("time_box_hit_max_time_audit_paused_at_st", "Time-box hit (--max-time): audit paused at stage %s — "
          "checkpoint saved, resume with `wp-audit resume %s`.")
          % (stage, slug))
    return True


def _parse_max_time_fallback(spec):
    """Parse --max-time without module timebox ("30m"/"2h"/"90s"/"120").

    Return second (int); ValueError if unknown format.
    """
    text = str(spec or "").strip().lower()
    if not text:
        raise ValueError(_t("empty_max_time", "empty --max-time"))
    mult = {"s": 1, "m": 60, "h": 3600}
    if text[-1] in mult:
        number, unit = text[:-1], text[-1]
    else:
        number, unit = text, "s"
    try:
        value = int(number)
    except ValueError:
        raise ValueError(_t("unknown_duration_format", 'unknown format: %r (example: 30m, 2h, 90s)')
                         % spec)
    if value <= 0:
        raise ValueError(_t("max_time_must_be_positive", '--max-time must > 0'))
    return value * mult[unit]


def _load_cached_audit(audits_dir, slug):
    """Load the latest fetch/static/matrix for the slug (if present).

    Used in --offline and --dry-run mode (without network). Return
    dict {fetch, static, matrix, dir} or None if there is none cache.
    """
    try:
        from . import checkpoint as checkpoint_mod
        latest = checkpoint_mod.find_audit_dir(audits_dir, slug)
    except Exception:
        latest = None
    if not latest:
        return None
    fetch = _read_json(os.path.join(latest, "fetch.json")) or {}
    static = _read_json(os.path.join(latest, "static.json")) or {}
    matrix = _read_json(os.path.join(latest, "matrix.json")) or {}
    if not fetch and not static:
        return None
    return {"fetch": fetch, "static": static, "matrix": matrix,
            "dir": latest}


def _dry_run_plan(slug, kind, opts, audits_dir, focus, lang,
                  max_time_seconds, quiet=False, tactics_budget=None,
                  meta_override=None):
    """Audit plan WITHOUT execution whatever (spec #10 dry-run).

    No network fetch, no zip download, no lab.
    Data taken from the last audit cache if present; if there is none,
    use plan generic (type "other", all vector priority).
    Print the EXACT counts: X tactics, Y probes, Z exploits.
    Return exit code 0.

    meta_override: for a local-zip audit, the target identity read
    from the zip itself (slug/version/name) — used for display instead
    of the generic plan meta, since no wordpress.org lookup happens.
    """
    from . import i18n as _i18n
    # Audit preset (--preset / menu): validate early — an unknown
    # preset is a hard error, same as a bad --tactics value. (The
    # vector override below runs inside a try/except that swallows
    # errors, so validation must happen here, not there.)
    _preset_name = getattr(opts, "preset", None)
    if _preset_name:
        from . import presets as _presets_mod
        if _presets_mod.get_preset(_preset_name) is None:
            raise ValueError(_t("unknown_preset_quick_full_deep", "unknown preset: %s (quick/full/deep)")
                             % _preset_name)
    cached = _load_cached_audit(audits_dir, slug)
    if cached:
        fetch = cached["fetch"]
        meta = fetch.get("meta") or {}
        static = cached["static"]
        matrix = cached["matrix"]
        cves = fetch.get("cves") or []
        source_note = "cache: %s" % cached["dir"]
    else:
        meta = {"slug": slug, "version": "?", "name": slug,
                "active_installs": "?"}
        static = {"findings": []}
        matrix = {"plugin_type": "other", "priority_vectors": []}
        cves = []
        source_note = "no cache — generic plan"
    if meta_override is not None:
        meta = dict(meta_override)
        source_note = "local zip file — %s" % (
            meta_override.get("name") or slug)
    plugin_type = matrix.get("plugin_type") or "other"
    static_findings = static.get("findings") or []
    try:
        from . import matrix as matrix_mod
        from . import probes as probes_mod
        if not matrix.get("priority_vectors"):
            matrix = dict(matrix)
            matrix["priority_vectors"] = matrix_mod.priority_vectors(
                plugin_type)
        # Audit preset (--preset / menu): override the vector set so
        # the dry-run plan shows the vectors that would actually run.
        # (Validated at the top of this function.)
        if _preset_name:
            from . import presets as _presets_mod
            matrix = dict(matrix)
            matrix["priority_vectors"] = _presets_mod.preset_vectors(
                _preset_name, plugin_type,
                default_vectors=matrix.get("priority_vectors"))
        plan = probes_mod.build_plan(
            plugin_type, static_findings, matrix, focus=focus)
    except Exception:
        plan = []
    # CVE-to-probe (spec #9): probe derived CVE from cache.
    cve_probes = []
    try:
        from . import cve_probe as _cve_probe_mod
        cve_probes = _cve_probe_mod.cve_probes_for_audit(
            {"meta": meta, "cves": cves}) or []
    except Exception:
        cve_probes = []
    # Counts massive generation (spec #10) — pure combinatorial,
    # without execution.
    counts = {"tactics": 0, "probes": len(plan) + len(cve_probes),
              "exploits": 0}
    try:
        from . import massprobe as _mass_mod
        counts = _mass_mod.estimate_counts(
            plugin_type, static_findings, cves, budget=tactics_budget)
        counts["probes"] = max(counts.get("probes", 0),
                               len(plan) + len(cve_probes))
    except Exception:
        try:
            from . import mutations as _mut_mod
            total = 0
            for bug_class in _mut_mod.BASE_TACTICS:
                total += _mut_mod.count_tactics(bug_class)
            counts["tactics"] = (min(total, tactics_budget)
                                 if tactics_budget else total)
        except Exception:
            pass
        try:
            from . import exploits as _exp_mod
            counts["exploits"] = _exp_mod.count_exploits()
        except Exception:
            pass
    print("")
    print(_i18n.t("dry_run", lang=lang))
    print("  Target: %s %s (%s)" % (slug, meta.get("version") or "?",
                                     kind))
    print(_t("source", "  Source: %s") % source_note)
    print(_t("plugin_type", "  Plugin type: %s") % plugin_type)
    if _preset_name:
        print(_t("audit_preset", "  Audit preset: %s") % _preset_name)
    print(_t("priority_vectors", "  Priority vectors: %s")
          % ", ".join(matrix.get("priority_vectors") or []))
    print(_t("static_findings_cached", "  Static findings (cached): %d") % len(static_findings))
    print(_t("runnable_probes_planned_library_cve_deri", "  Runnable probes planned (library): %d (+ %d CVE-derived)")
          % (len(plan), len(cve_probes)))
    print(_t("tactics_mutation_engine_budget", "  Tactics (mutation engine): %d (budget: %d)")
          % (counts["tactics"], tactics_budget or 0))
    print(_t("exploits_template_library", "  Exploits (template library): %d") % counts["exploits"])
    # Binder counts (v1.1): (target, param, bug-class) bindings from
    # the cached static analysis — pure, no execution.
    binder_counts = None
    try:
        from . import binder as _binder_mod
        binder_counts = _binder_mod.estimate_binder_counts(
            static, plugin_type, budget=tactics_budget)
    except Exception:
        binder_counts = None
    if binder_counts:
        print(_t("binder_mass_tactics_bound_to_endpoints_b", "  Binder (mass tactics bound to endpoints): "
              "%d bindings across %d targets — %d screen probes "
              "planned, %d deferred, %d unbound sinks, %d skipped "
              "entry points")
              % (binder_counts["bindings"], binder_counts["targets"],
                 binder_counts["screen_probes"],
                 binder_counts["deferred_bindings"],
                 binder_counts["unbound_sinks"],
                 binder_counts["skipped_entries"]))
    print(_t("total_probe_runs_in_plan_one_run_per_tac", "  TOTAL probe runs in plan: %d (one run per tactic; "
          "library probes included)") % counts["probes"])
    print(_t("note_binder_mass_probes_run_in_stage_2_w", "  NOTE: binder mass probes run in Stage 2 within the "
          "tactics budget (library probes first, then binder screen "
          "probes; screen hits are confirmed with a control pair "
          "before they count as findings)."))
    if max_time_seconds:
        print(_t("max_time_seconds", "  Max time: %d seconds") % max_time_seconds)
    print(_t("lab_not_touched_in_dry_run", "  Lab: %s (not touched in dry-run)")
          % (getattr(opts, "lab_url", None)
             or "http://127.0.0.1:8080"))
    print(_t("compat_pre_check_runs_after_stage_1_targ", "  Compat pre-check: runs after Stage 1 (target requirements "
          "vs lab WordPress/PHP/plugins); missing dependencies are "
          "auto-installed in the lab, never a reason to abort — "
          "anything that cannot be installed is noted in the "
          "coverage statement. --skip-compat-check turns it off."))
    print(_t("nothing_executed_plan_only", "  (Nothing executed — plan only.)"))
    print("")
    return 0


# ---------------------------------------------------------------------------
# Audit source: wordpress.org slug, local ZIP, or direct download URL
# ---------------------------------------------------------------------------

def _resolve_audit_source(slug, kind, opts, allow_download=True):
    """Work out what is being audited, from the CLI input.

    Returns a dict: mode ("slug" | "zip" | "url"), slug, kind, version,
    name, zip_path (local file, for zip mode), download_url (normalized,
    for url mode), temp_dir (None — the URL is downloaded later, in
    Stage 0, once the audit directory exists).

    - ``wp-audit <slug>`` → mode "slug" (wordpress.org, as before).
    - ``wp-audit ./plugin.zip`` / ``wp-audit --zip <path>`` → mode
      "zip": the file is read and validated now (plugin/theme header),
      slug + kind + version come from the zip itself.
    - ``wp-audit --url <url>`` → mode "url": only the URL is
      normalized now (Google Drive share links converted); the
      download + validation happen in Stage 0. slug/version are
      unknown until then (None here).

    Raises ValueError on conflicting or invalid input (the caller
    prints it as "Error: ..." and exits 1). Never downloads anything
    when allow_download is False (dry-run).
    """
    from . import zipinput as _zip_mod
    zip_opt = getattr(opts, "zip", None)
    url_opt = getattr(opts, "url", None)
    if zip_opt and url_opt:
        raise ValueError(_t("use_only_one_of_zip_and_url_not_both", "use only one of --zip and --url, not both"))
    if slug and (zip_opt or url_opt):
        raise ValueError(
            _t("give_either_a_slug_or_zip_url_not_both_g", "give either a slug or --zip/--url, not both (got slug %r "
            "with %s)") % (slug, "--zip" if zip_opt else "--url"))
    if zip_opt:
        if not os.path.isfile(zip_opt):
            raise ValueError(_t("zip_file_not_found", "zip file not found: %s") % zip_opt)
        info = _zip_mod.inspect_zip(zip_opt)
        # Slug-mismatch check: no requested slug here (the identity
        # comes from the zip), so this compares the folder against
        # the plugin/theme name in the headers — a renamed folder or
        # a zip holding a different plugin than its folder suggests
        # must not sail into the audit unnoticed.
        mismatch = _check_slug_mismatch(zip_opt)
        if info["kind"] != kind:
            _say(_t("detected_from_the_zip_overrides_kind", "Detected %s %s from the zip (overrides --kind %s).")
                 % (info["kind"], info["slug"], kind))
        return {"mode": "zip", "slug": info["slug"],
                "kind": info["kind"],
                "version": info["version"] or "unknown",
                "name": info["name"],
                "zip_path": os.path.abspath(zip_opt),
                "download_url": None, "temp_dir": None,
                "slug_mismatch_confirmed": bool(mismatch["mismatch"])}
    if url_opt:
        if not allow_download:
            raise ValueError(
                _t("dry_run_cannot_plan_a_url_audit_without", "--dry-run cannot plan a --url audit without "
                "downloading the file first — download it and use "
                "--zip, or run the audit without --dry-run"))
        norm_url = _zip_mod.normalize_download_url(url_opt)
        return {"mode": "url", "slug": None, "kind": kind,
                "version": None, "name": None, "zip_path": None,
                "download_url": norm_url, "temp_dir": None}
    if slug and slug.lower().endswith(".zip"):
        if os.path.isfile(slug):
            info = _zip_mod.inspect_zip(slug)
            mismatch = _check_slug_mismatch(slug)
            if info["kind"] != kind:
                _say(_t("detected_from_the_zip_overrides_kind", "Detected %s %s from the zip (overrides --kind %s).")
                     % (info["kind"], info["slug"], kind))
            return {"mode": "zip", "slug": info["slug"],
                    "kind": info["kind"],
                    "version": info["version"] or "unknown",
                    "name": info["name"],
                    "zip_path": os.path.abspath(slug),
                    "download_url": None, "temp_dir": None,
                    "slug_mismatch_confirmed":
                        bool(mismatch["mismatch"])}
        raise ValueError(
            _t("zip_file_not_found_a_positional_argument", "zip file not found: %s (a positional argument ending in "
            ".zip is read as a local file, not a slug)") % slug)
    if not slug:
        raise ValueError(
            _t("no_target_give_a_slug_wp_audit_slug_a_pa", "no target — give a slug (wp-audit <slug>), a path to a "
            ".zip file, --zip <path>, or --url <url>"))
    return {"mode": "slug", "slug": slug, "kind": kind,
            "version": None, "name": slug, "zip_path": None,
            "download_url": None, "temp_dir": None}


def _stage1_local_zip(source, out_dir, slug):
    """Local zip path for Stage 1 of a zip/URL audit.

    Order: (1) a copy already staged in the audit dir (a previous
    Stage 1 attempt put it there), (2) the zip_path on record when
    it still exists on disk — the original local file (zip mode) or
    the temp download (url mode), (3) a fresh download (url mode —
    resume after an interrupted Stage 0/1). Raises ValueError when
    no copy is available anymore.
    """
    staged = os.path.join(out_dir, "source", slug + ".zip")
    if os.path.isfile(staged):
        return staged
    existing = source.get("zip_path")
    if existing and os.path.isfile(existing):
        return existing
    if source.get("mode") == "url" and source.get("download_url"):
        from . import zipinput as _zip_mod
        import shutil
        import tempfile
        tmp_dir = tempfile.mkdtemp(prefix="wp-audit-url-")
        tmp_zip = os.path.join(tmp_dir, "download.zip")
        try:
            _zip_mod.download_url_zip(source["download_url"], tmp_zip)
        except Exception:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise
        # Resume re-download: the mismatch check runs again unless
        # the original run already confirmed it (recorded in
        # fetch.json as slug_mismatch_confirmed).
        if not source.get("slug_mismatch_confirmed"):
            mismatch = _check_slug_mismatch(tmp_zip)
            source["slug_mismatch_confirmed"] = bool(
                mismatch["mismatch"])
        source["zip_path"] = tmp_zip
        source["temp_dir"] = tmp_dir
        return tmp_zip
    raise ValueError(
        _t("local_zip_for_is_no_longer_available_mod", "local zip for %s is no longer available (mode %s) — re-run "
        "the audit with --zip/--url") % (slug, source.get("mode")))


def _cleanup_source_temp(source):
    """Remove the temporary download dir of a URL audit, if any.

    Only the temp dir is removed — the copy staged in the audit dir
    (out_dir/source/<slug>.zip) follows the normal --keep-zip rules,
    and a user-supplied local file is never touched.
    """
    import shutil
    tmp_dir = (source or {}).get("temp_dir")
    if tmp_dir and os.path.isdir(tmp_dir):
        shutil.rmtree(tmp_dir, ignore_errors=True)
        source["temp_dir"] = None


def _auto_lab_profiles(slug, meta, static_data, out_dir, lab_url, opts,
                       static_only, compat_data, log_path, quiet):
    """Stage 1 profile confirmation + selective auto-apply (v1.2, P0).

    Called from ``run_full_audit`` after Stage 1 and the compat
    pre-check, before any dynamic probe. Steps:

    1. Detect from the fetch metadata (hunt-time detection, repeated
       here so a direct ``wp-audit <slug>`` run gets it too).
    2. Confirm from the target's actual ``Requires Plugins:`` header
       (readme, via ``compat.parse_requirements``) and record the
       confirmed profile in ``static.json`` (``lab_profiles`` key).
    3. Unless auto profiles are off (setting ``lab.auto_profiles``
       or ``--skip-profile-auto``) or the run is ``--static-only``,
       apply only the confirmed profile(s) via
       ``lab_profiles.apply_auto_profiles`` — which enforces the
       two-LMS conflict rule, the multisite prompt-once gating
       (setting ``lab.allow_multisite_auto`` / CLI
       ``--allow-multisite-auto``), and a pre-conversion snapshot.
       The apply record is written to ``profiles.json`` in the audit
       dir and attached to ``compat_data`` (coverage statement).

    Never raises for a profile problem: a failure is logged and the
    audit continues with the lab as-is (the compat pre-check still
    catches undeclared dependencies). Returns the apply record dict.
    """
    import sys
    from . import profiles as profiles_mod
    from . import settings as settings_mod
    record = {"detected": [], "confirmed": [], "applied": [],
              "skipped": [], "failed": [], "network": False,
              "snapshot_dir": None, "multisite_prompted": False,
              "auto_profiles": True}
    static_root = os.path.join(
        out_dir, (static_data or {}).get("root_dir") or "source")
    detected = profiles_mod.detect_profiles(slug, meta or {})
    header_slugs = []
    try:
        from . import compat as compat_mod
        header_slugs = (compat_mod.parse_requirements(
            meta or {}, static_root).get("requires_plugins") or [])
    except Exception:
        header_slugs = []
    confirmed = profiles_mod.confirm_profiles(detected, header_slugs)
    record["detected"] = confirmed["detected"]
    record["confirmed"] = confirmed["confirmed"]
    record["requires_plugins"] = confirmed["requires_plugins"]
    auto = (not bool(getattr(opts, "skip_profile_auto", False))
            and settings_mod.load_auto_profiles())
    record["auto_profiles"] = auto
    # Record the confirmed profile in static.json (coverage).
    if isinstance(static_data, dict):
        static_data["lab_profiles"] = {
            "detected": confirmed["detected"],
            "from_header": confirmed["from_header"],
            "confirmed": confirmed["confirmed"],
            "requires_plugins": confirmed["requires_plugins"],
            "auto_profiles": auto}
        try:
            _write_json(os.path.join(out_dir, "static.json"), static_data)
        except Exception:
            pass
    if confirmed["confirmed"]:
        _log(log_path, _t("lab_profile_detected",
                          "Lab profile detected: %s")
             % ", ".join(confirmed["confirmed"]), quiet)
    else:
        _log(log_path, "Lab profile detected: none (bare lab is enough).",
             quiet)
    if not auto:
        _log(log_path, _t("lab_profile_auto_off",
                          "Lab auto profiles OFF — detection skipped; compat pre-check "
                          "still runs."), quiet)
        return record
    if static_only:
        _log(log_path, "Lab auto profiles skipped: --static-only "
             "(no dynamic phase, no lab).", quiet)
        return record
    if not confirmed["confirmed"]:
        return record
    from . import lab_profiles as lab_profiles_mod
    allow_multisite_auto = (
        bool(getattr(opts, "allow_multisite_auto", False))
        or settings_mod.load_allow_multisite_auto())
    interactive = bool(sys.stdin.isatty()
                       and not getattr(opts, "yes", False))

    def _snapshot(lab_url_arg, wp_dir_arg):
        from . import snapshot as snapshot_mod
        snap_dir = os.path.join(out_dir, "lab-snapshot-pre-multisite")
        return snapshot_mod.snapshot(lab_url_arg, wp_dir_arg, snap_dir)

    apply_record = lab_profiles_mod.apply_auto_profiles(
        confirmed["confirmed"], lab_url,
        wp_dir=getattr(opts, "wp_dir", None),
        allow_multisite_auto=allow_multisite_auto,
        interactive=interactive, snapshot_fn=_snapshot,
        target_slug=slug, metadata=meta or {},
        requires_plugins=header_slugs)
    record.update({key: apply_record.get(key)
                   for key in ("applied", "skipped", "failed", "network",
                               "snapshot_dir", "multisite_prompted")})
    record["detected"] = confirmed["detected"]
    record["confirmed"] = confirmed["confirmed"]
    record["requires_plugins"] = confirmed["requires_plugins"]
    try:
        _write_json(os.path.join(out_dir, "profiles.json"), record)
    except Exception:
        pass
    if isinstance(static_data, dict):
        static_data["lab_profiles"]["applied"] = record["applied"]
        static_data["lab_profiles"]["network"] = record["network"]
        try:
            _write_json(os.path.join(out_dir, "static.json"), static_data)
        except Exception:
            pass
    if isinstance(compat_data, dict):
        compat_data["lab_profiles"] = record
        # Skipped / failed profiles are untested areas: record them
        # in the coverage statement like any other compat gap.
        coverage = compat_data.get("coverage")
        if not isinstance(coverage, list):
            coverage = []
            compat_data["coverage"] = coverage
        for item in record["skipped"]:
            coverage.append(
                {"item": "lab profile %s" % item.get("profile"),
                 "reason": item.get("reason")})
        for item in record["failed"]:
            coverage.append(
                {"item": "lab profile %s" % item.get("profile"),
                 "reason": item.get("detail")})
        try:
            _write_json(os.path.join(out_dir, "compat.json"), compat_data)
        except Exception:
            pass
    for profile in record["applied"]:
        _log(log_path, _t("lab_profile_applied",
                          "Lab profile applied: %s") % profile, quiet)
    for item in record["skipped"]:
        _log(log_path, _t("lab_profile_skipped",
                          "Lab profile skipped: %s (%s)")
             % (item.get("profile"), item.get("reason")), quiet)
    for item in record["failed"]:
        _log(log_path, _t("lab_profile_failed",
                          "Lab profile failed: %s (%s)")
             % (item.get("profile"), item.get("detail")), quiet)
    if record["network"]:
        _log(log_path, _t("lab_profile_network_results",
                          "Lab is a multisite network — results are read as network "
                          "results, not single-site results."), quiet)
    return record


def run_full_audit(slug, kind, opts, resume_from=None):
    """Run audit full 4 stage for one plugin/themes.

    Order: fetch (Stage 0) -> static (Stage 1) -> dynamic (Stage 2)
    -> external tools (Stage 3) -> retest (Stage 4, only if present
    finding CONFIRMED) -> verdict + report + results folders.
    Return exit code (0 = done, 1 = failed fetch, 2 = cancelled).
    """
    import shutil
    import time
    from . import checkpoint as checkpoint_mod
    from . import fetch as fetch_mod
    quiet = bool(getattr(opts, "quiet", False))
    dry_run = bool(getattr(opts, "dry_run", False))
    static_only = bool(getattr(opts, "static_only", False))
    keep_zip = bool(getattr(opts, "keep_zip", False))
    allow_remote = bool(getattr(opts, "allow_remote_lab", False))
    # Verbose language + severity focus (spec #9): flag CLI takes precedence over
    # config; without flag, use config (default: language en, focus
    # all severity ON). Key config `language` (new); `lang` old
    # still read as alias by settings.load_language().
    try:
        from . import i18n as _i18n
        from . import settings as _settings_mod
        _cfg_lang = getattr(opts, "lang", None)
        if not _cfg_lang:
            _cfg_lang = _settings_mod.load_language()
        _i18n.set_lang(_cfg_lang)
        lang = _i18n.get_lang()
    except Exception:
        lang = "en"
    try:
        from . import settings as _settings_mod
        _sev_flag = getattr(opts, "severity", None)
        focus = (_settings_mod.parse_severity_flag(_sev_flag)
                 if _sev_flag else _settings_mod.load_focus())
    except Exception:
        focus = None
    # Rate limit (spec #9): toggle `no_rate_limit` from settings
    # (default True = without throttling, local lab). With
    # --allow-remote-lab toggle FORCED OFF (rate limit on).
    try:
        from . import settings as _settings_mod
        no_rate_limit = _settings_mod.load_no_rate_limit()
    except Exception:
        no_rate_limit = True
    throttle = not no_rate_limit
    if allow_remote:
        throttle = True
        try:
            from . import i18n as _i18n
            _say(_i18n.t("rate_limit_forced"), quiet)
        except Exception:
            pass
    # Tactic budget (spec #11): --tactics takes precedence over settings
    # (default 50000, range 1..181731, streaming — not cap 10 thousand).
    try:
        from . import settings as _settings_mod
        _tactics_raw = getattr(opts, "tactics", None)
        tactics_budget = _settings_mod.parse_tactics_flag(
            _tactics_raw,
            default=_settings_mod.load_tactics_budget())
    except ValueError as exc:
        raise ValueError(str(exc))
    except Exception:
        tactics_budget = 50000
    # Audit preset (menu / --preset): a preset bundles a tactics
    # budget + a vector set. The preset budget overrides --tactics
    # and the settings budget; the vector set is applied to the
    # Stage 1 matrix below. Unknown preset -> hard error, same as a
    # bad --tactics value (never silently run the wrong preset).
    _preset_name = getattr(opts, "preset", None)
    if _preset_name:
        try:
            from . import presets as _presets_mod
            _preset = _presets_mod.get_preset(_preset_name)
            if _preset is None:
                raise ValueError(
                    _t("unknown_preset_quick_full_deep", "unknown preset: %s (quick/full/deep)") % _preset_name)
            tactics_budget = _preset["tactics"]
        except ValueError:
            raise
        except Exception:
            pass
    # Destructive-probe guard (spec #11 P2): read-only default.
    allow_destructive = bool(getattr(opts, "allow_destructive", False))
    # Audit source (zip/URL input): resolve what is being audited.
    # Zip mode: slug/kind/version come from the file itself. URL mode:
    # they are still unknown here (downloaded + validated in Stage 0).
    # Dry-run never downloads, so --url is refused by the resolver.
    source = _resolve_audit_source(slug, kind, opts,
                                   allow_download=not dry_run)
    slug = source["slug"] or slug
    kind = source["kind"]
    # Time-boxing (spec #10): --max-time limit duration audit;
    # if it expires, audit checkpoint + clean stop (resumable).
    max_time_seconds = None
    _max_time_raw = getattr(opts, "max_time", None)
    if _max_time_raw:
        try:
            from . import timebox as _timebox_mod
            max_time_seconds = _timebox_mod.parse_max_time(_max_time_raw)
        except ImportError:
            max_time_seconds = _parse_max_time_fallback(_max_time_raw)
        except ValueError as exc:
            raise ValueError(_t("max_time", "--max-time: %s") % exc)
    _deadline = (time.time() + max_time_seconds
                 if max_time_seconds else None)
    if getattr(opts, "no_color", False):
        os.environ["NO_COLOR"] = "1"
    lab_url = validate_lab_url(opts.lab_url, allow_remote=allow_remote)
    audits_dir = getattr(opts, "audits_dir", None) or "audits"
    out_dir = getattr(opts, "out", None)
    completed = set()
    if resume_from:
        out_dir = resume_from.get("out_dir") or out_dir
        completed = set(resume_from.get("completed_stages") or [])
        kind = resume_from.get("kind") or kind
    if not out_dir and not resume_from and slug:
        # (URL audits have no slug yet — the download in Stage 0
        # derives it; they resume via `wp-audit resume <slug>`.)
        latest = checkpoint_mod.find_audit_dir(audits_dir, slug)
        if latest:
            cp = checkpoint_mod.load_checkpoint(latest)
            if cp and cp.get("stage") not in (None, "done"):
                resume_from = cp
                completed = set(cp.get("completed_stages") or [])
                out_dir = cp.get("out_dir") or latest
                kind = cp.get("kind") or kind
                _say(_t("auto_resume_continue_interrupted", 'Auto-resume: continue the audit %s interrupted in stage %s.') % (slug, cp.get("stage")), quiet)
    # ---- --dry-run (spec #10): plan ONLY, without execution whatever.
    # No network fetch, no zip download, no lab.
    # (First dry-run running after Stage 1 — that downloaded the zip;
    # now dry-run is actually execution-free.)
    if dry_run:
        meta_override = None
        if source["mode"] == "zip":
            meta_override = {"slug": slug, "version": source["version"],
                             "name": source["name"],
                             "active_installs": "?", "source": "zip"}
        return _dry_run_plan(slug, kind, opts, audits_dir, focus, lang,
                             max_time_seconds, quiet=quiet,
                             tactics_budget=tactics_budget,
                             meta_override=meta_override)
    # ---- Pre-audit core integrity check (wpcore): verify the lab's
    # WordPress core files against the official wordpress.org checksums
    # before any stage runs. WARN, never block (decision documented in
    # wpaudit/wpcore.py): a tampered lab core makes dynamic results less
    # representative, never unsafe — the lab is local-only with dummy
    # data, and static analysis never touches the lab at all. The check
    # never crashes the audit and never claims "clean" when it could not
    # verify. --skip-core-check turns it off.
    core_check = None
    compat_data = {}
    if not getattr(opts, "skip_core_check", False):
        try:
            from . import wpcore as _wpcore_mod
            core_check = _wpcore_mod.pre_audit_core_check(
                lab_url, wp_dir=getattr(opts, "wp_dir", None))
            for _line in _wpcore_mod.format_core_check_banner(core_check):
                _say(_line, quiet)
        except Exception as _exc:  # never fail the audit on the check
            _say(_t("core_integrity_check_failed_to_run_the_l", "Core integrity check failed to run (%s) — the lab "
                 "core could NOT be verified; audit continues.") % _exc,
                 quiet)
    # Event log (spec #9 P1): audit started (dry-run not audit).
    try:
        from . import events as _events_mod
        _events_mod.log_event("audit_started", slug=slug, kind=kind,
                              version=version, out_dir=out_dir)
    except Exception:
        pass
    stages = []

    # ---- Stage 0: fetch (metadata + Patchstack + CVE + freshness) ----
    t0 = time.time()
    if "fetch" in completed and out_dir:
        fetch_data = _read_json(os.path.join(out_dir, "fetch.json")) or {}
        meta = fetch_data.get("meta") or {}
        ps = fetch_data.get("patchstack") or {}
        cves = fetch_data.get("cves") or []
        warnings = fetch_data.get("warnings") or []
    elif getattr(opts, "offline", False):
        # Mode --offline (spec #9): only data cache, without network.
        try:
            from . import i18n as _i18n
            _say(_i18n.t("offline_mode", lang=lang), quiet)
        except Exception:
            pass
        cached = _load_cached_audit(audits_dir, slug)
        if not cached:
            try:
                from . import i18n as _i18n
                _say(_i18n.t("offline_no_cache", lang=lang, slug=slug),
                     quiet)
            except Exception:
                pass
            return 1
        fetch_data = cached["fetch"]
        meta = fetch_data.get("meta") or {}
        ps = fetch_data.get("patchstack") or {}
        cves = fetch_data.get("cves") or []
        warnings = fetch_data.get("warnings") or []
    else:
        if source["mode"] in ("zip", "url"):
            # Local file / direct URL: no wordpress.org metadata
            # exists for this source — the identity comes from the
            # zip headers. Patchstack + CVE history are still tried
            # best-effort by the derived slug (their failures are
            # recorded as "not confirmed", never fatal).
            if source["mode"] == "url":
                _say(_t("downloading", "Downloading %s ... ") % source["download_url"],
                     quiet)
                import shutil
                import tempfile
                from . import zipinput as _zip_mod
                tmp_dir = tempfile.mkdtemp(prefix="wp-audit-url-")
                tmp_zip = os.path.join(tmp_dir, "download.zip")
                try:
                    info = _zip_mod.download_url_zip(
                        source["download_url"], tmp_zip)
                except Exception:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                    raise
                source["slug"] = info["slug"]
                source["kind"] = info["kind"]
                source["version"] = info["version"] or "unknown"
                source["name"] = info["name"]
                source["zip_path"] = tmp_zip
                source["temp_dir"] = tmp_dir
                slug = info["slug"]
                kind = info["kind"]
                _say(_t("downloaded", "Downloaded %s %s (%s).")
                     % (info["kind"], info["slug"], source["version"]),
                     quiet)
                # Slug-mismatch check (same as zip mode): the download
                # may hold a different plugin than the URL suggested.
                # Runs here, before Stage 1 extracts or analyzes
                # anything; a confirmed mismatch is recorded so a
                # later resume does not ask again.
                mismatch = _check_slug_mismatch(tmp_zip)
                source["slug_mismatch_confirmed"] = bool(
                    mismatch["mismatch"])
            meta = {"kind": kind, "slug": slug, "name": source["name"],
                    "version": source["version"],
                    "author": None, "requires": None, "tested": None,
                    "requires_php": None, "active_installs": None,
                    "last_updated": None,
                    "download_link": source.get("download_url"),
                    "homepage": None, "changelog": "",
                    "source": source["mode"], "is_latest": False,
                    "error": None}
            ps = fetch_mod.fetch_patchstack(slug, kind=kind)
            cves = fetch_mod.fetch_cve_history(
                slug, token=os.environ.get("WPSCAN_TOKEN"), kind=kind)
            warnings = [
                "Source is a %s, not a wordpress.org slug — install "
                "counts, last-updated date and the latest-version "
                "check are unavailable; scope checks must be done "
                "manually before any submission."
                % ("local zip file" if source["mode"] == "zip"
                   else "direct download URL")]
            if isinstance(ps, dict) and ps.get("error"):
                warnings.append("Patchstack unconfirmed: %s"
                                % ps["error"])
            fetch_data = {"meta": meta, "patchstack": ps, "cves": cves,
                          "warnings": warnings, "date": _today(),
                          "source": {"mode": source["mode"],
                                     "zip_path": source.get("zip_path"),
                                     "download_url":
                                         source.get("download_url"),
                                     "temp_dir":
                                         source.get("temp_dir"),
                                     "slug_mismatch_confirmed":
                                         bool(source.get(
                                             "slug_mismatch_confirmed"))}}
        else:
            _say(_t("fetching_plugin_info_for", "Fetching plugin info for %s ... ") % slug, quiet)
            meta = (fetch_mod.fetch_plugin(slug) if kind == "plugin"
                    else fetch_mod.fetch_theme(slug))
            if meta.get("error"):
                _say(_t("fetch_failed_s", 'Fetch failed: %s') % meta["error"], quiet)
                return 1
            ps = fetch_mod.fetch_patchstack(slug, kind=kind)
            cves = fetch_mod.fetch_cve_history(
                slug, token=os.environ.get("WPSCAN_TOKEN"), kind=kind)
            warnings = fetch_mod.freshness_gate(meta, ps)
            fetch_data = {"meta": meta, "patchstack": ps, "cves": cves,
                          "warnings": warnings, "date": _today()}
    # Effective source for Stage 1: a resumed audit reads it from
    # fetch.json (the original --zip/--url is not on the resume
    # command line); a fresh audit uses the resolved source.
    effective_source = source
    if isinstance(fetch_data, dict) and fetch_data.get("source"):
        effective_source = fetch_data["source"]
    version = meta.get("version") or "?"
    # Field mapping for report/audit.json: fetch_plugin returns
    # the latest version as-is (is_latest None) — because we always
    # request info without a specific version, the version returned IS the
    # latest. The Patchstack scraper uses the "vdp_status" key, while
    # the report uses "vdp" — normalize here so it displays correctly.
    if not meta.get("error") and meta.get("is_latest") is None:
        meta["is_latest"] = True
    if isinstance(ps, dict) and "vdp" not in ps:
        ps["vdp"] = ps.get("vdp_status")
    if not out_dir:
        out_dir = _unique_out_dir(
            os.path.join(audits_dir, "%s-%s" % (slug, version)))
    os.makedirs(out_dir, exist_ok=True)
    log_path = os.path.join(out_dir, "progress.log")
    _write_json(os.path.join(out_dir, "fetch.json"), fetch_data)
    if core_check:
        # Full core-check result lives next to fetch.json; its warnings
        # also join the report warnings so the report carries them.
        _write_json(os.path.join(out_dir, "core-check.json"), core_check)
        for _w in core_check.get("warnings") or []:
            if _w not in warnings:
                warnings.append(_w)
    _log(log_path,
         _t("stage_0_done_installs_patchstack_present", "Stage 0 done: %s %s, %s installs, Patchstack %s present / %s "
         "patched, %d CVE entries, %d freshness warnings.")
         % (meta.get("name") or slug, version,
            meta.get("active_installs") or "?",
            ps.get("present", "?"), ps.get("patched", "?"),
            len([c for c in cves if isinstance(c, dict)
                 and not c.get("error")]),
            len(warnings)), quiet)
    for warning in warnings:
        _log(log_path, _t("freshness_warning", "Freshness warning: %s") % warning, quiet)
    completed.add("fetch")
    stages.append({"stage": "fetch", "seconds": time.time() - t0,
                   "counts": {"cve_entries": len(cves),
                              "warnings": len(warnings)}})
    _save_checkpoint(out_dir, slug, kind, version, completed, "fetch")

    # ---- Stage 1: static (code audit + matrix + hypotheses + plan) ----
    from . import matrix as matrix_mod
    from . import probes as probes_mod
    from . import profiler as profiler_mod
    from . import static as static_mod
    t0 = time.time()
    plan = []
    matrix_data = {}
    if "static" in completed:
        static_data = _read_json(os.path.join(out_dir, "static.json")) or {}
        matrix_data = _read_json(os.path.join(out_dir, "matrix.json")) or {}
        plan_data = _read_json(
            os.path.join(out_dir, "probe-plan.json")) or {}
        plan = plan_data.get("plan") or []
    else:
        cve_clean = [c for c in cves
                     if isinstance(c, dict) and c.get("id")
                     and not c.get("error")]
        if effective_source["mode"] in ("zip", "url"):
            # Local file / direct URL: the zip is already on disk
            # (validated in Stage 0 / at the command line) — copy it
            # into the audit dir and extract from there, exactly like
            # a wordpress.org download. Same safety lock as the rest
            # of the tool: the code is only ever executed in the lab.
            local_zip = _stage1_local_zip(effective_source, out_dir,
                                          slug)
            zip_url = (effective_source.get("download_url")
                       or effective_source.get("zip_path") or "")
            static_data = static_mod.run_static(
                out_dir, slug, zip_url, cve_list=cve_clean,
                local_zip=local_zip,
                source_label=("direct URL"
                              if effective_source["mode"] == "url"
                              else "local zip"))
            _cleanup_source_temp(effective_source)
        else:
            if kind == "theme":
                zip_url = meta.get("download_link") or \
                    config.WPORG_THEME_DOWNLOAD.format(slug=slug,
                                                       version=version)
            else:
                zip_url = meta.get("download_link") or \
                    config.WPORG_PLUGIN_DOWNLOAD.format(slug=slug,
                                                        version=version)
            # Slug-mismatch check (slug mode): a wordpress.org zip
            # always carries the slug as its top-level folder, so a
            # different folder means the download is not the plugin
            # that was asked for. The zip is fetched here, to the
            # exact path run_static will use — download_binary reuses
            # an already-downloaded valid zip, so this costs no
            # second download and changes nothing about the normal
            # flow (run_static still takes the slug-mode path, with
            # its own retry/resume + disk guards). The check runs
            # before run_static extracts or analyzes anything. When
            # the pre-download itself fails, or the file is not a
            # valid plugin/theme zip, the check is skipped and
            # run_static handles the download as before — a failed
            # check never fails an audit that would otherwise run.
            # Only a user who declines the warning (or a
            # non-interactive run) aborts the audit, via ValueError.
            _mismatch = None
            try:
                from .utils import download_binary as _dl_bin
                from . import zipinput as _zip_mod
                _pre_zip = os.path.join(out_dir, "source", slug + ".zip")
                os.makedirs(os.path.join(out_dir, "source"),
                            exist_ok=True)
                _dl_bin(zip_url, _pre_zip)
                _mismatch = _zip_mod.slug_mismatch_info(
                    _pre_zip, requested_slug=slug)
            except Exception as _exc:
                _log(log_path, _t("slug_mismatch_check_skipped_continuing_w", "Slug-mismatch check skipped (%s) — "
                     "continuing with the normal download.") % _exc,
                     quiet)
            if _mismatch and _mismatch["mismatch"]:
                _confirm_slug_mismatch(_mismatch)
            static_data = static_mod.run_static(out_dir, slug, zip_url,
                                                cve_list=cve_clean)
            if _mismatch is None:
                # Pre-download failed, so the check above was skipped.
                # run_static has now downloaded the zip itself; run
                # the mismatch check on that actual file instead of
                # silently never checking it.
                try:
                    from . import zipinput as _zip_mod2
                    _post_zip = os.path.join(out_dir, "source",
                                             slug + ".zip")
                    if os.path.exists(_post_zip):
                        _mismatch = _zip_mod2.slug_mismatch_info(
                            _post_zip, requested_slug=slug)
                        if _mismatch and _mismatch["mismatch"]:
                            _confirm_slug_mismatch(_mismatch)
                except ValueError:
                    raise
                except Exception as _exc:
                    _log(log_path,
                         "Slug-mismatch post-check failed (%s) — "
                         "zip identity not verified." % _exc, quiet)
        # Guard DB (spec #9 P1): skip static findings that already
        # marked false-positive / guard in audit previously — re-audit
        # not repeat hypothesis dead.
        try:
            from . import guarddb as _guard_mod
            _kept, _skipped = _guard_mod.apply_guards(
                slug, static_data.get("findings") or [])
            if _skipped:
                static_data["findings"] = _kept
                static_data["guard_skipped"] = [
                    {"id": f.get("id"),
                     "reason": f.get("skipped_by_guard")}
                    for f in _skipped]
                _log(log_path,
                     _t("guard_db_static_finding_s_skipped_known", "Guard DB: %d static finding(s) skipped "
                     "(known false-positive/guard).") % len(_skipped),
                     quiet)
        except Exception:
            pass
        # Hotspot map (spec #11 P0): ranking risky files/functions from
        # code smells BEFORE probing — the hottest zone is probed first.
        try:
            from . import hotspots as _hot_mod
            _hotspots = _hot_mod.rank_hotspots(static_data)
            static_data["hotspots"] = _hotspots
            _write_json(os.path.join(out_dir, "hotspots.json"),
                        {"hotspots": _hotspots})
            _top = _hotspots[:3] if isinstance(_hotspots, list) else []
            for _h in _top:
                _log(log_path, _hotspot_log_line(_h), quiet)
        except Exception:
            pass
        try:
            from . import variants as variants_mod
            static_root = os.path.join(
                out_dir, static_data.get("root_dir") or "source")
            variants_mod.run_variants(
                out_dir, os.path.join(out_dir, "static.json"), static_root)
        except Exception as exc:
            _log(log_path, _t("variant_hunter_skipped", "Variant hunter skipped: %s") % exc, quiet)
        if kind == "theme":
            profile = profiler_mod.profile_theme(meta, static_data)
            plugin_type = profile.get("type") or "theme-other"
        else:
            profile = profiler_mod.profile_plugin(meta, static_data)
            plugin_type = profile.get("type") or "other"
        matrix_data = {"plugin_type": plugin_type, "profile": profile,
                       "priority_vectors": matrix_mod.priority_vectors(
                           plugin_type)}
        # Audit preset: override the vector set — quick = core vectors
        # only, deep = every vector in the matrix, full = the default
        # per-type priority vectors above. Recorded in matrix.json so
        # the report shows which preset ran.
        if _preset_name:
            try:
                from . import presets as _presets_mod
                matrix_data["priority_vectors"] = \
                    _presets_mod.preset_vectors(
                        _preset_name, plugin_type,
                        default_vectors=matrix_data["priority_vectors"])
                matrix_data["preset"] = _presets_mod.normalize_preset_choice(
                    _preset_name)
            except ValueError:
                raise
            except Exception:
                pass
        _write_json(os.path.join(out_dir, "matrix.json"), matrix_data)
        hyp_map = {}
        for finding in static_data.get("findings") or []:
            try:
                record = matrix_mod.new_hypothesis(out_dir, {
                    "title": finding.get("title") or finding.get("kind"),
                    "entrypoint": "%s:%s" % (finding.get("file"),
                                             finding.get("line")),
                    "role": finding.get("role"),
                    "root_problem": finding.get("title")
                                  or finding.get("kind"),
                    "guard": finding.get("guard") or "",
                    "missing_condition": finding.get("missing_condition")
                                       or "",
                    "status": "candidate"})
                hyp_map[finding.get("id")] = record.get("id")
            except Exception:
                pass
        _write_json(os.path.join(out_dir, "hypotheses-map.json"), hyp_map)
        plan = probes_mod.build_plan(
            plugin_type, static_data.get("findings") or [], matrix_data,
            focus=focus)
        # CVE-to-probe (spec #9 P0): probe derived CVE historical — each
        # CVE mapped to template probe from CWE + its components.
        try:
            from . import cve_probe as _cve_probe_mod
            _cve_probes = _cve_probe_mod.cve_probes_for_audit(fetch_data) \
                or []
            if _cve_probes:
                _seen_ids = {p.get("id") for p in plan}
                _added = 0
                for _probe in _cve_probes:
                    if _probe.get("id") not in _seen_ids:
                        plan.append(_probe)
                        _seen_ids.add(_probe.get("id"))
                        _added += 1
                if _added:
                    _log(log_path,
                         _t("cve_to_probe_probe_s_added_from_historic", "CVE-to-probe: %d probe(s) added from historical "
                         "CVEs.") % _added, quiet)
        except Exception:
            pass
        _write_json(os.path.join(out_dir, "probe-plan.json"),
                    {"plugin_type": plugin_type, "plan": plan})
        # Destructive-probe guard (spec #11 P2): probes are read-only by default; delete/overwrite only with --allow-destructive
        # (lab-only — lab_url is already certainly localhost here).
        try:
            from . import destructive as _destr_mod
            plan, _blocked = _destr_mod.check_destructive(
                plan, allow_destructive=allow_destructive)
            if _blocked:
                _log(log_path,
                     _t("destructive_guard_probe_s_blocked_read_o", "Destructive guard: %d probe(s) blocked "
                     "(read-only default; use --allow-destructive to run "
                     "them in the lab).") % len(_blocked), quiet)
                _write_json(os.path.join(out_dir, "probe-plan.json"),
                            {"plugin_type": plugin_type, "plan": plan,
                             "blocked_destructive": _blocked})
        except Exception:
            pass
    static_findings = static_data.get("findings") or []
    _log(log_path,
         _t("stage_1_done_files_lines_static_findings", "Stage 1 done: %s files / %s lines, %d static leads, "
         "type=%s, %d probes planned.")
         % (static_data.get("files", "?"), static_data.get("lines", "?"),
            len(static_findings),
            matrix_data.get("plugin_type") or "?",
            len(plan)), quiet)
    completed.add("static")
    stages.append({"stage": "static", "seconds": time.time() - t0,
                   "counts": {"files": static_data.get("files", 0),
                              "findings": len(static_findings),
                              "probes_planned": len(plan)}})
    _save_checkpoint(out_dir, slug, kind, version, completed, "static")
    # Time-box (spec #10): clean stop if --max-time expires.
    if _timebox_hit(_deadline, out_dir, slug, kind, version, completed,
                    "static"):
        return 2

    # ---- Lab compatibility pre-check (v1.1): requirements of the
    # target vs what the lab runs. Missing dependencies are
    # AUTO-INSTALLED (wp-cli / lab upload path), never a reason to
    # abort: what cannot be installed is warned about, recorded in
    # compat.json + the coverage statement, and the audit continues
    # with what is available. --skip-compat-check turns it off.
    # Runs after Stage 1 because "Requires Plugins:" only exists in
    # the extracted readme; the check itself never touches the lab
    # over HTTP (wp-cli + local files only).
    if not getattr(opts, "skip_compat_check", False):
        try:
            from . import compat as _compat_mod
            _compat_path = os.path.join(out_dir, "compat.json")
            if os.path.isfile(_compat_path):
                compat_data = _read_json(_compat_path) or {}
                _log(log_path,
                     _t("compat_pre_check_loaded_from_a_previous", "Compat pre-check loaded from a previous run "
                     "(%d unresolved item(s)).")
                     % len(compat_data.get("unresolved") or []), quiet)
            else:
                _static_root = os.path.join(
                    out_dir, static_data.get("root_dir") or "source")
                compat_data = _compat_mod.run_compat_check(
                    meta, _static_root, lab_url,
                    wp_dir=getattr(opts, "wp_dir", None),
                    install=not static_only)
                _write_json(_compat_path, compat_data)
            for _line in _compat_mod.format_compat_banner(compat_data):
                _log(log_path, _line, quiet)
        except Exception as exc:
            _log(log_path,
                 _t("compat_pre_check_failed_to_run_requireme", "Compat pre-check failed to run (%s) — requirements "
                 "were not verified; audit continues.") % exc, quiet)

    # ---- Auto lab profiles (v1.2, P0): Stage 1 confirmation +
    # selective auto-apply before dynamic probes. Detection ran at
    # hunt time; here the Requires Plugins header confirms it, and
    # only the confirmed profile(s) are applied to the lab — never
    # all of them. The compat pre-check above still runs (and still
    # catches undeclared dependencies in the coverage statement)
    # even when auto profiles are off.
    try:
        _profiles_record = _auto_lab_profiles(
            slug, meta, static_data, out_dir, lab_url, opts,
            static_only, compat_data, log_path, quiet)
    except Exception as _exc:
        _log(log_path,
             "Auto lab profiles failed (%s) — audit continues with "
             "the lab as-is." % _exc, quiet)

    # (dry-run old here already moved to start run_full_audit —
    # _dry_run_plan() — so that dry-run actually execution-free.)

    # Resource guard (spec #10): before the massive dynamic phase, check
    # RAM/disk — the low-memory machine ~3.5 GB RAM. If low: pause + checkpoint,
    # continue later via `wp-audit resume <slug>`. Static-only audits run
    # no dynamic phase, so the guard must not block them: on a low-RAM
    # machine it otherwise pauses every static audit after Stage 1 and
    # verdict/report are never produced.
    if not static_only:
        try:
            from . import resources as _res_mod
            _ok, _res_report = _res_mod.check_resources(path=out_dir)
            if not _ok:
                _log(log_path,
                     _t("resource_guard_low_resources_pausing_che", "Resource guard: low resources (%s) — pausing, "
                     "checkpoint saved.") % _res_report, quiet)
                _save_checkpoint(out_dir, slug, kind, version, completed,
                                 "static")
                _say(_t("paused_low_ram_disk_checkpoint_saved_fre", "Paused: low RAM/disk — checkpoint saved. Free space "
                     "(`wp-audit clean`) then `wp-audit resume %s`.")
                     % slug, quiet)
                return 2
        except Exception:
            pass

    # ---- Stage 2: dynamic (lab probes, single curl, one by one) ----
    from . import lab as lab_mod
    t0 = time.time()
    dynamic_data = {"lab_url": lab_url,
                    "summary": {"total": 0, "closed": 0, "confirmed": 0,
                                "inconclusive": 0, "skipped": 0},
                    "probes": [], "status": "skipped", "reason": ""}
    # One unique canary suffix per audit run (e.g. AMP-A1B2C3D4):
    # class markers become WP-AUDIT-CANARY-<CLASS>-<SLUG>-<HEX> so
    # a leftover marker from an earlier audit (e.g. a stored
    # payload still in the lab database) cannot be misread as a
    # new finding. A resumed audit reuses the recorded suffix —
    # the resume branch below replaces dynamic_data with the
    # stored record, which already carries it.
    try:
        from . import canaries as _canaries_mod
        dynamic_data["canary_suffix"] = \
            _canaries_mod.new_audit_suffix(slug)
    except Exception:
        dynamic_data["canary_suffix"] = None
    cookies = {}
    context = {}
    factory_result = None
    _factory_state = {}
    if isinstance(resume_from, dict):
        if kind == "theme" and resume_from.get("theme_factory"):
            _factory_state = {"theme_factory":
                              resume_from.get("theme_factory")}
        elif resume_from.get("factory"):
            _factory_state = {"factory": resume_from.get("factory")}
    if static_only:
        dynamic_data["reason"] = "--static-only: dynamic phase skipped."
        _log(log_path, _t("stage_2_skipped_static_only", "Stage 2 skipped: --static-only."), quiet)
    elif "dynamic" in completed:
        dynamic_data = _read_json(
            os.path.join(out_dir, "dynamic.json")) or dynamic_data
        dynamic_data.setdefault("status", "done")
        _log(log_path, _t("stage_2_done_resumed_probes_confirmed", "Stage 2 done (resumed): %s probes, %s confirmed.")
             % ((dynamic_data.get("summary") or {}).get("total", 0),
                (dynamic_data.get("summary") or {}).get("confirmed", 0)),
             quiet)
    else:
        lab_info = lab_mod.lab_status(lab_url)
        if not lab_info.get("wordpress"):
            dynamic_data["reason"] = (
                "lab not running (WordPress not responding in %s) — "
                "run `wp-audit lab up`, then `wp-audit resume %s`."
                % (lab_url, slug))
            _log(log_path, _t("stage_2_skipped_lab_down", "Stage 2 skipped: lab down."), quiet)
        else:
            cookie_dir = os.path.join(out_dir, "cookies")
            admin_jar = _lab_admin_login(lab_url, cookie_dir)
            if admin_jar is None:
                dynamic_data["reason"] = (
                    "login admin lab failed — check WP_AUDIT_LAB_ADMIN_USER / "
                    "WP_AUDIT_LAB_ADMIN_PASS or password admin lab.")
                _log(log_path, _t("stage_2_skipped_admin_login_failed", "Stage 2 skipped: admin login failed."),
                     quiet)
            else:
                cookies["admin"] = admin_jar
                # Compat pre-check retry (v1.1): plugin dependencies
                # the pre-check could not install without wp-cli get
                # a second attempt now that an admin session exists
                # (wp-admin upload path). Never fails the audit:
                # failures stay in compat.json + the coverage
                # statement, and probing continues.
                if compat_data.get("unresolved"):
                    try:
                        from . import compat as _compat_mod
                        _compat_mod.retry_plugin_installs(
                            compat_data, lab_url, admin_jar,
                            wp_dir=getattr(opts, "wp_dir", None))
                        _write_json(
                            os.path.join(out_dir, "compat.json"),
                            compat_data)
                        for _line in _compat_mod.format_compat_banner(
                                compat_data):
                            _log(log_path, _line, quiet)
                    except Exception as exc:
                        _log(log_path, _t("compat_retry_skipped", "Compat retry skipped: %s") % exc,
                             quiet)
                roles_needed = sorted(
                    {str(p.get("role") or "unauthenticated").lower()
                     for p in plan})
                for role in roles_needed:
                    if role in ("subscriber", "customer"):
                        key = "labsub" if role == "subscriber" else "labcust"
                        uname, pwd = config.DUMMY_USERS[key]
                        try:
                            lab_mod.ensure_user(lab_url, admin_jar, uname,
                                                role, pwd)
                            cookies[role] = lab_mod.wp_login(
                                lab_url, uname, pwd, cookie_dir)
                        except Exception as exc:
                            _log(log_path,
                                 _t("user_failed_prepared", "User %s (%s) failed prepared: %s")
                                 % (uname, role, exc), quiet)
                try:
                    fixtures = lab_mod.ensure_fixtures(lab_url, admin_jar)
                    context = {
                        "post_id": fixtures.get("public_post") or 1,
                        "private_post_id": fixtures.get("private_post")
                                         or 1,
                        "draft_post_id": fixtures.get("draft_post") or 1,
                        "page_id": fixtures.get("page") or 1,
                        "user_id": 1}
                except Exception as exc:
                    _log(log_path, _t("fixtures_failed_s", 'Fixtures failed: %s') % exc, quiet)
                    fixtures = {}
                zip_path = os.path.join(out_dir, "source", slug + ".zip")
                if os.path.exists(zip_path):
                    try:
                        installed = lab_mod.install_plugin(
                            lab_url, admin_jar, zip_path)
                        _log(log_path,
                             _t("plugin_install_in_lab", "Plugin install in lab: %s")
                             % ("OK" if installed else
                                "FAILED -- autonomous install exhausted "
                                "(coverage gap; see log above)"), quiet)
                    except Exception as exc:
                        _log(log_path, _t("install_plugin_failed_log", 'Install plugin failed: %s') % exc,
                             quiet)
                # Object factory (v1.1): create the plugin type's key
                # objects (form/product/course/...) in the lab so the
                # probes for those flows have something to target.
                # Never fails the audit: objects that cannot be created
                # become guided-manual instructions instead.
                try:
                    from . import factory as _factory_mod
                    _static_root = os.path.join(
                        out_dir, static_data.get("root_dir") or "source")
                    if kind == "theme":
                        factory_result = \
                            _factory_mod.ensure_theme_fixtures(
                                lab_url, admin_jar,
                                matrix_data.get("plugin_type")
                                or "theme-other", slug,
                                static_data=static_data,
                                static_root=_static_root,
                                state=_factory_state)
                    else:
                        factory_result = _factory_mod.ensure_type_fixtures(
                            lab_url, admin_jar,
                            matrix_data.get("plugin_type") or "other", slug,
                            static_data=static_data,
                            static_root=_static_root,
                            state=_factory_state)
                    for _key, _obj in (
                            factory_result.get("objects") or {}).items():
                        if isinstance(_obj, dict) and \
                                _obj.get("id") is not None:
                            context["%s_id" % _key] = _obj.get("id")
                    _write_json(os.path.join(out_dir, "factory.json"),
                                factory_result)
                    _log(log_path,
                         _factory_mod.format_factory_report(factory_result),
                         quiet)
                except Exception as exc:
                    _log(log_path, _t("object_factory_skipped", "Object factory skipped: %s") % exc,
                         quiet)
                mvdp = False
                try:
                    from . import scope as scope_mod
                    mvdp = bool(scope_mod.is_mvdp(meta, ps))
                except Exception:
                    mvdp = False
                summary = probes_mod.run_plan(
                    lab_url, plan, static_findings, out_dir,
                    cookies=cookies, context=context,
                    mvdp_confirmed=mvdp, lang=lang, slug=slug)
                dynamic_data = _read_json(
                    os.path.join(out_dir, "dynamic.json")) or dynamic_data
                dynamic_data["status"] = "done"
                _write_json(os.path.join(out_dir, "dynamic.json"),
                            dynamic_data)
                _log(log_path,
                     _t("stage_2_done_probes_closed_confirmed_inc", "Stage 2 done: %d probes — %d closed, %d CONFIRMED, "
                     "%d inconclusive, %d skipped.")
                     % (summary.get("total", 0), summary.get("closed", 0),
                        summary.get("confirmed", 0),
                        summary.get("inconclusive", 0),
                        summary.get("skipped", 0)), quiet)
                try:
                    from . import retest as retest_mod
                    static_root = os.path.join(
                        out_dir, static_data.get("root_dir") or "source")
                    cve_clean = [c for c in cves
                                 if isinstance(c, dict) and c.get("id")
                                 and not c.get("error")]
                    retest_mod.cve_retest(
                        slug, version, lab_url, out_dir, cve_clean,
                        static_root, cookies=cookies, context=context)
                    _log(log_path, _t("cve_re_test_done", "CVE re-test done."), quiet)
                except Exception as exc:
                    _log(log_path, _t("cve_re_test_skipped", "CVE re-test skipped: %s") % exc, quiet)
                # Binder (v1.1): mass tactics bound to the static
                # endpoints. Library probes first, then binder mass
                # probes within the REMAINING tactics budget.
                try:
                    from . import binder as _binder_mod
                    from . import sessions as _sessions_mod
                    _remaining_budget = max(
                        0, tactics_budget - summary.get("total", 0))
                    _remaining_time = (
                        _deadline - time.time()) if _deadline else None
                    if _remaining_budget <= 0:
                        _log(log_path,
                             _t("binder_skipped_no_tactics_budget_left_af", "Binder skipped: no tactics budget left "
                             "after the library probes."), quiet)
                    elif _remaining_time is not None and \
                            _remaining_time <= 0:
                        _log(log_path,
                             _t("binder_skipped_time_box_already_exceeded", "Binder skipped: time-box already "
                             "exceeded."), quiet)
                    else:
                        _store = _sessions_mod.SessionStore(
                            lab_url, cookie_dir)
                        _store.set_admin_jar(admin_jar)
                        _creds = {}
                        for _key in ("labsub", "labcust"):
                            _role, _pwd = config.DUMMY_USERS[_key]
                            _creds[_role] = (_key, _pwd)

                        def _binder_progress(done, total, eta, _result):
                            if done % 500 == 0:
                                _log(log_path,
                                     _t("binder_screen_probes_done", "Binder screen: %d probes done%s.")
                                     % (done,
                                        " (ETA %ds)" % int(eta)
                                        if eta else ""), quiet)

                        _binder = _binder_mod.run_binder(
                            static_data, lab_url, cookies=cookies,
                            context=context, audit_dir=out_dir,
                            plugin_type=matrix_data.get("plugin_type")
                            or "other", slug=slug,
                            budget=_remaining_budget,
                            max_time=_remaining_time,
                            progress=_binder_progress,
                            session_store=_store, credentials=_creds,
                            canary_suffix=dynamic_data.get(
                                "canary_suffix"))
                        # Merge binder results into dynamic.json:
                        # full results only for interesting +
                        # confirmed probes (the short list); totals
                        # still count every binder probe run.
                        _binder_results = _binder.get("results") or []
                        if _binder_results:
                            dynamic_data.setdefault("probes", []).extend(
                                _binder_results)
                            _merged = dynamic_data.get("summary") or {}
                            _merged["total"] = _merged.get("total", 0) + \
                                (_binder.get("screen") or {}).get(
                                    "completed", 0) + \
                                (_binder.get("expanded") or {}).get(
                                    "completed", 0)
                            _merged["confirmed"] = _merged.get(
                                "confirmed", 0) + len(
                                    _binder.get("confirmed") or [])
                            _merged["inconclusive"] = _merged.get(
                                "inconclusive", 0) + sum(
                                    1 for r in _binder_results
                                    if r.get("verdict") == "inconclusive")
                            dynamic_data["summary"] = _merged
                        dynamic_data["binder"] = {
                            k: _binder.get(k) for k in
                            ("status", "reason", "budget", "budget_used",
                             "canary_suffix",
                             "targets", "bindings", "executable_bindings",
                             "deferred_bindings", "unbound_sinks",
                             "skipped_entries", "skipped_entries_count",
                             "uncovered_sinks",
                             "screen", "confirmed", "expanded")
                        }
                        _write_json(os.path.join(out_dir, "dynamic.json"),
                                    dynamic_data)
                        _log(log_path,
                             _t("binder_done_bindings_screen_probes_confi", "Binder done: %s — %d bindings, %d screen "
                             "probes, %d confirmed with control pair, "
                             "budget used %d/%d.")
                             % (_binder.get("status"),
                                _binder.get("bindings", 0),
                                (_binder.get("screen") or {}).get(
                                    "completed", 0),
                                len(_binder.get("confirmed") or []),
                                _binder.get("budget_used", 0),
                                _binder.get("budget", 0)), quiet)
                except Exception as exc:
                    _log(log_path, _t("binder_skipped", "Binder skipped: %s") % exc, quiet)
    if factory_result is not None:
        dynamic_data["factory"] = {
            k: factory_result.get(k) for k in
            ("plugin_type", "theme_type", "slug", "objects", "manual",
             "not_applicable", "errors")
            if k in factory_result
        }
        _write_json(os.path.join(out_dir, "dynamic.json"), dynamic_data)
    if dynamic_data.get("status") == "done":
        completed.add("dynamic")
    stages.append({"stage": "dynamic", "seconds": time.time() - t0,
                   "counts": dict(dynamic_data.get("summary") or {})})
    _factory_extra = None
    if _factory_state.get("theme_factory"):
        _factory_extra = {"theme_factory":
                          _factory_state.get("theme_factory")}
    elif _factory_state.get("factory"):
        _factory_extra = {"factory": _factory_state.get("factory")}
    _save_checkpoint(out_dir, slug, kind, version, completed,
                     "dynamic" if "dynamic" in completed else "static",
                     extra=_factory_extra)
    if _timebox_hit(_deadline, out_dir, slug, kind, version, completed,
                    "dynamic"):
        return 2

    # ---- Stage 3: external tools (leads ONLY — not findings) ----
    t0 = time.time()
    stage3_data = {"status": "skipped", "reason": ""}
    if static_only:
        stage3_data["reason"] = "--static-only"
        _log(log_path, _t("stage_3_skipped_static_only", "Stage 3 skipped: --static-only."), quiet)
    elif "stage3" in completed:
        stage3_data = _read_json(
            os.path.join(out_dir, "stage3.json")) or stage3_data
    elif dynamic_data.get("status") == "done":
        try:
            from . import stage3 as stage3_mod
            stage3_data = stage3_mod.run_stage3(
                lab_url, out_dir, static_summary=static_data,
                suspected_sqli=None, throttle=throttle)
            stage3_data["status"] = "done"
            _log(log_path,
                 _t("stage3_done_tools_leads", 'Stage 3 done: %d tools available, %d leads (leads are NOT findings — confirm with Stage 2 probe).')
                 % ((stage3_data.get("counts") or {}).get(
                        "tools_available", 0),
                    (stage3_data.get("counts") or {}).get(
                        "leads_total", 0)), quiet)
            if stage3_data.get("wpscan_skipped_no_token"):
                # Spec #8: one line note, not error.
                _log(log_path,
                     _t("wpscan_skipped", "WPScan skipped — no API token configured "
                     "(free tier is 25/day)"), quiet)
        except ImportError:
            stage3_data["reason"] = "module stage3 not yet available"
            _log(log_path, _t("stage_3_skipped_module_missing", "Stage 3 skipped: module missing."), quiet)
        except Exception as exc:
            stage3_data = {"status": "error", "reason": str(exc)}
            _log(log_path, _t("stage_3_error", "Stage 3 error: %s") % exc, quiet)
    else:
        stage3_data["reason"] = "dynamic not running — stage 3 need lab."
        _log(log_path, _t("stage_3_skipped_no_dynamic_phase", "Stage 3 skipped: no dynamic phase."), quiet)
    if stage3_data.get("status") == "done":
        completed.add("stage3")
    stages.append({"stage": "stage3", "seconds": time.time() - t0,
                   "counts": dict(stage3_data.get("counts") or {})})
    _save_checkpoint(out_dir, slug, kind, version, completed,
                     "stage3" if "stage3" in completed else
                     ("dynamic" if "dynamic" in completed else "static"))
    if _timebox_hit(_deadline, out_dir, slug, kind, version, completed,
                    "stage3"):
        return 2

    # ---- Stage 4: retest (only if present finding CONFIRMED) ----
    t0 = time.time()
    retest_data = {"status": "skipped", "reason": ""}
    confirmed_count = (dynamic_data.get("summary") or {}).get("confirmed", 0)
    if confirmed_count > 0 and dynamic_data.get("status") == "done":
        if "retest" in completed:
            retest_data = _read_json(
                os.path.join(out_dir, "retest.json")) or retest_data
        else:
            try:
                from . import retest as retest_mod
                retest_data = retest_mod.retest(
                    slug, out_dir, lab_url, out_dir,
                    cookies=cookies or None, context=context or None)
                retest_data["status"] = "done"
                _log(log_path, _t("stage_4_done_retest_finished", "Stage 4 done: retest finished."), quiet)
            except Exception as exc:
                retest_data = {"status": "error", "reason": str(exc)}
                _log(log_path, _t("stage_4_error", "Stage 4 error: %s") % exc, quiet)
    else:
        retest_data["reason"] = ("no CONFIRMED finding — retest "
                                 "only runs if a finding exists.")
        _log(log_path, _t("stage4_skipped", "Stage 4 skipped: no CONFIRMED findings."), quiet)
    if retest_data.get("status") == "done":
        completed.add("retest")
    stages.append({"stage": "retest", "seconds": time.time() - t0,
                   "counts": {}})
    _save_checkpoint(out_dir, slug, kind, version, completed,
                     "retest" if "retest" in completed else
                     ("stage3" if "stage3" in completed else "static"))

    # ---- Verdict (strict gate per finding + dedup + duplicate check) ----
    from . import cvss as cvss_mod
    from . import report as report_mod
    from . import verdict as verdict_mod
    t0 = time.time()
    findings = dedupe_findings(static_findings)
    probe_results = dynamic_data.get("probes") or []
    by_ref = {}
    for result in probe_results:
        for ref in result.get("static_ref") or []:
            by_ref.setdefault(ref, []).append(result)
    plan_by_id = {p.get("id"): p for p in (plan or [])}
    hyp_map = _read_json(
        os.path.join(out_dir, "hypotheses-map.json")) or {}

    def _dup_fetch(dup_slug, dup_finding):
        try:
            ps_fresh = fetch_mod.fetch_patchstack(dup_slug, kind=kind)
        except Exception:
            ps_fresh = {}
        try:
            cves_fresh = fetch_mod.fetch_cve_history(dup_slug, kind=kind)
        except Exception:
            cves_fresh = []
        return {"patchstack": ps_fresh.get("entries") or [],
                "patchstack_entries_partial":
                    bool(ps_fresh.get("entries_partial")),
                "patchstack_entries_error":
                    ps_fresh.get("entries_error") or "",
                "cve": [c for c in cves_fresh
                        if isinstance(c, dict) and not c.get("error")]}

    decisions = []
    folder_findings = []
    for finding in findings:
        refs = by_ref.get(finding.get("id")) or []
        # A CONFIRMED verdict without a vulnerable marker (or a
        # timing confirmation) is not evidence; never let it stamp
        # the finding confirmed or lend it a CVSS vector.
        confirmed = [
            r for r in refs if r.get("verdict") == "CONFIRMED"
            and (r.get("vulnerable_marker_found")
                 or "timing delay" in (r.get("note") or ""))]
        closed = [r for r in refs if r.get("verdict") == "closed"]
        vector = None
        if confirmed:
            vector = (confirmed[0].get("severity_hint")
                      or confirmed[0].get("cvss_vector"))
        score = None
        if vector:
            try:
                score = cvss_mod.score(vector)
            except Exception:
                score = None
        finding["cvss_vector"] = vector
        finding["cvss_score"] = score
        finding["version"] = version
        finding["slug"] = slug
        finding["lab_url"] = lab_url
        if confirmed:
            # The confirming probe's role is the proven attacker
            # role. The static role for sinks is only an initial
            # assumption ("unauthenticated"), which produced
            # reports claiming unauthenticated with a PR:L vector.
            finding["role"] = (confirmed[0].get("role")
                               or finding.get("role")
                               or "unauthenticated")
            # CVSS PR must match the proven role; a mismatch means
            # the vector belongs to a different attack, so drop it
            # instead of publishing an inconsistent score.
            _pr = {"unauthenticated": "PR:N", "subscriber": "PR:L",
                   "customer": "PR:L"}.get(finding["role"])
            if vector and _pr and _pr not in vector:
                vector = None
                score = None
                finding["cvss_vector"] = None
                finding["cvss_score"] = None
        if confirmed:
            finding["status"] = "confirmed"
            steps = []
            for result in confirmed:
                raw = result.get("raw_request") or ""
                if raw:
                    try:
                        # raw_request is a full curl command string;
                        # _clean_curl_args takes an argv list, so
                        # passing the string iterated it character
                        # by character into the PoC steps.
                        import shlex as _shlex
                        from .probes import _clean_curl_command
                        _parts = _shlex.split(raw)
                        if _parts and _parts[0] == "curl":
                            _parts = _parts[1:]
                        steps.append(_clean_curl_command(_parts))
                    except Exception:
                        steps.append(raw)
            finding["steps"] = steps
            finding["probe_template"] = confirmed[0].get("id")
            finding["vector_id"] = (plan_by_id.get(
                confirmed[0].get("id")) or {}).get("vector_id")
            finding["technique"] = (
                "Static pattern %s + probe %s (lab CONFIRMED)"
                % (finding.get("kind"), confirmed[0].get("id")))
            finding["test_user"] = {
                "subscriber": "labsub",
                "customer": "labcust"}.get(
                    confirmed[0].get("role"), "anonymous")
            marker = confirmed[0].get("vulnerable_marker") or ""
            finding["expected_result"] = (
                "HTTP 200 + marker impact visible in body: %s" % marker
                if marker else
                "HTTP 200 + impact visible in the body (see dynamic.json)")
        elif refs and all(r.get("verdict") == "closed" for r in refs):
            finding["status"] = "dead"
            finding["technique"] = (
                "Static pattern %s — all probe close (guard works)"
                % finding.get("kind"))
            hyp_id = hyp_map.get(finding.get("id"))
            if hyp_id:
                try:
                    matrix_mod.mark_dead(
                        out_dir, hyp_id, finding.get("guard") or "",
                        finding.get("missing_condition") or "")
                except Exception:
                    pass
        else:
            finding["status"] = finding.get("status") or "candidate"
            finding["technique"] = (
                "Static-only pattern %s — not yet proven in lab"
                % finding.get("kind"))
        keywords = [finding.get("id"), finding.get("title")]
        if confirmed:
            keywords += [r.get("id") for r in confirmed]
        finding["log_excerpt"] = _extract_log_excerpt(
            log_path, [k for k in keywords if k])
        try:
            dup = verdict_mod.duplicate_check(slug, finding, _dup_fetch)
        except Exception as exc:
            dup = {"date": _today(), "result": "clear",
                   "fetch_error": "duplicate check failed: %s" % exc}
        try:
            decision = verdict_mod.evaluate(
                finding, meta, ps, score, vector,
                dynamic_evidence=confirmed[0] if confirmed else None,
                duplicate_check_result=dup)
        except Exception as exc:
            decision = {"decision": "PARK",
                        "rationale": _t("verdict_evaluation_failed_rationale", 'Verdict evaluation failed (%s) — park as static-only.') % exc,
                        "warnings": [str(exc)]}
        finding["decision"] = decision.get("decision")
        finding["verdict"] = decision
        decisions.append(decision)
        if decision.get("decision") in ("SUBMIT-CANDIDATE",
                                        "DISCLOSE-TO-VENDOR", "PARK"):
            folder_findings.append(finding)
    overall = _overall_decision([d.get("decision") for d in decisions])
    # Focus severity (spec #8): label each finding as in-focus /
    # out-of-focus (parked) — display only, not deletion; strict
    # the submission gate still works as above.
    _in_focus_count = 0
    _parked_focus_count = 0
    if focus is not None:
        try:
            from . import settings as _settings_mod
            for _finding, _decision in zip(findings, decisions):
                _score = _finding.get("cvss_score")
                if _finding.get("zero_day"):
                    _key = "zero-day"
                elif isinstance(_score, (int, float)):
                    _key = _settings_mod.severity_key_for_score(_score)
                else:
                    _key = "low"
                _is_focus = _settings_mod.is_in_focus(_key, focus)
                _decision["focus"] = ("in-focus" if _is_focus
                                      else "out-of-focus")
                _decision["focus_severity"] = _key
                _finding["focus"] = _decision["focus"]
                if _is_focus:
                    _in_focus_count += 1
                else:
                    _parked_focus_count += 1
        except Exception:
            pass
    if overall == "NO-FINDING":
        rationale = _t("no_finding_static_none_passed", 'No finding: no static finding that passed as finding.')
    elif overall == "SUBMIT-CANDIDATE":
        rationale = _t("submit_candidate_finding", 'There is a submit-candidate finding (strict gate passed) — still need approval manual The user before submit.')
    elif overall == "DISCLOSE-TO-VENDOR":
        rationale = _t("lab_confirmed_finding_patchstack_blocked", 'There is a lab-CONFIRMED finding but path Patchstack closed — consider disclosure to vendor.')
    else:
        rationale = _t("finding_parked_static_only", 'Finding parked in the ledger as static-only / below gate — not for submit.')
    verdict_view = {"decision": overall, "rationale": rationale,
                    "decisions": decisions,
                    "findings_count": len(findings),
                    "folder_findings": len(folder_findings),
                    "duplicate_check_note": (
                        "Same-day duplicate check fetches the actual "
                        "Patchstack DB entry list (title, affected "
                        "versions, entry link) and cross-checks matches "
                        "against the local CVE corpus; a possible "
                        "duplicate still needs a manual look in "
                        "Patchstack/WPScan/NVD before submit, and public "
                        "checks cannot rule out private/unpublished "
                        "reports.")}
    _log(log_path,
         _t("verdict_done_findings_enter_folder_resul", "Verdict done: %s (%d findings, %d enter folder result).")
         % (overall, len(findings), len(folder_findings)), quiet)
    if focus is not None and findings:
        try:
            from . import i18n as _i18n
            _log(log_path, _i18n.t(
                "focus_summary", lang=lang,
                in_focus=_in_focus_count, parked=_parked_focus_count),
                quiet)
        except Exception:
            _log(log_path,
                 "Severity focus: %d in-focus, %d parked (outside the focus "
                 "severity)." % (_in_focus_count, _parked_focus_count),
                 quiet)
    stages.append({"stage": "verdict", "seconds": time.time() - t0,
                   "counts": {"findings": len(findings),
                              "folder_findings": len(folder_findings)}})

    # ---- Report + audit.json + results folders (only if present finding) ----
    fetch_view = dict(meta)
    fetch_view["patchstack"] = ps
    fetch_view["freshness_warnings"] = warnings
    fetch_view["sha256"] = static_data.get("sha256") or ""
    fetch_view["audit_date"] = _today()
    tool_versions = _collect_tool_versions()
    data = {"fetch": fetch_view, "static": static_data,
            "dynamic": dynamic_data, "verdict": verdict_view,
            "compat": compat_data,
            "stages": stages, "tool_versions": tool_versions,
            "audit_date": _today(), "slug": slug, "kind": kind,
            "canary_suffix": dynamic_data.get("canary_suffix")}
    report_path = report_mod.render_report(out_dir, data)
    versioned = os.path.join(out_dir, "audit-report-%s.md" % version)
    try:
        shutil.copy(report_path, versioned)
    except OSError:
        pass
    _append_stage_summary(report_path, stages, tool_versions)
    if factory_result is not None:
        try:
            from . import factory as _factory_mod
            with open(report_path, "a", encoding="utf-8") as fh:
                fh.write("\n## Lab objects (factory)\n\n")
                fh.write(_factory_mod.format_factory_report(factory_result))
                fh.write("\n")
        except OSError:
            pass
    # HTML export (spec #9 P0): single self-contained report.html.
    try:
        from . import html_report as _html_mod
        _html_path = _html_mod.render_html_report(out_dir)
        _log(log_path, _t("html_report", "HTML report: %s") % _html_path, quiet)
    except Exception as exc:
        _log(log_path, _t("html_export_skipped", "HTML export skipped: %s") % exc, quiet)
    _write_json(os.path.join(out_dir, "verdict.json"), verdict_view)
    results_dir = None
    if folder_findings:
        # render_finding_folders return LIST path folder finding
        # (one per finding, order same with folder_findings) and already
        # write patchstack-draft.md in each folder — the CLI only needs
        # its folder for notification.
        # Lab environment for the finding docs: the compat pre-check
        # already recorded the lab's WP/PHP versions (compat.json "lab")
        # and Stage 1 recorded the applied profiles (static.json
        # "lab_profiles"). Thread them into a render-only copy of meta
        # so documentation.md shows real values instead of placeholders;
        # values that are still unknown stay absent (the renderer shows
        # an explicit [FILL IN — ...] rather than inventing a version).
        render_meta = dict(meta)
        _lab_info = {}
        _compat_lab = (compat_data or {}).get("lab") or {}
        if isinstance(_compat_lab, dict):
            if _compat_lab.get("wp_version"):
                _lab_info["wp_version"] = _compat_lab["wp_version"]
            if _compat_lab.get("php_version"):
                _lab_info["php_version"] = _compat_lab["php_version"]
        if isinstance(meta.get("lab"), dict):
            _lab_info = {**meta["lab"], **_lab_info}
        if _lab_info:
            render_meta["lab"] = _lab_info
        _lab_profiles = (static_data or {}).get("lab_profiles")
        if _lab_profiles:
            render_meta["lab_profiles"] = _lab_profiles
        created_folders = report_mod.render_finding_folders(
            out_dir, folder_findings, render_meta, lang=lang)
        results_dir = os.path.join(
            os.path.dirname(os.path.abspath(out_dir)), "results-" + slug)
        for finding, folder in zip(folder_findings, created_folders):
            if finding.get("status") == "confirmed":
                try:
                    from . import notify as notify_mod
                    notify_fn = getattr(
                        notify_mod, "notify_confirmed_finding", None)
                    if notify_fn is not None:
                        channel = notify_fn(
                            slug, version, finding, folder,
                            finding.get("log_excerpt"))
                        if channel:
                            _log(log_path,
                                 _t("notification_sent_via_for", "Notification sent via %s for %s.")
                                 % (channel, finding.get("id")), quiet)
                    elif notify_mod.notify_finding(
                            "wp-audit: %s" % slug,
                            "%s CVSS %s — %s"
                            % (finding.get("decision"),
                               finding.get("cvss_score"),
                               finding.get("title"))):
                        _log(log_path,
                             _t("system_notification_sent_for", "System notification sent for %s.")
                             % finding.get("id"), quiet)
                except Exception:
                    pass
    if not keep_zip:
        zip_path = os.path.join(out_dir, "source", slug + ".zip")
        try:
            if os.path.exists(zip_path):
                os.remove(zip_path)
                _log(log_path,
                     _t("downloaded_zip_cleaned_up_use_keep_zip_t", "Downloaded zip cleaned up (use --keep-zip to "
                     "retain)."), quiet)
        except OSError:
            pass
    final_stage = ("done" if ("dynamic" in completed or static_only)
                   else "static")
    _save_checkpoint(out_dir, slug, kind, version, completed, final_stage)
    try:
        from . import i18n as _i18n
        _say(_i18n.t("audit_done", lang=lang, slug=slug, version=version,
                     verdict=overall, path=report_path), quiet)
    except Exception:
        _say("Audit done: %s %s — %s. Report: %s"
             % (slug, version, overall, report_path), quiet)
    if results_dir:
        try:
            from . import i18n as _i18n
            _say(_i18n.t("findings_in", lang=lang,
                         n=len(folder_findings), path=results_dir), quiet)
        except Exception:
            _say("Findings: %d in %s" % (len(folder_findings), results_dir),
                 quiet)
    else:
        try:
            from . import i18n as _i18n
            _say(_i18n.t("no_findings", lang=lang), quiet)
        except Exception:
            _say("No findings — no results folder created "
                 "(no results folder = clean).", quiet)
    # Event log (spec #9 P1): audit done + finding confirmed.
    try:
        from . import events as _events_mod
        _events_mod.log_event(
            "audit_finished", slug=slug, kind=kind, version=version,
            verdict=overall, findings=len(folder_findings),
            out_dir=out_dir)
        for _finding in folder_findings:
            if _finding.get("status") == "confirmed":
                _events_mod.log_event(
                    "finding_confirmed", slug=slug,
                    finding_id=_finding.get("id"),
                    cvss=_finding.get("cvss_score"),
                    decision=_finding.get("decision"))
    except Exception:
        pass
    # Hook hunt (spec #7, guarded): update status slug in hunt state
    # if slug this recorded as candidate hunt. Failed hook not
    # may fail the audit.
    try:
        from . import hunt as _hunt_mod
        if folder_findings:
            _hunt_status = "finding"
            _sev = None
            try:
                from . import cvss as _cvss_mod
                _scores = [f.get("cvss_score")
                           for f in folder_findings
                           if isinstance(f.get("cvss_score"), (int, float))]
                if _scores:
                    _sev = _cvss_mod.severity(max(_scores)).lower()
            except Exception:
                _sev = None
        elif overall == "NO-FINDING":
            _hunt_status, _sev = "clean", None
        else:
            _hunt_status, _sev = "audited", None
        _hunt_mod.mark_audited(slug, kind, _hunt_status, _sev)
    except Exception:
        pass
    return 0

# ---------------------------------------------------------------------------
# Additional commands + CLI dispatch
# ---------------------------------------------------------------------------

_EXTRA_COMMANDS = ("history", "telegram", "config", "selftest",
                   "portfolio", "replay", "learn", "compare")


def _split_command(argv):
    """Split the first command token from the rest.

    If the first token does not name a known command (and is not a flag),
    assume as audit plugin (slug). Return (command, sisa_argv);
    command None means only exists flag global.
    """
    if not argv:
        return None, []
    first = argv[0]
    if first in COMMANDS or first in _EXTRA_COMMANDS:
        return first, argv[1:]
    if first.startswith("-"):
        return None, argv
    return "audit", argv


def build_parser(cfg=None):
    """Argument parser for the main audit command (`wp-audit <slug>`)."""
    cfg = cfg or {}
    parser = argparse.ArgumentParser(
        prog="wp-audit",
        description="Audit WordPress plugins/themes deterministically "
                    "(lab-only, without AI).",
        epilog="Without arguments: interactive menu (if tty). Subcommand: "
               "lab, theme, diff, cvss, draft-check, retest, ledger, hunt, stats, "
               "queue, list, history, resume, settings, init, update, "
               "completions, clean, backup, watchlist, bisect, autopilot, "
               "digest, round-report, doctor, guard, credit, results, hotspots, "
               "diff-audit, vault, h1-ready, bounty, changelog, dna, "
               "session, note, multisite, submissions, ... (see README). `wp-audit doctor` = "
               "self-test CLI headless (render menu in 80x24/120x40).")
    parser.add_argument("slug", nargs="?",
                        help=_t("slug_help", 'slug plugin/themes wordpress.org, or a path to a local .zip file'))
    parser.add_argument("--zip", default=None, metavar="PATH",
                        help=_t("audit_a_local_plugin_theme_zip_file_inst", "audit a local plugin/theme zip file instead "
                             "of a wordpress.org slug"))
    parser.add_argument("--url", default=None, metavar="URL",
                        help=_t("audit_a_plugin_theme_zip_from_a_direct_d", "audit a plugin/theme zip from a direct "
                             "download URL (Google Drive share links are "
                             "converted automatically)"))
    parser.add_argument("--kind", choices=["plugin", "theme"],
                        default="plugin", help=_t("type_target", "type target"))
    parser.add_argument("--lab-url",
                        default=(cfg.get("lab_url") or config.LAB_URL),
                        help=_t("lab_url_help", 'URL lab WordPress local (default: %(default)s)'))
    parser.add_argument("--static-only", action="store_true",
                        help=_t("static_only_help", 'without the dynamic phase (without a lab)'))
    parser.add_argument("--dry-run", action="store_true",
                        help=_t("dry_run_help", 'show the audit plan without execution'))
    parser.add_argument("--quiet", action="store_true",
                        help=_t("quiet_help", 'log verbose to file just'))
    parser.add_argument("--keep-zip", action="store_true",
                        help=_t("keep_zip_help", 'do not delete zip plugin after audit'))
    parser.add_argument("--allow-remote-lab", action="store_true",
                        help=_t("allow_remote_lab_help", 'allow lab non-localhost (need confirmation)'))
    parser.add_argument("--skip-core-check", action="store_true",
                        help=_t("skip_the_pre_audit_wordpress_core_integr", "skip the pre-audit WordPress core integrity "
                             "check (not recommended)"))
    parser.add_argument("--skip-compat-check", action="store_true",
                        help=_t("skip_the_lab_compatibility_pre_check_req", "skip the lab compatibility pre-check "
                             "(requirements vs lab, with auto-install of "
                             "missing dependencies)"))
    parser.add_argument("--skip-profile-auto", action="store_true",
                        help=_t("skip_auto_lab_profiles_help", "skip auto lab profiles (no detection / "
                             "auto-apply of the lab profile a target needs; "
                             "the compat pre-check still runs)"))
    parser.add_argument("--allow-multisite-auto", action="store_true",
                        help=_t("allow_multisite_auto_help", "allow automatic multisite conversion when a "
                             "target needs the multisite profile (no prompt; "
                             "default: prompt asks first, once per lab "
                             "conversion)"))
    parser.add_argument("--wp-dir", default=None, metavar="PATH",
                        help=_t("lab_wordpress_directory_for_the_pre_audi", "lab WordPress directory for the pre-audit "
                             "core integrity check (default: ~/wordpress)"))
    parser.add_argument("--recheck", metavar="SLUG",
                        help=_t("recheck_help", 're-check freshness + probes after a version bump'))
    parser.add_argument("--severity", default=None,
                        help=_t("severity_help", "override focus severity per-run, e.g. 'medium+' (default: from settings)"))
    parser.add_argument("--lang", default=None, choices=["id", "en"],
                        help=_t("lang_help", 'verbose language (default: from config)'))
    parser.add_argument("--no-color", action="store_true",
                        help=_t("no_color_help", 'turn off color ANSI in output'))
    parser.add_argument("--offline", action="store_true",
                        help=_t("offline_help", 'offline mode: only uses cached data, without fetch wordpress.org/Patchstack'))
    parser.add_argument("--max-time", default=None, metavar="DURATION",
                        help=_t("max_time_help", 'bound time audit, e.g. 30m, 2h, 90s — if it expires, checkpoint + clean stop (resumable)'))
    parser.add_argument("--tactics", default=None, metavar="N|max",
                        help=_t("budget_tactics_mutation_engine_per_audit", "budget tactics mutation engine per audit "
                             "(1..181731 or 'max'; default from settings, "
                             "50000)"))
    parser.add_argument("--preset", default=None, metavar="NAME",
                        help=_t("audit_preset_quick_10_000_tactics_core_v", "audit preset: quick (10,000 tactics, core "
                             "vectors), full (50,000 tactics, default "
                             "vectors), deep (181,731 tactics, all "
                             "vectors); overrides --tactics for the budget"))
    parser.add_argument("--allow-destructive", action="store_true",
                        help=_t("allow_probe_destructive_delete_overwrite", "allow probe destructive (delete/overwrite) — "
                             "lab-only; default: probe read-only just "
                             "(spec #11)"))
    parser.add_argument("--out", default=None,
                        help=_t("directory_audit_default_audits_slug_ver", "directory audit (default: audits/<slug>-<ver>)"))
    parser.add_argument("--audits-dir", default="audits",
                        help=_t("audits_dir_help", 'directory history audit'))
    return parser


def history(slug, audits_dir="audits"):
    """Show all past audits for one plugin/theme."""
    rows = []
    try:
        names = sorted(os.listdir(audits_dir))
    except OSError:
        names = []
    for name in names:
        if not name.startswith(slug + "-"):
            continue
        path = os.path.join(audits_dir, name)
        if not os.path.isdir(path):
            continue
        audit = _read_json(os.path.join(path, "audit.json")) or {}
        verdict = _read_json(os.path.join(path, "verdict.json")) or {}
        plugin = audit.get("plugin") or {}
        if isinstance(plugin, dict):
            version = plugin.get("version") or "?"
        else:
            version = audit.get("version") or "?"
        verdict_data = audit.get("verdict") or {}
        decision = (verdict_data.get("decision")
                    if isinstance(verdict_data, dict) else None) \
            or audit.get("verdict") or verdict.get("decision") or "?"
        if isinstance(decision, dict):
            decision = decision.get("decision", "?")
        date = ((audit.get("generated_at") or "")[:10]
                or audit.get("audit_date") or audit.get("date") or "?")
        findings = verdict.get("findings_count", "?")
        rows.append((version, str(decision), str(findings), str(date)))
    if not rows:
        print(_t("no_audit_for_yet", 'No audit for %s in %s yet.') % (slug, audits_dir))
        return 1
    print(_t("history_audit", 'History audit %s:') % slug)
    print(_t("audit_history_header_fmt", '%-12s %-20s %-10s %s') % (_t("label_version", "Version"), _t("label_verdict", "Verdict"), _t("label_findings", "Findings"),
                                    _t("label_date", "Date")))
    print("-" * 60)
    for version, decision, findings, date in rows:
        print("%-12s %-20s %-10s %s" % (version, decision, findings, date))
    print("")
    print(_t("total_audit", "Total: %d audit.") % len(rows))
    return 0


def _default_wp_dir():
    """Default WordPress directory (container-aware, same as lab-up.sh):
    $HOME/wordpress if present, then the alternate home path when
    visible from inside a container, then $HOME/wordpress as fallback."""
    home_wp = os.path.join(os.path.expanduser("~"), "wordpress")
    if os.path.isdir(home_wp):
        return home_wp
    # Alternate home path, visible when the lab runs inside a container
    # whose $HOME differs from the host home (e.g. $HOME=/root). Plain
    # path check for environment detection, not a user-facing string.
    alt_home_wp = "/data/data/com.termux/files/home/wordpress"
    if os.path.isdir(alt_home_wp):
        return alt_home_wp
    return home_wp


def _run_lab_script(mode):
    """Run lab/lab-up.sh with mode (up/setup/check/status)."""
    script = _lab_script_path()
    if not os.path.isfile(script):
        print(_t("lab_script_missing", 'lab %s: script %s does not exist yet.') % (mode, script))
        return 1
    try:
        proc = subprocess.run(["bash", script, mode],
                              capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        print(_t("lab_script_timeout", 'lab %s: timeout — the script did not finish within 10 minutes.')
              % mode)
        return 1
    print(proc.stdout, end="")
    if proc.stderr:
        print(proc.stderr, end="", file=sys.stderr)
    return proc.returncode


def _queue_rows(slugs, audits_dir="audits"):
    """Build queue summary rows from the latest audit of each slug
    (for notification Telegram post--queue)."""
    from . import checkpoint as checkpoint_mod
    rows = []
    for slug in slugs:
        audit_dir = checkpoint_mod.find_audit_dir(audits_dir, slug)
        verdict = "?"
        version = "?"
        levels = {}
        if audit_dir:
            audit = _read_json(os.path.join(audit_dir, "audit.json")) or {}
            verdict_data = _read_json(
                os.path.join(audit_dir, "verdict.json")) or {}
            version = audit.get("version") or "?"
            verdict = (audit.get("verdict")
                       or verdict_data.get("decision") or "?")
            results_dir = os.path.join(
                os.path.dirname(os.path.abspath(audit_dir)),
                "results-" + slug)
            try:
                for level in sorted(os.listdir(results_dir)):
                    level_path = os.path.join(results_dir, level)
                    if os.path.isdir(level_path):
                        levels[level] = len(
                            [d for d in os.listdir(level_path)
                             if os.path.isdir(
                                 os.path.join(level_path, d))])
            except OSError:
                pass
        rows.append({"slug": slug, "version": str(version),
                     "verdict": str(verdict),
                     "findings_by_level": levels})
    return rows


# --- handler each sub-command -------------------------------------------

def _cmd_audit(rest, cfg):
    parser = build_parser(cfg)
    opts = parser.parse_args(rest)
    if getattr(opts, "recheck", None):
        return recheck(opts.recheck, opts)
    if not opts.slug and not getattr(opts, "zip", None) \
            and not getattr(opts, "url", None):
        parser.print_help()
        return 2
    return run_full_audit(opts.slug, opts.kind, opts)


def _cmd_lab(rest, cfg):
    from . import lab_profiles as profiles_mod
    parser = argparse.ArgumentParser(prog="wp-audit lab")
    parser.add_argument("action", nargs="?", default="up",
                        choices=["up", "status", "setup", "check",
                                 "doctor", "snapshot", "restore"],
                        help=_t("action_lab", "action lab"))
    parser.add_argument("--lab-url",
                        default=(cfg.get("lab_url") or config.LAB_URL))
    parser.add_argument("--wp-dir", default=None)
    parser.add_argument("--out", default=None)
    parser.add_argument("--snapshot-dir", default=None)
    parser.add_argument("--profile", default=None, metavar="NAME",
                        choices=profiles_mod.list_profiles(),
                        help=_t("lab_profile_to_pre_install_after_up_setu", "lab profile to pre-install after up/setup "
                             "(%s); see wpaudit/lab_profiles.py")
                             % ", ".join(profiles_mod.list_profiles()))
    opts = parser.parse_args(rest)
    lab_url = validate_lab_url(opts.lab_url)
    if opts.action in ("up", "setup"):
        rc = _run_lab_script("up" if opts.action == "up" else "setup")
        if rc == 0 and opts.profile:
            return lab_up_profile(lab_url, opts.profile, opts.wp_dir)
        return rc
    if opts.action == "check":
        return _run_lab_script("check")
    if opts.action == "status":
        return lab_status(lab_url)
    if opts.action == "doctor":
        try:
            from . import doctor as doctor_mod
        except ImportError:
            print(_t("lab_doctor_module_not_available", 'lab doctor: module doctor not yet available.'))
            return 2
        return doctor_mod.cmd_doctor(_ns(lab_url=lab_url,
                                         wp_dir=opts.wp_dir
                                         or _default_wp_dir()))
    if opts.action == "snapshot":
        try:
            from . import snapshot as snapshot_mod
        except ImportError:
            print(_t("lab_snapshot_module_not_available", 'lab snapshot: module snapshot not yet available.'))
            return 2
        return snapshot_mod.cmd_snapshot(_ns(
            lab_url=lab_url, wp_dir=opts.wp_dir or _default_wp_dir(),
            out_dir=opts.out))
    if opts.action == "restore":
        try:
            from . import snapshot as snapshot_mod
        except ImportError:
            print(_t("lab_restore_module_not_available", 'lab restore: module snapshot not yet available.'))
            return 2
        return snapshot_mod.cmd_restore(_ns(
            lab_url=lab_url, snapshot_dir=opts.snapshot_dir,
            wp_dir=opts.wp_dir or _default_wp_dir()))
    return 2


def _cmd_theme(rest, cfg):
    parser = build_parser(cfg)
    opts = parser.parse_args(rest)
    if not opts.slug and not getattr(opts, "zip", None) \
            and not getattr(opts, "url", None):
        parser.print_help()
        return 2
    return run_full_audit(opts.slug, "theme", opts)


def _cmd_diff(rest, cfg):
    try:
        from . import diff as diff_mod
    except ImportError:
        print(_t("diff_module_diff_not_yet_available", 'diff: module diff not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit diff")
    parser.add_argument("slug")
    parser.add_argument("old_ver")
    parser.add_argument("new_ver")
    parser.add_argument("--kind", default="plugin",
                        choices=["plugin", "theme"])
    parser.add_argument("--out", default=None)
    parser.add_argument("--work-dir", default=None)
    return diff_mod.cmd_diff(parser.parse_args(rest))


def _cmd_cvss(rest, cfg):
    try:
        from . import cvss_builder as cvss_mod
    except ImportError:
        print(_t("cvss_module_not_available", 'cvss: module cvss_builder not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit cvss")
    parser.add_argument("--vector", default=None)
    parser.add_argument("--zero-day", action="store_true")
    return cvss_mod.cmd_cvss(parser.parse_args(rest))


def _cmd_draft_check(rest, cfg):
    try:
        from . import draftcheck as draftcheck_mod
    except ImportError:
        print(_t("draft_check_module_not_available", "draft-check: module draftcheck not yet available."))
        return 2
    parser = draftcheck_mod.build_draft_check_parser()
    return draftcheck_mod.cmd_draft_check(parser.parse_args(rest))


def _cmd_retest(rest, cfg):
    try:
        from . import retest as retest_mod
    except ImportError:
        print(_t("retest_module_retest_not_yet_available", 'retest: module retest not yet available.'))
        return 2
    parser = retest_mod.build_retest_parser()
    return retest_mod.cmd_retest(parser.parse_args(rest))


def _cmd_cve_retest(rest, cfg):
    try:
        from . import retest as retest_mod
    except ImportError:
        print(_t("cve_retest_module_not_available", 'cve-retest: module retest not yet available.'))
        return 2
    parser = retest_mod.build_cve_parser()
    return retest_mod.cmd_cve_retest(parser.parse_args(rest))


def _cmd_ledger(rest, cfg):
    try:
        from . import ledger as ledger_mod
    except ImportError:
        print(_t("ledger_module_ledger_not_yet_available", 'ledger: module ledger not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit ledger")
    parser.add_argument("show", nargs="?", default=None)
    parser.add_argument("entry_id", nargs="?", default=None)
    parser.add_argument("--ledger", default=None)
    opts = parser.parse_args(rest)
    if opts.show is not None and opts.show != "show":
        parser.print_help()
        return 2
    return ledger_mod.cmd_ledger(opts)


def _cmd_submissions(rest, cfg):
    try:
        from . import submissions as submissions_mod
    except ImportError:
        print(_t("submissions_module_not_available", "submissions: module submissions not yet available."))
        return 2
    parser = submissions_mod.build_submissions_parser()
    return submissions_mod.cmd_submissions(parser.parse_args(rest))


def _cmd_hunt(rest, cfg):
    try:
        from . import hunt as hunt_mod
    except ImportError:
        print(_t("hunt_module_hunt_not_yet_available", 'hunt: module hunt not yet available.'))
        return 2
    # Subcommand: hunt status [category] | hunt mark <slug> <status>
    if rest and rest[0] == "status":
        parser = argparse.ArgumentParser(prog="wp-audit hunt status")
        parser.add_argument("category", nargs="?", default=None)
        parser.add_argument("--hunt-dir", default="hunt")
        opts = parser.parse_args(rest[1:])
        return hunt_mod._cmd_status(opts.category, opts.hunt_dir)
    if rest and rest[0] == "mark":
        parser = argparse.ArgumentParser(prog="wp-audit hunt mark")
        parser.add_argument("slug")
        parser.add_argument("status")
        parser.add_argument("--severity", default=None)
        parser.add_argument("--hunt-dir", default="hunt")
        opts = parser.parse_args(rest[1:])
        return hunt_mod._cmd_mark(opts)
    parser = argparse.ArgumentParser(prog="wp-audit hunt")
    parser.add_argument("--category", default=None,
                        choices=["low", "medium", "high", "critical"])
    parser.add_argument("--count", default=None, type=int)
    parser.add_argument("--kind", default="plugin",
                        choices=["plugin", "theme"])
    parser.add_argument("--no-queue", action="store_true")
    parser.add_argument("--re-audit", action="store_true",
                        help=_t("include_slugs_already_audited_at_the_lat", "include slugs already audited at the latest "
                             "version (default: hunt dedupe skips them)"))
    parser.add_argument("--hunt-dir", default="hunt")
    parser.add_argument("--severity", default=None,
                        help=_t("severity_help", "override focus severity per-run, e.g. 'medium+' (default: from settings)"))
    parser.add_argument("--seeds", default=None)
    parser.add_argument("--slugs", default=None)
    parser.add_argument("--out", default=None)
    return hunt_mod.cmd_hunt(parser.parse_args(rest))


def _cmd_stats(rest, cfg):
    try:
        from . import stats as stats_mod
    except ImportError:
        print(_t("stats_module_stats_not_yet_available", 'stats: module stats not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit stats")
    parser.add_argument("--audits", default="audits")
    parser.add_argument("--ledger", default=None)
    parser.add_argument("--credits", default=None)
    return stats_mod.cmd_stats(parser.parse_args(rest))


def _cmd_disclose(rest, cfg):
    try:
        from . import disclosure as disclosure_mod
    except ImportError:
        print(_t("disclose_module_not_available", 'disclose: module disclosure not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit disclose")
    parser.add_argument("--finding", default=None)
    parser.add_argument("--vendor", default=None)
    parser.add_argument("--meta", default=None)
    parser.add_argument("--reporter", default=None)
    parser.add_argument("--out", default=None)
    return disclosure_mod.cmd_disclose(parser.parse_args(rest))


def _cmd_watch(rest, cfg):
    try:
        from . import watch as watch_mod
    except ImportError:
        print(_t("watch_module_watch_not_yet_available", 'watch: module watch not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit watch")
    parser.add_argument("watch_action", nargs="?", default="list",
                        choices=["add", "remove", "list", "check"])
    parser.add_argument("slug", nargs="?", default=None)
    parser.add_argument("--watchlist", default=None)
    return watch_mod.cmd_watch(parser.parse_args(rest))


def _cmd_updatedb(rest, cfg):
    try:
        from . import updatedb as updatedb_mod
    except ImportError:
        print(_t("updatedb_module_not_available", 'updatedb: module updatedb not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit updatedb")
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--refresh", action="store_true")
    parser.add_argument("--offline", action="store_true",
                        help=_t("with_refresh_verify_report_the_shipped_c", "with --refresh: verify/report the shipped "
                             "corpus, no network"))
    parser.add_argument("--fetch-dir", default=None,
                        help=_t("directory_with_nvd_wordpress_wpvuln_fetc", "directory with nvd_wordpress/ + wpvuln/ "
                             "fetch files to rebuild from"))
    return updatedb_mod.cmd_updatedb(parser.parse_args(rest))


def _cmd_hackerone(rest, cfg):
    try:
        from . import hackerone as h1_mod
    except ImportError:
        print(_t("hackerone_module_not_available", 'hackerone: module hackerone not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit hackerone")
    parser.add_argument("h1_action", nargs="?", default="allowance",
                        choices=["scope", "spend", "outcome", "allowance"])
    parser.add_argument("program", nargs="?", default=None)
    parser.add_argument("report_id", nargs="?", default=None)
    parser.add_argument("outcome", nargs="?", default=None)
    parser.add_argument("--original-triaged", action="store_true")
    parser.add_argument("--trials", default=None)
    return h1_mod.cmd_hackerone(parser.parse_args(rest))


def _cmd_queue(rest, cfg):
    try:
        from . import queue as queue_mod
    except ImportError:
        print(_t("queue_module_queue_not_yet_available", 'queue: module queue not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit queue")
    parser.add_argument("queue_action", nargs="?", default="plan",
                        choices=["plan", "run"])
    parser.add_argument("slugs", nargs="?", default="")
    parser.add_argument("--file", default=None)
    parser.add_argument("--preset", default=None, metavar="NAME",
                        help=_t("audit_preset_quick_10_000_tactics_core_v", "audit preset: quick (10,000 tactics, core "
                               "vectors), full (50,000 tactics, default vectors), deep (181,731 tactics, all "
                               "vectors); overrides --tactics for the budget"))
    parser.add_argument("--static-only", action="store_true")
    parser.add_argument("--lab-url",
                        default=(cfg.get("lab_url") or config.LAB_URL))
    parser.add_argument("--audits-dir", default="audits")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    opts = parser.parse_args(rest)
    code = queue_mod.cmd_queue(opts)
    if code == 0 and opts.queue_action == "run":
        slugs = [s.strip() for s in (opts.slugs or "").split(",")
                 if s.strip()]
        if opts.file:
            try:
                with open(opts.file, "r", encoding="utf-8") as handle:
                    for line in handle:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            slugs.append(line)
            except OSError:
                pass
        if slugs:
            try:
                from . import notify as notify_mod
                notify_fn = getattr(notify_mod, "notify_queue_done", None)
                if notify_fn is not None:
                    notify_fn(_queue_rows(slugs, opts.audits_dir))
            except Exception:
                pass
    return code


def _cmd_wpcore(rest, cfg):
    try:
        from . import wpcore as wpcore_mod
    except ImportError:
        print(_t("wpcore_module_wpcore_not_yet_available", 'wpcore: module wpcore not yet available.'))
        return 2
    if rest and rest[0] == "verify":
        parser = argparse.ArgumentParser(prog="wp-audit wpcore verify")
        parser.add_argument("--wp-dir", default=None,
                            help=_t("lab_wordpress_directory_default_wordpres", "lab WordPress directory "
                                 "(default: ~/wordpress)"))
        parser.add_argument("--lab-url",
                            default=(cfg.get("lab_url") or config.LAB_URL))
        parser.add_argument("--locale", default="en_US",
                            help=_t("locale_for_the_official_checksums_defaul", "locale for the official checksums "
                                 "(default: en_US)"))
        parser.add_argument("--version", default=None,
                            help=_t("wordpress_version_to_verify_against_defa", "WordPress version to verify against "
                                 "(default: read from the lab)"))
        return wpcore_mod.cmd_wpcore_verify(parser.parse_args(rest[1:]))
    parser = argparse.ArgumentParser(prog="wp-audit wpcore")
    parser.add_argument("--lab-url",
                        default=(cfg.get("lab_url") or config.LAB_URL))
    return wpcore_mod.cmd_wpcore(parser.parse_args(rest))


def _cmd_list(rest, cfg):
    parser = argparse.ArgumentParser(prog="wp-audit list")
    parser.add_argument("--audits-dir", default="audits")
    opts = parser.parse_args(rest)
    return list_audits(opts.audits_dir)


def _cmd_history(rest, cfg):
    parser = argparse.ArgumentParser(prog="wp-audit history")
    parser.add_argument("slug")
    parser.add_argument("--audits-dir", default="audits")
    opts = parser.parse_args(rest)
    return history(opts.slug, opts.audits_dir)


def _cmd_resume(rest, cfg):
    from . import checkpoint as checkpoint_mod
    parser = build_parser(cfg)
    opts = parser.parse_args(rest)
    if not opts.slug:
        parser.print_help()
        return 2
    audits_dir = getattr(opts, "audits_dir", None) or "audits"
    audit_dir = checkpoint_mod.find_audit_dir(audits_dir, opts.slug)
    if not audit_dir:
        print(_t("resume_no_audit", 'resume: no audit for %s in %s.')
              % (opts.slug, audits_dir))
        return 2
    cp = checkpoint_mod.load_checkpoint(audit_dir)
    if not cp:
        print(_t("resume_no_checkpoint", 'resume: no checkpoint in %s.') % audit_dir)
        return 2
    if cp.get("stage") == "done":
        print(_t("resume_audit_already_done", 'resume: audit %s already done (stage done) — run new audit if you want to repeat.') % opts.slug)
        return 0
    print(_t("resume_continue_from_stage", 'resume: continue audit %s from stage %s.')
          % (opts.slug, cp.get("stage")))
    return run_full_audit(opts.slug, cp.get("kind") or opts.kind, opts,
                          resume_from=cp)


def _cmd_notify(rest, cfg):
    parser = argparse.ArgumentParser(prog="wp-audit notify")
    parser.add_argument("test", nargs="?", default=None)
    parser.add_argument("--title", default=None)
    parser.add_argument("--body", default=None)
    parser.add_argument("--telegram", action="store_true")
    opts = parser.parse_args(rest)
    if opts.test == "test" or opts.telegram:
        try:
            from . import telegram as telegram_mod
        except ImportError:
            print(_t("notify_module_not_available", 'notify: module telegram not yet available.'))
            return 1
        return telegram_mod.cmd_telegram(_ns(action="test"))
    return notify_cmd(opts)


def notify_cmd(opts):
    """Send a system test notification (separated so that it is easy to test)."""
    from . import notify as notify_mod
    return notify_mod.cmd_notify(opts)


def _cmd_stage3(rest, cfg):
    try:
        from . import stage3 as stage3_mod
    except ImportError:
        print(_t("stage3_module_stage3_not_yet_available", 'stage3: module stage3 not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit stage3")
    parser.add_argument("--lab-url",
                        default=(cfg.get("lab_url") or config.LAB_URL))
    parser.add_argument("--audit-dir", default="audits/stage3")
    opts = parser.parse_args(rest)
    lab_url = validate_lab_url(opts.lab_url)
    try:
        result = stage3_mod.run_stage3(lab_url, opts.audit_dir)
    except ValueError as exc:
        print("stage3: %s" % exc)
        return 1
    counts = result.get("counts") or {}
    print(_t("stage_3_done_tools_available_leads_leads", "Stage 3 done: %d tools available, %d leads "
          "(leads are NOT findings).")
          % (counts.get("tools_available", 0),
             counts.get("leads_total", 0)))
    print(_t("stage3_result_written", 'Result written to %s/stage3.json') % opts.audit_dir)
    return 0


def _cmd_multisite(rest, cfg):
    try:
        from . import multisite as multisite_mod
    except ImportError:
        print(_t("multisite_module_not_available", "multisite: module multisite not yet available."))
        return 2
    parser = multisite_mod.build_multisite_parser()
    if cfg.get("lab_url"):
        parser.set_defaults(lab_url=cfg["lab_url"])
    opts = parser.parse_args(rest)
    return multisite_mod.cmd_multisite(opts)


def _cmd_telegram(rest, cfg):
    try:
        from . import telegram as telegram_mod
    except ImportError:
        print(_t("telegram_module_not_available", 'telegram: module telegram not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit telegram")
    parser.add_argument("action", nargs="?", default="test",
                        choices=["test"])
    return telegram_mod.cmd_telegram(parser.parse_args(rest))


def _cmd_config(rest, cfg):
    try:
        from . import toolconfig as toolconfig_mod
    except ImportError:
        print(_t("config_module_not_available", 'config: module toolconfig not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit config")
    parser.add_argument("--init", action="store_true")
    parser.add_argument("--show", action="store_true")
    return toolconfig_mod.cmd_config(parser.parse_args(rest))


def _cmd_selftest(rest, cfg):
    try:
        from . import selftest as selftest_mod
    except ImportError:
        print(_t("selftest_module_not_available", 'selftest: module selftest not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit selftest")
    parser.add_argument("--send-test", action="store_true")
    parser.add_argument("--lab-url",
                        default=(cfg.get("lab_url") or config.LAB_URL))
    return selftest_mod.cmd_selftest(parser.parse_args(rest))


def _cmd_portfolio(rest, cfg):
    try:
        from . import portfolio as portfolio_mod
    except ImportError:
        print(_t("portfolio_module_not_available", 'portfolio: module portfolio not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit portfolio")
    parser.add_argument("--audits-dir", default="audits")
    parser.add_argument("--out", default=None)
    parser.add_argument("--credits-file", default=None)
    return portfolio_mod.cmd_portfolio(parser.parse_args(rest))


def _cmd_replay(rest, cfg):
    try:
        from . import replay as replay_mod
    except ImportError:
        print(_t("replay_module_not_available", 'replay: module replay not yet available (spec update #6).'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit replay")
    parser.add_argument("folder")
    parser.add_argument("--lab-url",
                        default=(cfg.get("lab_url") or config.LAB_URL))
    return replay_mod.cmd_replay(parser.parse_args(rest))


def _cmd_learn(rest, cfg):
    try:
        from . import learn as learn_mod
    except ImportError:
        print(_t("learn_module_learn_not_available", "learn: module learn not available."))
        return 2
    parser = learn_mod.build_learn_parser()
    return learn_mod.cmd_learn(parser.parse_args(rest))


def _cmd_settings(rest, cfg):
    try:
        from . import settings as settings_mod
    except ImportError:
        print(_t("settings_module_not_available", 'settings: module settings not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit settings")
    parser.add_argument("subcommand", nargs="?", default=None,
                        choices=["show", "reset", "set"])
    parser.add_argument("severity", nargs="?", default=None)
    parser.add_argument("value", nargs="?", default=None)
    return settings_mod.cmd_settings(parser.parse_args(rest))


def _cmd_init(rest, cfg):
    try:
        from . import init_wizard as init_mod
    except ImportError:
        print(_t("init_module_not_available", 'init: module init_wizard not yet available.'))
        return 2
    return init_mod.run_wizard()


def _cmd_update(rest, cfg):
    """Self-update (spec #8): git pull + refresh data (updatedb)."""
    import subprocess
    repo_root = REPO_ROOT
    git_dir = os.path.join(repo_root, ".git")
    if not os.path.isdir(git_dir):
        print(_t("update_not_a_git_clone", 'update: this repo is not a git clone (no .git).'))
        print(_t("clone_from_github_first", 'Clone from GitHub first: git clone https://github.com/21xthSerenade/wp-audit.git'))
        return 1
    print("update: git pull ...")
    result = subprocess.run(["git", "pull", "--ff-only"],
                            cwd=repo_root, capture_output=True, text=True)
    print((result.stdout or "").strip())
    if result.returncode != 0:
        print((result.stderr or "").strip())
        print(_t("update_git_pull_failed", 'update: git pull failed — resolve conflict manual first.'))
        return 1
    print("update: refresh data (updatedb) ...")
    try:
        from . import updatedb as updatedb_mod
        updatedb_mod.update_db()
        print(_t("update_done", 'update: done (latest code + data).'))
    except Exception as exc:
        print(_t("update_refresh_data_failed_s", 'update: refresh data failed: %s') % exc)
        return 1
    return 0


def _cmd_completions(rest, cfg):
    """Print file completion bash/zsh (spec #8)."""
    parser = argparse.ArgumentParser(prog="wp-audit completions")
    parser.add_argument("shell", nargs="?", default="bash",
                        choices=["bash", "zsh"])
    opts = parser.parse_args(rest)
    path = os.path.join(REPO_ROOT, "scripts", "completions",
                        "wp-audit." + opts.shell)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            print(fh.read(), end="")
        return 0
    except OSError as exc:
        print(_t("completions_file_not_found_s_s", 'completions: file not found: %s (%s)') % (path, exc))
        return 1


def _cmd_clean(rest, cfg):
    try:
        from . import maintenance as maint_mod
    except ImportError:
        print(_t("clean_module_not_available", 'clean: module maintenance not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit clean")
    parser.add_argument("--audits-dir", default="audits")
    parser.add_argument("--older-than", type=int, default=30)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--yes", action="store_true")
    return maint_mod.cmd_clean(parser.parse_args(rest))


def _cmd_backup(rest, cfg):
    try:
        from . import maintenance as maint_mod
    except ImportError:
        print(_t("backup_module_not_available", 'backup: module maintenance not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit backup")
    parser.add_argument("--out-dir", default="backups")
    parser.add_argument("--audits-dir", default="audits")
    parser.add_argument("--hunt-dir", default="hunt")
    return maint_mod.cmd_backup(parser.parse_args(rest))


def _cmd_watchlist(rest, cfg):
    try:
        from . import watchlist as watchlist_mod
    except ImportError:
        print(_t("watchlist_module_not_available", 'watchlist: module watchlist not yet available.'))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit watchlist")
    parser.add_argument("subcommand", nargs="?", default="list",
                        choices=["add", "list", "remove", "check"])
    parser.add_argument("slug", nargs="?", default=None)
    parser.add_argument("note", nargs="?", default=None)
    parser.add_argument("--kind", default="plugin",
                        choices=["plugin", "theme"])
    parser.add_argument("--hunt-dir", default="hunt")
    return watchlist_mod.cmd_watchlist(parser.parse_args(rest))


def _cmd_bisect(rest, cfg):
    try:
        from . import bisect as bisect_mod
    except ImportError:
        print(_t("bisect_module_bisect_not_available_yet", "bisect: module bisect not available yet."))
        return 2
    parser = bisect_mod.build_bisect_parser()
    return bisect_mod.cmd_bisect(parser.parse_args(rest))


def _cmd_cve_probes(rest, cfg):
    try:
        from . import cve_probe as cve_probe_mod
    except ImportError:
        print(_t("cve_probes_module_cve_probe_not_availabl", "cve-probes: module cve_probe not available yet."))
        return 2
    parser = cve_probe_mod.build_cve_probes_parser()
    return cve_probe_mod.cmd_cve_probes(parser.parse_args(rest))


def _cmd_autopilot(rest, cfg):
    try:
        from . import autopilot as autopilot_mod
    except ImportError:
        print(_t("autopilot_module_autopilot_not_available", "autopilot: module autopilot not available yet."))
        return 2
    parser = autopilot_mod.build_autopilot_parser()
    return autopilot_mod.cmd_autopilot(parser.parse_args(rest))


def _cmd_digest(rest, cfg):
    try:
        from . import digest as digest_mod
    except ImportError:
        print(_t("digest_module_digest_not_available_yet", "digest: module digest not available yet."))
        return 2
    parser = digest_mod.build_digest_parser()
    return digest_mod.cmd_digest(parser.parse_args(rest))


def _cmd_round_report(rest, cfg):
    try:
        from . import round_report as round_report_mod
    except ImportError:
        print(_t("round_report_module_round_report_not_ava", "round-report: module round_report not available yet."))
        return 2
    parser = round_report_mod.build_round_report_parser()
    return round_report_mod.cmd_round_report(parser.parse_args(rest))


def _cmd_guard(rest, cfg):
    try:
        from . import guarddb as guarddb_mod
    except ImportError:
        print(_t("guard_module_guarddb_not_available_yet", "guard: module guarddb not available yet."))
        return 2
    parser = guarddb_mod.build_guard_parser()
    return guarddb_mod.cmd_guard(parser.parse_args(rest))


def _cmd_credit(rest, cfg):
    try:
        from . import portfolio as portfolio_mod
    except ImportError:
        print(_t("credit_module_portfolio_not_available_ye", "credit: module portfolio not available yet."))
        return 2
    parser = portfolio_mod.build_credit_parser()
    return portfolio_mod.cmd_credit(parser.parse_args(rest))


def _cmd_depgraph(rest, cfg):
    try:
        from . import depgraph as depgraph_mod
    except ImportError:
        print(_t("depgraph_module_depgraph_not_available_y", "depgraph: module depgraph not available yet (v1.1)."))
        return 2
    parser = depgraph_mod.build_depgraph_parser()
    return depgraph_mod.cmd_depgraph(parser.parse_args(rest))


def _cmd_fuzz(rest, cfg):
    try:
        from . import fuzz as fuzz_mod
    except ImportError:
        print(_t("fuzz_module_fuzz_not_available_yet", "fuzz: module fuzz not available yet."))
        return 2
    parser = fuzz_mod.build_fuzz_parser()
    args = parser.parse_args(rest)
    if args.lab_url is None:
        args.lab_url = cfg.get("lab_url") or config.LAB_URL
    return fuzz_mod.cmd_fuzz(args)


def _cmd_threatmodel(rest, cfg):
    try:
        from . import threatmodel as threatmodel_mod
    except ImportError:
        print(_t("threatmodel_module_threatmodel_not_avail", "threatmodel: module threatmodel not available yet."))
        return 2
    parser = threatmodel_mod.build_threatmodel_parser()
    return threatmodel_mod.cmd_threatmodel(parser.parse_args(rest))


def _cmd_results(rest, cfg):
    try:
        from . import results_db as results_db_mod
    except ImportError:
        print(_t("results_module_results_db_not_available", "results: module results_db not available yet."))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit results")
    parser.add_argument("--show", default="interesting",
                        choices=["interesting", "all"])
    parser.add_argument("--slug", default=None)
    parser.add_argument("--db", default=None)
    return results_db_mod.cmd_results(parser.parse_args(rest))


def _cmd_compare(rest, cfg):
    try:
        from . import compare as compare_mod
    except ImportError:
        print(_t("compare_module_compare_not_available", "compare: module compare not available."))
        return 2
    parser = compare_mod.build_compare_parser()
    return compare_mod.cmd_compare(parser.parse_args(rest))


def _cmd_hotspots(rest, cfg):
    try:
        from . import hotspots as hotspots_mod
    except ImportError:
        print(_t("hotspots_module_hotspots_not_available_y", "hotspots: module hotspots not available yet."))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit hotspots")
    parser.add_argument("slug")
    parser.add_argument("--audit-dir", default=None)
    parser.add_argument("--audits-dir", default="audits")
    return hotspots_mod.cmd_hotspots(parser.parse_args(rest))


def _cmd_audit_diff(rest, cfg):
    try:
        from . import audit_diff as audit_diff_mod
    except ImportError:
        print(_t("diff_audit_module_audit_diff_not_availab", "diff-audit: module audit_diff not available yet."))
        return 2
    parser = audit_diff_mod.build_audit_diff_parser()
    return audit_diff_mod.cmd_audit_diff(parser.parse_args(rest))


def _cmd_vault(rest, cfg):
    try:
        from . import vault as vault_mod
    except ImportError:
        print(_t("vault_module_vault_not_available_yet", "vault: module vault not available yet."))
        return 2
    parser = vault_mod.build_vault_parser()
    return vault_mod.cmd_vault(parser.parse_args(rest))


def _cmd_h1ready(rest, cfg):
    try:
        from . import h1ready as h1ready_mod
    except ImportError:
        print(_t("h1_ready_module_h1ready_not_available_ye", "h1-ready: module h1ready not available yet."))
        return 2
    parser = h1ready_mod.build_h1ready_parser()
    return h1ready_mod.cmd_h1ready(parser.parse_args(rest))


def _cmd_bounty(rest, cfg):
    try:
        from . import bounty as bounty_mod
    except ImportError:
        print(_t("bounty_module_bounty_not_available_yet", "bounty: module bounty not available yet."))
        return 2
    parser = bounty_mod.build_bounty_parser()
    return bounty_mod.cmd_bounty(parser.parse_args(rest))


def _cmd_changelog(rest, cfg):
    try:
        from . import changelog_mine as changelog_mod
    except ImportError:
        print(_t("changelog_module_changelog_mine_not_avai", "changelog: module changelog_mine not available yet."))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit changelog")
    parser.add_argument("slug")
    parser.add_argument("--audit-dir", default=None)
    parser.add_argument("--audits-dir", default="audits")
    return changelog_mod.cmd_changelog(parser.parse_args(rest))


def _cmd_dna(rest, cfg):
    try:
        from . import dna as dna_mod
    except ImportError:
        print(_t("dna_module_dna_not_available_yet", "dna: module dna not available yet."))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit dna")
    parser.add_argument("slug")
    parser.add_argument("--audit-dir", default=None)
    parser.add_argument("--audits-dir", default="audits")
    parser.add_argument("--store", default=None)
    return dna_mod.cmd_dna(parser.parse_args(rest))


def _cmd_session(rest, cfg):
    try:
        from . import audit_sessions as sessions_mod
    except ImportError:
        print(_t("session_module_audit_sessions_not_availa", "session: module audit_sessions not available yet."))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit session")
    parser.add_argument("action", choices=["start", "list", "resume",
                                           "end"])
    parser.add_argument("name", nargs="?", default=None)
    parser.add_argument("targets", nargs="*", default=None)
    parser.add_argument("--base-dir", default=None)
    return sessions_mod.cmd_session(parser.parse_args(rest))


def _cmd_note(rest, cfg):
    try:
        from . import audit_sessions as sessions_mod
    except ImportError:
        print(_t("note_module_audit_sessions_not_available", "note: module audit_sessions not available yet."))
        return 2
    parser = argparse.ArgumentParser(prog="wp-audit note")
    parser.add_argument("slug", nargs="?", default=None)
    parser.add_argument("text", nargs="?", default=None)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--list-slug", default=None)
    parser.add_argument("--base-dir", default=None)
    return sessions_mod.cmd_note(parser.parse_args(rest))


def _cmd_todo(rest, cfg):
    try:
        from . import todo as todo_mod
    except ImportError:
        print(_t("todo_module_todo_not_available_yet_v1_1", "todo: module todo not available yet (v1.1)."))
        return 2
    parser = todo_mod.build_todo_parser()
    return todo_mod.cmd_todo(parser.parse_args(rest))


def _cmd_sync(rest, cfg):
    try:
        from . import sync as sync_mod
    except ImportError:
        print(_t("sync_module_sync_not_available_yet_v1_1", "sync: module sync not available yet (v1.1)."))
        return 2
    parser = sync_mod.build_sync_parser()
    return sync_mod.cmd_sync(parser.parse_args(rest))


def _cmd_skillgap(rest, cfg):
    try:
        from . import skillgap as skillgap_mod
    except ImportError:
        print(_t("skillgap_module_skillgap_not_available_y", "skillgap: module skillgap not available yet (v1.1)."))
        return 2
    parser = skillgap_mod.build_skillgap_parser()
    return skillgap_mod.cmd_skillgap(parser.parse_args(rest))


def _cmd_pdf(rest, cfg):
    try:
        from . import pdf_export as pdf_mod
    except ImportError:
        print(_t("pdf_module_pdf_export_not_available_yet", "pdf: module pdf_export not available yet (v1.1)."))
        return 2
    parser = pdf_mod.build_pdf_parser()
    return pdf_mod.cmd_pdf(parser.parse_args(rest))


def _cmd_doctor(rest, cfg):
    try:
        from . import doctor_cli as doctor_mod
    except ImportError:
        print(_t("doctor_module_not_available", 'doctor: module doctor_cli not yet available.'))
        return 2
    return doctor_mod.cmd_doctor(rest)


def _cmd_gui(rest, cfg):
    try:
        from .gui import server as gui_mod
    except ImportError:
        print(_t("gui_module_not_available", 'gui: module gui not yet available.'))
        return 2
    parser = gui_mod.build_gui_parser()
    args = parser.parse_args(rest)
    return gui_mod.cmd_gui(args, cfg)


_COMMAND_HANDLERS = {
    "lab": _cmd_lab,
    "theme": _cmd_theme,
    "diff": _cmd_diff,
    "cvss": _cmd_cvss,
    "draft-check": _cmd_draft_check,
    "submissions": _cmd_submissions,
    "retest": _cmd_retest,
    "cve-retest": _cmd_cve_retest,
    "ledger": _cmd_ledger,
    "hunt": _cmd_hunt,
    "stats": _cmd_stats,
    "disclose": _cmd_disclose,
    "watch": _cmd_watch,
    "updatedb": _cmd_updatedb,
    # "update-db" is the hyphenated alias the docs use; same handler.
    "update-db": _cmd_updatedb,
    "hackerone": _cmd_hackerone,
    "queue": _cmd_queue,
    "wpcore": _cmd_wpcore,
    "list": _cmd_list,
    "history": _cmd_history,
    "resume": _cmd_resume,
    "notify": _cmd_notify,
    "stage3": _cmd_stage3,
    "telegram": _cmd_telegram,
    "config": _cmd_config,
    "selftest": _cmd_selftest,
    "portfolio": _cmd_portfolio,
    "replay": _cmd_replay,
    "learn": _cmd_learn,
    "compare": _cmd_compare,
    "settings": _cmd_settings,
    "init": _cmd_init,
    "update": _cmd_update,
    "completions": _cmd_completions,
    "clean": _cmd_clean,
    "backup": _cmd_backup,
    "watchlist": _cmd_watchlist,
    "bisect": _cmd_bisect,
    "cve-probes": _cmd_cve_probes,
    "autopilot": _cmd_autopilot,
    "digest": _cmd_digest,
    "round-report": _cmd_round_report,
    "guard": _cmd_guard,
    "credit": _cmd_credit,
    "depgraph": _cmd_depgraph,
    "results": _cmd_results,
    "hotspots": _cmd_hotspots,
    "diff-audit": _cmd_audit_diff,
    "vault": _cmd_vault,
    "h1-ready": _cmd_h1ready,
    "bounty": _cmd_bounty,
    "changelog": _cmd_changelog,
    "dna": _cmd_dna,
    "session": _cmd_session,
    "note": _cmd_note,
    "todo": _cmd_todo,
    "sync": _cmd_sync,
    "skillgap": _cmd_skillgap,
    "pdf": _cmd_pdf,
    "fuzz": _cmd_fuzz,
    "threatmodel": _cmd_threatmodel,
    "multisite": _cmd_multisite,
    "doctor": _cmd_doctor,
    "gui": _cmd_gui,
}


def _action_to_argv(action):
    """Translate descriptor menu (-> argv) for dispatch normal.

    Descriptor from ``menu.run_main_menu()``: ``{"command": ..., "args":
    [...], "kwargs": {...}}``. Audit/theme uses kwargs -> CLI flags
    (kind -> --kind, static_only -> --static-only, dry_run ->
    --dry-run, tactics -> --tactics N, preset -> --preset NAME,
    severity -> --severity X);
    command other -> [command] + args. ``{"command": "quit"}``
    handled caller (return 0 before until here).
    """
    command = action.get("command")
    args = [str(a) for a in (action.get("args") or [])]
    if command in ("audit", "theme"):
        kwargs = action.get("kwargs") or {}
        flags = []
        if kwargs.get("kind"):
            flags += ["--kind", str(kwargs["kind"])]
        if kwargs.get("static_only"):
            flags.append("--static-only")
        if kwargs.get("dry_run"):
            flags.append("--dry-run")
        if kwargs.get("tactics"):
            flags += ["--tactics", str(kwargs["tactics"])]
        if kwargs.get("preset"):
            flags += ["--preset", str(kwargs["preset"])]
        if kwargs.get("severity"):
            flags += ["--severity", str(kwargs["severity"])]
        if command == "theme":
            return ["theme"] + flags + args
        return flags + args
    return [command] + args


def _pause_before_menu():
    """Pause after a long action so its output stays readable before
    the menu redraws (which clears the screen).  Plain input(); EOF
    or Ctrl+C just returns — the menu loop handles the rest (a
    closed stdin makes run_main_menu fail the tty check, exit 2).
    """
    try:
        print(_t("press_enter_to_return_to_menu",
                 "Press Enter to return to the menu..."))
        input()
    except (EOFError, KeyboardInterrupt):
        pass


def _dispatch(argv, cfg):
    """Dispatch ONE command argv (wizard + handler + event log).

    Returns the exit code.  Used by main() for both the
    non-interactive path (one dispatch, then exit) and the
    interactive menu session (one dispatch per menu pick, then the
    loop shows the main menu again).
    """
    cmd, rest = _split_command(argv)
    # First-run wizard (spec #8): offer setup when first time
    # run audit/queue/hunt without config. Never block
    # (non-tty only prints instructions; reject = continue as normal).
    if cmd in ("audit", "queue", "hunt"):
        try:
            from . import init_wizard as _init_mod
            _init_mod.maybe_first_run_wizard()
        except Exception:
            pass
    try:
        if cmd is None or cmd == "audit":
            code = _cmd_audit(rest, cfg)
        else:
            handler = _COMMAND_HANDLERS.get(cmd)
            if handler is None:
                print(_t("command_not_known", 'Command not known: %s') % cmd)
                print(_t("run_help_hint", 'Run `wp-audit --help` for the list of commands.'))
                code = 2
            else:
                code = handler(rest, cfg)
    except ValueError as exc:
        print(_t("error", "Error: %s") % exc)
        code = 1
    except KeyboardInterrupt:
        print(_t("cancelled_by_user", '\nCancelled by user.'))
        code = 130
    # Event log (spec #9 P1): each command + exit code (JSONL).
    try:
        from . import events as _events_mod
        _events_mod.log_command(cmd or "audit", code)
    except Exception:
        pass
    return code


def main(argv=None):
    """Point enter CLI."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--version" in argv or "-V" in argv:
        print("wp-audit %s" % __version__)
        return 0
    # Config + language (spec #9): load the config BEFORE the menu and
    # the dispatch, so `settings set language id` switches the wired
    # strings to Indonesian for every subcommand (and the menu), not
    # just for the audit flow. The audit flow may still override this
    # with its own --lang flag.
    cfg = {}
    try:
        from . import toolconfig as toolconfig_mod
        cfg = toolconfig_mod.load_tool_config()
    except Exception:
        cfg = {}
    try:
        from . import i18n as _i18n
        from . import settings as _settings_mod
        _i18n.set_lang(_settings_mod.load_language(cfg))
    except Exception:
        pass
    if cfg.get("wpscan_token") and not os.environ.get("WPSCAN_TOKEN"):
        os.environ["WPSCAN_TOKEN"] = str(cfg["wpscan_token"])
    # Interactive menu (spec #12/#13): without arguments -> menu style
    # Cantarella (tty). Not a tty (piped/scripted) -> instructions, exit 2
    # (menu need terminal interactive; subcommand still scriptable).
    # A menu session LOOPS: every dispatched action returns to the
    # main menu.  run_menu redraws with a full clear, so the screen is
    # clean when the menu comes back — and the stray blank line the
    # menu writes when it leaves raw mode is wiped with it.  An audit
    # pauses first so its output stays readable before the screen
    # clears.  Quit exits with 0; a non-interactive invocation (argv
    # given) still dispatches exactly once and exits.
    if not argv:
        from . import menu as menu_mod
        while True:
            try:
                action = menu_mod.run_main_menu()
            except RuntimeError as exc:
                print(exc)
                print(_t("run_help_hint", 'Run `wp-audit --help` for the list of commands.'))
                return 2
            if action.get("command") == "quit":
                return 0
            command = action.get("command")
            _dispatch(_action_to_argv(action), cfg)
            if command in ("audit", "theme"):
                _pause_before_menu()
    return _dispatch(argv, cfg)


if __name__ == "__main__":
    sys.exit(main())
