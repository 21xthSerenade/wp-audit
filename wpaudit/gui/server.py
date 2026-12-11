"""wp-audit — local web GUI (v1.2, P0).

A standard-library-only HTTP server (`http.server`) plus a JSON API
over the existing engine. The CLI stays the brain: every endpoint
reads/writes the same files the CLI uses (audits/, results-<slug>/,
ledger, queue state, config.yaml) and calls the same wpaudit modules.
The GUI owns no separate state and never re-implements audit logic.

Safety:
- binds 127.0.0.1 only by default; any other host is refused unless
  the explicit --allow-remote-host flag is passed (unsafe on shared
  networks — see cmd_gui);
- GUI-triggered audits refuse non-localhost lab URLs exactly like
  the CLI (validate_lab_url with allow_remote=False);
- no telemetry, no analytics, no external requests from the GUI
  itself; the only network use is the engine's existing fetch /
  update-db behaviour, triggered by the user;
- secrets are never shown or stored: the settings endpoint drops
  token values and refuses token keys on write.

Frontend: static HTML/CSS/vanilla JS in wpaudit/gui/static/ (no
build step, no CDN, fully offline). Audits run as background jobs;
the GUI polls job status (stage, probes run/planned, ETA, live log).
"""

import io
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import traceback
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

try:  # used as a package
    from .. import __version__ as _TOOL_VERSION
except Exception:  # used as a standalone module
    _TOOL_VERSION = "1.2.0"

HERE = os.path.dirname(os.path.abspath(__file__))
PACKAGE_DIR = os.path.dirname(HERE)
REPO_ROOT = os.path.dirname(PACKAGE_DIR)
STATIC_DIR = os.path.join(HERE, "static")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")
SEVERITIES = ("low", "medium", "high", "critical", "zero-day")
PRESET_NAMES = ("quick", "full", "deep")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9\-]*$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]*$")
_STAGE_RE = re.compile(r"Stage\s+(\d+)\b", re.IGNORECASE)
_STAGE_SKIPPED_RE = re.compile(r"Stage\s+(\d+)\s+skipped", re.IGNORECASE)
_PROBES_RE = re.compile(r"(\d+)\s*/\s*(\d+)\s*probes?", re.IGNORECASE)
_PROBE_OF_RE = re.compile(r"probe\s+(\d+)\s+of\s+(\d+)", re.IGNORECASE)
_PROBES_PLANNED_RE = re.compile(r"(\d+)\s+probes planned", re.IGNORECASE)
_PROBES_PLANNED_AFTER_RE = re.compile(
    r"probes planned[^0-9]{0,30}(\d+)", re.IGNORECASE)
# A lab-confirmed finding: the strict gate passed (submit-candidate)
# or the finding is confirmed but the submission path is closed
# (disclose to the vendor). PARK / SKIP / NO-FINDING are not hits.
_CONFIRMED_DECISIONS = ("SUBMIT-CANDIDATE", "DISCLOSE-TO-VENDOR")
_LOG_CAP = 2000

# Profile keywords for the fallback detector (used only while
# wpaudit.profiles is not present yet — see detect_profiles_for).
_PROFILE_KEYWORDS = (
    ("woocommerce", ("woocommerce", "woo-commerce", "shop", "store",
                     "cart", "checkout")),
    ("lms", ("lms", "course", "lesson", "quiz", "tutor", "learnpress",
             "learndash")),
    ("multisite", ("multisite", "network", "multi-site")),
)


def _t(key, default):
    """Localised GUI string; English default when i18n is absent."""
    try:
        from .. import i18n as _i18n
        if key in _i18n.STRINGS:
            return _i18n.t(key)
    except Exception:
        pass
    return default


def detect_profiles_for(slug, metadata=None):
    """Auto-detected lab profiles for a slug.

    Uses wpaudit.profiles.detect_profiles(slug, metadata) when that
    module exists (built by the auto-lab-profiles workstream); until
    then, falls back to a small keyword scan of the wordpress.org
    metadata (tags/categories/name) and returns ["none"] when nothing
    matches. The import is runtime-only so a missing profiles module
    never breaks the GUI.
    """
    metadata = metadata or {}
    try:
        from .. import profiles as _profiles_mod
        detect = getattr(_profiles_mod, "detect_profiles", None)
        if callable(detect):
            found = detect(slug, metadata)
            if found:
                return [str(p) for p in found]
            return ["none"]
    except ImportError:
        pass
    except Exception:
        pass
    text = " ".join([
        str(metadata.get("name") or ""),
        str(metadata.get("slug") or slug or ""),
        " ".join(str(t) for t in (metadata.get("tags") or [])
                 if isinstance(t, str)),
        str(metadata.get("category") or ""),
        str(metadata.get("type") or ""),
    ]).lower()
    found = [name for name, words in _PROFILE_KEYWORDS
             if any(w in text for w in words)]
    return found or ["none"]


def _read_json_file(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _read_text_file(path, limit=65536):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(limit)
    except OSError:
        return None


def _safe_join(base, *parts):
    """Join paths, refusing any part that escapes `base`."""
    target = os.path.abspath(os.path.join(base, *parts))
    if target != os.path.abspath(base) and not target.startswith(
            os.path.abspath(base) + os.sep):
        raise ValueError("path escapes the base directory")
    return target


def _severity_of_score(score, finding=None):
    if finding and finding.get("zero_day") is True:
        return "zero-day"
    if score is None:
        return "unknown"
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "unknown"
    if score == 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


class GuiApp(object):
    """The GUI application: data layer over the engine + job manager.

    ``root`` is the repo root; audits/hunt/data dirs and the config
    path derive from it but can be overridden (tests use temp dirs).
    ``hunt_fetch_fn`` / ``hunt_query_fn`` / ``hunt_version_fetch_fn``
    are the network layers of the hunt engine — None means the real
    defaults; tests inject fakes here so the Shortlist builder still
    runs the real build_category_shortlist engine. ``job_runner`` is
    the audit subprocess runner — tests inject a fake; production
    uses _run_audit_subprocess.
    """

    def __init__(self, root=None, audits_dir=None, hunt_dir=None,
                 data_dir=None, ledger_path=None, config_path=None):
        self.root = root or REPO_ROOT
        self.audits_dir = audits_dir or os.path.join(self.root, "audits")
        self.hunt_dir = hunt_dir or os.path.join(self.root, "hunt")
        self.data_dir = data_dir or os.path.join(self.root, "data")
        self.ledger_path = ledger_path  # None = ledger default lookup
        self.config_path = config_path
        self.hunt_fetch_fn = None
        self.hunt_query_fn = None
        self.hunt_version_fetch_fn = None
        self.job_runner = None  # None = _run_audit_subprocess
        self._jobs = {}
        self._jobs_lock = threading.Lock()
        self._queue_job_id = None  # id of the active queue-run job

    # -- config ---------------------------------------------------------
    def _config(self):
        try:
            from .. import toolconfig as _tc
            return _tc.load_tool_config(self.config_path)
        except Exception:
            return {}

    def _lab_url(self):
        cfg = self._config()
        return cfg.get("lab_url") or "http://127.0.0.1:8080"

    def _ledger_file(self):
        if self.ledger_path:
            return self.ledger_path
        try:
            from .. import ledger as _ledger_mod
            return _ledger_mod.default_ledger_path()
        except Exception:
            return None

    # -- dashboard / audits --------------------------------------------
    def dashboard(self):
        """Scoreboard + recent audits + lab health chip (live data)."""
        try:
            from .. import stats as _stats_mod
            board = _stats_mod.scoreboard(self.audits_dir,
                                          ledger_path=self._ledger_file())
        except Exception as exc:
            board = {"audits_total": 0, "findings_total": 0,
                     "findings_by_severity": {}, "findings_medium_plus": 0,
                     "audits_clean": 0, "audits_with_findings": 0,
                     "ledger_total": 0, "credits_total": 0, "streak": 0,
                     "audits": [], "error": str(exc)}
        # Hit rate counts only lab-confirmed findings. The scoreboard
        # module counts every audit with any (static-only) finding as
        # a hit, so an audit run whose findings are all parked
        # static-only leads would read as 100% — a success rate it
        # is not. Redefine it here, at the dashboard, and keep the
        # raw "audits with findings" count untouched under its own
        # key so nothing else changes meaning.
        confirmed = 0
        for audit in board.get("audits") or []:
            decisions = audit.get("decisions") or []
            found = False
            for decision in decisions:
                name = decision.get("decision") \
                    if isinstance(decision, dict) else decision
                if name in _CONFIRMED_DECISIONS:
                    found = True
                    break
            if found:
                confirmed += 1
        total = board.get("audits_total") or 0
        board["audits_with_confirmed_findings"] = confirmed
        board["hit_rate"] = (confirmed / total * 100.0) if total else 0.0
        board["hit_rate_basis"] = (
            "audits with a lab-confirmed finding "
            "(SUBMIT-CANDIDATE or DISCLOSE-TO-VENDOR); parked "
            "static-only leads do not count")
        recent = []
        for row in self.list_audits()[-10:][::-1]:
            recent.append({
                "slug": row.get("slug"),
                "version": row.get("version"),
                "findings": row.get("findings"),
                "decisions": row.get("decisions") or [],
                "verdict": row.get("verdict"),
            })
        lab = self.lab_chip()
        return {"scoreboard": board, "recent_audits": recent,
                "lab": lab, "version": _TOOL_VERSION}

    def lab_chip(self):
        """Lab health chip: http / wordpress / mariadb / php, guarded."""
        lab_url = self._lab_url()
        try:
            from .. import lab as _lab_mod
            status = _lab_mod.lab_status(lab_url)
        except Exception as exc:
            status = {"http": 0, "wordpress": False, "mariadb": None,
                      "php": None, "error": str(exc)}
        status["lab_url"] = lab_url
        status["up"] = bool(status.get("http")) and bool(
            status.get("wordpress"))
        return status

    def list_audits(self):
        """Every audit directory with slug, version, verdict, findings."""
        rows = []
        try:
            names = sorted(os.listdir(self.audits_dir))
        except OSError:
            names = []
        for name in names:
            path = os.path.join(self.audits_dir, name)
            if not os.path.isdir(path) or name.startswith("results-"):
                continue
            if name.startswith("."):
                continue
            audit = _read_json_file(os.path.join(path, "audit.json")) or {}
            verdict = _read_json_file(
                os.path.join(path, "verdict.json")) or {}
            plugin = audit.get("plugin") or {}
            slug = plugin.get("slug") or name
            version = plugin.get("version") or audit.get("version") or "?"
            decisions = verdict.get("decisions") or []
            if not isinstance(decisions, list):
                decisions = []
            # One overall verdict, never the per-finding list joined.
            # verdict.json carries the overall decision at the top
            # level ("decision": PARK / SUBMIT-CANDIDATE / ...,
            # alongside "decisions": [...] per finding); audit.json
            # carries the same overall decision under verdict.
            # Only when neither exists do we fall back to the first
            # per-finding decision. Joining the whole list produced
            # "PARK; PARK; ..." once per finding.
            verdict_text = None
            overall = verdict.get("decision")
            if isinstance(overall, str) and overall.strip():
                verdict_text = overall
            if verdict_text is None:
                audit_verdict = audit.get("verdict")
                if isinstance(audit_verdict, dict):
                    candidate = audit_verdict.get("decision")
                    if isinstance(candidate, str) and candidate.strip():
                        verdict_text = candidate
                elif isinstance(audit_verdict, str) \
                        and audit_verdict.strip():
                    verdict_text = audit_verdict
            if verdict_text is None:
                for decision in decisions:
                    if isinstance(decision, dict) \
                            and decision.get("decision"):
                        verdict_text = str(decision["decision"])
                        break
            verdict_text = verdict_text or "?"
            findings = audit.get("findings") or []
            rows.append({
                "dir": name, "slug": slug, "version": version,
                "verdict": verdict_text,
                "findings": len(findings) if isinstance(findings, list)
                            else len(decisions),
                "decisions": decisions,
                "has_results": os.path.isdir(
                    os.path.join(self.audits_dir, "results-" + slug)),
            })
        rows.sort(key=lambda r: (r["slug"], r["version"]))
        return rows

    def audit_detail(self, slug):
        """Per-target audit history (all versions of one slug)."""
        rows = [r for r in self.list_audits() if r["slug"] == slug]
        if not rows:
            return None
        return {"slug": slug, "audits": rows,
                "results": self.results_target(slug)}

    # -- results browser -------------------------------------------------
    def results_index(self):
        """All targets with a results-<slug>/ folder + finding counts."""
        targets = []
        try:
            names = sorted(os.listdir(self.audits_dir))
        except OSError:
            names = []
        for name in names:
            if not name.startswith("results-"):
                continue
            slug = name[len("results-"):]
            path = os.path.join(self.audits_dir, name)
            if not os.path.isdir(path):
                continue
            by_severity = {}
            total = 0
            for sev in SEVERITIES:
                sev_dir = os.path.join(path, sev)
                if not os.path.isdir(sev_dir):
                    continue
                ids = sorted(d for d in os.listdir(sev_dir)
                             if os.path.isdir(os.path.join(sev_dir, d)))
                if ids:
                    by_severity[sev] = ids
                    total += len(ids)
            targets.append({"slug": slug, "total": total,
                            "by_severity": by_severity})
        targets.sort(key=lambda t: t["slug"])
        return targets

    def results_target(self, slug):
        """Findings of one target, grouped by severity."""
        base = _safe_join(self.audits_dir, "results-" + slug)
        if not os.path.isdir(base):
            return None
        groups = {}
        for sev in SEVERITIES:
            sev_dir = os.path.join(base, sev)
            if not os.path.isdir(sev_dir):
                continue
            for fid in sorted(os.listdir(sev_dir)):
                fdir = os.path.join(sev_dir, fid)
                if not os.path.isdir(fdir):
                    continue
                docs = {}
                for doc in ("poc.md", "documentation.md", "manual-test.md",
                            "technique.md", "patchstack-draft.md"):
                    docs[doc] = os.path.isfile(os.path.join(fdir, doc))
                groups.setdefault(sev, []).append(
                    {"id": fid, "docs": docs})
        return {"slug": slug, "by_severity": groups}

    def _verdict_decision(self, slug, finding_id):
        """Strict-gate decision for one finding from verdict.json."""
        for row in self.list_audits():
            if row["slug"] != slug:
                continue
            for decision in row.get("decisions") or []:
                if not isinstance(decision, dict):
                    continue
                if decision.get("finding_id") == finding_id:
                    return decision
        return None

    def finding_detail(self, slug, severity, finding_id):
        """One finding: rendered docs, gate verdict, CVSS, draft check."""
        if severity not in SEVERITIES:
            return None
        fdir = _safe_join(self.audits_dir, "results-" + slug,
                          severity, finding_id)
        if not os.path.isdir(fdir):
            return None
        docs = {}
        for doc in ("poc.md", "documentation.md", "manual-test.md",
                    "technique.md", "patchstack-draft.md"):
            docs[doc] = _read_text_file(os.path.join(fdir, doc))
        decision = self._verdict_decision(slug, finding_id) or {}
        draft_check = None
        draft_text = docs.get("patchstack-draft.md")
        if draft_text:
            try:
                from .. import draftcheck as _dc
                draft = _dc.parse_draft_text(draft_text)
                draft_check = _dc.validate_draft(draft)
            except Exception as exc:
                draft_check = {"valid": False, "missing": [],
                               "issues": [{"field": "draft",
                                           "reason": str(exc)}]}
        return {
            "slug": slug, "severity": severity, "id": finding_id,
            "docs": docs, "decision": decision,
            "cvss_score": decision.get("cvss_score"),
            "cvss_vector": decision.get("cvss_vector"),
            "gate": decision.get("gate") or [],
            "draft_check": draft_check,
        }

    def results_zip(self, slug, severity=None, finding_id=None):
        """Zip bytes of a target's full results, or one finding's.

        Returns (filename, bytes) or None when there is nothing to
        download. Every file under results-<slug>/ (or the single
        finding folder) is included recursively, so the download is
        the complete result set: poc, documentation, manual test,
        technique and Patchstack draft per finding.
        """
        if severity is not None and severity not in SEVERITIES:
            return None
        if finding_id is not None:
            base = _safe_join(self.audits_dir, "results-" + slug,
                              severity, finding_id)
            arc_root = "%s-%s-%s" % (slug, severity, finding_id)
        else:
            base = _safe_join(self.audits_dir, "results-" + slug)
            arc_root = "results-" + slug
        if not os.path.isdir(base):
            return None
        buffer = io.BytesIO()
        count = 0
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            for dirpath, dirnames, filenames in os.walk(base):
                dirnames[:] = sorted(
                    d for d in dirnames if not d.startswith("."))
                for name in sorted(filenames):
                    if name.startswith("."):
                        continue
                    full = os.path.join(dirpath, name)
                    arc = os.path.join(
                        arc_root, os.path.relpath(full, base))
                    zf.write(full, arc)
                    count += 1
        if not count:
            return None
        return arc_root + ".zip", buffer.getvalue()

    def coverage_statement(self, slug):
        """Coverage note shown with every NO FINDING verdict.

        Stages actually run (from progress.log) plus the standing
        statement that a clean audit never means 100% safe.
        """
        stages = []
        for row in self.list_audits():
            if row["slug"] != slug:
                continue
            log = _read_text_file(os.path.join(
                self.audits_dir, row["dir"], "progress.log"), limit=262144)
            if log:
                for line in log.splitlines():
                    if "Stage" in line and line not in stages:
                        stages.append(line.strip())
        return {
            "statement": _t(
                "gui_no_finding_coverage",
                "No finding does not mean 100% safe: only the surface "
                "tested in this audit is covered; see the report for "
                "full coverage."),
            "stages": stages[-12:],
        }

    # -- ledger ----------------------------------------------------------
    def ledger_entries(self):
        """Parked findings table (read-only; no automatic retest)."""
        path = self._ledger_file()
        if not path or not os.path.isfile(path):
            return {"entries": [], "path": path,
                    "note": "ledger file not found"}
        try:
            from .. import ledger as _ledger_mod
            entries = _ledger_mod.list_entries(path)
            counts = _ledger_mod.count_by_status(path)
        except (OSError, ValueError) as exc:
            return {"entries": [], "path": path, "error": str(exc)}
        return {"entries": entries, "path": path,
                "by_status": counts}

    def ledger_entry(self, entry_id):
        path = self._ledger_file()
        if not path or not os.path.isfile(path):
            return None
        try:
            from .. import ledger as _ledger_mod
            return {"id": int(entry_id),
                    "text": _ledger_mod.show_entry(path, entry_id)}
        except (KeyError, ValueError, OSError):
            return None

    # -- queue -----------------------------------------------------------
    def _active_queue_job(self):
        """The queue-run job while it is live, else None."""
        with self._jobs_lock:
            job = self._jobs.get(self._queue_job_id) \
                if self._queue_job_id else None
        if job is not None and job.status in ("running", "paused",
                                              "queued"):
            return job
        return None

    def queue_state(self):
        """Queue list + done map + dedupe indicator per slug.

        While a queue run is live, item statuses are overlaid from
        the run: the slug being audited reads "running" (or
        "paused"), finished slugs read their queue-state status
        ("done"/"failed"), the rest stay "queued". The "run" block
        drives the live banner + Run button state in the frontend.
        """
        try:
            from .. import queue as _queue_mod
            state = _queue_mod.load_queue_state(self.audits_dir)
        except Exception:
            state = {}
        slugs = list((state or {}).get("slugs") or [])
        done = dict((state or {}).get("done") or {})
        audited = {}
        for row in self.list_audits():
            audited[row["slug"]] = row["version"]
        run_job = self._active_queue_job()
        items = []
        for position, slug in enumerate(slugs, 1):
            status = (done.get(slug) or {}).get("status") or "queued"
            if run_job is not None and slug == run_job.current_slug:
                status = "paused" if run_job.paused else "running"
            done_version = (done.get(slug) or {}).get("version")
            # "?" is a placeholder, not a version: fall back to the
            # version of the finished audit when that is all the
            # queue state holds.
            version = done_version \
                if done_version not in (None, "", "?") \
                else audited.get(slug)
            items.append({
                "position": position, "slug": slug,
                "status": status,
                "version": version,
                "already_audited": slug in audited,
                "audited_version": audited.get(slug),
                "profiles": detect_profiles_for(slug, {}),
            })
        remaining = sum(
            1 for slug in slugs
            if (done.get(slug) or {}).get("status") != "done")
        run = None
        if run_job is not None:
            run = {"job_id": run_job.id, "status": run_job.status,
                   "current_slug": run_job.current_slug,
                   "paused": run_job.paused, "remaining": remaining}
        else:
            with self._jobs_lock:
                last = self._jobs.get(self._queue_job_id) \
                    if self._queue_job_id else None
            if last is not None and last.status in (
                    "done", "failed", "stopped", "cancelled"):
                run = {"job_id": last.id, "status": last.status,
                       "current_slug": None, "paused": False,
                       "remaining": remaining}
        return {"slugs": slugs, "items": items, "done": done,
                "run": run}

    def queue_update(self, action, slugs=None, order=None):
        """Add / remove / reorder / clear the queue (same file as CLI)."""
        from .. import queue as _queue_mod
        state = _queue_mod.load_queue_state(self.audits_dir) or {}
        current = list(state.get("slugs") or [])
        done = dict(state.get("done") or {})
        slugs = [str(s).strip().lower() for s in (slugs or []) if str(s).strip()]
        if action == "add":
            merged = _queue_mod.plan_queue(current + slugs)
            new_slugs = [p["slug"] for p in merged]
        elif action == "remove":
            new_slugs = [s for s in current if s not in set(slugs)]
        elif action == "reorder":
            order = [str(s).strip().lower() for s in (order or []) if str(s).strip()]
            if sorted(order) != sorted(current):
                raise ValueError(
                    "reorder must list exactly the queued slugs")
            new_slugs = order
        elif action == "clear":
            new_slugs = []
        else:
            raise ValueError("unknown queue action: %s" % action)
        done = {s: e for s, e in done.items() if s in new_slugs}
        _queue_mod.save_queue_state(
            self.audits_dir, {"slugs": new_slugs, "done": done})
        return self.queue_state()

    def round_report(self):
        """One summary markdown per round (targets, findings, parked)."""
        from .. import round_report as _rr_mod
        data = _rr_mod.collect_round(self.audits_dir,
                                     ledger_path=self._ledger_file())
        markdown = _rr_mod.render_round_report(data)
        today = time.strftime("%Y-%m-%d")
        out_path = os.path.join(self.audits_dir,
                                "round-report-%s.md" % today)
        try:
            with open(out_path, "w", encoding="utf-8") as handle:
                handle.write(markdown)
        except OSError:
            out_path = None
        return {"markdown": markdown, "totals": data.get("totals"),
                "targets": data.get("targets"), "file": out_path}

    # -- hunt / shortlist builder ----------------------------------------
    def hunt_categories(self):
        from .. import hunt as _hunt_mod
        return {"categories": [
            {"key": key,
             "label": _hunt_mod.CATEGORIES[key]["label"],
             "min": _hunt_mod.CATEGORIES[key]["min"],
             "max": _hunt_mod.CATEGORIES[key]["max"]}
            for key in _hunt_mod.CATEGORY_ORDER],
            "counts": list(_hunt_mod.COUNT_CHOICES)}

    def build_shortlist(self, category, count, kind="plugin",
                        cold_only=False, focus=None, type_filter=None,
                        log_fn=None):
        """Shortlist via the real hunt engine (same as `wp-audit hunt`).

        Only the network layers are injectable (hunt_fetch_fn /
        hunt_query_fn); the engine itself is always wpaudit.hunt.
        """
        from .. import hunt as _hunt_mod
        category = str(category or "").strip().lower()
        if category not in _hunt_mod.CATEGORIES:
            raise ValueError("unknown install category: %s" % category)
        count = int(count)
        if count < 1 or count > 20:
            raise ValueError("count must be 1..20")
        if kind not in ("plugin", "theme"):
            raise ValueError("kind must be plugin or theme")
        if focus is None:
            try:
                from .. import settings as _settings_mod
                focus = _settings_mod.load_focus(self._config())
            except Exception:
                focus = None
        result = _hunt_mod.build_category_shortlist(
            category, count, kind=kind, hunt_dir=self.hunt_dir,
            fetch_fn=self.hunt_fetch_fn, query_fn=self.hunt_query_fn,
            audits_dir=self.audits_dir,
            version_fetch_fn=self.hunt_version_fetch_fn,
            focus=focus, log_fn=log_fn)
        picks = []
        for pick in result.get("picks") or []:
            record = pick.get("record") or {}
            if cold_only and record.get("classification") != "cold":
                continue
            if type_filter:
                ptype = str(record.get("type") or record.get("kind") or "")
                if ptype and ptype.lower() != str(type_filter).lower():
                    continue
            record_profiles = record.get("profile")
            if isinstance(record_profiles, list) and record_profiles:
                profiles = [str(p) for p in record_profiles]
            else:
                profiles = detect_profiles_for(pick.get("slug"), record)
            picks.append({
                "slug": pick.get("slug"),
                "source": pick.get("source"),
                "installs": record.get("installs"),
                "version": record.get("version"),
                "name": record.get("name"),
                "type": record.get("type") or kind,
                "classification": record.get("classification"),
                "patched": record.get("patched"),
                "cve_count": record.get("cve_count"),
                "max_cve_cvss": record.get("max_cve_cvss"),
                "last_disclosure": record.get("last_disclosure"),
                "last_updated": record.get("last_updated"),
                "profiles": profiles,
            })
        result = dict(result)
        result["picks"] = picks
        result["applied_filters"] = {
            "category": category, "count": count, "kind": kind,
            "cold_only": bool(cold_only),
            "type": type_filter,
            "severity_focus": focus,
        }
        return result

    def shortlist_to_queue(self, slugs):
        """Add shortlist picks to the queue, grouped by detected profile."""
        from .. import queue as _queue_mod
        slugs = [str(s).strip().lower() for s in (slugs or []) if str(s).strip()]
        if not slugs:
            raise ValueError("no slugs to add to the queue")
        groups = {}
        for slug in slugs:
            for profile in detect_profiles_for(slug, {}):
                groups.setdefault(profile, []).append(slug)
        # Group order: real profiles first (one lab setup per group),
        # "none" last.
        ordered = []
        for profile in sorted(groups, key=lambda p: (p == "none", p)):
            for slug in groups[profile]:
                if slug not in ordered:
                    ordered.append(slug)
        state = _queue_mod.load_queue_state(self.audits_dir) or {}
        current = list(state.get("slugs") or [])
        merged = _queue_mod.plan_queue(current + ordered)
        new_slugs = [p["slug"] for p in merged]
        _queue_mod.save_queue_state(
            self.audits_dir,
            {"slugs": new_slugs, "done": dict(state.get("done") or {})})
        return {"groups": groups, "queue": self.queue_state()}

    def lookup(self, slug, kind="plugin"):
        """Latest-version lookup from wordpress.org (engine fetch)."""
        if not _SLUG_RE.match(slug or ""):
            raise ValueError("invalid slug: %r" % slug)
        from .. import fetch as _fetch_mod
        if kind == "theme":
            meta = _fetch_mod.fetch_theme(slug)
        else:
            meta = _fetch_mod.fetch_plugin(slug)
        if meta.get("error"):
            raise ValueError("lookup failed: %s" % meta["error"])
        return {
            "slug": slug, "kind": kind,
            "name": meta.get("name"), "version": meta.get("version"),
            "active_installs": meta.get("active_installs"),
            "last_updated": meta.get("last_updated"),
            "requires_wp": meta.get("requires"),
            "requires_php": meta.get("requires_php"),
            "download_link": meta.get("download_link"),
            "profiles": detect_profiles_for(slug, meta),
        }

    # -- lab -------------------------------------------------------------
    def lab_data(self):
        """Lab status, profiles, compat info, detected profile (auto)."""
        lab_url = self._lab_url()
        status = self.lab_chip()
        profiles = []
        try:
            from .. import lab_profiles as _lp_mod
            for name in _lp_mod.list_profiles():
                profile = _lp_mod.get_profile(name)
                profiles.append({
                    "name": name, "plan": _lp_mod.profile_plan(name),
                    "description": profile.get("description") or "",
                })
        except Exception as exc:
            profiles = []
            status["profiles_error"] = str(exc)
        lab_info = None
        try:
            from .. import compat as _compat_mod
            lab_info = _compat_mod.get_lab_info(lab_url)
        except Exception as exc:
            lab_info = {"wp_version": None, "php_version": None,
                        "plugins": None, "wp_cli": False,
                        "errors": [str(exc)]}
        cfg = self._config()
        lab_cfg = cfg.get("lab") if isinstance(cfg.get("lab"), dict) else {}
        auto_multisite = bool(lab_cfg.get("allow_multisite_auto", False))
        next_slug = (self.queue_state().get("slugs") or [None])[0]
        detected = detect_profiles_for(next_slug, {}) if next_slug else ["none"]
        return {
            "lab_url": lab_url, "status": status, "info": lab_info,
            "profiles": profiles,
            "detected_profile": detected,
            "detected_for": next_slug,
            "allow_multisite_auto": auto_multisite,
            "multisite_note": "Detection always runs first; when the "
            "target is multisite, auto-apply converts the lab only "
            "when 'Allow multisite auto' is on, otherwise it asks first.",
        }

    def doctor_data(self):
        """Doctor output, including the corpus-integrity check."""
        try:
            from .. import doctor as _doctor_mod
            result = _doctor_mod.diagnose(lab_url=self._lab_url())
        except Exception as exc:
            return {"checks": [], "summary": {"ok": 0, "warn": 0, "fail": 1},
                    "error": str(exc)}
        return result

    # -- corpus / update-db ----------------------------------------------
    def corpus_data(self):
        """CVE corpus stats, tiers, derived counts, freshness."""
        counts = {"total": 0, "cve_ids": 0, "tiers": {}, "classes": {},
                  "exists": False}
        try:
            from .. import cve_corpus as _cc_mod
            counts = _cc_mod.corpus_counts(None)
        except Exception as exc:
            counts["error"] = str(exc)
        freshness = {}
        try:
            from .. import updatedb as _ud_mod
            freshness = _ud_mod.check_freshness(self.data_dir)
        except Exception as exc:
            freshness = {"error": str(exc)}
        derived = {}
        for name in ("probe_library.json", "probe_chains.json",
                     "patterns.json", "tools.json"):
            path = os.path.join(self.data_dir, name)
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
                derived[name] = _derived_entry_count(name, data)
            except (OSError, ValueError):
                pass
        integrity = _read_json_file(
            os.path.join(self.data_dir, "integrity.json"))
        engine = {}
        try:
            from .. import info_block as _ib_mod
            engine_counts, _from_cache = _ib_mod.get_cached_counts()
            engine = {
                "total": sum(int(engine_counts.get(k) or 0) for k in (
                    "probes", "exploits", "payloads", "tactics",
                    "vectors")),
                "probes": engine_counts.get("probes"),
                "exploits": engine_counts.get("exploits"),
                "payloads": engine_counts.get("payloads"),
                "tactics": engine_counts.get("tactics"),
                "vectors": engine_counts.get("vectors"),
            }
        except Exception as exc:
            engine = {"error": str(exc)}
        return {"corpus": counts, "freshness": freshness,
                "derived": derived, "integrity": integrity,
                "engine": engine}

    # -- settings ----------------------------------------------------------
    def settings_data(self):
        """Effective settings (secrets never included)."""
        cfg = self._config()
        try:
            from .. import settings as _s_mod
            focus = _s_mod.load_focus(cfg)
            language = _s_mod.load_language(cfg)
            tactics = _s_mod.load_tactics_budget(cfg)
            rate_limit = _s_mod.load_rate_limit(cfg)
            autodelete = _s_mod.load_autodelete_seconds(cfg)
            gui_port = _s_mod.load_gui_port(cfg)
            gui_theme = _s_mod.load_gui_theme(cfg)
            gate_cvss = _s_mod.load_gate_min_cvss(cfg)
            gate_ac = _s_mod.load_gate_min_ac(cfg)
        except Exception:
            focus = {"low": True, "medium": True, "high": True,
                     "critical": True, "zero-day": True}
            language, tactics, rate_limit = "en", 50000, False
            autodelete, gui_port, gui_theme = 60, DEFAULT_PORT, "dark"
            gate_cvss, gate_ac = 2.0, "any"
        telegram_conf = os.path.expanduser("~/.config/wp-audit/telegram.conf")
        return {
            "severity_focus": focus, "language": language,
            "tactics_budget": tactics, "rate_limit": rate_limit,
            "telegram_autodelete_seconds": autodelete,
            "telegram_configured": os.path.isfile(telegram_conf),
            "gui_port": gui_port, "gui_theme": gui_theme,
            "gate_min_cvss": gate_cvss, "gate_min_ac": gate_ac,
            "lab_url": cfg.get("lab_url"),
            "hunt": cfg.get("hunt") or {},
            "allow_multisite_auto": bool(
                (cfg.get("lab") or {}).get("allow_multisite_auto", False))
                if isinstance(cfg.get("lab"), dict) else False,
        }

    def save_settings(self, payload):
        """Save allowed settings keys (tokens/secrets are refused)."""
        if not isinstance(payload, dict):
            raise ValueError("settings payload must be an object")
        refused = [k for k in payload
                   if "token" in k.lower() or "secret" in k.lower()
                   or "password" in k.lower() or "api_key" in k.lower()]
        if refused:
            raise ValueError("refused secret keys: %s" % ", ".join(refused))
        from .. import toolconfig as _tc
        cfg = _tc.load_tool_config(self.config_path)
        if "severity_focus" in payload:
            focus = payload["severity_focus"]
            if not isinstance(focus, dict):
                raise ValueError("severity_focus must be an object")
            current = dict(cfg.get("severity_focus") or {})
            for key in ("low", "medium", "high", "critical", "zero-day"):
                if key in focus:
                    current[key] = bool(focus[key])
            cfg["severity_focus"] = current
        if "language" in payload:
            lang = str(payload["language"]).strip().lower()
            if lang not in ("en", "id"):
                raise ValueError("language must be en or id")
            cfg["language"] = lang
        if "tactics_budget" in payload:
            value = int(payload["tactics_budget"])
            if value < 1 or value > 181731:
                raise ValueError("tactics_budget must be 1..181731")
            cfg["tactics_budget"] = value
        if "rate_limit" in payload:
            cfg["no_rate_limit"] = not bool(payload["rate_limit"])
            cfg.pop("rate_limit", None)
        if "telegram_autodelete_seconds" in payload:
            value = int(payload["telegram_autodelete_seconds"])
            if value < 0:
                raise ValueError("telegram_autodelete_seconds must be >= 0")
            cfg["telegram_autodelete_seconds"] = value
        if "gui_port" in payload:
            value = int(payload["gui_port"])
            if value < 1 or value > 65535:
                raise ValueError("gui_port must be 1..65535")
            gui = dict(cfg.get("gui") or {})
            gui["port"] = value
            cfg["gui"] = gui
        if "gui_theme" in payload:
            theme = str(payload["gui_theme"]).strip().lower()
            if theme not in ("dark", "light"):
                raise ValueError("gui_theme must be dark or light")
            gui = dict(cfg.get("gui") or {})
            gui["theme"] = theme
            cfg["gui"] = gui
        if "allow_multisite_auto" in payload:
            lab = dict(cfg.get("lab") or {})
            lab["allow_multisite_auto"] = bool(
                payload["allow_multisite_auto"])
            cfg["lab"] = lab
        if "lab_url" in payload:
            # A blank Lab URL field must not fail the whole save: the
            # frontend always sends lab_url, even empty. Blank means
            # "keep the previous value" — do not overwrite it.
            raw_url = payload["lab_url"]
            if raw_url is None or not str(raw_url).strip():
                pass
            else:
                from .. import cli as _cli_mod
                cfg["lab_url"] = _cli_mod.validate_lab_url(
                    str(raw_url), allow_remote=False)
        try:
            from .. import settings as _s_mod
            _s_mod._write_config_file(
                self.config_path or _tc.CONFIG_PATH, cfg)
        except Exception:
            # Fallback: write with the toolconfig YAML dumper.
            path = self.config_path or _tc.CONFIG_PATH
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("\n".join(_tc._dump_simple_yaml(cfg)) + "\n")
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        return self.settings_data()


# ---------------------------------------------------------------------------
# Audit jobs (background subprocesses; the GUI polls their status)
# ---------------------------------------------------------------------------

class Job(object):
    """One background audit / update-db job."""

    def __init__(self, job_id, kind, slug=None, preset=None, lab_url=None,
                 dry_run=False, static_only=False, allow_destructive=False):
        self.id = job_id
        self.kind = kind  # job kind: "audit", "updatedb", "shortlist"
        # or "queue"
        self.target_kind = "plugin"  # plugin/theme target kind
        self.slug = slug
        self.preset = preset
        self.lab_url = lab_url
        self.dry_run = dry_run
        self.static_only = static_only
        self.allow_destructive = allow_destructive
        self.zip_path = None
        self.url = None
        self.status = "queued"  # queued -> running -> done | failed |
        # cancelled | stopped (paused is a running sub-state)
        self.stage = None
        self.stage_label = None
        self.skipped_stages = set()
        self.probes_run = None
        self.probes_planned = None
        self.eta_seconds = None
        self.started_at = time.strftime("%Y-%m-%dT%H:%M:%S")
        self._started_mono = time.monotonic()
        self.finished_at = None
        self.verdict = None
        self.audit_dir = None
        self.error = None
        self.result = None
        self.log_lines = []
        self.proc = None
        self.thread = None
        # Queue-run state (B6/B7): the slug currently being audited,
        # the pause flag, and the event the runner waits on while
        # paused (cooperative pause between targets; SIGSTOP covers
        # the mid-audit pause — see pause_queue_job).
        self.current_slug = None
        self.paused = False
        self.stop_requested = False
        self._pause_event = threading.Event()
        self._pause_event.set()

    def append_log(self, line):
        self.log_lines.append(line.rstrip("\n"))
        if len(self.log_lines) > _LOG_CAP:
            del self.log_lines[:len(self.log_lines) - _LOG_CAP]
        stage = _STAGE_RE.search(line)
        if stage:
            try:
                self.stage = int(stage.group(1))
            except ValueError:
                pass
            self.stage_label = line.strip()
        skipped = _STAGE_SKIPPED_RE.search(line)
        if skipped:
            try:
                self.skipped_stages.add(int(skipped.group(1)))
            except ValueError:
                pass
        if self.probes_planned is None:
            planned = _PROBES_PLANNED_RE.search(line) \
                or _PROBES_PLANNED_AFTER_RE.search(line)
            if planned:
                try:
                    value = int(planned.group(1))
                    if value > 0:
                        self.probes_planned = value
                except ValueError:
                    pass
        probes = _PROBES_RE.search(line) or _PROBE_OF_RE.search(line)
        if probes:
            try:
                self.probes_run = int(probes.group(1))
                self.probes_planned = int(probes.group(2))
            except ValueError:
                pass
        self._update_eta()

    def _update_eta(self):
        """Remaining-time estimate while probes are running.

        Linear projection from the elapsed run time: when R of P
        probes have run in E seconds, the remaining P - R probes
        take about E * (P - R) / R. Only while the job is running;
        otherwise (queued / done / failed / stopped) there is
        nothing to wait for and the ETA stays unset.
        """
        if self.status not in ("running", "paused"):
            self.eta_seconds = None
            return
        run = self.probes_run
        planned = self.probes_planned
        if not run or not planned or run <= 0 or planned <= run:
            self.eta_seconds = None
            return
        elapsed = time.monotonic() - self._started_mono
        eta = elapsed * (planned - run) / run
        self.eta_seconds = max(0, int(round(eta)))

    def to_dict(self, log_tail=200):
        return {
            "id": self.id, "kind": self.kind, "slug": self.slug,
            "target_kind": self.target_kind,
            "preset": self.preset, "lab_url": self.lab_url,
            "dry_run": self.dry_run, "static_only": self.static_only,
            "allow_destructive": self.allow_destructive,
            "status": self.status, "stage": self.stage,
            "stage_label": self.stage_label,
            "skipped_stages": sorted(self.skipped_stages),
            "probes_run": self.probes_run,
            "probes_planned": self.probes_planned,
            "eta_seconds": self.eta_seconds,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "verdict": self.verdict, "audit_dir": self.audit_dir,
            "error": self.error, "result": self.result,
            "current_slug": self.current_slug,
            "paused": self.paused,
            "log": self.log_lines[-log_tail:],
            "log_lines": len(self.log_lines),
        }


def _audit_argv(app, job):
    """CLI argv for one audit job (same flags as the CLI audit flow)."""
    script = os.path.join(app.root, "wp-audit")
    argv = [sys.executable, script, job.slug]
    argv += ["--kind", getattr(job, "target_kind", "plugin") or "plugin"]
    if job.preset:
        argv += ["--preset", job.preset]
    if job.lab_url:
        argv += ["--lab-url", job.lab_url]
    if getattr(job, "zip_path", None):
        argv += ["--zip", str(job.zip_path)]
    if getattr(job, "url", None):
        argv += ["--url", str(job.url)]
    if job.dry_run:
        argv.append("--dry-run")
    if job.static_only:
        argv.append("--static-only")
    if getattr(job, "allow_destructive", False):
        argv.append("--allow-destructive")
    return argv


def _run_audit_subprocess(app, job):
    """Default job runner: run `wp-audit <slug> ...` as a subprocess.

    Stdout is streamed line by line into the job log (the same
    verbose log the CLI prints), so the GUI live view mirrors the
    terminal. Returns the process exit code.
    """
    argv = _audit_argv(app, job)
    # Own process group (start_new_session): pause/stop signal the
    # whole audit tree (the audit + anything it spawns) via killpg,
    # never just the direct child.
    job.proc = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, bufsize=1, cwd=app.root, start_new_session=True)
    try:
        for line in job.proc.stdout:
            job.append_log(line)
    finally:
        try:
            job.proc.stdout.close()
        except Exception:
            pass
    return job.proc.wait()


def _finish_audit_job(app, job):
    """Read the verdict from the audit dir when the job finished."""
    for row in app.list_audits():
        if row["slug"] != job.slug:
            continue
        job.audit_dir = row["dir"]
        job.verdict = row["verdict"]
    # Also read the audit's own progress.log tail (same log the CLI
    # writes) so a resumed view shows the full run.
    if job.audit_dir:
        log_path = os.path.join(app.audits_dir, job.audit_dir,
                                "progress.log")
        text = _read_text_file(log_path, limit=262144)
        if text and not job.log_lines:
            for line in text.splitlines():
                job.append_log(line)


def start_job(app, payload):
    """Validate + start an audit job. Returns the Job.

    The lab safety lock applies exactly as in the CLI: a
    non-localhost lab URL is refused (no --allow-remote-lab in the
    GUI, ever).
    """
    if not isinstance(payload, dict):
        raise ValueError("job payload must be an object")
    slug = str(payload.get("slug") or "").strip().lower()
    if not _SLUG_RE.match(slug):
        raise ValueError("invalid slug: %r" % payload.get("slug"))
    kind = str(payload.get("kind") or "plugin").strip().lower()
    if kind not in ("plugin", "theme"):
        raise ValueError("kind must be plugin or theme")
    preset = str(payload.get("preset") or "full").strip().lower()
    if preset not in PRESET_NAMES:
        raise ValueError("preset must be quick, full or deep")
    lab_url = str(payload.get("lab_url") or app._lab_url()).strip()
    from .. import cli as _cli_mod
    lab_url = _cli_mod.validate_lab_url(lab_url, allow_remote=False)
    dry_run = bool(payload.get("dry_run"))
    static_only = bool(payload.get("static_only"))
    allow_destructive = bool(payload.get("allow_destructive"))
    zip_path = payload.get("zip")
    url = payload.get("url")
    if zip_path and not os.path.isfile(str(zip_path)):
        raise ValueError("zip file not found: %s" % zip_path)
    if url and not str(url).startswith(("http://", "https://")):
        raise ValueError("url must start with http:// or https://")
    job = Job(uuid.uuid4().hex[:12], "audit", slug=slug, preset=preset,
              lab_url=lab_url, dry_run=dry_run, static_only=static_only,
              allow_destructive=allow_destructive)
    job.target_kind = kind
    job.zip_path = zip_path
    job.url = url
    with app._jobs_lock:
        app._jobs[job.id] = job
    thread = threading.Thread(target=_job_thread, args=(app, job),
                              daemon=True)
    job.thread = thread
    thread.start()
    return job


def _job_thread(app, job):
    job.status = "running"
    try:
        runner = app.job_runner or _run_audit_subprocess
        code = runner(app, job)
        if job.status == "running":
            job.status = "done" if code == 0 else "failed"
            if code != 0 and not job.error:
                job.error = "audit exited with code %s" % code
    except Exception:
        job.status = "failed"
        job.error = traceback.format_exc(limit=3)
    if job.status == "done":
        try:
            _finish_audit_job(app, job)
        except Exception:
            pass
    job.eta_seconds = None
    job.finished_at = time.strftime("%Y-%m-%dT%H:%M:%S")


def start_updatedb_job(app):
    """Background update-db job; records before/after corpus counts."""
    job = Job(uuid.uuid4().hex[:12], "updatedb")
    with app._jobs_lock:
        app._jobs[job.id] = job

    def _run():
        job.status = "running"
        try:
            from .. import cve_corpus as _cc_mod
            from .. import updatedb as _ud_mod
            before = _cc_mod.corpus_counts(None)
            job.append_log("update-db: before: %s CVEs" % before.get("total"))
            result = _ud_mod.update_db(data_dir=app.data_dir)
            after = _cc_mod.corpus_counts(None)
            job.append_log("update-db: after: %s CVEs" % after.get("total"))
            job.result = {"before": before, "after": after,
                          "ok": bool(result.get("ok")),
                          "error": result.get("error")}
            job.status = "done" if result.get("ok") else "failed"
            if not result.get("ok"):
                job.error = result.get("error") or "update-db failed"
        except Exception:
            job.status = "failed"
            job.error = traceback.format_exc(limit=3)
        job.finished_at = time.strftime("%Y-%m-%dT%H:%M:%S")

    job.thread = threading.Thread(target=_run, daemon=True)
    job.thread.start()
    return job


def cancel_job(app, job_id):
    """Cancel a running job (terminate its subprocess)."""
    with app._jobs_lock:
        job = app._jobs.get(job_id)
    if job is None:
        return None
    if job.status in ("running", "queued"):
        proc = job.proc
        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass
        job.status = "cancelled"
        job.eta_seconds = None
        job.finished_at = time.strftime("%Y-%m-%dT%H:%M:%S")
    return job


# ---------------------------------------------------------------------------
# Shortlist jobs (B5) + queue-run jobs with real pause/resume/stop (B6/B7)
# ---------------------------------------------------------------------------

def _signal_proc_group(job, sig):
    """Signal the job's whole audit process group (or the proc alone).

    Returns True when a signal was delivered. Audit subprocesses
    are started with start_new_session=True, so they lead their own
    process group and killpg reaches the audit and anything it
    spawned (wp-cli, php). A fake runner's proc (tests) may have no
    group — fall back to signalling the proc itself.
    """
    proc = getattr(job, "proc", None)
    if proc is None or proc.poll() is not None:
        return False
    try:
        os.killpg(os.getpgid(proc.pid), sig)
        return True
    except (OSError, ProcessLookupError):
        pass
    try:
        proc.send_signal(sig)
        return True
    except (OSError, ValueError):
        return False


def _proc_state(pid):
    """Linux process state letter (R/S/T/...) or None when unknown."""
    try:
        with open("/proc/%d/status" % pid, "r",
                  encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("State:"):
                    return line.split()[1]
    except (OSError, ValueError, IndexError):
        return None
    return None


def start_shortlist_job(app, payload):
    """Start a background shortlist build (B5).

    POST /api/hunt/shortlist returns 201 + this job; the frontend
    polls /api/jobs/<id> for the verbose log and reads the picks
    from job.result when the job is done. The result shape is the
    same as the old synchronous endpoint (picks/file/evaluated/
    pages_scanned/flags), so the picks table renders as before.
    """
    if not isinstance(payload, dict):
        raise ValueError("shortlist payload must be an object")
    params = {
        "category": payload.get("category"),
        "count": payload.get("count"),
        "kind": payload.get("kind") or "plugin",
        "cold_only": bool(payload.get("cold_only")),
        "type_filter": payload.get("type"),
    }
    job = Job(uuid.uuid4().hex[:12], "shortlist")
    job.shortlist_params = params
    with app._jobs_lock:
        app._jobs[job.id] = job
    thread = threading.Thread(target=_shortlist_job_thread,
                              args=(app, job), daemon=True)
    job.thread = thread
    thread.start()
    return job


def _shortlist_job_thread(app, job):
    job.status = "running"
    try:
        params = job.shortlist_params
        result = app.build_shortlist(
            params["category"], params["count"], kind=params["kind"],
            cold_only=params["cold_only"],
            type_filter=params["type_filter"],
            log_fn=job.append_log)
        job.result = result
        job.status = "done"
    except Exception:
        job.status = "failed"
        job.error = traceback.format_exc(limit=3)
        last = (job.error or "").strip().splitlines()
        job.append_log("[shortlist] failed: %s"
                       % (last[-1] if last else "unknown error"))
    job.finished_at = time.strftime("%Y-%m-%dT%H:%M:%S")


def start_queue_run_job(app, payload=None):
    """Start a background queue run (B6).

    One target at a time, resumable via queue-state.json (targets
    already "done" are skipped). Raises ValueError when the queue
    is empty; the HTTP layer rejects a second run while one is
    active with 409 before calling this. ``payload`` carries the
    run options (``allow_destructive`` and ``preset``); the queue
    job itself is the job the audit subprocesses run under, so its
    flags reach every target through _audit_argv. ``preset``
    defaults to "full" (same as the single-audit form).
    """
    state = app.queue_state()
    if not state.get("slugs"):
        raise ValueError("queue is empty — add a target first")
    if app._active_queue_job() is not None:
        raise ValueError("a queue run is already active")
    allow_destructive = bool((payload or {}).get("allow_destructive"))
    preset = str((payload or {}).get("preset") or "full").strip().lower()
    if preset not in PRESET_NAMES:
        raise ValueError("preset must be quick, full or deep")
    job = Job(uuid.uuid4().hex[:12], "queue",
              preset=preset, allow_destructive=allow_destructive)
    with app._jobs_lock:
        app._jobs[job.id] = job
        app._queue_job_id = job.id
    thread = threading.Thread(target=_queue_job_thread,
                              args=(app, job), daemon=True)
    job.thread = thread
    thread.start()
    return job


def _audit_result_exists(slug, audits_dir):
    """True when the latest audit dir for a slug holds a result file.

    An audit only counts as finished once it wrote audit.json or
    verdict.json; a directory left behind by a killed run (or a
    run that never got that far) is not a result.
    """
    try:
        names = sorted(
            d for d in os.listdir(audits_dir)
            if d.startswith(slug + "-")
            and os.path.isdir(os.path.join(audits_dir, d)))
    except OSError:
        return False
    if not names:
        return False
    latest = os.path.join(audits_dir, names[-1])
    return os.path.isfile(os.path.join(latest, "audit.json")) or \
        os.path.isfile(os.path.join(latest, "verdict.json"))


def _default_queue_runner(app, job):
    """Run the queued targets one by one (same semantics as the
    CLI `wp-audit queue run`: separate `wp-audit <slug>` subprocess
    per target, queue-state.json written after each target, done
    targets skipped on resume).

    Each target runs through the GUI audit runner (app.job_runner
    or _run_audit_subprocess), so its verbose output streams into
    the queue job's log and job.proc always holds the current
    audit subprocess — that is what pause/resume/stop signal.
    Between targets the runner waits on job._pause_event, so a
    pause requested while no audit is running still holds the
    queue at the next target boundary.
    """
    from .. import queue as _queue_mod
    state = _queue_mod.load_queue_state(app.audits_dir) or {}
    slugs = list(state.get("slugs") or [])
    plan = _queue_mod.plan_queue(slugs)
    done = dict(state.get("done") or {})
    runner = app.job_runner or _run_audit_subprocess
    results = []
    total = len(plan)
    for item in plan:
        slug = item["slug"]
        if job.stop_requested:
            break
        entry = done.get(slug) or {}
        if entry.get("status") == "done":
            job.append_log(
                "queue: %s already finished earlier — skipped "
                "(resumed)" % slug)
            results.append(dict(entry))
            continue
        job._pause_event.wait()
        if job.stop_requested:
            break
        job.current_slug = slug
        job.slug = slug
        job.append_log("queue: [%d/%d] audit %s ..."
                       % (item["position"], total, slug))
        done[slug] = {"slug": slug, "version": "?",
                      "verdict": "?", "findings": "?",
                      "status": "running"}
        _queue_mod.save_queue_state(
            app.audits_dir, {"slugs": [p["slug"] for p in plan],
                             "done": done})
        code = runner(app, job)
        # Read the result FIRST: when the audit completed, its real
        # version/verdict/findings stand even if a stop was requested
        # while it was finishing — the stop only prevents the NEXT
        # target from starting. "stopped" is only for an audit that
        # was actually killed before it wrote a result.
        completed = _audit_result_exists(slug, app.audits_dir)
        if completed:
            res = _queue_mod._read_audit_result(slug, app.audits_dir)
            entry = {"slug": slug,
                     "version": res.get("version", "?"),
                     "verdict": res.get("verdict", "?"),
                     "findings": res.get("findings", "?"),
                     "status": "done" if code == 0 else "failed"}
            done[slug] = entry
            _queue_mod.save_queue_state(
                app.audits_dir, {"slugs": [p["slug"] for p in plan],
                                 "done": done})
            job.append_log("queue: %s %s" % (slug, entry["status"]))
            results.append(entry)
            continue
        if job.stop_requested:
            done[slug] = {"slug": slug, "version": "?",
                          "verdict": "?", "findings": "?",
                          "status": "stopped"}
            _queue_mod.save_queue_state(
                app.audits_dir, {"slugs": [p["slug"] for p in plan],
                                 "done": done})
            break
        res = _queue_mod._read_audit_result(slug, app.audits_dir)
        entry = {"slug": slug,
                 "version": res.get("version", "?"),
                 "verdict": res.get("verdict", "?"),
                 "findings": res.get("findings", "?"),
                 "status": "done" if code == 0 else "failed"}
        done[slug] = entry
        _queue_mod.save_queue_state(
            app.audits_dir, {"slugs": [p["slug"] for p in plan],
                             "done": done})
        job.append_log("queue: %s %s" % (slug, entry["status"]))
        results.append(entry)
    job.current_slug = None
    job.result = {"results": results, "done": done}
    return results


def _queue_job_thread(app, job):
    job.status = "running"
    try:
        runner = getattr(app, "queue_runner", None) \
            or _default_queue_runner
        runner(app, job)
        if job.stop_requested:
            job.status = "stopped"
        elif job.status in ("running", "paused"):
            job.status = "done"
    except Exception:
        job.status = "failed"
        job.error = traceback.format_exc(limit=3)
    job.current_slug = None
    job.eta_seconds = None
    job.finished_at = time.strftime("%Y-%m-%dT%H:%M:%S")


def _resolve_queue_job(app, job_id):
    """Queue job by id, or the active queue-run job when id is blank."""
    job = None
    with app._jobs_lock:
        if job_id:
            job = app._jobs.get(job_id)
        elif app._queue_job_id:
            job = app._jobs.get(app._queue_job_id)
    if job is None or job.kind != "queue":
        return None
    return job


def pause_queue_job(app, job_id=None):
    """Pause the queue run for real (B7).

    SIGSTOP on the current audit's process group freezes the audit
    mid-probe; when no audit is running (between targets) the
    pause flag + cleared _pause_event hold the runner at the next
    boundary instead. Returns the job, or None when there is no
    queue job to pause.
    """
    job = _resolve_queue_job(app, job_id)
    if job is None or job.status not in ("running", "paused"):
        return None
    job.paused = True
    job._pause_event.clear()
    _signal_proc_group(job, signal.SIGSTOP)
    job.status = "paused"
    job.append_log("queue: paused by user")
    return job


def resume_queue_job(app, job_id=None):
    """Resume a paused queue run (SIGCONT + release the event)."""
    job = _resolve_queue_job(app, job_id)
    if job is None or job.status != "paused":
        return None
    job.paused = False
    job._pause_event.set()
    _signal_proc_group(job, signal.SIGCONT)
    job.status = "running"
    job.append_log("queue: resumed by user")
    return job


def stop_queue_job(app, job_id=None):
    """Stop the queue run (terminate the audit, mark job stopped)."""
    job = _resolve_queue_job(app, job_id)
    if job is None or job.status not in ("running", "paused"):
        return None
    job.stop_requested = True
    job.paused = False
    job._pause_event.set()
    proc = job.proc
    if proc is not None and proc.poll() is None:
        _signal_proc_group(job, signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except Exception:
            _signal_proc_group(job, signal.SIGKILL)
    job.status = "stopped"
    job.current_slug = None
    job.finished_at = time.strftime("%Y-%m-%dT%H:%M:%S")
    job.append_log("queue: stopped by user")
    return job


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

def _json_response(handler, status, payload):
    body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    try:
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)
    except (BrokenPipeError, ConnectionResetError):
        # The browser went away mid-response (navigated, refreshed,
        # closed the tab, abandoned a slow poll). The client is
        # gone, so there is nothing to send and nothing to log:
        # a disconnected client is not a server error.
        pass


def _derived_entry_count(name, data):
    """How many entries a derived artifact file holds.

    The files are not all shaped alike: ``probe_library.json`` is
    a dict with a ``probes`` list (``len(data)`` would count its
    two top-level keys, not its 8,798 probes), while the others
    are plain lists. Count the collection inside, not the
    container.
    """
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        for key in ("probes", "chains", "patterns", "tools",
                    "entries", "items"):
            value = data.get(key)
            if isinstance(value, list):
                return len(value)
        return len(data)
    return 0


def _read_json_body(handler):
    try:
        length = int(handler.headers.get("Content-Length") or 0)
    except ValueError:
        length = 0
    if length <= 0:
        return {}
    raw = handler.rfile.read(length)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ValueError("request body is not valid JSON")
    if not isinstance(data, dict):
        raise ValueError("request body must be a JSON object")
    return data


class GuiHandler(BaseHTTPRequestHandler):
    """Request handler: static files + /api/* JSON endpoints."""

    app = None  # set by make_server
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the console quiet
        pass

    # -- helpers ---------------------------------------------------------
    def _send_json(self, status, payload):
        _json_response(self, status, payload)

    def _send_file(self, path, content_type):
        try:
            with open(path, "rb") as handle:
                body = handle.read()
        except OSError:
            self._send_json(404, {"error": "not found"})
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


    def _send_download(self, filename, body):
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header(
            "Content-Disposition",
            'attachment; filename="%s"' % filename)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # -- routing ---------------------------------------------------------
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        app = self.app
        try:
            if path in ("/", "/index.html"):
                return self._send_file(os.path.join(STATIC_DIR, "index.html"),
                                       "text/html; charset=utf-8")
            if path == "/app.js":
                return self._send_file(os.path.join(STATIC_DIR, "app.js"),
                                       "text/javascript; charset=utf-8")
            if path == "/style.css":
                return self._send_file(os.path.join(STATIC_DIR, "style.css"),
                                       "text/css; charset=utf-8")
            if path == "/api/health":
                return self._send_json(200, {"ok": True,
                                             "version": _TOOL_VERSION})
            if path == "/api/dashboard":
                return self._send_json(200, app.dashboard())
            if path == "/api/audits":
                return self._send_json(200, {"audits": app.list_audits()})
            if path == "/api/results":
                return self._send_json(200, {"targets": app.results_index()})
            if path == "/api/ledger":
                return self._send_json(200, app.ledger_entries())
            if path == "/api/queue":
                return self._send_json(200, app.queue_state())
            if path == "/api/hunt/categories":
                return self._send_json(200, app.hunt_categories())
            if path == "/api/lab":
                return self._send_json(200, app.lab_data())
            if path == "/api/lab/doctor":
                return self._send_json(200, app.doctor_data())
            if path == "/api/corpus":
                return self._send_json(200, app.corpus_data())
            if path == "/api/settings":
                return self._send_json(200, app.settings_data())
            if path == "/api/jobs":
                with app._jobs_lock:
                    jobs = [j.to_dict(log_tail=0)
                            for j in app._jobs.values()]
                return self._send_json(200, {"jobs": jobs})
            if path == "/api/lookup":
                slug = (query.get("slug") or [""])[0]
                kind = (query.get("kind") or ["plugin"])[0]
                return self._send_json(200, app.lookup(slug, kind))
            if path.startswith("/api/audits/"):
                slug = path[len("/api/audits/"):]
                if not _SLUG_RE.match(slug):
                    return self._send_json(400, {"error": "invalid slug"})
                detail = app.audit_detail(slug)
                if detail is None:
                    return self._send_json(404, {"error": "audit not found"})
                return self._send_json(200, detail)
            if path.startswith("/api/results/"):
                parts = [p for p in path[len("/api/results/"):].split("/")
                         if p]
                if not parts:
                    # /api/results/ (empty path) is the results index,
                    # same as /api/results.
                    return self._send_json(
                        200, {"targets": app.results_index()})
                if len(parts) == 2 and parts[1] == "download" \
                        and _SLUG_RE.match(parts[0]):
                    download = app.results_zip(parts[0])
                    if download is None:
                        return self._send_json(
                            404, {"error": "no results for slug"})
                    return self._send_download(*download)
                if len(parts) == 4 and parts[3] == "download":
                    slug, severity, fid = parts[0], parts[1], parts[2]
                    if not _SLUG_RE.match(slug) or not _ID_RE.match(fid):
                        return self._send_json(400, {"error": "bad path"})
                    download = app.results_zip(slug, severity, fid)
                    if download is None:
                        return self._send_json(
                            404, {"error": "finding not found"})
                    return self._send_download(*download)
                if len(parts) == 1 and _SLUG_RE.match(parts[0]):
                    target = app.results_target(parts[0])
                    if target is None:
                        return self._send_json(
                            404, {"error": "no results for slug"})
                    return self._send_json(200, target)
                if len(parts) == 3:
                    slug, severity, fid = parts
                    if not _SLUG_RE.match(slug) or not _ID_RE.match(fid):
                        return self._send_json(400, {"error": "bad path"})
                    detail = app.finding_detail(slug, severity, fid)
                    if detail is None:
                        return self._send_json(
                            404, {"error": "finding not found"})
                    return self._send_json(200, detail)
                return self._send_json(400, {"error": "bad results path"})
            if path.startswith("/api/ledger/"):
                entry_id = path[len("/api/ledger/"):]
                entry = app.ledger_entry(entry_id)
                if entry is None:
                    return self._send_json(404, {"error": "entry not found"})
                return self._send_json(200, entry)
            if path.startswith("/api/jobs/"):
                job_id = path[len("/api/jobs/"):]
                with app._jobs_lock:
                    job = app._jobs.get(job_id)
                if job is None:
                    return self._send_json(404, {"error": "job not found"})
                tail = int((query.get("tail") or ["200"])[0] or 200)
                return self._send_json(200, job.to_dict(log_tail=tail))
            if path.startswith("/api/coverage/"):
                slug = path[len("/api/coverage/"):]
                if not _SLUG_RE.match(slug):
                    return self._send_json(400, {"error": "invalid slug"})
                return self._send_json(200, app.coverage_statement(slug))
            if path.startswith("/api/profiles"):
                slug = (query.get("slug") or [""])[0]
                if not _SLUG_RE.match(slug):
                    return self._send_json(400, {"error": "invalid slug"})
                return self._send_json(
                    200, {"slug": slug,
                          "profiles": detect_profiles_for(slug, {})})
            return self._send_json(404, {"error": "not found"})
        except ValueError as exc:
            return self._send_json(400, {"error": str(exc)})
        except Exception:
            traceback.print_exc()
            return self._send_json(500, {"error": "internal error"})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        app = self.app
        try:
            payload = _read_json_body(self)
        except ValueError as exc:
            return self._send_json(400, {"error": str(exc)})
        try:
            if path == "/api/jobs":
                job = start_job(app, payload)
                return self._send_json(201, job.to_dict(log_tail=0))
            if path == "/api/jobs/cancel":
                job = cancel_job(app, str(payload.get("id") or ""))
                if job is None:
                    return self._send_json(404, {"error": "job not found"})
                return self._send_json(200, job.to_dict(log_tail=0))
            if path == "/api/queue":
                action = str(payload.get("action") or "")
                result = app.queue_update(
                    action, slugs=payload.get("slugs"),
                    order=payload.get("order"))
                return self._send_json(200, result)
            if path == "/api/queue/round-report":
                return self._send_json(200, app.round_report())
            if path == "/api/queue/run":
                if app._active_queue_job() is not None:
                    return self._send_json(
                        409, {"error": "a queue run is already active"})
                job = start_queue_run_job(app, payload)
                return self._send_json(201, job.to_dict(log_tail=0))
            if path == "/api/queue/run/pause":
                job = pause_queue_job(app, payload.get("job_id"))
                if job is None:
                    return self._send_json(
                        404, {"error": "no active queue run to pause"})
                return self._send_json(200, job.to_dict(log_tail=0))
            if path == "/api/queue/run/resume":
                job = resume_queue_job(app, payload.get("job_id"))
                if job is None:
                    return self._send_json(
                        404, {"error": "no paused queue run to resume"})
                return self._send_json(200, job.to_dict(log_tail=0))
            if path == "/api/queue/run/stop":
                job = stop_queue_job(app, payload.get("job_id"))
                if job is None:
                    return self._send_json(
                        404, {"error": "no active queue run to stop"})
                return self._send_json(200, job.to_dict(log_tail=0))
            if path == "/api/hunt/shortlist":
                job = start_shortlist_job(app, payload)
                return self._send_json(201, job.to_dict(log_tail=0))
            if path == "/api/hunt/shortlist/add-to-queue":
                result = app.shortlist_to_queue(payload.get("slugs") or [])
                return self._send_json(200, result)
            if path == "/api/corpus/update-db":
                job = start_updatedb_job(app)
                return self._send_json(201, job.to_dict(log_tail=0))
            if path == "/api/settings":
                return self._send_json(200, app.save_settings(payload))
            return self._send_json(404, {"error": "not found"})
        except ValueError as exc:
            return self._send_json(400, {"error": str(exc)})
        except Exception:
            traceback.print_exc()
            return self._send_json(500, {"error": "internal error"})


# ---------------------------------------------------------------------------
# Server factory + CLI entry
# ---------------------------------------------------------------------------

def check_host(host, allow_remote_host=False):
    """Refuse any non-localhost bind unless explicitly allowed.

    Returns the normalised host. Raises ValueError otherwise.
    """
    host = str(host or "").strip().lower()
    if host in LOCAL_HOSTS:
        return host
    if not allow_remote_host:
        raise ValueError(_t(
            "gui_host_refused",
            "host %r refused: the GUI binds localhost only. Pass "
            "--allow-remote-host to override (unsafe on shared "
            "networks).") % host)
    return host


class GuiServer(ThreadingHTTPServer):
    """HTTP server for the GUI.

    ``BaseServer.handle_error`` prints a full traceback for every
    request that raises — including a browser that closed the
    connection mid-response. A disconnected client is not a server
    error, so those two are swallowed silently; anything else is
    still reported the usual way.
    """

    daemon_threads = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


def make_server(app, host=DEFAULT_HOST, port=DEFAULT_PORT,
                allow_remote_host=False):
    """Build the HTTP server (binds only after the host check passes)."""
    host = check_host(host, allow_remote_host=allow_remote_host)
    handler = type("BoundGuiHandler", (GuiHandler,), {"app": app})
    server = GuiServer((host, int(port)), handler)
    server.daemon_threads = True
    return server


def serve(app=None, host=DEFAULT_HOST, port=DEFAULT_PORT,
          allow_remote_host=False):
    """Start the GUI server (blocking) and print its URL."""
    app = app or GuiApp()
    server = make_server(app, host=host, port=port,
                         allow_remote_host=allow_remote_host)
    bound_host, bound_port = server.server_address[:2]
    url = "http://%s:%d" % (bound_host, bound_port)
    print(_t("gui_server_started",
             "GUI running at %s (localhost only)") % url)
    print("Open %s in a browser on this device." % url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nGUI stopped.")
    return 0


def build_gui_parser():
    """Argument parser for `wp-audit gui`."""
    import argparse
    parser = argparse.ArgumentParser(prog="wp-audit gui")
    parser.add_argument("--port", type=int, default=None,
                        help="port to listen on (default: gui.port "
                             "setting, 8765)")
    parser.add_argument("--host", default=DEFAULT_HOST,
                        help="host to bind (default: 127.0.0.1; any "
                             "other host needs --allow-remote-host)")
    parser.add_argument("--allow-remote-host", action="store_true",
                        help="allow binding a non-localhost host "
                             "(unsafe on shared networks)")
    return parser


def cmd_gui(args, cfg=None):
    """CLI handler for `wp-audit gui` (return exit code)."""
    cfg = cfg or {}
    try:
        from .. import settings as _settings_mod
        default_port = _settings_mod.load_gui_port(cfg)
    except Exception:
        default_port = DEFAULT_PORT
    port = getattr(args, "port", None) or default_port
    host = getattr(args, "host", DEFAULT_HOST) or DEFAULT_HOST
    allow_remote = bool(getattr(args, "allow_remote_host", False))
    try:
        return serve(host=host, port=port, allow_remote_host=allow_remote)
    except ValueError as exc:
        print("gui: %s" % exc)
        return 2


if __name__ == "__main__":
    raise SystemExit(cmd_gui(build_gui_parser().parse_args()))
