"""wp-audit — multi-target queue (P1, real in v1 — spec update #3).

A queue of several targets so the user can prepare an audit list,
then the tool runs them ONE BY ONE in order
(one-plugin-per-run — a hunt rule this queue must NOT break)
and closes with a final summary table.

Behaviour:
- `plan_queue()` builds the plan (dedup, drop empty slugs, order kept).
- `run_queue()` runs each target as a separate `wp-audit
  <slug>` subprocess — when one target fails/crashes, it is recorded
  as "failed" and the queue MOVES ON to the next target. NO parallelism.
- Resumable: state is written to `queue-state.json` (in the audits directory)
  after each target; running the same queue again skips targets
  already "done", except with `--force`.
"""

import json
import os
import subprocess
import sys

__all__ = ["plan_queue", "render_queue_summary", "run_queue",
           "cmd_queue", "load_queue_state", "save_queue_state",
           "group_queue_by_profile", "render_queue_groups"]


def group_queue_by_profile(plan, profiles_by_slug=None, profile_fn=None):
    """Group a queue plan by detected lab profile (v1.2 auto profiles).

    ``plan`` is a ``plan_queue()`` list ({"position", "slug"}).
    ``profiles_by_slug`` maps slug -> profile list (e.g. from the
    hunt state, where each shortlist record carries ``profile``);
    ``profile_fn(slug)`` may supply detection when a slug is not in
    the map (defaults to ``profiles.detect_profiles(slug, {})``,
    i.e. slug-only detection). Returns the
    ``profiles.group_targets_by_profile`` groups, each with
    "profile" (group key, e.g. "woocommerce" or "none"), "profiles"
    and "targets" (the plan items, input order kept inside a group).
    Grouping never reorders targets inside a group; it only orders
    the groups, so the lab is set up once per group instead of once
    per target.
    """
    from . import profiles as _profiles_mod
    mapping = profiles_by_slug or {}
    fn = profile_fn or (lambda slug: _profiles_mod.detect_profiles(slug, {}))
    targets = []
    for item in plan or []:
        slug = item.get("slug") if isinstance(item, dict) else None
        if not slug:
            continue
        profiles = mapping.get(slug)
        if profiles is None:
            try:
                profiles = fn(slug)
            except Exception:
                profiles = []
        entry = dict(item)
        entry["profiles"] = ([profiles] if isinstance(profiles, str)
                             else list(profiles or []))
        targets.append(entry)
    return _profiles_mod.group_targets_by_profile(targets)


def render_queue_groups(groups):
    """Render the profile grouping of a queue plan as text."""
    lines = ["Queue grouped by lab profile "
             "(lab set up once per group):", ""]
    if not groups:
        lines.append("(no targets)")
        return "\n".join(lines)
    for group in groups:
        profiles = group.get("profiles") or []
        label = "+".join(profiles) if profiles else "none (bare lab)"
        slugs = [t.get("slug") for t in group.get("targets") or []]
        lines.append("  [%s] %s" % (label, ", ".join(slugs)))
    return "\n".join(lines)


def plan_queue(slugs):
    """Build the queue plan from a slug list (real, no side effects).

    Return a list of dicts [{"position": n, "slug": s}, ...]:
    - slugs normalised (strip, lowercase),
    - empty slugs dropped,
    - duplicates dropped (first position kept),
    - input order preserved — the queue does NOT reorder (the user
      decides priority, e.g. from the hunt shortlist).
    Raise ValueError when no slugs remain after cleaning.
    """
    seen = set()
    plan = []
    for raw in slugs or []:
        slug = str(raw).strip().lower()
        if not slug or slug in seen:
            continue
        seen.add(slug)
        plan.append({"position": len(plan) + 1, "slug": slug})
    if not plan:
        raise ValueError("queue is empty — give at least one plugin slug.")
    return plan


def render_queue_summary(results):
    """Render the queue's final summary table from the per-target results.

    ``results`` is a list of dicts [{"slug", "version", "verdict", "findings",
    "status"}] — "status" e.g. "done"/"failed"/"skipped". Return
    the table as a text string.
    """
    lines = ["== Final queue summary (one-plugin-per-run) ==", ""]
    if not results:
        lines.append("(no results yet — queue not run yet)")
        return "\n".join(lines)
    lines.append("%-24s %-10s %-16s %s"
                 % ("Slug", "Version", "Verdict", "Findings"))
    lines.append("-" * 64)
    done = failed = 0
    for item in results:
        status = str(item.get("status") or "").lower()
        if status == "done":
            done += 1
        elif status == "failed":
            failed += 1
        lines.append("%-24s %-10s %-16s %s"
                     % (item.get("slug") or "?",
                        item.get("version") or "?",
                        item.get("verdict") or "?",
                        item.get("findings", "?")))
    lines.append("")
    lines.append("Done: %d, failed: %d, total: %d"
                 % (done, failed, len(results)))
    return "\n".join(lines)


def _wp_audit_script():
    """Path to the `wp-audit` entry point (repo root)."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "wp-audit")


def _state_path(audits_dir):
    return os.path.join(audits_dir, "queue-state.json")


def load_queue_state(audits_dir):
    """Read queue-state.json when present; return {} when absent."""
    try:
        with open(_state_path(audits_dir), "r",
                  encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def save_queue_state(audits_dir, state):
    """Write queue-state.json (atomic via .tmp file + os.replace)."""
    os.makedirs(audits_dir, exist_ok=True)
    path = _state_path(audits_dir)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def _read_audit_result(slug, audits_dir):
    """Read the latest audit result for a slug (audit.json when present)."""
    try:
        names = sorted(
            d for d in os.listdir(audits_dir)
            if d.startswith(slug + "-")
            and os.path.isdir(os.path.join(audits_dir, d)))
    except OSError:
        return {}
    if not names:
        return {}
    latest = os.path.join(audits_dir, names[-1])
    for fname in ("audit.json", "verdict.json"):
        path = os.path.join(latest, fname)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if fname == "audit.json":
                # nested audit.json (see report.build_audit_json):
                # plugin{slug,version}, verdict{decision}, findings.
                # The old flat shape is still supported as a fallback.
                plugin = data.get("plugin") or {}
                verdict_data = data.get("verdict") or {}
                if isinstance(plugin, dict):
                    version = plugin.get("version") or \
                        names[-1][len(slug) + 1:]
                else:
                    version = data.get("version", "?")
                if isinstance(verdict_data, dict):
                    verdict = verdict_data.get("decision") or "?"
                else:
                    verdict = data.get("verdict", "?")
                # "Findings" = the finding count after dedup (the
                # verdict.json decision), NOT the raw static finding count —
                # so the number matches the "Verdict done: ...
                # (N findings, N in results folder)" message and the folder
                # count in results-<slug>/. When verdict.json does not exist
                # yet, use the static finding count as a fallback.
                findings_count = len(data.get("findings", []))
                try:
                    with open(os.path.join(latest, "verdict.json"),
                              "r", encoding="utf-8") as vhandle:
                        vdata = json.load(vhandle)
                    if isinstance(vdata.get("decisions"), list):
                        findings_count = len(vdata["decisions"])
                except (OSError, ValueError):
                    pass
                return {
                    "version": version,
                    "verdict": verdict,
                    "findings": findings_count,
                }
            decisions = data.get("decisions", [])
            # One overall verdict: verdict.json's top-level decision
            # when present, else the first per-finding decision —
            # never the whole list joined.
            overall = data.get("decision")
            if not overall and isinstance(decisions, list):
                for decision in decisions:
                    if isinstance(decision, dict) \
                            and decision.get("decision"):
                        overall = decision["decision"]
                        break
            return {
                "version": names[-1][len(slug) + 1:],
                "verdict": overall or "no-finding",
                "findings": len(decisions),
            }
        except (OSError, ValueError):
            continue
    return {"version": names[-1][len(slug) + 1:], "verdict": "?",
            "findings": "?"}


def run_queue(slugs, static_only=False, lab_url=None, audits_dir="audits",
              force=False, quiet=False, profiles_by_slug=None,
              profile_fn=None, preset=None):
    """Run the audit queue one by one (P1, real).

    Each target runs as a separate `wp-audit <slug>` subprocess
    (one-plugin-per-run; one target crashing does not kill the
    queue). State is written to audits/queue-state.json after each
    target — running the same queue again skips targets
    already "done" (resumable), except with force=True.
    When ``profiles_by_slug`` / ``profile_fn`` is given (v1.2), the
    plan is grouped by detected lab profile first
    (``group_queue_by_profile``) and groups run in profile order, so
    the lab is set up once per group instead of once per target;
    within a group the queue order is unchanged. A group header
    ("Applying <profile> profile…") is printed before each group.
    ``preset`` (quick/full/deep) is passed to every target as
    ``--preset``; None means the audit default (full behaviour:
    50,000 tactics, default vectors). Unknown preset -> ValueError
    before any target runs.
    Return the per-target result list (render_queue_summary format).
    """
    if preset is not None:
        from . import presets as _presets_mod
        if _presets_mod.get_preset(preset) is None:
            raise ValueError(
                "unknown preset: %s (quick/full/deep)" % preset)
        preset = _presets_mod.normalize_preset_choice(preset)
    plan = plan_queue(slugs)
    state = {} if force else load_queue_state(audits_dir)
    done = state.get("done", {}) if isinstance(state, dict) else {}
    results = []
    if profiles_by_slug is not None or profile_fn is not None:
        groups = group_queue_by_profile(plan, profiles_by_slug,
                                        profile_fn)
        ordered_plan = []
        for group in groups:
            profiles = group.get("profiles") or []
            label = "+".join(profiles) if profiles else "none"
            if not quiet:
                print("queue: applying %s profile for group: %s"
                      % (label, ", ".join(
                          t.get("slug") for t in group["targets"])))
            ordered_plan.extend(group["targets"])
        plan = ordered_plan
    for item in plan:
        slug = item["slug"]
        if slug in done and not force:
            entry = dict(done[slug])
            entry["status"] = "done (resumed — skipped)"
            results.append(entry)
            if not quiet:
                print("queue: %s already finished earlier — skipped "
                      "(use --force to re-run)" % slug)
            continue
        cmd = [sys.executable, _wp_audit_script(), slug]
        if preset:
            cmd += ["--preset", preset]
        if static_only:
            cmd.append("--static-only")
        if lab_url:
            cmd += ["--lab-url", lab_url]
        if quiet:
            cmd.append("--quiet")
        if not quiet:
            print("queue: [%d/%d] audit %s ..."
                  % (item["position"], len(plan), slug))
        proc = subprocess.run(cmd)
        if proc.returncode == 0:
            res = _read_audit_result(slug, audits_dir)
            entry = {"slug": slug,
                     "version": res.get("version", "?"),
                     "verdict": res.get("verdict", "?"),
                     "findings": res.get("findings", "?"),
                     "status": "done"}
        else:
            entry = {"slug": slug, "version": "?",
                     "verdict": "?", "findings": "?",
                     "status": "failed"}
        done[slug] = entry
        save_queue_state(audits_dir, {"slugs": [p["slug"] for p in plan],
                                      "done": done})
        results.append(entry)
    return results


def cmd_queue(args):
    """Handler CLI `wp-audit queue ...` (return exit code).

    `queue plan a,b,c` — show the queue plan.
    `queue run a,b,c [--file FILE] [--static-only] [--force] [--quiet]`
    — run the queue one by one + final summary table.
    """
    slugs_arg = getattr(args, "slugs", None) or ""
    slugs = [s.strip() for s in slugs_arg.split(",") if s.strip()]
    queue_file = getattr(args, "file", None)
    if queue_file:
        try:
            with open(queue_file, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        slugs.append(line)
        except OSError as exc:
            print("queue: cannot read file %s: %s"
                  % (queue_file, exc))
            return 2
    action = getattr(args, "queue_action", None)
    if action == "plan":
        try:
            plan = plan_queue(slugs)
        except ValueError as exc:
            print("queue: %s" % exc)
            return 2
        print("Queue plan (%d targets, in order, one-plugin-per-run):"
              % len(plan))
        for item in plan:
            print("  %d. %s" % (item["position"], item["slug"]))
        # Profile grouping (v1.2): show how the lab would be set up
        # once per group, from the hunt state when available.
        try:
            from . import hunt as _hunt_mod
            _state = _hunt_mod.load_state("hunt")
            _mapping = {s: (r.get("profile") or [])
                        for s, r in (_state.get("slugs") or {}).items()}
            print("")
            print(render_queue_groups(
                group_queue_by_profile(plan, _mapping)))
        except Exception:
            pass
        return 0
    if action == "run":
        try:
            plan_queue(slugs)
        except ValueError as exc:
            print("queue: %s" % exc)
            return 2
        # Profile grouping (v1.2): profiles from the hunt state when
        # available — targets the hunt already classified run grouped
        # so the lab is set up once per group.
        profiles_by_slug = None
        try:
            from . import hunt as _hunt_mod
            _state = _hunt_mod.load_state("hunt")
            profiles_by_slug = {s: (r.get("profile") or [])
                                for s, r in
                                (_state.get("slugs") or {}).items()}
        except Exception:
            profiles_by_slug = None
        results = run_queue(
            slugs,
            static_only=bool(getattr(args, "static_only", False)),
            lab_url=getattr(args, "lab_url", None),
            audits_dir=getattr(args, "audits_dir", None) or "audits",
            force=bool(getattr(args, "force", False)),
            quiet=bool(getattr(args, "quiet", False)),
            profiles_by_slug=profiles_by_slug,
            preset=getattr(args, "preset", None))
        print("")
        print(render_queue_summary(results))
        failed = sum(1 for r in results if r.get("status") == "failed")
        return 1 if failed else 0
    print("queue: unknown sub-command (plan/run).")
    return 2


if __name__ == "__main__":
    print("queue.py — P1 nyata (spec update #3).")
    print("plan_queue:", plan_queue(["Yoast-SEO", " yoast-seo ",
                                     "duplicate-post", ""]))
    print("run_queue: run via CLI: wp-audit queue run a,b,c")
