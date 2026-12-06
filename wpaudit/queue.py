"""wp-audit — multi-target queue (P1, nyata di v1 — spec update #3).

Antrean beberapa target supaya Arief bisa menyiapkan daftar audit,
lalu tool menjalankannya SATU PER SATU secara berurutan
(satu-plugin-per-run — aturan hunt yang TIDAK boleh dilanggar queue
ini) dan menutup dengan tabel ringkasan akhir.

Perilaku:
- `plan_queue()` menyusun rencana (dedup, buang slug kosong, urutan tetap).
- `run_queue()` menjalankan tiap target sebagai subprocess `wp-audit
  <slug>` yang terpisah — bila satu target gagal/crash, dicatat
  "failed" dan queue LANJUT ke target berikut. TIDAK ADA paralel.
- Resumable: state ditulis ke `queue-state.json` (di direktori audits)
  setelah tiap target; menjalankan queue yang sama lagi akan melewati
  target yang sudah "done", kecuali `--force`.
"""

import json
import os
import subprocess
import sys

__all__ = ["plan_queue", "render_queue_summary", "run_queue",
           "cmd_queue", "load_queue_state", "save_queue_state"]


def plan_queue(slugs):
    """Susun rencana antrean dari daftar slug (nyata, tanpa efek samping).

    Mengembalikan list dict [{"position": n, "slug": s}, ...]:
    - slug dinormalisasi (strip, huruf kecil),
    - slug kosong dibuang,
    - duplikat dibuang (posisi pertama yang dipertahankan),
    - urutan input dipertahankan — queue TIDAK me-reorder (Arief yang
      menentukan prioritas, mis. dari shortlist hunt).
    Raise ValueError bila setelah dibersihkan tidak ada slug tersisa.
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
        raise ValueError("queue kosong — beri minimal satu slug plugin.")
    return plan


def render_queue_summary(results):
    """Render tabel ringkasan akhir queue dari hasil per target.

    ``results`` list dict [{"slug", "version", "verdict", "findings",
    "status"}] — "status" mis. "done"/"failed"/"skipped". Kembalikan
    str tabel teks.
    """
    lines = ["== Ringkasan akhir queue (satu-plugin-per-run) ==", ""]
    if not results:
        lines.append("(belum ada hasil — queue belum dijalankan)")
        return "\n".join(lines)
    lines.append("%-24s %-10s %-16s %s"
                 % ("Slug", "Versi", "Verdict", "Temuan"))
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
    lines.append("Selesai: %d, gagal: %d, total: %d"
                 % (done, failed, len(results)))
    return "\n".join(lines)


def _wp_audit_script():
    """Path ke entry point `wp-audit` (repo root)."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "wp-audit")


def _state_path(audits_dir):
    return os.path.join(audits_dir, "queue-state.json")


def load_queue_state(audits_dir):
    """Baca queue-state.json bila ada; kembalikan {} bila tidak ada."""
    try:
        with open(_state_path(audits_dir), "r",
                  encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def save_queue_state(audits_dir, state):
    """Tulis queue-state.json (atomic via file .tmp + os.replace)."""
    os.makedirs(audits_dir, exist_ok=True)
    path = _state_path(audits_dir)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def _read_audit_result(slug, audits_dir):
    """Baca hasil audit terakhir untuk slug (audit.json bila ada)."""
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
                # audit.json bersarang (lihat report.build_audit_json):
                # plugin{slug,version}, verdict{decision}, findings.
                # Bentuk datar lama tetap didukung sebagai fallback.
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
                # "Temuan" = jumlah finding setelah dedup (keputusan
                # verdict.json), BUKAN jumlah temuan statis mentah —
                # supaya angkanya sama dengan pesan "Verdict done: ...
                # (N findings, N masuk folder hasil)" dan jumlah folder
                # di results-<slug>/. Bila verdict.json belum ada,
                # pakai jumlah temuan statis sebagai fallback.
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
            return {
                "version": names[-1][len(slug) + 1:],
                "verdict": ("; ".join(
                    d.get("decision", "?") for d in decisions)
                    or "no-finding"),
                "findings": len(decisions),
            }
        except (OSError, ValueError):
            continue
    return {"version": names[-1][len(slug) + 1:], "verdict": "?",
            "findings": "?"}


def run_queue(slugs, static_only=False, lab_url=None, audits_dir="audits",
              force=False, quiet=False):
    """Jalankan antrean audit satu per satu (P1, nyata).

    Tiap target dijalankan sebagai subprocess `wp-audit <slug>` yang
    terpisah (satu-plugin-per-run; crash satu target tidak membunuh
    queue). State ditulis ke audits/queue-state.json setelah tiap
    target — menjalankan queue yang sama lagi akan melewati target
    yang sudah "done" (resumable), kecuali force=True.
    Kembalikan list hasil per target (format render_queue_summary).
    """
    plan = plan_queue(slugs)
    state = {} if force else load_queue_state(audits_dir)
    done = state.get("done", {}) if isinstance(state, dict) else {}
    results = []
    for item in plan:
        slug = item["slug"]
        if slug in done and not force:
            entry = dict(done[slug])
            entry["status"] = "done (resumed — dilewati)"
            results.append(entry)
            if not quiet:
                print("queue: %s sudah selesai sebelumnya — dilewati "
                      "(pakai --force untuk mengulang)" % slug)
            continue
        cmd = [sys.executable, _wp_audit_script(), slug]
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

    `queue plan a,b,c` — tampilkan rencana antrean.
    `queue run a,b,c [--file FILE] [--static-only] [--force] [--quiet]`
    — jalankan antrean satu per satu + tabel ringkasan akhir.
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
            print("queue: tidak bisa membaca file %s: %s"
                  % (queue_file, exc))
            return 2
    action = getattr(args, "queue_action", None)
    if action == "plan":
        try:
            plan = plan_queue(slugs)
        except ValueError as exc:
            print("queue: %s" % exc)
            return 2
        print("Rencana queue (%d target, berurutan, satu-plugin-per-run):"
              % len(plan))
        for item in plan:
            print("  %d. %s" % (item["position"], item["slug"]))
        return 0
    if action == "run":
        try:
            plan_queue(slugs)
        except ValueError as exc:
            print("queue: %s" % exc)
            return 2
        results = run_queue(
            slugs,
            static_only=bool(getattr(args, "static_only", False)),
            lab_url=getattr(args, "lab_url", None),
            audits_dir=getattr(args, "audits_dir", None) or "audits",
            force=bool(getattr(args, "force", False)),
            quiet=bool(getattr(args, "quiet", False)))
        print("")
        print(render_queue_summary(results))
        failed = sum(1 for r in results if r.get("status") == "failed")
        return 1 if failed else 0
    print("queue: sub-perintah tidak dikenal (plan/run).")
    return 2


if __name__ == "__main__":
    print("queue.py — P1 nyata (spec update #3).")
    print("plan_queue:", plan_queue(["Yoast-SEO", " yoast-seo ",
                                     "duplicate-post", ""]))
    print("run_queue: jalankan via CLI: wp-audit queue run a,b,c")
