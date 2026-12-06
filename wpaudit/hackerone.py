"""wp-audit — mode HackerOne + trial-report tracker (P2, tracker NYATA).

Mode HackerOne (v1.1) mengadaptasi hunt Patchstack ke program
HackerOne: scope program menggantikan scope Patchstack, dan aturan
peran lab-only tetap berlaku (akun tes sendiri saja, tidak ada data
pengguna lain — lihat skill hackerone-bug-bounty).

Yang sudah NYATA di v1 ini:
1. ``switch_scope(program)`` — aturan scope program yang sudah
   diketahui dari ~/workspace/hackerone/shortlist-starter.md (snapshot
   2026-12-04; scope adalah kontrak — SELALU baca ulang tab scope
   program sebelum hunting, karena scope bisa berubah).
2. Trial-report tracker — state JSON dengan jatah 3 trial report
   pooled (bukan per program), refill, dan 90-day pause. Ini aturan
   HackerOne yang dikoreksi Arief 2026-12-04 ("kuota buat report,
   minimal 1, 2, 3") — lihat shortlist-starter.md bagian trial quota.

Aturan tracker (dari shortlist-starter.md, dikoreksi 2026-12-04):
- Setiap researcher punya jatah 3 trial report, pooled di SEMUA
  program yang signal requirement-nya tidak dia penuhi.
- ``record_spend`` mengurangi jatah 1 dan MEMPERINGATKAN sebelum
  memakai slot (terutama bila tersisa 1 — slot terakhir).
- Laporan yang mencapai Triaged/Resolved -> jatah kembali ke 3
  (``record_outcome``).
- Duplikat dari original yang triaged/resolved (dan belum di-disclose
  sebelumnya) -> +1, maksimal 3.
- Bila 3 habis tanpa satu pun triage -> 90-day pause sejak laporan
  trial ke-3 disubmit.
- Withdrawn/self-closed, Informative / Not Applicable / Spam tanpa
  triage dulu -> tidak ada refill.
- Program bisa membatasi trial report terbuka per researcher ke 1
  atau 2 (bukan default 3) — dicatat di PROGRAMS sebagai
  "trial_cap_per_program".

State file default: data/hackerone_trials.json di repo (JSON, berisi
daftar laporan + ringkasan). Status awal hoshilily (estimasi Arief
2026-12-04): ~2 dari 3 tersisa — file state TIDAK mengarang angka
itu: bila file belum ada, tracker mulai dari 3 penuh dan Arief
diminta memverifikasi angka sebenarnya di banner halaman submission
program (lihat catatan di allowance()).
"""

import json
import os
from datetime import date, timedelta

__all__ = ["PROGRAMS", "TRIAL_ALLOWANCE", "PAUSE_DAYS",
           "default_trials_path", "switch_scope", "record_spend",
           "record_outcome", "allowance", "cmd_hackerone"]

TRIAL_ALLOWANCE = 3
PAUSE_DAYS = 90

# Aturan scope program yang sudah diketahui (snapshot shortlist-starter,
# 2026-12-04). "scope" di sini ringkasan — BUKAN pengganti membaca tab
# scope program di HackerOne sebelum hunting.
PROGRAMS = {
    "automattic": {
        "name": "Automattic",
        "url": "https://hackerone.com/automattic",
        "bounty_range": "$100-$1,000",
        "assets": [
            "WordPress.com", "WooCommerce (plugin + woocommerce.com)",
            "Jetpack (source code, github.com/Automattic/jetpack)",
            "WordPress VIP", "WP Cloud", "Tumblr (*.tumblr.com)",
            "Akismet", "wpscan.com", "Beeper", "Crowdsignal",
            "Any WordPress plugin/theme maintained by Automattic",
        ],
        "out_of_scope_notes": (
            "Baca tab scope end-to-end sebelum hunting; aset di luar "
            "daftar di atas out of scope. Jetpack overlap dengan plan "
            "Patchstack — simpan untuk HackerOne, bukan Patchstack."),
        "cvss_required": True,
        "trial_cap_per_program": 3,
        "notes": "Program #1 Arief (hoshilily): skill WordPress "
                 "langsung terpakai; bounty kecil tapi triage pertama "
                 "di sini yang membuka semua program lain.",
    },
    "airbnb": {
        "name": "Airbnb",
        "url": "https://hackerone.com/airbnb",
        "bounty_range": "$250-$25,000",
        "assets": ["Airbnb web + API + mobile (lihat tab scope)"],
        "out_of_scope_notes": "Baca tab scope end-to-end; triage "
                              "tercepat di shortlist (3-5 hari).",
        "cvss_required": False,
        "trial_cap_per_program": 3,
        "notes": "Program #2: triage cepat, cocok untuk laporan kedua "
                 "setelah triage pertama di Automattic.",
    },
    "paypal": {
        "name": "PayPal",
        "url": "https://hackerone.com/paypal",
        "bounty_range": "$50-$30,000",
        "assets": ["PayPal web + API (lihat tab scope)"],
        "out_of_scope_notes": "Non-disruptive testing only sampai "
                              "1 Feb 2027.",
        "cvss_required": False,
        "trial_cap_per_program": 3,
        "notes": "Program #3: jangan testing disruptif sebelum "
                 "1 Feb 2027.",
    },
    "shopify": {
        "name": "Shopify",
        "url": "https://hackerone.com/shopify",
        "bounty_range": "$500-$200,000",
        "assets": ["Shopify web + API (lihat tab scope)"],
        "out_of_scope_notes": "Baca tab scope end-to-end; rata-rata "
                              "payout $500-900.",
        "cvss_required": False,
        "trial_cap_per_program": 3,
        "notes": "Program #4: ceiling tertinggi, rata-rata moderat.",
    },
    "gitlab": {
        "name": "GitLab",
        "url": "https://hackerone.com/gitlab",
        "bounty_range": "$100-$35,000",
        "assets": ["GitLab.com + self-managed (lihat tab scope)"],
        "out_of_scope_notes": "Program tersibuk (5.041 laporan/90 "
                              "hari) — simpan untuk nanti.",
        "cvss_required": False,
        "trial_cap_per_program": 3,
        "notes": "Program #5: simpan sampai Arief punya beberapa "
                 "laporan triaged + signal positif.",
    },
}

# Outcome yang me-refill jatah ke 3.
_TRIAGE_OUTCOMES = ("triaged", "resolved")


def default_trials_path():
    """Path state tracker default (JSON di data/ repo)."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "hackerone_trials.json")


def _load_state(path):
    """Muat state tracker; bila belum ada, mulai dari jatah penuh 3.

    CATATAN: angka awal 3 adalah jatah maksimum HackerOne, BUKAN
    klaim sisa Arief. Arief memperkirakan ~2 tersisa (2026-12-04)
    karena belum pernah submit — verifikasi angka sebenarnya di
    banner halaman submission program sebelum memakai tracker ini
    sebagai dasar keputusan submit.
    """
    if not os.path.isfile(path):
        return {"allowance_max": TRIAL_ALLOWANCE,
                "reports": [], "pause_until": None,
                "note": "State baru: mulai dari jatah penuh 3. "
                        "Verifikasi sisa sebenarnya di banner halaman "
                        "submission HackerOne (estimasi Arief 2026-12-04: "
                        "~2 tersisa untuk hoshilily)."}
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        return {"allowance_max": TRIAL_ALLOWANCE, "reports": [],
                "pause_until": None}
    data.setdefault("allowance_max", TRIAL_ALLOWANCE)
    data.setdefault("reports", [])
    data.setdefault("pause_until", None)
    return data


def _save_state(state, path):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return path


def _spent_count(state):
    """Jumlah trial report yang terpakai dan belum di-refill triage.

    Sederhana dan konservatif: tiap spend = 1; refill hanya terjadi
    lewat record_outcome Triaged/Resolved (jatah kembali 3 = semua
    spend dianggap lunas) atau +1 duplikat. State menyimpan
    "spent" eksplisit supaya hitungan tidak bergantung pada menebak
    ulang dari riwayat laporan.
    """
    return int(state.get("spent", 0))


def switch_scope(program):
    """Kembalikan aturan scope program sebagai dict (nyata, dari data di atas).

    ``program`` nama slug (automattic/airbnb/paypal/shopify/gitlab),
    case-insensitive. Raise KeyError bila program tidak dikenal —
    program baru HARUS ditambahkan eksplisit ke PROGRAMS setelah
    membaca tab scope-nya, jangan ditebak.
    """
    key = str(program).strip().lower()
    if key not in PROGRAMS:
        raise KeyError(
            "program HackerOne %r belum dikenal wp-audit (dikenal: %s). "
            "Baca tab scope program itu dulu, lalu tambahkan ke "
            "wpaudit/hackerone.py PROGRAMS." % (
                program, ", ".join(sorted(PROGRAMS))))
    rules = dict(PROGRAMS[key])
    rules["slug"] = key
    rules["trial_allowance_pooled"] = TRIAL_ALLOWANCE
    rules["lab_only_rules"] = (
        "Test hanya aset in-scope di atas, dengan akun tes sendiri; "
        "jangan sentuh data pengguna lain; jangan test third-party "
        "service kecuali program menyebutnya in-scope.")
    return rules


def record_spend(program, report_id, state_path=None):
    """Catat pemakaian 1 trial report; kembalikan dict state + warning.

    PERINGATAN dikembalikan di kunci "warning": bila sisa 1 sebelum
    spend ini (slot terakhir) pesannya tegas — slot terakhir hanya
    boleh dipakai untuk laporan high-confidence. Bila jatah sudah 0
    (pause aktif), spend DITOLAK (kembalikan {"allowed": False} dan
    state tidak berubah) — jangan submit saat pause.
    """
    path = state_path or default_trials_path()
    state = _load_state(path)
    today = date.today()
    # Pause aktif? Tolak.
    pause_until = state.get("pause_until")
    if pause_until:
        try:
            pause_date = date.fromisoformat(pause_until)
        except ValueError:
            pause_date = None
        if pause_date is not None and today <= pause_date:
            return {"allowed": False, "remaining": 0,
                    "warning": "PAUSE AKTIF sampai %s — jangan submit "
                               "trial report apa pun sampai pause selesai."
                               % pause_until,
                    "state_path": path}
    spent = _spent_count(state)
    remaining_before = TRIAL_ALLOWANCE - spent
    if remaining_before <= 0:
        return {"allowed": False, "remaining": 0,
                "warning": "Jatah trial report sudah 0 — spend ditolak. "
                           "Bila ini spend ke-3 tanpa triage, pause 90 "
                           "hari berlaku.",
                "state_path": path}
    if any(r.get("report_id") == report_id for r in state["reports"]):
        return {"allowed": False, "remaining": remaining_before,
                "warning": "report_id %s sudah tercatat — spend ganda "
                           "ditolak." % report_id,
                "state_path": path}
    state["reports"].append({
        "program": program, "report_id": report_id,
        "spent_at": today.isoformat(), "outcome": "open"})
    spent += 1
    state["spent"] = spent
    remaining = TRIAL_ALLOWANCE - spent
    warning = None
    if remaining == 1:
        warning = ("PERINGATAN: ini slot trial report TERAKHIR yang "
                   "tersisa (1 dari 3). Hanya submit laporan "
                   "high-confidence (PoC terbukti + scope dibaca + "
                   "cek duplikat Hacktivity). Bila laporan ini tidak "
                   "triaged, pause 90 hari dimulai.")
    elif remaining == 0:
        warning = ("PERINGATAN: jatah trial report HABIS (0 dari 3). "
                   "Bila tidak ada satu pun laporan yang triaged, "
                   "pause 90 hari dimulai sejak %s."
                   % today.isoformat())
        # 90-day pause mulai dari spend ke-3 ini.
        state["pause_until"] = (today + timedelta(days=PAUSE_DAYS)
                                ).isoformat()
    _save_state(state, path)
    return {"allowed": True, "remaining": remaining, "spent": spent,
            "warning": warning, "state_path": path}


def record_outcome(report_id, outcome, state_path=None,
                   original_triaged=False):
    """Catat hasil laporan; kembalikan dict state + efek refill.

    ``outcome``: Triaged / Resolved / Duplicate / Informative /
    "Not Applicable" / Spam / Withdrawn / dll (case-insensitive).
    - Triaged/Resolved: jatah kembali ke 3 (spent=0, pause dihapus).
    - Duplicate DENGAN original_triaged=True: +1 (maks 3) — spent
      berkurang 1; bila pause aktif dan ini yang membebaskan, pause
      dihapus bila spent kembali < 3.
    - Outcome lain tanpa triage dulu: tidak ada refill.
    Raise KeyError bila report_id tidak ada di state.
    """
    path = state_path or default_trials_path()
    state = _load_state(path)
    outcome_norm = str(outcome).strip().lower()
    target = None
    for report in state["reports"]:
        if report.get("report_id") == report_id:
            target = report
            break
    if target is None:
        raise KeyError("report_id %s tidak ada di tracker (%s)."
                       % (report_id, path))
    target["outcome"] = outcome
    target["outcome_at"] = date.today().isoformat()
    effect = "tidak ada refill"
    if outcome_norm in _TRIAGE_OUTCOMES:
        state["spent"] = 0
        state["pause_until"] = None
        effect = ("REFILL: ada laporan Triaged/Resolved — jatah kembali "
                  "ke 3.")
    elif outcome_norm == "duplicate" and original_triaged:
        spent = _spent_count(state)
        if spent > 0:
            state["spent"] = spent - 1
        if _spent_count(state) < TRIAL_ALLOWANCE:
            state["pause_until"] = None
        effect = ("+1: duplikat dari original yang triaged/resolved — "
                  "jatah bertambah 1 (maks 3).")
    _save_state(state, path)
    remaining = TRIAL_ALLOWANCE - _spent_count(state)
    return {"report_id": report_id, "outcome": outcome,
            "effect": effect, "remaining": remaining,
            "spent": _spent_count(state),
            "pause_until": state.get("pause_until"),
            "state_path": path}


def allowance(state_path=None):
    """Sisa jatah trial report + status pause (dict)."""
    path = state_path or default_trials_path()
    state = _load_state(path)
    today = date.today()
    pause_until = state.get("pause_until")
    paused = False
    if pause_until:
        try:
            paused = today <= date.fromisoformat(pause_until)
        except ValueError:
            paused = False
        if not paused:
            # Pause sudah lewat — bersihkan supaya tidak menghantui.
            state["pause_until"] = None
            _save_state(state, path)
            pause_until = None
    remaining = TRIAL_ALLOWANCE - _spent_count(state)
    if paused:
        remaining = 0
    return {"remaining": max(0, remaining),
            "spent": _spent_count(state),
            "allowance_max": TRIAL_ALLOWANCE,
            "paused": paused, "pause_until": pause_until,
            "open_reports": [r for r in state["reports"]
                             if r.get("outcome") == "open"],
            "note": state.get("note", ""),
            "state_path": path}


def cmd_hackerone(args):
    """Handler CLI `wp-audit hackerone ...` (return exit code).

    Sub-perintah: `scope <program>` (tampilkan aturan scope),
    `spend <program> <report_id>` (catat 1 spend + warning),
    `outcome <report_id> <outcome> [--original-triaged]` (catat hasil),
    `allowance` (tampilkan sisa jatah).
    """
    path = getattr(args, "trials", None) or default_trials_path()
    action = getattr(args, "h1_action", None)
    if action == "scope":
        try:
            rules = switch_scope(args.program)
        except KeyError as exc:
            print("hackerone: %s" % exc)
            return 1
        print("Program: %s (%s)" % (rules["name"], rules["url"]))
        print("Bounty: %s | Trial cap/program: %s"
              % (rules["bounty_range"],
                 rules["trial_cap_per_program"]))
        print("Aset in-scope:")
        for asset in rules["assets"]:
            print("  - %s" % asset)
        print("Catatan: %s" % rules["out_of_scope_notes"])
        print("CVSS wajib di laporan: %s" % rules["cvss_required"])
        print("Aturan lab: %s" % rules["lab_only_rules"])
        print("PERINGATAN: scope di atas snapshot 2026-12-04 — baca "
              "ulang tab scope program sebelum hunting.")
        return 0
    if action == "spend":
        result = record_spend(args.program, args.report_id,
                              state_path=path)
        if not result.get("allowed"):
            print("SPEND DITOLAK: %s" % result.get("warning"))
            return 1
        print("Spend tercatat: %s / %s (sisa %d dari %d)"
              % (args.program, args.report_id, result["remaining"],
                 TRIAL_ALLOWANCE))
        if result.get("warning"):
            print(result["warning"])
        return 0
    if action == "outcome":
        try:
            result = record_outcome(
                args.report_id, args.outcome, state_path=path,
                original_triaged=getattr(args, "original_triaged",
                                         False))
        except KeyError as exc:
            print("hackerone: %s" % exc)
            return 1
        print("Outcome %s -> %s: %s (sisa %d dari %d)"
              % (result["report_id"], result["outcome"],
                 result["effect"], result["remaining"], TRIAL_ALLOWANCE))
        return 0
    if action == "allowance":
        info = allowance(state_path=path)
        print("Trial reports hoshilily: sisa %d dari %d (terpakai %d)"
              % (info["remaining"], info["allowance_max"], info["spent"]))
        if info["paused"]:
            print("PAUSE AKTIF sampai %s — jangan submit."
                  % info["pause_until"])
        for report in info["open_reports"]:
            print("  open: %s / %s (spend %s)"
                  % (report.get("program"), report.get("report_id"),
                     report.get("spent_at")))
        if info.get("note"):
            print("Catatan: %s" % info["note"])
        return 0
    print("hackerone: sub-perintah tidak dikenal "
          "(scope/spend/outcome/allowance).")
    return 2


if __name__ == "__main__":
    # Demo tracker di file sementara (bukan state nyata).
    import tempfile
    _tmp = os.path.join(tempfile.gettempdir(),
                        "h1-trials-demo.json")
    if os.path.exists(_tmp):
        os.remove(_tmp)
    print("allowance awal:", allowance(_tmp))
    print("spend:", record_spend("automattic", "demo-1",
                                  state_path=_tmp))
    print("outcome Triaged:",
          record_outcome("demo-1", "Triaged", state_path=_tmp))
    print("allowance akhir:", allowance(_tmp))
    os.remove(_tmp)
