"""CVSS builder wp-audit — susun vektor CVSS 3.1 dan nilai strict gate.

Dua mode:
  - Interaktif (interactive_builder): menu bernomor per metrik, cocok
    untuk Arief yang menilai temuan sambil membaca kode — tidak perlu
    menghafal singkatan vektor.
  - Non-interaktif (build_from_vector): diberi vektor lengkap, hitung
    skor lewat wpaudit.cvss.score, lalu cek strict gate Patchstack
    (skor >= 6.5 DAN Attack Complexity = Low, atau flag zero-day).

Python 3.8+ stdlib saja. Komentar Bahasa Indonesia supaya Arief bisa
belajar dari kode.
"""

from .cvss import parse_vector, score, severity

# Ambang strict gate (lihat data/strict_gate.json: min_cvss 6.5, min_ac L).
GATE_MIN_SCORE = 6.5
GATE_MIN_AC = "L"

# Menu tiap metrik: (kode, label Indonesia, [(nilai, label), ...]).
# Urutan menu mengikuti urutan vektor CVSS 3.1.
_METRICS = [
    ("AV", "Attack Vector — dari mana penyerang menyerang?",
     [("N", "Network — lewat jaringan/internet"),
      ("A", "Adjacent — jaringan lokal yang sama"),
      ("L", "Local — akses lokal ke mesin"),
      ("P", "Physical — akses fisik ke perangkat")]),
    ("AC", "Attack Complexity — seberapa sulit serangannya?",
     [("L", "Low — bisa diulang kapan saja, tanpa syarat khusus"),
      ("H", "High — butuh kondisi khusus / persiapan di luar kendali "
            "penyerang")]),
    ("PR", "Privileges Required — hak akses apa yang dibutuhkan?",
     [("N", "None — tanpa login"),
      ("L", "Low — butuh akun biasa (Subscriber/Customer)"),
      ("H", "High — butuh akun berhak tinggi (Admin/Editor)")]),
    ("UI", "User Interaction — butuh korban mengklik sesuatu?",
     [("N", "None — tidak butuh interaksi korban"),
      ("R", "Required — korban harus mengklik / membuka sesuatu")]),
    ("S", "Scope — apakah dampaknya keluar dari komponen yang diserang?",
     [("U", "Unchanged — dampak tetap di komponen yang sama"),
      ("C", "Changed — dampak merembet ke komponen lain (mis. sandbox "
            "escape, ambil alih situs lewat plugin)")]),
    ("C", "Confidentiality — seberapa besar data yang bocor?",
     [("N", "None — tidak ada data yang bocor"),
      ("L", "Low — sebagian data bocor"),
      ("H", "High — semua data / data kritis bocor")]),
    ("I", "Integrity — seberapa besar data bisa diubah?",
     [("N", "None — tidak ada yang bisa diubah"),
      ("L", "Low — sebagian data bisa diubah"),
      ("H", "High — semua data / data kritis bisa diubah")]),
    ("A", "Availability — seberapa besar layanan bisa dilumpuhkan?",
     [("N", "None — layanan tetap jalan"),
      ("L", "Low — layanan terganggu sebagian"),
      ("H", "High — layanan lumpuh total")]),
]

_METRIC_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def build_vector(metrics):
    """Susun vektor CVSS 3.1 dari dict metrik -> "CVSS:3.1/AV:N/...".

    Melempar ValueError bila ada metrik yang hilang atau nilainya tidak
    dikenal (validasi lewat cvss.parse_vector).
    """
    normalized = {k: str(v).strip().upper() for k, v in metrics.items()}
    text = "/".join("%s:%s" % (k, normalized[k]) for k in _METRIC_ORDER
                    if k in normalized)
    # parse_vector memvalidasi kelengkapan + nilai tiap metrik.
    parsed = parse_vector(text)
    return "CVSS:3.1/" + "/".join(
        "%s:%s" % (k, parsed[k]) for k in _METRIC_ORDER)


def check_gate(vector, zero_day=False):
    """Cek strict gate untuk satu vektor.

    Mengembalikan dict {score, severity, gate_pass, gate_reason}:
      - PASS bila skor >= 6.5 DAN AC = L, ATAU flag zero_day True.
      - Selain itu FAIL, dengan alasan yang menjelaskan syarat mana
        yang tidak terpenuhi.
    """
    metrics = parse_vector(vector)
    value = score(vector)
    sev = severity(value)
    if zero_day:
        return {"score": value, "severity": sev, "gate_pass": True,
                "gate_reason": "zero-day: lolos gate walau skor %.1f "
                               "(AC=%s)" % (value, metrics["AC"])}
    if value >= GATE_MIN_SCORE and metrics["AC"] == GATE_MIN_AC:
        return {"score": value, "severity": sev, "gate_pass": True,
                "gate_reason": "skor %.1f >= %.1f dan AC=L"
                               % (value, GATE_MIN_SCORE)}
    reasons = []
    if value < GATE_MIN_SCORE:
        reasons.append("skor %.1f < %.1f" % (value, GATE_MIN_SCORE))
    if metrics["AC"] != GATE_MIN_AC:
        reasons.append("AC=%s (gate minta AC=L)" % metrics["AC"])
    return {"score": value, "severity": sev, "gate_pass": False,
            "gate_reason": "gagal gate: " + "; ".join(reasons)}


def build_from_vector(vector, zero_day=False):
    """Mode non-interaktif: nilai satu vektor lengkap.

    Mengembalikan dict {vector, score, severity, gate_pass,
    gate_reason} dan MENCETAK ringkasannya ke stdout. Melempar
    ValueError bila vektor tidak valid.
    """
    normalized = build_vector(parse_vector(vector))
    gate = check_gate(normalized, zero_day=zero_day)
    result = {"vector": normalized, "zero_day": bool(zero_day),
              "score": gate["score"], "severity": gate["severity"],
              "gate_pass": gate["gate_pass"],
              "gate_reason": gate["gate_reason"]}
    print("Vektor  : %s" % normalized)
    print("Skor    : %.1f (%s)" % (gate["score"], gate["severity"]))
    print("Gate    : %s — %s"
          % ("PASS" if gate["gate_pass"] else "FAIL", gate["gate_reason"]))
    return result


def _ask_metric(code, question, options):
    """Tampilkan satu menu bernomor, kembalikan kode nilai yang dipilih.

    Mengembalikan None bila pengguna menekan Enter kosong (pakai nilai
    default = opsi pertama) — supaya builder tetap jalan cepat.
    Melempar EOFError/KeyboardInterrupt ke pemanggil (ditangani di
    interactive_builder).
    """
    print("\n%s" % question)
    for idx, (value, label) in enumerate(options, start=1):
        print("  %d) [%s] %s" % (idx, value, label))
    while True:
        raw = input("Pilih %s [1-%d, Enter = %s]: "
                    % (code, len(options), options[0][0])).strip()
        if raw == "":
            return options[0][0]
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1][0]
        print("  Pilihan tidak dikenal — ketik angka 1-%d atau Enter."
              % len(options))


def interactive_builder():
    """Mode interaktif: tanya tiap metrik lewat menu bernomor, lalu nilai.

    Menangani EOF (Ctrl-D) dan KeyboardInterrupt (Ctrl-C) dengan pesan
    bersih dan mengembalikan None — bukan traceback. Bila selesai,
    mengembalikan dict yang sama seperti build_from_vector().
    """
    print("== CVSS builder — jawab 8 pertanyaan berikut ==")
    print("(Ctrl-C / Ctrl-D kapan saja untuk batal; Enter = pilihan "
          "pertama)")
    metrics = {}
    try:
        for code, question, options in _METRICS:
            metrics[code] = _ask_metric(code, question, options)
    except (EOFError, KeyboardInterrupt):
        print("\nCVSS builder dibatalkan — tidak ada vektor yang dibuat.")
        return None
    vector = build_vector(metrics)
    zero_day = False
    try:
        raw = input("\nApakah ini temuan zero-day? [y/N]: ").strip().lower()
        zero_day = raw in ("y", "ya", "yes")
    except (EOFError, KeyboardInterrupt):
        print("\n(Jawaban zero-day dibatalkan — dianggap bukan zero-day.)")
    print()
    return build_from_vector(vector, zero_day=zero_day)


def cmd_cvss(args):
    """Titik masuk CLI: wp-audit cvss [--vector V] [--zero-day].

    Tanpa --vector, masuk mode interaktif. Mengembalikan kode keluar
    (0 = selesai, 1 = vektor tidak valid).
    """
    vector = getattr(args, "vector", None)
    zero_day = bool(getattr(args, "zero_day", False))
    if vector:
        try:
            build_from_vector(vector, zero_day=zero_day)
        except ValueError as exc:
            print("Vektor tidak valid: %s" % exc)
            return 1
        return 0
    result = interactive_builder()
    return 0 if result is not None else 1


def register_parser(subparsers):
    """Daftarkan subcommand `cvss` ke parser argparse milik koordinator.

    Snippet wiring (di cli.py, di dalam build_parser atau main):
        sub = parser.add_subparsers(dest="command")
        from .cvss_builder import register_parser as _reg_cvss
        _reg_cvss(sub)
        ...
        if opts.command == "cvss":
            return cvss_builder_mod.cmd_cvss(opts)
    """
    parser = subparsers.add_parser(
        "cvss", help="susun & nilai vektor CVSS 3.1 + cek strict gate")
    parser.add_argument("--vector", metavar="VECTOR", default=None,
                        help="vektor lengkap, mis. "
                             "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H "
                             "(tanpa ini: mode interaktif)")
    parser.add_argument("--zero-day", action="store_true",
                        help="temuan zero-day: lolos gate walau skor "
                             "di bawah ambang")
    parser.set_defaults(func=cmd_cvss)
    return parser


if __name__ == "__main__":
    # Pemakaian manual:
    #   python -m wpaudit.cvss_builder --vector AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    #   python -m wpaudit.cvss_builder            (mode interaktif)
    import argparse as _argparse
    _p = _argparse.ArgumentParser(description=__doc__)
    _p.add_argument("--vector", default=None)
    _p.add_argument("--zero-day", action="store_true")
    _a = _p.parse_args()
    raise SystemExit(cmd_cvss(_a))
