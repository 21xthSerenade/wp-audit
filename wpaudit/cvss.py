"""Kalkulator CVSS 3.1 base score — implementasi sesuai spesifikasi FIRST.

Rumus resmi (FIRST CVSS v3.1 Specification, https://www.first.org/cvss/v3.1/specification-document):

    ISS = 1 - [(1 - C) * (1 - I) * (1 - A)]

    Scope Unchanged:  Impact = 6.42 * ISS
    Scope Changed:    Impact = 7.52 * (ISS - 0.029) - 3.25 * (ISS * 0.9731 - 0.02) ** 13

    Exploitability = 8.22 * AV * AC * PR * UI

    Scope Unchanged:  skor = Roundup(min(Impact + Exploitability, 10))
    Scope Changed:    skor = Roundup(min(1.08 * (Impact + Exploitability), 10))
    Bila Impact <= 0, skor = 0.0.

CATATAN KOREKSI: draf tugas awal menulis Impact Scope Unchanged sebagai
``7.52 * (ISS - 0.029) - 3.25 * (ISS - 0.029) ** 15`` — rumus itu SALAH untuk
CVSS 3.1: untuk vektor referensi AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H rumus
itu menghasilkan 10.0, padahal skor resminya 9.8. Modul ini memakai rumus
resmi FIRST di atas, dan self-test di bawah membuktikan kelima vektor
referensi cocok.

Roundup = bilangan 1 desimal terkecil yang >= nilai masukan (mis. 4.02 -> 4.1,
4.00 -> 4.0). Semua hitungan memakai Decimal supaya tidak ada galat float
(bilangan biner tidak bisa mewakili 0.1 dkk. secara tepat, dan galat kecil di
dekat batas .x bisa menggeser hasil pembulatan).
"""

from decimal import Decimal, ROUND_CEILING

__all__ = ["score", "severity", "explain", "parse_vector", "roundup"]

# Bobot tiap metrik menurut spesifikasi FIRST (nilai Decimal eksak).
_AV = {"N": Decimal("0.85"), "A": Decimal("0.62"),
       "L": Decimal("0.55"), "P": Decimal("0.2")}
_AC = {"L": Decimal("0.77"), "H": Decimal("0.44")}
# PR bobotnya bergantung pada Scope.
_PR_UNCHANGED = {"N": Decimal("0.85"), "L": Decimal("0.62"),
                 "H": Decimal("0.27")}
_PR_CHANGED = {"N": Decimal("0.85"), "L": Decimal("0.68"),
               "H": Decimal("0.5")}
_UI = {"N": Decimal("0.85"), "R": Decimal("0.62")}
_CIA = {"N": Decimal("0"), "L": Decimal("0.22"), "H": Decimal("0.56")}

# Label berbahasa Indonesia untuk penjelasan (explain()).
_LABELS = {
    "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"},
    "PR": {"N": "None", "L": "Low", "H": "High"},
    "UI": {"N": "None", "R": "Required"},
    "S": {"U": "Unchanged", "C": "Changed"},
    "C": {"N": "None", "L": "Low", "H": "High"},
    "I": {"N": "None", "L": "Low", "H": "High"},
    "A": {"N": "None", "L": "Low", "H": "High"},
}

_METRIC_NAMES = {
    "AV": "Attack Vector", "AC": "Attack Complexity",
    "PR": "Privileges Required", "UI": "User Interaction",
    "S": "Scope", "C": "Confidentiality",
    "I": "Integrity", "A": "Availability",
}

_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_TABLES = {"AV": _AV, "AC": _AC, "UI": _UI, "C": _CIA, "I": _CIA, "A": _CIA}


def roundup(value):
    """Roundup spesifikasi CVSS: 1 desimal terkecil yang >= value.

    Menerima Decimal (atau sesuatu yang bisa diubah ke Decimal) dan
    mengembalikan Decimal. ROUND_CEILING pada 1 desimal persis sama
    dengan definisi spec karena hitungan kita eksak (Decimal).
    """
    dec = value if isinstance(value, Decimal) else Decimal(str(value))
    return dec.quantize(Decimal("0.1"), rounding=ROUND_CEILING)


def parse_vector(vector):
    """Urai vektor CVSS 3.1 menjadi dict metrik, mis. {"AV": "N", ...}.

    Menerima vektor dengan prefix ``CVSS:3.1/`` maupun tanpa prefix
    (juga menerima prefix ``CVSS:3.0/``). Melempar ValueError bila ada
    metrik yang hilang atau nilainya tidak dikenal.
    """
    if not isinstance(vector, str) or not vector.strip():
        raise ValueError("vektor CVSS kosong")
    text = vector.strip()
    # Buang prefix CVSS:x.y/ bila ada (case-insensitive).
    if text.upper().startswith("CVSS:"):
        parts = text.split("/", 1)
        if len(parts) == 2:
            text = parts[1]
        else:
            raise ValueError("vektor CVSS tidak valid: %r" % vector)
    metrics = {}
    for item in text.split("/"):
        if ":" not in item:
            raise ValueError("bagian vektor tidak valid: %r" % item)
        key, val = item.split(":", 1)
        key, val = key.strip().upper(), val.strip().upper()
        if key not in _REQUIRED:
            raise ValueError("metrik CVSS tidak dikenal: %r" % key)
        if key in metrics:
            raise ValueError("metrik CVSS duplikat: %r" % key)
        metrics[key] = val
    missing = [k for k in _REQUIRED if k not in metrics]
    if missing:
        raise ValueError("vektor CVSS kehilangan metrik: %s"
                         % ", ".join(missing))
    # Validasi nilai tiap metrik terhadap tabel bobot.
    for key in _REQUIRED:
        if key == "PR":
            allowed = set(_PR_UNCHANGED)  # N/L/H sama di kedua Scope
        elif key == "S":
            allowed = {"U", "C"}
        else:
            allowed = set(_TABLES[key])
        if metrics[key] not in allowed:
            raise ValueError("nilai %s=%r tidak valid (yang dikenal: %s)"
                             % (key, metrics[key], ", ".join(sorted(allowed))))
    return metrics


def _components(metrics):
    """Hitung ISS, Impact, dan Exploitability (semua Decimal).

    Mengembalikan (iss, impact, exploitability).
    """
    scope_changed = metrics["S"] == "C"
    c = _CIA[metrics["C"]]
    i = _CIA[metrics["I"]]
    a = _CIA[metrics["A"]]
    # ISS = 1 - [(1-C) * (1-I) * (1-A)]
    iss = Decimal("1") - ((Decimal("1") - c)
                          * (Decimal("1") - i)
                          * (Decimal("1") - a))
    if scope_changed:
        # Impact = 7.52*(ISS-0.029) - 3.25*(ISS*0.9731-0.02)^13
        impact = (Decimal("7.52") * (iss - Decimal("0.029"))
                  - Decimal("3.25")
                  * (iss * Decimal("0.9731") - Decimal("0.02")) ** 13)
        pr_table = _PR_CHANGED
    else:
        # Impact = 6.42 * ISS (rumus resmi FIRST untuk Scope Unchanged)
        impact = Decimal("6.42") * iss
        pr_table = _PR_UNCHANGED
    # Exploitability = 8.22 * AV * AC * PR * UI
    exploitability = (Decimal("8.22") * _AV[metrics["AV"]]
                      * _AC[metrics["AC"]] * pr_table[metrics["PR"]]
                      * _UI[metrics["UI"]])
    return iss, impact, exploitability


def score(vector):
    """Hitung CVSS 3.1 base score (float, 1 desimal) dari sebuah vektor.

    Contoh: score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") -> 9.8
    """
    metrics = parse_vector(vector)
    iss, impact, exploitability = _components(metrics)
    if impact <= 0:
        return 0.0
    if metrics["S"] == "C":
        raw = min(Decimal("1.08") * (impact + exploitability),
                  Decimal("10"))
    else:
        raw = min(impact + exploitability, Decimal("10"))
    return float(roundup(raw))


def severity(score_value):
    """Tingkat keparahan dari skor numerik (None/Low/Medium/High/Critical)."""
    s = float(score_value)
    if s == 0.0:
        return "None"
    if s <= 3.9:
        return "Low"
    if s <= 6.9:
        return "Medium"
    if s <= 8.9:
        return "High"
    return "Critical"


def explain(vector):
    """Jelaskan skor: pecah tiap metrik + komponen + skor akhir.

    Mengembalikan dict yang bisa langsung di-json-kan (untuk verdict.json
    atau laporan): vektor ternormalisasi, tiap metrik (nilai, label,
    bobot), ISS, Impact, Exploitability, skor, dan severity.
    """
    metrics = parse_vector(vector)
    iss, impact, exploitability = _components(metrics)
    value = score(vector)
    scope_changed = metrics["S"] == "C"
    pr_table = _PR_CHANGED if scope_changed else _PR_UNCHANGED
    breakdown = {}
    for key in _REQUIRED:
        if key == "PR":
            weight = float(pr_table[metrics[key]])
        elif key == "S":
            weight = None  # Scope tidak punya bobot numerik
        else:
            weight = float(_TABLES[key][metrics[key]])
        breakdown[key] = {
            "name": _METRIC_NAMES[key],
            "value": metrics[key],
            "label": _LABELS[key][metrics[key]],
            "weight": weight,
        }
    normalized = "CVSS:3.1/" + "/".join(
        "%s:%s" % (k, metrics[k]) for k in _REQUIRED)
    return {
        "vector": normalized,
        "metrics": breakdown,
        "iss": float(iss),
        "impact": float(impact),
        "exploitability": float(exploitability),
        "score": value,
        "severity": severity(value),
    }


if __name__ == "__main__":
    # Self-test: vektor yang skornya diketahui dari kalkulator resmi FIRST.
    # Semua harus PASS; bila ada yang FAIL, rumusnya salah — perbaiki dulu.
    _TESTS = [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 4.3),
        ("AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N", 3.1),
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ]
    _failed = 0
    for _vec, _expected in _TESTS:
        _got = score(_vec)
        _ok = _got == _expected
        if not _ok:
            _failed += 1
        print("%s  %-48s -> %.1f (diharapkan %.1f) [%s]"
              % ("PASS" if _ok else "FAIL", _vec, _got, _expected,
                 severity(_got)))
    # Satu penjelasan contoh, supaya output explain() terlihat.
    print()
    print("Contoh explain():")
    import json as _json
    print(_json.dumps(explain(_TESTS[0][0]), indent=2))
    if _failed:
        print("\n%d dari %d self-test GAGAL — perbaiki rumusnya."
              % (_failed, len(_TESTS)))
        raise SystemExit(1)
    print("\nSemua %d self-test CVSS lolos." % len(_TESTS))
