"""Matriks attack vector + pencatat hipotesis (attack-vector-thinking).

Memuat data/attack_matrix.json dan data/plugin_profiles.json dengan path
relatif terhadap paket (bukan cwd), supaya bisa dipanggil dari mana saja.

Skema hipotesis (lihat ARCHITECTURE.md + skill attack-vector-thinking):
root problem -> guard -> why-failed -> missing condition -> variant.
Hipotesis disimpan di <audit_dir>/hypotheses.json sebagai list JSON;
mark_dead menandai hipotesis yang sudah terbukti buntu supaya tidak
dites ulang membabi buta.
"""

import json
import os

# Cache modul supaya file JSON tidak dibaca ulang tiap panggilan.
_MATRIX_CACHE = None
_PROFILES_CACHE = None


def _data_path(filename):
    """Path file data relatif terhadap paket, bukan cwd."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", filename)


def load_matrix():
    """Baca data/attack_matrix.json -> dict {"vectors": [...]}."""
    global _MATRIX_CACHE
    if _MATRIX_CACHE is None:
        with open(_data_path("attack_matrix.json"), encoding="utf-8") as f:
            _MATRIX_CACHE = json.load(f)
    return _MATRIX_CACHE


def load_profiles():
    """Baca data/plugin_profiles.json -> dict {"profiles": {...}}."""
    global _PROFILES_CACHE
    if _PROFILES_CACHE is None:
        with open(_data_path("plugin_profiles.json"), encoding="utf-8") as f:
            _PROFILES_CACHE = json.load(f)
    return _PROFILES_CACHE["profiles"]


def _vector_ids():
    """Set semua id vector yang ada di matriks (untuk validasi)."""
    return {v["id"] for v in load_matrix().get("vectors", [])}


def priority_vectors(plugin_type):
    """Kembalikan id vector terurut untuk sebuah tipe plugin.

    Urutan diambil dari plugin_profiles.json; hanya id yang benar-benar
    ada di attack_matrix.json yang dikembalikan. Bila tipe tidak dikenal
    atau profilnya kosong, kembalikan vector prioritas tertinggi dari
    matriks (prioritas 5 dulu, lalu 4, ...).
    """
    profiles = load_profiles()
    known = _vector_ids()
    profile = profiles.get(plugin_type) or profiles.get("other") or {}
    ids = [v for v in profile.get("priority_vectors", []) if v in known]
    if ids:
        return ids
    # Fallback: vector dengan priority tertinggi di seluruh matriks.
    vectors = sorted(load_matrix().get("vectors", []),
                     key=lambda v: (-v.get("priority", 1), v["id"]))
    return [v["id"] for v in vectors[:8]]


def _load_hypotheses(audit_dir):
    """Baca hypotheses.json; toleran terhadap file belum ada / format dict."""
    path = os.path.join(audit_dir, "hypotheses.json")
    if not os.path.exists(path):
        return [], path
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        return data.get("hypotheses", []), path
    if isinstance(data, list):
        return data, path
    return [], path


def _save_hypotheses(path, hypotheses):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(hypotheses, f, indent=2, ensure_ascii=False)
        f.write("\n")


def _next_hyp_id(hypotheses):
    """Id berikutnya: H1, H2, ... berdasarkan suffix numerik terbesar."""
    biggest = 0
    for h in hypotheses:
        hid = str(h.get("id", ""))
        if hid.startswith("H") and hid[1:].isdigit():
            biggest = max(biggest, int(hid[1:]))
    return "H%d" % (biggest + 1)


def new_hypothesis(audit_dir, hypothesis_dict):
    """Buat hipotesis baru dan simpan/append ke <audit_dir>/hypotheses.json.

    hypothesis_dict memakai skema attack-vector-thinking:
        root_problem: akar masalah (entrypoint, trust boundary, objek, sink)
        guard: apa yang (diduga) menghalangi
        why_failed: kenapa pendekatan pertama gagal (diisi setelah probe)
        missing_condition: kondisi apa yang membuatnya bisa dieksploitasi
        variant: varian / rantai berikutnya yang akan dicoba
    Field opsional: title, entrypoint, role, status (default "candidate").

    Returns: dict hipotesis yang disimpan (termasuk id "H<n>" yang baru).
    """
    hypotheses, path = _load_hypotheses(audit_dir)
    record = {
        "id": _next_hyp_id(hypotheses),
        "title": hypothesis_dict.get("title", ""),
        "entrypoint": hypothesis_dict.get("entrypoint", ""),
        "role": hypothesis_dict.get("role", ""),
        # Skema inti attack-vector-thinking:
        "root_problem": hypothesis_dict.get("root_problem", ""),
        "guard": hypothesis_dict.get("guard", ""),
        "why_failed": hypothesis_dict.get("why_failed", ""),
        "missing_condition": hypothesis_dict.get("missing_condition", ""),
        "variant": hypothesis_dict.get("variant", ""),
        "status": hypothesis_dict.get("status", "candidate"),
    }
    hypotheses.append(record)
    os.makedirs(audit_dir, exist_ok=True)
    _save_hypotheses(path, hypotheses)
    return record


def mark_dead(audit_dir, hyp_id, guard, missing_condition):
    """Tandai hipotesis sebagai dead beserta guard + missing condition.

    Tujuannya: hipotesis yang sudah terbukti buntu tidak dites ulang
    membabi buta di audit berikutnya; guard dan missing condition yang
    tercatat menjelaskan kenapa ia buntu.

    Returns: dict hipotesis yang sudah diperbarui.
    Raises: ValueError bila hyp_id tidak ditemukan di hypotheses.json.
    """
    hypotheses, path = _load_hypotheses(audit_dir)
    for h in hypotheses:
        if h.get("id") == hyp_id:
            h["status"] = "dead"
            h["guard"] = guard
            h["missing_condition"] = missing_condition
            _save_hypotheses(path, hypotheses)
            return h
    raise ValueError("hipotesis %s tidak ditemukan di %s" % (hyp_id, path))


if __name__ == "__main__":
    # Uji cepat: tampilkan 5 vector pertama untuk tipe form.
    print(priority_vectors("form")[:5])
    print(priority_vectors("seo")[:5])
