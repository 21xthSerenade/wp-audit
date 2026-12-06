"""Akses ke 35 custom skill yang dikodekan sebagai data (data/skills/).

Tiap skill di ~/workspace/custom-skills/<skill-id>/SKILL.md diringkas
menjadi satu file JSON di data/skills/<skill-id>.json berisi yang
actionable saja: tujuan, kelas bug, checklist taktik, pola grep,
petunjuk probe dinamis, dan aturan keras. SKILL.md asli tetap sumber
lengkapnya — file JSON di sini hanya ringkasan yang bisa dibaca mesin.

Path data relatif terhadap paket (bukan cwd), mengikuti pola matrix.py,
supaya bisa diimpor dari mana saja. Impor modul ini tanpa efek samping.
"""

import json
import os

# Cache modul supaya file JSON tidak dibaca ulang tiap panggilan.
_INDEX_CACHE = None
_SKILL_CACHE = {}


def _skills_dir():
    """Direktori data/skills relatif terhadap paket, bukan cwd."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "..", "data", "skills")


def _data_path(filename):
    """Path file data relatif terhadap paket, bukan cwd."""
    return os.path.join(_skills_dir(), filename)


def load_index():
    """Baca data/skills/skills_index.json -> dict {"count": n, "skills": [...]}."""
    global _INDEX_CACHE
    if _INDEX_CACHE is None:
        with open(_data_path("skills_index.json"), encoding="utf-8") as f:
            _INDEX_CACHE = json.load(f)
    return _INDEX_CACHE


def list_skills():
    """Kembalikan daftar ringkas semua skill dari index.

    Tiap entri: {"id", "name", "category", "file", "summary"}.
    Urutan mengikuti skills_index.json (alfabetis per id).
    """
    return list(load_index().get("skills", []))


def get_skill(skill_id):
    """Baca satu skill lengkap dari data/skills/<skill_id>.json -> dict.

    Dict berisi: id, name, category, purpose, bug_classes, checklists,
    grep_patterns, probe_hints, key_rules, source_file.
    Mengembalikan None bila skill_id tidak dikenal (bukan exception,
    supaya pemanggil bisa lanjut dengan skill lain).
    """
    if skill_id in _SKILL_CACHE:
        return _SKILL_CACHE[skill_id]
    path = _data_path(skill_id + ".json")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    _SKILL_CACHE[skill_id] = data
    return data


def _norm(text):
    """Normalisasi kelas bug / vector id untuk pencocokan (huruf kecil, strip)."""
    return str(text).strip().lower()


def skills_for_bug_class(bug_class):
    """Kembalikan skill yang relevan untuk satu kelas bug.

    Cocok bila bug_class sama dengan (atau terkandung dalam) salah satu
    bug_classes skill, atau muncul di probe_hints-nya. Pencocokan
    case-insensitive. Contoh: "stored-xss" -> bug-bounty-hunt-xss,
    bug-bounty-hunt-web, patchstack-bug-bounty, attack-vector-thinking.
    """
    want = _norm(bug_class)
    if not want:
        return []
    out = []
    for entry in list_skills():
        skill = get_skill(entry["id"])
        if skill is None:
            continue
        classes = [_norm(c) for c in skill.get("bug_classes", [])]
        # Cocok persis, atau salah satu mengandung yang lain
        # ("sqli" cocok dengan "blind-sqli", "xss" cocok "stored-xss").
        if any(want == c or want in c or c in want for c in classes):
            out.append(skill)
            continue
        hints = " ".join(skill.get("probe_hints", [])).lower()
        if want in hints:
            out.append(skill)
    return out


def skills_for_vector(vector_id):
    """Kembalikan skill yang relevan untuk satu vector attack_matrix.json.

    Vector dicari di data/attack_matrix.json; skill cocok bila salah satu
    bug_classes vector ada di bug_classes skill, atau vector id-nya
    disebut di probe_hints skill. Bila attack_matrix.json belum ada
    (atau vector_id tidak dikenal), kembalikan [] — pemanggil tetap bisa
    memakai skills_for_bug_class() sebagai fallback.
    """
    matrix_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "data",
        "attack_matrix.json")
    if not os.path.isfile(matrix_path):
        return []
    with open(matrix_path, encoding="utf-8") as f:
        matrix = json.load(f)
    vector = None
    for v in matrix.get("vectors", []):
        if _norm(v.get("id")) == _norm(vector_id):
            vector = v
            break
    if vector is None:
        return []
    classes = {_norm(c) for c in vector.get("bug_classes", [])}
    vid = _norm(vector_id)
    out = []
    for entry in list_skills():
        skill = get_skill(entry["id"])
        if skill is None:
            continue
        skill_classes = {_norm(c) for c in skill.get("bug_classes", [])}
        if classes & skill_classes:
            out.append(skill)
            continue
        hints = " ".join(skill.get("probe_hints", [])).lower()
        if vid and vid in hints:
            out.append(skill)
    return out


if __name__ == "__main__":
    # Cek cepat manual: python3 -m wpaudit.skills
    print("total skill: %d" % len(list_skills()))
    for s in skills_for_bug_class("stored-xss"):
        print("stored-xss ->", s["id"])
    print("vector so-admin-render ->",
          [s["id"] for s in skills_for_vector("so-admin-render")])
