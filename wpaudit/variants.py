"""Variant hunter wp-audit — cari varian temuan statis di codebase yang sama.

Ide (attack-vector-thinking): satu temuan statis hampir tidak pernah
berdiri sendiri. Bila satu handler AJAX lupa capability check, handler
lain dengan pola yang sama kemungkinan besar juga lupa. Modul ini
memakai kembali hasil static.analyze() (entry point + gate + sink) dan
untuk tiap temuan asal mencari SEMUA handler/endpoint/sink lain yang
berpola sama — lalu mengembalikan temuan varian berstatus "candidate"
dengan hypothesis/guard/missing_condition terisi, siap dibuktikan di lab.

Python 3.8+ stdlib saja. Komentar Bahasa Indonesia supaya Arief bisa
belajar dari kode.
"""

import json
import os

from . import static as static_mod

# Kind temuan statis yang bisa dicari variannya, dan apa yang dicari
# untuk tiap kind. "gate" = gate yang hilang pada temuan asal.
_VARIANT_RULES = {
    # Handler AJAX/admin-post tanpa capability check -> handler lain
    # (jenis apa pun) yang juga tanpa capability check.
    "missing-cap-check": {
        "entry_types": ("ajax-auth", "ajax-nopriv", "admin-post",
                        "admin-post-nopriv", "admin-action"),
        "gate_missing": "has_cap_check",
        "label": "handler lain tanpa capability check",
    },
    # Handler tanpa nonce -> handler lain yang juga tanpa nonce.
    "missing-nonce": {
        "entry_types": ("ajax-auth", "ajax-nopriv", "admin-post",
                        "admin-post-nopriv", "admin-action"),
        "gate_missing": "has_nonce",
        "label": "handler lain tanpa nonce check",
    },
    # REST route publik -> route REST lain yang juga publik.
    "rest-no-perm": {
        "entry_types": ("rest",),
        "gate_missing": "has_permission_callback",
        "label": "route REST lain yang juga publik",
    },
}

# Kind sink yang bisa dicari variannya: sink lain dengan kind yang sama
# di file berbeda (atau baris berbeda) adalah kandidat varian.
_SINK_KINDS = {
    "sink-echo", "sink-sql", "sink-unserialize", "sink-include",
    "sink-eval", "sink-upload", "sink-file-put", "sink-ssrf",
    "sink-file-get", "sink-redirect", "sink-update-option",
    "sink-update-user-meta", "sink-create-function", "sink-assert",
}


def _same_entry(a_file, a_line, b_file, b_line):
    """True bila dua lokasi menunjuk entry point yang sama (temuan asal)."""
    return a_file == b_file and a_line == b_line


def _variant_dict(variant_id, origin, title, file, line, snippet,
                  role, kind):
    """Bangun satu temuan varian mengikuti skema temuan ARCHITECTURE.md."""
    return {
        "id": variant_id,
        "kind": kind,
        "title": title,
        "file": file,
        "line": line,
        "snippet": snippet or "",
        "role": role,
        "nonce": origin.get("nonce", "n/a"),
        "variant_of": origin.get("id", "?"),
        "status": "candidate",
        "hypothesis": (
            "Varian dari %s (%s): pola yang sama — %s — ditemukan di "
            "lokasi lain. Bila temuan asal terbukti, varian ini "
            "kemungkinan besar punya akar masalah yang sama."
            % (origin.get("id", "?"), origin.get("title", "?"),
               origin.get("kind", "?"))),
        "guard": "belum dicek dinamis",
        "missing_condition": (
            "perlu bukti curl dari role %s bahwa lokasi ini benar-benar "
            "bisa dipicu dan menimbulkan dampak (bukan sekadar pola "
            "kode yang sama)." % role),
    }


def find_variants(static_findings, root_dir):
    """Cari varian untuk tiap temuan statis di dalam codebase root_dir.

    - static_findings: list temuan dari static.analyze() (skema
      ARCHITECTURE.md, minimal berisi id/kind/file/line/role).
    - root_dir: direktori plugin/tema yang sudah di-extract.
    Mengembalikan list temuan varian (id V1, V2, ...), masing-masing
    dengan field variant_of = id temuan asal dan status "candidate".
    Bila tidak ada varian, kembalikan [] — itu hasil yang valid, bukan
    error (bukan berarti temuan asal aman, hanya berarti polanya unik).
    """
    # Satu kali sapu codebase (entry point + gate + sink) dipakai untuk
    # semua temuan asal — jauh lebih cepat daripada analyze per temuan.
    analysis = static_mod.analyze(root_dir)
    entry_points = analysis.get("entry_points", [])
    sinks = analysis.get("sinks", [])

    variants = []
    seen = set()  # (kind, file, line) supaya varian tidak duplikat
    counter = 0

    def _add(variant):
        nonlocal counter
        key = (variant["kind"], variant["file"], variant["line"])
        if key in seen:
            return
        seen.add(key)
        counter += 1
        variant["id"] = "V%d" % counter
        variants.append(variant)

    for origin in static_findings or []:
        kind = origin.get("kind", "")
        rule = _VARIANT_RULES.get(kind)
        if rule is not None:
            gate_missing = rule["gate_missing"]
            for entry in entry_points:
                if entry.get("type") not in rule["entry_types"]:
                    continue
                if _same_entry(origin.get("file"), origin.get("line"),
                               entry.get("file"), entry.get("line")):
                    continue  # ini temuan asalnya sendiri, bukan varian
                gates = entry.get("gates", {})
                if kind == "rest-no-perm":
                    # Route publik = tanpa permission_callback, atau
                    # permission_callback = __return_true.
                    is_public = (not gates.get("has_permission_callback")
                                 or gates.get("permission_callback_true"))
                    if not is_public:
                        continue
                elif gates.get(gate_missing):
                    continue  # gate-nya ada -> bukan varian pola ini
                _add(_variant_dict(
                    "", origin,
                    "Varian %s: %s %s (%s)" % (
                        origin.get("id", "?"), entry.get("type"),
                        entry.get("name"), rule["label"]),
                    entry.get("file"), entry.get("line"),
                    entry.get("snippet", ""), entry.get("role", "subscriber"),
                    kind))
            continue

        if kind in _SINK_KINDS:
            # Sink lain dengan kind yang sama, di file/baris berbeda.
            # Sink di kode vendored (mis. Composer ClassLoader) bukan
            # permukaan plugin sendiri — jangan jadi varian, sama
            # seperti static.py yang tidak menaikkannya jadi temuan.
            for sink in sinks:
                if sink.get("kind") != kind:
                    continue
                if static_mod._is_vendored(sink.get("file", "")):
                    continue
                if _same_entry(origin.get("file"), origin.get("line"),
                               sink.get("file"), sink.get("line")):
                    continue
                _add(_variant_dict(
                    "", origin,
                    "Varian %s: sink %s lain di %s:%d" % (
                        origin.get("id", "?"), kind,
                        sink.get("file"), sink.get("line")),
                    sink.get("file"), sink.get("line"),
                    sink.get("snippet", ""),
                    origin.get("role", "unauthenticated"), kind))
            continue
        # Kind lain (mis. hipotesis H*) tidak punya aturan varian —
        # dilewati dengan diam, bukan error.

    return variants


def run_variants(audit_dir, static_json_path, root_dir):
    """Orkestrasi variant hunter: baca static.json -> cari varian.

    Menulis variants.json ke audit_dir dan mengembalikan dict:
        {variants: [...], count: n, static_json: ..., root_dir: ...}
    - static_json_path: path ke static.json (atau file JSON lain yang
      berisi kunci "findings").
    - root_dir: direktori plugin/tema yang sudah di-extract (bila None,
      dipakai root_dir yang tercatat di static.json, relatif terhadap
      audit_dir).
    """
    audit_dir = os.path.abspath(audit_dir)
    os.makedirs(audit_dir, exist_ok=True)
    with open(static_json_path, "r", encoding="utf-8") as fh:
        static_data = json.load(fh)
    findings = static_data.get("findings", [])
    if root_dir is None:
        recorded = static_data.get("root_dir")
        if recorded:
            root_dir = os.path.join(audit_dir, recorded) \
                if not os.path.isabs(recorded) else recorded
        else:
            root_dir = audit_dir
    variants = find_variants(findings, root_dir)
    result = {
        "variants": variants,
        "count": len(variants),
        "static_json": static_json_path,
        "root_dir": root_dir,
        "summary": "%d varian kandidat dari %d temuan statis"
                   % (len(variants), len(findings)),
    }
    out_path = os.path.join(audit_dir, "variants.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False)
    result["variants_json"] = out_path
    return result


if __name__ == "__main__":
    # Pemakaian manual:
    #   python -m wpaudit.variants <static.json> <root_dir_plugin>
    import sys
    if len(sys.argv) < 3:
        print("pakai: python -m wpaudit.variants <static.json> "
              "<root_dir_plugin> [audit_dir]")
        raise SystemExit(2)
    audit_dir = sys.argv[3] if len(sys.argv) > 3 else os.path.dirname(
        os.path.abspath(sys.argv[1]))
    res = run_variants(audit_dir, sys.argv[1], sys.argv[2])
    print(res["summary"])
    for var in res["variants"]:
        print("  %s [varian dari %s] %s:%d — %s" % (
            var["id"], var["variant_of"], var["file"], var["line"],
            var["title"]))
    print("Ditulis ke %s" % res["variants_json"])
