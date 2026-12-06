"""Profiler plugin: menebak tipe plugin dari metadata + ringkasan statis.

Fungsi murni (tanpa I/O jaringan, tanpa baca file): semua pengetahuan
tipe plugin ada di data/plugin_profiles.json dan dimuat oleh pemanggil
atau oleh matrix.load_profiles(). Profiler menerima profil yang sudah
dimuat supaya mudah dites dan dipakai ulang.

Pencocokan: kata kunci (whole-word, case-insensitive) di slug (+3),
nama (+2), deskripsi (+1), dan entry point statis (+1 per kecocokan,
maks +3). Skor tertinggi menang; bila skor terlalu rendah, tipe
dikembalikan sebagai "other" dengan confidence rendah.
"""

import re

# Bobot pencocokan per sumber teks.
_W_SLUG = 3
_W_NAME = 2
_W_DESC = 1
_W_ENTRY = 1
_MAX_ENTRY_BONUS = 3

# Skor minimum agar sebuah tipe dianggap cocok jelas.
_MIN_SCORE = 3


def _normalize(text):
    """Lowercase + ubah pemisah (-, _, /) jadi spasi, rapatkan spasi ganda."""
    if not text:
        return ""
    text = str(text).lower()
    text = re.sub(r"[-_/]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _contains_word(text, keyword):
    """Cek keyword sebagai kata/frasa utuh (bukan substring di tengah kata).

    Contoh: keyword "form" cocok di "contact form" tapi tidak di "platform".
    """
    if not text or not keyword:
        return False
    pattern = r"\b" + re.escape(_normalize(keyword)) + r"\b"
    return re.search(pattern, text) is not None


def _entry_point_text(static_summary):
    """Ambil semua teks entry point dari static_summary jadi satu string.

    static_summary berasal dari static.analyze(): {"entry_points": [...]},
    tapi format tiap item belum tentu sama (string, atau dict dengan kunci
    action/route/name/hook). Fungsi ini toleran terhadap keduanya.
    """
    if not isinstance(static_summary, dict):
        return ""
    points = static_summary.get("entry_points") or []
    texts = []
    for item in points:
        if isinstance(item, str):
            texts.append(item)
        elif isinstance(item, dict):
            for key in ("action", "route", "name", "hook", "handler", "type"):
                if item.get(key):
                    texts.append(str(item[key]))
            # Sertakan juga nilai string lain bila kunci di atas tidak ada.
            if not any(item.get(k) for k in
                       ("action", "route", "name", "hook", "handler", "type")):
                texts.extend(str(v) for v in item.values()
                             if isinstance(v, (str, int, float)))
    return _normalize(" ".join(texts))


def profile_plugin(meta, static_summary, profiles=None):
    """Tebak tipe plugin dari metadata fetch + ringkasan statis.

    Args:
        meta: dict dari fetch.py (slug, name, description/short_description).
        static_summary: dict dari static.analyze() (dipakai entry_points-nya).
        profiles: dict profil dari matrix.load_profiles(); bila None, profil
            dimuat dari data/plugin_profiles.json.

    Returns:
        {"type": str, "confidence": 0.0-1.0, "reasoning": [alasan singkat]}
        Bila tidak ada yang cocok jelas, type "other" dengan confidence rendah.
    """
    if profiles is None:
        from .matrix import load_profiles
        profiles = load_profiles()

    meta = meta or {}
    slug = _normalize(meta.get("slug") or "")
    name = _normalize(meta.get("name") or "")
    desc = _normalize(meta.get("description")
                      or meta.get("short_description") or "")
    entry_text = _entry_point_text(static_summary)

    scores = {}
    matched = {}  # tipe -> {"slug": [...], "name": [...], "desc": [...], "entry": [...]}
    for ptype, profile in profiles.items():
        if ptype == "other":
            continue
        score = 0
        hits = {"slug": [], "name": [], "desc": [], "entry": []}
        for kw in profile.get("keywords", []):
            if _contains_word(slug, kw):
                score += _W_SLUG
                hits["slug"].append(kw)
            if _contains_word(name, kw):
                score += _W_NAME
                hits["name"].append(kw)
            if _contains_word(desc, kw):
                score += _W_DESC
                hits["desc"].append(kw)
        entry_bonus = 0
        for ep in profile.get("typical_entry_points", []):
            if entry_text and _contains_word(entry_text, ep):
                entry_bonus += _W_ENTRY
                hits["entry"].append(ep)
        score += min(entry_bonus, _MAX_ENTRY_BONUS)
        scores[ptype] = score
        matched[ptype] = hits

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    best_type, best_score = ranked[0] if ranked else ("other", 0)
    second_score = ranked[1][1] if len(ranked) > 1 else 0

    if best_score < _MIN_SCORE:
        return {
            "type": "other",
            "confidence": 0.2 if best_score > 0 else 0.1,
            "reasoning": [
                "tidak ada tipe yang cocok jelas "
                "(skor tertinggi %d untuk tipe '%s')" % (best_score, best_type),
            ],
        }

    # Confidence dari skor absolut + selisih dengan pesaing terdekat.
    margin = best_score - second_score
    confidence = min(0.95, 0.45 + 0.06 * best_score + 0.04 * margin)
    confidence = round(confidence, 2)

    hits = matched[best_type]
    reasoning = []
    if hits["slug"]:
        reasoning.append("slug '%s' cocok kata kunci: %s"
                         % (meta.get("slug") or "", ", ".join(hits["slug"])))
    if hits["name"]:
        reasoning.append("nama cocok kata kunci: %s" % ", ".join(hits["name"]))
    if hits["desc"]:
        reasoning.append("deskripsi cocok kata kunci: %s"
                         % ", ".join(hits["desc"]))
    if hits["entry"]:
        reasoning.append("entry point statis cocok: %s"
                         % ", ".join(hits["entry"]))
    reasoning.append("skor %d (pesaing terdekat %d)" % (best_score, second_score))

    return {
        "type": best_type,
        "confidence": confidence,
        "reasoning": reasoning,
    }


if __name__ == "__main__":
    # Uji cepat tanpa argumen: contoh contact-form-7.
    from .matrix import load_profiles
    contoh = profile_plugin(
        {"slug": "contact-form-7",
         "name": "Contact Form 7",
         "description": "Just another contact form plugin. Simple but flexible."},
        {"entry_points": ["wp_ajax_nopriv_wpcf7_submit", "shortcode form"]},
        load_profiles(),
    )
    print(contoh)
