"""Plugin and theme profiler: guess a type from metadata + static summary.

Pure functions (no network I/O, no file reads): all knowledge about
types lives in data/plugin_profiles.json, data/plugin_niches.json,
data/theme_profiles.json and data/theme_niches.json, loaded by the
caller or by matrix.load_profiles() / load_niches() /
load_theme_profiles() / load_theme_niches(). The profiler takes data
that is already loaded so it is easy to test and reuse.

Two-level taxonomy: a broad archetype (functional shape -- drives the
factory builder and the probe relevance) plus a niche label
(keyword-driven, e.g. real-estate, restaurant, church). A niche is
reported only when its archetype is the winning archetype and its own
keyword score reaches the minimum -- so niche scoring can never change
the archetype classification.

Matching: keywords (whole-word, case-insensitive) in the slug (+3),
name (+2), description (+1), and static entry points (+1 per match,
max +3). The highest score wins; when the score is too low, the type
is returned as "other" (plugins) or "theme-other" (themes) with low
confidence.
"""

import re

# Match weights per text source.
_W_SLUG = 3
_W_NAME = 2
_W_DESC = 1
_W_ENTRY = 1
_MAX_ENTRY_BONUS = 3

# Minimum score for a type (or a niche) to count as a clear match.
_MIN_SCORE = 3


def _normalize(text):
    """Lowercase + turn separators (-, _, /) into spaces, collapse double spaces."""
    if not text:
        return ""
    text = str(text).lower()
    text = re.sub(r"[-_/]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _contains_word(text, keyword):
    """Check a keyword as a whole word/phrase (not a substring inside a word).

    Example: keyword "form" matches in "contact form" but not in "platform".
    """
    if not text or not keyword:
        return False
    pattern = r"\b" + re.escape(_normalize(keyword)) + r"\b"
    return re.search(pattern, text) is not None


def _entry_point_text(static_summary):
    """Collect all entry point text from static_summary into one string.

    static_summary comes from static.analyze(): {"entry_points": [...]},
    but the format of each item is not always the same (a string, or a dict
    with action/route/name/hook keys). This function tolerates both.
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
            # Also include other string values when the keys above are missing.
            if not any(item.get(k) for k in
                       ("action", "route", "name", "hook", "handler", "type")):
                texts.extend(str(v) for v in item.values()
                             if isinstance(v, (str, int, float)))
    return _normalize(" ".join(texts))


def _score_profiles(slug, name, desc, entry_text, profiles, skip):
    """Score every profile (except the skipped fallback ids).

    Returns (scores, matched): scores maps type -> int, matched maps
    type -> {"slug": [...], "name": [...], "desc": [...], "entry": [...]}.
    """
    scores = {}
    matched = {}
    for ptype, profile in profiles.items():
        if ptype in skip:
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
    return scores, matched


def _best(scores):
    """Return (best_type, best_score, second_score) from a score dict."""
    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    best_type, best_score = ranked[0] if ranked else ("", 0)
    second_score = ranked[1][1] if len(ranked) > 1 else 0
    return best_type, best_score, second_score


def _niche_for(niches, archetype, slug, name, desc):
    """Best niche label for the winning archetype, or None.

    A niche is reported only when its archetype is the winning
    archetype and its own keyword score reaches _MIN_SCORE, so niche
    scoring can never change the archetype classification. Ties break
    by niche id, so the result is deterministic.
    """
    best_niche = None
    best_score = 0
    for niche_id in sorted(niches):
        niche = niches[niche_id]
        if niche.get("archetype") != archetype:
            continue
        score = 0
        for kw in niche.get("keywords", []):
            if _contains_word(slug, kw):
                score += _W_SLUG
            if _contains_word(name, kw):
                score += _W_NAME
            if _contains_word(desc, kw):
                score += _W_DESC
        if score > best_score:
            best_score = score
            best_niche = niche_id
    if best_niche is not None and best_score >= _MIN_SCORE:
        return best_niche
    return None


def _profile(meta, static_summary, profiles, niches, fallback, skip):
    """Shared classification core for plugins and themes.

    Returns {"type", "niche", "confidence", "reasoning"}. The niche is
    None unless a niche of the winning archetype scores >= _MIN_SCORE.
    """
    meta = meta or {}
    slug = _normalize(meta.get("slug") or "")
    name = _normalize(meta.get("name") or "")
    desc = _normalize(meta.get("description")
                      or meta.get("short_description") or "")
    entry_text = _entry_point_text(static_summary)

    scores, matched = _score_profiles(slug, name, desc, entry_text,
                                      profiles, skip)
    best_type, best_score, second_score = _best(scores)

    if best_score < _MIN_SCORE:
        return {
            "type": fallback,
            "niche": None,
            "confidence": 0.2 if best_score > 0 else 0.1,
            "reasoning": [
                "no type matches clearly "
                "(highest score %d for type '%s')" % (best_score, best_type),
            ],
        }

    # Confidence from the absolute score + the gap to the nearest rival.
    margin = best_score - second_score
    confidence = min(0.95, 0.45 + 0.06 * best_score + 0.04 * margin)
    confidence = round(confidence, 2)

    hits = matched[best_type]
    reasoning = []
    if hits["slug"]:
        reasoning.append("slug '%s' matches keywords: %s"
                         % (meta.get("slug") or "", ", ".join(hits["slug"])))
    if hits["name"]:
        reasoning.append("name matches keywords: %s" % ", ".join(hits["name"]))
    if hits["desc"]:
        reasoning.append("description matches keywords: %s"
                         % ", ".join(hits["desc"]))
    if hits["entry"]:
        reasoning.append("static entry point matches: %s"
                         % ", ".join(hits["entry"]))
    reasoning.append("score %d (nearest rival %d)" % (best_score, second_score))

    niche = None
    if niches:
        niche = _niche_for(niches, best_type, slug, name, desc)
        if niche:
            reasoning.append("niche '%s' of type '%s'" % (niche, best_type))

    return {
        "type": best_type,
        "niche": niche,
        "confidence": confidence,
        "reasoning": reasoning,
    }


def profile_plugin(meta, static_summary, profiles=None, niches=None):
    """Guess a plugin's type from fetch metadata + static summary.

    Args:
        meta: dict from fetch.py (slug, name, description/short_description).
        static_summary: dict from static.analyze() (its entry_points are used).
        profiles: profile dict from matrix.load_profiles(); when None, profiles
            are loaded from data/plugin_profiles.json.
        niches: niche dict from matrix.load_niches(); when None, niches
            are loaded from data/plugin_niches.json.

    Returns:
        {"type": str, "niche": str or None, "confidence": 0.0-1.0,
         "reasoning": [short reasons]}
        When nothing matches clearly, type "other" with low confidence.
    """
    if profiles is None:
        from .matrix import load_profiles
        profiles = load_profiles()
    if niches is None:
        from .matrix import load_niches
        niches = load_niches()
    return _profile(meta, static_summary, profiles, niches,
                    fallback="other", skip={"other"})


def profile_theme(meta, static_summary=None, profiles=None, niches=None):
    """Guess a theme's type from fetch metadata (+ optional static summary).

    Same scorer as profile_plugin, but against the theme profiles and
    theme niches. Themes have no plugin entry points, so static_summary
    is usually None; when given, its entry points are scored the same way.

    Args:
        meta: dict from fetch.py (slug, name, description/short_description).
        static_summary: optional dict from static.analyze().
        profiles: profile dict from matrix.load_theme_profiles(); when
            None, profiles are loaded from data/theme_profiles.json.
        niches: niche dict from matrix.load_theme_niches(); when None,
            niches are loaded from data/theme_niches.json.

    Returns:
        {"type": str, "niche": str or None, "confidence": 0.0-1.0,
         "reasoning": [short reasons]}
        When nothing matches clearly, type "theme-other" with low confidence.
    """
    if profiles is None:
        from .matrix import load_theme_profiles
        profiles = load_theme_profiles()
    if niches is None:
        from .matrix import load_theme_niches
        niches = load_theme_niches()
    return _profile(meta, static_summary, profiles, niches,
                    fallback="theme-other", skip={"theme-other"})


if __name__ == "__main__":
    # Quick no-argument test: contact-form-7 example + a theme example.
    from .matrix import load_profiles, load_theme_profiles
    example = profile_plugin(
        {"slug": "contact-form-7",
         "name": "Contact Form 7",
         "description": "Just another contact form plugin. Simple but flexible."},
        {"entry_points": ["wp_ajax_nopriv_wpcf7_submit", "shortcode form"]},
        load_profiles(),
    )
    print(example)
    print(profile_theme(
        {"slug": "astra",
         "name": "Astra",
         "description": "A fast, fully customizable, multipurpose WordPress theme."},
        None,
        load_theme_profiles(),
    ))
