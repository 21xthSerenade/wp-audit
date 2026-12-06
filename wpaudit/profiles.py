"""profiles.py — auto lab profile detection (v1.2, P0).

The lab shapes itself to the target: before any audit runs, the
target's profile need is classified from metadata the hunt already
fetches (wordpress.org tags/categories plus the plugin slug/name),
and Stage 1 confirms it from the target's actual ``Requires
Plugins:`` header. Only the detected profile(s) are ever applied —
never all of them: a kitchen-sink lab wastes setup time on every
audit and changes what the probes measure.

Profiles (the same three that ``lab_profiles.py`` can install):

- ``woocommerce`` — the target is a WooCommerce extension, or needs
  a store to run against.
- ``lms`` — the target is an LMS extension, or needs courses to run
  against.
- ``multisite`` — the target is a multisite/network plugin, or needs
  a network to run against.

This module is pure: no network, no lab, no file reads. The GUI
workstream imports ``detect_profiles`` directly — keep its
signature exactly ``detect_profiles(slug, metadata) -> list[str]``.

Detection sources, in order of trust:

1. ``Requires Plugins:`` header value (Stage 1 confirmation) —
   ``detect_profiles_from_header`` maps each declared dependency
   slug to a profile.
2. Tags / categories in the wordpress.org metadata — when present.
   (Note: ``fetch._normalize_meta`` does not currently carry tags,
   so hunt-time detection mostly relies on source 3; tags are
   honoured whenever a caller supplies richer metadata.)
3. The plugin slug and name — a slug such as
   ``woocommerce-gateway-stripe`` or ``tutor-lms`` names its own
   ecosystem, and the description is used only as a weak signal
   (a whole-word match, never a substring).

A target may need more than one profile (e.g. a WooCommerce LMS
add-on needs both ``woocommerce`` and ``lms``). Results are always
returned in canonical order: ``woocommerce``, ``lms``,
``multisite``.
"""

import re

__all__ = [
    "PROFILES",
    "PROFILE_ORDER",
    "detect_profiles",
    "detect_profiles_from_header",
    "detect_profile_for_slug",
    "detect_lms_source",
    "confirm_profiles",
    "group_targets_by_profile",
]

# Canonical profile names, in the order they are applied (multisite
# last: converting the lab into a network is the most disruptive
# step, so it runs after any plugin installs).
PROFILES = ["woocommerce", "lms", "multisite"]
PROFILE_ORDER = list(PROFILES)

# Slug stems that identify an LMS ecosystem. The spec names
# learnpress / lifterlms / tutor; learndash and sensei are the same
# class (a course platform whose plugin registers overlapping course
# types and roles), so they map to ``lms`` too.
_LMS_SLUGS = (
    "learnpress",
    "lifterlms",
    "tutor",
    "tutor-lms",
    "learndash",
    "sensei",
    "sensei-lms",
)

# Tag / category words (whole words, lowercased) that map to a profile.
_WOOCOMMERCE_WORDS = {"woocommerce", "ecommerce", "e-commerce",
                      "woo-commerce", "shop", "store", "cart",
                      "checkout"}
_LMS_WORDS = {"lms", "learning", "course", "courses", "learnpress",
              "lifterlms", "tutor", "learndash", "e-learning",
              "elearning", "education"}
_MULTISITE_WORDS = {"multisite", "multi-site", "network",
                    "multisite-network", "subsite", "subsites"}


def _normalize_token(text):
    """Lowercase a token and collapse separators to single hyphens."""
    if not text:
        return ""
    text = str(text).strip().lower()
    text = re.sub(r"[^a-z0-9]+", "-", text)
    return text.strip("-")


def _split_words(text):
    """Whole words from free text (slug, name, description)."""
    if not text:
        return set()
    return set(re.findall(r"[a-z0-9]+", str(text).lower()))


def _iter_tag_values(value):
    """Yield tag/category values from any common metadata shape.

    wordpress.org returns tags as a dict ({slug: name}) or a list of
    slugs/names; callers may also pass a plain string. Every shape
    yields plain strings.
    """
    if value is None:
        return
    if isinstance(value, dict):
        for key, name in value.items():
            yield str(key)
            if name:
                yield str(name)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            if isinstance(item, dict):
                for sub in (item.get("slug"), item.get("name")):
                    if sub:
                        yield str(sub)
            elif item:
                yield str(item)
    elif isinstance(value, str):
        for part in re.split(r"[,;|]", value):
            if part.strip():
                yield part.strip()


def _slug_matches_profile(slug, profile):
    """True when one plugin slug belongs to a profile's ecosystem.

    The ecosystem name must appear as a whole hyphen-separated
    segment of the slug, so "my-woocommerce-addon" matches but
    "mywoocommerce" (one word) does not.
    """
    token = _normalize_token(slug)
    if not token:
        return False
    segments = token.split("-")
    if profile == "woocommerce":
        return "woocommerce" in segments
    if profile == "lms":
        return any(stem in segments for stem in _LMS_SLUGS)
    if profile == "multisite":
        return ("multisite" in segments or "multi" in segments and
                "site" in segments)
    return False


def _words_match_profile(words, profile):
    """True when a whole-word set matches a profile's tag words."""
    if profile == "woocommerce":
        return bool(words & _WOOCOMMERCE_WORDS)
    if profile == "lms":
        return bool(words & _LMS_WORDS)
    if profile == "multisite":
        return bool(words & _MULTISITE_WORDS)
    return False


def detect_profiles(slug, metadata):
    """Detect the lab profiles a target needs, from hunt metadata.

    ``slug`` is the wordpress.org plugin/theme slug; ``metadata`` is
    the WP.org plugin/theme dict (may carry ``tags`` / ``categories``
    / ``name`` / ``description`` / ``short_description`` — every
    field is optional). Returns a subset of
    ``["woocommerce", "lms", "multisite"]`` in canonical order,
    possibly empty. Pure function: no network, no lab.
    """
    meta = metadata or {}
    found = set()

    # 1. Tags / categories (whole-word match, strongest signal).
    tag_words = set()
    for field in ("tags", "categories", "category"):
        for value in _iter_tag_values(meta.get(field)):
            tag_words.update(_split_words(value))
            tag_words.add(_normalize_token(value))
    for profile in PROFILES:
        if _words_match_profile(tag_words, profile):
            found.add(profile)

    # 2. Slug + name (the slug names its own ecosystem).
    for text in (slug, meta.get("slug"), meta.get("name")):
        token = _normalize_token(text)
        if not token:
            continue
        for profile in PROFILES:
            if _slug_matches_profile(token, profile):
                found.add(profile)

    # 3. Description — weak signal, whole words only, so "shop" in a
    # description does not fire on "workshop" or "photoshop".
    desc_words = _split_words(meta.get("description")
                              or meta.get("short_description") or "")
    for profile in PROFILES:
        if _words_match_profile(desc_words, profile):
            found.add(profile)

    return [p for p in PROFILE_ORDER if p in found]


def detect_profiles_from_header(requires_plugins):
    """Detect profiles from a ``Requires Plugins:`` header value.

    ``requires_plugins`` is the raw header string (comma-separated
    plugin slugs, e.g. ``"woocommerce, woocommerce-gateway-stripe"``)
    or a list of slugs; None / "" returns []. Each declared
    dependency slug is mapped to its profile's ecosystem. Pure
    function: no network, no lab.
    """
    if requires_plugins is None:
        return []
    if isinstance(requires_plugins, (list, tuple, set)):
        slugs = [str(s) for s in requires_plugins]
    else:
        slugs = re.split(r"[,;]", str(requires_plugins))
    found = set()
    for slug in slugs:
        token = _normalize_token(slug)
        if not token:
            continue
        for profile in PROFILES:
            if _slug_matches_profile(token, profile):
                found.add(profile)
    return [p for p in PROFILE_ORDER if p in found]


def detect_lms_source(slug, metadata=None, requires_plugins=None):
    """Return the LMS plugin slug behind an ``lms`` detection, or None.

    Used by the LMS conflict rule: the profile installs LearnPress,
    so a target that IS a different LMS (tutor-lms, lifterlms, ...)
    must not get LearnPress installed alongside it. The target's own
    slug wins; otherwise the first LMS slug in the header wins.
    """
    for text in (slug, (metadata or {}).get("slug")):
        token = _normalize_token(text)
        if token and _slug_matches_profile(token, "lms"):
            return token
    if requires_plugins is not None:
        if isinstance(requires_plugins, (list, tuple, set)):
            slugs = [str(s) for s in requires_plugins]
        else:
            slugs = re.split(r"[,;]", str(requires_plugins))
        for raw in slugs:
            token = _normalize_token(raw)
            if token and _slug_matches_profile(token, "lms"):
                return token
    return None


def detect_profile_for_slug(slug, metadata, requires_plugins=None):
    """Combined helper: metadata detection + header confirmation.

    Returns the union of ``detect_profiles`` and (when a header
    value is given) ``detect_profiles_from_header``, in canonical
    order. Pure function.
    """
    found = set(detect_profiles(slug, metadata))
    if requires_plugins is not None:
        found.update(detect_profiles_from_header(requires_plugins))
    return [p for p in PROFILE_ORDER if p in found]


def confirm_profiles(detected, requires_plugins=None):
    """Stage 1 confirmation record for a target's profiles.

    ``detected`` is the hunt-time list from ``detect_profiles``;
    ``requires_plugins`` is the ``Requires Plugins:`` header value
    (string or list) read from the extracted readme, or None when
    the target declares no dependencies. Returns::

        {"detected": [...], "from_header": [...],
         "confirmed": [...], "requires_plugins": [...]}

    ``confirmed`` is the union — the header can only ADD a profile
    (a declared dependency the metadata missed), never silently
    remove one the metadata found. When the header is present but
    empty, ``confirmed`` equals ``detected``.
    """
    detected = [p for p in PROFILE_ORDER if p in (detected or [])]
    from_header = (detect_profiles_from_header(requires_plugins)
                   if requires_plugins is not None else [])
    confirmed = [p for p in PROFILE_ORDER
                 if p in detected or p in from_header]
    if isinstance(requires_plugins, (list, tuple, set)):
        header_slugs = [_normalize_token(s) for s in requires_plugins
                        if str(s).strip()]
    elif requires_plugins:
        header_slugs = [_normalize_token(s)
                        for s in re.split(r"[,;]", str(requires_plugins))
                        if s.strip()]
    else:
        header_slugs = []
    return {"detected": detected, "from_header": from_header,
            "confirmed": confirmed, "requires_plugins": header_slugs}


def group_targets_by_profile(targets, profile_fn=None):
    """Group targets by detected profile so the lab is set up once per group.

    ``targets`` is a list of dicts with at least ``slug`` and
    optionally ``profile`` (a list, or a single string) /
    ``profiles`` / ``metadata``. ``profile_fn(slug, metadata)`` may
    supply detection when a target carries no profile field
    (defaults to ``detect_profiles``). Returns a list of
    ``{"profile": key, "profiles": [...], "targets": [...]}`` in
    setup order: single-profile groups first (woocommerce, lms,
    multisite), then multi-profile groups, then targets needing no
    profile ("none" last). Within a group the input order is kept —
    grouping never reorders targets inside a group.
    """
    fn = profile_fn or detect_profiles
    groups = {}
    order = []
    for target in targets or []:
        if not isinstance(target, dict):
            continue
        profiles = target.get("profiles") or target.get("profile")
        if profiles is None:
            try:
                profiles = fn(target.get("slug"),
                              target.get("metadata") or {})
            except Exception:
                profiles = []
        if isinstance(profiles, str):
            profiles = [profiles] if profiles else []
        profiles = [p for p in PROFILE_ORDER if p in (profiles or [])]
        key = "+".join(profiles) if profiles else "none"
        if key not in groups:
            groups[key] = {"profile": key, "profiles": list(profiles),
                           "targets": []}
            order.append(key)
        groups[key]["targets"].append(target)

    def _group_rank(key):
        profiles = groups[key]["profiles"]
        if not profiles:
            return (2, 0)  # "none" last
        if len(profiles) == 1:
            return (0, PROFILE_ORDER.index(profiles[0]))
        return (1, min(PROFILE_ORDER.index(p) for p in profiles))

    order.sort(key=_group_rank)
    return [groups[key] for key in order]
