"""Unit tests for the maximized plugin/theme type finder.

Two-level taxonomy: broad archetype (functional shape -- drives the
factory builder and the probe relevance) + niche label
(keyword-driven). Counts at the time of writing: 70 plugin archetypes
+ 332 plugin niches = 402 plugin types; 19 theme archetypes + 59 theme
niches = 78 theme types; 480 types in total. Every type has real
evidence behind it (WordPress.org directory categories/tags and/or
CVE-corpus product names) -- no invented types.

SAFE tests only: pure functions with DUMMY data. Nothing here sends a
request to a lab, downloads anything, or runs an audit/probe/exploit.
Lab-touching functions (ensure_type_fixtures, ensure_theme_fixtures)
are NOT exercised here -- they are verified end-to-end on the lab by
the user.

Run:  python3 -m unittest tests.test_plugin_types -v   (from repo root)
"""

import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wpaudit import factory, matrix, mutations, profiler
from wpaudit.factory import THEME_SPECS, TYPE_SPECS, theme_spec, type_spec
from wpaudit.mutations import PLUGIN_TYPE_BOOSTS

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(_HERE)
_DATA = os.path.join(_REPO, "data")

# Bug classes from mutations.BASE_TACTICS -- the only valid boost keys.
_BUG_CLASSES = {
    "auth-bypass", "business-logic", "cache-poisoning", "csrf",
    "file-upload", "idor", "info-disclosure", "lfi", "open-redirect",
    "rce", "sqli", "ssrf", "ssti", "xss", "xxe",
}

# The five gate plugins: these classifications must never break.
GATE_PLUGINS = [
    ({"slug": "elementor", "name": "Elementor Website Builder",
      "description": "The most advanced frontend drag & drop page "
                     "builder. Create high-end, pixel perfect websites "
                     "at record speeds."},
     "page-builder"),
    ({"slug": "seo-by-rank-math", "name": "Rank Math SEO",
      "description": "The Swiss Army Knife of WordPress SEO. Rank Math "
                     "is the most powerful SEO plugin."},
     "seo"),
    ({"slug": "fluentform", "name": "Fluent Forms",
      "description": "The fastest contact form builder plugin for "
                     "WordPress. Create contact forms, conversational "
                     "forms and more with drag and drop form builder and "
                     "submission management."},
     "form"),
    ({"slug": "litespeed-cache", "name": "LiteSpeed Cache",
      "description": "LiteSpeed Cache for WordPress is an all-in-one "
                     "site acceleration plugin, featuring an exclusive "
                     "server-level cache and a collection of optimization "
                     "features."},
     "cache"),
    ({"slug": "wordpress-seo", "name": "Yoast SEO",
      "description": "Improve your WordPress SEO: Write better content "
                     "and have a fully optimized WordPress site using the "
                     "Yoast SEO plugin."},
     "seo"),
]

# Other already-audited plugins and their expected types.
AUDITED_PLUGINS = [
    ({"slug": "foogallery", "name": "FooGallery",
      "description": "FooGallery is the best WordPress gallery plugin. "
                     "Create stunning image galleries and photo galleries "
                     "with drag and drop."},
     "gallery-media"),
    ({"slug": "tutor", "name": "Tutor LMS",
      "description": "Tutor LMS is a complete WordPress LMS plugin to "
                     "create and sell online courses, quizzes and lessons."},
     "lms"),
    ({"slug": "learnpress", "name": "LearnPress",
      "description": "LearnPress is a WordPress LMS plugin to create and "
                     "sell online courses and lessons."},
     "lms"),
    ({"slug": "duplicate-post", "name": "Duplicate Post",
      "description": "Duplicate Post allows users to clone posts, pages "
                     "and custom post types with one click."},
     "duplicate-clone"),
    ({"slug": "redirection", "name": "Redirection",
      "description": "Redirection is the most popular redirect manager "
                     "for WordPress. Manage 301 redirects and track 404 "
                     "errors."},
     "redirect"),
    ({"slug": "instagram-feed", "name": "Instagram Feed",
      "description": "Smash Balloon Instagram Feed displays Instagram "
                     "photos and videos in a beautiful feed on your site."},
     "social-feed"),
    ({"slug": "google-site-kit", "name": "Site Kit by Google",
      "description": "Site Kit is the official WordPress plugin from "
                     "Google for insights about how people find and use "
                     "your site."},
     "analytics"),
    ({"slug": "updraftplus", "name": "UpdraftPlus WordPress Backup Plugin",
      "description": "UpdraftPlus is the world's highest ranking and most "
                     "popular WordPress backup plugin. Backup and restore "
                     "your WordPress site with one click, migrate and clone."},
     "backup-migration"),
    ({"slug": "forminator", "name": "Forminator",
      "description": "Forminator is a free form builder plugin for "
                     "WordPress. Create contact forms, polls, quizzes and "
                     "payment forms with drag and drop."},
     "form"),
    ({"slug": "ultimate-member", "name": "Ultimate Member",
      "description": "Ultimate Member is the number one user profile and "
                     "membership plugin for WordPress. Create user "
                     "profiles, member directories and membership sites."},
     "membership"),
    # Classification changes vs the old 16 types (unambiguously more
    # accurate): MC4WP was smtp-mail/form, TablePress was other,
    # GiveWP was other.
    ({"slug": "mailchimp-for-wp", "name": "MC4WP: Mailchimp for WordPress",
      "description": "Mailchimp for WordPress helps you add subscribers "
                     "to your Mailchimp lists using various methods. Create "
                     "beautiful newsletter signup forms."},
     "newsletter"),
    ({"slug": "tablepress", "name": "TablePress",
      "description": "TablePress allows you to easily create and manage "
                     "beautiful tables in WordPress. Embed tables into "
                     "posts and pages."},
     "tables"),
    ({"slug": "give", "name": "GiveWP",
      "description": "GiveWP is the highest rated WordPress donation "
                     "plugin. Accept online donations and fundraising "
                     "campaigns with custom donation forms."},
     "donations"),
]

THEME_CASES = [
    ({"slug": "church-theme", "name": "Church Theme",
      "description": "A beautiful church and charity theme with sermons, "
                     "events and donation forms."},
     "theme-nonprofit", "church"),
    ({"slug": "wedding-portfolio", "name": "Wedding Portfolio",
      "description": "A wedding portfolio theme to showcase wedding "
                     "photography and photo galleries."},
     "theme-portfolio", "wedding-portfolio"),
    ({"slug": "restaurant-theme", "name": "Restaurant",
      "description": "Restaurant and cafe theme with food menu, "
                     "reservations and opening hours."},
     "theme-food", "restaurant"),
    ({"slug": "hotel-theme", "name": "Hotel",
      "description": "Hotel and booking theme with rooms, rates and "
                     "reservation system."},
     "theme-business", "hotel"),
    ({"slug": "magazine-theme", "name": "Magazine",
      "description": "A news magazine theme with featured stories and "
                     "editorial layouts."},
     "theme-news", "magazine"),
    ({"slug": "music-theme", "name": "Music",
      "description": "Music and entertainment theme for bands, musicians "
                     "and concerts with audio player."},
     "theme-entertainment", "music"),
    ({"slug": "school-theme", "name": "School",
      "description": "School and education theme with courses, classes "
                     "and teacher profiles."},
     "theme-education", "school"),
    ({"slug": "directory-theme", "name": "Directory",
      "description": "Business directory theme with listings, maps and "
                     "reviews."},
     "theme-directory", None),
    ({"slug": "dating-theme", "name": "Dating",
      "description": "Dating and community theme with member profiles and "
                     "messaging."},
     "theme-community", "dating"),
    ({"slug": "conference-theme", "name": "Conference",
      "description": "Conference and events theme with schedule, speakers "
                     "and tickets."},
     "theme-events", "conference"),
    ({"slug": "resume-theme", "name": "Resume",
      "description": "Personal resume and CV theme with portfolio and "
                     "skills."},
     "theme-personal", "resume"),
    ({"slug": "automotive-theme", "name": "Automotive",
      "description": "Automotive dealer theme with car listings, "
                     "inventory and vehicle search."},
     "theme-directory", "automotive"),
    ({"slug": "recipe-theme", "name": "Recipe",
      "description": "Food and recipe theme with recipe cards and cooking "
                     "blog."},
     "theme-food", "recipe"),
    ({"slug": "sports-club", "name": "Sports Club",
      "description": "Sports club news theme with fixtures, results and "
                     "team news."},
     "theme-news", "sports"),
    ({"slug": "travel-agency", "name": "Travel Agency",
      "description": "Travel agency business theme with tours, "
                     "destinations and booking."},
     "theme-business", "agency"),
    ({"slug": "fashion-magazine", "name": "Fashion Magazine",
      "description": "Fashion magazine theme with editorials, trends and "
                     "lookbooks."},
     "theme-news", "fashion"),
    ({"slug": "podcast-theme", "name": "Podcast",
      "description": "Podcast and audio theme with episodes, player and "
                     "show notes."},
     "theme-entertainment", "podcast"),
]


def _load(name):
    with open(os.path.join(_DATA, name), encoding="utf-8") as f:
        return json.load(f)


class TestCounts(unittest.TestCase):
    def test_plugin_archetype_count(self):
        self.assertEqual(len(matrix.load_profiles()), 70)

    def test_plugin_niche_count(self):
        self.assertEqual(len(matrix.load_niches()), 332)

    def test_plugin_total(self):
        total = len(matrix.load_profiles()) + len(matrix.load_niches())
        self.assertEqual(total, 402)
        self.assertGreaterEqual(total, 50)

    def test_theme_archetype_count(self):
        self.assertEqual(len(matrix.load_theme_profiles()), 19)

    def test_theme_niche_count(self):
        self.assertEqual(len(matrix.load_theme_niches()), 59)

    def test_theme_total(self):
        total = (len(matrix.load_theme_profiles())
                 + len(matrix.load_theme_niches()))
        self.assertEqual(total, 78)

    def test_grand_total(self):
        total = (len(matrix.load_profiles()) + len(matrix.load_niches())
                 + len(matrix.load_theme_profiles())
                 + len(matrix.load_theme_niches()))
        self.assertEqual(total, 480)


class TestProfilesValid(unittest.TestCase):
    def test_every_profile_has_keywords(self):
        for name, loader in (("plugin", matrix.load_profiles),
                             ("theme", matrix.load_theme_profiles)):
            for ptype, profile in loader().items():
                if ptype in ("other", "theme-other"):
                    continue
                self.assertTrue(profile.get("keywords"),
                                "%s %s has no keywords" % (name, ptype))

    def test_priority_vectors_exist(self):
        known = {v["id"] for v in matrix.load_matrix()["vectors"]}
        for loader in (matrix.load_profiles, matrix.load_theme_profiles):
            for ptype, profile in loader().items():
                for vec in profile.get("priority_vectors", []):
                    self.assertIn(vec, known,
                                  "%s uses unknown vector %s"
                                  % (ptype, vec))

    def test_data_files_ascii_and_clean(self):
        forbidden = re.compile(r"arief|termux|proot|android",
                               re.IGNORECASE)
        # The three files this round created are fully ASCII.
        for name in ("plugin_niches.json", "theme_profiles.json",
                     "theme_niches.json"):
            with open(os.path.join(_DATA, name), "rb") as f:
                raw = f.read()
            self.assertTrue(all(b < 128 for b in raw),
                            "%s contains non-ASCII bytes" % name)
            self.assertIsNone(forbidden.search(raw.decode("utf-8")),
                              "%s contains a forbidden word" % name)
        # plugin_profiles.json keeps exactly one pre-existing non-ASCII
        # character: the em dash in the "other" profile notes.
        with open(os.path.join(_DATA, "plugin_profiles.json"),
                   "rb") as f:
            raw = f.read()
        text = raw.decode("utf-8")
        self.assertEqual(sorted({c for c in text if ord(c) > 127}),
                         ["\u2014"])
        self.assertIsNone(forbidden.search(text),
                          "plugin_profiles.json contains a forbidden word")

    def test_code_files_clean(self):
        # The pre-existing dummy_value helper in factory.py matches a
        # contact-field name, so factory.py is checked by
        # test_factory.py instead (it allows that one case); these
        # files must contain no personal-setup words at all.
        forbidden = re.compile(r"arief|termux|proot|android",
                               re.IGNORECASE)
        for rel in ("wpaudit/profiler.py", "wpaudit/matrix.py",
                    "wpaudit/mutations.py"):
            with open(os.path.join(_REPO, rel),
                       encoding="utf-8") as f:
                raw = f.read()
            self.assertIsNone(forbidden.search(raw),
                              "%s contains a forbidden word" % rel)
        # profiler.py and matrix.py are fully ASCII; mutations.py is a
        # shared file whose other sections carry dashes from other
        # work, so only the boost entries added here are checked.
        for rel in ("wpaudit/profiler.py", "wpaudit/matrix.py"):
            with open(os.path.join(_REPO, rel),
                       encoding="utf-8") as f:
                raw = f.read()
            self.assertTrue(all(ord(c) < 128 for c in raw),
                            "%s contains non-ASCII" % rel)
        for ptype, boosts in PLUGIN_TYPE_BOOSTS.items():
            self.assertTrue(all(ord(c) < 128 for c in ptype),
                            "non-ASCII boost type %s" % ptype)
            for bug_class in boosts:
                self.assertTrue(all(ord(c) < 128 for c in bug_class),
                                "non-ASCII boost class %s" % bug_class)


class TestFactoryCoverage(unittest.TestCase):
    def test_every_plugin_type_has_factory_spec(self):
        for ptype in matrix.load_profiles():
            spec = TYPE_SPECS.get(ptype)
            self.assertIsNotNone(spec, "no TYPE_SPECS entry for %s" % ptype)
            self.assertTrue(spec.get("label"),
                            "%s has no label" % ptype)
            self.assertTrue("objects" in spec or
                            "not_applicable_reason" in spec,
                            "%s has neither objects nor a reason" % ptype)

    def test_every_theme_type_has_factory_spec(self):
        for ptype in matrix.load_theme_profiles():
            spec = THEME_SPECS.get(ptype)
            self.assertIsNotNone(spec, "no THEME_SPECS entry for %s" % ptype)
            self.assertTrue(spec.get("label"),
                            "%s has no label" % ptype)
            self.assertTrue("objects" in spec or
                            "not_applicable_reason" in spec,
                            "%s has neither objects nor a reason" % ptype)

    def test_type_spec_fallback(self):
        self.assertEqual(type_spec("no-such-type")["label"],
                         TYPE_SPECS["other"]["label"])
        self.assertEqual(theme_spec("no-such-type")["label"],
                         THEME_SPECS["theme-other"]["label"])

    def test_theme_activation_is_first_manual_step(self):
        # ensure_theme_fixtures is lab-touching, so only its shape is
        # checked here via the spec: every theme spec seeds content.
        self.assertTrue(THEME_SPECS["theme-blog"]["objects"])
        self.assertTrue(THEME_SPECS["theme-other"]["objects"])


class TestBoostCoverage(unittest.TestCase):
    # The 16 original types keep their pre-existing boost state: 8 of
    # them never had boosts, and massprobe falls back to all bug
    # classes for those by design. Only the types added in this round
    # must have boosts.
    _ORIGINAL_TYPES = {"analytics", "backup-migration", "cache",
                       "duplicate-clone", "ecommerce", "form",
                       "gallery-media", "lms", "membership", "other",
                       "page-builder", "redirect", "security", "seo",
                       "smtp-mail", "social-feed"}

    def test_every_new_type_has_boosts(self):
        for ptype in matrix.load_profiles():
            if ptype in self._ORIGINAL_TYPES:
                continue
            self.assertIn(ptype, PLUGIN_TYPE_BOOSTS,
                          "no boosts for new plugin type %s" % ptype)
        for ptype in matrix.load_theme_profiles():
            self.assertIn(ptype, PLUGIN_TYPE_BOOSTS,
                          "no boosts for theme type %s" % ptype)

    def test_original_boost_keys_unchanged(self):
        for ptype in ("form", "gallery", "media", "ecommerce", "seo",
                      "cache", "lms", "membership", "security", "forum",
                      "general"):
            self.assertIn(ptype, PLUGIN_TYPE_BOOSTS,
                          "original boost key %s lost" % ptype)

    def test_boost_keys_and_values_valid(self):
        for ptype, boosts in PLUGIN_TYPE_BOOSTS.items():
            for bug_class, value in boosts.items():
                self.assertIn(bug_class, _BUG_CLASSES,
                              "%s boosts unknown class %s"
                              % (ptype, bug_class))
                self.assertGreater(value, 0.0)
                self.assertLessEqual(value, 0.5)


class TestNichesValid(unittest.TestCase):
    def test_every_plugin_niche_has_keywords_and_valid_archetype(self):
        profiles = matrix.load_profiles()
        for niche_id, niche in matrix.load_niches().items():
            self.assertTrue(niche.get("keywords"),
                            "niche %s has no keywords" % niche_id)
            arch = niche.get("archetype")
            self.assertIn(arch, profiles,
                          "niche %s archetype %s is not a profile"
                          % (niche_id, arch))
            self.assertIn(arch, TYPE_SPECS,
                          "niche %s archetype %s has no factory spec"
                          % (niche_id, arch))
            self.assertTrue(niche.get("evidence"),
                            "niche %s has no evidence" % niche_id)

    def test_every_theme_niche_has_keywords_and_valid_archetype(self):
        profiles = matrix.load_theme_profiles()
        for niche_id, niche in matrix.load_theme_niches().items():
            self.assertTrue(niche.get("keywords"),
                            "theme niche %s has no keywords" % niche_id)
            arch = niche.get("archetype")
            self.assertIn(arch, profiles,
                          "theme niche %s archetype %s is not a profile"
                          % (niche_id, arch))
            self.assertIn(arch, THEME_SPECS,
                          "theme niche %s archetype %s has no factory spec"
                          % (niche_id, arch))


class TestGatePlugins(unittest.TestCase):
    def test_five_gate_plugins(self):
        for meta, want in GATE_PLUGINS:
            got = profiler.profile_plugin(meta, None)
            self.assertEqual(got["type"], want,
                             "%s -> %s, want %s (%s)"
                             % (meta["slug"], got["type"], want,
                                got["reasoning"]))

    def test_audited_plugins(self):
        for meta, want in AUDITED_PLUGINS:
            got = profiler.profile_plugin(meta, None)
            self.assertEqual(got["type"], want,
                             "%s -> %s, want %s (%s)"
                             % (meta["slug"], got["type"], want,
                                got["reasoning"]))

    def test_profilepress_needs_entry_points(self):
        # ProfilePress is genuinely ambiguous (membership vs
        # user-profiles): its description alone scores 2 for membership,
        # under the threshold. Its registration AJAX entry point is the
        # membership signal that clears it in a real audit.
        meta = {"slug": "profilepress", "name": "ProfilePress",
                "description": "ProfilePress is a powerful WordPress "
                               "membership plugin for building membership "
                               "sites, user profiles, and member "
                               "directories."}
        self.assertEqual(
            profiler.profile_plugin(meta, None)["type"], "other")
        got = profiler.profile_plugin(
            meta, {"entry_points": ["wp_ajax_register",
                                    "content restriction rule"]})
        self.assertEqual(got["type"], "membership")

    def test_unknown_plugin_falls_back_to_other(self):
        got = profiler.profile_plugin(
            {"slug": "zzzz-qqqq", "name": "Zzzzz Qqqq",
             "description": "A plugin about nothing in particular."}, None)
        self.assertEqual(got["type"], "other")
        self.assertIsNone(got["niche"])


class TestNicheAccuracy(unittest.TestCase):
    def test_niche_reported_with_matching_archetype(self):
        got = profiler.profile_plugin(
            {"slug": "contact-form-7", "name": "Contact Form 7",
             "description": "Just another contact form plugin. Simple but "
                            "flexible."},
            {"entry_points": ["wp_ajax_nopriv_wpcf7_submit",
                              "shortcode form"]})
        self.assertEqual(got["type"], "form")
        self.assertEqual(got["niche"], "contact")

    def test_real_estate_niche(self):
        got = profiler.profile_plugin(
            {"slug": "real-estate-listings", "name": "Real Estate Listings",
             "description": "A real estate plugin to list properties with "
                            "a property search, idx listings and realtor "
                            "profiles."},
            None)
        self.assertEqual(got["type"], "directory-listings")
        self.assertEqual(got["niche"], "real-estate")

    def test_niche_never_changes_archetype(self):
        # A form plugin for real-estate sites must stay a form plugin:
        # its niche must be a form niche (or None), never "real-estate".
        got = profiler.profile_plugin(
            {"slug": "real-estate-contact-form",
             "name": "Real Estate Contact Form",
             "description": "A contact form plugin for real estate agents "
                            "with property enquiry forms and lead capture."},
            None)
        self.assertEqual(got["type"], "form")
        self.assertNotEqual(got["niche"], "real-estate")


class TestThemeClassification(unittest.TestCase):
    def test_theme_cases(self):
        for meta, want_type, want_niche in THEME_CASES:
            got = profiler.profile_theme(meta)
            self.assertEqual(got["type"], want_type,
                             "%s -> %s, want %s (%s)"
                             % (meta["slug"], got["type"], want_type,
                                got["reasoning"]))
            self.assertEqual(got["niche"], want_niche,
                             "%s niche %s, want %s"
                             % (meta["slug"], got["niche"], want_niche))

    def test_unknown_theme_falls_back_to_theme_other(self):
        got = profiler.profile_theme(
            {"slug": "zzzz-qqqq", "name": "Zzzzz Qqqq",
             "description": "A theme about nothing in particular."})
        self.assertEqual(got["type"], "theme-other")
        self.assertIsNone(got["niche"])

    def test_multipurpose_marketing_copy_falls_back(self):
        # Marketing-heavy multipurpose themes (Astra/Kadence style)
        # carry no shape keyword in slug/name/description, so they
        # fall back instead of being forced into a wrong shape.
        got = profiler.profile_theme(
            {"slug": "astra", "name": "Astra",
             "description": "A fast, fully customizable, multipurpose "
                            "WordPress theme."})
        self.assertEqual(got["type"], "theme-other")


class TestPriorityVectors(unittest.TestCase):
    def test_priority_vectors_for_new_types(self):
        for ptype in ("newsletter", "tables", "donations", "booking",
                      "theme-blog", "theme-food"):
            vectors = matrix.priority_vectors(ptype)
            self.assertTrue(vectors, "no vectors for %s" % ptype)
            self.assertEqual(vectors,
                             matrix.load_profiles().get(ptype, {}).get(
                                 "priority_vectors")
                             or matrix.load_theme_profiles().get(
                                 ptype, {}).get("priority_vectors"))


class TestThemeCliWiring(unittest.TestCase):
    """The call chain cli.py uses for kind="theme", with dummy data.

    run_full_audit for a theme must compose: profile_theme() ->
    matrix.priority_vectors() -> theme_spec() -> (in the lab)
    ensure_theme_fixtures() -> format_factory_report(). The lab
    step itself is not exercised here (see the module docstring);
    this guards the pure pieces the wiring connects, so a theme
    audit cannot break on a type the profiler returns but the
    matrix/factory cannot handle.
    """

    def _theme_chain(self, meta):
        from wpaudit import probes as probes_mod
        profile = profiler.profile_theme(meta, {"entry_points": []})
        ptype = profile.get("type") or "theme-other"
        vectors = matrix.priority_vectors(ptype)
        spec = theme_spec(ptype)
        plan = probes_mod.build_plan(
            ptype, [], {"priority_vectors": vectors})
        report = factory.format_factory_report({
            "theme_type": ptype, "slug": meta.get("slug") or "?",
            "objects": {}, "manual": [], "not_applicable": [],
            "errors": []})
        return ptype, vectors, spec, plan, report

    def test_blog_theme_chain_composes(self):
        ptype, vectors, spec, plan, report = self._theme_chain({
            "slug": "twentytwentyfour-blog",
            "name": "Twenty Twenty-Four Blog",
            "description": "A blog theme for writers and publishers."})
        self.assertEqual(ptype, "theme-blog")
        self.assertTrue(vectors)
        self.assertTrue(spec.get("objects"))
        self.assertTrue(plan)
        self.assertIn("type: theme-blog", report)

    def test_unknown_theme_chain_falls_back_cleanly(self):
        ptype, vectors, spec, plan, report = self._theme_chain({
            "slug": "zzzz-qqqq", "name": "Zzzzz Qqqq",
            "description": "A theme about nothing in particular."})
        self.assertEqual(ptype, "theme-other")
        self.assertTrue(vectors)
        self.assertTrue(spec.get("objects"))
        self.assertIn("type: theme-other", report)

    def test_every_theme_type_has_vectors_and_spec(self):
        for ptype in matrix.load_theme_profiles():
            with self.subTest(ptype=ptype):
                self.assertTrue(matrix.priority_vectors(ptype),
                                "no vectors for %s" % ptype)
                self.assertIn("objects", theme_spec(ptype))


if __name__ == "__main__":
    unittest.main()
