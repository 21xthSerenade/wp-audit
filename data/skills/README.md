# Skills — 35 custom skills as data

Actionable summaries of the 35 custom skills in `~/workspace/custom-skills/`,
encoded as JSON so `wp-audit` can use them without AI and without reading
raw SKILL.md files at runtime.

## Directory contents

- `<skill-id>.json` — one file per skill (35 files).
- `skills_index.json` — `{count, skills: [{id, name, category, file, summary}]}`.
- `README.md` — this file.

## Schema of each `<skill-id>.json`

```json
{
  "id": "bug-bounty-hunt-xss",
  "name": "Bug Bounty XSS Hunting",
  "category": "bug-bounty",
  "purpose": "1-2 kalimat: kapan skill ini dipakai.",
  "bug_classes": ["reflected-xss", "stored-xss", "dom-xss", "..."],
  "checklists": ["langkah/taktik kunci, satu bullet satu item", "..."],
  "grep_patterns": ["innerHTML", "document.write", "alert(document.domain)"],
  "probe_hints": ["petunjuk probe dinamis (payload, marker, browser)", "..."],
  "key_rules": ["aturan keras, mis. lab-only / test-account sendiri"],
  "source_file": "custom-skills/bug-bounty-hunt-xss/SKILL.md"
}
```

Categories: `bug-bounty` (21), `red-team` (4), `blue-team` (5),
`it-security` (2), `threat-intel` (2), `methodology` (1).
The `bug_classes` vocabulary aligns with `bug_classes` in
`../attack_matrix.json` where possible, plus skill-specific classes
(e.g. `reflected-xss`, `ssti`, `kerberoasting`).

## How skills are encoded

These are **actionable summaries, not raw copies** of SKILL.md:

- `purpose` — the opening paragraph of SKILL.md, trimmed to 1–2 sentences.
- `key_rules` — bullets from the "The rules that never change" section
  (or "The hunt rules that never change" in patchstack).
- `checklists` — bullets from all tactics sections ("Hunt …", "Prove …",
  "Bypass …", etc.). Meta sections are excluded: "When to use",
  "Available connectors", "Websites", "Alternatives", "References",
  "Skill routing", and worked examples ("Worked example …").
- `grep_patterns` — code tokens in backticks + identifiers/patterns from
  the text (function calls, `wp_*` hooks, tool names like `nuclei`).
  File paths and generic words (`echo`, `print`) are dropped.
- `probe_hints` — the subset of the checklist that mentions
  payload/curl/marker/trigger/browser, or "prove/proof" tied to a
  lab/payload.
- `bug_classes` — mapped manually per skill from its content and section
  headings, aligned with the `attack_matrix.json` vocabulary.

Extraction script (one-off, not part of the tool): `/tmp/extract_skills.py`
— if that file is gone, rewrite it from the rules above.

## Using it from code

```python
from wpaudit.skills import list_skills, get_skill, skills_for_bug_class, skills_for_vector

list_skills()                          # 35 summary entries from the index
get_skill("patchstack-bug-bounty")     # full dict for one skill
skills_for_bug_class("stored-xss")    # skills relevant to a bug class
skills_for_vector("so-admin-render")  # relevant skills via attack_matrix.json
```

## Adding a new skill

1. Add a directory `~/workspace/custom-skills/<skill-id>/` with a `SKILL.md`
   following the same template (a `#` title, an opening paragraph, a
   `## The rules that never change` section, bullet-pointed tactics
   sections).
2. Create `data/skills/<skill-id>.json` following the schema above
   (extract using the "How skills are encoded" rules, don't copy raw).
3. Add an entry to `skills_index.json` and bump `count`.
4. If that skill has a new bug class, use the same kebab-case name as
   `bug_classes` in `attack_matrix.json` if there is a matching one.
5. Test: `python3 -c "from wpaudit.skills import list_skills; ..."`
   from another cwd (e.g. `/tmp`) — data paths are relative to the package.

## Notes

- **The original SKILL.md is still the complete source.** The JSON here
  is only a machine-readable summary; details, examples, and web
  references stay in `~/workspace/custom-skills/<skill-id>/SKILL.md`.
- **Lab-only framing:** `wp-audit` is a lab tool. Offensive as well as
  defensive content from the skills is in scope as code/data, and all
  dynamic probes may only run against the local lab
  (`127.0.0.1`/`localhost`/`::1`) — see `ARCHITECTURE.md`.
- Platform skills (`patchstack`, `hackerone`, `intigriti`, `bugcrowd`)
  still keep their platform rules in `key_rules`, but there is no
  "HackerOne-strict"-style filter here: this is lab data, not a report
  draft.
