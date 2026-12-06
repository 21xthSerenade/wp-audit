# Skills — 35 custom skill sebagai data

Ringkasan actionable dari 35 custom skill di `~/workspace/custom-skills/`,
dikodekan sebagai JSON supaya `wp-audit` bisa memakainya tanpa AI dan
tanpa membaca SKILL.md mentah saat jalan.

## Isi direktori

- `<skill-id>.json` — satu file per skill (35 file).
- `skills_index.json` — `{count, skills: [{id, name, category, file, summary}]}`.
- `README.md` — file ini.

## Skema tiap `<skill-id>.json`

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

Kategori: `bug-bounty` (21), `red-team` (4), `blue-team` (5),
`it-security` (2), `threat-intel` (2), `methodology` (1).
Kosakata `bug_classes` selaras dengan `bug_classes` di
`../attack_matrix.json` bila memungkinkan, ditambah kelas spesifik skill
(mis. `reflected-xss`, `ssti`, `kerberoasting`).

## Cara skill dikodekan

Ini **ringkasan actionable, bukan salinan mentah** SKILL.md:

- `purpose` — paragraf pembuka SKILL.md, dipotong jadi 1–2 kalimat.
- `key_rules` — bullet dari seksi "The rules that never change"
  (atau "The hunt rules that never change" di patchstack).
- `checklists` — bullet dari semua seksi taktik ("Hunt …", "Prove …",
  "Bypass …", dst). Seksi meta tidak ikut: "When to use", "Available
  connectors", "Websites", "Alternatives", "References", "Skill routing",
  dan contoh kerja ("Worked example …").
- `grep_patterns` — token kode dalam backtick + identifier/pola dari
  teks (pemanggilan fungsi, `wp_*` hook, nama tool seperti `nuclei`).
  Path file dan kata generik (`echo`, `print`) dibuang.
- `probe_hints` — subset checklist yang menyebut payload/curl/marker/
  trigger/browser, atau "prove/proof" yang dikaitkan dengan lab/payload.
- `bug_classes` — dipetakan manual per skill dari isi dan heading
  seksinya, selaras dengan kosakata `attack_matrix.json`.

Skrip ekstraksi (sekali jalan, bukan bagian dari tool): `/tmp/extract_skills.py`
— bila file itu sudah hilang, tulis ulang dari aturan di atas.

## Cara memakai dari kode

```python
from wpaudit.skills import list_skills, get_skill, skills_for_bug_class, skills_for_vector

list_skills()                          # 35 entri ringkas dari index
get_skill("patchstack-bug-bounty")     # dict lengkap satu skill
skills_for_bug_class("stored-xss")    # skill yang relevan untuk kelas bug
skills_for_vector("so-admin-render")  # skill relevan via attack_matrix.json
```

## Cara menambah skill baru

1. Tambah direktori `~/workspace/custom-skills/<skill-id>/` dengan `SKILL.md`
   mengikuti template yang sama (judul `#`, paragraf pembuka, seksi
   `## The rules that never change`, seksi-seksi taktik ber-bullet).
2. Buat `data/skills/<skill-id>.json` mengikuti skema di atas
   (ekstrak dengan aturan "Cara skill dikodekan", jangan salin mentah).
3. Tambah entri ke `skills_index.json` dan naikkan `count`.
4. Bila skill itu punya kelas bug baru, pakai nama kebab-case yang sama
   dengan `bug_classes` di `attack_matrix.json` bila ada padanannya.
5. Uji: `python3 -c "from wpaudit.skills import list_skills; ..."`
   dari cwd lain (mis. `/tmp`) — path data relatif terhadap paket.

## Catatan

- **SKILL.md asli tetap sumber lengkapnya.** JSON di sini hanya
  ringkasan yang bisa dibaca mesin; detail, contoh, dan referensi web
  tetap ada di `~/workspace/custom-skills/<skill-id>/SKILL.md`.
- **Framing lab-only:** `wp-audit` adalah tool lab. Konten ofensif
  maupun defensif dari skill termasuk dalam scope sebagai kode/data,
  dan semua probe dinamis hanya boleh jalan ke lab lokal
  (`127.0.0.1`/`localhost`/`::1`) — lihat `ARCHITECTURE.md`.
- Skill platform (`patchstack`, `hackerone`, `intigriti`, `bugcrowd`)
  tetap menyimpan aturan platformnya di `key_rules`, tapi tidak ada
  filter gaya "HackerOne-strict" di sini: ini data lab, bukan draf
  laporan.
