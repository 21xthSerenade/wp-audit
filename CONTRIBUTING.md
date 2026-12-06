# Contributing ke wp-audit

Repo ini PUBLIC. Kontribusi paling berharga adalah **pengetahuan audit
baru sebagai file data** — tidak perlu bisa menulis kode Python untuk
menambah vektor, probe, atau profil plugin.

## Cara menambah pengetahuan tanpa kode

Semua pengetahuan audit tinggal di `data/` sebagai JSON. Ikuti format
yang sudah ada (lihat file-nya, tiap objek punya field yang sama).

### 1. Vektor serangan baru — `data/attack_matrix.json`

Satu vektor = satu objek JSON:

```json
{
  "id": "rest-method-role-matrix",
  "category": "api",
  "title": "REST method x role matrix",
  "roles_in_scope": ["unauthenticated", "subscriber", "customer"],
  "mvdp_only": false,
  "never_submit": false,
  "hypothesis": "Plugin mengunci GET tapi lupa PUT/DELETE pada route yang sama.",
  "guard": "permission_callback memeriksa capability/metode.",
  "missing_condition": "Route tanpa permission_callback atau callback yang tidak memeriksa metode.",
  "variant": "Uji tiap route dengan GET/POST/PUT/PATCH/DELETE x tiap role.",
  "probe_ids": ["rest-matrix-get", "rest-matrix-post", "rest-matrix-put", "rest-matrix-delete"]
}
```

Aturan:
- `id` unik, huruf kecil + strip (kebab-case).
- `roles_in_scope` hanya dari: `unauthenticated`, `subscriber`,
  `customer`. Bila vektor butuh Contributor+, set `mvdp_only: true`
  dan jelaskan di `notes` — tool akan melabelinya OUT-OF-SCOPE, bukan
  menjadikannya finding submittable.
- `never_submit: true` bila kelas ini selalu ditolak Patchstack
  (mis. open redirect murni).
- Vektor yang baru didesain tapi belum diimplementasikan: tambah
  `"status": "planned"` — jangan pura-pura sudah jadi.
- Field `"_notes"` bebas dipakai untuk komentar.

### 2. Probe dinamis baru — `data/probe_library.json`

Satu probe = satu curl. Jangan menulis script multi-payload.

```json
{
  "id": "rest-matrix-put",
  "title": "REST route: PUT sebagai Subscriber",
  "class": "rest",
  "vector_id": "rest-method-role-matrix",
  "method": "PUT",
  "role": "subscriber",
  "auth": "cookie:subscriber",
  "url_template": "{lab}/wp-json/<route>",
  "expected_status": 401,
  "expected_marker": "",
  "vulnerable_marker": "",
  "cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
  "scope": "in-scope",
  "control": {
    "id": "rest-matrix-put-ctrl",
    "title": "Kontrol: PUT sebagai admin harus 200",
    "method": "PUT",
    "role": "admin",
    "url_template": "{lab}/wp-json/<route>",
    "expected_status": 200
  },
  "notes": "Ganti <route> dengan route target. Bila admin 200 tapi Subscriber juga 200 tanpa marker, verdict inconclusive — baca body manual."
}
```

Fitur lanjutan (opsional, engine sudah mendukung):
- `depends_on`: ["probe-id-lain"] — chaining DSL: probe ini jalan
  setelah probe yang dirujuk, dan bisa memakai variabel yang
  diekstrak probe sebelumnya (`extract` + `{variabel}` di
  `url_template` / `data`).
- `extract`: "nama_variabel" — ambil nilai dari respons (mis. nonce)
  untuk langkah berikutnya.
- `positive_control` + `negative_control`: dua kontrol terstruktur —
  finding TIDAK jadi CONFIRMED bila salah satu kontrol gagal.
- `data`: body POST (mendukung placeholder `{variabel}` dari chaining).

### 3. Profil tipe plugin baru — `data/plugin_profiles.json`

```json
{
  "form": {
    "keywords": ["form", "contact", "survey"],
    "priority_vectors": ["ac-mass-assignment", "file-upload-bypass", "xss-stored"]
  }
}
```

### 4. Pola statis baru — `data/patterns.json`

Satu pola = `id`, `kind` (`sink` / `entry-point` / `guard`),
`regex` (Python re, hati-hati dengan catastrophic backtracking),
dan catatan guard yang dicari.

### 5. Rule semgrep baru — `data/semgrep-wp.yml`

Ikuti format rule yang sudah ada (id `wp-<nama>`, `patterns`,
`message`, `severity`, `metadata` dengan `category` + `cwe`).
Uji dengan: `semgrep --config data/semgrep-wp.yml --json <dir-plugin>`.

## Cara menambah kode

- Python **3.8+ stdlib saja** — tanpa dependensi eksternal.
- Komentar Bahasa Indonesia di bagian yang menjelaskan taktik
  (supaya pembaca belajar dari kode); log verbose memakai simple
  English.
- Satu modul = satu tanggung jawab (lihat `ARCHITECTURE.md` untuk
  kontrak antar modul: file JSON antar tahap, skema finding).
- Jangan ubah perilaku modul lain; tambah fungsi baru, jangan
  menulis ulang fungsi yang sudah ada tanpa alasan.
- Stage 3 (tool eksternal) hanya boleh menghasilkan **leads**, tidak
  pernah findings — aturan ini tidak boleh dilonggarkan.
- Dynamic probe hanya boleh jalan ke **localhost** — safety lock di
  `probes.py` / `lab.py` / `stage3.py` tidak boleh dilewati diam-diam.
- Jangan commit secret apa pun (token, password asli, kunci).
  Password dummy lab hanya di `config.py` dan jelas ditandai LAB-ONLY.

## Cara menguji perubahan

```sh
# Semua modul harus compile
python3 -m py_compile wpaudit/*.py

# Static-only (tanpa lab) — plugin kecil
./wp-audit --static-only hello-dolly

# Diff dua versi
./wp-audit diff hello-dolly 1.6 1.7.2

# Selftest (lab + telegram akan SKIP/FAIL bila tidak ada — itu normal di VM)
./wp-audit selftest

# Queue dua target static-only
./wp-audit queue run hello-dolly,akismet --static-only --force
```

Bila mengubah CLI, perbarui `--help` dan README. Bila mengubah skema
finding / JSON antar tahap, perbarui `ARCHITECTURE.md`.

## Melaporkan bug / minta fitur

Buka issue di GitHub dengan: perintah yang dijalankan, output
lengkap (termasuk `progress.log` bila ada), versi tool
(`wp-audit --version`), dan lingkungan (proot Ubuntu / Termux / VM).
Jangan sertakan token, password, atau data lab pribadi.
