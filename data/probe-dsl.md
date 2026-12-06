# Probe DSL — chaining, control pair, differential

Dokumentasi format probe lanjutan wp-audit (spec update #6, 2026-12-06).
Semua field di bawah ini **opsional** — probe lama tanpa field baru jalan
persis seperti sebelumnya. Bahasa: Bahasa Indonesia. Scope: Patchstack
WordPress, peran dinamis Unauthenticated / Subscriber / Customer saja,
lab-only, satu curl per probe.

## 1. Chaining DSL — probe berantai

Satu probe boleh memakai hasil probe lain. Tiga field:

| Field | Arti |
|---|---|
| `depends_on` | id probe lain (string) atau list id. Probe ini baru jalan setelah dependensinya selesai. |
| `variables` | dict `nama_var → {"from_probe": id, "extract": regex, "from": "body" \| "headers"}`. Nilai diekstrak dari hasil probe sumber. |
| `sets` | list nama variabel yang dihasilkan probe ini (dokumentasi — nilai sebenarnya diekstrak via `variables` di probe berikutnya). |

Placeholder `{nama_var}` bisa dipakai di `url_template`, `data`, dan
`headers` probe berikutnya — diganti dengan nilai hasil ekstraksi.

### Aturan regex

- `extract` adalah regex Python (`re`) dengan **tepat satu grup tangkap**,
  mis. `nonce=([a-z0-9]+)`. Grup pertama (`group(1)`) yang diambil.
- Regex tanpa grup tangkap, regex tidak valid, atau regex yang tidak cocok
  di body/header sumber = **gagal**. Probe yang variabelnya gagal
  diekstrak **dilewati** (verdict `skipped` + note jelas), **BUKAN ditebak**.
- `from: "body"` memakai body penuh respons probe sumber; `from: "headers"`
  memakai header respons (probe sumber otomatis dijalankan dengan
  perekaman header).

### Urutan

`run_plan` mengurutkan plan mengikuti `depends_on` (topological stabil —
urutan asli dipertahankan sebisa mungkin). Bila ada **siklus**
(A depends_on B, B depends_on A) atau dependensi merujuk probe yang tidak
ada di plan, probe itu dilewati (verdict `skipped` + note).

### Contoh lengkap — nonce harvest lalu pakai nonce

```json
[
  {
    "id": "harvest-nonce",
    "title": "Panen _wpnonce dari halaman setting (Subscriber)",
    "method": "GET",
    "url_template": "{lab}/wp-admin/admin.php?page=target-settings",
    "role": "subscriber",
    "auth": "cookie:subscriber",
    "expected_status": 200,
    "sets": ["target_nonce"]
  },
  {
    "id": "use-nonce",
    "title": "Pakai nonce hasil panen untuk aksi plugin",
    "method": "POST",
    "url_template": "{lab}/wp-admin/admin-post.php",
    "data": "action=target_action&_wpnonce={target_nonce}",
    "role": "subscriber",
    "auth": "cookie:subscriber",
    "expected_status": 403,
    "vulnerable_marker": "target_action_ok",
    "depends_on": "harvest-nonce",
    "variables": {
      "target_nonce": {
        "from_probe": "harvest-nonce",
        "extract": "_wpnonce=([a-f0-9]{10,})",
        "from": "body"
      }
    }
  }
]
```

Contoh siap pakai lainnya: `data/probe_chains.json` (2 chain: nonce-harvest
→ pakai nonce; create object → modify → verify tanpa login).

## 2. Control pair — positive + negative

Probe boleh mendeklarasikan kedua kontrol ini:

```json
"positive_control": {"role": "admin", "expected_status": 200},
"negative_control": {"role": "unauthenticated", "expected_status": 403}
```

Artinya:

- **Positive control** — role yang *seharusnya bisa* (biasanya `admin`)
  menjalankan request yang sama dan *harus* mendapat status yang
  diharapkan (biasanya 200). Bila admin saja gagal, endpoint/fixture-nya
  yang rusak, bukan buktinya.
- **Negative control** — role yang *seharusnya tidak bisa* (biasanya
  `unauthenticated`) menjalankan request yang sama dan *harus* diblokir
  (biasanya 401/403).

### Aturan verdict (WAJIB)

- Bila probe mendeklarasikan **keduanya**, `run_probe`/`run_plan`
  **HARUS** menjalankan kedua kontrol itu (satu curl tiap kontrol, memakai
  jar role masing-masing dari argumen `cookies`) **SETELAH** probe utama.
- Verdict `CONFIRMED` **hanya dipertahankan** bila positive control
  **LULUS** (status sesuai expected) **DAN** negative control **LULUS**
  (diblokir sesuai expected).
- Bila salah satu kontrol gagal → verdict turun jadi `inconclusive` +
  note `control pair gagal — jangan klaim finding`.
- Hasil kontrol disimpan di `result["controls"]`:

```json
"controls": {
  "positive": {"role": "admin", "expected_status": 200,
               "status_code": 200, "passed": true, "note": "",
               "raw_request": "curl ..."},
  "negative": {"role": "unauthenticated", "expected_status": 403,
               "status_code": 403, "passed": true, "note": "",
               "raw_request": "curl ..."}
}
```

- Bila probe **TIDAK** mendeklarasikan kontrol, perilaku lama tetap
  (`CONFIRMED` dari status + marker saja) — tapi `note` mencatat
  `tanpa control pair`, supaya pembaca tahu bukti itu belum dikontrol.
- Bila cookie jar untuk role kontrol tidak tersedia di `cookies`,
  kontrol itu dicatat `passed: false` + note `cookie jar tidak tersedia`
  (bukan diam-diam dilewati) — dan `CONFIRMED` tetap turun jadi
  `inconclusive`.

Perhatian: kontrol menjalankan **request yang sama** seperti probe utama
(metode, URL, data, header sama, hanya cookie-nya beda). Untuk probe POST
yang menimbulkan efek (membuat/mengubah data), kontrol ikut menimbulkan
efek yang sama — pakai data dummy lab dan bersihkan fixture setelahnya.

## 3. Differential probing — bandingkan dua role

Probe boleh mendeklarasikan:

```json
"differential_roles": ["unauthenticated", "subscriber"]
```

`run_plan` menjalankan probe itu via `run_differential(lab_url, probe,
cookies, context)` — request yang sama dijalankan sebagai kedua role,
lalu status + body dibandingkan. Hasilnya tetap **satu entri** di
`results` (dynamic.json) dengan verdict yang sama + field `differential`:

```json
"differential": {
  "role_a": "unauthenticated", "role_b": "subscriber",
  "low_role": "unauthenticated", "high_role": "subscriber",
  "status_a": 200, "status_b": 200,
  "body_diff": true,
  "leaked_markers": ["WP-AUDIT-CANARY-PRIVATE"],
  "verdict": "CONFIRMED",
  "note": "..."
}
```

Peran "rendah" vs "tinggi" ditentukan peringkat hak akses:
`unauthenticated (0) < subscriber/customer (1) < contributor (2) <
author (3) < editor (4) < admin (5)`.

### Aturan verdict differential

Peran penyerang = `role` probe itu sendiri (bila ada di pasangan, kalau
tidak: peran yang peringkatnya lebih tinggi). Peran pembanding = peran
satunya lagi.

| Kondisi | Verdict |
|---|---|
| marker terlihat oleh peran penyerang, **tidak** oleh peran pembanding | `CONFIRMED` + `leaked_markers: [marker]` (disclosure ke peran rendah terbukti, dan bukan publik) |
| marker terlihat oleh peran penyerang **dan** peran pembanding yang peringkatnya **lebih tinggi** (mis. admin) | `CONFIRMED` + `leaked_markers: [marker]` (konten istimewa bocor ke peran rendah) |
| marker terlihat oleh kedua role dan peran pembanding peringkatnya **lebih rendah** (mis. unauthenticated juga melihatnya) | `inconclusive` (konten kemungkinan memang publik) |
| marker tidak terlihat oleh peran penyerang | `closed` |
| probe **tanpa** `vulnerable_marker` | `inconclusive` + note (perbedaan body saja bukan bukti kebocoran) |
| cookie jar salah satu role tidak tersedia | `inconclusive` + note |

## 4. Daftar field baru (ringkas)

| Field | Tempat | Contoh |
|---|---|---|
| `depends_on` | probe | `"harvest-nonce"` atau `["a", "b"]` |
| `variables` | probe | `{"nonce": {"from_probe": "a", "extract": "nonce=([a-z0-9]+)", "from": "body"}}` |
| `sets` | probe | `["nonce"]` |
| `positive_control` | probe | `{"role": "admin", "expected_status": 200}` |
| `negative_control` | probe | `{"role": "unauthenticated", "expected_status": 403}` |
| `differential_roles` | probe | `["unauthenticated", "subscriber"]` |
| `controls` | hasil probe | lihat §2 |
| `differential` | hasil probe | lihat §3 |
| `variables_used` | hasil probe | `{"nonce": "abc123"}` |

## 5. Aturan emas

1. **Tanpa kedua kontrol lulus → bukan finding.** `CONFIRMED` tanpa
   control pair yang lulus harus turun jadi `inconclusive`.
2. **Variabel gagal diekstrak → skip, bukan tebak.** Jangan isi nilai
   karangan supaya probe "jalan".
3. **Satu curl per panggilan.** Kontrol dan differential masing-masing
   satu curl; jangan pernah membungkus banyak request dalam satu script.
4. **Lab-only, dummy data.** Semua URL harus localhost; semua akun dan
   konten dummy.
