# wp-audit

Audit WordPress plugin / tema yang **deterministik, tanpa AI, tanpa API key
wajib** — semua pengetahuan audit tertanam sebagai kode + file data lokal.
Dibangun supaya audit bisa jalan kapan pun, tanpa bergantung pada
asisten AI — semua pengetahuan audit tertanam sebagai kode + file
data lokal.

Satu perintah menjalankan alur penuh:

```
wp-audit <slug>   # fetch → statis → dinamis (lab) → vonis → laporan
```

Hasilnya: `fetch.json`, `static.json`, `dynamic.json`, `verdict.json`,
`report.md`, dan `audit.json` di `audits/<slug>-<version>/`. Bila ada
temuan, hasil per finding ditulis ke `results-<slug>/` (lihat
[Struktur folder hasil](#struktur-folder-hasil)). Temuan yang lolos
strict gate dibuatkan **draf** laporan Patchstack — draf saja: submit
tetap manual dan wajib disetujui Arief. Tool ini **tidak pernah submit
sendiri**, tidak pernah menghubungi vendor, dan tidak pernah menyentuh
situs live.

Repo ini **PUBLIC** (disetujui Arief 2026-12-06).

## Runtime: Ubuntu proot di HP (utama), Termux + VM (fallback)

Runtime utama adalah **Ubuntu via proot-distro di HP** — lebih dekat ke
Kali daripada Termux biasa. Termux tetap dijaga hidup (wakelock, kunci
di recent apps, baterai unrestricted) karena proot berjalan di atasnya,
dan lab WordPress tetap tinggal di home Termux
(`/data/data/com.termux/files/home/wordpress`, terlihat dari dalam
proot). Skrip mendeteksi lingkungannya sendiri (proot Ubuntu vs Termux
vs VM) dan menyesuaikan path/perintah. Python 3 adalah bahasa
orkestrator di semua lingkungan (stdlib saja, tanpa dependensi).

## Instalasi

### One-line installer (paling cepat)

```sh
curl -fsSL https://raw.githubusercontent.com/21xthSerenade/wp-audit/main/scripts/install.sh | bash
```

Installer (`scripts/install.sh`) mendeteksi proot Ubuntu / Termux /
VM, memeriksa python3 + git, clone (atau update) repo ke `~/wp-audit`,
symlink `wp-audit` ke `~/bin`, lalu menjalankan
`scripts/install-tools.sh --check` (cek saja — tool tidak
diinstal otomatis; tambah `--with-tools` untuk instal penuh).
Aman: tanpa token hardcoded, `set -euo pipefail`, dan minta
konfirmasi sebelum menimpa instalasi lama. Setelah itu:

```sh
wp-audit init     # wizard setup pertama kali (lab, Telegram, severity, WPScan)
wp-audit lab up   # hidupkan lab (OK! bila sudah jalan)
```

### Ubuntu proot di HP (utama, manual)

```sh
# Di dalam proot Ubuntu:
proot-distro login ubuntu

# 1. Paket dasar
apt update && apt install -y python3 git curl unzip

# 2. Clone repo
git clone https://github.com/21xthSerenade/wp-audit.git ~/wp-audit
cd ~/wp-audit

# 3. Buat executable
chmod +x wp-audit lab/lab-up.sh scripts/install-tools.sh

# 4. Symlink supaya bisa dipanggil dari mana saja
mkdir -p ~/bin
ln -sf ~/wp-audit/wp-audit ~/bin/wp-audit

# 5. Hidupkan lab WordPress lokal (MariaDB + PHP server).
#    Idempotent: bila lab sudah jalan, ia hanya mencetak OK!
bash lab/lab-up.sh
#    atau, setelah symlink aktif:
wp-audit lab up
```

### Termux biasa (fallback)

```sh
pkg update && pkg install -y python git
git clone https://github.com/21xthSerenade/wp-audit.git ~/wp-audit
cd ~/wp-audit
chmod +x wp-audit lab/lab-up.sh
bash lab/lab-up.sh
```

### Linux (pengembangan)

```sh
git clone https://github.com/21xthSerenade/wp-audit.git ~/wp-audit
cd ~/wp-audit
chmod +x wp-audit lab/lab-up.sh
```

Di mesin Linux tanpa lab lokal, jalankan hanya perintah yang tidak
butuh lab (`--help`, `--version`, `--dry-run`, `doctor`, `settings`).
Audit dinamis butuh lab WordPress lokal — jalankan `lab/lab-up.sh`
atau `wp-audit lab up` di mesin yang sama dengan labnya.

### Tool eksternal (opsional, Stage 3)

```sh
bash scripts/install-tools.sh
```

Menginstal tool gaya Kali yang mendukung hunting WP: ffuf, sqlmap,
wpscan, nuclei (+ template), nikto, dirsearch, nmap, whatweb, wafw00f,
gobuster, dan lainnya. Skrip mendeteksi lingkungan (proot Ubuntu /
Termux / VM), memakai apt di Ubuntu, idempotent (melewati tool yang
sudah ada, mencetak `OK!` per tool), dan merangkum apa yang
terinstal / dilewati / gagal. **Tidak ada repo Kali yang ditambahkan
ke Ubuntu** (merusak dependensi) — tool yang hanya ada di Kali
dilewati dan dicatat alasannya. Semua tool lab-only.

## Lab: check → install → verify → start

`lab/lab-up.sh` (juga `wp-audit lab up` / `wp-audit lab setup`) adalah
bootstrap lengkap, bukan cuma starter:

1. **CHECK** — periksa tiap komponen dan cetak statusnya: PHP (versi +
   ekstensi curl, mysqli, zip, mbstring, xml, gd), MariaDB/MySQL
   server (di lab ini MySQL = MariaDB server 13.x; mariadb-server
   menyediakan perintah mysql — diperlakukan sebagai satu komponen,
   tapi dilaporkan dua namanya), WordPress (~/wordpress ada +
   wp-config.php + HTTP 200), wp-cli (opsional). Komponen yang hilang
   dicetak `Not installed` — **tidak pernah** dicetak OK!.
2. **INSTALL** — instal semua yang hilang (apt/pkg sesuai lingkungan:
   php + ekstensi, mariadb-server, wp-cli phar, lalu WordPress sendiri
   — unduh WP terbaru, buat database + user DB, tulis wp-config.php,
   jalankan core install dengan kredensial admin dummy yang jelas
   ditandai lab-only). Idempotent: yang sudah ada dilewati.
3. **VERIFY** — cek ulang semua komponen setelah instalasi; hanya bila
   SEMUA terinstal DAN berjalan, cetak `OK!` per komponen dan
   `Lab ready OK!`. Bila ada yang masih gagal, cetak persis komponen
   mana yang gagal dan perintah/log yang harus diperiksa — tidak
   pernah mencetak OK! untuk komponen yang gagal.
4. **START** — jalankan stack (mysqld_safe + `php -S 127.0.0.1:8080`,
   tanpa systemd di proot), dengan `OK!` per service bila sudah jalan.

```sh
wp-audit lab up        # check → install → verify → start
wp-audit lab setup     # sama dengan lab up
wp-audit lab status    # cek saja, tanpa menyalakan apa pun
bash lab/lab-up.sh check    # hanya langkah CHECK
bash lab/lab-up.sh --dry-run  # lihat rencana tanpa eksekusi
wp-audit lab doctor    # diagnosa lab + daftar perbaikan (fix-it list)
wp-audit lab snapshot  # snapshot DB + uploads lab sebelum audit
wp-audit lab restore   # kembalikan lab ke snapshot (lab tetap bersih)
```

## Contoh penggunaan

### Menu interaktif (tanpa argumen)

Jalankan `wp-audit` tanpa argumen di terminal interaktif untuk
membuka menu (banner ASCII-art "WP-AUDIT" + blok info + menu 9 item):

```
>  1) Audit Plugin/Theme       [start a new audit]
   2) Hunt Shortlist           [auto-build targets]
   3) Queue                    [run many targets]
   4) Results & Ledger         [findings & parked]
   5) Lab                      [up / status / doctor]
   6) Stats Audit              [audit scoreboard]
   7) Settings                 [toggles & language]
   8) Help                     [usage & guides]
   9) Quit                     [exit]
```

- Navigasi: `↑`/`↓` pindah, `Enter` pilih, `←`/`Backspace`/`Esc`
  kembali, `q` keluar, tombol angka 1–9 sebagai jalan pintas.
- Terminal dibersihkan penuh (layar + scrollback) setiap kali
  pindah menu. Banner menyesuaikan lebar terminal (font besar
  ≥120 kolom, sedang 80–119, compact <80) dengan margin 4 spasi
  di kiri dan kanan.
- **Blok info** di bawah banner menampilkan info tool lengkap
  (versi, jumlah tool/probe/exploit/payload/taktik/vektor, author,
  repo, status lab, audit + temuan, pengaturan, status Telegram,
  sesi aktif) — semua angka dihitung LANGSUNG dari file data saat
  startup (bukan hardcode), satu kolom, `Key : Value` dengan semua
  `:` sejajar vertikal.
- Palet warna: putih (teks), hijau (OK!/bersih), kuning (peringatan),
  merah (error/High–Critical), teal (aksen + highlight pilihan).
- Bukan tty (piped/scripted)? Menu menolak dengan pesan — pakai
  subcommand di bawah ini. Self-test CLI headless (render semua
  menu di 80x24 + 120x40, tanpa eksekusi): `wp-audit doctor`.

```sh
# Audit plugin penuh (fetch + statis + dinamis + vonis + laporan)
wp-audit redirection

# Audit tema (alur sama, sumber data tema)
wp-audit theme twentytwentyfive

# Static-only — tanpa fase dinamis, tanpa lab
wp-audit --static-only redirection

# Rencana audit tanpa eksekusi apa pun (untuk belajar / review)
wp-audit --dry-run redirection

# Mode tenang (log hanya ke file, bukan ke layar)
wp-audit --quiet redirection

# Lihat semua audit yang pernah dijalankan
wp-audit list

# Semua audit lama untuk satu plugin (vonis + tanggal)
wp-audit history redirection

# Cek ulang audit lama: freshness + duplicate check, lalu perbarui verdict
wp-audit --recheck redirection

# Lanjutkan audit yang terputus (tunnel putus / Termux mati)
wp-audit resume redirection

# Antrean: banyak target, tetap satu-per-satu berurutan, resumable
wp-audit queue redirection,tablepress,duplicate-post --static-only
wp-audit queue plan redirection,tablepress   # lihat rencana saja

# Patch-diff: bandingkan dua versi, sorot perubahan keamanan
wp-audit diff hello-dolly 1.6 1.7.2

# CVSS builder: pilih metrik, dapatkan vector + skor + hasil strict gate
wp-audit cvss --vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
wp-audit cvss   # interaktif

# Retest: uji ulang probe audit lama terhadap versi baru (pola URE F1+B-5)
wp-audit retest redirection audits/redirection-5.10.1

# CVE re-test: verifikasi perbaikan CVE historis di kode + probe ulang
wp-audit cve-retest redirection

# Replay: jalankan ulang perintah PoC dari folder finding
wp-audit replay audits/results-akismet/low/S1

# Ledger (temuan yang diparkir)
wp-audit ledger
wp-audit ledger show 6

# Hunt shortlist SEPI (installs, Patchstack count, jebakan changelog)
wp-audit hunt

# Scoreboard pribadi (audit, temuan per severity, parkir, kredit changelog)
wp-audit stats

# Portfolio: semua temuan lab-confirmed + kredit changelog dalam satu file
wp-audit portfolio

# Vendor disclosure draft (jalur Zephyr: email, saran fix, 90 hari, kredit)
wp-audit disclose redirection audits/redirection-5.10.1

# Cek diri: instalasi, dependensi, tool, lab, telegram
wp-audit selftest

# Notifikasi: uji kirim pesan Telegram (pesan tes auto-hapus)
wp-audit telegram test

# Lab
wp-audit lab up        # hidupkan lab (idempotent, print OK! bila sudah jalan)
wp-audit lab status    # cek lab tanpa menyalakan apa pun
wp-audit lab doctor    # diagnosa + fix-it list

# Pengaturan (severity focus, bahasa, rate limit, auto-delete)
wp-audit settings            # menu interaktif
wp-audit settings show       # lihat pengaturan aktif
wp-audit settings set low off
wp-audit settings set language id
wp-audit settings set no_rate_limit on
wp-audit settings set autodelete 60
wp-audit settings reset      # kembali ke default repo (semua severity ON)

# Setup pertama kali (wizard interaktif)
wp-audit init

# Self-update dari GitHub + refresh data
wp-audit update

# Shell completions
wp-audit completions bash
wp-audit completions zsh

# Bersihkan artefak lama / backup state
wp-audit clean --dry-run
wp-audit clean --older-than 30
wp-audit backup

# Watchlist kandidat lemah (re-test saat versi baru rilis)
wp-audit watchlist add duplicate-post "W1: check-changes diff"
wp-audit watchlist check
wp-audit watchlist list

# Bisection: cari versi tempat bug diperkenalkan
wp-audit bisect akismet S3

# CVE-to-probe: probe turunan CVE historis
wp-audit cve-probes akismet

# Autopilot: hunt -> queue -> audit 4 tahap -> retest -> notifikasi
wp-audit autopilot --category high --count 5

# Digest harian (ringkasan hunt — bisa dijadwalkan via cron)
wp-audit digest

# Guard DB: tandai false-positive supaya re-audit melewatinya
wp-audit guard learn akismet S1 "false positive: $wpdb->prepare() aman"
wp-audit guard list akismet

# Kredit changelog (vendor disclosure / changelog credit)
wp-audit credit add user-role-editor 4.68.1 "B-5 fixed, credited 21xthSerenade"
wp-audit credit list

# Hasil masif (SQLite): hanya respons "interesting" yang disimpan
wp-audit results --show interesting
wp-audit results --show interesting --slug akismet

# Mode offline (hanya data cache, tanpa jaringan) + batas waktu
wp-audit --offline akismet
wp-audit --max-time 30m akismet

# Budget taktik (mutation engine, range 1-99.999; default 50.000)
wp-audit --tactics 20000 akismet
wp-audit --tactics max akismet

# Hotspot map (file/fungsi paling berisiko, terpanas duluan)
wp-audit hotspots akismet

# Audit-diff: bandingkan dua audit plugin yang sama (apa yang fixed/baru)
wp-audit diff-audit akismet 5.7.2 5.7.3

# Evidence vault: bukti mentah (raw probe response, gzip) per finding
wp-audit vault list akismet
wp-audit vault list akismet --finding S1

# HackerOne readiness: cek kesiapan sebelum draf laporan H1
wp-audit h1-ready audits/results-akismet/low/S1
wp-audit h1-ready akismet S1 --program automattic

# Bounty estimator (ESTIMASI saja, bukan janji payout)
wp-audit bounty automattic medium
wp-audit bounty gitlab critical --cvss 9.8

# Hotspot map sudah di atas; changelog mining + silent-fix hunter:
wp-audit changelog akismet

# Cross-plugin learning: profil DNA plugin + keluarga taktik prioritas
wp-audit dna akismet

# Sesi audit bernama (mengelompokkan banyak target + catatan, resumable)
wp-audit session start round-7 google-site-kit duplicate-post
wp-audit session list
wp-audit session resume round-7
wp-audit note akismet "W1 lemah, re-test saat 5.7.3 rilis"
wp-audit note --list

# P2 (stub v1.1 — perintahnya menjawab dengan desain, bukan hasil palsu):
wp-audit todo
wp-audit sync export wp-audit-state.tar.gz
wp-audit skillgap akismet
wp-audit pdf report audits/results-akismet/low/S1

# Probe destruktif (delete/overwrite) diblokir secara default;
# hanya jalan di lab dengan flag eksplisit:
wp-audit --allow-destructive akismet

# Opsi umum
wp-audit redirection --out audits/redirection-5.10.1/
wp-audit redirection --lab-url http://127.0.0.1:8080
wp-audit redirection --severity medium+
wp-audit redirection --lang id
wp-audit --version
wp-audit --help
```

`--lab-url` **harus localhost** (`127.0.0.1`, `localhost`, `::1`) — URL
lain ditolak secara default. Host non-localhost butuh flag eksplisit
`--allow-remote-lab` **dan** konfirmasi interaktif (ketik YA) —
safety lock supaya tidak ada probe yang nyasar ke situs live.

### Alur & file antar-tahap

```
audits/<slug>-<version>/
  fetch.json      # metadata wordpress.org + Patchstack + CVE
  static.json     # temuan statis
  dynamic.json    # hasil probe (satu curl per probe, lab-only)
  stage3.json     # leads tool eksternal (BUKAN findings)
  verdict.json    # evaluasi strict gate (+ warnings + duplicate check)
  report.md       # laporan akhir
  audit-report-<version>.md  # salinan laporan dengan nama versi
  audit.json      # ringkasan lengkap audit (dibuat render_report)
  checkpoint.json # checkpoint resume (ditulis tiap tahap/langkah)
  probes.log      # perintah probe persis seperti dieksekusi
  progress.log    # log verbose langkah demi langkah (simple English)
```

### Empat tahap audit

Setiap audit berjalan dalam 4 tahap berurutan; tiap tahap mencatat
waktu + jumlahnya sendiri, dan laporan akhir punya ringkasan per tahap:

1. **Stage 1 — Static:** patch-diff, code audit, attack-vector matrix,
   hipotesis exploit, rencana probe.
2. **Stage 2 — Dynamic:** probe lab, satu curl sekali jalan.
3. **Stage 3 — External tools:** wpscan, nuclei, ffuf, sqlmap (bila
   dicurigai ada titik injeksi), semgrep — **hanya terhadap LAB**,
   dan hasilnya adalah **leads, bukan findings**. Setiap lead harus
   dikonfirmasi probe gaya Stage 2 sebelum jadi finding (Patchstack
   menolak laporan scanner-only).
4. **Stage 4 — Retest:** hanya bila ada finding — jalankan ulang probe
   finding untuk memastikan reprodusibilitas, lalu vonis akhir + draf.

### Struktur folder hasil

**`results-<slug>/` TIDAK dibuat saat audit mulai.** Ia dibuat HANYA
setelah audit selesai DAN hanya bila ada minimal satu finding — jadi
**tidak adanya folder berarti 0 finding (clean)**. Laporan audit
sendiri SELALU ada di direktori audit (`audits/<slug>-<version>/`),
terlepas dari ada tidaknya finding.

```
results-duplicate-post/
  low/
    W1/
      poc.md              # PoC executable, langkah single-curl
      documentation.md    # deskripsi, root cause, dampak, file:line
      manual-test.md      # panduan tes manual Bahasa Indonesia
      technique.md        # provenance: vector/probe/teknik/tool penemu
      patchstack-draft.md # draf SAJA — tool tidak pernah submit
  critical/
    S1/
      poc.md
      documentation.md
      manual-test.md
      technique.md
      patchstack-draft.md
```

Level severity: `low/`, `medium/`, `high/`, `critical/` dari skor CVSS,
dan `zero-day/` untuk temuan dengan flag Zero Day (bukan dari skor).
Dibangun oleh `report.render_finding_folders(audit_dir, findings)`.
Setiap finding yang dedup (bug class yang sama dari beberapa vektor
digabung jadi SATU finding) mencatat semua vektornya di technique.md.
Kutipan log verbose yang relevan ikut tertanam di documentation.md /
technique.md, jadi tiap folder level adalah bukti yang mandiri.

### Penegakan scope peran

Aturan peran ditegakkan di tiga tempat, bukan cuma di dokumentasi:

- **Probe dinamis** hanya memakai role **Unauthenticated, Subscriber,
  dan Customer**. Role Contributor hanya diuji bila plugin terkonfirmasi
  mVDP; Author / Editor / Admin tidak pernah dipakai sebagai penyerang.
- **Vonis** (`verdict.evaluate`) memeriksa role tiap finding terhadap
  `data/strict_gate.json` dan menambahkan peringatan out-of-scope
  otomatis: payment bypass, private-post disclosure, Contributor+
  tanpa mVDP, dan CVSS di bawah threshold.
- **Same-day duplicate check** (`verdict.duplicate_check`) query ulang
  Patchstack DB + feed CVE pada tanggal finalisasi; bila hasilnya
  `possible-duplicate`, keputusan **wajib turun jadi PARK** + peringatan.

Di luar itu: lab-only (localhost saja), satu curl per probe, satu
temuan per plugin, dan tidak ada submit tanpa persetujuan manual Arief.

## Notifikasi Telegram (utama) + Termux (fallback)

Telegram adalah kanal notifikasi yang bisa diandalkan; termux-notification
hanya fallback best-effort (mungkin jalan dari proot lewat path bin
Termux, tapi tidak bisa diandalkan di semua versi Android — gagal
diam-diam, tidak pernah memblokir audit).

**Setup (opsional, sekali saja):**

1. Buka Telegram, cari **@BotFather**, kirim `/newbot`, ikuti langkahnya
   sampai dapat **token** bot. Simpan token itu baik-baik.
2. Cari bot barumu di Telegram, kirim pesan apa saja (misal `hi`).
3. Ambil chat ID lewat `getUpdates` (ganti TOKEN dengan tokenmu):
   ```sh
   curl -s "https://api.telegram.org/botTOKEN/getUpdates" | python3 -m json.tool
   ```
   Cari `"chat": {"id": 123456789, ...}` — angka itu chat ID-mu.
4. Tulis config (mode 0600 — hanya kamu yang bisa baca):
   ```sh
   mkdir -p ~/.config/wp-audit
   cat > ~/.config/wp-audit/telegram.conf <<'EOF'
   WP_AUDIT_TG_TOKEN=isi-token-bot-di-sini
   WP_AUDIT_TG_CHAT_ID=isi-chat-id-di-sini
   EOF
   chmod 600 ~/.config/wp-audit/telegram.conf
   ```
   Bisa juga lewat environment variable `WP_AUDIT_TG_TOKEN` /
   `WP_AUDIT_TG_CHAT_ID`. **Jangan pernah** hardcode token, commit ke
   repo, atau mencetaknya di log.
5. Uji: `wp-audit notify test` — harus ada pesan test di Telegram.

**Yang dikirim:** setiap finding lab-CONFIRMED → pesan dengan template
rapi yang tetap (target, versi, judul finding, severity + CVSS, satu
baris dampak, keputusan strict-gate, confidence, daftar file) + file
finding (poc.md, documentation.md, manual-test.md, technique.md)
sebagai dokumen via sendDocument + kutipan log verbose. Selesai queue
→ ringkasan (target yang diaudit, finding per level, target yang
clean). Batas Bot API dihormati (panjang pesan 4096, file maks 50 MB,
rate limit); gagal kirim dicoba sekali lagi, lalu dicatat dan audit
tetap lanjut — **kegagalan notifikasi tidak pernah menggagalkan
audit**.

**Siklus hidup pesan (lifecycle):**

- **Finding + file-file-nya PERMANEN** — tidak pernah dihapus.
- **Pesan tes + semua notifikasi non-finding** (ringkasan queue,
  digest, notice "audit all") **auto-hilang**: tool menghapusnya via
  Bot API `deleteMessage` setelah delay yang bisa diatur
  (`telegram_autodelete_seconds`, default 60 detik; 0 = jangan hapus).
  Penghapusan jalan di proses latar — pengirim tidak diblokir selama
  delay. Bila penghapusan gagal, dicatat ke log dan audit lanjut.

## Pengaturan (`wp-audit settings`)

`wp-audit settings` (menu interaktif), `settings show`, `settings
reset`, `settings set <kunci> <nilai>`. Pengaturan tinggal di
`~/.config/wp-audit/config.yaml`.

**Severity focus (Low/Medium/High/Critical/Zero Day):** default repo
**SEMUA ON**. Repo ini publik — default harus masuk akal untuk semua
orang. Setup pribadi Arief: **Low OFF, Medium+ ON** — itu ada di
config pribadinya sendiri (bukan di repo). Fokus mengatur ranking
hunt, urutan probe, dan label in-focus vs parked — **bukan blokir**:
temuan tetap dicatat dan dinilai strict gate seperti biasa.
Override per-run: `--severity medium+` (atau `low,high`, `all`).

**Rate limit (`no_rate_limit`):** default **ON** = tanpa throttling,
karena lab default adalah localhost (tidak ada rate limit di
localhost). OFF = rate limit menyala. **Safety override:** dengan
`--allow-remote-lab`, toggle ini **dipaksa OFF** (rate limit menyala)
apa pun isi settings, dengan catatan yang dicetak.

**Bahasa (`language`):** default **`en`**. `en` = semuanya English.
`id` = **HANYA** tiga hal yang jadi Bahasa Indonesia: bahasa log
verbose, bahasa menu, dan `manual-test.md`. Segala yang lain (audit
report, documentation, PoC, technique, pesan finding Telegram) tetap
English. Flag `--lang id|en` meng-override per-run.

**Auto-delete Telegram (`telegram_autodelete_seconds`):** default
**60** detik untuk notifikasi non-finding (lihat lifecycle di atas).

## Hunt: shortlist otomatis (`wp-audit hunt`)

`wp-audit hunt` (interaktif) atau `wp-audit hunt --category
<low|medium|high|critical> --count <n>`. Kategori berdasarkan
active installs: **Low 1K–10K, Medium 10K–50K, High 50K–500K,
Critical 500K+**. Jumlah yang dipilih (5/10/15/20/Custom) = **total
target dalam shortlist**, bukan jumlah shortlist.

Tiap kandidat difilter **sebelum** masuk shortlist: riwayat CVE +
jumlah, tanggal disclosure terakhir, total historical bugs, patched
count, last updated, cek changelog (rilis security-fix <30 hari =
HOT → tersingkir ke fallback), status VDP, dan klasifikasi
fresh/hot/cold — **COLD/SEPI** (tanpa disclosure 30+ hari, tanpa
rilis security-fix 30 hari, patched count rendah) berperingkat
terbaik.

**Dua pool per kategori:** primary (lolos filter) dan fallback
(tersingkir, lengkap dengan alasan). Bila primary habis, shortlist
berikutnya dibangun dari fallback (ditandai jelas + alasan).
Bila kedua pool sudah diaudit semua → notifikasi `has been audit
all — sudah di audit semua` (print + Telegram) — informatif saja,
bukan blokir; user tetap boleh generate lagi.

**Tracking:** setiap slug tercatat dengan kategori + status
(queued / shortlisted / audited / clean / finding + severity) di
folder per kategori (`hunt/low/`, `hunt/medium/`, `hunt/high/`,
`hunt/critical/` — shortlist files + status ledger) dan state file
`hunt/state.json` (cermin machine-readable). Target di bawah 100K
install ditandai jelas di shortlist (⚠ DI BAWAH 100K) — aturan audit
Arief 100K+ adalah preferensi, bukan blokir di tool (aturan
dilonggarkan, lihat "Strict gate").

## Generasi masif: mutation engine, ribuan probe, ribuan exploit

Audit tidak lagi dibatasi probe tulisan tangan. Tool ini
menghasilkan ribuan taktik/probe/exploit secara deterministik
(durasi audit tidak jadi masalah — "bodo amat sekali audit lama"):

- **Mutation engine (`wpaudit/mutations.py`):** template taktik dasar
  per CWE/kelas bug × operator mutasi = **puluhan ribu taktik — range
  10.000–99.999, bukan cap 10 ribu** (100 ribu = ratusan ribu).
  Operator: case flip, single/double URL-encoding, Unicode/overlong
  encoding, null byte, varian whitespace (space/tab/newline/`%0a`),
  varian separator (`,` `;` `|` `&` `:` `/`), numeric ID shift
  (±1, 0, -1, besar), varian nama param (case, prefix/suffix,
  plural), permutasi urutan nilai, varian quote/backtick, injeksi
  komentar/whitespace — diterapkan sebagai **rantai mutasi sampai
  kedalaman 3** (single + pasangan + triple), jadi ruang taktik unik
  total ~132 ribu (per tipe plugin 15 ribu–99 ribu setelah
  pemotongan budget). Hasil di-dedup; tiap taktik mencatat template
  dasar + rantai mutasi lengkap (provenance untuk technique.md).
- **Streaming + budget taktik:** taktik di-generate on-the-fly
  (generator — tidak pernah semua di RAM, penting untuk HP ~3.5 GB),
  dedup via hash set (budget ≤10 ribu) atau Bloom filter (di
  atasnya). Budget bisa diatur: `--tactics N` / `--tactics max`
  (1–99.999) atau settings `tactics_budget` (default 50.000).
- **Ribuan probe per audit (`wpaudit/massprobe.py`):** tampilan
  progres (`probe 1,247/3,000` + ETA), checkpoint tiap N probe
  (resume di tengah jalan), timeout per-probe (probe yang hang tidak
  pernah menghentikan run), eksekusi paralel di localhost (10 curl
  bersamaan — aman, tanpa rate limit di localhost), refresh/rotasi
  sesi otomatis, dan triase hasil: ribuan respons diringkas jadi
  daftar "interesting" pendek via canary marker + deteksi anomali
  status/body.
- **Ratusan–ribuan exploit (`wpaudit/exploits.py`):** library template
  exploit per kelas bug, diparameterisasi konteks target (endpoint,
  param, role, konteks sink) — **skala 1.000–10.000 tipe** (bukan cap
  100). Pemilihan payload context-aware:
  konteks HTML attribute vs JS string vs SQL vs shell vs header
  mendapat set payload yang berbeda.
- **Smart ordering:** taktik probabilitas tertinggi jalan dulu
  (skor dari profil tipe plugin + data historis), jadi hit mendarat
  awal meski di dalam run 10 ribu.
- **Time-boxing (`--max-time 30m|2h|90s`):** cap waktu per audit;
  bila habis, audit checkpoint + berhenti bersih, resumable nanti
  (`wp-audit resume <slug>`).
- **Dry-run counts:** `--dry-run` mencetak hitungan pasti (X taktik,
  Y probe, Z exploit) sebelum mengeksekusi apa pun — dan dry-run
  sekarang benar-benar execution-free (tanpa fetch, tanpa download,
  tanpa lab; data dari cache audit terakhir bila ada).
- **Resource guard (`wpaudit/resources.py`):** memantau RAM/disk
  selama run masif; pause + checkpoint bila rendah. HP Arief ~3.5 GB
  RAM — batas itu tercatat di kode (`PHONE_RAM_MB = 3584`).
- **Result database (`wpaudit/results_db.py`):** SQLite berisi semua
  yang dijalankan (taktik/probe/exploit + target + hasil +
  timestamp), bisa di-query (`wp-audit results --show interesting`);
  hasil identik digabung (dedup), hanya respons unik yang
  "interesting" yang disimpan.
- **Second-order canary tracking (`wpaudit/canaries.py`):** tiap
  stored payload mendapat canary ID unik, jadi tool tahu persis
  payload mana yang meledak dan di mana.
- **OOB detection (`wpaudit/oob.py`):** listener lab-lokal untuk
  deteksi blind SSRF/XSS/XXE (hanya 127.0.0.1, port ephemeral).
- **Attack narrative:** laporan menceritakan rantai sebagai cerita
  (taktik → probe → exploit → dampak) di documentation.md tiap
  finding.

## File konfigurasi tool

`~/.config/wp-audit/config.yaml` (dibuat otomatis dengan `wp-audit
config`, mode 0600 bila berisi token):

```yaml
lab_url: http://127.0.0.1:8080
default_roles: [unauthenticated, subscriber, customer]
notifications:
  telegram: true
  termux: true
wpscan_token: ""
severity_focus:
  low: true
  medium: true
  high: true
  critical: true
  zero-day: true
language: en
no_rate_limit: true
telegram_autodelete_seconds: 60
tactics_budget: 50000
queue:
  static_only: false
```

Flag CLI selalu menang atas file config; environment variable menang
atas keduanya untuk token (`WPSCAN_TOKEN`, `WP_AUDIT_TG_TOKEN`,
`WP_AUDIT_TG_CHAT_ID`).

## Arsitektur singkat

| Modul | Tugas |
|---|---|
| `wpaudit/cli.py`, `wpaudit/config.py`, `wpaudit/utils.py` | Entry point, konfigurasi lab, helper HTTP/curl (download retry + resume Range) |
| `wpaudit/fetch.py` | Metadata wordpress.org, scrape Patchstack DB, CVE (NVD, +WPScan bila ada token), freshness gate |
| `wpaudit/static.py` | Download + ekstrak zip, sapu sink & entry point, temuan statis |
| `wpaudit/diff.py`, `wpaudit/variants.py` | Patch-diff antar versi, variant hunter (pola yang sama di semua endpoint) |
| `wpaudit/profiler.py`, `wpaudit/matrix.py` | Tipe plugin → vektor serangan prioritas (attack-vector matrix) |
| `wpaudit/enum.py`, `wpaudit/second_order.py`, `wpaudit/collaborator.py` | Nonce harvest, REST method×role matrix, AJAX enumeration, mass assignment, second-order tracker, SSRF collaborator |
| `wpaudit/lab.py`, `wpaudit/probes.py` | Lab lokal, user/fixture dummy, probe satu-curl (chaining DSL, control-pair, differential probing, probe recorder) |
| `wpaudit/sessions.py`, `wpaudit/replay.py`, `wpaudit/chains.py` | Cookie jar per role + auto re-login, replay PoC dari folder finding, exploit-chain builder + impact prover |
| `wpaudit/stage3.py`, `wpaudit/wordlists.py`, `wpaudit/deps.py` | Runner tool eksternal (leads only), panen wordlist dari kode plugin, audit dep JS via OSV API |
| `wpaudit/cvss.py`, `wpaudit/cvss_builder.py` | Kalkulator CVSS 3.1 base score (Decimal, Roundup spec FIRST), CVSS builder interaktif |
| `wpaudit/retest.py` | CVE re-test + retest mode |
| `wpaudit/verdict.py` | Strict gate per item + keputusan + draf Patchstack + `duplicate_check()` same-day + peringatan out-of-scope otomatis |
| `wpaudit/report.py` | `report.md` + `audit.json` + entri ledger + `render_finding_folders()` (struktur `results-<slug>/`) + `render_patchstack_draft()` per finding |
| `wpaudit/checkpoint.py`, `wpaudit/queue.py` | Checkpoint/resume tiap tahap, antrean satu-per-satu + resumable |
| `wpaudit/telegram.py`, `wpaudit/notify.py` | Notifikasi Telegram (utama) + termux-notification (fallback) |
| `wpaudit/toolconfig.py`, `wpaudit/doctor.py`, `wpaudit/selftest.py` | Config file, diagnosa lab, selftest instalasi |
| `wpaudit/ledger.py`, `wpaudit/hunt.py`, `wpaudit/stats.py`, `wpaudit/portfolio.py` | Perintah ledger, shortlist SEPI, scoreboard, export portfolio |
| `wpaudit/disclosure.py`, `wpaudit/hackerone.py`, `wpaudit/snapshot.py`, `wpaudit/wpcore.py` | Draf disclosure vendor, trial-report tracker HackerOne, snapshot/restore lab, cek versi WP lab |
| `wpaudit/settings.py`, `wpaudit/i18n.py`, `wpaudit/watchlist.py`, `wpaudit/init_wizard.py`, `wpaudit/maintenance.py` | Settings (severity focus, bahasa, no_rate_limit, autodelete, tactics_budget), katalog pesan id/en, watchlist kandidat lemah, wizard `init`, `clean`/`backup` |
| `wpaudit/bisect.py`, `wpaudit/cve_probe.py`, `wpaudit/html_report.py` | Version bisection, CVE-to-probe auto-mapping, export `report.html` (self-contained; berisi hotspot heatmap + timeline) |
| `wpaudit/autopilot.py`, `wpaudit/digest.py`, `wpaudit/events.py` | Autopilot (hunt → queue → audit → retest → notify), digest harian, JSONL event log (`audits/events.jsonl`) |
| `wpaudit/mutations.py`, `wpaudit/massprobe.py`, `wpaudit/exploits.py` | Mutation engine (rantai sampai kedalaman 3, streaming, Bloom dedup, budget 10k–99k), mass-probe paralel + triase, library template exploit context-aware |
| `wpaudit/timebox.py`, `wpaudit/resources.py`, `wpaudit/results_db.py`, `wpaudit/canaries.py`, `wpaudit/oob.py`, `wpaudit/narrative.py` | `--max-time`, resource guard HP (RAM 3584 MB), SQLite hasil, canary second-order, listener OOB lab-lokal, narasi serangan di laporan |
| `wpaudit/hotspots.py`, `wpaudit/audit_diff.py`, `wpaudit/vault.py`, `wpaudit/timeline.py` | Hotspot map + heatmap HTML, diff dua audit, evidence vault (gzip), timeline kronologis untuk HTML report |
| `wpaudit/h1ready.py`, `wpaudit/bounty.py`, `wpaudit/destructive.py` | HackerOne readiness checker, bounty estimator, destructive-probe guard (read-only default, `--allow-destructive` lab-only) |
| `wpaudit/depgraph.py`, `wpaudit/fuzz.py`, `wpaudit/threatmodel.py`, `wpaudit/learn.py`, `wpaudit/compare.py`, `wpaudit/todo.py`, `wpaudit/sync.py`, `wpaudit/skillgap.py`, `wpaudit/pdf_export.py` | Stub v1.1 yang jujur (dependency graph, fuzzing, threat-model card, learn/compare, TODO queue, multi-device sync, skill-gap analyzer, PDF export + finding card) — perintahnya mengembalikan pesan v1.1, bukan hasil palsu |
| `data/*.json`, `data/*.yml`, `data/*.md` | Pengetahuan audit sebagai data: pola, matriks, probe, strict gate, canaries, semgrep ruleset, probe-chains, skills (35) |

Python **3.8+ stdlib saja** — tanpa dependensi eksternal, jalan di
proot Ubuntu (Python 3.14) maupun VM (Python 3.12). Komentar kode Bahasa
Indonesia supaya taktiknya bisa dipelajari dari kode. Log verbose
memakai **simple English** (kalimat pendek, tanpa jargon tanpa
penjelasan) supaya mudah dibaca saat menonton live.

## Strict gate (ringkas)

Sebuah temuan baru boleh jadi kandidat submit Patchstack bila **semua**
ini benar: lab **CONFIRMED** (bukan static-only), dampak **substantif**,
**CVSS ≥ 6.5 dengan AC:L** (atau Zero Day), role **Unauthenticated /
Subscriber / Customer** (Contributor hanya bila plugin mVDP), plugin
**versi terbaru, ≥100 installs** (minimum Patchstack — aturan tool
DILONGGARKAN sejak spec #8: preferensi Arief 100K+ hanya info, bukan
blokir), **duplicate check lolos di hari yang sama**, **bukan pola
never-submit**, **freshness bersih**, dan **Arief menyetujui
drafnya**. Satu gagal = tidak submit. Keputusan vonis:

- `SUBMIT-CANDIDATE` — semua gate teknis lolos (draf tetap DRAFT).
- `PARK` — parkir di ledger, dibahas lagi nanti.
- `DISCLOSE-TO-VENDOR` — genuine + lab-CONFIRMED, tapi jalur Patchstack
  tertutup; jalur Zephyr (disclosure langsung ke vendor).
- `SKIP` — duplikat / rantai mati.

Detail lengkap: `data/strict_gate.json` dan
`~/workspace/custom-skills/patchstack-bug-bounty/references/strict-mode.md`.

## Panduan file data

Semua pengetahuan audit tinggal di `data/` sebagai JSON — tambah
pengetahuan tanpa ubah kode:

- **`data/patterns.json`** — pola statis: sink, entry point, dan
  petunjuk guard-nya. Tambah satu pola = tambah satu objek JSON dengan
  `id`, `kind`, `regex`/`grep`, dan catatan guard.
- **`data/attack_matrix.json`** — matriks attack vector (74 vektor, 17
  kategori): tiap vektor berisi hipotesis, guard yang dicari, dan
  kondisi yang hilang (hipotesis → guard → missing condition →
  varian). Dipakai `matrix.py` untuk mengurutkan vektor per tipe
  plugin. Vektor P2 ditandai `"status": "planned"` (desain saja).
- **`data/plugin_profiles.json`** — profil tipe plugin (mis. form,
  SEO, e-commerce) → vektor prioritas.
- **`data/probe_library.json`** — template probe dinamis (39 probe):
  satu probe = satu curl (method, path, role, expected, kontrol).
  Probe bisa mendeklarasikan `depends_on` (chaining DSL: nonce dari
  langkah 1 → langkah 2), `positive_control` + `negative_control`
  (control-pair enforcement — finding tidak CONFIRMED bila salah satu
  kontrol gagal), dan `extract` (ambil variabel dari respons untuk
  langkah berikutnya). Tambah probe baru dengan mengisi field yang
  sama; jangan menulis script multi-payload.
- **`data/canaries.json`** — payload/canary library: payload kurasi per
  kelas dengan marker lab-safe (pola `PRIVATE-CANARY-789`) untuk
  deteksi yang bisa diandalkan.
- **`data/probe_chains.json`** — rantai probe (exploit-chain builder):
  dua temuan lemah yang berantai jadi satu dampak lebih besar.
- **`data/semgrep-wp.yml`** — ruleset semgrep custom PHP/WP (missing
  cap check, missing nonce, echo superglobal, unserialize tanpa
  allowed_classes, dst.) untuk Stage 3.
- **`data/strict_gate.json`** — thresholds (CVSS 6.5, AC:L, 50.000
  installs), daftar never-submit, pola CVSS yang sudah ditolak,
  role dalam scope, dan daftar item gate. Ubah angka gate di sini,
  bukan di kode `verdict.py`.
- **`data/skills/`** — ke-35 skill bug bounty/hunting dikodifikasi
  sebagai JSON (1.941 checklist item) + `skills_index.json`. Dipakai
  `skills.py` untuk memetakan bug class / vektor ke skill yang relevan.

Aturan: file data boleh memakai field `"_notes"` untuk komentar.
Jangan menaruh secret apa pun di repo — password dummy lab hanya ada
di `config.py` dengan komentar jelas LAB-ONLY, dan tidak pernah
dipakai ke host non-lokal.

## Testing

Uji tool ini **hanya di lab lokal Anda sendiri** (WordPress lokal
dengan data dummy). Jangan pernah mengarahkan probe ke situs live
atau situs orang lain — fase dinamis menolak host non-localhost
kecuali `--allow-remote-lab` dipakai secara eksplisit.

Cek aman yang bisa dijalankan kapan saja (tanpa lab, tanpa eksekusi):

- Syntax check: `bash -n`, `python3 -m py_compile`.
- Unit test fungsi murni dengan dummy data (kalkulasi CVSS, parser,
  rendering template).
- Inspeksi output `--help` / `--version` / `--dry-run` (dry-run hanya
  mencetak rencana — tidak mengeksekusi apa pun).
- Parsing config (`wp-audit config`).
- Self-test CLI headless: `wp-audit doctor` (render semua menu di
  80x24 + 120x40, tanpa eksekusi probe).

**Cara mengetes end-to-end (butuh lab lokal):**

```sh
cd ~/wp-audit
./wp-audit --version
./wp-audit --dry-run hello-dolly   # rencana saja, tanpa eksekusi
wp-audit lab up                    # hidupkan lab (OK! bila sudah jalan)
./wp-audit --static-only hello-dolly
./wp-audit hello-dolly             # audit penuh pertama (lab-only)
```

## Keterbatasan

- **Scraper Patchstack rapuh.** Halaman DB Patchstack bisa berubah
  bentuk kapan saja; bila scrape gagal, `fetch.py` mencatat kegagalan
  itu di `fetch.json` dan audit lanjut dengan data yang ada — cek
  manual di Patchstack sebelum keputusan submit.
- **Dinamis lab-only.** Probe hanya jalan ke localhost. Tidak ada
  dukungan audit situs live, dan memang tidak boleh ada.
- **Approval manual untuk submit.** Tool hanya membuat draf. Submit,
  disclosure ke vendor, dan penambahan entri ke ledger tetap
  keputusan Arief.
- **`install_plugin` otomatis masih eksperimental.** Instalasi plugin
  ke lab lewat tool belum stabil di semua versi WP; bila gagal,
  instal manual dari zip (cara yang sama seperti audit-audit
  sebelumnya) lalu jalankan ulang fase dinamis.
- **Fuzzing sistematis = massprobe.** `wpaudit/fuzz.py` masih stub
  yang jujur (plan_fuzz nyata, eksekusi belum) — tapi fuzzing
  sistematis sudah hidup lewat mutation engine + massprobe (ribuan
  probe paralel + triase). ffuf + wordlists masuk Stage 3 secara
  bertahap. Probe library berisi probe tulisan tangan per pola.
- **Guard database sudah nyata.** `wpaudit/guarddb.py` menyimpan
  guard/false-positive per plugin dan Stage 1 melewati temuan statis
  yang sudah ditandai (`guard learn` / `guard list`); yang belum
  ada: pembelajaran otomatis dari hasil audit (masih manual lewat
  `guard learn`).
- **Watch / update-db / HackerOne mode / learn / compare / threat-model
  / depgraph / todo / sync / skillgap / PDF (v1.1).** Stub + desain
  sudah ada — perintahnya mengembalikan pesan v1.1 yang jelas, bukan
  hasil palsu. Trial-report tracker HackerOne
  (`wpaudit/hackerone.py`) sudah nyata: allowance 3, refill saat
  Triaged/Resolved, 90-day pause — tapi state awal harus diverifikasi
  ke banner HackerOne (estimasi Arief: ~2 tersisa). `h1-ready`
  memeriksa kesiapan draf H1 (budget trial, scope, duplikat, bukti)
  — temuan PARK (static-only) TIDAK dihitung lab-confirmed.
- **Duplicate check tidak bisa membuktikan tidak ada duplikat privat.**
  Cek publik hanya menutup duplikat yang sudah terbit — kecepatan
  (proof → draf di sesi yang sama) tetap pertahanan utamanya.
- **Unduhan lewat proxy kadang terpotong.** `download_binary()`
  memakai retry (5x) + resume Range + verifikasi Content-Length +
  validasi zip; bila proxy terus memotong, coba lagi nanti.
- **Fase dinamis hanya teruji terhadap lab lokal.** Snapshot/restore
  belum teruji terhadap MariaDB sungguhan di semua lingkungan.
  Doctor bisa false-positive "MariaDB berjalan" bila ada proses lain
  yang mendengarkan di port 3306.
- **Tahan terhadap restart / Termux mati.** Tool tidak pernah
  mengandalkan `/tmp` untuk state — checkpoint ditulis di dalam
  folder audit, jadi audit yang terputus dilanjutkan via
  `wp-audit resume <slug>`, bukan diulang dari awal.
- **Hotspot map: kolom fungsi masih memakai file:line.** Bila static
  engine tidak memberi nama fungsi/handler, baris hotspot menampilkan
  `file:line` dua kali (file + fungsi) — kosmetik, skor dan
  ranking-nya tetap benar.

## Lisensi

MIT — lihat `LICENSE`. Copyright 2026 21xthSerenade.
