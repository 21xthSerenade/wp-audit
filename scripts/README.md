# scripts/ — script pendukung wp-audit

## install-tools.sh

Menginstal tool pendukung WP bounty hunting gaya Kali-Linux. Bash saja,
idempotent: tool yang sudah ada dilewati dan dicetak `<tool> ... OK!`.
Bila satu tool gagal, dicatat lalu lanjut ke tool berikutnya.

### Cara pakai

```bash
./scripts/install-tools.sh                 # instal semua yang belum ada
./scripts/install-tools.sh --check         # hanya laporkan status (tanpa instal)
./scripts/install-tools.sh --dry-run       # tampilkan rencana (tanpa instal)
./scripts/install-tools.sh --dry-run --tools ffuf,nmap
./scripts/install-tools.sh --help
```

### Termux vs VM (Debian/Ubuntu/Kali)

| Environment | Cara instal |
|---|---|
| Termux (Android) | `pkg install` bila tersedia; `gem install wpscan` (ruby); `go install` bila go ada; binary dari GitHub releases; `git clone` (nikto, dirsearch, whatweb, seclists); `pip install` bila perlu |
| Debian / Ubuntu / Kali | `apt-get install` (sekali `apt-get update`); fallback `gem`/`go`/`pip`/binary release/`git clone` seperti di atas |
| Lainnya | Hanya metode generik: `go` / `pip` / `git clone` / binary release |

Script mendeteksi environment dari `uname -o` (= Android) / `$PREFIX`
(mengandung `com.termux`) / `/etc/os-release`. Binary hasil unduh masuk
ke `$PREFIX/bin` (Termux) atau `/usr/local/bin` (sistem biasa, butuh
root/sudo bila tidak bisa ditulis). Repo hasil `git clone` masuk ke
`~/.local/share/wp-audit-tools/`.

### Daftar tool (36)

| Tool | Fungsi | Relevansi WP |
|---|---|---|
| curl | HTTP client — tulang punggung probe dinamis | Kritis |
| jq | Parsing JSON di shell | Sedang |
| python3 | Runtime wp-audit & tool Python | Kritis |
| go | Compiler Go — prasyarat semua tool `go install` | Kritis |
| git | Clone repo tool & versioning | Sedang |
| unzip | Ekstrak .zip (plugin, binary release) | Sedang |
| ffuf | Fuzzing web cepat (direktori/file/parameter/vhost) | Tinggi |
| gobuster | Brute-force direktori/DNS/vhost (Go) | Tinggi |
| dirsearch | Brute-force direktori/file | Tinggi |
| arjun | Enumerasi parameter HTTP (GET/POST/JSON/header) | Tinggi |
| hakrawler | Crawl link/endpoint dari HTML/JS | Sedang |
| katana | Crawler web cepat (URL, endpoint JS, form) | Sedang–Tinggi |
| httpx | Probe HTTP massal (status, title, teknologi) | Sedang |
| gau | URL historis (Wayback/Common Crawl/OTX) — HackerOne-only | HackerOne-only |
| waybackurls | URL historis (Wayback Machine) — HackerOne-only | HackerOne-only |
| wpscan | Scanner kerentanan WordPress + CVE DB | Tinggi |
| nuclei | Scanner template YAML (CVE & misconfig) | Tinggi |
| nikto | Scanner konfigurasi web server | Sedang |
| nmap | Pemetaan port & service lab | Rendah–Sedang |
| whatweb | Fingerprinting teknologi web | Sedang |
| wafw00f | Deteksi WAF | Rendah |
| cmsmap | Scanner CMS (WP/Joomla/Drupal/Moodle) | Sedang |
| sqlmap | Deteksi & eksploitasi SQLi otomatis | Tinggi |
| commix | Deteksi & eksploitasi command injection | Sedang |
| xsstrike | Deteksi XSS (reflektif/stored/DOM) | Tinggi |
| dalfox | Scanner XSS modern (Go) | Tinggi |
| trufflehog | Pindai secret hardcoded di kode & riwayat git | Tinggi |
| gitleaks | Deteksi secret di repo git & file kode | Tinggi |
| hashcat | Crack hash password (CPU-only) — LAB-ONLY | Rendah–Sedang |
| john | Crack hash password (John the Ripper) — LAB-ONLY | Rendah–Sedang |
| hydra | Brute-force login (wp-login.php lab) — LAB-ONLY | Rendah–Sedang |
| semgrep | Static analysis berbasis pola (ruleset wp-audit) | Tinggi |
| phpstan | Static analysis PHP (.phar, butuh php) | Sedang |
| psalm | Static analysis PHP, inferensi tipe (.phar, butuh php) | Sedang |
| seclists | Wordlist standar untuk fuzzing | Tinggi |
| wp-cli | Kelola WordPress dari CLI (user lab, instal plugin) | Tinggi |

Detail tiap tool (tujuan, perintah versi, metode instal per environment):
`data/tools.json`. Inventaris itu dibaca `wpaudit/tools.py` untuk mencatat
versi tool di laporan audit. Bila menambah tool, update `data/tools.json`
DAN daftar di `install-tools.sh`.

### Catatan LAB-ONLY

Semua tool di sini **hanya untuk lab WordPress lokal milik sendiri**
(`127.0.0.1` / `localhost`, data dummy). Jangan arahkan ke situs live,
jangan pakai kredensial asli, dan jangan instal tool yang menelepon ke
server dengan kredensial asli. Script ini tidak menginstal tool semacam itu.

Khusus **hashcat / john / hydra (LAB-ONLY)**: hanya untuk hash password
user dummy lab sendiri (`wp_users.user_pass`) dan brute-force
`wp-login.php` lab lokal. Tanpa GPU di HP/VM, hashcat jalan CPU-only
(lambat) — pakai wordlist kecil.

**gau & waybackurls (HackerOne-mode only)**: keduanya menelepon API
publik (Wayback Machine / Common Crawl / OTX) dan butuh target internet
live — TIDAK dipakai untuk audit lab Patchstack. Script tetap
menginstalnya supaya tersedia untuk mode HackerOne; Stage 3 wp-audit
tidak memanggil keduanya di lab.

### Belum terverifikasi

Instalasi nyata **belum dites di Termux/Kali** — baru `--check` dan
`--dry-run` di VM Ubuntu. Metode yang masih perkiraan (lihat field
`notes` di `data/tools.json`): paket `nuclei` / `dirsearch` / `wafw00f` /
`gobuster` di Termux (fallback: binary release / `git clone` / `pip`),
`whatweb` di Termux (fallback: `git clone` + ruby), `seclists` via
`apt` di Debian (fallback: `git clone`), `hakrawler` / `gau` /
`waybackurls` yang hanya tersedia via `go install` (go wajib),
`cmsmap` via `git clone` + `pip install .` (tidak ada di PyPI/apt),
`xsstrike --version`, `semgrep` via pip di Termux (wheel manylinux
bisa gagal di Bionic — pakai proot Ubuntu bila gagal), dan
`phpstan`/`psalm` via `.phar` rilis terbaru (butuh php runtime;
`php-cli` di Debian, `php` di Termux). Arief perlu menjalankan
`./scripts/install-tools.sh --dry-run` dulu di HP, lalu instal nyata
dan melaporkan yang gagal.

### Dilewati per environment

Tidak ada tool dari daftar yang dilewati total — semuanya punya jalur
instal di luar repo Kali (apt/pkg, `go install`, pip, binary release
GitHub, atau `git clone`); script ini **tidak pernah** menambahkan repo
Kali ke Ubuntu. Yang tidak diinstal script ini:

- **exploitdb** — dibutuhkan cmsmap untuk lookup CVE lengkap. Paket
  apt `exploitdb` praktisnya hanya ada di Kali; di Ubuntu/Termux
  cmsmap tetap jalan tanpa exploitdb, hanya tanpa lookup CVE.
  (Bila perlu: `git clone https://github.com/offensive-security/exploitdb`
  lalu atur `edbtype = GIT` di `cmsmap.conf`.)
- **Tool Kali-only tanpa jalur lain** — tidak ada di daftar ini; bila
  suatu saat ada, script mencatatnya FAILED dengan alasan jelas di
  ringkasan akhir, bukan diam-diam dilewati.
