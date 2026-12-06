#compdef wp-audit
# wp-audit — zsh completion
# Pasang: cp scripts/completions/wp-audit.zsh ~/.zsh/completions/_wp-audit
#   lalu tambahkan ~/.zsh/completions ke $fpath dan jalankan `compinit`.
#   (atau: source scripts/completions/wp-audit.zsh)

_wp_audit_commands=(
  'lab:lab WordPress lokal (up/status/doctor/snapshot/restore)'
  'theme:audit tema'
  'diff:patch-diff dua versi'
  'cvss:CVSS builder'
  'retest:uji ulang probe audit lama'
  'cve-retest:verifikasi perbaikan CVE historis'
  'ledger:temuan yang diparkir'
  'hunt:bangun shortlist SEPI per kategori'
  'stats:scoreboard pribadi'
  'disclose:draf disclosure vendor'
  'watch:watchlist versi (v1.1)'
  'updatedb:refresh data CVE/patched'
  'hackerone:mode HackerOne + trial-report tracker'
  'queue:antrean audit satu-per-satu'
  'wpcore:cek versi WP lab'
  'list:riwayat audit'
  'history:audit lama satu plugin'
  'resume:lanjutkan audit terputus'
  'notify:uji notifikasi'
  'stage3:jalankan Stage 3 saja'
  'telegram:uji notifikasi Telegram'
  'config:tampilkan/buat config tool'
  'selftest:cek instalasi end-to-end'
  'portfolio:export portfolio temuan'
  'replay:jalankan ulang PoC dari folder finding'
  'learn:mode belajar (v1.1)'
  'compare:bandingkan dua target (v1.1)'
  'settings:fokus severity (menu/show/reset/set)'
  'init:first-run wizard'
  'update:git pull + refresh data'
  'completions:cetak file completion bash/zsh'
  'clean:hapus artefak audit lama'
  'backup:tarball state + config + indeks'
  'watchlist:kandidat lemah untuk re-test'
)

_wp_audit() {
  local -a _cmds
  if (( CURRENT == 2 )); then
    _describe -t commands 'wp-audit' _wp_audit_commands
    _arguments '--help[help]' '--version[version]'
    return
  fi
  case "$words[2]" in
    hunt)
      _arguments \
        '--category[installs band]:category:(low medium high critical)' \
        '--count[jumlah target]:count:' \
        '--kind[plugin atau tema]:kind:(plugin theme)' \
        '--severity[override fokus]:severity:(low medium high critical zero-day low+ medium+ high+ critical+ all none)' \
        '--no-queue[shortlist saja, jangan antrekan]' \
        '--hunt-dir[direktori state hunt]:dir:_files -/' \
        '--seeds[seed file]:file:_files' \
        '--slugs[seed slug dipisah koma]:slugs:' \
        '--out[file shortlist]:file:_files' \
        '1:subcommand:(status mark)'
      ;;
    settings)
      _arguments '1:subcommand:(show reset set)' '2:severity:(low medium high critical zero-day)' '3:value:(on off)'
      ;;
    watchlist)
      _arguments '1:subcommand:(add list remove check)'
      ;;
    completions)
      _arguments '1:shell:(bash zsh)'
      ;;
    lab)
      _arguments '1:subcommand:(up setup status check doctor snapshot restore)'
      ;;
    queue)
      _arguments '1:subcommand:(plan run)'
      ;;
    *)
      _arguments \
        '--static-only[tanpa fase dinamis]' \
        '--dry-run[rencana saja]' \
        '--quiet[log ke file saja]' \
        '--keep-zip[jangan hapus zip]' \
        '--allow-remote-lab[izinkan lab non-localhost]' \
        '--severity[override fokus]:severity:(low medium high critical zero-day low+ medium+ high+ critical+ all none)' \
        '--lang[bahasa verbose]:lang:(id en)' \
        '--no-color[matikan warna ANSI]' \
        '--lab-url[URL lab]:url:' \
        '--out[direktori audit]:dir:_files -/' \
        '--recheck[cek ulang audit]:slug:'
      ;;
  esac
}
_wp_audit "$@"
