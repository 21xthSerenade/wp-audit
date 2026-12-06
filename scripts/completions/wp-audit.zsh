#compdef wp-audit
# wp-audit — zsh completion
# Install: cp scripts/completions/wp-audit.zsh ~/.zsh/completions/_wp-audit
#   then add ~/.zsh/completions to $fpath and run `compinit`.
#   (or: source scripts/completions/wp-audit.zsh)

_wp_audit_commands=(
  'lab:local WordPress lab (up/status/doctor/snapshot/restore)'
  'theme:audit a theme'
  'diff:patch-diff of two versions'
  'cvss:CVSS builder'
  'retest:re-run old audit probes'
  'cve-retest:verify historical CVE fixes'
  'ledger:parked findings'
  'hunt:build a COLD shortlist per category'
  'stats:personal scoreboard'
  'disclose:vendor disclosure draft'
  'watch:version watchlist (v1.1)'
  'updatedb:refresh CVE/patched data'
  'hackerone:HackerOne mode + trial-report tracker'
  'queue:audit queue, one at a time'
  'wpcore:check the lab WP version'
  'list:audit history'
  'history:old audits of one plugin'
  'resume:continue an interrupted audit'
  'notify:test notifications'
  'stage3:run Stage 3 only'
  'telegram:test Telegram notifications'
  'config:show/create the tool config'
  'selftest:check the installation end to end'
  'portfolio:export the findings portfolio'
  'replay:re-run a PoC from a finding folder'
  'learn:learning mode (v1.1)'
  'compare:compare two targets (v1.1)'
  'settings:severity focus (menu/show/reset/set)'
  'init:first-run wizard'
  'update:git pull + refresh data'
  'completions:print the bash/zsh completion file'
  'clean:delete old audit artifacts'
  'backup:tarball of state + config + index'
  'watchlist:weak candidates for re-test'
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
        '--count[number of targets]:count:' \
        '--kind[plugin or theme]:kind:(plugin theme)' \
        '--severity[severity focus override]:severity:(low medium high critical zero-day low+ medium+ high+ critical+ all none)' \
        '--no-queue[shortlist only, do not queue]' \
        '--hunt-dir[hunt state directory]:dir:_files -/' \
        '--seeds[seed file]:file:_files' \
        '--slugs[comma-separated seed slugs]:slugs:' \
        '--out[shortlist file]:file:_files' \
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
        '--static-only[no dynamic phase]' \
        '--dry-run[plan only]' \
        '--quiet[log to file only]' \
        '--keep-zip[do not delete the zip]' \
        '--allow-remote-lab[allow a non-localhost lab]' \
        '--severity[severity focus override]:severity:(low medium high critical zero-day low+ medium+ high+ critical+ all none)' \
        '--lang[verbose language]:lang:(id en)' \
        '--no-color[disable ANSI colors]' \
        '--lab-url[lab URL]:url:' \
        '--out[audit directory]:dir:_files -/' \
        '--recheck[re-check an audit]:slug:'
      ;;
  esac
}
_wp_audit "$@"
