# wp-audit — bash completion
# Pasang: cp scripts/completions/wp-audit.bash ~/.bash_completion.d/wp-audit
#   atau: source scripts/completions/wp-audit.bash
#   (di Termux: mkdir -p ~/.bash_completion.d lalu copy ke sana)

_wp_audit_commands="lab theme diff cvss retest cve-retest ledger hunt stats disclose watch updatedb hackerone queue wpcore list history resume notify stage3 telegram config selftest portfolio replay learn compare settings init update completions clean backup watchlist"
_wp_audit_categories="low medium high critical"
_wp_audit_severities="low medium high critical zero-day"

_wp_audit() {
    local cur prev words cword
    _init_completion || return
    local cmd=""
    local i
    for (( i=1; i < ${#words[@]}; i++ )); do
        case "${words[i]}" in
            -*) ;;
            *) cmd="${words[i]}"; break ;;
        esac
    done
    if [[ -z "$cmd" ]]; then
        COMPREPLY=( $(compgen -W "$_wp_audit_commands --help --version" -- "$cur") )
        return 0
    fi
    case "$cmd" in
        hunt)
            case "$prev" in
                --category) COMPREPLY=( $(compgen -W "$_wp_audit_categories" -- "$cur") ); return 0 ;;
                --kind) COMPREPLY=( $(compgen -W "plugin theme" -- "$cur") ); return 0 ;;
                --severity) COMPREPLY=( $(compgen -W "low medium high critical zero-day low+ medium+ high+ critical+ all none" -- "$cur") ); return 0 ;;
            esac
            COMPREPLY=( $(compgen -W "--category --count --kind --no-queue --hunt-dir --severity --seeds --slugs --out status mark" -- "$cur") )
            return 0
            ;;
        settings)
            COMPREPLY=( $(compgen -W "show reset set" -- "$cur") )
            return 0
            ;;
        watchlist)
            COMPREPLY=( $(compgen -W "add list remove check" -- "$cur") )
            return 0
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash zsh" -- "$cur") )
            return 0
            ;;
        lab)
            COMPREPLY=( $(compgen -W "up setup status check doctor snapshot restore" -- "$cur") )
            return 0
            ;;
        queue)
            COMPREPLY=( $(compgen -W "plan run" -- "$cur") )
            return 0
            ;;
        *)
            COMPREPLY=( $(compgen -W "--static-only --dry-run --quiet --keep-zip --allow-remote-lab --severity --lang --no-color --lab-url --out --recheck --help" -- "$cur") )
            return 0
            ;;
    esac
}
complete -F _wp_audit wp-audit
