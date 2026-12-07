# Settings

`wp-audit settings` (interactive menu), `settings show`, `settings reset`, `settings set <key> <value>`. Settings live in `~/.config/wp-audit/config.yaml` (mode 0600 when it contains a token). CLI flags always win over the config file; environment variables win over both for tokens.

```sh
wp-audit settings            # interactive menu
wp-audit settings show       # view active settings
wp-audit settings set low off
wp-audit settings set language id
wp-audit settings set rate_limit on
wp-audit settings set autodelete 60
wp-audit settings reset      # back to repo defaults (all severities ON)
```

## Severity focus

**Repo default: ALL ON** (Low, Medium, High, Critical, Zero Day). This repo is public — the default must make sense for everyone. Set your own focus in your own config file, not in the repo.

Focus controls hunt ranking, probe order, and in-focus vs parked labels — **not blocking**: findings are still recorded and strict-gate evaluated as usual. Per-run override: `--severity medium+` (or `low,high`, `all`).

**GUI note:** severity focus is configured only here (CLI `wp-audit settings` or this Settings screen). The GUI Hunt screen has no severity toggles — the Shortlist builder uses the focus from Settings. Saving from the GUI Settings screen shows a confirmation popup; leaving the Lab URL field empty keeps the previous value instead of failing the save.

## Hunt & gate thresholds

All thresholds are user settings with neutral defaults — the repo imposes no hunting rule:

- `hunt.min_installs` (default 0 = no minimum): the install band is chosen by category when a shortlist is built; the Patchstack ≥100 floor is enforced by the submission gate, not here.
- `hunt.max_patched` (default 15) / `hunt.quiet_days` (default 30): the tool's COLD definition.
- `gate.min_cvss` (default 2.0 = Patchstack's published floor) / `gate.min_ac` (default "any" = no Attack Complexity requirement): the strict-gate thresholds.

Change them with `wp-audit settings set <key> <value>` or the settings menu (items 9–10).

## Rate limit

Default **OFF** = no throttling, because the default lab is localhost.

**ON = rate limiting on (throttling active).** The wording is positive everywhere: in the settings menu, in `settings show`, and in the docs. The setting is stored in the config file as `no_rate_limit` (`true` = OFF, `false` = ON) — that key is kept as an alias for backward compatibility; always use `settings set rate_limit on|off` or the settings menu, both of which use the positive form.

**Safety override:** with `--allow-remote-lab`, rate limiting is **forced ON** whatever the settings say, with a printed note.

## Language

Default **`en`**. `en` = everything in English. `id` = **ONLY** three things become Indonesian: the verbose log language, the menu language, and `manual-test.md`. Everything else (audit report, documentation, PoC, technique, Telegram finding messages) stays English. The `--lang id|en` flag overrides per run.

## Telegram auto-delete

`telegram_autodelete_seconds` — default **60** seconds for non-finding notifications (queue summary, digest, "audit all" notice, test messages). Findings + their files are **PERMANENT** and are never deleted. `0` = don't delete. Deletion runs in a background process and never blocks the sender.

## Tactic budget

`tactics_budget` — default **50,000** (range 1–181,731). Per-run override: `--tactics N` / `--tactics max` (= 181,731). The total unique tactic space is 181,731, so `--tactics max` now covers the whole tactic space — smart ordering still runs the highest-probability tactics first.

## Audit presets

`quick` / `full` / `deep` — one choice that bundles a tactics budget with a vector set. `quick` is light: **10,000** tactics and only the **core vectors** (the attack-vector matrix's top-priority tier, priority 5). `full` is the default: **50,000** tactics and the **default vectors** (the per-type priority vectors from the matrix). `deep` is maximum: **181,731** tactics (the whole tactic space) and **all vectors** in the matrix. The interactive menu asks for a preset at the end of the audit flow instead of a tactics number; on the command line use `--preset quick|full|deep` (it overrides `--tactics` for the budget, while `--tactics N|max` itself is unchanged). The preset used is recorded in the audit's `matrix.json`.

## Config file

`~/.config/wp-audit/config.yaml`:

```yaml
lab_url: http://127.0.0.1:8080
default_roles: [unauthenticated, subscriber, customer]
notifications:
  telegram: true
wpscan_token: ""
severity_focus:
  low: true
  medium: true
  high: true
  critical: true
  zero-day: true
language: en
# rate limit OFF (stored as no_rate_limit: true = no throttling)
no_rate_limit: true
telegram_autodelete_seconds: 60
tactics_budget: 50000
queue:
  static_only: false
```

Tokens via environment variables: `WPSCAN_TOKEN`, `WP_AUDIT_TG_TOKEN`, `WP_AUDIT_TG_CHAT_ID`. Never hardcode a token, commit it to the repo, or print it in logs.
