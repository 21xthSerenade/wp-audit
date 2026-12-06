"""wp-audit — threat-model card per plugin (STUB v1.1).

DESIGN (not implemented yet — target v1.1):
    `wp-audit threatmodel <slug>` reads the static.analyze() results then
    builds one threat-model card for that plugin:

    - Trust boundaries: which code runs as admin vs as an ordinary
      user (entry point per role: unauthenticated, subscriber,
      contributor, admin), and where that boundary is crossed (e.g. AJAX
      nopriv touching admin options).
    - Roles: the lowest role that can reach each entry point.
    - Data flows: data flow from user input ($_GET/$_POST/REST body)
      to dangerous sinks (echo, $wpdb->query, move_uploaded_file,
      update_option) — summarized from sinks + entry_points in static.json.
    - Crown jewels: the most valuable assets in that plugin — options that
      store tokens/keys (e.g. *_api_key, *_secret, *_token),
      file uploads, and admin capabilities (edit_plugins, install_plugins)
      reachable via the plugin's handlers.

    Output: one section in report.md + a threat-model.md file in audit_dir.

    The build_threat_model() function below deliberately raises
    NotImplementedError("v1.1") — do NOT pretend to return an empty
    card or a fake card. cmd_threatmodel() prints the v1.1 message and
    returns exit code 2.
"""

# v1.1 — not implemented yet.


def build_threat_model(root_dir):
    """Build a threat-model card from the plugin code in `root_dir`.

    v1.1 — not implemented yet.
    """
    raise NotImplementedError(
        "v1.1 — threat-model card not implemented yet")


def cmd_threatmodel(args):
    """Handler CLI `wp-audit threatmodel <slug>` (stub v1.1)."""
    print("v1.1 — threat-model card not implemented yet "
          "(wp-audit threatmodel)")
    return 2


if __name__ == "__main__":
    import sys
    sys.exit(cmd_threatmodel(sys.argv[1:]))
