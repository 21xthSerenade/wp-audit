<?php
/**
 * CLEAN C14 — disk usage (safe mirror of Golden Target G14).
 *
 * The command is fixed, the directory comes from a hardcoded
 * allowlist, and the path is escaped before it reaches the shell,
 * so no user input can change the command. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_clean_disk', 'golden_clean_disk_shortcode' );

function golden_clean_disk_shortcode() {
    $allowed = array(
        'uploads' => WP_CONTENT_DIR . '/uploads',
        'plugins' => WP_PLUGIN_DIR,
    );
    $key = isset( $_GET['dir'] ) ? sanitize_key( $_GET['dir'] ) : 'uploads';
    if ( ! isset( $allowed[ $key ] ) ) {
        return 'Unknown directory.';
    }
    $output = shell_exec( 'du -sh ' . escapeshellarg( $allowed[ $key ] ) );
    return esc_html( $output );
}
