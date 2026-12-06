<?php
/**
 * CLEAN C16 — debug output (safe mirror of Golden Target G18).
 *
 * The shortcode shows nothing to regular visitors — only the
 * plugin version, and only to administrators. No server or PHP
 * configuration is ever printed. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_clean_debug', 'golden_clean_debug_shortcode' );

function golden_clean_debug_shortcode() {
    if ( ! current_user_can( 'manage_options' ) ) {
        return '';
    }
    return 'Golden Clean version ' . esc_html( GOLDEN_CLEAN_VERSION ) . '.';
}
