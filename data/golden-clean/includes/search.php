<?php
/**
 * CLEAN C1 — search shortcode (safe mirror of Golden Target G1).
 *
 * The query parameter is sanitized, then escaped on output, so
 * markup in the input can never run as code in the visitor's
 * browser. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_clean_search', 'golden_clean_search_shortcode' );

function golden_clean_search_shortcode() {
    $q = sanitize_text_field( wp_unslash( $_GET['q'] ) );
    echo esc_html( $q );
    return '';
}
