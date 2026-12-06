<?php
/**
 * FIXTURE BUG G6 — server-side request forgery (SSRF).
 *
 * The shortcode fetches a URL taken straight from a query parameter,
 * with no allowlist, so a caller can make the server request internal
 * addresses. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_fetch', 'golden_fetch_shortcode' );

function golden_fetch_shortcode() {
    $url = $_GET['url'];
    $response = wp_remote_get( $url );
    if ( is_wp_error( $response ) ) {
        return 'Fetch failed.';
    }
    return 'Fetched ' . strlen( wp_remote_retrieve_body( $response ) ) . ' bytes.';
}
