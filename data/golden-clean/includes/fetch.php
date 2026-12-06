<?php
/**
 * CLEAN C6 — remote fetch (safe mirror of Golden Target G6).
 *
 * The requested URL is checked against a host allowlist before
 * anything is fetched, so the server can only request the hosts
 * on that list. Safe.
 *
 * Engine note: the remote-request pattern matches any variable
 * fed to the fetch call, so it cannot see the allowlist check
 * above — this line is a documented false positive (see
 * manifest.json).
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_clean_fetch', 'golden_clean_fetch_shortcode' );

function golden_clean_fetch_shortcode() {
    $url = esc_url_raw( wp_unslash( $_GET['url'] ) );
    $allowed_hosts = array( 'example.com', 'wordpress.org' );
    $host = wp_parse_url( $url, PHP_URL_HOST );
    if ( ! in_array( $host, $allowed_hosts, true ) ) {
        return 'Host not allowed.';
    }
    $response = wp_remote_get( $url );
    if ( is_wp_error( $response ) ) {
        return 'Fetch failed.';
    }
    return 'Fetched ' . strlen( wp_remote_retrieve_body( $response ) ) . ' bytes.';
}
