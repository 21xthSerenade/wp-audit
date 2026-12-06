<?php
/**
 * CLEAN C8 — redirect (safe mirror of Golden Target G8 and G24).
 *
 * The target URL is validated against the site's own host before
 * the redirect happens, so a caller cannot send visitors to an
 * attacker site. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_clean_go_redirect' );

function golden_clean_go_redirect() {
    if ( ! isset( $_GET['next'] ) ) {
        return;
    }
    $url = wp_validate_redirect( wp_unslash( $_GET['next'] ), home_url() );
    wp_safe_redirect( $url );
    exit;
}
