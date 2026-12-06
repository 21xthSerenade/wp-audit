<?php
/**
 * FIXTURE BUG G24 — open redirect via a Location header.
 *
 * The handler sends the visitor to a URL taken straight from a
 * query parameter, with no allowlist, so a crafted link can send
 * visitors to an attacker site. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_header_redirect' );

function golden_header_redirect() {
    if ( ! isset( $_GET['to'] ) ) {
        return;
    }
    header( "Location: $_GET[to]" );
    exit;
}
