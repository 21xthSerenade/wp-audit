<?php
/**
 * FIXTURE BUG G8 — open redirect.
 *
 * The handler redirects the visitor to a URL taken straight from a
 * query parameter, with no allowlist, so a crafted link can send
 * visitors to an attacker site. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_go_redirect' );

function golden_go_redirect() {
    if ( ! isset( $_GET['next'] ) ) {
        return;
    }
    wp_redirect( $_GET['next'] );
    exit;
}
