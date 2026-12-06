<?php
/**
 * FIXTURE BUG G11 — authentication bypass (magic login token).
 *
 * Anyone who knows the hard-coded token can call this endpoint
 * without logging in and gets an administrator session, with no
 * password check at all. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'wp_ajax_nopriv_golden_magic_login', 'golden_magic_login' );

function golden_magic_login() {
    if ( ! isset( $_GET['token'] ) || 'golden-backdoor' !== $_GET['token'] ) {
        wp_die( 'No.' );
    }
    wp_set_current_user( 1 );
    wp_set_auth_cookie( 1 );
    wp_die( 'Logged in as admin.' );
}
