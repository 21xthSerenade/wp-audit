<?php
/**
 * CLEAN C11 — login (safe mirror of Golden Target G11).
 *
 * There is no magic token and no custom login logic at all: the
 * shortcode renders the core login form, and WordPress core checks
 * the password. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_clean_login', 'golden_clean_login_shortcode' );

function golden_clean_login_shortcode() {
    if ( is_user_logged_in() ) {
        return 'You are logged in.';
    }
    return wp_login_form( array( 'echo' => false ) );
}
