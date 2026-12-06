<?php
/**
 * FIXTURE BUG G16 — cross-site request forgery (CSRF).
 *
 * This settings form handler checks that the caller is an
 * administrator, but it never verifies a request token, so a
 * cross-site request from an administrator's browser changes the
 * setting. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'admin_post_golden_set_message', 'golden_set_message' );

function golden_set_message() {
    if ( ! current_user_can( 'manage_options' ) ) {
        wp_die( 'Not allowed.' );
    }
    update_option( 'golden_message', $_POST['message'] );
    wp_redirect( admin_url() );
    exit;
}
