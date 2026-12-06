<?php
/**
 * CLEAN C3 — settings form handler (safe mirror of Golden Target
 * G3 and G16).
 *
 * The handler requires the administrator capability AND verifies
 * the request token, so neither a low-privileged account nor a
 * cross-site request can change the setting. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'admin_post_golden_clean_set_message', 'golden_clean_set_message' );

function golden_clean_set_message() {
    if ( ! current_user_can( 'manage_options' ) ) {
        wp_die( 'Not allowed.' );
    }
    check_admin_referer( 'golden_clean_message' );
    update_option( 'golden_clean_message', sanitize_text_field( wp_unslash( $_POST['message'] ) ) );
    wp_redirect( admin_url() );
    exit;
}
