<?php
/**
 * CLEAN C9 — stored note (safe mirror of Golden Target G9).
 *
 * The note is sanitized when stored and escaped when printed, so
 * markup in a saved note can never run in a visitor's browser.
 * The store handler also requires the editor capability and a
 * valid request token. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'wp_ajax_golden_clean_save_note', 'golden_clean_save_note' );
add_shortcode( 'golden_clean_note', 'golden_clean_note_shortcode' );

function golden_clean_save_note() {
    if ( ! current_user_can( 'edit_posts' ) ) {
        wp_die( 'Not allowed.' );
    }
    check_ajax_referer( 'golden_clean_note_nonce' );
    update_option( 'golden_clean_note', sanitize_textarea_field( wp_unslash( $_POST['note'] ) ) );
    wp_die( 'Saved.' );
}

function golden_clean_note_shortcode() {
    echo esc_html( get_option( 'golden_clean_note', '' ) );
    return '';
}
