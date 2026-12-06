<?php
/**
 * CLEAN C10 — note viewer (safe mirror of Golden Target G10).
 *
 * The handler requires a login, a valid request token, and either
 * ownership of the note or the capability to edit other people's
 * posts, so one user cannot read another user's private note. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'wp_ajax_golden_clean_view_note', 'golden_clean_view_note' );

function golden_clean_view_note() {
    if ( ! current_user_can( 'read' ) ) {
        wp_die( 'Not allowed.' );
    }
    check_ajax_referer( 'golden_clean_view_nonce' );
    $note = get_post( absint( $_GET['note_id'] ) );
    if ( ! $note ) {
        wp_die( 'Not found.' );
    }
    if ( (int) $note->post_author !== get_current_user_id() && ! current_user_can( 'edit_others_posts' ) ) {
        wp_die( 'Not yours.' );
    }
    echo esc_html( $note->post_title );
    echo esc_html( $note->post_content );
    wp_die();
}
