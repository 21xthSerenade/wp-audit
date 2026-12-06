<?php
/**
 * FIXTURE BUG G9 — stored cross-site scripting (XSS).
 *
 * A low-privileged user can save a note containing markup, and the
 * shortcode prints the saved note without escaping, so the markup
 * runs in every visitor's browser. The store handler itself is
 * gated, so the static engine cannot see this bug: the sink is a
 * stored value, not direct user input. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'wp_ajax_golden_save_note', 'golden_save_note' );
add_shortcode( 'golden_note', 'golden_note_shortcode' );

function golden_save_note() {
    if ( ! current_user_can( 'edit_posts' ) ) {
        wp_die( 'Not allowed.' );
    }
    check_ajax_referer( 'golden_note_nonce' );
    update_option( 'golden_note', $_POST['note'] );
    wp_die( 'Saved.' );
}

function golden_note_shortcode() {
    echo get_option( 'golden_note', '' );
    return '';
}
