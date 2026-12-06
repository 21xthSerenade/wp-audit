<?php
/**
 * FIXTURE BUG G10 — insecure direct object reference (IDOR / BOLA).
 *
 * Any logged-in user can ask for any private note by its ID and
 * read it, with no check that the caller owns the note and no
 * request-token check. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'wp_ajax_golden_view_note', 'golden_view_note' );

function golden_view_note() {
    $note = get_post( $_GET['note_id'] );
    if ( ! $note ) {
        wp_die( 'Not found.' );
    }
    echo $note->post_title;
    echo $note->post_content;
    wp_die();
}
