<?php
/**
 * FIXTURE BUG G21 — CSV formula injection.
 *
 * The export writes user-supplied display names straight into a
 * CSV file with no formula sanitization, so a name starting with
 * =,+,-, or @ becomes a live formula when the file is opened in a
 * spreadsheet. The engine records the CSV sink but raises no
 * finding for it, so this bug needs a manual check. Intentional
 * fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_export_users' );

function golden_export_users() {
    if ( ! isset( $_GET['golden_export'] ) ) {
        return;
    }
    header( 'Content-Type: text/csv' );
    $out = fopen( 'php://output', 'w' );
    $users = get_users();
    foreach ( $users as $user ) {
        fputcsv( $out, array( $user->display_name, $user->user_email ) );
    }
    fclose( $out );
    exit;
}
