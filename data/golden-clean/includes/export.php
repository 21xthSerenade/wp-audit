<?php
/**
 * CLEAN C19 — CSV export (safe mirror of Golden Target G21).
 *
 * Every cell is checked before it is written: a value that starts
 * with a formula character is prefixed with a single quote, so it
 * stays plain text when the file is opened in a spreadsheet. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_clean_export_users' );

function golden_clean_export_users() {
    if ( ! isset( $_GET['golden_clean_export'] ) ) {
        return;
    }
    if ( ! current_user_can( 'export' ) ) {
        return;
    }
    header( 'Content-Type: text/csv' );
    $out = fopen( 'php://output', 'w' );
    $users = get_users();
    foreach ( $users as $user ) {
        $row = array(
            golden_clean_csv_cell( $user->display_name ),
            golden_clean_csv_cell( $user->user_email ),
        );
        fputcsv( $out, $row );
    }
    fclose( $out );
    exit;
}

function golden_clean_csv_cell( $value ) {
    $first = substr( (string) $value, 0, 1 );
    if ( in_array( $first, array( '=', '+', '-', '@', "\t", "\r" ), true ) ) {
        return "'" . $value;
    }
    return $value;
}
