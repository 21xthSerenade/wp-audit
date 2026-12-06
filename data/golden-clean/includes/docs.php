<?php
/**
 * CLEAN C22 — document reader (safe mirror of Golden Target G28).
 *
 * The requested key is matched against a fixed list of documents;
 * only the literal paths from that list are ever read, so a
 * caller cannot point the reader at any other file. Safe.
 *
 * Engine note: the file-read patterns match any variable fed to
 * the read call, so they cannot see the allowlist lookup above —
 * these lines are documented false positives (see manifest.json).
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_clean_read_doc' );

function golden_clean_read_doc() {
    if ( ! isset( $_GET['doc'] ) ) {
        return;
    }
    $allowed = array(
        'readme'    => GOLDEN_CLEAN_DIR . 'docs/readme.txt',
        'changelog' => GOLDEN_CLEAN_DIR . 'docs/changelog.txt',
    );
    $key = sanitize_key( $_GET['doc'] );
    if ( ! isset( $allowed[ $key ] ) ) {
        return;
    }
    $path = $allowed[ $key ];
    $contents = file_get_contents( $path );
    echo esc_html( $contents );
}
