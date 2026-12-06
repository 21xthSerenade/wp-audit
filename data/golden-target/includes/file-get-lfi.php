<?php
/**
 * FIXTURE BUG G28 — local file inclusion via file read on user input.
 *
 * The handler reads a file path taken straight from a query
 * parameter and prints its contents, with no allowlist, so a
 * caller can read any file on disk. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_read_doc' );

function golden_read_doc() {
    if ( ! isset( $_GET['doc'] ) ) {
        return;
    }
    $contents = file_get_contents( $_GET['doc'] );
    echo $contents;
}
