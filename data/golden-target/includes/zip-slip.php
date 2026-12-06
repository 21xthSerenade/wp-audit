<?php
/**
 * FIXTURE BUG G20 — ZIP slip (path traversal on archive extract).
 *
 * The handler extracts an uploaded archive without checking the
 * entry names, so an entry like ../shell.php escapes the target
 * directory and lands anywhere on disk. The engine records the
 * extract sink but raises no finding for it, so this bug needs a
 * lab probe. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_extract_zip' );

function golden_extract_zip() {
    if ( ! isset( $_FILES['golden_zip'] ) ) {
        return;
    }
    $zip = new ZipArchive();
    $zip->open( $_FILES['golden_zip']['tmp_name'] );
    $zip->extractTo( WP_CONTENT_DIR . '/uploads/golden-extract' );
    $zip->close();
}
