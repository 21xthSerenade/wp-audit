<?php
/**
 * CLEAN C18 — ZIP extract (safe mirror of Golden Target G20).
 *
 * Every entry name in the archive is checked before extraction:
 * any entry that tries to escape the target directory stops the
 * whole extract. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_clean_extract_zip' );

function golden_clean_extract_zip() {
    if ( ! isset( $_FILES['golden_clean_zip'] ) ) {
        return;
    }
    if ( ! current_user_can( 'manage_options' ) ) {
        return;
    }
    $zip = new ZipArchive();
    $zip->open( $_FILES['golden_clean_zip']['tmp_name'] );
    for ( $i = 0; $i < $zip->numFiles; $i++ ) {
        $entry = $zip->getNameIndex( $i );
        if ( false !== strpos( $entry, '..' ) || '/' === substr( $entry, 0, 1 ) ) {
            $zip->close();
            return;
        }
    }
    $zip->extractTo( WP_CONTENT_DIR . '/uploads/golden-clean-extract' );
    $zip->close();
}
