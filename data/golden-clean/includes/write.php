<?php
/**
 * CLEAN C17 — file write (safe mirror of Golden Target G19).
 *
 * Only administrators can trigger it, the file name is sanitized,
 * the file always lands inside the uploads directory under a
 * fixed prefix, and the content is fixed text — so no caller can
 * choose the path or the content. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_clean_write_file' );

function golden_clean_write_file() {
    if ( ! isset( $_GET['golden_clean_write'] ) ) {
        return;
    }
    if ( ! current_user_can( 'manage_options' ) ) {
        return;
    }
    $name = sanitize_file_name( wp_unslash( $_GET['golden_clean_write'] ) );
    $path = WP_CONTENT_DIR . '/uploads/golden-clean-' . $name;
    file_put_contents( $path, 'Written by Golden Clean.' );
}
