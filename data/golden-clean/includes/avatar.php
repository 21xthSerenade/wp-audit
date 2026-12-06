<?php
/**
 * CLEAN C20 — avatar check (safe mirror of Golden Target G22).
 *
 * The requested name is sanitized, the path is resolved to its
 * real location, and it must stay inside the uploads directory —
 * so a Phar archive path can never reach the filesystem check.
 * Safe.
 *
 * Engine note: the file-operation pattern matches any variable
 * fed to the check, so it cannot see the realpath + directory
 * validation above — this line is a documented false positive
 * (see manifest.json).
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_clean_check_avatar' );

function golden_clean_check_avatar() {
    if ( ! isset( $_GET['golden_clean_avatar'] ) ) {
        return;
    }
    $base = realpath( WP_CONTENT_DIR . '/uploads' );
    $path = realpath( WP_CONTENT_DIR . '/uploads/' . sanitize_file_name( wp_unslash( $_GET['golden_clean_avatar'] ) ) );
    if ( false === $path || false === $base || 0 !== strpos( $path, $base ) ) {
        return;
    }
    if ( file_exists( $path ) ) {
        echo 'File exists.';
    }
}
