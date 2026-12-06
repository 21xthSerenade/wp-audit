<?php
/**
 * CLEAN C12 — avatar upload (safe mirror of Golden Target G12).
 *
 * The handler requires the upload capability and a valid request
 * token, and the upload goes through the core uploader with an
 * explicit allowlist of image types, so no script file can be
 * stored and executed. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'wp_ajax_golden_clean_upload_avatar', 'golden_clean_upload_avatar' );

function golden_clean_upload_avatar() {
    if ( ! current_user_can( 'upload_files' ) ) {
        wp_die( 'Not allowed.' );
    }
    check_ajax_referer( 'golden_clean_avatar_nonce' );
    if ( empty( $_FILES['avatar'] ) ) {
        wp_die( 'No file.' );
    }
    $file = wp_handle_upload( $_FILES['avatar'], array(
        'mimes'     => array(
            'jpg|jpeg' => 'image/jpeg',
            'png'      => 'image/png',
        ),
        'test_form' => false,
    ) );
    if ( isset( $file['error'] ) ) {
        wp_die( esc_html( $file['error'] ) );
    }
    wp_die( 'Uploaded.' );
}
