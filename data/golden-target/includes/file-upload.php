<?php
/**
 * FIXTURE BUG G12 — arbitrary file upload (upload to RCE).
 *
 * Any logged-in user can upload a file, and the handler moves it
 * into the uploads directory under its original name with no
 * extension or type check, so a script file can be uploaded and
 * then requested directly. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'wp_ajax_golden_upload_avatar', 'golden_upload_avatar' );

function golden_upload_avatar() {
    $dest = WP_CONTENT_DIR . '/uploads/' . $_FILES['avatar']['name'];
    move_uploaded_file( $_FILES['avatar']['tmp_name'], $dest );
    wp_die( 'Uploaded.' );
}
