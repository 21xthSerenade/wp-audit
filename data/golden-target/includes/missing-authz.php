<?php
/**
 * FIXTURE BUG G3 — missing authorization and missing nonce
 * (broken access control).
 *
 * This form handler runs for any logged-in user and changes a stored
 * setting, but it never checks what role the caller has and never
 * verifies a nonce, so a low-privileged account can trigger it and a
 * cross-site request can trigger it. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'admin_post_golden_reset', 'golden_reset_handler' );

function golden_reset_handler() {
    update_option( 'golden_flag', 'reset-by-anyone' );
    wp_redirect( admin_url() );
    exit;
}
