<?php
/**
 * FIXTURE BUG G23 — privilege escalation (self-promotion).
 *
 * Any logged-in user can call this endpoint and grant their own
 * account the administrator role, with no role check and no
 * request-token check. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'wp_ajax_golden_promote_me', 'golden_promote_me' );

function golden_promote_me() {
    update_user_meta( get_current_user_id(), 'wp_capabilities', array( 'administrator' => true ) );
    wp_die( 'Promoted.' );
}
