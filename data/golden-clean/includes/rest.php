<?php
/**
 * CLEAN C4 — REST route (safe mirror of Golden Target G4 and G27).
 *
 * The route has a permission callback that requires a logged-in
 * user, so anonymous callers get nothing. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'rest_api_init', 'golden_clean_register_routes' );

function golden_clean_register_routes() {
    register_rest_route( 'golden-clean/v1', '/status', array(
        'methods'  => 'GET',
        'callback' => 'golden_clean_rest_status',
        'permission_callback' => 'golden_clean_can_view',
    ) );
}

function golden_clean_can_view() {
    return current_user_can( 'read' );
}

function golden_clean_rest_status() {
    return array(
        'status'  => 'ok',
        'version' => GOLDEN_CLEAN_VERSION,
    );
}
