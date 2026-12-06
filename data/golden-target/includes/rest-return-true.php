<?php
/**
 * FIXTURE BUG G27 — public REST route (permission callback always true).
 *
 * This route returns a stored secret to anyone who calls it,
 * because its permission callback always allows the request.
 * Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'rest_api_init', 'golden_register_open_routes' );

function golden_register_open_routes() {
    register_rest_route( 'golden/v1', '/open', array(
        'methods'  => 'GET',
        'callback' => 'golden_rest_open',
        'permission_callback' => '__return_true',
    ) );
}

function golden_rest_open() {
    return array(
        'secret' => get_option( 'golden_secret', 'fixture-secret-value' ),
    );
}
