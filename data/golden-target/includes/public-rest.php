<?php
/**
 * FIXTURE BUG G4 — public REST route (missing permission callback).
 *
 * This route returns a stored secret to anyone who calls it, with no
 * login and no permission check, because no permission callback is
 * registered for it. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'rest_api_init', 'golden_register_routes' );

function golden_register_routes() {
    register_rest_route( 'golden/v1', '/secret', array(
        'methods'  => 'GET',
        'callback' => 'golden_rest_secret',
    ) );
}

function golden_rest_secret() {
    return array(
        'secret' => get_option( 'golden_secret', 'fixture-secret-value' ),
    );
}
