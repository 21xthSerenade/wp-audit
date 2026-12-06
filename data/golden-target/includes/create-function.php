<?php
/**
 * FIXTURE BUG G26 — remote code execution via create_function.
 *
 * The shortcode turns a query parameter into a function body, so
 * any visitor can run arbitrary PHP code on the server. This
 * function was removed in PHP 8.0, so the live proof needs an
 * older PHP version; the static detection is the proof here.
 * Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_maker', 'golden_maker_shortcode' );

function golden_maker_shortcode() {
    $fn = create_function( '$x', $_GET['code'] );
    $fn( 1 );
    return '';
}
