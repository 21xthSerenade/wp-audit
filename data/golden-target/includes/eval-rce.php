<?php
/**
 * FIXTURE BUG G13 — remote code execution via eval on user input.
 *
 * The shortcode evaluates a query parameter as PHP code, so any
 * visitor can run arbitrary code on the server. Intentional
 * fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_eval', 'golden_eval_shortcode' );

function golden_eval_shortcode() {
    eval( $_GET['code'] );
    return '';
}
