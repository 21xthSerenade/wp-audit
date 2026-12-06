<?php
/**
 * FIXTURE BUG G1 — reflected cross-site scripting (XSS).
 *
 * The shortcode echoes a query parameter with no escaping, so any
 * visitor who opens a crafted link runs attacker JavaScript in their
 * own browser session. Intentional fixture bug — see README.md.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_search', 'golden_search_shortcode' );

function golden_search_shortcode() {
    echo $_GET['q'];
    return '';
}
