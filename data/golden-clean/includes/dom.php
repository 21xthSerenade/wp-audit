<?php
/**
 * CLEAN C15 — DOM output (safe mirror of Golden Target G17).
 *
 * The shortcode prints a script that writes the page URL fragment
 * into the page as plain text, never as HTML, so markup in the
 * fragment cannot run. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_clean_dom', 'golden_clean_dom_shortcode' );

function golden_clean_dom_shortcode() {
    return '<div id="golden-clean-dom"></div><script>document.getElementById("golden-clean-dom").textContent = location.hash.slice(1);</script>';
}
