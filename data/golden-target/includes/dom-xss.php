<?php
/**
 * FIXTURE BUG G17 — DOM-based cross-site scripting (DOM XSS).
 *
 * The shortcode prints a script that takes text from the page URL
 * fragment and writes it into the page as HTML, so a crafted link
 * runs attacker JavaScript in the visitor's browser. This is a
 * client-side bug: the server never sees the payload, so the
 * static engine cannot detect it. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_dom', 'golden_dom_shortcode' );

function golden_dom_shortcode() {
    return '<div id="golden-dom"></div><script>document.getElementById("golden-dom").innerHTML = location.hash.slice(1);</script>';
}
