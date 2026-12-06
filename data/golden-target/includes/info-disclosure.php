<?php
/**
 * FIXTURE BUG G18 — information disclosure (debug output).
 *
 * The shortcode dumps full server and PHP configuration details to
 * any visitor, including paths, versions, and environment values.
 * There is no dangerous sink call here for the engine to flag, so
 * this bug needs a manual check. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_debug', 'golden_debug_shortcode' );

function golden_debug_shortcode() {
    phpinfo();
    return '';
}
