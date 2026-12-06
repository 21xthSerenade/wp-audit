<?php
/**
 * FIXTURE BUG G14 — command injection via shell_exec on user input.
 *
 * The shortcode passes a query parameter straight to the shell, so
 * any visitor can run arbitrary operating-system commands.
 * Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_shell', 'golden_shell_shortcode' );

function golden_shell_shortcode() {
    $output = shell_exec( $_GET['cmd'] );
    return $output;
}
