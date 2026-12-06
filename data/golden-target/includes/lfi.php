<?php
/**
 * FIXTURE BUG G5 — local file inclusion / path traversal.
 *
 * The loader includes a file path taken straight from a query
 * parameter, with no allowlist and no basename check, so a caller
 * can point it at any file on disk. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_template_loader' );

function golden_template_loader() {
    if ( ! isset( $_GET['golden_tpl'] ) ) {
        return;
    }
    $file = $_GET['golden_tpl'];
    include( $file );
}
