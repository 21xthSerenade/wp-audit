<?php
/**
 * CLEAN C5 — template loader (safe mirror of Golden Target G5).
 *
 * The requested name is sanitized and matched against a fixed
 * list; only literal paths from that list are ever included, so a
 * caller cannot point the loader at any other file. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_clean_template_loader' );

function golden_clean_template_loader() {
    if ( ! isset( $_GET['golden_clean_tpl'] ) ) {
        return;
    }
    $tpl = sanitize_file_name( wp_unslash( $_GET['golden_clean_tpl'] ) );
    if ( 'about' === $tpl ) {
        include GOLDEN_CLEAN_DIR . 'templates/about.php';
    } elseif ( 'contact' === $tpl ) {
        include GOLDEN_CLEAN_DIR . 'templates/contact.php';
    }
}
