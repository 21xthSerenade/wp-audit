<?php
/**
 * CLEAN C7 — data import (safe mirror of Golden Target G7 and G15).
 *
 * User-supplied structured data is decoded as JSON, never
 * unserialized, so no object can be injected. User-supplied XML is
 * parsed with network access disabled, so no external entity can
 * be resolved. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_clean_import_data' );
add_action( 'init', 'golden_clean_import_xml' );

function golden_clean_import_data() {
    if ( ! isset( $_POST['golden_clean_data'] ) ) {
        return;
    }
    $data = json_decode( wp_unslash( $_POST['golden_clean_data'] ), true );
    if ( ! is_array( $data ) ) {
        return;
    }
    update_option( 'golden_clean_imported', $data );
}

function golden_clean_import_xml() {
    if ( ! isset( $_POST['xml'] ) ) {
        return;
    }
    $doc = simplexml_load_string( wp_unslash( $_POST['xml'] ), 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOERROR );
    if ( ! $doc ) {
        return;
    }
    update_option( 'golden_clean_imported_title', (string) $doc->title );
}
