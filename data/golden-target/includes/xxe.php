<?php
/**
 * FIXTURE BUG G15 — XML external entity injection (XXE).
 *
 * The handler parses XML taken from a POST field with entity
 * expansion enabled, so a crafted document can read local files
 * through an external entity. The engine records the XML parser
 * sink but raises no finding for it, so this bug needs a lab
 * probe. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_import_xml' );

function golden_import_xml() {
    if ( ! isset( $_POST['xml'] ) ) {
        return;
    }
    $doc = simplexml_load_string( $_POST['xml'], 'SimpleXMLElement', LIBXML_NOENT );
    if ( ! $doc ) {
        return;
    }
    update_option( 'golden_imported_title', (string) $doc->title );
}
