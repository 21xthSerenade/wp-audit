<?php
/**
 * FIXTURE BUG G7 — PHP object injection via unserialize on user input.
 *
 * The handler unserializes a POST value directly. If any class with
 * a magic method is loaded, attacker-controlled serialized data can
 * trigger it. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_import_data' );

function golden_import_data() {
    if ( ! isset( $_POST['golden_data'] ) ) {
        return;
    }
    $data = unserialize( $_POST['golden_data'] );
    update_option( 'golden_imported', $data );
}
