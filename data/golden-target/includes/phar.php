<?php
/**
 * FIXTURE BUG G22 — Phar deserialization via a user-controlled path.
 *
 * The handler passes a caller-supplied path to a filesystem check.
 * When the path points at a Phar archive, reading its metadata
 * unserializes attacker-controlled data. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_check_avatar' );

function golden_check_avatar() {
    if ( ! isset( $_GET['golden_avatar'] ) ) {
        return;
    }
    $path = $_GET['golden_avatar'];
    if ( file_exists( $path ) ) {
        echo 'File exists.';
    }
}
