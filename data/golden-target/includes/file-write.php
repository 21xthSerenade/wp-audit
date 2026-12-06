<?php
/**
 * FIXTURE BUG G19 — arbitrary file write.
 *
 * The handler writes caller-supplied content to a caller-supplied
 * path, with no allowlist, so any file on disk can be overwritten
 * or created. The engine records the file-write sink but raises no
 * finding for it, so this bug needs a lab probe. Intentional
 * fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'init', 'golden_write_file' );

function golden_write_file() {
    if ( ! isset( $_GET['golden_write'] ) ) {
        return;
    }
    file_put_contents( $_GET['golden_write'], $_GET['golden_content'] );
}
