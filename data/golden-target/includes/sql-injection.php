<?php
/**
 * FIXTURE BUG G2 — SQL injection.
 *
 * The shortcode builds a database query by interpolating a query
 * parameter straight into the SQL string, with no prepare step, so
 * an attacker can rewrite the query. Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_lookup', 'golden_lookup_shortcode' );

function golden_lookup_shortcode() {
    global $wpdb;
    $post_id = $_GET['id'];
    $rows = $wpdb->get_results( "SELECT * FROM {$wpdb->posts} WHERE ID = $post_id" );
    if ( empty( $rows ) ) {
        return 'No post found.';
    }
    return 'Found ' . count( $rows ) . ' post(s).';
}
