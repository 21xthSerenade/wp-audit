<?php
/**
 * FIXTURE BUG G25 — SQL injection via a query built in a variable.
 *
 * The shortcode builds the query string from a query parameter in
 * a variable first, then passes the variable to the database, with
 * no prepare step, so an attacker can rewrite the query.
 * Intentional fixture bug.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_search_posts', 'golden_search_posts_shortcode' );

function golden_search_posts_shortcode() {
    global $wpdb;
    $query = "SELECT * FROM {$wpdb->posts} WHERE post_title LIKE '%" . $_GET['s'] . "%'";
    $rows = $wpdb->get_results( $query );
    return 'Found ' . count( $rows ) . ' post(s).';
}
