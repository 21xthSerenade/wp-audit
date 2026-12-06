<?php
/**
 * CLEAN C2 — post lookup (safe mirror of Golden Target G2 and G25).
 *
 * Lookup by ID uses the core API with an integer cast, so no SQL is
 * built from user input at all. The title search uses a prepared
 * query with a placeholder, so the search term can never rewrite
 * the query. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_clean_lookup', 'golden_clean_lookup_shortcode' );
add_shortcode( 'golden_clean_search_posts', 'golden_clean_search_posts_shortcode' );

function golden_clean_lookup_shortcode() {
    $post = get_post( absint( $_GET['id'] ) );
    if ( ! $post ) {
        return 'No post found.';
    }
    return 'Found: ' . esc_html( $post->post_title );
}

function golden_clean_search_posts_shortcode() {
    global $wpdb;
    $term = '%' . $wpdb->esc_like( sanitize_text_field( wp_unslash( $_GET['s'] ) ) ) . '%';
    $rows = $wpdb->get_results( $wpdb->prepare( "SELECT ID, post_title FROM {$wpdb->posts} WHERE post_title LIKE %s", $term ) );
    return 'Found ' . count( $rows ) . ' post(s).';
}
