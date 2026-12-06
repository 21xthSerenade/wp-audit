<?php
/**
 * CLEAN C21 — role assignment (safe mirror of Golden Target G23).
 *
 * Only a user who can manage other users can call it, the request
 * token is verified, and the target role comes from a fixed list
 * that excludes the administrator role — so nobody can promote
 * themselves or anyone else to administrator. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'wp_ajax_golden_clean_assign_role', 'golden_clean_assign_role' );

function golden_clean_assign_role() {
    if ( ! current_user_can( 'promote_users' ) ) {
        wp_die( 'Not allowed.' );
    }
    check_ajax_referer( 'golden_clean_role_nonce' );
    $user_id = absint( $_POST['user_id'] );
    $role = sanitize_key( $_POST['role'] );
    $allowed_roles = array( 'subscriber', 'contributor', 'author', 'editor' );
    if ( ! in_array( $role, $allowed_roles, true ) ) {
        wp_die( 'Role not allowed.' );
    }
    $user = new WP_User( $user_id );
    $user->set_role( $role );
    wp_die( 'Role assigned.' );
}
