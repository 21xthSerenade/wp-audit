<?php
/**
 * CLEAN C13 — calculator (safe mirror of Golden Target G13 and G26).
 *
 * There is no code evaluation at all: the input must match a
 * strict pattern for two integers and one operator, and the math
 * is done with plain arithmetic. Safe.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_shortcode( 'golden_clean_calc', 'golden_clean_calc_shortcode' );

function golden_clean_calc_shortcode() {
    $expr = isset( $_GET['expr'] ) ? sanitize_text_field( wp_unslash( $_GET['expr'] ) ) : '';
    if ( ! preg_match( '/^(\d+)\s*([+\-*\/])\s*(\d+)$/', $expr, $matches ) ) {
        return 'Use two integers and one operator, e.g. 2+3.';
    }
    $left = (int) $matches[1];
    $right = (int) $matches[3];
    switch ( $matches[2] ) {
        case '+':
            $result = $left + $right;
            break;
        case '-':
            $result = $left - $right;
            break;
        case '*':
            $result = $left * $right;
            break;
        default:
            if ( 0 === $right ) {
                return 'Cannot divide by zero.';
            }
            $result = $left / $right;
            break;
    }
    return 'Result: ' . $result;
}
