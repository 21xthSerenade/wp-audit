<?php
/**
 * Plugin Name: Golden Clean
 * Plugin URI: https://example.com/golden-clean
 * Description: CLEAN counterpart of the Golden Target fixture: the same kinds of features, written safely (escaped output, prepared queries, capability checks, nonces, validated file handling). No planted bugs. Lab-only sample for measuring the wp-audit false-positive rate.
 * Version: 1.0.0
 * Author: wp-audit
 * License: GPLv2 or later
 * Text Domain: golden-clean
 *
 * This plugin is the clean pair of Golden Target. It mirrors every
 * feature shape of that fixture — search, lookup, settings, REST,
 * templates, fetch, import, redirect, notes, login, upload,
 * calculator, shell, DOM output, debug, file write, ZIP extract,
 * CSV export, avatar check, role assignment, document read — but
 * each one is written the safe way. Run the wp-audit static engine
 * against this directory: the only findings it should report are the
 * documented false positives in manifest.json (variable-fed sinks
 * the regex engine cannot trace through upstream validation).
 * See README.md in this directory.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

define( 'GOLDEN_CLEAN_VERSION', '1.0.0' );
define( 'GOLDEN_CLEAN_DIR', plugin_dir_path( __FILE__ ) );

require_once GOLDEN_CLEAN_DIR . 'includes/search.php';
require_once GOLDEN_CLEAN_DIR . 'includes/lookup.php';
require_once GOLDEN_CLEAN_DIR . 'includes/settings.php';
require_once GOLDEN_CLEAN_DIR . 'includes/rest.php';
require_once GOLDEN_CLEAN_DIR . 'includes/templates.php';
require_once GOLDEN_CLEAN_DIR . 'includes/fetch.php';
require_once GOLDEN_CLEAN_DIR . 'includes/import.php';
require_once GOLDEN_CLEAN_DIR . 'includes/redirect.php';
require_once GOLDEN_CLEAN_DIR . 'includes/notes.php';
require_once GOLDEN_CLEAN_DIR . 'includes/view-note.php';
require_once GOLDEN_CLEAN_DIR . 'includes/login.php';
require_once GOLDEN_CLEAN_DIR . 'includes/upload.php';
require_once GOLDEN_CLEAN_DIR . 'includes/calculator.php';
require_once GOLDEN_CLEAN_DIR . 'includes/disk.php';
require_once GOLDEN_CLEAN_DIR . 'includes/dom.php';
require_once GOLDEN_CLEAN_DIR . 'includes/debug.php';
require_once GOLDEN_CLEAN_DIR . 'includes/write.php';
require_once GOLDEN_CLEAN_DIR . 'includes/extract.php';
require_once GOLDEN_CLEAN_DIR . 'includes/export.php';
require_once GOLDEN_CLEAN_DIR . 'includes/avatar.php';
require_once GOLDEN_CLEAN_DIR . 'includes/roles.php';
require_once GOLDEN_CLEAN_DIR . 'includes/docs.php';
