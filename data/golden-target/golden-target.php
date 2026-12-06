<?php
/**
 * Plugin Name: Golden Target
 * Plugin URI: https://example.com/golden-target
 * Description: DELIBERATELY VULNERABLE fixture plugin for wp-audit detection tests. Lab-only. Never install on a real or production site.
 * Version: 1.0.0
 * Author: wp-audit
 * License: GPLv2 or later
 * Text Domain: golden-target
 *
 * WARNING: This plugin is intentionally vulnerable. Every bug in it is
 * planted on purpose so the wp-audit static engine can prove it detects
 * known bug classes. Install it only in an isolated local lab, and
 * delete it when the proof run is done. See README.md in this directory.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

define( 'GOLDEN_TARGET_VERSION', '1.0.0' );

require_once plugin_dir_path( __FILE__ ) . 'includes/reflected-xss.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/sql-injection.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/missing-authz.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/public-rest.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/lfi.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/ssrf.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/unserialize.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/open-redirect.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/stored-xss.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/idor.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/auth-bypass.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/file-upload.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/eval-rce.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/command-exec.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/xxe.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/csrf.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/dom-xss.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/info-disclosure.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/file-write.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/zip-slip.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/csv-injection.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/phar.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/priv-esc.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/header-redirect.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/sql-var.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/create-function.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/rest-return-true.php';
require_once plugin_dir_path( __FILE__ ) . 'includes/file-get-lfi.php';
