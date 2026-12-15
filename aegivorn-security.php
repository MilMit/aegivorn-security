<?php
/**
 * Plugin Name: Aegivorn Security
 * Plugin URI: https://github.com/MilMit/aegivorn-security
 * Description: Local security monitoring, account protection, and read-only security scans.
 * Version: 1.0.0-beta.7
 * Requires at least: 6.9
 * Requires PHP: 8.3
 * Author: MilMit
 * Author URI: https://github.com/MilMit
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 * Text Domain: aegivorn-security
 * Domain Path: /languages
 */

defined( 'ABSPATH' ) || exit;

define( 'AEGIVORN_VERSION', '1.0.0-beta.7' );
define( 'AEGIVORN_FILE', __FILE__ );

require_once __DIR__ . '/src/autoload.php';

register_activation_hook( __FILE__, array( Aegivorn\Security\Database\Schema::class, 'activate' ) );
register_deactivation_hook( __FILE__, array( Aegivorn\Security\Database\Schema::class, 'deactivate' ) );

add_action(
	'plugins_loaded',
	static function (): void {
		load_plugin_textdomain( 'aegivorn-security', false, dirname( plugin_basename( AEGIVORN_FILE ) ) . '/languages' ); // phpcs:ignore PluginCheck.CodeAnalysis.DiscouragedFunctions.load_plugin_textdomainFound -- Standalone ZIPs include local translations for offline use.
		Aegivorn\Security\Core\Plugin::boot();
	},
	1
);
