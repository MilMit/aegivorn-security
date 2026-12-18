<?php
/**
 * Plugin Name: Aegivorn Security
 * Plugin URI: https://github.com/MilMit/aegivorn-security
 * Description: Local security monitoring, account protection, and read-only security scans.
 * Version: 1.0.2
 * Requires at least: 6.9
 * Requires PHP: 8.3
 * Author: MilMit
 * Author URI: https://milmit.net
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 * Text Domain: aegivorn-security
 * Domain Path: /languages
 */

defined( 'ABSPATH' ) || exit;

define( 'AEGIVORN_VERSION', '1.0.2' );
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

add_action(
	'admin_init',
	static function (): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- Read-only page/action check for per-user panel locale.
		$page = isset( $_GET['page'] ) && is_string( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		$ajax = defined( 'DOING_AJAX' ) && DOING_AJAX && isset( $_POST['action'] ) && is_string( $_POST['action'] ) && sanitize_key( wp_unslash( $_POST['action'] ) ) === 'aegivorn_scan_tick'; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Read-only locale check before AJAX handler.
		if ( $page !== 'aegivorn-security' && ! $ajax ) {
			return;
		}
		$locale = Aegivorn\Security\Admin\Workspace::preferences()['locale'];
		if ( $locale === 'site' ) {
			return;
		}
		unload_textdomain( 'aegivorn-security' );
		if ( $locale !== 'en_US' ) {
			$mo = plugin_dir_path( AEGIVORN_FILE ) . 'languages/aegivorn-security-' . $locale . '.mo';
			if ( is_file( $mo ) ) {
				load_textdomain( 'aegivorn-security', $mo );
			}
		}
	},
	1
);
