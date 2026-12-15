<?php
/** Aegivorn Security uninstall. */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

require_once __DIR__ . '/src/autoload.php';

use Aegivorn\Security\AdminShield\Access;
use Aegivorn\Security\AdminShield\LoginRoute;
use Aegivorn\Security\Database\Schema;
use Aegivorn\Security\Firewall\NetworkRules;
use Aegivorn\Security\Firewall\Traffic;
use Aegivorn\Security\Firewall\XmlRpc;
use Aegivorn\Security\Network\AlertDelivery;
use Aegivorn\Security\Network\ChecksumRefresh;
use Aegivorn\Security\Network\GitHubFeed;

Schema::eachSite(
	is_multisite(),
	static function (): void {
		global $wpdb;
		wp_clear_scheduled_hook( 'aegivorn_scan_tick' );
		wp_clear_scheduled_hook( 'aegivorn_maintenance' );
		wp_clear_scheduled_hook( ChecksumRefresh::HOOK );
		wp_clear_scheduled_hook( GitHubFeed::HOOK );
		$settings = get_option( 'aegivorn_settings' );
		if ( ! is_array( $settings ) || true !== ( $settings['delete_data'] ?? false ) ) {
			return;
		}
		foreach ( Schema::TABLES as $table ) {
			$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'aegivorn_' . $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Uninstall removes only plugin-owned tables.
		}
		foreach ( array( 'schema', 'settings', 'previous_settings', 'baseline', 'dataset', 'last_maintenance', 'last_alert', 'lockdown', 'core_checksums' ) as $key ) {
			delete_option( 'aegivorn_' . $key );
		}
		delete_option( ChecksumRefresh::OPTION );
		delete_option( ChecksumRefresh::MODE );
		delete_option( GitHubFeed::OPTION );
		delete_option( AlertDelivery::OPTION );
		delete_option( Access::OPTION );
		delete_option( LoginRoute::OPTION );
		delete_option( NetworkRules::OPTION );
		delete_option( Traffic::OPTION );
		delete_option( XmlRpc::OPTION );
		if ( ! is_multisite() ) {
			delete_metadata( 'user', 0, '_aegivorn_email_verified', '', true );
			delete_metadata( 'user', 0, '_aegivorn_workspace', '', true );
		}
	}
);
