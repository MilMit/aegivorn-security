<?php
/** Aegivorn Security uninstall. */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

require_once __DIR__ . '/src/autoload.php';

use Aegivorn\Security\AdminShield\Access;
use Aegivorn\Security\AdminShield\LoginRoute;
use Aegivorn\Security\Database\Schema;
use Aegivorn\Security\Firewall\NetworkRules;
use Aegivorn\Security\Firewall\PatternRules;
use Aegivorn\Security\Firewall\Traffic;
use Aegivorn\Security\Firewall\XmlRpc;
use Aegivorn\Security\Network\AlertDelivery;
use Aegivorn\Security\Network\ChecksumRefresh;
use Aegivorn\Security\Network\GitHubFeed;
use Aegivorn\Security\Network\ThreatIpFeed;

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
		foreach ( array( 'schema', 'settings', 'previous_settings', 'baseline', 'dataset', 'last_maintenance', 'last_alert', 'last_scheduled_scan', 'last_spam_cleanup', 'last_weekly_digest', 'lockdown', 'core_checksums', 'central_key', 'central_sites' ) as $key ) {
			delete_option( 'aegivorn_' . $key );
		}
		delete_option( ChecksumRefresh::OPTION );
		delete_option( ChecksumRefresh::MODE );
		delete_option( GitHubFeed::OPTION );
		delete_option( ThreatIpFeed::OPTION );
		delete_option( ThreatIpFeed::LAST_SYNC );
		delete_option( AlertDelivery::OPTION );
		delete_option( Access::OPTION );
		delete_option( LoginRoute::OPTION );
		delete_option( NetworkRules::OPTION );
		delete_option( PatternRules::OPTION );
		delete_option( Traffic::OPTION );
		delete_option( XmlRpc::OPTION );
		if ( ! is_multisite() ) {
			foreach ( array( '_aegivorn_email_verified', '_aegivorn_workspace', '_aegivorn_login_history', '_aegivorn_quarantined', '_aegivorn_quarantine_reason', '_aegivorn_quarantined_at', '_aegivorn_2fa_secret', '_aegivorn_2fa_backup', '_aegivorn_2fa_grace_start', '_aegivorn_known_networks', '_aegivorn_passkeys' ) as $metaKey ) {
				delete_metadata( 'user', 0, $metaKey, '', true );
			}
		}
	}
);
