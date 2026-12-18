<?php

namespace Aegivorn\Security\Database;

use Aegivorn\Security\Network\ChecksumRefresh;
use Aegivorn\Security\Network\GitHubFeed;

final class Schema {
	public const VERSION = 6;
	public const TABLES  = array( 'events', 'rate_limits', 'scan_jobs', 'scan_results', 'state', 'file_quarantine', 'incidents', 'passkeys', 'traffic_samples' );

	public static function activate(): void {
		if ( ! self::ensure() ) {
			wp_die( esc_html__( 'Aegivorn could not initialize its storage. Check database permissions and retry.', 'aegivorn-security' ) );
		}
	}

	public static function ensure(): bool {
		global $wpdb;
		if ( (int) get_option( 'aegivorn_schema' ) === self::VERSION ) {
			self::schedule();
			return true;
		}

		$lock = 'aegivorn:' . substr( hash( 'sha256', DB_NAME . ':' . $wpdb->prefix ), 0, 40 );
		if ( '1' !== (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 2)', $lock ) ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Schema introspection and advisory locks must query the live connection.
			return false;
		}

		try {
			wp_cache_delete( 'aegivorn_schema', 'options' );
			if ( (int) get_option( 'aegivorn_schema' ) !== self::VERSION ) {
				require_once ABSPATH . 'wp-admin/includes/upgrade.php';
				$tail   = 'ENGINE=InnoDB ' . $wpdb->get_charset_collate();
				$tables = array(
					'events'          => "id bigint unsigned NOT NULL AUTO_INCREMENT,
						created bigint unsigned NOT NULL,
						module varchar(32) NOT NULL,
						reason varchar(64) NOT NULL,
						severity varchar(16) NOT NULL,
						outcome varchar(16) NOT NULL,
						actor bigint unsigned NOT NULL DEFAULT 0,
						source varchar(64) NOT NULL DEFAULT '',
						reference char(16) NOT NULL DEFAULT '',
						ip varchar(45) NOT NULL DEFAULT '',
						country char(2) NOT NULL DEFAULT '',
						method varchar(8) NOT NULL DEFAULT '',
						path varchar(191) NOT NULL DEFAULT '',
						user_agent varchar(160) NOT NULL DEFAULT '',
						risk_score tinyint unsigned NOT NULL DEFAULT 0,
						meta text NOT NULL,
						PRIMARY KEY  (id),
						KEY created (created),
						KEY request_reference (reference),
						KEY reason_created (reason,created),
						KEY actor_id (actor,id),
						KEY ip_created (ip,created),
						KEY country_created (country,created),
						KEY severity_created (severity,created)",
					'traffic_samples' => "slot int unsigned NOT NULL,
						observed bigint unsigned NOT NULL,
						kind varchar(10) NOT NULL,
						method varchar(8) NOT NULL,
						status smallint unsigned NOT NULL,
						ip_family tinyint unsigned NOT NULL,
						duration_ms int unsigned NOT NULL,
						source char(24) NOT NULL DEFAULT '',
						PRIMARY KEY  (slot),
						KEY observed (observed)",
					'rate_limits'     => 'bucket char(64) NOT NULL,
						hits int unsigned NOT NULL,
						expires bigint unsigned NOT NULL,
						PRIMARY KEY  (bucket),
						KEY expires (expires)',
					'scan_jobs'       => "id bigint unsigned NOT NULL AUTO_INCREMENT,
						kind varchar(20) NOT NULL,
						status varchar(16) NOT NULL,
						scan_cursor longtext NOT NULL,
						processed bigint unsigned NOT NULL DEFAULT 0,
						skipped bigint unsigned NOT NULL DEFAULT 0,
						attempts int unsigned NOT NULL DEFAULT 0,
						lease char(32) NOT NULL DEFAULT '',
						lease_until bigint unsigned NOT NULL DEFAULT 0,
						created bigint unsigned NOT NULL,
						updated bigint unsigned NOT NULL,
						PRIMARY KEY  (id),
						KEY state (status,id),
						KEY retention (updated)",
					'scan_results'    => "id bigint unsigned NOT NULL AUTO_INCREMENT,
						job_id bigint unsigned NOT NULL,
						fingerprint char(64) NOT NULL,
						target text NOT NULL,
						classification varchar(40) NOT NULL,
						digest char(64) NOT NULL DEFAULT '',
						details text NOT NULL,
						PRIMARY KEY  (id),
						UNIQUE KEY job_target (job_id,fingerprint),
						KEY job_class (job_id,classification,id)",
					'state'           => 'state_key char(64) NOT NULL,
						value longtext NOT NULL,
						expires bigint unsigned NOT NULL DEFAULT 0,
						PRIMARY KEY  (state_key),
						KEY expires (expires)',
					'incidents'       => 'id bigint unsigned NOT NULL AUTO_INCREMENT,
						fingerprint char(64) NOT NULL,
						first_seen bigint unsigned NOT NULL,
						last_seen bigint unsigned NOT NULL,
						last_event bigint unsigned NOT NULL,
						status varchar(20) NOT NULL,
						evidence text NOT NULL,
						PRIMARY KEY  (id),
						UNIQUE KEY fingerprint (fingerprint),
						KEY last_seen (last_seen)',
					'passkeys'        => 'credential_hash char(64) NOT NULL,
						user_id bigint unsigned NOT NULL,
						credential_id text NOT NULL,
						public_key text NOT NULL,
						counter bigint unsigned NOT NULL DEFAULT 0,
						created bigint unsigned NOT NULL,
						last_used bigint unsigned NOT NULL DEFAULT 0,
						PRIMARY KEY  (credential_hash),
						KEY owner (user_id,created)',
					'file_quarantine' => 'id bigint unsigned NOT NULL AUTO_INCREMENT,
						target text NOT NULL,
						digest char(64) NOT NULL,
						ciphertext longtext NOT NULL,
						status varchar(16) NOT NULL,
						created bigint unsigned NOT NULL,
						actor bigint unsigned NOT NULL,
						PRIMARY KEY  (id),
						KEY status (status,id)',
				);
				foreach ( $tables as $name => $definition ) {
					$table = $wpdb->prefix . 'aegivorn_' . $name;
					dbDelta( "CREATE TABLE $table ($definition) $tail;" );
					$working = $wpdb->get_results( $wpdb->prepare( 'SHOW COLUMNS FROM %i', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Schema introspection and advisory locks must query the live connection.
					if ( ! $working || ( $name === 'events' && ! in_array( 'ip', array_column( $working, 'Field' ), true ) ) ) {
						return false;
					}
				}
				update_option( 'aegivorn_schema', self::VERSION, false );
			}
			self::schedule();
			return true;
		} finally {
			$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Schema introspection and advisory locks must query the live connection.
		}
	}

	public static function schedule(): void {
		if ( ! wp_next_scheduled( 'aegivorn_maintenance' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', 'aegivorn_maintenance' );
		}
	}

	public static function eachSite( bool $network, callable $work ): void {
		if ( ! is_multisite() || ! $network ) {
			$work();
			return;
		}
		$offset = 0;
		do {
			$sites = get_sites(
				array(
					'fields'  => 'ids',
					'number'  => 100,
					'offset'  => $offset,
					'orderby' => 'id',
					'order'   => 'ASC',
				)
			);
			foreach ( $sites as $id ) {
				switch_to_blog( (int) $id );
				try {
					$work();
				} finally {
					restore_current_blog();
				}
			}
			$siteCount = count( $sites );
			$offset   += $siteCount;
		} while ( $siteCount === 100 );
	}

	public static function deactivate( bool $network ): void {
		self::eachSite(
			$network,
			static function (): void {
				global $wpdb;
				wp_clear_scheduled_hook( 'aegivorn_scan_tick' );
				wp_clear_scheduled_hook( 'aegivorn_maintenance' );
				wp_clear_scheduled_hook( ChecksumRefresh::HOOK );
				wp_clear_scheduled_hook( GitHubFeed::HOOK );
				if ( get_option( 'aegivorn_schema' ) ) {
					$table = $wpdb->prefix . 'aegivorn_scan_jobs';
					$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Direct access to the plugin-owned schema is required.
						$wpdb->prepare(
							"UPDATE %i SET status='paused', lease='', lease_until=0 WHERE status IN ('queued','running')",
							$table
						)
					);
				}
			}
		);
	}
}
