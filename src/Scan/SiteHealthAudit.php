<?php

namespace Aegivorn\Security\Scan;

use Aegivorn\Security\Database\Store;

final class SiteHealthAudit {
	/**
	 * Top 10 heaviest autoloaded options in wp_options + total autoload size.
	 *
	 * @return array{total_bytes:int,top:array<int,array{name:string,bytes:int}>}
	 */
	public static function autoloadAudit( Store $storage ): array {
		$db      = $storage->db;
		$options = $db->options;
		$total   = (int) $db->get_var(
			$db->prepare(
				"SELECT COALESCE(SUM(LENGTH(option_value)),0) FROM %i WHERE autoload IN ('yes','on','auto','auto-on')",
				$options
			)
		);
		$rows    = $db->get_results(
			$db->prepare(
				"SELECT option_name AS name, LENGTH(option_value) AS bytes FROM %i WHERE autoload IN ('yes','on','auto','auto-on') ORDER BY LENGTH(option_value) DESC LIMIT 10",
				$options
			),
			ARRAY_A
		);
		$top     = array();
		foreach ( is_array( $rows ) ? $rows : array() as $row ) {
			$top[] = array(
				'name'  => (string) ( $row['name'] ?? '' ),
				'bytes' => (int) ( $row['bytes'] ?? 0 ),
			);
		}
		return array(
			'total_bytes' => $total,
			'top'         => $top,
		);
	}

	/**
	 * Check WordPress file permissions, wp-config hardening, debug.log exposure, and DB table prefix.
	 *
	 * @return array<int,array{id:string,label:string,ok:bool,detail:string}>
	 */
	public static function hardeningChecks( Store $storage ): array {
		$checks   = array();
		$config   = is_file( ABSPATH . 'wp-config.php' ) ? ABSPATH . 'wp-config.php' : ( is_file( dirname( ABSPATH ) . '/wp-config.php' ) ? dirname( ABSPATH ) . '/wp-config.php' : '' );
		$perms    = $config !== '' ? ( fileperms( $config ) & 0777 ) : null;
		$checks[] = array(
			'id'     => 'wp_config_perms',
			'label'  => __( 'wp-config.php permissions', 'aegivorn-security' ),
			'ok'     => $perms === null || ( $perms & 0004 ) === 0,
			'detail' => $perms !== null ? sprintf( '0%o', $perms ) : '—',
		);
		$checks[] = array(
			'id'     => 'disallow_file_edit',
			'label'  => __( 'Theme & plugin file editor disabled (DISALLOW_FILE_EDIT)', 'aegivorn-security' ),
			'ok'     => defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT,
			'detail' => defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ? __( 'Enabled', 'aegivorn-security' ) : __( 'Not set', 'aegivorn-security' ),
		);
		$debugLog = defined( 'WP_CONTENT_DIR' ) ? rtrim( WP_CONTENT_DIR, '/\\' ) . '/debug.log' : '';
		$hasDebug = $debugLog !== '' && is_file( $debugLog );
		$checks[] = array(
			'id'     => 'debug_log_exposed',
			'label'  => __( 'Public wp-content/debug.log absent', 'aegivorn-security' ),
			'ok'     => ! $hasDebug,
			'detail' => $hasDebug ? __( 'Present', 'aegivorn-security' ) : __( 'Absent', 'aegivorn-security' ),
		);
		$checks[] = array(
			'id'     => 'debug_display_off',
			'label'  => __( 'WP_DEBUG_DISPLAY disabled', 'aegivorn-security' ),
			'ok'     => ! ( defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY ),
			'detail' => defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY ? __( 'Enabled', 'aegivorn-security' ) : __( 'Disabled', 'aegivorn-security' ),
		);
		$prefix   = (string) $storage->db->prefix;
		$checks[] = array(
			'id'     => 'db_prefix',
			'label'  => __( 'Non-default database table prefix', 'aegivorn-security' ),
			'ok'     => $prefix !== 'wp_',
			'detail' => $prefix,
		);
		return $checks;
	}
}
