<?php

namespace Aegivorn\Security\Admin;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Firewall\NetworkRules;
use Aegivorn\Security\Http\IpIntel;
use Aegivorn\Security\Modules\Firewall;

/**
 * Provides real data-backed analytics, heatmaps, simulators, and forensics helpers
 * across all Aegivorn security report sections.
 */
final class ReportEnhancer {
	/**
	 * Computes weighted Security Score (0-100) across 4 pillars with actionable quick-fixes.
	 */
	public static function weightedScore( array $settings, Store $storage ): array {
		$firewall = 0;
		$mode     = (string) ( $settings['mode'] ?? 'monitor' );
		if ( in_array( $mode, array( 'balanced', 'strict' ), true ) ) {
			$firewall += 15;
		} elseif ( in_array( $mode, array( 'learning', 'monitor', 'custom' ), true ) ) {
			$firewall += 8;
		}
		if ( ! empty( $settings['rate_limit_enabled'] ) ) {
			$firewall += 5;
		}
		if ( ! empty( $settings['early_waf'] ) ) {
			$firewall += 5;
		}

		$auth = 0;
		if ( ! empty( $settings['login_captcha'] ) ) {
			$auth += 8;
		}
		if ( ! empty( $settings['login_email_verify'] ) ) {
			$auth += 7;
		}
		if ( ! empty( $settings['two_factor_admins'] ) || ! empty( $settings['enforce_2fa'] ) ) {
			$auth += 10;
		}

		$integrity  = 0;
		$db         = $storage->db;
		$jobs_table = $storage->table( 'scan_jobs' );
		$completed  = (int) $db->get_var( "SELECT COUNT(*) FROM {$jobs_table} WHERE status = 'completed'" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		if ( $completed > 0 ) {
			$integrity += 15;
		}
		if ( ! empty( $settings['file_integrity'] ) || $completed > 1 ) {
			$integrity += 10;
		}

		$updates = 15;
		if ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) {
			$updates += 5;
		}
		if ( is_ssl() ) {
			$updates += 5;
		}

		$total = min( 100, $firewall + $auth + $integrity + $updates );
		$fixes = array();
		if ( $firewall < 25 ) {
			$fixes[] = array(
				'label'   => __( 'Enable Balanced/Strict Firewall & Early WAF', 'aegivorn-security' ),
				'section' => 'firewall',
				'points'  => 25 - $firewall,
			);
		}
		if ( $auth < 25 ) {
			$fixes[] = array(
				'label'   => __( 'Enable Login Check & Admin 2FA', 'aegivorn-security' ),
				'section' => 'settings',
				'points'  => 25 - $auth,
			);
		}
		if ( $integrity < 25 ) {
			$fixes[] = array(
				'label'   => __( 'Run File & Integrity Baseline Scan', 'aegivorn-security' ),
				'section' => 'scans',
				'points'  => 25 - $integrity,
			);
		}
		if ( $updates < 25 ) {
			$fixes[] = array(
				'label'   => __( 'Harden File Editor & HTTPS Settings', 'aegivorn-security' ),
				'section' => 'diagnostics',
				'points'  => 25 - $updates,
			);
		}

		return array(
			'total'   => $total,
			'pillars' => array(
				array(
					'label' => __( 'Firewall & WAF', 'aegivorn-security' ),
					'score' => $firewall,
					'max'   => 25,
					'color' => '#2563eb',
				),
				array(
					'label' => __( 'Authentication', 'aegivorn-security' ),
					'score' => $auth,
					'max'   => 25,
					'color' => '#8b5cf6',
				),
				array(
					'label' => __( 'File Integrity', 'aegivorn-security' ),
					'score' => $integrity,
					'max'   => 25,
					'color' => '#10b981',
				),
				array(
					'label' => __( 'Hardening & SSL', 'aegivorn-security' ),
					'score' => $updates,
					'max'   => 25,
					'color' => '#f59e0b',
				),
			),
			'fixes'   => $fixes,
		);
	}

	/**
	 * Builds a 7-day x 24-hour attack heatmap from real recorded events.
	 */
	public static function weeklyHeatmap( Store $storage ): array {
		if ( function_exists( 'wp_cache_get' ) ) {
			$cached = wp_cache_get( 'ev_heatmap_7d', 'aegivorn_stats' );
			if ( is_array( $cached ) ) {
				return $cached;
			}
		}
		$db    = $storage->db;
		$table = $storage->table( 'events' );
		$since = time() - ( 7 * DAY_IN_SECONDS );
		$rows  = $db->get_results(
			$db->prepare( 'SELECT created FROM %i WHERE created >= %d ORDER BY created DESC LIMIT 4000', $table, $since ),
			ARRAY_A
		) ?: array();

		$grid = array();
		for ( $d = 0; $d < 7; $d++ ) {
			$grid[ $d ] = array_fill( 0, 24, 0 );
		}
		$max = 1;
		foreach ( $rows as $r ) {
			$ts  = (int) ( $r['created'] ?? 0 );
			$dow = (int) wp_date( 'w', $ts ); // 0 (Sun) .. 6 (Sat)
			$hr  = (int) wp_date( 'G', $ts ); // 0 .. 23
			if ( isset( $grid[ $dow ][ $hr ] ) ) {
				++$grid[ $dow ][ $hr ];
				if ( $grid[ $dow ][ $hr ] > $max ) {
					$max = $grid[ $dow ][ $hr ];
				}
			}
		}
		$res = array(
			'grid' => $grid,
			'max'  => $max,
		);
		if ( function_exists( 'wp_cache_set' ) ) {
			wp_cache_set( 'ev_heatmap_7d', $res, 'aegivorn_stats', 300 );
		}
		return $res;
	}

	/**
	 * Simulates how the Aegivorn firewall evaluates a given IP, method, and path.
	 */
	public static function simulateFirewall( string $ip, string $method, string $path, array $settings ): array {
		$ip     = trim( $ip );
		$method = strtoupper( trim( $method ) ) ?: 'GET';
		$path   = '/' . ltrim( trim( $path ), '/' );
		$allow  = (string) ( $settings['admin_ip_allowlist'] ?? '' );

		if ( $ip !== '' && $allow !== '' && Settings::ipInNetworks( $ip, $allow ) ) {
			return array(
				'decision' => 'ALLOW',
				'rule'     => 'admin_ip_allowlist',
				'detail'   => __( 'Matches admin IP allowlist.', 'aegivorn-security' ),
			);
		}
		if ( $ip !== '' ) {
			$netMatch = NetworkRules::match( $ip, $method, $path );
			if ( $netMatch !== '' ) {
				return array(
					'decision' => 'BLOCK',
					'rule'     => 'waf_network_' . $netMatch,
					'detail'   => __( 'Matches an active temporary IP/path firewall rule.', 'aegivorn-security' ),
				);
			}
		}
		$signals = Firewall::signals( $path, array(), '' );
		if ( $signals ) {
			$topRule = array_key_first( $signals );
			$shadow  = is_array( $settings['firewall_shadow'] ?? null ) ? $settings['firewall_shadow'] : array();
			$mode    = (string) ( $settings['mode'] ?? 'monitor' );
			$isBlock = in_array( $mode, array( 'balanced', 'strict' ), true ) && ! in_array( $topRule, $shadow, true );
			return array(
				'decision' => $isBlock ? 'BLOCK' : 'LOG_ONLY',
				'rule'     => (string) $topRule,
				'detail'   => ReasonLabels::describe( (string) $topRule ),
			);
		}
		return array(
			'decision' => 'ALLOW',
			'rule'     => 'clean',
			'detail'   => __( 'No firewall rules triggered for this request.', 'aegivorn-security' ),
		);
	}

	/**
	 * Estimates false-positive likelihood for a file finding path.
	 */
	public static function fileConfidence( string $path, string $classification ): array {
		$lower = strtolower( $path );
		if ( str_contains( $lower, '/cache/' ) || str_contains( $lower, '/wpml/twig/' ) || str_contains( $lower, '/elementor/css/' ) || str_contains( $lower, '/litespeed/' ) ) {
			return array(
				'pct'   => 25,
				'label' => __( 'Likely Cache / Low', 'aegivorn-security' ),
				'cls'   => 'low',
			);
		}
		if ( $classification === 'Matched Hash' ) {
			return array(
				'pct'   => 98,
				'label' => __( 'Exact Match (98%)', 'aegivorn-security' ),
				'cls'   => 'critical',
			);
		}
		return array(
			'pct'   => 78,
			'label' => __( 'Suspicious (78%)', 'aegivorn-security' ),
			'cls'   => 'high',
		);
	}

	/**
	 * Identifies high-risk users from recent failed logins or multi-IP access.
	 */
	public static function highRiskUsers( Store $storage ): array {
		$db    = $storage->db;
		$table = $storage->table( 'events' );
		$since = time() - ( 7 * DAY_IN_SECONDS );
		return $db->get_results(
			$db->prepare(
				"SELECT e.actor, u.user_login, u.user_email, COUNT(*) AS hits, COUNT(DISTINCT NULLIF(e.ip, '')) AS distinct_ips, COUNT(DISTINCT NULLIF(e.country, '')) AS distinct_countries
				 FROM %i e
				 INNER JOIN {$db->users} u ON u.ID = e.actor
				 WHERE e.actor > 0 AND e.created >= %d AND e.severity IN ('medium','high','critical')
				 GROUP BY e.actor
				 HAVING hits >= 2 OR distinct_ips >= 2
				 ORDER BY hits DESC LIMIT 10",
				$table,
				$since
			),
			ARRAY_A
		) ?: array();
	}

	/**
	 * Groups recent registrations into potential coordinated spam campaigns by domain or burst window.
	 */
	public static function registrationCampaigns( int $limit = 150 ): array {
		$users     = get_users(
			array(
				'orderby' => 'registered',
				'order'   => 'DESC',
				'number'  => $limit,
				'fields'  => array( 'ID', 'user_login', 'user_email', 'user_registered' ),
			)
		);
		$byPattern = array();
		foreach ( $users as $u ) {
			$login = strtolower( (string) $u->user_login );
			$email = strtolower( (string) $u->user_email );
			$key   = '';
			if ( preg_match( '/(blogspot\.[a-z.]{2,6}|wordpress\.com|wixsite\.com)/i', $login, $m ) ) {
				$key = 'domain:' . $m[1];
			} elseif ( str_contains( $email, '@' ) ) {
				$dom = explode( '@', $email, 2 )[1];
				if ( ! in_array( $dom, array( 'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'icloud.com' ), true ) ) {
					$key = 'email_dom:' . $dom;
				}
			}
			if ( $key !== '' ) {
				$byPattern[ $key ][] = $u;
			}
		}
		return array_filter( $byPattern, static fn ( array $grp ): bool => count( $grp ) >= 2 );
	}
}
