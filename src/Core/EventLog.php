<?php

namespace Aegivorn\Security\Core;

use Aegivorn\Security\Database\Schema;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Firewall\CountryPolicy;
use Aegivorn\Security\Http\IpIntel;
use Aegivorn\Security\Http\Request;
use Aegivorn\Security\Network\AlertDelivery;
use Aegivorn\Security\Network\SecurityMail;

final class EventLog {
	public function __construct( private readonly Store $storage ) {}

	public function write( string $module, string $reason, string $severity = 'info', string $outcome = 'log', int $actor = 0, bool $network = false, string $reference = '', array $extraMeta = array() ): int {
		// During multisite setup, WordPress assigns roles before the new site's plugin storage exists.
		if ( is_multisite() && ms_is_switched() && (int) get_option( 'aegivorn_schema' ) !== Schema::VERSION ) {
			return 0;
		}
		$source = $network ? Request::networkFingerprint() : '';
		$ip     = Request::ip();
		if ( in_array( $module, array( 'firewall', 'authentication', 'registration', 'antispam' ), true ) && ( $ip !== '' || $source !== '' ) ) {
			$dedupKey = 'ev_dedup_' . md5( $module . '|' . $reason . '|' . ( $ip ?: $source ) );
			if ( function_exists( 'wp_cache_get' ) ) {
				if ( wp_cache_get( $dedupKey, 'aegivorn_stats' ) !== false ) {
					return 0;
				}
				wp_cache_set( $dedupKey, 1, 'aegivorn_stats', 10 );
			}
		}
		$country = '';
		$method  = '';
		$path    = '';
		$uaRaw   = '';
		$uaInfo  = array(
			'kind'  => 'unknown',
			'label' => '',
		);
		$netInfo = array(
			'kind'     => 'unknown',
			'provider' => '',
		);
		if ( $ip !== '' ) {
			$settings = function_exists( 'get_option' ) ? Settings::get() : array();
			$country  = CountryPolicy::resolveCountry(
				$ip,
				is_string( $settings['trusted_proxies'] ?? null ) ? $settings['trusted_proxies'] : '',
				is_string( $settings['country_header'] ?? null ) ? $settings['country_header'] : 'CF-IPCountry'
			);
			$netInfo  = IpIntel::networkType( $ip );
		}
		if ( isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ) {
			$method = strtoupper( substr( preg_replace( '/[^A-Za-z]/', '', sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) ?? '', 0, 8 ) );
		}
		if ( isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ) {
			$parsedPath = wp_parse_url( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ), PHP_URL_PATH );
			if ( is_string( $parsedPath ) ) {
				$path = substr( preg_replace( '/[\x00-\x1f\x7f]/', '', $parsedPath ) ?? '', 0, 191 );
			}
		}
		$uaRaw = Request::input( $_SERVER, 'HTTP_USER_AGENT', 256 );
		if ( $uaRaw !== '' ) {
			$uaInfo = IpIntel::classifyUserAgent( $uaRaw );
		}
		$riskScore = IpIntel::riskScore( $severity, $reason, $netInfo['kind'], $uaInfo['kind'] );
		$metaData  = array_filter(
			array(
				'ua_kind'  => $uaInfo['kind'] !== 'unknown' ? $uaInfo['kind'] : null,
				'ua_label' => $uaInfo['label'] !== '' ? $uaInfo['label'] : null,
				'net_kind' => $netInfo['kind'] !== 'unknown' ? $netInfo['kind'] : null,
				'provider' => $netInfo['provider'] !== '' ? $netInfo['provider'] : null,
			),
			static fn ( mixed $v ): bool => $v !== null
		);
		foreach ( $extraMeta as $k => $v ) {
			if ( is_string( $k ) && is_scalar( $v ) && ! in_array( strtolower( $k ), array( 'password', 'pass', 'otp', 'token', 'cookie', 'authorization', 'secret' ), true ) ) {
				$metaData[ sanitize_key( $k ) ] = substr( (string) $v, 0, 120 );
			}
		}
		$metaJson = $metaData ? substr( (string) wp_json_encode( $metaData ), 0, 900 ) : '';

		$saved = $this->storage->db->insert(
			$this->storage->table( 'events' ),
			array(
				'created'    => time(),
				'module'     => $module,
				'reason'     => $reason,
				'severity'   => $severity,
				'outcome'    => $outcome,
				'actor'      => $actor,
				'source'     => $source,
				'reference'  => $reference,
				'ip'         => substr( $ip, 0, 45 ),
				'country'    => substr( $country, 0, 2 ),
				'method'     => $method,
				'path'       => $path,
				'user_agent' => substr( $uaInfo['label'] ?: $uaRaw, 0, 160 ),
				'risk_score' => $riskScore,
				'meta'       => $metaJson,
			),
			array( '%d', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s' )
		);
		$id    = $saved === 1 ? (int) $this->storage->db->insert_id : 0;
		if ( $id > 0 && function_exists( 'get_transient' ) ) {
			$this->dispatchEventAlert( $module, $reason, $severity, $source );
		}
		return $id;
	}

	private function dispatchEventAlert( string $module, string $reason, string $severity, string $source ): void {
		$settings = Settings::get();
		$watched  = array_filter( explode( ',', (string) ( $settings['alert_events'] ?? '' ) ) );
		if ( ! $watched || ! in_array( $reason, $watched, true ) ) {
			return;
		}
		$lockKey = 'aegivorn_evt_alert_' . md5( $reason );
		if ( get_transient( $lockKey ) !== false ) {
			return;
		}
		set_transient( $lockKey, 1, 300 );
		$msg = sprintf(
			/* translators: 1: event reason, 2: module, 3: severity, 4: source network. */
			__( 'Aegivorn event alert: %1$s (module: %2$s, severity: %3$s, network: %4$s)', 'aegivorn-security' ),
			$reason,
			$module,
			$severity,
			$source ?: '—'
		);
		if ( function_exists( 'wp_mail' ) && AlertDelivery::canSendHourly( $settings ) ) {
			SecurityMail::send( AlertDelivery::recipients( $settings ), __( 'Aegivorn instant event alert', 'aegivorn-security' ), $msg );
		}
		$webhook = is_string( $settings['alert_webhook_url'] ?? null ) ? $settings['alert_webhook_url'] : '';
		if ( $webhook !== '' ) {
			AlertDelivery::sendWebhook(
				$webhook,
				array(
					'type'     => 'event_alert',
					'site'     => home_url(),
					'module'   => $module,
					'reason'   => $reason,
					'severity' => $severity,
					'text'     => $msg,
				)
			);
		}
	}

	public function byModule( string $module, int $limit = 25, int $before = PHP_INT_MAX ): array {
		$db = $this->storage->db;
		return $db->get_results(
			$db->prepare( 'SELECT * FROM %i WHERE module=%s AND id<%d ORDER BY id DESC LIMIT %d', $this->storage->table( 'events' ), $module, $before, $limit ),
			ARRAY_A
		) ?: array();
	}

	public function recentAlerts(): array {
		$db = $this->storage->db;
		return $db->get_results(
			$db->prepare( "SELECT reason FROM %i WHERE created>=%d AND severity IN ('high','critical') ORDER BY id DESC LIMIT 5", $this->storage->table( 'events' ), time() - DAY_IN_SECONDS * 7 ),
			ARRAY_A
		) ?: array();
	}

	public function observeUpdates(): void {
		add_action(
			'upgrader_process_complete',
			function ( mixed $upgrader, array $context ): void {
				$type   = $context['type'] ?? '';
				$action = $context['action'] ?? '';
				if ( ! in_array( $type, array( 'core', 'plugin', 'theme', 'translation' ), true ) || ! in_array( $action, array( 'update', 'install' ), true ) ) {
					return;
				}
				$failed = is_wp_error( $upgrader->result ?? null ) || ( $upgrader->result ?? null ) === false;
				$this->write( 'updates', $type . '_' . $action . ( $failed ? '_reported_failure' : '_hook_completed' ), $failed ? 'medium' : 'info', 'log', get_current_user_id() );
			},
			10,
			2
		);
	}

	public function filter( int $before, string $reason, string $module, string $outcome, int $since ): array {
		$db    = $this->storage->db;
		$table = $this->storage->table( 'events' );
		return $db->get_results(
			$db->prepare(
				"SELECT * FROM %i WHERE id < %d AND created >= %d AND (%s='' OR reason=%s) AND (%s='' OR module=%s) AND (%s='' OR outcome=%s) ORDER BY id DESC LIMIT 25",
				$table,
				$before,
				$since,
				$reason,
				$reason,
				$module,
				$module,
				$outcome,
				$outcome
			),
			ARRAY_A
		) ?: array();
	}

	public function recent( int $before = PHP_INT_MAX, int $limit = 25, string $reason = '' ): array {
		$db    = $this->storage->db;
		$table = $this->storage->table( 'events' );
		$query = $reason === ''
			? $db->prepare( 'SELECT * FROM %i WHERE id < %d ORDER BY id DESC LIMIT %d', $table, $before, $limit )
			: $db->prepare( 'SELECT * FROM %i WHERE id < %d AND reason=%s ORDER BY id DESC LIMIT %d', $table, $before, $reason, $limit );
		return $db->get_results( $query, ARRAY_A ) ?: array();
	}

	public function byReference( string $reference ): array {
		if ( ! preg_match( '/\A[a-f0-9]{16}\z/D', $reference ) ) {
			return array();
		}
		$db = $this->storage->db;
		return $db->get_results(
			$db->prepare( 'SELECT * FROM %i WHERE reference=%s ORDER BY id DESC LIMIT 25', $this->storage->table( 'events' ), $reference ),
			ARRAY_A
		) ?: array();
	}

	/**
	 * Aggregates event counts by module and blocked outcomes over the past N days.
	 */
	public function counts( int $days = 7 ): array {
		$days     = max( 1, min( 90, $days ) );
		$cacheKey = 'ev_counts_' . $days;
		if ( function_exists( 'wp_cache_get' ) ) {
			$cached = wp_cache_get( $cacheKey, 'aegivorn_stats' );
			if ( is_array( $cached ) ) {
				return $cached;
			}
		}
		$since = time() - ( $days * DAY_IN_SECONDS );
		$db    = $this->storage->db;
		$table = $this->storage->table( 'events' );

		$rows = $db->get_results(
			$db->prepare(
				'SELECT module, outcome, COUNT(*) AS cnt FROM %i WHERE created >= %d GROUP BY module, outcome',
				$table,
				$since
			),
			ARRAY_A
		) ?: array();

		$out = array(
			'total'          => 0,
			'firewall'       => 0,
			'authentication' => 0,
			'registration'   => 0,
			'blocked'        => 0,
		);
		foreach ( $rows as $r ) {
			$cnt           = (int) ( $r['cnt'] ?? 0 );
			$mod           = (string) ( $r['module'] ?? '' );
			$act           = (string) ( $r['outcome'] ?? '' );
			$out['total'] += $cnt;
			if ( isset( $out[ $mod ] ) ) {
				$out[ $mod ] += $cnt;
			}
			if ( in_array( $act, array( 'reject', 'block', 'quarantine', 'revoke', 'redact' ), true ) ) {
				$out['blocked'] += $cnt;
			}
		}
		if ( function_exists( 'wp_cache_set' ) ) {
			wp_cache_set( $cacheKey, $out, 'aegivorn_stats', 180 );
		}
		return $out;
	}

	/**
	 * Flexible server-side filtered query for Activity Logs & filtered exports.
	 */
	public function query( array $filters ): array {
		$db     = $this->storage->db;
		$table  = $this->storage->table( 'events' );
		$before = max( 1, (int) ( $filters['before'] ?? PHP_INT_MAX ) );
		$since  = max( 0, (int) ( $filters['since'] ?? 0 ) );
		$until  = max( 0, (int) ( $filters['until'] ?? 0 ) );
		$limit  = max( 1, min( 500, (int) ( $filters['limit'] ?? 25 ) ) );

		$where  = array( 'e.id < %d', 'e.created >= %d' );
		$params = array( $before, $since );

		if ( $until > 0 ) {
			$where[]  = 'e.created <= %d';
			$params[] = $until;
		}
		if ( ! empty( $filters['module'] ) ) {
			$where[]  = 'e.module = %s';
			$params[] = (string) $filters['module'];
		}
		if ( ! empty( $filters['outcome'] ) ) {
			$where[]  = 'e.outcome = %s';
			$params[] = (string) $filters['outcome'];
		}
		if ( ! empty( $filters['severity'] ) ) {
			$where[]  = 'e.severity = %s';
			$params[] = (string) $filters['severity'];
		}
		if ( ! empty( $filters['reason'] ) ) {
			$where[]  = 'e.reason = %s';
			$params[] = (string) $filters['reason'];
		}
		if ( ! empty( $filters['reference'] ) ) {
			$where[]  = 'e.reference = %s';
			$params[] = (string) $filters['reference'];
		}
		if ( ! empty( $filters['country'] ) ) {
			$where[]  = 'e.country = %s';
			$params[] = strtoupper( substr( (string) $filters['country'], 0, 2 ) );
		}
		if ( ! empty( $filters['ip'] ) ) {
			$ipFilter = trim( (string) $filters['ip'] );
			if ( str_contains( $ipFilter, '/' ) ) {
				$prefix   = explode( '/', $ipFilter, 2 )[0];
				$prefix   = rtrim( $prefix, '0.' );
				$where[]  = 'e.ip LIKE %s';
				$params[] = $db->esc_like( $prefix ) . '%';
			} else {
				$where[]  = 'e.ip LIKE %s';
				$params[] = $db->esc_like( $ipFilter ) . '%';
			}
		}
		if ( ! empty( $filters['search'] ) ) {
			$q        = '%' . $db->esc_like( trim( (string) $filters['search'] ) ) . '%';
			$where[]  = '(e.ip LIKE %s OR e.path LIKE %s OR e.reason LIKE %s OR e.reference LIKE %s OR e.user_agent LIKE %s OR e.meta LIKE %s OR u.user_login LIKE %s)';
			$params[] = $q;
			$params[] = $q;
			$params[] = $q;
			$params[] = $q;
			$params[] = $q;
			$params[] = $q;
			$params[] = $q;
		}

		$sql      = "SELECT e.*, u.user_login AS actor_login FROM {$table} e LEFT JOIN {$db->users} u ON u.ID = e.actor WHERE " . implode( ' AND ', $where ) . ' ORDER BY e.id DESC LIMIT %d';
		$params[] = $limit;
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Dynamic WHERE clauses are strictly parameterized above.
		return $db->get_results( $db->prepare( $sql, ...$params ), ARRAY_A ) ?: array();
	}

	/**
	 * Top countries, attacking IPs, targeted paths, and 24-hour sparkline buckets.
	 */
	public function topSummary( int $days = 7 ): array {
		$days     = max( 1, min( 90, $days ) );
		$cacheKey = 'ev_top_' . $days;
		if ( function_exists( 'wp_cache_get' ) ) {
			$cached = wp_cache_get( $cacheKey, 'aegivorn_stats' );
			if ( is_array( $cached ) ) {
				return $cached;
			}
		}
		$db      = $this->storage->db;
		$table   = $this->storage->table( 'events' );
		$since   = time() - ( $days * DAY_IN_SECONDS );
		$since24 = time() - DAY_IN_SECONDS;

		$countries = $db->get_results(
			$db->prepare( "SELECT country, COUNT(*) AS cnt FROM %i WHERE created >= %d AND country <> '' GROUP BY country ORDER BY cnt DESC LIMIT 5", $table, $since ),
			ARRAY_A
		) ?: array();

		$ips = $db->get_results(
			$db->prepare( "SELECT ip, MAX(country) AS country, COUNT(*) AS cnt FROM %i WHERE created >= %d AND ip <> '' GROUP BY ip ORDER BY cnt DESC LIMIT 5", $table, $since ),
			ARRAY_A
		) ?: array();

		$paths = $db->get_results(
			$db->prepare( "SELECT path, COUNT(*) AS cnt FROM %i WHERE created >= %d AND path <> '' GROUP BY path ORDER BY cnt DESC LIMIT 5", $table, $since ),
			ARRAY_A
		) ?: array();

		$hourlyRows = $db->get_results(
			$db->prepare( 'SELECT FLOOR((created - %d) / 3600) AS bucket, COUNT(*) AS cnt FROM %i WHERE created >= %d GROUP BY bucket ORDER BY bucket ASC', $since24, $table, $since24 ),
			ARRAY_A
		) ?: array();

		$buckets = array_fill( 0, 24, 0 );
		foreach ( $hourlyRows as $hr ) {
			$idx = (int) ( $hr['bucket'] ?? -1 );
			if ( $idx >= 0 && $idx < 24 ) {
				$buckets[ $idx ] = (int) ( $hr['cnt'] ?? 0 );
			}
		}

		$summary = array(
			'countries' => $countries,
			'ips'       => $ips,
			'paths'     => $paths,
			'hourly'    => $buckets,
		);
		if ( function_exists( 'wp_cache_set' ) ) {
			wp_cache_set( $cacheKey, $summary, 'aegivorn_stats', 300 );
		}
		return $summary;
	}

	/**
	 * Counts recent events from a specific IP address.
	 */
	public function ipHistoryCount( string $ip, int $days = 7 ): int {
		if ( $ip === '' ) {
			return 0;
		}
		$db    = $this->storage->db;
		$since = time() - ( max( 1, min( 90, $days ) ) * DAY_IN_SECONDS );
		return (int) $db->get_var(
			$db->prepare( 'SELECT COUNT(*) FROM %i WHERE ip = %s AND created >= %d', $this->storage->table( 'events' ), $ip, $since )
		);
	}
}
