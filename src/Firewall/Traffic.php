<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Http\Request;

final class Traffic {
	public const OPTION    = 'aegivorn_traffic_sampling';
	public const KINDS     = array( 'frontend', 'admin', 'ajax', 'rest', 'login', 'xmlrpc' );
	private const INTERVAL = 10;
	private const SLOTS    = 8640;

	public function __construct( private readonly Store $storage ) {}

	public static function mode(): string {
		if ( ! (bool) get_option( self::OPTION, false ) ) {
			return 'off';
		}
		$mode = Settings::get()['traffic_mode'] ?? 'sampled';
		return in_array( $mode, array( 'off', 'sampled', 'full' ), true ) ? $mode : 'sampled';
	}

	public static function enabled(): bool {
		return self::mode() !== 'off';
	}

	public function register(): void {
		$mode = self::mode();
		if ( $mode === 'off' || Settings::safeMode() || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		// Sample before doing any database work. The table keeps at most one row per time slot.
		if ( $mode === 'full' || wp_rand( 1, 4 ) === 1 ) {
			add_action( 'shutdown', array( $this, 'capture' ), PHP_INT_MAX );
		}
	}

	public function capture(): void {
		$settings = Settings::get();
		if ( ! empty( $settings['traffic_ignore_users'] ) && function_exists( 'is_user_logged_in' ) && is_user_logged_in() ) {
			return;
		}
		$peer = Request::ip();
		if ( $peer !== '' && ! empty( $settings['traffic_ignore_ips'] ) && Settings::adminIpAllowed( $peer, (string) $settings['traffic_ignore_ips'] ) ) {
			return;
		}
		$ua = Request::input( $_SERVER, 'HTTP_USER_AGENT', 256 );
		if ( $ua !== '' && ! empty( $settings['traffic_ignore_ua'] ) ) {
			foreach ( preg_split( '/\R+/', (string) $settings['traffic_ignore_ua'], -1, PREG_SPLIT_NO_EMPTY ) ?: array() as $pat ) {
				if ( $pat !== '' && stripos( $ua, $pat ) !== false ) {
					return;
				}
			}
		}
		$method = Request::input( $_SERVER, 'REQUEST_METHOD', 8 );
		$status = http_response_code();
		if ( ! in_array( $method, NetworkRules::METHODS, true ) || $status < 100 || $status > 599 ) {
			return;
		}
		$now      = time();
		$peer     = Request::ip();
		$ipFamily = $peer === '' ? 0 : ( str_contains( $peer, ':' ) ? 6 : 4 );
		$pagenow  = $GLOBALS['pagenow'] ?? '';
		$kind     = match ( true ) {
			wp_doing_ajax() => 'ajax',
			defined( 'REST_REQUEST' ) && REST_REQUEST => 'rest',
			defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST => 'xmlrpc',
			$pagenow === 'wp-login.php' => 'login',
			is_admin() => 'admin',
			default => 'frontend',
		};
		$started  = $_SERVER['REQUEST_TIME_FLOAT'] ?? microtime( true ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Only a numeric SAPI timestamp is accepted.
		$duration = is_float( $started ) ? max( 0, min( 600000, (int) ( ( microtime( true ) - $started ) * 1000 ) ) ) : 0;
		$db       = $this->storage->db;
		$db->query(
			$db->prepare(
				'INSERT INTO %i (slot,observed,kind,method,status,ip_family,duration_ms,source) VALUES (%d,%d,%s,%s,%d,%d,%d,%s)
				ON DUPLICATE KEY UPDATE kind=IF(VALUES(observed)>=observed,VALUES(kind),kind),method=IF(VALUES(observed)>=observed,VALUES(method),method),
				status=IF(VALUES(observed)>=observed,VALUES(status),status),ip_family=IF(VALUES(observed)>=observed,VALUES(ip_family),ip_family),
				duration_ms=IF(VALUES(observed)>=observed,VALUES(duration_ms),duration_ms),source=IF(VALUES(observed)>=observed,VALUES(source),source),
				observed=GREATEST(observed,VALUES(observed))',
				$this->storage->table( 'traffic_samples' ),
				intdiv( $now, self::INTERVAL ) % self::SLOTS,
				$now,
				$kind,
				$method,
				$status,
				$ipFamily,
				$duration,
				Request::networkFingerprint()
			)
		);
	}

	public function recent( string $kind, int $statusClass ): array {
		$db = $this->storage->db;
		return $db->get_results(
			$db->prepare(
				'SELECT observed,kind,method,status,ip_family,duration_ms,source FROM %i
				WHERE observed>=%d AND (%s=\'\' OR kind=%s) AND (%d=0 OR status BETWEEN %d AND %d)
				ORDER BY observed DESC LIMIT 100',
				$this->storage->table( 'traffic_samples' ),
				time() - DAY_IN_SECONDS,
				$kind,
				$kind,
				$statusClass,
				$statusClass * 100,
				$statusClass * 100 + 99
			),
			ARRAY_A
		) ?: array();
	}

	public function prune(): void {
		$db = $this->storage->db;
		$db->query( $db->prepare( 'DELETE FROM %i WHERE observed<%d', $this->storage->table( 'traffic_samples' ), time() - DAY_IN_SECONDS ) );
	}

	public function clear(): bool {
		$db = $this->storage->db;
		return $db->query( $db->prepare( 'DELETE FROM %i', $this->storage->table( 'traffic_samples' ) ) ) !== false;
	}

	/**
	 * Reports wp_options autoload size so administrators catch database bloat early.
	 */
	public static function autoloadHealth( \wpdb $db ): array {
		$bytes = (int) $db->get_var(
			$db->prepare(
				'SELECT COALESCE(SUM(LENGTH(option_value)),0) FROM %i WHERE autoload IN (%s,%s,%s,%s)',
				$db->options,
				'yes',
				'on',
				'auto',
				'auto-on'
			)
		);
		return array(
			'autoload_bytes' => $bytes,
			'bloated'        => $bytes > 1048576,
		);
	}
}
