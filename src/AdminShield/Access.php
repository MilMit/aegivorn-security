<?php

namespace Aegivorn\Security\AdminShield;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;

final class Access {
	public const OPTION     = 'aegivorn_admin_access';
	private const SENSITIVE = array(
		'admin_ip_policy',
		'save',
		'rollback',
		'restore_defaults',
		'import_settings',
		'network_mode',
		'firewall_shadow',
		'firewall_add_network',
		'firewall_remove_network',
		'xmlrpc_policy',
		'traffic_sampling',
		'traffic_clear',
		'export_traffic',
		'finding_review',
		'export_finding_intel',
		'refresh_core',
		'import_dataset',
		'dataset_rollback',
		'quarantine',
		'restore',
		'revoke',
		'pin',
		'incident',
		'lockdown',
		'unlock',
		'export_settings',
		'export_events',
		'export_csv',
		'export_report',
		'export_diagnostics',
	);

	public function __construct( private readonly EventLog $log, private readonly RateLimiter $rates ) {}

	public static function config(): array {
		$saved = get_option( self::OPTION );
		return ( is_array( $saved ) ? $saved : array() ) + array(
			'reauth'        => false,
			'enumeration'   => false,
			'session_hours' => 0,
			'lock_until'    => 0,
			'owner'         => '',
		);
	}

	public static function requiresPassword( string $operation ): bool {
		if ( in_array( $operation, array( 'admin_login_route', 'admin_reauth', 'admin_lock', 'admin_unlock' ), true ) ) {
			return true;
		}
		return ! Settings::safeMode() && self::config()['reauth'] === true && in_array( $operation, self::SENSITIVE, true );
	}

	public static function verifyPassword( RateLimiter $rates, #[\SensitiveParameter] string $password ): bool {
		$user = wp_get_current_user();
		return $user->exists() && $password !== '' &&
			$rates->consume( 'admin-recheck', (string) $user->ID, 5, 300 ) === 0 &&
			wp_check_password( $password, $user->user_pass, $user->ID );
	}

	public static function setControls( bool $reauth, bool $enumeration, int $sessionHours ): bool {
		if ( ! in_array( $sessionHours, array( 0, 1, 4, 12 ), true ) ) {
			return false;
		}
		$next                  = self::config();
		$next['reauth']        = $reauth;
		$next['enumeration']   = $enumeration;
		$next['session_hours'] = $sessionHours;
		return update_option( self::OPTION, $next, false ) || self::config() === $next;
	}

	public function register(): void {
		add_action( 'admin_init', array( $this, 'guard' ), 0 );
		if ( Settings::safeMode() || self::config()['enumeration'] !== true ) {
			return;
		}
		add_action(
			'template_redirect',
			static function (): void {
				$author = Request::input( $_GET, 'author', 20 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only request query.
				if ( ! is_user_logged_in() && ctype_digit( $author ) && (int) $author > 0 ) {
					nocache_headers();
					wp_die( esc_html__( 'Page not found.', 'aegivorn-security' ), '', array( 'response' => 404 ) );
				}
			},
			0
		);
		add_filter(
			'rest_request_before_callbacks',
			static function ( mixed $response, array $handler, \WP_REST_Request $request ): mixed {
				if ( ! is_wp_error( $response ) && ! is_user_logged_in() && in_array( $request->get_method(), array( 'GET', 'HEAD' ), true ) &&
					preg_match( '~\A/wp/v2/users(?:/\d+)?/?\z~D', $request->get_route() ) ) {
					return new \WP_Error( 'aegivorn_public_users_restricted', __( 'Authentication required.', 'aegivorn-security' ), array( 'status' => 401 ) );
				}
				return $response;
			},
			10,
			3
		);
		add_filter(
			'wp_login_errors',
			static function ( \WP_Error $errors ): \WP_Error {
				$identifiers = array_intersect( array( 'invalid_username', 'invalid_email', 'incorrect_password' ), $errors->get_error_codes() );
				if ( $identifiers ) {
					foreach ( $identifiers as $code ) {
						$errors->remove( $code );
					}
					$errors->add( 'aegivorn_invalid_credentials', __( 'The sign-in details provided are incorrect.', 'aegivorn-security' ) );
				}
				return $errors;
			}
		);
	}

	private static function session(): string {
		$token = wp_get_session_token();
		return $token === '' ? '' : hash_hmac( 'sha256', $token, wp_salt( 'auth' ) );
	}

	public static function lock( int $minutes ): bool {
		$token = self::session();
		if ( $token === '' || Settings::safeMode() || ! in_array( $minutes, array( 15, 30, 60 ), true ) ) {
			return false;
		}
		$next               = self::config();
		$next['lock_until'] = time() + $minutes * MINUTE_IN_SECONDS;
		$next['owner']      = $token;
		return update_option( self::OPTION, $next, false ) || self::config() === $next;
	}

	public static function unlock(): bool {
		$next               = self::config();
		$next['lock_until'] = 0;
		$next['owner']      = '';
		return update_option( self::OPTION, $next, false ) || self::config() === $next;
	}

	public static function denial(): string {
		if ( Settings::safeMode() ) {
			return '';
		}
		$state = self::config();
		if ( (int) $state['lock_until'] > time() &&
			( ! is_string( $state['owner'] ) || $state['owner'] === '' || ! hash_equals( $state['owner'], self::session() ) ) ) {
			return 'admin_lockdown_rejected';
		}
		$hours = (int) $state['session_hours'];
		$token = wp_get_session_token();
		if ( in_array( $hours, array( 1, 4, 12 ), true ) && $token !== '' ) {
			$session = \WP_Session_Tokens::get_instance( get_current_user_id() )->get( $token );
			if ( isset( $session['login'] ) && (int) $session['login'] <= time() - $hours * HOUR_IN_SECONDS ) {
				return 'admin_session_expired';
			}
		}
		return Settings::adminIpAllowed( Request::ip(), Settings::get()['admin_ip_allowlist'] ) ? '' : 'admin_ip_not_allowed';
	}

	public function guard(): void {
		global $pagenow;
		// Native AJAX and third-party form handlers keep their own endpoint permission policies.
		if ( wp_doing_ajax() || ! current_user_can( 'manage_options' ) ||
			( $pagenow === 'admin-post.php' && Request::input( $_POST, 'action', 50 ) !== 'aegivorn_action' ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only identifies the endpoint. Its handler validates the nonce.
			return;
		}
		$denied = self::denial();
		if ( $denied === '' ) {
			return;
		}
		if ( $this->rates->consume( 'admin-access-audit', 'site', 20, 60 ) === 0 ) {
			$this->log->write( 'admin', $denied, 'high', 'reject' );
		}
		nocache_headers();
		if ( $denied === 'admin_session_expired' && Request::input( $_SERVER, 'REQUEST_METHOD', 12 ) === 'GET' ) {
			wp_safe_redirect( wp_login_url( admin_url(), true ) );
			exit;
		}
		wp_die( esc_html__( 'Administrative access is restricted by the site security policy.', 'aegivorn-security' ), '', array( 'response' => 403 ) );
	}
}
