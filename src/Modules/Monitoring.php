<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Firewall\NetworkRules;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;

final class Monitoring {
	public function __construct( private readonly Policy $policy, private readonly RateLimiter $rates, private readonly EventLog $log, private readonly ?RegistrationChallenge $challenge = null ) {}

	public function register(): void {
		add_action( 'set_user_role', fn ( int $id ) => $this->privilege( $id, 'role_set' ) );
		add_action( 'add_user_role', fn ( int $id ) => $this->privilege( $id, 'role_added' ) );
		add_action( 'remove_user_role', fn ( int $id ) => $this->privilege( $id, 'role_removed' ) );
		add_action( 'granted_super_admin', fn ( int $id ) => $this->privilege( $id, 'super_admin_granted' ) );
		add_action( 'revoked_super_admin', fn ( int $id ) => $this->privilege( $id, 'super_admin_revoked' ) );
		add_action( 'update_option_default_role', fn () => $this->privilege( get_current_user_id(), 'default_role_changed' ) );
		add_filter( 'pre_update_option_default_role', array( $this, 'preventAdminDefaultRole' ), 999 );
		add_action( 'user_register', array( $this, 'guardNewUserRole' ), 999 );
		add_action( 'wp_create_application_password', fn ( int $id ) => $this->privilege( $id, 'application_password_created' ) );
		add_action( 'activated_plugin', fn () => $this->runtime( 'plugin_activated' ) );
		add_action( 'deactivated_plugin', fn () => $this->runtime( 'plugin_deactivated' ) );
		add_action( 'switch_theme', fn () => $this->runtime( 'theme_changed' ) );
		add_action( 'update_option_home', fn () => $this->runtime( 'site_address_changed' ) );
		add_action( 'update_option_siteurl', fn () => $this->runtime( 'wordpress_address_changed' ) );
		add_action( 'update_option_admin_email', fn () => $this->runtime( 'administration_email_changed' ) );
		add_action( 'update_option_users_can_register', fn () => $this->runtime( 'registration_setting_changed' ) );
		add_action(
			'wp_login_failed',
			function ( string $username ): void {
				if ( $this->rates->consume( 'login-failure-audit', 'site', 120, 60 ) === 0 ) {
					$this->log->write( 'authentication', 'login_failed', 'medium', 'log', 0, true );
				}
				if ( $username !== '' && function_exists( 'get_user_by' ) ) {
					$user = get_user_by( 'login', $username ) ?: get_user_by( 'email', $username );
					if ( $user instanceof \WP_User ) {
						self::recordLoginHistory( $user->ID, 'failed' );
					}
				}
			}
		);
		add_action(
			'wp_login',
			function ( string $name, \WP_User $user ): void {
				self::recordLoginHistory( $user->ID, 'success' );
				if ( user_can( $user, 'manage_options' ) ) {
					$this->log->write( 'authentication', 'privileged_login', 'info', 'log', $user->ID );
				}
			},
			10,
			2
		);
		add_filter(
			'rest_post_dispatch',
			function ( $response ) {
				if ( in_array( $response->get_status(), array( 401, 403 ), true ) ) {
					if ( $this->rates->consume( 'rest-audit', 'site', 60, 60 ) === 0 ) {
						$this->log->write( 'api', 'rest_auth_denied', 'medium', 'log', get_current_user_id(), true );
					}
					$ip = Request::ip();
					if ( $ip !== '' && get_current_user_id() === 0 ) {
						$this->maybeAutoBlock( $ip, 'rest-auth' );
					}
				}
				return $response;
			}
		);
		if ( $this->policy->enabled( 'outbound' ) ) {
			add_action( 'http_api_debug', array( $this, 'outbound' ), 10, 5 );
		}
		if ( $this->policy->enabled( 'monitor_404' ) ) {
			add_action( 'template_redirect', array( $this, 'observeNotFound' ) );
		}
		if ( $this->policy->enabled( 'disable_author_scan' ) ) {
			add_action( 'template_redirect', array( $this, 'blockAuthorScan' ), 1 );
			add_filter(
				'oembed_response_data',
				static function ( array $data ): array {
					unset( $data['author_name'], $data['author_url'] );
					return $data;
				}
			);
			add_filter(
				'rest_pre_dispatch',
				static function ( mixed $result, \WP_REST_Server $server, \WP_REST_Request $request ): mixed {
					if ( $result === null && ! is_user_logged_in() && str_starts_with( $request->get_route(), '/wp/v2/users' ) ) {
						return new \WP_Error( 'aegivorn_author_scan_blocked', __( 'User enumeration is disabled.', 'aegivorn-security' ), array( 'status' => 403 ) );
					}
					return $result;
				},
				10,
				3
			);
		}
		if ( $this->policy->enabled( 'hide_wp_version' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			$stripVer = static function ( string $src ): string {
				$ver = get_bloginfo( 'version' );
				return $ver !== '' && str_contains( $src, 'ver=' . $ver ) ? remove_query_arg( 'ver', $src ) : $src;
			};
			add_filter( 'style_loader_src', $stripVer, 999 );
			add_filter( 'script_loader_src', $stripVer, 999 );
		}
		if ( $this->policy->enabled( 'antispam' ) ) {
			add_filter( 'pre_comment_approved', array( $this, 'comment' ), 20, 2 );
			add_action( 'elementor_pro/forms/validation', array( $this, 'elementorForm' ), 10, 2 );
			add_action( 'admin_init', array( $this, 'ajaxAntispam' ), 5 );
		}
		if ( $this->policy->enabled( 'commerce' ) && class_exists( 'WooCommerce' ) ) {
			add_action( 'woocommerce_order_refunded', fn () => $this->log->write( 'commerce', 'refund_created', 'info', 'log', get_current_user_id() ) );
			add_action( 'woocommerce_store_api_checkout_order_processed', fn () => $this->log->write( 'commerce', 'store_api_checkout', 'info', 'log', get_current_user_id() ) );
			add_action( 'woocommerce_checkout_order_processed', fn () => $this->log->write( 'commerce', 'classic_checkout', 'info', 'log', get_current_user_id() ) );
		}
		if ( $this->policy->enabled( 'hardening' ) && $this->policy->enforceControls() ) {
			add_action(
				'send_headers',
				static function (): void {
					header( 'X-Content-Type-Options: nosniff' );
					header( 'Referrer-Policy: strict-origin-when-cross-origin' );
				}
			);
			add_filter(
				'xmlrpc_methods',
				static function ( array $methods ): array {
					unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
					return $methods;
				}
			);
		}
	}

	private static function recordLoginHistory( int $userId, string $status ): void {
		if ( $userId <= 0 || ! function_exists( 'get_user_meta' ) ) {
			return;
		}
		$history = get_user_meta( $userId, '_aegivorn_login_history', true );
		$history = is_array( $history ) ? $history : array();
		array_unshift(
			$history,
			array(
				'status'  => $status,
				'time'    => time(),
				'network' => Request::networkFingerprint(),
				'ua'      => substr( Request::input( $_SERVER, 'HTTP_USER_AGENT', 200 ), 0, 80 ),
			)
		);
		update_user_meta( $userId, '_aegivorn_login_history', array_slice( $history, 0, 10 ) );
	}

	public static function safeDefaultRole( mixed $value ): mixed {
		if ( is_string( $value ) && strtolower( trim( $value ) ) === 'administrator' ) {
			return 'subscriber';
		}
		return $value;
	}

	public function preventAdminDefaultRole( mixed $value ): mixed {
		$safe = self::safeDefaultRole( $value );
		if ( $safe !== $value ) {
			$this->log->write( 'privilege', 'default_role_admin_blocked', 'critical', 'block', get_current_user_id(), true );
		}
		return $safe;
	}

	public function guardNewUserRole( int $userId ): void {
		if ( $userId <= 0 || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		if ( is_admin() && ( ! defined( 'DOING_AJAX' ) || ! DOING_AJAX ) && current_user_can( 'promote_users' ) ) {
			return;
		}
		$user = get_userdata( $userId );
		if ( ! $user ) {
			return;
		}
		$roles = is_array( $user->roles ) ? $user->roles : array();
		if ( in_array( 'administrator', $roles, true ) || user_can( $user, 'manage_options' ) ) {
			$user->set_role( 'subscriber' );
			( new AccountQuarantine( $this->log ) )->quarantine( $userId, 'unexpected_admin_registration', 0 );
			$this->log->write( 'privilege', 'unexpected_admin_registration', 'critical', 'quarantine', $userId, true );
		}
	}

	private function privilege( int $id, string $reason ): void {
		$this->log->write( 'privilege', $reason, 'high', 'log', $id );
	}

	private function runtime( string $reason ): void {
		if ( $this->rates->consume( 'runtime-audit', 'site', 30, 60 ) === 0 ) {
			$this->log->write( 'runtime', $reason, 'info', 'change', get_current_user_id() );
		}
	}

	public function blockAuthorScan(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Public author enumeration query check.
		if ( ! is_admin() && ( is_author() || ( isset( $_GET['author'] ) && $_GET['author'] !== '' ) ) ) {
			$this->log->write( 'traffic', 'author_scan_blocked', 'medium', 'reject', 0, true );
			wp_die( esc_html__( 'Author enumeration is disabled.', 'aegivorn-security' ), '', array( 'response' => 403 ) );
		}
	}

	public function observeNotFound(): void {
		if ( ! is_404() || ! in_array( Request::input( $_SERVER, 'REQUEST_METHOD', 8 ), array( 'GET', 'HEAD' ), true ) ) {
			return;
		}
		$path = explode( '?', Request::input( $_SERVER, 'REQUEST_URI', 4096 ), 2 )[0];
		$ip   = Request::ip();
		if ( $path === '' || $ip === '' || preg_match( '~(?:^|/)(?:favicon[^/]*|apple-touch-icon[^/]*|robots\.txt|manifest\.webmanifest)$|\.(?:css|js|png|jpe?g|gif|webp|svg|ico|woff2?)$~iD', $path ) ) {
			return;
		}
		$allowed404s = preg_split( '/\R+/', (string) ( $this->policy->settings['allowed_404s'] ?? '' ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
		foreach ( $allowed404s as $allowedPath ) {
			if ( $allowedPath !== '' && str_starts_with( $path, $allowedPath ) ) {
				return;
			}
		}
		if ( $this->rates->consume( 'not-found-budget', 'site', 300, 60 ) !== 0 ) {
			return;
		}
		$ua        = Request::input( $_SERVER, 'HTTP_USER_AGENT', 256 );
		$isCrawler = $ua !== '' && (bool) preg_match( '/\b(?:bot|crawl|spider|slurp|mediapartners)\b/i', $ua );
		$limit404  = (int) ( $this->policy->settings[ $isCrawler ? 'crawler_404_limit' : 'human_404_limit' ] ?? 20 );
		$retry     = $this->rates->consume( 'not-found-observation', $ip, max( 5, $limit404 ), 300 );
		if ( $retry !== null && $retry > 0 && $this->rates->consume( 'not-found-audit', $ip, 1, 300 ) === 0 ) {
			$this->log->write( 'traffic', 'repeated_frontend_404', 'medium', 'log', 0, true );
		}
		$this->maybeAutoBlock( $ip, 'not-found' );
	}

	private function maybeAutoBlock( string $ip, string $bucket ): void {
		if ( ! $this->policy->enabled( 'auto_block_ip' ) || ! $this->policy->enforceControls() || Settings::safeMode() ) {
			return;
		}
		$threshold = max( 5, min( 200, (int) ( $this->policy->settings['auto_block_threshold'] ?? 20 ) ) );
		$retry     = $this->rates->consume( 'auto-block-' . $bucket, $ip, $threshold, 600 );
		if ( $retry !== null && $retry > 0 ) {
			$ruleId = NetworkRules::blockIp( $ip, 60 );
			if ( $ruleId !== '' ) {
				$this->log->write( 'firewall', 'ip_auto_blocked', 'high', 'block', 0, true );
			}
		}
	}

	public function comment( mixed $approved, array $data ): mixed {
		if ( ! in_array( $approved, array( 0, 1, '0', '1' ), true ) || ! empty( $data['user_ID'] ) ) {
			return $approved;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- The challenge verifies its own signed token.
		$signal = $this->challenge?->signal( 'comment', $_POST ) ?? '';
		if ( $signal === 'registration_honeypot' ) {
			$hold = $this->policy->enforceControls();
			$this->log->write( 'antispam', 'comment_honeypot', 'medium', $hold ? 'spam' : 'log', 0, true );
			return $hold ? 'spam' : $approved;
		}
		$author   = is_string( $data['comment_author'] ?? null ) ? $data['comment_author'] : '';
		$email    = is_string( $data['comment_author_email'] ?? null ) ? $data['comment_author_email'] : '';
		$keywords = (string) ( $this->policy->settings['blocked_username_keywords'] ?? '' );
		$risk     = IdentityRisk::evaluate( $author, $email, Dataset::get()['domains'], $keywords );
		if ( $risk['score'] >= 65 ) {
			$hold = $this->policy->enforceControls();
			$this->log->write( 'antispam', 'comment_promo_spam', 'medium', $hold ? 'spam' : 'log', 0, true );
			return $hold ? 'spam' : $approved;
		}
		if ( Request::ip() === '' ) {
			return $approved;
		}
		$retry = $this->rates->consume( 'comment', Request::ip(), 8, 300 );
		if ( $retry > 0 ) {
			$hold = $this->policy->enforceControls();
			$this->log->write( 'antispam', 'comment_burst', 'medium', $hold ? 'hold' : 'log', 0, true );
			return $hold ? 0 : $approved;
		}
		return $approved;
	}

	public function elementorForm( mixed $record, mixed $ajaxHandler ): void {
		if ( is_user_logged_in() ) {
			return;
		}
		$ip    = Request::ip();
		$retry = $ip === '' ? 0 : $this->rates->consume( 'elementor-form', $ip, 10, 300 );
		$spam  = $retry !== null && $retry > 0;
		if ( ! $spam && is_object( $record ) && method_exists( $record, 'get' ) ) {
			$fields   = $record->get( 'fields' );
			$keywords = (string) ( $this->policy->settings['blocked_username_keywords'] ?? '' );
			$domains  = Dataset::get()['domains'];
			if ( is_array( $fields ) ) {
				foreach ( $fields as $field ) {
					$val  = is_array( $field ) && is_string( $field['value'] ?? null ) ? $field['value'] : '';
					$type = is_array( $field ) && is_string( $field['type'] ?? null ) ? $field['type'] : '';
					if ( $type === 'honeypot' && $val !== '' ) {
						$spam = true;
						break;
					}
					if ( $val !== '' && IdentityRisk::evaluate( $val, $type === 'email' ? $val : '', $domains, $keywords )['score'] >= 65 ) {
						$spam = true;
						break;
					}
				}
			}
		}
		if ( $spam ) {
			$enforce = $this->policy->enforceControls();
			$this->log->write( 'antispam', 'elementor_form_spam', 'medium', $enforce ? 'reject' : 'log', 0, true );
			if ( $enforce && is_object( $ajaxHandler ) && method_exists( $ajaxHandler, 'add_error_message' ) ) {
				$ajaxHandler->add_error_message( __( 'Submission blocked by security policy. Please try again later.', 'aegivorn-security' ) );
			}
		}
	}

	public function ajaxAntispam(): void {
		if ( ! defined( 'DOING_AJAX' ) || ! DOING_AJAX || is_user_logged_in() ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.NonceVerification.Recommended -- Public AJAX action name inspection for rate limiting.
		$action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';
		if ( $action === '' || ! preg_match( '/(?:register|signup|digits|comment|elementor_pro_forms)/', $action ) ) {
			return;
		}
		$ip = Request::ip();
		if ( $ip === '' ) {
			return;
		}
		$retry = $this->rates->consume( 'ajax-antispam', $ip, 15, 300 );
		if ( $retry !== null && $retry > 0 ) {
			$enforce = $this->policy->enforceControls();
			$this->log->write( 'antispam', 'ajax_form_burst', 'medium', $enforce ? 'reject' : 'log', 0, true );
			if ( $enforce ) {
				wp_send_json_error(
					array( 'message' => __( 'Too many requests. Please try again shortly.', 'aegivorn-security' ) ),
					429
				);
			}
		}
	}

	public function outbound( mixed $result, string $context, string $transport, array $args, string $url ): void {
		$host = wp_parse_url( $url, PHP_URL_HOST );
		if ( ! is_string( $host ) || $context !== 'response' ) {
			return;
		}
		$host    = trim( strtolower( $host ), '[].' );
		$private = $host === 'localhost' || str_ends_with( $host, '.local' )
			|| ( filter_var( $host, FILTER_VALIDATE_IP ) && ! filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) );
		if ( $private && $this->rates->consume( 'outbound-audit', 'site', 10, 60 ) === 0 ) {
			$this->log->write( 'outbound', 'http_private_destination', 'medium' );
		}
	}
}
