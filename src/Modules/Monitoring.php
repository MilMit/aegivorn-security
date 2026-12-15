<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;

final class Monitoring {
	public function __construct( private readonly Policy $policy, private readonly RateLimiter $rates, private readonly EventLog $log ) {}

	public function register(): void {
		add_action( 'set_user_role', fn ( int $id ) => $this->privilege( $id, 'role_set' ) );
		add_action( 'add_user_role', fn ( int $id ) => $this->privilege( $id, 'role_added' ) );
		add_action( 'remove_user_role', fn ( int $id ) => $this->privilege( $id, 'role_removed' ) );
		add_action( 'granted_super_admin', fn ( int $id ) => $this->privilege( $id, 'super_admin_granted' ) );
		add_action( 'revoked_super_admin', fn ( int $id ) => $this->privilege( $id, 'super_admin_revoked' ) );
		add_action( 'update_option_default_role', fn () => $this->privilege( get_current_user_id(), 'default_role_changed' ) );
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
			function (): void {
				if ( $this->rates->consume( 'login-failure-audit', 'site', 120, 60 ) === 0 ) {
					$this->log->write( 'authentication', 'login_failed', 'medium', 'log', 0, true );
				}
			}
		);
		add_action(
			'wp_login',
			function ( string $name, \WP_User $user ): void {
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
				if ( in_array( $response->get_status(), array( 401, 403 ), true ) && $this->rates->consume( 'rest-audit', 'site', 60, 60 ) === 0 ) {
					$this->log->write( 'api', 'rest_auth_denied', 'medium', 'log', get_current_user_id(), true );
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
		if ( $this->policy->enabled( 'antispam' ) ) {
			add_filter( 'pre_comment_approved', array( $this, 'comment' ), 20, 2 );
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

	private function privilege( int $id, string $reason ): void {
		$this->log->write( 'privilege', $reason, 'high', 'log', $id );
	}

	private function runtime( string $reason ): void {
		if ( $this->rates->consume( 'runtime-audit', 'site', 30, 60 ) === 0 ) {
			$this->log->write( 'runtime', $reason, 'info', 'change', get_current_user_id() );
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
		if ( $this->rates->consume( 'not-found-budget', 'site', 300, 60 ) !== 0 ) {
			return;
		}
		$retry = $this->rates->consume( 'not-found-observation', $ip, 20, 300 );
		if ( $retry !== null && $retry > 0 && $this->rates->consume( 'not-found-audit', $ip, 1, 300 ) === 0 ) {
			$this->log->write( 'traffic', 'repeated_frontend_404', 'medium', 'log', 0, true );
		}
	}

	public function comment( mixed $approved, array $data ): mixed {
		if ( ! in_array( $approved, array( 0, 1, '0', '1' ), true ) || ! empty( $data['user_ID'] ) || Request::ip() === '' ) {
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
