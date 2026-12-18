<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;
use Aegivorn\Security\Network\SecurityMail;
use WP_Error;
use WP_REST_Request;
use WP_User;

/**
 * Passwordless Magic Link Login: single-use, time-bound HMAC/SHA-256 tokens
 * delivered via email with rate-limiting and enumeration protection.
 */
final class MagicLinkLogin {
	public function __construct( private readonly RateLimiter $rates, private readonly EventLog $log ) {}

	public function register(): void {
		add_action( 'login_form', array( $this, 'renderLoginLinkOption' ) );
		add_action( 'login_form_aegivorn_magic', array( $this, 'handleMagicLogin' ) );
		add_action( 'rest_api_init', array( $this, 'registerRestRoute' ) );
	}

	public function renderLoginLinkOption(): void {
		if ( empty( Settings::get()['magic_link_enabled'] ?? 1 ) ) {
			return;
		}
		$url = add_query_arg( 'action', 'aegivorn_magic', wp_login_url() );
		echo '<p style="margin:10px 0;"><a href="' . esc_url( $url ) . '">' . esc_html__( 'Sign in with a one-time Email Magic Link', 'aegivorn-security' ) . '</a></p>';
	}

	public function registerRestRoute(): void {
		register_rest_route(
			'aegivorn/v1',
			'/auth/magic-link',
			array(
				'methods'             => 'POST',
				'permission_callback' => '__return_true',
				'callback'            => function ( WP_REST_Request $request ) {
					if ( empty( Settings::get()['magic_link_enabled'] ?? 1 ) ) {
						return new WP_Error( 'aegivorn_magic_disabled', __( 'Magic link sign-in is disabled.', 'aegivorn-security' ), array( 'status' => 403 ) );
					}
					$email = sanitize_email( (string) $request->get_param( 'email' ) );
					$res   = $this->issueForEmail( $email );
					if ( is_wp_error( $res ) ) {
						return $res;
					}
					return rest_ensure_response(
						array(
							'sent'    => true,
							'message' => __( 'If an account matches that email, a sign-in link has been sent.', 'aegivorn-security' ),
						)
					);
				},
			)
		);
	}

	public function handleMagicLogin(): void {
		if ( empty( Settings::get()['magic_link_enabled'] ?? 1 ) ) {
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		// Step 2: Consume token from URL.
		$rawToken = isset( $_GET['token'] ) && is_string( $_GET['token'] ) ? sanitize_text_field( wp_unslash( $_GET['token'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( $rawToken !== '' ) {
			$key  = 'aegivorn_magic_' . hash( 'sha256', $rawToken );
			$data = get_transient( $key );
			delete_transient( $key ); // Single-use atomic invalidation.
			if ( is_array( $data ) && ! empty( $data['user_id'] ) ) {
				$user = get_userdata( (int) $data['user_id'] );
				if ( $user instanceof WP_User ) {
					wp_set_auth_cookie( $user->ID, false );
					$this->log->write( 'authentication', 'magic_link_login_success', 'info', 'allow', $user->ID );
					wp_safe_redirect( admin_url() );
					exit;
				}
			}
			$this->log->write( 'authentication', 'magic_link_invalid_or_expired', 'medium', 'reject', 0, true );
			wp_die( esc_html__( 'This sign-in link is invalid or has expired.', 'aegivorn-security' ), '', array( 'response' => 403 ) );
		}

		// Step 1: Request magic link via POST.
		$notice = '';
		if ( isset( $_POST['aegivorn_magic_email'] ) && is_string( $_POST['aegivorn_magic_email'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
			$email  = sanitize_email( wp_unslash( $_POST['aegivorn_magic_email'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
			$res    = $this->issueForEmail( $email );
			$notice = is_wp_error( $res ) ? $res->get_error_message() : __( 'If an account matches that email, a sign-in link has been sent.', 'aegivorn-security' );
		}

		login_header( __( 'Magic Link Sign-In', 'aegivorn-security' ) );
		if ( $notice !== '' ) {
			echo '<div id="login_error" class="notice notice-info"><p>' . esc_html( $notice ) . '</p></div>';
		}
		echo '<form method="post" action="' . esc_url( add_query_arg( 'action', 'aegivorn_magic', wp_login_url() ) ) . '">';
		echo '<p><label for="aegivorn_magic_email">' . esc_html__( 'Email Address', 'aegivorn-security' ) . '</label>';
		echo '<input type="email" name="aegivorn_magic_email" id="aegivorn_magic_email" class="input" required></p>';
		echo '<p class="submit"><button type="submit" class="button button-primary button-large">' . esc_html__( 'Send Sign-In Link', 'aegivorn-security' ) . '</button></p>';
		echo '</form>';
		login_footer();
		exit;
	}

	private function issueForEmail( string $email ): true|WP_Error {
		$ip = Request::ip() ?: 'unknown';
		if ( $this->rates->consume( 'magic-link-ip', $ip, 5, 900 ) > 0 ) {
			return new WP_Error( 'aegivorn_rate_limited', __( 'Too many requests. Please wait before trying again.', 'aegivorn-security' ), array( 'status' => 429 ) );
		}
		if ( $email === '' || ! is_email( $email ) ) {
			return true;
		}
		if ( $this->rates->consume( 'magic-link-email', hash( 'sha256', strtolower( $email ) ), 3, 900 ) > 0 ) {
			return new WP_Error( 'aegivorn_rate_limited', __( 'Too many requests for this email. Please wait.', 'aegivorn-security' ), array( 'status' => 429 ) );
		}
		$user = get_user_by( 'email', $email );
		if ( $user instanceof WP_User ) {
			$rawToken = bin2hex( random_bytes( 24 ) );
			set_transient( 'aegivorn_magic_' . hash( 'sha256', $rawToken ), array( 'user_id' => $user->ID ), 600 );
			$link = add_query_arg(
				array(
					'action' => 'aegivorn_magic',
					'token'  => $rawToken,
				),
				wp_login_url()
			);
			SecurityMail::send(
				$user->user_email,
				__( 'Your one-time sign-in link', 'aegivorn-security' ),
				__( 'Click the button below within 10 minutes to sign in without a password. If you did not request this, ignore this email.', 'aegivorn-security' ),
				actionUrl: $link
			);
			$this->log->write( 'authentication', 'magic_link_sent', 'info', 'sent', $user->ID );
		}
		return true;
	}
}
