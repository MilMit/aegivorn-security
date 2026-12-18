<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Network\SecurityMail;
use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;
use WP_Error;

final class Authentication {
	private ?int $retry = 0;

	public function __construct( private readonly RateLimiter $rates, private readonly EventLog $log ) {}

	public function register(): void {
		add_filter( 'authenticate', array( $this, 'count' ), 5, 3 );
		add_filter( 'authenticate', array( $this, 'verifyLoginChallenge' ), 15, 3 );
		add_filter( 'wp_authenticate_user', array( $this, 'protectPasswordCheck' ), 1 );
		add_filter( 'authenticate', array( $this, 'finish' ), 90 );
		add_filter( 'lostpassword_errors', array( $this, 'reset' ), 20 );
		add_action( 'login_form', array( $this, 'renderLoginChallenge' ) );
		add_action( 'lostpassword_form', array( $this, 'renderLoginChallenge' ) );
		add_action( 'woocommerce_login_form', array( $this, 'renderLoginChallenge' ) );
		add_action( 'wp_login', array( $this, 'alertNewNetworkLogin' ), 20, 2 );
		add_action( 'wp_login', array( $this, 'bindSessionFingerprint' ), 25, 2 );
		add_action( 'init', array( $this, 'guardSessionHijack' ), 2 );
		add_filter( 'login_errors', array( $this, 'maskLoginErrors' ), 999 );
		add_action( 'user_profile_update_errors', array( $this, 'enforceStrongPasswordOnUpdate' ), 20 );
	}

	public function maskLoginErrors( string $error ): string {
		if ( ! empty( Settings::get()['mask_login_errors'] ) ) {
			return __( 'Invalid login credentials. Please try again.', 'aegivorn-security' );
		}
		return $error;
	}

	public function enforceStrongPasswordOnUpdate( WP_Error $errors ): void {
		if ( empty( Settings::get()['enforce_strong_passwords'] ) || empty( $_POST['pass1'] ) || ! is_string( $_POST['pass1'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- WordPress profile update verifies its own nonce.
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Password strength check only.
		$pass = (string) wp_unslash( $_POST['pass1'] );
		if ( strlen( $pass ) < 10 || ! preg_match( '/[A-Z]/', $pass ) || ! preg_match( '/[a-z]/', $pass ) || ! preg_match( '/\d/', $pass ) ) {
			$errors->add( 'aegivorn_weak_password', __( 'Password must be at least 10 characters and include uppercase, lowercase, and a number.', 'aegivorn-security' ) );
		}
	}

	public function renderLoginChallenge(): void {
		if ( empty( Settings::get()['login_captcha'] ) ) {
			return;
		}
		$a   = random_int( 2, 9 );
		$b   = random_int( 1, 9 );
		$exp = time() + 600;
		$sig = hash_hmac( 'sha256', ( $a + $b ) . ':' . $exp, wp_salt( 'nonce' ) );
		?>
		<style>
			.ag-login-challenge{margin:14px 0;padding:14px 16px;border-radius:14px;border:1px solid #dbeafe;background:linear-gradient(135deg,#f8fafc 0%,#eff6ff 100%);box-shadow:0 4px 14px rgba(37,99,235,.06);box-sizing:border-box;width:100%}
			.ag-login-challenge__head{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:10px;flex-wrap:wrap}
			.ag-login-challenge__label{display:inline-flex;align-items:center;gap:7px;font-size:13px;font-weight:700;color:#0f172a;margin:0}
			.ag-login-challenge__eq{display:inline-flex;align-items:center;gap:6px;padding:4px 12px;border-radius:999px;background:#2563eb;color:#fff;font-size:13px;font-weight:800;letter-spacing:.5px;direction:ltr}
			.ag-login-challenge__input{width:100%!important;height:44px!important;padding:0 14px!important;border-radius:11px!important;border:1px solid #cbd5e1!important;background:#fff!important;color:#0f172a!important;font-size:15px!important;font-weight:700!important;text-align:center;box-sizing:border-box;transition:border-color .16s ease,box-shadow .16s ease}
			.ag-login-challenge__input:focus{outline:none!important;border-color:#2563eb!important;box-shadow:0 0 0 3px rgba(37,99,235,.16)!important}
		</style>
		<div class="ag-login-challenge">
			<div class="ag-login-challenge__head">
				<label class="ag-login-challenge__label" for="aegivorn_login_cap">
					<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#2563eb" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
					<span><?php echo esc_html__( 'Security check', 'aegivorn-security' ); ?></span>
				</label>
				<span class="ag-login-challenge__eq" dir="ltr"><?php echo esc_html( $a . ' + ' . $b . ' = ?' ); ?></span>
			</div>
			<input type="hidden" name="aegivorn_login_cap_token" value="<?php echo esc_attr( $exp . ':' . $sig ); ?>">
			<input class="ag-login-challenge__input" type="number" name="aegivorn_login_cap" id="aegivorn_login_cap" autocomplete="off" inputmode="numeric" placeholder="<?php echo esc_attr__( 'Enter your answer', 'aegivorn-security' ); ?>" required>
		</div>
		<?php
	}

	public function verifyLoginChallenge( mixed $result, string $login, #[\SensitiveParameter] string $password ): mixed {
		if ( empty( Settings::get()['login_captcha'] ) || $login === '' || $password === '' || is_wp_error( $result ) ) {
			return $result;
		}
		if ( ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) ) {
			return $result;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Signed HMAC challenge token verified below.
		$token = Request::input( $_POST, 'aegivorn_login_cap_token', 100 );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- User answer to signed HMAC challenge.
		$answer = Request::input( $_POST, 'aegivorn_login_cap', 10 );
		$parts  = explode( ':', $token, 2 );
		if ( count( $parts ) !== 2 || ! ctype_digit( $parts[0] ) || (int) $parts[0] < time() || ! ctype_digit( $answer ) ) {
			$this->log->write( 'authentication', 'login_captcha_failed', 'medium', 'reject', 0, true );
			return new WP_Error( 'aegivorn_login_captcha', __( 'Security check answer is incorrect or expired.', 'aegivorn-security' ) );
		}
		$expected = hash_hmac( 'sha256', ( (int) $answer ) . ':' . $parts[0], wp_salt( 'nonce' ) );
		if ( ! hash_equals( $expected, $parts[1] ) ) {
			$this->log->write( 'authentication', 'login_captcha_failed', 'medium', 'reject', 0, true );
			return new WP_Error( 'aegivorn_login_captcha', __( 'Security check answer is incorrect or expired.', 'aegivorn-security' ) );
		}
		return $result;
	}

	public function alertNewNetworkLogin( string $userLogin, \WP_User $user ): void {
		if ( empty( Settings::get()['login_email_verify'] ) || ! user_can( $user, 'edit_posts' ) ) {
			return;
		}
		global $wpdb;
		if ( $wpdb instanceof \wpdb && IdentityVerification::isEnrolled( new \Aegivorn\Security\Database\Store( $wpdb ), $user->ID ) ) {
			return;
		}
		$network = Request::networkFingerprint();
		if ( $network === '' ) {
			return;
		}
		$known = get_user_meta( $user->ID, '_aegivorn_known_networks', true );
		$known = is_array( $known ) ? $known : array();
		if ( in_array( $network, $known, true ) ) {
			return;
		}
		$known[] = $network;
		update_user_meta( $user->ID, '_aegivorn_known_networks', array_slice( $known, -10 ) );
		if ( count( $known ) > 1 && $user->user_email !== '' ) {
			$this->log->write( 'authentication', 'new_network_login_alert', 'medium', 'log', $user->ID );
			SecurityMail::send(
				$user->user_email,
				__( 'New network sign-in detected on your account', 'aegivorn-security' ),
				sprintf(
					/* translators: 1: username, 2: IP address, 3: site URL. */
					__( 'Account %1$s signed in from a new IP (%2$s) on %3$s without 2FA enabled. If this was not you, change your password and enable 2FA immediately.', 'aegivorn-security' ),
					$userLogin,
					Request::ip() ?: $network,
					home_url()
				)
			);
		}
	}

	public function count( mixed $result, string $login, #[\SensitiveParameter] string $password ): mixed {
		$this->retry = 0;
		if ( $login === '' || $password === '' || Request::ip() === '' ) {
			return $result;
		}
		$settings  = Settings::get();
		$lockMins  = max( 5, min( 1440, (int) ( $settings['login_lockout_mins'] ?? 15 ) ) );
		$blacklist = array_filter( preg_split( '/\R+/', strtolower( (string) ( $settings['login_user_blacklist'] ?? '' ) ), -1, PREG_SPLIT_NO_EMPTY ) ?: array() );
		if ( $blacklist && in_array( strtolower( $login ), $blacklist, true ) ) {
			$this->rates->consume( 'login-blacklist-ip', Request::ip(), 1, $lockMins * 60 );
			$this->retry = $lockMins * 60;
			$this->log->write( 'authentication', 'login_blacklisted_username', 'high', 'reject', 0, true );
			return $result;
		}
		if ( ! empty( $settings['lockout_invalid_usernames'] ) && function_exists( 'get_user_by' ) ) {
			if ( get_user_by( 'login', $login ) === false && get_user_by( 'email', $login ) === false ) {
				$this->rates->consume( 'login-invalid-ip', Request::ip(), 1, $lockMins * 60 );
				$this->retry = $lockMins * 60;
				return $result;
			}
		}
		$maxFail     = max( 3, min( 100, (int) ( $settings['login_max_failures'] ?? 20 ) ) );
		$windowSecs  = max( 1, min( 60, (int) ( $settings['login_fail_window_mins'] ?? 5 ) ) ) * 60;
		$this->retry = $this->rates->consume( 'login-ip', Request::ip(), $maxFail, $windowSecs );
		return $result;
	}

	public function protectPasswordCheck( mixed $user ): mixed {
		return $this->retry !== 0
			? new WP_Error( 'aegivorn_login_rate', __( 'Sign-in is temporarily unavailable. Try again shortly.', 'aegivorn-security' ) )
			: $user;
	}

	public function finish( mixed $result ): mixed {
		if ( $this->retry !== 0 ) {
			if ( ! headers_sent() && $this->retry > 0 ) {
				header( 'Retry-After: ' . $this->retry );
			}
			if ( $this->rates->consume( 'login-rate-audit', 'site', 20, 60 ) === 0 ) {
				$this->log->write( 'authentication', 'login_rate', 'medium', 'reject', 0, true );
			}
			return $this->protectPasswordCheck( $result );
		}
		return $result;
	}

	public function reset( WP_Error $errors ): WP_Error {
		if ( Request::ip() === '' ) {
			return $errors;
		}
		$maxForgot = max( 2, min( 50, (int) ( Settings::get()['login_max_forgot'] ?? 5 ) ) );
		$lockSecs  = max( 5, min( 1440, (int) ( Settings::get()['login_lockout_mins'] ?? 15 ) ) ) * 60;
		$retry     = $this->rates->consume( 'reset-ip', Request::ip(), $maxForgot, $lockSecs );
		if ( $retry !== 0 ) {
			$errors->add( 'aegivorn_reset_rate', __( 'Password reset is temporarily unavailable. Try again later.', 'aegivorn-security' ) );
		}
		return $errors;
	}

	public function bindSessionFingerprint( string $userLogin, \WP_User $user ): void {
		if ( ! user_can( $user, 'manage_options' ) ) {
			return;
		}
		$fp = $this->sessionFingerprint();
		if ( $fp !== '' ) {
			update_user_meta( $user->ID, '_aegivorn_session_fp', $fp );
		}
	}

	public function guardSessionHijack(): void {
		if ( empty( Settings::get()['session_hijack_guard'] ) || Settings::safeMode() || ! function_exists( 'is_user_logged_in' ) || ! is_user_logged_in() ) {
			return;
		}
		$user = wp_get_current_user();
		if ( ! $user instanceof \WP_User || $user->ID <= 0 || ! user_can( $user, 'manage_options' ) ) {
			return;
		}
		$stored = (string) get_user_meta( $user->ID, '_aegivorn_session_fp', true );
		$cur    = $this->sessionFingerprint();
		if ( $stored !== '' && $cur !== '' && ! hash_equals( $stored, $cur ) ) {
			if ( class_exists( 'WP_Session_Tokens' ) ) {
				\WP_Session_Tokens::get_instance( $user->ID )->destroy_all();
			}
			delete_user_meta( $user->ID, '_aegivorn_session_fp' );
			$this->log->write( 'authentication', 'session_hijack_prevented', 'high', 'revoke', $user->ID, true );
			wp_logout();
		}
	}

	private function sessionFingerprint(): string {
		$net = Request::networkFingerprint();
		$ua  = substr( Request::input( $_SERVER, 'HTTP_USER_AGENT', 200 ), 0, 120 );
		if ( $net === '' && $ua === '' ) {
			return '';
		}
		return hash( 'sha256', $net . '|' . $ua );
	}
}
