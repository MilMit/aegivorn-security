<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Network\SecurityMail;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Crypto\Cipher;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;
use WP_REST_Request;
use WP_REST_Response;

final class RegistrationProof {
	private const FORMS      = array( 'core', 'commerce' );
	private const MAX_NUMBER = 50000;
	private const DURATION   = 300;

	public function __construct( private readonly Policy $policy, private readonly Store $storage, private readonly RateLimiter $rates ) {}

	public function register(): void {
		add_action( 'register_form', fn () => $this->render( 'core' ) );
		add_action( 'woocommerce_register_form', fn () => $this->render( 'commerce' ) );
		add_action(
			'login_enqueue_scripts',
			function (): void {
				if ( Request::input( $_GET, 'action', 20 ) === 'register' && ! is_user_logged_in() ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read the template action to enqueue a local asset.
					$this->enqueue();
				}
			}
		);
		add_action(
			'wp_enqueue_scripts',
			function (): void {
				if ( function_exists( 'is_account_page' ) && is_account_page() && ! is_user_logged_in() &&
				get_option( 'woocommerce_enable_myaccount_registration' ) === 'yes' ) {
					$this->enqueue();
				}
			}
		);
		add_action(
			'rest_api_init',
			function (): void {
				register_rest_route(
					'aegivorn/v1',
					'/registration-challenge/(?P<form>core|commerce)',
					array(
						'methods'             => 'GET',
						'permission_callback' => '__return_true',
						'callback'            => array( $this, 'issue' ),
					)
				);
			}
		);
		add_action( 'admin_post_nopriv_aegivorn_registration_code', array( $this, 'mailPage' ) );
	}

	private function enqueue(): void {
		wp_enqueue_script(
			'aegivorn-altcha',
			plugins_url( 'assets/altcha/altcha.js', AEGIVORN_FILE ),
			array(),
			'3.9.0',
			array(
				'strategy'  => 'defer',
				'in_footer' => true,
			)
		);
		if ( str_starts_with( determine_locale(), 'fa' ) ) {
			wp_enqueue_script( 'aegivorn-altcha-fa', plugins_url( 'assets/altcha/fa.js', AEGIVORN_FILE ), array( 'aegivorn-altcha' ), '3.9.0', true );
		}
	}

	private function open( string $form ): bool {
		return match ( $form ) {
			'core' => ! is_multisite() && (bool) get_option( 'users_can_register' ),
			'commerce' => function_exists( 'wc_get_page_permalink' ) && get_option( 'woocommerce_enable_myaccount_registration' ) === 'yes',
			default => false,
		};
	}

	private function render( string $form ): void {
		if ( ! $this->open( $form ) ) {
			return;
		}
		$source   = rest_url( 'aegivorn/v1/registration-challenge/' . $form );
		$link     = add_query_arg(
			array(
				'action' => 'aegivorn_registration_code',
				'form'   => $form,
			),
			admin_url( 'admin-post.php' )
		);
		$config   = wp_json_encode(
			array(
				'humanInteractionSignature' => false,
				'hideLogo'                  => true,
				'hideFooter'                => true,
			)
		);
		$language = str_starts_with( determine_locale(), 'fa' ) ? 'fa' : 'en';
		echo '<altcha-widget name="aegivorn_altcha" workers="1" challenge="' . esc_url( $source ) . '" configuration="' . esc_attr( $config ) . '" language="' . esc_attr( $language ) . '"></altcha-widget>';
		echo '<p><a href="' . esc_url( $link ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Get an email code instead (opens in a new tab)', 'aegivorn-security' ) . '</a></p>';
		echo '<p><label>' . esc_html__( 'Registration email code (when requested)', 'aegivorn-security' ) . ' <input name="aegivorn_registration_otp" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label></p>';
	}

	public function issue( WP_REST_Request $request ): WP_REST_Response {
		$form = (string) $request['form'];
		if ( ! $this->open( $form ) ) {
			return new WP_REST_Response( array( 'code' => 'aegivorn_form_unavailable' ), 404, array( 'Cache-Control' => 'no-store' ) );
		}
		$ip      = Request::ip();
		$retry   = $ip !== '' ? $this->rates->consume( 'proof-issue-ip', $ip, 24, 300 ) : null;
		$retry   = $retry === 0 ? $this->rates->consume( 'proof-issue-site', 'all', 450, 300 ) : $retry;
		$retry ??= 300;
		if ( $retry !== 0 ) {
			return new WP_REST_Response(
				array( 'code' => 'aegivorn_challenge_throttled' ),
				429,
				array(
					'Retry-After'   => (string) max( 1, $retry ),
					'Cache-Control' => 'no-store',
				)
			);
		}
		$salt      = bin2hex( random_bytes( 16 ) ) . '?form=' . $form . '&expires=' . ( time() + self::DURATION ) . '&';
		$challenge = hash( 'sha256', $salt . random_int( 0, self::MAX_NUMBER ) );
		return new WP_REST_Response(
			array(
				'algorithm' => 'SHA-256',
				'challenge' => $challenge,
				'maxnumber' => self::MAX_NUMBER,
				'salt'      => $salt,
				'signature' => $this->sign( $challenge ),
			),
			200,
			array( 'Cache-Control' => 'no-store' )
		);
	}

	private function sign( string $challenge ): string {
		return hash_hmac( 'sha256', $challenge, Cipher::key( 'altcha-v1:' . get_current_blog_id() ) );
	}

	public function required( string $form ): bool {
		return $this->open( $form ) && $this->policy->enforceControls() && ( $form === 'commerce' || did_action( 'login_form_register' ) );
	}

	public function verify( string $form, string $email, array $input ): bool {
		$code = Request::input( $input, 'aegivorn_registration_otp', 6 );
		if ( $code !== '' ) {
			return $this->verifyEmail( $form, $email, $code );
		}
		$encoded = Request::input( $input, 'aegivorn_altcha', 2048 );
		$decoded = base64_decode( $encoded, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- ALTCHA encodes its proof as base64 JSON.
		$proof   = is_string( $decoded ) ? json_decode( $decoded, true, 6 ) : null;
		if ( ! is_array( $proof ) || ( $proof['algorithm'] ?? null ) !== 'SHA-256' ||
			! is_int( $proof['number'] ?? null ) || $proof['number'] < 0 || $proof['number'] > self::MAX_NUMBER ||
			! is_string( $proof['salt'] ?? null ) || ! preg_match( '/\A[a-f0-9]{32}\?form=(core|commerce)&expires=([0-9]{10})&\z/D', $proof['salt'], $match ) ||
			$match[1] !== $form || (int) $match[2] <= time() || (int) $match[2] > time() + self::DURATION ||
			! is_string( $proof['challenge'] ?? null ) || ! is_string( $proof['signature'] ?? null ) ) {
			return false;
		}
		$digest = hash( 'sha256', $proof['salt'] . $proof['number'] );
		return hash_equals( $digest, $proof['challenge'] ) && hash_equals( $this->sign( $digest ), $proof['signature'] ) &&
			$this->storage->changeState( 'registration-proof:' . $digest, null, 'used', (int) $match[2] );
	}

	private function emailKey( string $form, string $email ): string {
		$at      = strrpos( $email, '@' );
		$address = $at === false ? $email : substr( $email, 0, $at + 1 ) . strtolower( substr( $email, $at + 1 ) );
		return 'registration-mail:' . hash_hmac( 'sha256', $form . ':' . $address, Cipher::key( 'registration-address' ) );
	}

	private function sendEmail( string $form, string $email ): void {
		$ip = Request::ip();
		if ( ! is_email( $email ) || $ip === '' ||
			$this->rates->consume( 'registration-mail-address', strtolower( $email ), 3, 900 ) !== 0 ||
			$this->rates->consume( 'registration-mail-ip', $ip, 8, 900 ) !== 0 ||
			$this->rates->consume( 'registration-mail-site', 'all', 45, 900 ) !== 0 ) {
			return;
		}
		$key    = $this->emailKey( $form, $email );
		$old    = $this->storage->state( $key );
		$record = $old ? json_decode( $old['value'], true ) : null;
		if ( (int) ( $record['sent'] ?? 0 ) > time() - 60 ) {
			return;
		}
		$code  = str_pad( (string) random_int( 0, 999999 ), 6, '0', STR_PAD_LEFT );
		$value = wp_json_encode(
			array(
				'digest' => hash_hmac( 'sha256', $key . ':' . $code, Cipher::key( 'registration-otp' ) ),
				'sent'   => time(),
				'tries'  => 0,
			)
		);
		if ( $this->storage->changeState( $key, $old, $value, time() + 600 ) ) {
			SecurityMail::send(
				$email,
				__( 'WordPress registration verification', 'aegivorn-security' ),
				__( 'Enter this code on the registration form. It expires in 10 minutes.', 'aegivorn-security' ),
				code: $code
			);
		}
	}

	private function verifyEmail( string $form, string $email, string $code ): bool {
		if ( ! preg_match( '/\A[0-9]{6}\z/D', $code ) ) {
			return false;
		}
		$key = $this->emailKey( $form, $email );
		$row = $this->storage->state( $key );
		if ( ! $row || (int) $row['expires'] <= time() ) {
			return false;
		}
		$value = json_decode( $row['value'], true );
		if ( ! isset( $value['digest'], $value['tries'] ) || $value['tries'] >= 5 ) {
			return false;
		}
		$ok = hash_equals( $value['digest'], hash_hmac( 'sha256', $key . ':' . $code, Cipher::key( 'registration-otp' ) ) );
		++$value['tries'];
		if ( $ok ) {
			unset( $value['digest'] );
		}
		return $this->storage->changeState( $key, $row, wp_json_encode( $value ), (int) $row['expires'] ) && $ok;
	}

	public function mailPage(): void {
		$post = Request::input( $_SERVER, 'REQUEST_METHOD', 12 ) === 'POST';
		$form = $post ? Request::input( $_POST, 'form', 12 ) : Request::input( $_GET, 'form', 12 ); // phpcs:ignore WordPress.Security.NonceVerification -- Read the form identifier before checking the form-specific nonce and operation.
		if ( ! in_array( $form, self::FORMS, true ) || ! $this->open( $form ) ) {
			wp_die( esc_html__( 'Public registration is unavailable.', 'aegivorn-security' ), '', array( 'response' => 404 ) );
		}
		if ( $post ) {
			check_admin_referer( 'aegivorn_registration_code:' . $form );
			try {
				$this->sendEmail( $form, Request::input( $_POST, 'email', 254 ) );
			} catch ( \RuntimeException ) {
				wp_die( esc_html__( 'Registration verification is temporarily unavailable.', 'aegivorn-security' ), '', array( 'response' => 503 ) );
			}
		}
		nocache_headers();
		header( 'Content-Type: text/html; charset=' . get_option( 'blog_charset' ) );
		echo '<!doctype html><html lang="' . esc_attr( get_bloginfo( 'language' ) ) . '" dir="' . ( is_rtl() ? 'rtl' : 'ltr' ) . '"><head><meta name="viewport" content="width=device-width, initial-scale=1"><title>' . esc_html__( 'Registration email code', 'aegivorn-security' ) . '</title></head><body><main>';
		echo '<h1>' . esc_html__( 'Registration email code', 'aegivorn-security' ) . '</h1>';
		if ( $post ) {
			echo '<p>' . esc_html__( 'If a code could be sent, enter it on your registration form.', 'aegivorn-security' ) . '</p>';
		} else {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="aegivorn_registration_code"><input type="hidden" name="form" value="' . esc_attr( $form ) . '">';
			wp_nonce_field( 'aegivorn_registration_code:' . $form );
			echo '<p><label>' . esc_html__( 'Registration email address', 'aegivorn-security' ) . ' <input type="email" name="email" maxlength="254" required autocomplete="email"></label></p><button>' . esc_html__( 'Request email code', 'aegivorn-security' ) . '</button></form>';
		}
		echo '</main></body></html>';
		exit;
	}
}
