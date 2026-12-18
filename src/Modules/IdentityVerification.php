<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Network\SecurityMail;
use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Crypto\Cipher;
use Aegivorn\Security\Crypto\QrSvg;
use Aegivorn\Security\Crypto\Totp;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;
use WP_Error;
use WP_User;

final class IdentityVerification {
	public function __construct( private readonly Store $storage, private readonly RateLimiter $rates, private readonly EventLog $log ) {}

	public function register(): void {
		add_action( 'show_user_profile', array( $this, 'profile' ) );
		add_action( 'admin_post_aegivorn_identity', array( $this, 'submit' ) );
		add_action( 'admin_notices', array( $this, 'graceNotice' ) );
		add_action( 'rest_api_init', array( $this, 'registerRestRoutes' ) );
		add_filter( 'aegivorn_verify_user_2fa', array( $this, 'filterVerifyUser2fa' ), 10, 3 );
		if ( ! is_multisite() ) {
			add_action( 'login_form_aegivorn_2fa', array( $this, 'handleTwoStepLogin' ) );
			add_action( 'login_footer', array( $this, 'loginAttribution' ) );
			add_filter( 'authenticate', array( $this, 'checkLogin' ), 999 );
			add_filter( 'wp_is_application_passwords_available_for_user', array( $this, 'applicationPasswords' ), 20, 2 );
			if ( class_exists( 'WooCommerce' ) ) {
				add_action( 'init', array( $this, 'registerWooEndpoint' ) );
				add_filter( 'woocommerce_account_menu_items', array( $this, 'wooMenuItem' ) );
				add_action( 'woocommerce_account_aegivorn-security_endpoint', array( $this, 'wooEndpointContent' ) );
			}
		}
	}

	public function registerWooEndpoint(): void {
		add_rewrite_endpoint( 'aegivorn-security', ( defined( 'EP_ROOT' ) ? EP_ROOT : 64 ) | ( defined( 'EP_PAGES' ) ? EP_PAGES : 4096 ) );
	}

	public function wooMenuItem( array $items ): array {
		$items['aegivorn-security'] = __( 'Security (2FA)', 'aegivorn-security' );
		return $items;
	}

	public function wooEndpointContent(): void {
		$user = wp_get_current_user();
		if ( $user instanceof WP_User && $user->ID > 0 ) {
			$this->profile();
		}
	}

	public function graceNotice(): void {
		$user = wp_get_current_user();
		if ( ! $user instanceof WP_User || $user->ID <= 0 || ! $this->roleRequires2fa( $user ) || $this->factor( $user->ID ) !== null ) {
			return;
		}
		$graceDays = (int) ( Settings::get()['enforce_2fa_grace_days'] ?? 7 );
		$start     = (int) get_user_meta( $user->ID, '_aegivorn_2fa_grace_start', true );
		$remaining = $start > 0 ? max( 0, (int) ceil( ( $start + ( $graceDays * DAY_IN_SECONDS ) - time() ) / DAY_IN_SECONDS ) ) : $graceDays;
		echo '<div class="notice notice-warning"><p>' . esc_html( sprintf( /* translators: %s: days remaining to enroll 2FA. */ __( 'Two-factor authentication is required for your role. Please enroll in Profile within %s day(s).', 'aegivorn-security' ), (string) $remaining ) ) . '</p></div>';
	}

	public function field(): void {
		echo '<p><label for="aegivorn_factor">' . esc_html__( 'Authenticator or recovery code (if enrolled)', 'aegivorn-security' ) . '</label><br><input name="aegivorn_factor" id="aegivorn_factor" type="text" autocomplete="one-time-code" maxlength="24"></p>';
		if ( ! empty( Settings::get()['trusted_devices'] ) ) {
			echo '<p><label><input name="aegivorn_trust_device" type="checkbox" value="1"> ' . esc_html__( 'Trust this device for 30 days', 'aegivorn-security' ) . '</label></p>';
		}
	}

	public function applicationPasswords( bool $available, WP_User $user ): bool {
		try {
			return $available && $this->factor( $user->ID ) === null;
		} catch ( \RuntimeException ) {
			return false;
		}
	}

	public function checkLogin( mixed $user ): mixed {
		if ( ! $user instanceof WP_User ) {
			return $user;
		}
		try {
			$row = $this->factor( $user->ID );
			if ( $row === null ) {
				if ( $this->roleRequires2fa( $user ) ) {
					$graceDays = (int) ( Settings::get()['enforce_2fa_grace_days'] ?? 7 );
					$start     = (int) get_user_meta( $user->ID, '_aegivorn_2fa_grace_start', true );
					if ( $start <= 0 ) {
						$start = time();
						update_user_meta( $user->ID, '_aegivorn_2fa_grace_start', $start );
					}
					if ( $graceDays === 0 || time() >= $start + ( $graceDays * DAY_IN_SECONDS ) ) {
						return new WP_Error( 'aegivorn_2fa_required', __( 'Two-factor authentication is required for your account role. Contact an administrator to reset your grace period.', 'aegivorn-security' ) );
					}
				}
				return $user;
			}
			$trustEnabled = ! empty( Settings::get()['trusted_devices'] );
			if ( $trustEnabled && TrustedDevices::isTrusted( $user->ID ) ) {
				return $user;
			}
			$code = $this->extractSubmittedFactor();
			if ( $code !== '' && $this->rates->consume( 'factor', (string) $user->ID, 8, 300 ) === 0 && $this->consumeFactor( $user->ID, $row, $code ) ) {
				if ( $trustEnabled && Request::input( $_POST, 'aegivorn_trust_device', 4 ) === '1' ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only sets a signed device token after successful MFA.
					TrustedDevices::remember( $user->ID );
				}
				return $user;
			}
			if ( $code === '' && $this->shouldShowTwoStepChallenge() ) {
				$rawToken  = bin2hex( random_bytes( 24 ) );
				$tokenHash = hash( 'sha256', $rawToken );
				set_transient(
					'aegivorn_mfa_' . $tokenHash,
					array(
						'user_id'     => $user->ID,
						'remember'    => Request::input( $_POST, 'rememberme', 10 ) === 'forever', // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Preserves user remember-me choice across step 2.
						'redirect_to' => Request::input( $_POST, 'redirect_to', 500 ), // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Preserves redirect target across step 2.
					),
					300
				);
				$challengeUrl = add_query_arg(
					array(
						'action'         => 'aegivorn_2fa',
						'aegivorn_token' => $rawToken,
					),
					wp_login_url()
				);
				wp_safe_redirect( $challengeUrl );
				exit;
			}
			if ( $code === '' ) {
				return new WP_Error(
					'aegivorn_2fa_required',
					__( 'Two-factor authentication code is required.', 'aegivorn-security' ),
					array(
						'status'       => 403,
						'requires_2fa' => true,
					)
				);
			}
			return new WP_Error(
				'aegivorn_2fa_invalid',
				__( 'Sign-in requires a valid authenticator or recovery code.', 'aegivorn-security' ),
				array(
					'status'       => 403,
					'requires_2fa' => true,
				)
			);
		} catch ( \RuntimeException | \JsonException ) {
			return new WP_Error( 'aegivorn_factor_state', __( 'Security verification is unavailable.', 'aegivorn-security' ) );
		}
	}

	/**
	 * Extracts a 2FA code from POST form fields, HTTP headers (X-Aegivorn-2FA / X-2FA-Code),
	 * or JSON request bodies so any mobile/headless client works seamlessly.
	 */
	private function extractSubmittedFactor(): string {
		$code = Request::input( $_POST, 'aegivorn_factor', 24 ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Verified after primary authentication.
		if ( $code !== '' ) {
			return $code;
		}
		foreach ( array( 'totp_code', 'two_factor_code', 'mfa_code' ) as $key ) {
			$val = Request::input( $_POST, $key, 24 ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
			if ( $val !== '' ) {
				return $val;
			}
		}
		foreach ( array( 'HTTP_X_AEGIVORN_2FA', 'HTTP_X_2FA_CODE' ) as $hdr ) {
			if ( ! empty( $_SERVER[ $hdr ] ) && is_string( $_SERVER[ $hdr ] ) ) {
				$clean = trim( substr( sanitize_text_field( wp_unslash( $_SERVER[ $hdr ] ) ), 0, 24 ) );
				if ( $clean !== '' ) {
					return $clean;
				}
			}
		}
		$ctype = isset( $_SERVER['CONTENT_TYPE'] ) && is_string( $_SERVER['CONTENT_TYPE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['CONTENT_TYPE'] ) ) ) : '';
		if ( str_contains( $ctype, 'application/json' ) ) {
			$raw = file_get_contents( 'php://input' );
			if ( is_string( $raw ) && $raw !== '' && strlen( $raw ) <= 65536 ) {
				$json = json_decode( $raw, true );
				if ( is_array( $json ) ) {
					foreach ( array( 'aegivorn_factor', 'totp_code', 'two_factor_code', 'mfa_code' ) as $jkey ) {
						if ( isset( $json[ $jkey ] ) && is_scalar( $json[ $jkey ] ) ) {
							$clean = trim( substr( sanitize_text_field( (string) $json[ $jkey ] ), 0, 24 ) );
							if ( $clean !== '' ) {
								return $clean;
							}
						}
					}
				}
			}
		}
		return '';
	}

	public function registerRestRoutes(): void {
		register_rest_route(
			'aegivorn/v1',
			'/auth/login',
			array(
				'methods'             => 'POST',
				'permission_callback' => '__return_true',
				'callback'            => array( $this, 'restAuthLogin' ),
			)
		);
		register_rest_route(
			'aegivorn/v1',
			'/2fa/status',
			array(
				'methods'             => 'GET',
				'permission_callback' => static fn (): bool => is_user_logged_in(),
				'callback'            => function (): \WP_REST_Response {
					$uid = get_current_user_id();
					return rest_ensure_response(
						array(
							'enrolled' => self::isEnrolled( $this->storage, $uid ),
							'user_id'  => $uid,
						)
					);
				},
			)
		);
		register_rest_route(
			'aegivorn/v1',
			'/2fa/verify',
			array(
				'methods'             => 'POST',
				'permission_callback' => static fn (): bool => is_user_logged_in(),
				'callback'            => function ( \WP_REST_Request $request ) {
					$uid  = get_current_user_id();
					$code = sanitize_text_field( (string) ( $request->get_param( 'code' ) ?? $request->get_param( 'totp_code' ) ?? '' ) );
					if ( $code === '' ) {
						return new WP_Error( 'aegivorn_2fa_required', __( 'Two-factor authentication code is required.', 'aegivorn-security' ), array( 'status' => 400 ) );
					}
					$user = get_userdata( $uid );
					if ( ! $user instanceof WP_User || ! $this->verifySensitiveAction( $user, $code ) ) {
						return new WP_Error( 'aegivorn_2fa_invalid', __( 'Invalid or expired two-factor authentication code.', 'aegivorn-security' ), array( 'status' => 403 ) );
					}
					return rest_ensure_response(
						array(
							'verified' => true,
							'user_id'  => $uid,
						)
					);
				},
			)
		);
	}

	public function restAuthLogin( \WP_REST_Request $request ) {
		$ip = Request::ip() ?: 'unknown';
		if ( $this->rates->consume( 'rest_login', $ip, 15, 300 ) > 0 ) {
			return new WP_Error( 'aegivorn_rate_limited', __( 'Too many login attempts. Please wait and try again.', 'aegivorn-security' ), array( 'status' => 429 ) );
		}
		$username = sanitize_text_field( (string) $request->get_param( 'username' ) );
		$password = (string) $request->get_param( 'password' );
		if ( $username === '' || $password === '' ) {
			return new WP_Error( 'aegivorn_missing_credentials', __( 'Username and password are required.', 'aegivorn-security' ), array( 'status' => 400 ) );
		}
		$auth = wp_authenticate( $username, $password );
		if ( is_wp_error( $auth ) ) {
			$data   = (array) $auth->get_error_data();
			$status = (int) ( $data['status'] ?? 401 );
			return new WP_Error( $auth->get_error_code(), wp_strip_all_tags( $auth->get_error_message() ), array_merge( $data, array( 'status' => $status ) ) );
		}
		return rest_ensure_response(
			array(
				'authenticated' => true,
				'user'          => array(
					'id'           => $auth->ID,
					'username'     => $auth->user_login,
					'email'        => $auth->user_email,
					'display_name' => $auth->display_name,
					'roles'        => $auth->roles,
				),
				'2fa_enrolled'  => self::isEnrolled( $this->storage, $auth->ID ),
			)
		);
	}

	public function filterVerifyUser2fa( mixed $result, mixed $user, string $code = '' ): mixed {
		if ( ! $user instanceof WP_User ) {
			return $result;
		}
		$row = $this->factor( $user->ID );
		if ( $row === null ) {
			return true;
		}
		if ( $code === '' ) {
			$code = $this->extractSubmittedFactor();
		}
		if ( $code === '' ) {
			return new WP_Error(
				'aegivorn_2fa_required',
				__( 'Two-factor authentication code is required.', 'aegivorn-security' ),
				array(
					'status'       => 403,
					'requires_2fa' => true,
				)
			);
		}
		if ( $this->rates->consume( 'factor', (string) $user->ID, 8, 300 ) === 0 && $this->consumeFactor( $user->ID, $row, $code ) ) {
			return true;
		}
		return new WP_Error(
			'aegivorn_2fa_invalid',
			__( 'Invalid or expired two-factor authentication code.', 'aegivorn-security' ),
			array(
				'status'       => 403,
				'requires_2fa' => true,
			)
		);
	}

	private function shouldShowTwoStepChallenge(): bool {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return false;
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return false;
		}
		if ( wp_doing_ajax() || PHP_SAPI === 'cli' || defined( 'WP_CLI' ) ) {
			return false;
		}
		return ! headers_sent();
	}

	public function loginAttribution(): void {
		echo '<p style="text-align:center;margin:14px 0 0;font-size:12px;color:#64748b;">' . esc_html__( 'Protected by Aegivorn Security ·', 'aegivorn-security' ) . ' <a href="https://milmit.net" target="_blank" rel="noopener noreferrer" style="color:#6d28d9;text-decoration:none;font-weight:600;">milmit.net</a></p>';
	}

	public function handleTwoStepLogin(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Token-bound single-use challenge verified against server transient below.
		$token     = preg_replace( '/[^a-f0-9]/', '', strtolower( Request::input( $_REQUEST, 'aegivorn_token', 64 ) ) );
		$tokenHash = $token !== '' ? hash( 'sha256', $token ) : '';
		$pending   = $tokenHash !== '' ? get_transient( 'aegivorn_mfa_' . $tokenHash ) : false;
		$user      = is_array( $pending ) ? get_user_by( 'id', (int) ( $pending['user_id'] ?? 0 ) ) : false;
		$error     = '';

		if ( Request::input( $_SERVER, 'REQUEST_METHOD', 12 ) === 'POST' ) {
			if ( ! $user instanceof WP_User || ! is_array( $pending ) ) {
				$error = __( 'Your verification session has expired. Please sign in again.', 'aegivorn-security' );
			} elseif ( ! wp_verify_nonce( Request::input( $_POST, '_wpnonce', 64 ), 'aegivorn_2fa_' . $token ) ) {
				$error = __( 'Security check failed. Please try again.', 'aegivorn-security' );
			} else {
				try {
					$row          = $this->factor( $user->ID );
					$code         = Request::input( $_POST, 'aegivorn_factor', 24 );
					$trustEnabled = ! empty( Settings::get()['trusted_devices'] );
					if ( $row === null ) {
						$error = __( 'Two-factor verification is not configured for this account.', 'aegivorn-security' );
					} elseif ( $this->rates->consume( 'factor', (string) $user->ID, 8, 300 ) !== 0 ) {
						$error = __( 'Too many verification attempts. Please wait a few minutes and sign in again.', 'aegivorn-security' );
					} elseif ( $code !== '' && $this->consumeFactor( $user->ID, $row, $code ) ) {
						delete_transient( 'aegivorn_mfa_' . $tokenHash );
						if ( $trustEnabled && Request::input( $_POST, 'aegivorn_trust_device', 4 ) === '1' ) {
							TrustedDevices::remember( $user->ID );
						}
						wp_set_auth_cookie( $user->ID, ! empty( $pending['remember'] ) );
						/** This action is documented in wp-includes/user.php */
						do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Standard WordPress login hook after MFA completion.
						$redirectTo = is_string( $pending['redirect_to'] ?? null ) && $pending['redirect_to'] !== '' ? $pending['redirect_to'] : admin_url();
						wp_safe_redirect( $redirectTo );
						exit;
					} else {
						$error = __( 'Invalid authenticator or recovery code. Please try again.', 'aegivorn-security' );
					}
				} catch ( \RuntimeException | \JsonException ) {
					$error = __( 'Security verification is unavailable.', 'aegivorn-security' );
				}
			}
		}

		$this->renderTwoStepPage( $token, $user instanceof WP_User ? $user : null, $error );
		exit;
	}

	private function renderTwoStepPage( string $token, ?WP_User $user, string $error ): void {
		$rtl          = is_rtl();
		$dir          = $rtl ? 'rtl' : 'ltr';
		$trustEnabled = ! empty( Settings::get()['trusted_devices'] );
		$loginUrl     = wp_login_url();
		$actionUrl    = add_query_arg( 'action', 'aegivorn_2fa', $loginUrl );
		status_header( 200 );
		nocache_headers();
		?><!doctype html>
<html lang="<?php echo esc_attr( str_replace( '_', '-', get_locale() ) ); ?>" dir="<?php echo esc_attr( $dir ); ?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?php echo esc_html__( 'Two-Factor Verification — Aegivorn Security', 'aegivorn-security' ); ?></title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Vazirmatn,Tahoma,sans-serif;background:linear-gradient(135deg,#1e1b4b 0%,#4c1d95 55%,#6d28d9 100%);color:#0f172a}
.ag-2fa-wrap{width:100%;max-width:430px}
.ag-2fa-card{background:#ffffff;border-radius:16px;padding:28px;box-shadow:0 24px 60px rgba(15,23,42,.35);border:1px solid rgba(109,40,217,.14)}
.ag-2fa-head{display:flex;align-items:center;gap:12px;margin-bottom:18px}
.ag-2fa-logo{display:block;flex:0 0 auto}
.ag-2fa-head h1{margin:0;font-size:19px;line-height:1.3;color:#1e1b4b}
.ag-2fa-head p{margin:2px 0 0;font-size:13px;color:#64748b}
.ag-2fa-user{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:10px 12px;border-radius:10px;background:#f5f3ff;border:1px solid #ddd6fe;margin-bottom:18px;font-size:13px;color:#4c1d95}
.ag-2fa-tabs{display:grid;grid-template-columns:1fr 1fr;gap:6px;padding:4px;border-radius:10px;background:#f1f5f9;margin-bottom:16px}
.ag-2fa-tab{border:0;background:transparent;padding:8px 10px;border-radius:8px;font-size:13px;font-weight:600;color:#475569;cursor:pointer;transition:all .15s}
.ag-2fa-tab[aria-selected="true"]{background:#ffffff;color:#5b21b6;box-shadow:0 1px 3px rgba(15,23,42,.1)}
.ag-2fa-error{padding:10px 12px;border-radius:10px;background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;font-size:13px;margin-bottom:16px}
.ag-2fa-label{display:block;font-size:13px;font-weight:600;color:#334155;margin-bottom:6px}
.ag-2fa-input{width:100%;padding:12px 14px;border-radius:10px;border:1.5px solid #cbd5e1;font-size:18px;letter-spacing:.18em;text-align:center;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#0f172a;outline:none;transition:border-color .15s,box-shadow .15s}
.ag-2fa-input:focus{border-color:#6d28d9;box-shadow:0 0 0 3px rgba(109,40,217,.16)}
.ag-2fa-hint{margin:8px 0 16px;font-size:12px;color:#64748b;line-height:1.5}
.ag-2fa-trust{display:flex;align-items:center;gap:8px;margin-bottom:18px;font-size:13px;color:#334155;cursor:pointer}
.ag-2fa-btn{width:100%;padding:12px 16px;border:0;border-radius:10px;background:linear-gradient(135deg,#5b21b6,#7c3aed);color:#fff;font-size:15px;font-weight:600;cursor:pointer;transition:transform .1s,opacity .15s}
.ag-2fa-btn:hover{opacity:.95}
.ag-2fa-btn:active{transform:translateY(1px)}
.ag-2fa-back{display:block;text-align:center;margin-top:14px;font-size:13px;color:#5b21b6;text-decoration:none;font-weight:500}
.ag-2fa-back:hover{text-decoration:underline}
.ag-2fa-foot{margin-top:16px;text-align:center;font-size:12px;color:rgba(255,255,255,.85)}
.ag-2fa-foot a{color:#fff;font-weight:600;text-decoration:none;border-bottom:1px dotted rgba(255,255,255,.6)}
</style>
</head>
<body>
<main class="ag-2fa-wrap">
	<section class="ag-2fa-card" aria-labelledby="ag-2fa-title">
		<div class="ag-2fa-head">
			<img class="ag-2fa-logo" src="<?php echo esc_url( plugins_url( 'assets/icon-256x256.png', AEGIVORN_FILE ) ); ?>" width="44" height="44" alt="" style="border-radius:12px;object-fit:cover">
			<div>
				<h1 id="ag-2fa-title"><?php esc_html_e( 'Two-factor verification', 'aegivorn-security' ); ?></h1>
				<p><?php esc_html_e( 'Aegivorn Security · Step 2 of 2', 'aegivorn-security' ); ?></p>
			</div>
		</div>
		<?php if ( $user instanceof WP_User ) : ?>
			<div class="ag-2fa-user">
				<span><?php esc_html_e( 'Password verified for:', 'aegivorn-security' ); ?></span>
				<strong dir="ltr"><?php echo esc_html( $user->user_login ); ?></strong>
			</div>
		<?php endif; ?>
		<?php if ( $error !== '' ) : ?>
			<div class="ag-2fa-error" role="alert"><?php echo esc_html( $error ); ?></div>
		<?php endif; ?>
		<?php if ( $user instanceof WP_User && $token !== '' ) : ?>
			<div class="ag-2fa-tabs" role="tablist" aria-label="<?php esc_attr_e( 'Verification method', 'aegivorn-security' ); ?>">
				<button type="button" class="ag-2fa-tab" role="tab" aria-selected="true" data-mode="totp"><?php esc_html_e( 'Authenticator code', 'aegivorn-security' ); ?></button>
				<button type="button" class="ag-2fa-tab" role="tab" aria-selected="false" data-mode="recovery"><?php esc_html_e( 'Recovery code', 'aegivorn-security' ); ?></button>
			</div>
			<form method="post" action="<?php echo esc_url( $actionUrl ); ?>" autocomplete="off">
				<?php wp_nonce_field( 'aegivorn_2fa_' . $token ); ?>
				<input type="hidden" name="aegivorn_token" value="<?php echo esc_attr( $token ); ?>">
				<label class="ag-2fa-label" for="aegivorn_factor" id="ag-factor-label"><?php esc_html_e( '6-digit authenticator code', 'aegivorn-security' ); ?></label>
				<input class="ag-2fa-input" id="aegivorn_factor" name="aegivorn_factor" type="text" dir="ltr" inputmode="numeric" autocomplete="one-time-code" maxlength="24" placeholder="000000" autofocus required>
				<p class="ag-2fa-hint" id="ag-factor-hint"><?php esc_html_e( 'Open your authenticator app and enter the current 6-digit code.', 'aegivorn-security' ); ?></p>
				<?php if ( $trustEnabled ) : ?>
					<label class="ag-2fa-trust"><input type="checkbox" name="aegivorn_trust_device" value="1"> <span><?php esc_html_e( 'Trust this device for 30 days', 'aegivorn-security' ); ?></span></label>
				<?php endif; ?>
				<button class="ag-2fa-btn" type="submit"><?php esc_html_e( 'Verify & sign in', 'aegivorn-security' ); ?></button>
			</form>
		<?php else : ?>
			<p class="ag-2fa-hint"><?php esc_html_e( 'This verification link is invalid or expired. Please return to the sign-in form and enter your username and password.', 'aegivorn-security' ); ?></p>
		<?php endif; ?>
		<a class="ag-2fa-back" href="<?php echo esc_url( $loginUrl ); ?>"><?php esc_html_e( 'Back to sign in', 'aegivorn-security' ); ?></a>
	</section>
	<footer class="ag-2fa-foot">
		<?php esc_html_e( 'Protected by Aegivorn Security ·', 'aegivorn-security' ); ?> <a href="https://milmit.net" target="_blank" rel="noopener noreferrer">milmit.net</a>
	</footer>
</main>
<script>
(function(){
	var tabs = document.querySelectorAll('.ag-2fa-tab');
	var input = document.getElementById('aegivorn_factor');
	var label = document.getElementById('ag-factor-label');
	var hint = document.getElementById('ag-factor-hint');
	if (!tabs.length || !input) return;
	tabs.forEach(function(btn){
		btn.addEventListener('click', function(){
			var isRec = btn.getAttribute('data-mode') === 'recovery';
			tabs.forEach(function(t){ t.setAttribute('aria-selected', t === btn ? 'true' : 'false'); });
			input.setAttribute('inputmode', isRec ? 'text' : 'numeric');
			input.setAttribute('placeholder', isRec ? 'XXXX-XXXX-XXXX' : '000000');
			label.textContent = isRec ? <?php echo wp_json_encode( __( 'Single-use recovery code', 'aegivorn-security' ) ); ?> : <?php echo wp_json_encode( __( '6-digit authenticator code', 'aegivorn-security' ) ); ?>;
			hint.textContent = isRec ? <?php echo wp_json_encode( __( 'Enter one of your saved single-use recovery codes.', 'aegivorn-security' ) ); ?> : <?php echo wp_json_encode( __( 'Open your authenticator app and enter the current 6-digit code.', 'aegivorn-security' ) ); ?>;
			input.focus();
		});
	});
})();
</script>
</body>
</html>
		<?php
	}

	public function verifySensitiveAction( WP_User $user, string $code ): bool {
		$row = $this->factor( $user->ID );
		return $row === null || ( $code !== '' && $this->rates->consume( 'factor', (string) $user->ID, 8, 300 ) === 0 && $this->consumeFactor( $user->ID, $row, $code ) );
	}

	private function roleRequires2fa( WP_User $user ): bool {
		$raw = (string) ( Settings::get()['enforce_2fa_roles'] ?? '' );
		if ( trim( $raw ) === '' ) {
			return false;
		}
		$required = preg_split( '/[\r\n,\s]+/', strtolower( $raw ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
		foreach ( $user->roles as $role ) {
			if ( in_array( strtolower( $role ), $required, true ) ) {
				return true;
			}
		}
		return false;
	}

	private function factor( int $id ): ?array {
		$row = $this->storage->state( 'factor:' . $id );
		return $row && $row['value'] !== '' ? $row : null;
	}

	public static function isEnrolled( Store $storage, int $userId ): bool {
		$row = $storage->state( 'factor:' . $userId );
		return $row !== null && $row['value'] !== '';
	}

	/** Compute accurate 2FA & Passkey coverage across all admins and policy-eligible users. */
	public static function coverageStats( Store $storage, array $settings ): array {
		$db         = $storage->db;
		$stateTable = $storage->table( 'state' );
		$pkTable    = $storage->table( 'passkeys' );
		$factorKeys = $db->get_col( $db->prepare( "SELECT state_key FROM %i WHERE state_key LIKE 'factor:%%' AND state_value <> ''", $stateTable ) ) ?: array();
		$enrolled   = array();
		foreach ( $factorKeys as $k ) {
			if ( is_string( $k ) && preg_match( '/\Afactor:(\d+)\z/', $k, $m ) ) {
				$enrolled[ (int) $m[1] ] = true;
			}
		}
		$pkUsers    = $db->get_col( $db->prepare( 'SELECT DISTINCT user_id FROM %i', $pkTable ) ) ?: array();
		$passkeyIds = array();
		foreach ( $pkUsers as $uid ) {
			$passkeyIds[ (int) $uid ] = true;
		}
		$rolesRaw  = is_string( $settings['enforce_2fa_roles'] ?? null ) ? $settings['enforce_2fa_roles'] : '';
		$roles     = array_values( array_filter( array_map( 'trim', explode( ',', strtolower( $rolesRaw ) ) ) ) );
		$admins    = get_users(
			array(
				'role'   => 'administrator',
				'fields' => array( 'ID' ),
			)
		);
		$eligible  = $roles ? get_users(
			array(
				'role__in' => $roles,
				'fields'   => array( 'ID' ),
			)
		) : array();
		$extractId = static fn ( mixed $u ): int => is_object( $u ) ? (int) ( $u->ID ?? 0 ) : ( is_array( $u ) ? (int) ( $u['ID'] ?? 0 ) : (int) $u );
		$graceMap  = array();
		foreach ( $eligible as $eu ) {
			$eid = $extractId( $eu );
			if ( $eid > 0 ) {
				$graceMap[ $eid ] = (int) get_user_meta( $eid, '_aegivorn_2fa_grace_start', true );
			}
		}
		return self::summarizeCoverage(
			array_values( array_filter( array_map( $extractId, $admins ) ) ),
			array_values( array_filter( array_map( $extractId, $eligible ) ) ),
			$enrolled,
			$passkeyIds,
			$graceMap,
			$settings,
			time()
		);
	}

	/** Pure coverage calculator for admins, policy-eligible users, grace status, and passkeys. */
	public static function summarizeCoverage( array $adminIds, array $eligibleIds, array $enrolledMap, array $passkeyMap, array $graceStarts, array $settings, int $now ): array {
		$adminsWithTotp = 0;
		foreach ( $adminIds as $aid ) {
			if ( ! empty( $enrolledMap[ (int) $aid ] ) ) {
				++$adminsWithTotp;
			}
		}
		$graceDays        = max( 0, min( 30, (int) ( $settings['enforce_2fa_grace_days'] ?? 7 ) ) );
		$eligibleWithTotp = 0;
		$inGrace          = 0;
		$graceExpired     = 0;
		foreach ( $eligibleIds as $eid ) {
			$eid = (int) $eid;
			if ( ! empty( $enrolledMap[ $eid ] ) ) {
				++$eligibleWithTotp;
				continue;
			}
			$start      = (int) ( $graceStarts[ $eid ] ?? 0 );
			$daySeconds = defined( 'DAY_IN_SECONDS' ) ? DAY_IN_SECONDS : 86400;
			if ( $graceDays === 0 || ( $start > 0 && $now >= $start + ( $graceDays * $daySeconds ) ) ) {
				++$graceExpired;
			} else {
				++$inGrace;
			}
		}
		return array(
			'admins_total'          => count( $adminIds ),
			'admins_with_totp'      => $adminsWithTotp,
			'eligible_total'        => count( $eligibleIds ),
			'eligible_with_totp'    => $eligibleWithTotp,
			'in_grace'              => $inGrace,
			'grace_expired'         => $graceExpired,
			'grace_days'            => $graceDays,
			'total_totp_enrolled'   => count( $enrolledMap ),
			'passkeys_enabled'      => ! empty( $settings['passkeys'] ),
			'passkeys_enrolled_cnt' => count( $passkeyMap ),
		);
	}

	private function consumeFactor( int $id, array $row, string $code ): bool {
		$value = json_decode( $row['value'], true, 6, JSON_THROW_ON_ERROR );
		if ( ! is_array( $value ) || ! is_string( $value['secret'] ?? null ) || ! is_int( $value['last'] ?? null ) || ! is_array( $value['recovery'] ?? null ) ) {
			throw new \RuntimeException( 'Authenticator data is invalid' );
		}
		$secret = Cipher::decrypt( $value['secret'], 'totp:' . $id );
		$step   = Totp::match( $secret, $code, time(), (int) $value['last'] );
		if ( $step !== null ) {
			$value['last'] = $step;
		} else {
			$digest = hash_hmac( 'sha256', strtolower( $code ), Cipher::key( 'recovery' ) );
			$match  = false;
			foreach ( $value['recovery'] as $index => $candidate ) {
				if ( is_string( $candidate ) && hash_equals( $candidate, $digest ) ) {
					unset( $value['recovery'][ $index ] );
					$match = true;
				}
			}
			if ( ! $match ) {
				return false;
			}
		}
		return $this->storage->changeState( 'factor:' . $id, $row, wp_json_encode( $value ) );
	}

	public function profile(): void {
		$user     = wp_get_current_user();
		$enrolled = $user instanceof WP_User && $user->ID > 0 && $this->factor( $user->ID ) !== null;
		$href     = wp_nonce_url( admin_url( 'admin-post.php?action=aegivorn_identity' ), 'aegivorn_identity_view' );
		?>
		<style>
			.ag-profile-card{max-width:760px;background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:20px 24px;margin:18px 0;box-shadow:0 6px 20px rgba(15,23,42,.05);box-sizing:border-box}
			.ag-profile-head{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px}
			.ag-profile-title{display:flex;align-items:center;gap:10px;margin:0;font-size:16px;font-weight:800;color:#0f172a}
			.ag-profile-badge{display:inline-flex;align-items:center;gap:5px;padding:4px 12px;border-radius:999px;font-size:12px;font-weight:700}
			.ag-profile-badge.is-on{background:#dcfce7;color:#15803d}
			.ag-profile-badge.is-off{background:#fef3c7;color:#b45309}
			.ag-profile-desc{margin:0 0 16px;color:#475569;font-size:13px;line-height:1.8}
			.ag-profile-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-bottom:14px}
			.ag-profile-field label{display:block;font-size:12.5px;font-weight:700;color:#334155;margin-bottom:6px}
			.ag-profile-field input{width:100%;padding:8px 12px;border:1px solid #cbd5e1;border-radius:10px;background:#f8fafc;box-sizing:border-box}
			.ag-profile-list{margin:14px 0 0;padding:0;list-style:none}
			.ag-profile-list li{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:10px 12px;border:1px solid #e2e8f0;border-radius:10px;margin-bottom:8px;background:#f8fafc;font-size:12.5px}
		</style>
		<div class="ag-profile-card">
			<div class="ag-profile-head">
				<h2 class="ag-profile-title">🛡️ <?php echo esc_html__( 'Aegivorn account security', 'aegivorn-security' ); ?></h2>
				<span class="ag-profile-badge <?php echo $enrolled ? 'is-on' : 'is-off'; ?>">
					<?php echo $enrolled ? esc_html__( '2FA is active', 'aegivorn-security' ) : esc_html__( '2FA inactive', 'aegivorn-security' ); ?>
				</span>
			</div>
			<p class="ag-profile-desc">
				<?php echo esc_html__( 'Enabling two-factor authentication (TOTP or recovery codes) protects your account and mobile app login against password theft.', 'aegivorn-security' ); ?>
			</p>
			<a class="button button-primary" href="<?php echo esc_url( $href ); ?>">
				<?php echo esc_html__( 'Manage verification and authenticator', 'aegivorn-security' ); ?>
			</a>
		</div>
		<?php
	}

	public function submit(): void {
		$user = wp_get_current_user();
		if ( ! $user->exists() ) {
			wp_die( esc_html__( 'Access denied.', 'aegivorn-security' ), '', array( 'response' => 403 ) );
		}
		nocache_headers();
		header( 'Referrer-Policy: no-referrer' );
		$message  = '';
		$recovery = array();
		try {
			if ( Request::input( $_SERVER, 'REQUEST_METHOD', 12 ) === 'POST' ) {
				check_admin_referer( 'aegivorn_identity' );
				$operation = Request::input( $_POST, 'operation', 24 );
				$code      = Request::input( $_POST, 'code', 24 );
				if ( $operation === 'send_email' || $operation === 'verify_email' ) {
					$ok      = $operation === 'send_email' ? $this->sendOtp( $user ) : $this->verifyOtp( $user, $code );
					$message = $ok ? __( 'Request completed.', 'aegivorn-security' ) : __( 'Verification could not be completed. Check the code or try again later.', 'aegivorn-security' );
				} elseif ( $operation === 'revoke_trusted_devices' ) {
					TrustedDevices::revokeAll( $user->ID );
					$this->log->write( 'authentication', 'trusted_devices_revoked', 'info', 'revoke', $user->ID );
					$message = __( 'All trusted devices for this account have been revoked.', 'aegivorn-security' );
				} elseif ( ! is_multisite() && is_ssl() && function_exists( 'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt' ) &&
					$this->rates->consume( 'factor-profile', (string) $user->ID, 10, 300 ) === 0 &&
					wp_check_password( Request::input( $_POST, 'password', 4096 ), $user->user_pass, $user->ID ) ) {
					$result = $this->storage->synchronized( 'factor-profile:' . $user->ID, fn () => $this->updateFactor( $user, $operation, $code ) );
					if ( ! is_array( $result ) ) {
						throw new \RuntimeException( 'Authenticator operation in progress' );
					}
					$recovery = $result;
					$message  = __( 'Account security setting updated.', 'aegivorn-security' );
				} else {
					$message = __( 'Request denied. Check your password, connection and retry limit.', 'aegivorn-security' );
				}
			} else {
				check_admin_referer( 'aegivorn_identity_view' );
			}
			$this->render( $user, $message, $recovery );
		} catch ( \RuntimeException | \JsonException ) {
			wp_die( esc_html__( 'Account security state is unavailable or the submitted code was rejected.', 'aegivorn-security' ), '', array( 'response' => 503 ) );
		}
	}

	private function emailKey( WP_User $user ): string {
		return hash_hmac( 'sha256', $user->ID . ':' . $user->user_email, Cipher::key( 'email' ) );
	}

	private function sendOtp( WP_User $user ): bool {
		$id  = $user->ID;
		$key = 'otp:' . $id;
		$row = $this->storage->state( $key );
		$old = $row ? json_decode( $row['value'], true ) : array();
		if ( (int) ( $old['sent'] ?? 0 ) + 60 > time() || $this->rates->consume( 'otp-email', strtolower( $user->user_email ), 3, 900 ) !== 0 ||
			$this->rates->consume( 'otp-ip', Request::ip(), 10, 900 ) !== 0 || $this->rates->consume( 'otp-site', 'site', 30, 900 ) !== 0 ) {
			return false;
		}
		$code  = str_pad( (string) random_int( 0, 999999 ), 6, '0', STR_PAD_LEFT );
		$value = array(
			'sent'   => time(),
			'tries'  => 0,
			'digest' => hash_hmac( 'sha256', $this->emailKey( $user ) . $code, Cipher::key( 'otp' ) ),
		);
		if ( ! $this->storage->changeState( $key, $row, wp_json_encode( $value ), time() + 600 ) ) {
			return false;
		}
		return SecurityMail::send(
			$user->user_email,
			__( 'Aegivorn email verification', 'aegivorn-security' ),
			__( 'Enter this code to verify your email address. It expires in 10 minutes.', 'aegivorn-security' ),
			code: $code
		);
	}

	private function verifyOtp( WP_User $user, string $code ): bool {
		$key = 'otp:' . $user->ID;
		$row = $this->storage->state( $key );
		if ( ! $row || (int) $row['expires'] <= time() || ! preg_match( '/\A[0-9]{6}\z/D', $code ) ) {
			return false;
		}
		$value = json_decode( $row['value'], true );
		if ( ! isset( $value['digest'], $value['tries'] ) || $value['tries'] >= 5 ) {
			return false;
		}
		$match = hash_equals( $value['digest'], hash_hmac( 'sha256', $this->emailKey( $user ) . $code, Cipher::key( 'otp' ) ) );
		++$value['tries'];
		if ( $match ) {
			unset( $value['digest'] );
		}
		if ( ! $this->storage->changeState( $key, $row, wp_json_encode( $value ), (int) $row['expires'] ) || ! $match ) {
			return false;
		}
		return (bool) update_user_meta( $user->ID, '_aegivorn_email_verified', $this->emailKey( $user ) ) ||
			hash_equals( $this->emailKey( $user ), (string) get_user_meta( $user->ID, '_aegivorn_email_verified', true ) );
	}

	private function updateFactor( WP_User $user, string $operation, string $code ): array {
		$id      = $user->ID;
		$key     = 'factor:' . $id;
		$row     = $this->storage->state( $key );
		$pending = $this->storage->state( 'enrollment:' . $id );
		if ( $operation === 'begin' && empty( $row['value'] ) ) {
			if ( $this->storage->changeState( 'enrollment:' . $id, $pending, Cipher::encrypt( random_bytes( 20 ), 'enrollment:' . $id ), time() + 600 ) ) {
				return array();
			}
		}
		if ( $operation === 'enroll' && empty( $row['value'] ) && $pending && (int) $pending['expires'] > time() ) {
			$secret = Cipher::decrypt( $pending['value'], 'enrollment:' . $id );
			$step   = Totp::match( $secret, $code, time(), -1 );
			if ( $step !== null ) {
				$recovery = array();
				for ( $i = 0; $i < 10; ++$i ) {
					$recovery[] = bin2hex( random_bytes( 10 ) );
				}
				$value = array(
					'secret'   => Cipher::encrypt( $secret, 'totp:' . $id ),
					'last'     => $step,
					'recovery' => array_map( fn ( string $token ): string => hash_hmac( 'sha256', $token, Cipher::key( 'recovery' ) ), $recovery ),
				);
				if ( $this->storage->changeState( $key, $row, wp_json_encode( $value ) ) ) {
					$this->storage->changeState( 'enrollment:' . $id, $pending, '', time() + 1 );
					\WP_Session_Tokens::get_instance( $id )->destroy_others( wp_get_session_token() );
					$this->log->write( 'authentication', 'totp_enrolled', 'info', 'change', $id );
					return $recovery;
				}
			}
		}
		if ( $operation === 'disable' && ! empty( $row['value'] ) && $this->consumeFactor( $id, $row, $code ) ) {
			$fresh = $this->factor( $id );
			if ( $fresh && $this->storage->changeState( $key, $fresh, '' ) ) {
				$this->log->write( 'authentication', 'totp_removed', 'high', 'change', $id );
				return array();
			}
		}
		throw new \RuntimeException( 'Authenticator operation rejected' );
	}

	private function render( WP_User $user, string $message, array $recovery ): void {
		$id        = $user->ID;
		$verified  = hash_equals( $this->emailKey( $user ), (string) get_user_meta( $id, '_aegivorn_email_verified', true ) );
		$supported = ! is_multisite() && is_ssl() && function_exists( 'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt' );
		$factor    = $supported ? $this->factor( $id ) : null;
		$pending   = $supported && ! $factor ? $this->storage->state( 'enrollment:' . $id ) : null;
		$nonce     = wp_create_nonce( 'aegivorn_identity' );
		wp_enqueue_style( 'aegivorn-account', plugins_url( 'assets/css/account.css', AEGIVORN_FILE ), array(), AEGIVORN_VERSION );
		?>
		<!doctype html>
		<html <?php language_attributes(); ?>>
		<head>
			<meta charset="<?php echo esc_attr( get_bloginfo( 'charset' ) ); ?>">
			<meta name="viewport" content="width=device-width, initial-scale=1">
			<title><?php esc_html_e( 'Aegivorn account security', 'aegivorn-security' ); ?></title>
			<?php wp_print_styles( array( 'aegivorn-account' ) ); ?>
		</head>
		<body class="ag-account-page">
		<main>
		<header>
			<a href="<?php echo esc_url( admin_url( 'profile.php' ) ); ?>"><?php esc_html_e( 'Return to profile', 'aegivorn-security' ); ?></a>
			<h1><?php esc_html_e( 'Aegivorn account security', 'aegivorn-security' ); ?></h1>
		</header>
		<?php if ( $message !== '' ) : ?>
			<p class="ag-feedback" role="status"><?php echo esc_html( $message ); ?></p>
		<?php endif; ?>
		<section aria-labelledby="ag-email">
			<h2 id="ag-email"><?php esc_html_e( 'Email verification', 'aegivorn-security' ); ?></h2>
			<p class="ag-email-state <?php echo $verified ? 'is-verified' : ''; ?>"><?php echo $verified ? esc_html__( 'Current email verified', 'aegivorn-security' ) : esc_html__( 'Current email awaits verification', 'aegivorn-security' ); ?></p>
			<?php if ( ! $verified ) : ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="aegivorn_identity">
				<input type="hidden" name="_wpnonce" value="<?php echo esc_attr( $nonce ); ?>">
				<button class="ag-secondary" name="operation" value="send_email"><?php esc_html_e( 'Send email code', 'aegivorn-security' ); ?></button>
			</form>
			<form class="ag-code-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="aegivorn_identity">
				<input type="hidden" name="_wpnonce" value="<?php echo esc_attr( $nonce ); ?>">
				<label><?php esc_html_e( 'Email code', 'aegivorn-security' ); ?> <input name="code" dir="ltr" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required></label>
				<button name="operation" value="verify_email"><?php esc_html_e( 'Verify email', 'aegivorn-security' ); ?></button>
			</form>
			<?php endif; ?>
		</section>
		<section aria-labelledby="ag-authenticator">
			<h2 id="ag-authenticator"><?php esc_html_e( 'Authenticator', 'aegivorn-security' ); ?></h2>
			<?php if ( $recovery ) : ?>
				<p><?php esc_html_e( 'Keep these one-use recovery codes somewhere private before leaving this page.', 'aegivorn-security' ); ?></p>
				<pre dir="ltr"><?php echo esc_html( implode( "\n", $recovery ) ); ?></pre>
			<?php endif; ?>
			<?php
			if ( $supported ) :
				$setup = $pending && (int) $pending['expires'] > time() && $pending['value'] !== '';
				if ( $setup ) :
					$rawSecret = Cipher::decrypt( $pending['value'], 'enrollment:' . $id );
					$siteName  = trim( get_bloginfo( 'name' ) );
					$otpUri    = Totp::otpauthUri( $siteName !== '' ? $siteName : __( 'Aegivorn', 'aegivorn-security' ), $user->user_email, $rawSecret );
					$qrSvg     = QrSvg::render( $otpUri );
					?>
					<p><?php esc_html_e( 'Add this setup key to your authenticator as a time-based account.', 'aegivorn-security' ); ?>
					<code dir="ltr"><?php echo esc_html( Totp::base32( $rawSecret ) ); ?></code></p>
					<?php if ( $qrSvg !== '' ) : ?>
						<p><?php echo $qrSvg; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Locally generated static SVG QR matrix. ?></p>
					<?php endif; ?>
					<p><a class="button" href="<?php echo esc_url( $otpUri, array( 'otpauth' ) ); ?>"><?php esc_html_e( 'Open in authenticator app', 'aegivorn-security' ); ?></a></p>
				<?php endif; ?>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="aegivorn_identity">
					<input type="hidden" name="_wpnonce" value="<?php echo esc_attr( $nonce ); ?>">
					<p><label><?php esc_html_e( 'Current password', 'aegivorn-security' ); ?> <input name="password" type="password" autocomplete="current-password" required></label></p>
					<?php if ( $setup || $factor ) : ?>
						<p><label><?php esc_html_e( 'Authenticator or recovery code', 'aegivorn-security' ); ?> <input name="code" dir="ltr" autocomplete="one-time-code" maxlength="24" required></label></p>
					<?php endif; ?>
					<?php if ( $factor ) : ?>
						<button class="ag-revoke" name="operation" value="disable"><?php esc_html_e( 'Disable authenticator', 'aegivorn-security' ); ?></button>
					<?php elseif ( $setup ) : ?>
						<button name="operation" value="enroll"><?php esc_html_e( 'Verify and enable authenticator', 'aegivorn-security' ); ?></button>
					<?php else : ?>
						<p><?php esc_html_e( 'Enrollment requires a code at password sign-in and disables WordPress application passwords for this account.', 'aegivorn-security' ); ?></p>
						<button name="operation" value="begin"><?php esc_html_e( 'Create setup key', 'aegivorn-security' ); ?></button>
					<?php endif; ?>
				</form>
			<?php else : ?>
				<p><?php esc_html_e( 'Authenticator enrollment requires a single-site HTTPS installation with Sodium.', 'aegivorn-security' ); ?></p>
			<?php endif; ?>
		</section>
		<section aria-labelledby="ag-devices">
			<?php $devices = TrustedDevices::listDevices( $id ); ?>
			<h2 id="ag-devices"><?php esc_html_e( 'Trusted devices', 'aegivorn-security' ); ?></h2>
			<?php if ( $devices ) : ?>
				<ul>
					<?php foreach ( $devices as $device ) : ?>
						<li><bdi dir="ltr"><?php echo esc_html( gmdate( 'Y-m-d H:i', $device['created_at'] ) . ' → ' . gmdate( 'Y-m-d H:i', $device['expires_at'] ) ); ?></bdi></li>
					<?php endforeach; ?>
				</ul>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="aegivorn_identity">
					<input type="hidden" name="_wpnonce" value="<?php echo esc_attr( $nonce ); ?>">
					<button class="ag-revoke" name="operation" value="revoke_trusted_devices"><?php esc_html_e( 'Revoke all trusted devices', 'aegivorn-security' ); ?></button>
				</form>
			<?php else : ?>
				<p><?php esc_html_e( 'No trusted devices are currently saved for this account.', 'aegivorn-security' ); ?></p>
			<?php endif; ?>
		</section>
		</main>
		</body>
		</html>
		<?php
		exit;
	}
}
