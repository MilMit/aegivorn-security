<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Network\SecurityMail;
use Aegivorn\Security\Http\Request;

/** Branded 403/503 block page with self-service email unlock for temporary IP blocks. */
final class BlockPage {
	public static function register(): void {
		add_action( 'init', array( self::class, 'handleUnlock' ), -110 );
	}

	public static function handleUnlock(): void {
		if ( isset( $_POST['aegivorn_unlock_email'] ) && is_string( $_POST['aegivorn_unlock_email'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Self-service unlock email request uses registered-email verification.
			$email = sanitize_email( wp_unslash( $_POST['aegivorn_unlock_email'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Self-service unlock email request uses registered-email verification.
			$ip    = Request::ip();
			if ( $email !== '' && $ip !== '' ) {
				$user = get_user_by( 'email', $email );
				if ( $user || strtolower( $email ) === strtolower( (string) get_option( 'admin_email' ) ) ) {
					$exp     = time() + 900;
					$payload = $ip . '|' . $exp;
					$sig     = hash_hmac( 'sha256', $payload, wp_salt( 'nonce' ) );
					$url     = add_query_arg(
						array(
							'aegivorn_unlock' => rawurlencode( $payload . '|' . $sig ),
						),
						home_url( '/' )
					);
					SecurityMail::send(
						$email,
						__( 'Aegivorn self-service unblock link', 'aegivorn-security' ),
						__( 'Open this link from the blocked browser within 15 minutes to restore access.', 'aegivorn-security' ),
						actionUrl: $url
					);
				}
			}
			nocache_headers();
			status_header( 200 );
			wp_die( esc_html__( 'If that email is registered on this site, an unblock link has been sent.', 'aegivorn-security' ), '', array( 'response' => 200 ) );
		}

		$token = isset( $_GET['aegivorn_unlock'] ) && is_string( $_GET['aegivorn_unlock'] ) ? sanitize_text_field( wp_unslash( $_GET['aegivorn_unlock'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Self-service unlock uses its own HMAC-signed token.
		if ( $token === '' ) {
			return;
		}
		$parts = explode( '|', $token, 3 );
		if ( count( $parts ) !== 3 ) {
			return;
		}
		[$ip, $exp, $sig] = $parts;
		if ( ! ctype_digit( $exp ) || (int) $exp < time() ) {
			return;
		}
		$expected = hash_hmac( 'sha256', $ip . '|' . $exp, wp_salt( 'nonce' ) );
		if ( ! hash_equals( $expected, $sig ) || $ip !== Request::ip() ) {
			return;
		}
		foreach ( NetworkRules::active() as $id => $rule ) {
			if ( \Aegivorn\Security\Core\Settings::adminIpAllowed( $ip, $rule['network'] ) ) {
				NetworkRules::remove( (string) $id );
			}
		}
		wp_safe_redirect( home_url( '/' ) );
		exit;
	}

	public static function render( int $status, string $message, string $reference = '', int $retryAfter = 0 ): never {
		nocache_headers();
		status_header( $status );
		if ( $retryAfter > 0 ) {
			header( 'Retry-After: ' . $retryAfter );
		}
		$accept = Request::input( $_SERVER, 'HTTP_ACCEPT', 200 );
		$uri    = Request::input( $_SERVER, 'REQUEST_URI', 300 );
		$isRest = ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || str_contains( $uri, '/wp-json/' );
		if ( $isRest || ( str_contains( $accept, 'application/json' ) && ! str_contains( $accept, 'text/html' ) ) ) {
			wp_send_json_error(
				array(
					'code'      => $status === 503 ? 'aegivorn_throttled' : 'aegivorn_blocked',
					'message'   => $message,
					'reference' => $reference,
				),
				$status
			);
		}
		$dir = function_exists( 'is_rtl' ) && is_rtl() ? 'rtl' : 'ltr';
		echo '<!doctype html><html dir="' . esc_attr( $dir ) . '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . esc_html__( 'Access Restricted', 'aegivorn-security' ) . '</title>';
		echo '<style>body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px}.card{max-width:520px;width:100%;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:32px;box-shadow:0 20px 40px rgba(0,0,0,.4)}h1{margin:0 0 12px;font-size:22px;color:#f87171}p{line-height:1.6;color:#cbd5e1}form{margin-top:20px;display:flex;gap:8px;flex-wrap:wrap}input{flex:1;min-width:200px;padding:10px 12px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#f8fafc}button{padding:10px 16px;border-radius:8px;border:0;background:#7c3aed;color:#fff;font-weight:600;cursor:pointer}.ref{margin-top:16px;font-size:12px;color:#94a3b8}</style></head><body><div class="card">';
		echo '<h1>' . esc_html( $status === 503 ? __( 'Temporarily Throttled (503)', 'aegivorn-security' ) : __( 'Access Blocked (403)', 'aegivorn-security' ) ) . '</h1>';
		$customText = (string) ( \Aegivorn\Security\Core\Settings::get()['block_custom_text'] ?? '' );
		echo '<p>' . esc_html( $customText !== '' ? $customText : $message ) . '</p>';
		if ( $status === 403 ) {
			echo '<form method="post"><input type="email" name="aegivorn_unlock_email" required placeholder="' . esc_attr__( 'Registered email to request unblock link', 'aegivorn-security' ) . '"><button type="submit">' . esc_html__( 'Send unlock link', 'aegivorn-security' ) . '</button></form>';
		}
		if ( $reference !== '' ) {
			echo '<p class="ref">' . esc_html( sprintf( /* translators: %s: security reference id. */ __( 'Reference: %s', 'aegivorn-security' ), $reference ) ) . '</p>';
		}
		echo '</div></body></html>';
		exit;
	}
}
