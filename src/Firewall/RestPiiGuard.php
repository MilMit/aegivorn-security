<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use WP_REST_Request;
use WP_REST_Response;

/**
 * Inspects outgoing unauthenticated REST API responses for accidental PII
 * or secret/API-key leaks and redacts sensitive fields when enforcing.
 */
final class RestPiiGuard {
	public function __construct( private readonly Policy $policy, private readonly EventLog $log ) {}

	public function register(): void {
		add_filter( 'rest_pre_serve_request', array( $this, 'inspectResponse' ), 20, 4 );
	}

	public function inspectResponse( bool $served, mixed $result, WP_REST_Request $request, mixed $server ): bool {
		if ( $served || Settings::safeMode() || is_user_logged_in() || $request->get_method() !== 'GET' ) {
			return $served;
		}
		if ( empty( $this->policy->settings['rest_pii_guard'] ?? 1 ) ) {
			return $served;
		}
		$route = $request->get_route();
		if ( str_starts_with( $route, '/aegivorn/v1/' ) || str_starts_with( $route, '/milmit/v1/' ) ) {
			return $served;
		}
		if ( ! $result instanceof WP_REST_Response ) {
			return $served;
		}

		$data = $result->get_data();
		$json = wp_json_encode( $data );
		if ( ! is_string( $json ) || $json === '' ) {
			return $served;
		}

		$leakedSecret = (bool) preg_match( '/\b(?:sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{30,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[0-9A-Za-z\-]{10,}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)/', $json );
		$leakedEmail  = str_starts_with( $route, '/wp/v2/users' ) && (bool) preg_match( '/"(?:user_email|email)"\s*:\s*"[^"@]+@[^"]+"/', $json );

		if ( ! $leakedSecret && ! $leakedEmail ) {
			return $served;
		}

		$enforce = $this->policy->enforceControls();
		$this->log->write( 'firewall', $leakedSecret ? 'rest_secret_leak_detected' : 'rest_pii_email_leak', 'high', $enforce ? 'redact' : 'log', 0, true );

		if ( $enforce ) {
			$redacted = $this->redactRecursive( $data );
			$result->set_data( $redacted );
		}
		return $served;
	}

	private function redactRecursive( mixed $node ): mixed {
		if ( is_array( $node ) ) {
			$out = array();
			foreach ( $node as $k => $v ) {
				$kl = strtolower( (string) $k );
				if ( in_array( $kl, array( 'user_email', 'email', 'billing_email', 'secret', 'api_key', 'private_key', 'bot_token' ), true ) ) {
					$out[ $k ] = '[REDACTED]';
				} else {
					$out[ $k ] = $this->redactRecursive( $v );
				}
			}
			return $out;
		}
		if ( is_string( $node ) ) {
			return preg_replace( '/\b(?:sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{30,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[0-9A-Za-z\-]{10,})/', '[REDACTED]', $node ) ?? $node;
		}
		return $node;
	}
}
