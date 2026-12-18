<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use WP_Error;
use WP_REST_Request;

/**
 * Headless/Mobile API Attestation (optional HMAC + Timestamp) and WPGraphQL Query Depth Guard.
 */
final class ApiShield {
	public function __construct( private readonly Policy $policy, private readonly EventLog $log ) {}

	public function register(): void {
		add_filter( 'rest_pre_dispatch', array( $this, 'guardRestHmac' ), 1, 3 );
		add_filter( 'graphql_request_data', array( $this, 'guardGraphqlDepth' ), 5, 1 );
		add_action( 'init', array( $this, 'guardRawGraphqlEndpoint' ), 5 );
	}

	public function guardRestHmac( mixed $result, mixed $server, WP_REST_Request $request ): mixed {
		if ( $result !== null || Settings::safeMode() ) {
			return $result;
		}
		$secret = trim( (string) ( $this->policy->settings['api_hmac_secret'] ?? '' ) );
		if ( $secret === '' ) {
			return $result;
		}
		$route = $request->get_route();
		// Only enforce HMAC attestation when client explicitly targets protected app prefixes or sends signature header.
		$sig = (string) $request->get_header( 'X-Aegivorn-App-Sig' );
		$ts  = (string) $request->get_header( 'X-Aegivorn-Timestamp' );
		if ( $sig === '' && ! str_starts_with( $route, '/aegivorn/v1/auth/' ) ) {
			return $result;
		}
		if ( $sig === '' || ! ctype_digit( $ts ) || abs( time() - (int) $ts ) > 300 ) {
			$this->log->write( 'firewall', 'api_hmac_invalid_timestamp', 'high', $this->policy->enforceControls() ? 'reject' : 'log', 0, true );
			if ( $this->policy->enforceControls() ) {
				return new WP_Error( 'aegivorn_api_timestamp', __( 'Invalid or expired API request timestamp.', 'aegivorn-security' ), array( 'status' => 403 ) );
			}
			return $result;
		}
		$expected = hash_hmac( 'sha256', $request->get_method() . '|' . $route . '|' . $ts, $secret );
		if ( ! hash_equals( $expected, $sig ) ) {
			$this->log->write( 'firewall', 'api_hmac_signature_mismatch', 'high', $this->policy->enforceControls() ? 'reject' : 'log', 0, true );
			if ( $this->policy->enforceControls() ) {
				return new WP_Error( 'aegivorn_api_signature', __( 'Invalid API request signature.', 'aegivorn-security' ), array( 'status' => 403 ) );
			}
		}
		return $result;
	}

	public function guardRawGraphqlEndpoint(): void {
		if ( Settings::safeMode() ) {
			return;
		}
		$uri = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		if ( ! str_contains( $uri, '/graphql' ) ) {
			return;
		}
		$raw = file_get_contents( 'php://input' );
		if ( ! is_string( $raw ) || $raw === '' || strlen( $raw ) > 262144 ) {
			return;
		}
		$json  = json_decode( $raw, true );
		$query = is_array( $json ) && is_string( $json['query'] ?? null ) ? $json['query'] : $raw;
		if ( $this->exceedsGraphqlDepth( $query ) ) {
			$this->log->write( 'firewall', 'graphql_depth_exceeded', 'high', $this->policy->enforceControls() ? 'reject' : 'log', 0, true );
			if ( $this->policy->enforceControls() ) {
				wp_send_json_error( array( 'message' => __( 'GraphQL query exceeds maximum allowed nesting depth.', 'aegivorn-security' ) ), 400 );
			}
		}
	}

	public function guardGraphqlDepth( mixed $data ): mixed {
		if ( is_array( $data ) && is_string( $data['query'] ?? null ) && $this->exceedsGraphqlDepth( $data['query'] ) ) {
			$this->log->write( 'firewall', 'graphql_depth_exceeded', 'high', $this->policy->enforceControls() ? 'reject' : 'log', 0, true );
			if ( $this->policy->enforceControls() ) {
				throw new \RuntimeException( 'GraphQL query exceeds maximum allowed nesting depth.' );
			}
		}
		return $data;
	}

	public function exceedsGraphqlDepth( string $query, int $maxDepth = 0 ): bool {
		if ( $maxDepth <= 0 ) {
			$maxDepth = max( 3, min( 30, (int) ( $this->policy->settings['graphql_max_depth'] ?? 10 ) ) );
		}
		$depth = 0;
		$peak  = 0;
		$len   = strlen( $query );
		for ( $i = 0; $i < $len; $i++ ) {
			$ch = $query[ $i ];
			if ( $ch === '{' ) {
				++$depth;
				if ( $depth > $peak ) {
					$peak = $depth;
				}
				if ( $peak > $maxDepth ) {
					return true;
				}
			} elseif ( $ch === '}' && $depth > 0 ) {
				--$depth;
			}
		}
		return false;
	}
}
