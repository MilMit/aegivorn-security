<?php

namespace Aegivorn\Security\Network;

/** RDAP-based IP and domain Whois lookup over HTTPS. */
final class Whois {
	public static function lookup( string $target ): array {
		$target = trim( $target );
		if ( $target === '' || strlen( $target ) > 253 ) {
			return array( 'error' => __( 'Invalid IP address or domain.', 'aegivorn-security' ) );
		}
		if ( filter_var( $target, FILTER_VALIDATE_IP ) !== false ) {
			$url = 'https://rdap.org/ip/' . rawurlencode( $target );
		} elseif ( preg_match( '/\A[a-z0-9.-]+\.[a-z]{2,24}\z/iD', $target ) ) {
			$url = 'https://rdap.org/domain/' . rawurlencode( strtolower( $target ) );
		} else {
			return array( 'error' => __( 'Enter a valid IPv4/IPv6 address or domain name.', 'aegivorn-security' ) );
		}
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout' => 6,
				'headers' => array( 'Accept' => 'application/rdap+json, application/json' ),
			)
		);
		if ( is_wp_error( $response ) ) {
			return array( 'error' => $response->get_error_message() );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		$data = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( $code < 200 || $code >= 300 || ! is_array( $data ) ) {
			return array( 'error' => sprintf( /* translators: %d: HTTP status code. */ __( 'RDAP lookup returned HTTP %d.', 'aegivorn-security' ), $code ) );
		}
		return array(
			'handle'  => (string) ( $data['handle'] ?? $target ),
			'name'    => (string) ( $data['name'] ?? $data['ldhName'] ?? '—' ),
			'country' => (string) ( $data['country'] ?? '—' ),
			'type'    => (string) ( $data['type'] ?? '—' ),
			'cidr'    => is_array( $data['cidr0_cidrs'][0] ?? null ) ? ( ( $data['cidr0_cidrs'][0]['v4prefix'] ?? $data['cidr0_cidrs'][0]['v6prefix'] ?? '' ) . '/' . ( $data['cidr0_cidrs'][0]['length'] ?? '' ) ) : '—',
		);
	}
}
