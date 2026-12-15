<?php

namespace Aegivorn\Security\Http;

use Aegivorn\Security\Core\Settings;

final class Request {
	public static function ip(): string {
		if ( function_exists( 'get_option' ) ) {
			$settings = Settings::get();
			return self::clientIp(
				is_string( $settings['trusted_proxies'] ?? null ) ? $settings['trusted_proxies'] : '',
				is_string( $settings['trusted_proxy_header'] ?? null ) ? $settings['trusted_proxy_header'] : 'X-Forwarded-For'
			);
		}
		return self::clientIp();
	}

	public static function clientIp( string $trustedProxies = '', string $header = 'X-Forwarded-For' ): string {
		$remote = self::normalizeIp( self::input( $_SERVER, 'REMOTE_ADDR', 45 ) );
		if ( $remote === '' ) {
			return '';
		}
		if ( trim( $trustedProxies ) === '' || ! Settings::ipInNetworks( $remote, $trustedProxies ) ) {
			return $remote;
		}
		$serverKey = 'HTTP_' . strtoupper( str_replace( '-', '_', $header ) );
		$rawHeader = self::input( $_SERVER, $serverKey, 512 );
		if ( $rawHeader === '' ) {
			return $remote;
		}
		$candidates = array_reverse( array_map( 'trim', explode( ',', $rawHeader ) ) );
		foreach ( $candidates as $candidate ) {
			$ip = self::normalizeIp( $candidate );
			if ( $ip === '' ) {
				return $remote;
			}
			if ( ! Settings::ipInNetworks( $ip, $trustedProxies ) ) {
				return $ip;
			}
		}
		return $remote;
	}

	private static function normalizeIp( string $address ): string {
		if ( $address === '' || filter_var( $address, FILTER_VALIDATE_IP ) === false ) {
			return '';
		}
		$packed = inet_pton( $address );
		if ( $packed === false ) {
			return '';
		}
		if ( strlen( $packed ) === 16 && substr( $packed, 0, 12 ) === str_repeat( "\0", 10 ) . "\xff\xff" ) {
			$packed = substr( $packed, 12 );
		}
		$normalized = inet_ntop( $packed );
		return is_string( $normalized ) ? $normalized : '';
	}

	public static function networkFingerprint(): string {
		$ip = self::ip();
		if ( $ip === '' ) {
			return '';
		}
		$bytes   = inet_pton( $ip );
		$network = substr( $bytes, 0, strlen( $bytes ) === 4 ? 3 : 7 );
		return substr( hash_hmac( 'sha256', $network, wp_salt( 'auth' ) . gmdate( 'Ym' ) ), 0, 24 );
	}

	public static function input( array $source, string $key, int $max = 256 ): string {
		$value = $source[ $key ] ?? '';
		if ( ! is_string( $value ) || strlen( $value ) > $max ) {
			return '';
		}
		return function_exists( 'wp_unslash' ) ? wp_unslash( $value ) : $value;
	}
}
