<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Http\Request;

final class CountryPolicy {
	public const HEADERS = array( 'CF-IPCountry', 'X-Country-Code', 'GeoIP-Country-Code' );

	public static function resolveCountry( string $ip = '', string $trustedProxies = '', string $header = 'CF-IPCountry' ): string {
		$remote = Request::input( $_SERVER, 'REMOTE_ADDR', 45 );
		if ( trim( $trustedProxies ) !== '' && $remote !== '' && Settings::ipInNetworks( $remote, $trustedProxies ) ) {
			if ( in_array( $header, self::HEADERS, true ) ) {
				$serverKey = 'HTTP_' . strtoupper( str_replace( '-', '_', $header ) );
				$code      = strtoupper( trim( Request::input( $_SERVER, $serverKey, 8 ) ) );
				if ( preg_match( '/\A[A-Z]{2}\z/', $code ) && $code !== 'XX' && $code !== 'T1' ) {
					return $code;
				}
			}
		}
		if ( function_exists( 'apply_filters' ) ) {
			$filtered = apply_filters( 'aegivorn_country_code', '', $ip );
			if ( is_string( $filtered ) && preg_match( '/\A[A-Z]{2}\z/', strtoupper( trim( $filtered ) ) ) ) {
				return strtoupper( trim( $filtered ) );
			}
		}
		return '';
	}

	public static function isBlocked( string $country, string $blockedCountries ): bool {
		$code = strtoupper( trim( $country ) );
		if ( ! preg_match( '/\A[A-Z]{2}\z/', $code ) || trim( $blockedCountries ) === '' ) {
			return false;
		}
		$list = preg_split( '/[\r\n,\s]+/', strtoupper( $blockedCountries ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
		return in_array( $code, $list, true );
	}
}
