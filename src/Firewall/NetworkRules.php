<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Core\Settings;

final class NetworkRules {
	public const OPTION    = 'aegivorn_firewall_network_rules';
	public const METHODS   = array( 'ALL', 'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS' );
	public const DURATIONS = array( 15, 60, 1440 );

	public static function active(): array {
		$saved = get_option( self::OPTION, array() );
		$now   = time();
		return is_array( $saved ) ? array_filter(
			array_slice( $saved, 0, 40, true ),
			static fn ( mixed $rule ): bool => is_array( $rule ) && is_int( $rule['expires'] ?? null ) && $rule['expires'] > $now &&
				is_string( $rule['network'] ?? null ) && trim( $rule['network'] ) !== '' && is_string( $rule['method'] ?? null ) &&
				is_string( $rule['path'] ?? null )
		) : array();
	}

	public static function add( string $network, string $method, string $path, int $minutes, string $peer ): string {
		$parsed = Settings::parseAdminNetworks( $network );
		if ( $parsed === null || $parsed === '' || str_contains( $parsed, "\n" ) ||
			! in_array( $method, self::METHODS, true ) || ! self::validPath( $path ) ||
			! in_array( $minutes, self::DURATIONS, true ) || Settings::adminIpAllowed( $peer, $parsed ) ) {
			return '';
		}
		$rules = self::active();
		foreach ( $rules as $rule ) {
			if ( $rule['network'] === $parsed && $rule['method'] === $method && $rule['path'] === $path ) {
				return '';
			}
		}
		if ( count( $rules ) >= 40 ) {
			return '';
		}
		$id           = substr( str_replace( '-', '', wp_generate_uuid4() ), 0, 16 );
		$rules[ $id ] = array(
			'network' => $parsed,
			'method'  => $method,
			'path'    => $path,
			'expires' => time() + $minutes * MINUTE_IN_SECONDS,
		);
		$saved        = update_option( self::OPTION, $rules, false );
		if ( $saved ) {
			\Aegivorn\Security\AdminShield\ServerRules::syncIpBlocks();
		}
		return $saved ? $id : '';
	}

	public static function remove( string $id ): bool {
		$rules = self::active();
		if ( ! isset( $rules[ $id ] ) ) {
			return false;
		}
		unset( $rules[ $id ] );
		$saved = update_option( self::OPTION, $rules, false );
		if ( $saved ) {
			\Aegivorn\Security\AdminShield\ServerRules::syncIpBlocks();
		}
		return $saved;
	}

	public static function blockIp( string $ip, int $minutes = 60 ): string {
		$parsed = Settings::parseAdminNetworks( $ip );
		if ( $parsed === null || $parsed === '' || str_contains( $parsed, "\n" ) ) {
			return '';
		}
		$allowlist = (string) ( Settings::get()['admin_ip_allowlist'] ?? '' );
		if ( $allowlist !== '' && Settings::adminIpAllowed( $ip, $allowlist ) ) {
			return '';
		}
		return self::add( $ip, 'ALL', '/*', $minutes, '' );
	}

	public static function match( string $peer, string $method, string $path ): string {
		if ( $peer === '' ) {
			return '';
		}
		foreach ( self::active() as $id => $rule ) {
			$methodMatch = $rule['method'] === 'ALL' || $rule['method'] === $method;
			$pathMatch   = $rule['path'] === '/*' || $rule['path'] === $path;
			if ( $methodMatch && $pathMatch && Settings::adminIpAllowed( $peer, $rule['network'] ) ) {
				return is_string( $id ) && preg_match( '/\A[a-f0-9]{16}\z/D', $id ) ? $id : '';
			}
		}
		return '';
	}

	private static function validPath( string $path ): bool {
		if ( $path === '/*' ) {
			return true;
		}
		return strlen( $path ) <= 240 &&
			preg_match( '#\A/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]*\z#D', $path ) &&
			! preg_match( '~(?:^|/)\.{1,2}(?:/|$)~D', $path );
	}
}
