<?php

namespace Aegivorn\Security\Firewall;

/** Permanent User-Agent, Referer, and Hostname blocking rules. */
final class PatternRules {
	public const OPTION = 'aegivorn_pattern_rules';
	public const TYPES  = array( 'user_agent', 'referer', 'hostname' );

	public static function active(): array {
		$saved = get_option( self::OPTION, array() );
		if ( ! is_array( $saved ) ) {
			return array();
		}
		return array_filter(
			array_slice( $saved, 0, 50, true ),
			static fn ( mixed $r ): bool => is_array( $r )
				&& in_array( $r['type'] ?? '', self::TYPES, true )
				&& is_string( $r['pattern'] ?? null )
				&& trim( $r['pattern'] ) !== ''
		);
	}

	public static function add( string $type, string $pattern, string $reason = '' ): string {
		$pattern = trim( $pattern );
		if ( ! in_array( $type, self::TYPES, true ) || strlen( $pattern ) < 2 || strlen( $pattern ) > 120 ) {
			return '';
		}
		$rules = self::active();
		if ( count( $rules ) >= 50 ) {
			return '';
		}
		foreach ( $rules as $rule ) {
			if ( $rule['type'] === $type && strtolower( $rule['pattern'] ) === strtolower( $pattern ) ) {
				return '';
			}
		}
		$id           = substr( str_replace( '-', '', wp_generate_uuid4() ), 0, 16 );
		$rules[ $id ] = array(
			'type'    => $type,
			'pattern' => $pattern,
			'reason'  => substr( trim( $reason ), 0, 120 ),
			'created' => time(),
		);
		return update_option( self::OPTION, $rules, false ) ? $id : '';
	}

	public static function remove( string $id ): bool {
		$rules = self::active();
		if ( ! isset( $rules[ $id ] ) ) {
			return false;
		}
		unset( $rules[ $id ] );
		return update_option( self::OPTION, $rules, false );
	}

	public static function match( string $ua, string $referer, string $host ): string {
		$map = array(
			'user_agent' => strtolower( $ua ),
			'referer'    => strtolower( $referer ),
			'hostname'   => strtolower( $host ),
		);
		foreach ( self::active() as $id => $rule ) {
			$haystack = $map[ $rule['type'] ] ?? '';
			$needle   = strtolower( $rule['pattern'] );
			if ( $haystack !== '' && $needle !== '' && str_contains( $haystack, $needle ) ) {
				return is_string( $id ) ? $id : '';
			}
		}
		return '';
	}
}
