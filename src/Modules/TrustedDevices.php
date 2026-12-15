<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Http\Request;

final class TrustedDevices {
	public const COOKIE_NAME  = 'aegivorn_trusted_device';
	public const META_KEY     = '_aegivorn_trusted_devices';
	public const TTL_SECONDS  = 2592000; // 30 days.
	private const MAX_DEVICES = 5;

	public static function isTrusted( int $userId, ?string $cookieValue = null, ?string $userAgent = null ): bool {
		if ( $userId <= 0 || ! function_exists( 'get_user_meta' ) ) {
			return false;
		}
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Unslashed via Request::input and strictly validated with regex below.
		$raw = $cookieValue ?? Request::input( $_COOKIE, self::COOKIE_NAME, 256 );
		if ( $raw === '' || strlen( $raw ) > 256 ) {
			return false;
		}
		$parts = explode( '.', $raw, 3 );
		if ( count( $parts ) !== 3 || (int) $parts[0] !== $userId ) {
			return false;
		}
		$tokenId = $parts[1];
		$secret  = $parts[2];
		if ( ! preg_match( '/\A[a-f0-9]{16}\z/', $tokenId ) || ! preg_match( '/\A[a-f0-9]{48}\z/', $secret ) ) {
			return false;
		}
		$devices = get_user_meta( $userId, self::META_KEY, true );
		if ( ! is_array( $devices ) || ! isset( $devices[ $tokenId ] ) || ! is_array( $devices[ $tokenId ] ) ) {
			return false;
		}
		$entry = $devices[ $tokenId ];
		if ( (int) ( $entry['expires_at'] ?? 0 ) < time() ) {
			return false;
		}
		$uaHash = self::uaHash( $userAgent ?? Request::input( $_SERVER, 'HTTP_USER_AGENT', 512 ) );
		if ( ! hash_equals( (string) ( $entry['ua_hash'] ?? '' ), $uaHash ) ) {
			return false;
		}
		return hash_equals( (string) ( $entry['secret_hash'] ?? '' ), hash( 'sha256', $secret ) );
	}

	public static function remember( int $userId, ?string $userAgent = null ): bool {
		if ( $userId <= 0 || ! function_exists( 'get_user_meta' ) ) {
			return false;
		}
		$tokenId = bin2hex( random_bytes( 8 ) );
		$secret  = bin2hex( random_bytes( 24 ) );
		$now     = time();
		$devices = get_user_meta( $userId, self::META_KEY, true );
		$devices = is_array( $devices ) ? $devices : array();
		foreach ( $devices as $id => $row ) {
			if ( ! is_array( $row ) || (int) ( $row['expires_at'] ?? 0 ) < $now ) {
				unset( $devices[ $id ] );
			}
		}
		if ( count( $devices ) >= self::MAX_DEVICES ) {
			uasort(
				$devices,
				static fn ( array $a, array $b ): int => (int) ( $a['created_at'] ?? 0 ) <=> (int) ( $b['created_at'] ?? 0 )
			);
			$devices = array_slice( $devices, -( self::MAX_DEVICES - 1 ), null, true );
		}
		$devices[ $tokenId ] = array(
			'secret_hash' => hash( 'sha256', $secret ),
			'ua_hash'     => self::uaHash( $userAgent ?? Request::input( $_SERVER, 'HTTP_USER_AGENT', 512 ) ),
			'created_at'  => $now,
			'expires_at'  => $now + self::TTL_SECONDS,
		);
		update_user_meta( $userId, self::META_KEY, $devices );
		if ( ! headers_sent() ) {
			setcookie(
				self::COOKIE_NAME,
				$userId . '.' . $tokenId . '.' . $secret,
				array(
					'expires'  => $now + self::TTL_SECONDS,
					'path'     => defined( 'COOKIEPATH' ) ? (string) COOKIEPATH : '/',
					'domain'   => defined( 'COOKIE_DOMAIN' ) ? (string) COOKIE_DOMAIN : '',
					'secure'   => function_exists( 'is_ssl' ) ? is_ssl() : false,
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		}
		return true;
	}

	public static function revokeAll( int $userId ): bool {
		if ( $userId <= 0 || ! function_exists( 'delete_user_meta' ) ) {
			return false;
		}
		delete_user_meta( $userId, self::META_KEY );
		if ( ! headers_sent() ) {
			setcookie(
				self::COOKIE_NAME,
				'',
				array(
					'expires'  => time() - 3600,
					'path'     => defined( 'COOKIEPATH' ) ? (string) COOKIEPATH : '/',
					'domain'   => defined( 'COOKIE_DOMAIN' ) ? (string) COOKIE_DOMAIN : '',
					'secure'   => function_exists( 'is_ssl' ) ? is_ssl() : false,
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		}
		return true;
	}

	public static function listDevices( int $userId ): array {
		if ( $userId <= 0 || ! function_exists( 'get_user_meta' ) ) {
			return array();
		}
		$devices = get_user_meta( $userId, self::META_KEY, true );
		if ( ! is_array( $devices ) ) {
			return array();
		}
		$now  = time();
		$list = array();
		foreach ( $devices as $id => $row ) {
			if ( is_array( $row ) && (int) ( $row['expires_at'] ?? 0 ) >= $now ) {
				$list[] = array(
					'id'         => (string) $id,
					'created_at' => (int) ( $row['created_at'] ?? 0 ),
					'expires_at' => (int) ( $row['expires_at'] ?? 0 ),
				);
			}
		}
		return $list;
	}

	private static function uaHash( string $userAgent ): string {
		return hash( 'sha256', substr( $userAgent, 0, 512 ) );
	}
}
