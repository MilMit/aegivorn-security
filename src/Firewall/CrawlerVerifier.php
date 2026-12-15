<?php

namespace Aegivorn\Security\Firewall;

final class CrawlerVerifier {
	private const CRAWLERS = array(
		'googlebot'   => array( '.googlebot.com', '.google.com' ),
		'bingbot'     => array( '.search.msn.com' ),
		'yandex'      => array( '.yandex.ru', '.yandex.net', '.yandex.com' ),
		'duckduckbot' => array( '.duckduckgo.com' ),
	);

	/**
	 * Verify search crawler identity via Forward-Confirmed Reverse DNS (FCrDNS).
	 *
	 * @param callable|null $reverseLookup fn(string $ip): string|false
	 * @param callable|null $forwardLookup fn(string $host): array|false
	 * @return array{crawler:string,verified:bool,hostname:string}
	 */
	public static function verify( string $ip, string $userAgent, ?callable $reverseLookup = null, ?callable $forwardLookup = null ): array {
		$crawler = self::detectFamily( $userAgent );
		if ( $crawler === '' || filter_var( $ip, FILTER_VALIDATE_IP ) === false ) {
			return array(
				'crawler'  => $crawler,
				'verified' => false,
				'hostname' => '',
			);
		}
		$reverse = $reverseLookup ?? static fn ( string $addr ) => gethostbyaddr( $addr );
		$forward = $forwardLookup ?? static fn ( string $host ) => gethostbynamel( $host );

		$hostname = $reverse( $ip );
		if ( ! is_string( $hostname ) || $hostname === '' || $hostname === $ip ) {
			return array(
				'crawler'  => $crawler,
				'verified' => false,
				'hostname' => '',
			);
		}
		$normalizedHost = strtolower( rtrim( $hostname, '.' ) );
		$allowed        = false;
		foreach ( self::CRAWLERS[ $crawler ] as $suffix ) {
			if ( str_ends_with( $normalizedHost, $suffix ) ) {
				$allowed = true;
				break;
			}
		}
		if ( ! $allowed ) {
			return array(
				'crawler'  => $crawler,
				'verified' => false,
				'hostname' => $normalizedHost,
			);
		}
		$resolved = $forward( $normalizedHost );
		$verified = is_array( $resolved ) && in_array( $ip, $resolved, true );
		return array(
			'crawler'  => $crawler,
			'verified' => $verified,
			'hostname' => $normalizedHost,
		);
	}

	public static function detectFamily( string $userAgent ): string {
		$ua = strtolower( $userAgent );
		foreach ( array_keys( self::CRAWLERS ) as $family ) {
			if ( str_contains( $ua, $family ) ) {
				return $family;
			}
		}
		return '';
	}
}
