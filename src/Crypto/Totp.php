<?php

namespace Aegivorn\Security\Crypto;

final class Totp {
	public static function otpauthUri( string $issuer, string $account, #[\SensitiveParameter] string $secret ): string {
		$cleanIssuer  = rawurlencode( trim( $issuer ) !== '' ? trim( $issuer ) : 'Aegivorn' );
		$cleanAccount = rawurlencode( trim( $account ) !== '' ? trim( $account ) : 'user' );
		return 'otpauth://totp/' . $cleanIssuer . ':' . $cleanAccount . '?secret=' . self::base32( $secret ) . '&issuer=' . $cleanIssuer . '&algorithm=SHA1&digits=6&period=30';
	}

	public static function base32( #[\SensitiveParameter] string $secret ): string {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$bits     = '';
		foreach ( str_split( $secret ) as $byte ) {
			$bits .= str_pad( decbin( ord( $byte ) ), 8, '0', STR_PAD_LEFT );
		}
		$output = '';
		foreach ( str_split( $bits, 5 ) as $chunk ) {
			$output .= $alphabet[ bindec( str_pad( $chunk, 5, '0' ) ) ];
		}
		return $output;
	}

	public static function code( #[\SensitiveParameter] string $secret, int $step, int $digits = 6 ): string {
		$hash   = hash_hmac( 'sha1', pack( 'J', $step ), $secret, true );
		$offset = ord( $hash[19] ) & 15;
		$number = unpack( 'N', substr( $hash, $offset, 4 ) )[1] & 0x7fffffff;
		return str_pad( (string) ( $number % ( 10 ** $digits ) ), $digits, '0', STR_PAD_LEFT );
	}

	public static function match( #[\SensitiveParameter] string $secret, string $code, int $time, int $last ): ?int {
		if ( ! preg_match( '/\A[0-9]{6}\z/D', $code ) ) {
			return null;
		}
		$current = intdiv( $time, 30 );
		foreach ( array( $current, $current + 1, $current - 1 ) as $candidate ) {
			if ( $candidate > $last && hash_equals( self::code( $secret, $candidate ), $code ) ) {
				return $candidate;
			}
		}
		return null;
	}
}
