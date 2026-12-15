<?php

namespace Aegivorn\Security\Scan;

final class EncodedContent {
	private const SAMPLE = 32768;
	private const DEPTH  = 3;

	public static function inspect( string $sample ): ?array {
		$sample = substr( $sample, 0, self::SAMPLE );
		if ( stripos( $sample, 'base64_decode' ) === false ) {
			return null;
		}
		// Look only at literal arguments to a named decoder. Arbitrary expressions are outside this check.
		$pattern = '~\bbase64_decode\s*\(\s*([\x22\x27])([A-Za-z0-9+/]{16,8192}={0,2})\1~iD';
		$offset  = 0;
		for ( $candidate = 0; $candidate < 4; ++$candidate ) {
			if ( preg_match( $pattern, $sample, $match, PREG_OFFSET_CAPTURE, $offset ) !== 1 ) {
				return null;
			}
			$offset  = $match[0][1] + strlen( $match[0][0] );
			$encoded = $match[2][0];
			for ( $layer = 1; $layer <= self::DEPTH; ++$layer ) {
				$decoded = base64_decode( $encoded, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Inspect bounded bytes without evaluating them.
				if ( ! is_string( $decoded ) ) {
					break;
				}
				if ( preg_match( '~\A\s*<\?(?:php(?:\s|$)|=)~iD', $decoded ) === 1 ) {
					return array(
						'reason'     => 'encoded_php_source',
						'encoding'   => 'base64',
						'layers'     => $layer,
						'confidence' => 'low',
					);
				}
				if ( ! preg_match( '~\A[A-Za-z0-9+/]{16,8192}={0,2}\z~D', $decoded ) ) {
					break;
				}
				$encoded = $decoded;
			}
		}
		return null;
	}
}
