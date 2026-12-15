<?php

namespace Aegivorn\Security\Scan;

final class MediaInspector {
	public static function inspect( string $extension, string $sample ): ?array {
		$expected = match ( $extension ) {
			'jpg', 'jpeg' => 'jpeg',
			'png', 'gif', 'webp', 'pdf', 'zip' => $extension,
			'gz', 'gzip' => 'gzip',
			default => '',
		};
		if ( $expected === '' && $extension !== 'svg' ) {
			return null;
		}

		if ( in_array( $expected, array( 'jpeg', 'png', 'gif', 'webp', 'pdf' ), true ) || $extension === 'svg' ) {
			if ( preg_match( '~<\?(?:php(?:\s|$)|=)~i', $sample ) === 1 ) {
				return self::evidence( 'php_marker_in_media', $extension );
			}
		}
		if ( $extension === 'svg' && preg_match( '~<\s*(?:svg:)?(?:script|foreignObject)\b~i', $sample ) === 1 ) {
			return self::evidence( 'active_svg_markup', $extension );
		}
		if ( $expected === '' ) {
			return null;
		}
		$type = match ( true ) {
			str_starts_with( $sample, "\xff\xd8\xff" ) => 'jpeg',
			str_starts_with( $sample, "\x89PNG\r\n\x1a\n" ) => 'png',
			str_starts_with( $sample, 'GIF87a' ), str_starts_with( $sample, 'GIF89a' ) => 'gif',
			str_starts_with( $sample, 'RIFF' ) && substr( $sample, 8, 4 ) === 'WEBP' => 'webp',
			str_contains( substr( $sample, 0, 1024 ), '%PDF-' ) => 'pdf',
			str_starts_with( $sample, "PK\x03\x04" ), str_starts_with( $sample, "PK\x05\x06" ), str_starts_with( $sample, "PK\x07\x08" ) => 'zip',
			str_starts_with( $sample, "\x1f\x8b\x08" ) => 'gzip',
			default => 'unrecognized',
		};
		return $type === $expected ? null : self::evidence( 'media_header_mismatch', $extension ) + array( 'observed_header' => $type );
	}

	private static function evidence( string $reason, string $extension ): array {
		return array(
			'reason'     => $reason,
			'extension'  => $extension,
			'confidence' => 'low',
		);
	}
}
