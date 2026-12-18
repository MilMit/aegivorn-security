<?php

namespace Aegivorn\Security\Scan;

final class ThemeChecksums {
	/**
	 * Verify an installed WordPress.org theme against its official or supplied checksum manifest.
	 *
	 * @return array{ok:bool,slug:string,version:string,status:string,verified:int,modified:array,missing:array,extra:array}
	 */
	public static function verify( string $slug, string $version, ?string $themeRoot = null, ?array $manifest = null ): array {
		$empty = array(
			'ok'       => false,
			'slug'     => $slug,
			'version'  => $version,
			'status'   => 'invalid_input',
			'verified' => 0,
			'modified' => array(),
			'missing'  => array(),
			'extra'    => array(),
		);
		if ( ! preg_match( '/\A[a-z0-9\-_]{1,100}\z/', $slug ) || ! preg_match( '/\A\d+(?:\.\d+){1,3}\z/', $version ) ) {
			return $empty;
		}
		$base = $themeRoot ?? ( function_exists( 'get_theme_root' ) ? (string) get_theme_root() : '' );
		$dir  = $base !== '' ? realpath( rtrim( $base, '/\\' ) . '/' . $slug ) : false;
		if ( $dir === false || ! is_dir( $dir ) || is_link( $dir ) ) {
			$empty['status'] = 'theme_not_found';
			return $empty;
		}
		if ( $manifest === null ) {
			$manifest = self::fetchManifest( $slug, $version );
			if ( $manifest === null ) {
				$empty['status'] = 'manifest_unavailable';
				return $empty;
			}
		}
		$rawFiles = $manifest['files'] ?? $manifest;
		if ( ! is_array( $rawFiles ) || $rawFiles === array() ) {
			$empty['status'] = 'manifest_empty';
			return $empty;
		}
		$expected = array();
		foreach ( $rawFiles as $rel => $entry ) {
			if ( ! is_string( $rel ) || str_contains( $rel, '..' ) || str_starts_with( $rel, '/' ) ) {
				continue;
			}
			if ( is_string( $entry ) ) {
				$expected[ $rel ] = array( $entry );
			} elseif ( is_array( $entry ) ) {
				$digests = array();
				foreach ( array( 'sha256', 'md5' ) as $algo ) {
					if ( is_string( $entry[ $algo ] ?? null ) ) {
						$digests[] = $entry[ $algo ];
					}
				}
				if ( $digests !== array() ) {
					$expected[ $rel ] = $digests;
				}
			}
		}
		if ( $expected === array() ) {
			$empty['status'] = 'manifest_empty';
			return $empty;
		}
		return PluginChecksums::compareDirectory( $slug, $version, $dir, $expected );
	}

	private static function fetchManifest( string $slug, string $version ): ?array {
		if ( ! function_exists( 'wp_safe_remote_get' ) ) {
			return null;
		}
		$url      = 'https://downloads.wordpress.org/theme-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json';
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 8,
				'user-agent'          => 'Aegivorn Security/' . ( defined( 'AEGIVORN_VERSION' ) ? AEGIVORN_VERSION : '1.0' ),
				'redirection'         => 0,
				'limit_response_size' => 4194304,
			)
		);
		if ( is_wp_error( $response ) || wp_remote_retrieve_response_code( $response ) !== 200 ) {
			return null;
		}
		$decoded = json_decode( wp_remote_retrieve_body( $response ), true );
		return is_array( $decoded ) ? $decoded : null;
	}
}
