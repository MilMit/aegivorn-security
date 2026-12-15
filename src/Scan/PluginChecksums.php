<?php

namespace Aegivorn\Security\Scan;

final class PluginChecksums {
	private const MAX_FILES        = 10000;
	private const MAX_MANIFEST     = 4194304;
	private const MAX_HASH_BYTES   = 16777216;

	/**
	 * Verify a WordPress.org plugin directory against an official or supplied checksum manifest.
	 *
	 * @return array{ok:bool,slug:string,version:string,status:string,verified:int,modified:array,missing:array,extra:array}
	 */
	public static function verify( string $slug, string $version, ?string $pluginRoot = null, ?array $manifest = null ): array {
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
		$base = $pluginRoot ?? ( defined( 'WP_PLUGIN_DIR' ) ? (string) WP_PLUGIN_DIR : '' );
		$dir  = $base !== '' ? realpath( rtrim( $base, '/\\' ) . '/' . $slug ) : false;
		if ( $dir === false || ! is_dir( $dir ) || is_link( $dir ) ) {
			$empty['status'] = 'plugin_not_found';
			return $empty;
		}
		if ( $manifest === null ) {
			$manifest = self::fetchManifest( $slug, $version );
			if ( $manifest === null ) {
				$empty['status'] = 'manifest_unavailable';
				return $empty;
			}
		}
		$expected = self::normalizeFiles( $manifest['files'] ?? $manifest );
		if ( $expected === array() ) {
			$empty['status'] = 'manifest_empty';
			return $empty;
		}
		return self::compareDirectory( $slug, $version, $dir, $expected );
	}

	public static function compareDirectory( string $slug, string $version, string $dir, array $expected ): array {
		$verified = 0;
		$modified = array();
		$missing  = array();
		$extra    = array();
		$seen     = array();

		$iterator = new \RecursiveIteratorIterator(
			new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS )
		);
		$count = 0;
		foreach ( $iterator as $item ) {
			if ( ++$count > self::MAX_FILES ) {
				break;
			}
			if ( $item->isLink() || ! $item->isFile() ) {
				continue;
			}
			$full = $item->getPathname();
			$rel  = ltrim( str_replace( '\\', '/', substr( $full, strlen( $dir ) ) ), '/' );
			if ( ! isset( $expected[ $rel ] ) ) {
				if ( count( $extra ) < 100 ) {
					$extra[] = $rel;
				}
				continue;
			}
			$seen[ $rel ] = true;
			$size         = $item->getSize();
			if ( $size === false || $size > self::MAX_HASH_BYTES ) {
				if ( count( $modified ) < 100 ) {
					$modified[] = $rel;
				}
				continue;
			}
			if ( self::matchesAnyDigest( $full, $expected[ $rel ] ) ) {
				++$verified;
			} elseif ( count( $modified ) < 100 ) {
				$modified[] = $rel;
			}
		}
		foreach ( array_keys( $expected ) as $rel ) {
			if ( ! isset( $seen[ $rel ] ) && count( $missing ) < 100 ) {
				$missing[] = $rel;
			}
		}
		return array(
			'ok'       => $modified === array() && $missing === array(),
			'slug'     => $slug,
			'version'  => $version,
			'status'   => $modified === array() && $missing === array() ? 'verified' : 'mismatch',
			'verified' => $verified,
			'modified' => $modified,
			'missing'  => $missing,
			'extra'    => $extra,
		);
	}

	private static function fetchManifest( string $slug, string $version ): ?array {
		if ( ! function_exists( 'wp_safe_remote_get' ) ) {
			return null;
		}
		$url      = 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json';
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 8,
				'user-agent'          => 'Aegivorn Security/' . ( defined( 'AEGIVORN_VERSION' ) ? AEGIVORN_VERSION : '1.0' ),
				'redirection'         => 0,
				'limit_response_size' => self::MAX_MANIFEST,
			)
		);
		if ( is_wp_error( $response ) || wp_remote_retrieve_response_code( $response ) !== 200 ) {
			return null;
		}
		$decoded = json_decode( wp_remote_retrieve_body( $response ), true );
		return is_array( $decoded ) ? $decoded : null;
	}

	private static function normalizeFiles( mixed $files ): array {
		if ( ! is_array( $files ) ) {
			return array();
		}
		$normalized = array();
		foreach ( $files as $rel => $entry ) {
			if ( ! is_string( $rel ) || str_contains( $rel, '..' ) || str_starts_with( $rel, '/' ) ) {
				continue;
			}
			$digests = array();
			if ( is_string( $entry ) ) {
				$digests[] = $entry;
			} elseif ( is_array( $entry ) ) {
				foreach ( array( 'sha256', 'md5' ) as $algo ) {
					if ( is_string( $entry[ $algo ] ?? null ) ) {
						$digests[] = $entry[ $algo ];
					} elseif ( is_array( $entry[ $algo ] ?? null ) ) {
						foreach ( $entry[ $algo ] as $candidate ) {
							if ( is_string( $candidate ) ) {
								$digests[] = $candidate;
							}
						}
					}
				}
			}
			if ( $digests !== array() ) {
				$normalized[ $rel ] = $digests;
			}
		}
		return $normalized;
	}

	private static function matchesAnyDigest( string $filePath, array $digests ): bool {
		foreach ( $digests as $digest ) {
			$clean = strtolower( trim( $digest ) );
			if ( strlen( $clean ) === 64 && ctype_xdigit( $clean ) ) {
				$actual = hash_file( 'sha256', $filePath );
				if ( is_string( $actual ) && hash_equals( $clean, $actual ) ) {
					return true;
				}
			} elseif ( strlen( $clean ) === 32 && ctype_xdigit( $clean ) ) {
				$actual = md5_file( $filePath );
				if ( is_string( $actual ) && hash_equals( $clean, $actual ) ) {
					return true;
				}
			}
		}
		return false;
	}
}
