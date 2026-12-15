<?php

namespace Aegivorn\Security\Scan;

use Aegivorn\Security\Core\EventLog;

final class PluginRepair {
	private const MAX_FILE_BYTES = 8388608;

	public function __construct( private readonly EventLog $log ) {}

	public static function validateRelativePath( string $relativePath ): string {
		$path = ltrim( str_replace( '\\', '/', trim( $relativePath ) ), '/' );
		if ( $path === '' || strlen( $path ) > 255 || str_contains( $path, "\0" ) || str_contains( $path, '..' ) ) {
			return '';
		}
		return preg_match( '/\A[A-Za-z0-9\-._\/]+\z/', $path ) ? $path : '';
	}

	/**
	 * Safely repair a WordPress.org plugin file after verifying its official checksum.
	 *
	 * @return array{ok:bool,status:string,path:string}
	 */
	public function repair( string $slug, string $version, string $relativePath, ?string $pluginRoot = null ): array {
		$clean = self::validateRelativePath( $relativePath );
		if ( $clean === '' || ! preg_match( '/\A[a-z0-9\-_]{1,100}\z/', $slug ) || ! preg_match( '/\A\d+(?:\.\d+){1,3}\z/', $version ) ) {
			return array(
				'ok'     => false,
				'status' => 'invalid_input',
				'path'   => $relativePath,
			);
		}
		$base = $pluginRoot ?? ( defined( 'WP_PLUGIN_DIR' ) ? (string) WP_PLUGIN_DIR : '' );
		$dir  = $base !== '' ? realpath( rtrim( $base, '/\\' ) . '/' . $slug ) : false;
		if ( $dir === false || ! is_dir( $dir ) || is_link( $dir ) ) {
			return array(
				'ok'     => false,
				'status' => 'plugin_not_found',
				'path'   => $clean,
			);
		}
		$targetFile = $dir . '/' . $clean;
		if ( is_link( $targetFile ) ) {
			return array(
				'ok'     => false,
				'status' => 'unsafe_target',
				'path'   => $clean,
			);
		}
		$manifest = self::fetchManifest( $slug, $version );
		if ( ! is_array( $manifest ) || ! isset( $manifest['files'][ $clean ] ) ) {
			return array(
				'ok'     => false,
				'status' => 'checksum_unavailable',
				'path'   => $clean,
			);
		}
		$url      = 'https://plugins.svn.wordpress.org/' . rawurlencode( $slug ) . '/tags/' . rawurlencode( $version ) . '/' . $clean;
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 10,
				'user-agent'          => 'Aegivorn Security/' . ( defined( 'AEGIVORN_VERSION' ) ? AEGIVORN_VERSION : '1.0' ),
				'redirection'         => 0,
				'limit_response_size' => self::MAX_FILE_BYTES,
			)
		);
		if ( is_wp_error( $response ) || wp_remote_retrieve_response_code( $response ) !== 200 ) {
			return array(
				'ok'     => false,
				'status' => 'download_failed',
				'path'   => $clean,
			);
		}
		$bytes = wp_remote_retrieve_body( $response );
		if ( ! is_string( $bytes ) || ! self::verifyEntryDigests( $bytes, $manifest['files'][ $clean ] ) ) {
			return array(
				'ok'     => false,
				'status' => 'checksum_mismatch',
				'path'   => $clean,
			);
		}
		$targetDir = dirname( $targetFile );
		if ( ! is_dir( $targetDir ) && ! wp_mkdir_p( $targetDir ) ) {
			return array(
				'ok'     => false,
				'status' => 'not_writable',
				'path'   => $clean,
			);
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Direct local directory writability check before atomic staging.
		if ( ! is_writable( $targetDir ) ) {
			return array(
				'ok'     => false,
				'status' => 'not_writable',
				'path'   => $clean,
			);
		}
		$tmp = $targetDir . '/.aegivorn-repair-' . bin2hex( random_bytes( 6 ) ) . '.tmp';
		if ( ! self::writeAtomic( $tmp, $targetFile, $bytes ) ) {
			return array(
				'ok'     => false,
				'status' => 'write_failed',
				'path'   => $clean,
			);
		}
		$this->log->write( 'scan', 'plugin_file_repaired', 'info', 'repair', 0 );
		return array(
			'ok'     => true,
			'status' => 'repaired',
			'path'   => $clean,
		);
	}

	private static function writeAtomic( string $tmp, string $target, string $bytes ): bool {
		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( ! WP_Filesystem() || ! is_object( $wp_filesystem ) ) {
			return false;
		}
		if ( ! $wp_filesystem->put_contents( $tmp, $bytes, defined( 'FS_CHMOD_FILE' ) ? FS_CHMOD_FILE : 0644 ) ) {
			return false;
		}
		if ( ! $wp_filesystem->move( $tmp, $target, true ) ) {
			$wp_filesystem->delete( $tmp );
			return false;
		}
		return true;
	}

	public static function verifyEntryDigests( string $bytes, mixed $entry ): bool {
		if ( is_string( $entry ) ) {
			return CoreRepair::verifyBytes( $bytes, $entry );
		}
		if ( ! is_array( $entry ) ) {
			return false;
		}
		foreach ( array( 'sha256', 'md5' ) as $algo ) {
			$candidates = $entry[ $algo ] ?? null;
			if ( is_string( $candidates ) && CoreRepair::verifyBytes( $bytes, $candidates ) ) {
				return true;
			}
			if ( is_array( $candidates ) ) {
				foreach ( $candidates as $digest ) {
					if ( is_string( $digest ) && CoreRepair::verifyBytes( $bytes, $digest ) ) {
						return true;
					}
				}
			}
		}
		return false;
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
