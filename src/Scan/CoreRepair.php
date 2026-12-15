<?php

namespace Aegivorn\Security\Scan;

use Aegivorn\Security\Core\EventLog;

final class CoreRepair {
	private const MAX_FILE_BYTES = 8388608;

	public function __construct( private readonly EventLog $log ) {}

	public static function validateRelativePath( string $relativePath ): string {
		$path = ltrim( str_replace( '\\', '/', trim( $relativePath ) ), '/' );
		if ( $path === '' || strlen( $path ) > 255 || str_contains( $path, "\0" ) || str_contains( $path, '..' ) ) {
			return '';
		}
		if ( ! preg_match( '/\A[A-Za-z0-9\-._\/]+\z/', $path ) ) {
			return '';
		}
		if ( $path === 'wp-config.php' || str_starts_with( $path, 'wp-content/' ) ) {
			return '';
		}
		return $path;
	}

	public static function verifyBytes( string $bytes, string $expectedDigest ): bool {
		$digest = strtolower( trim( $expectedDigest ) );
		if ( strlen( $digest ) === 32 && ctype_xdigit( $digest ) ) {
			return hash_equals( $digest, md5( $bytes ) );
		}
		if ( strlen( $digest ) === 64 && ctype_xdigit( $digest ) ) {
			return hash_equals( $digest, hash( 'sha256', $bytes ) );
		}
		return false;
	}

	/**
	 * Safely repair a WordPress core file using the cached official checksum manifest.
	 *
	 * @return array{ok:bool,status:string,path:string}
	 */
	public function repair( string $relativePath ): array {
		$clean = self::validateRelativePath( $relativePath );
		if ( $clean === '' ) {
			return array(
				'ok'     => false,
				'status' => 'invalid_path',
				'path'   => $relativePath,
			);
		}
		$cached = CoreChecksums::cached();
		if ( ! is_array( $cached ) || ! isset( $cached['files'][ $clean ] ) ) {
			return array(
				'ok'     => false,
				'status' => 'checksum_unavailable',
				'path'   => $clean,
			);
		}
		$release = CoreChecksums::release();
		$version = (string) ( $release['version'] ?? '' );
		if ( ! preg_match( '/\A\d+\.\d+(?:\.\d+)?\z/D', $version ) ) {
			return array(
				'ok'     => false,
				'status' => 'invalid_release',
				'path'   => $clean,
			);
		}
		$targetRoot = realpath( ABSPATH );
		$targetFile = $targetRoot !== false ? $targetRoot . '/' . $clean : '';
		if ( $targetRoot === false || $targetFile === '' || is_link( $targetFile ) ) {
			return array(
				'ok'     => false,
				'status' => 'unsafe_target',
				'path'   => $clean,
			);
		}
		$url      = 'https://core.svn.wordpress.org/tags/' . rawurlencode( $version ) . '/' . $clean;
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 10,
				'user-agent'          => 'Aegivorn Security/' . AEGIVORN_VERSION,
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
		if ( ! is_string( $bytes ) || ! self::verifyBytes( $bytes, (string) $cached['files'][ $clean ] ) ) {
			return array(
				'ok'     => false,
				'status' => 'checksum_mismatch',
				'path'   => $clean,
			);
		}
		$dir = dirname( $targetFile );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Direct local directory writability check before atomic staging.
		if ( ! is_dir( $dir ) || ! is_writable( $dir ) ) {
			return array(
				'ok'     => false,
				'status' => 'not_writable',
				'path'   => $clean,
			);
		}
		$tmp = $dir . '/.aegivorn-repair-' . bin2hex( random_bytes( 6 ) ) . '.tmp';
		if ( ! self::writeAtomic( $tmp, $targetFile, $bytes ) ) {
			return array(
				'ok'     => false,
				'status' => 'write_failed',
				'path'   => $clean,
			);
		}
		$this->log->write( 'scan', 'core_file_repaired', 'info', 'repair', 0 );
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
}
