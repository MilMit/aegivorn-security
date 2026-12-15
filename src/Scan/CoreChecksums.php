<?php

namespace Aegivorn\Security\Scan;

final class CoreChecksums {
	public const OPTION         = 'aegivorn_core_checksums';
	private const MAX_HASH_FILE = 33554432;
	private const ROOT_FILES    = array(
		'index.php',
		'license.txt',
		'readme.html',
		'wp-activate.php',
		'wp-blog-header.php',
		'wp-comments-post.php',
		'wp-config-sample.php',
		'wp-cron.php',
		'wp-links-opml.php',
		'wp-load.php',
		'wp-login.php',
		'wp-mail.php',
		'wp-settings.php',
		'wp-signup.php',
		'wp-trackback.php',
		'xmlrpc.php',
	);

	public static function release(): array {
		global $wp_version, $wp_local_package;
		return array(
			'version' => $wp_version,
			'locale'  => $wp_local_package ?: 'en_US',
		);
	}

	public static function cached(): ?array {
		$record = get_option( self::OPTION );
		return is_array( $record ) && ( $record['release'] ?? null ) === self::release() ? $record : null;
	}

	public static function refresh(): string {
		$release = self::release();
		if ( ! preg_match( '/\A\d+\.\d+(?:\.\d+)?\z/D', $release['version'] ) ||
			! preg_match( '/\A[A-Za-z]{2,3}(?:_[A-Za-z0-9]{2,20}){0,3}\z/D', $release['locale'] ) ) {
			return 'invalid_release';
		}
		$url      = add_query_arg( $release, 'https://api.wordpress.org/core/checksums/1.0/' );
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 8,
				'user-agent'          => 'Aegivorn Security/' . AEGIVORN_VERSION,
				'redirection'         => 0,
				'limit_response_size' => 2097152,
			)
		);
		if ( is_wp_error( $response ) ) {
			// Classify locally. Transport messages may contain infrastructure details.
			$message = strtolower( $response->get_error_message() );
			return match ( true ) {
				$response->get_error_code() === 'http_request_not_executed' => 'restricted',
				(bool) preg_match( '/curl error (?:5|6):|getaddrinfo|could not resolve/', $message ) => 'dns',
				(bool) preg_match( '/curl error 28:|timed? out|timeout/', $message ) => 'timeout',
				(bool) preg_match( '/curl error (?:35|51|58|59|60|77):|certificate|ssl|tls/', $message ) => 'tls',
				default => 'unreachable',
			};
		}
		$status = wp_remote_retrieve_response_code( $response );
		if ( $status !== 200 ) {
			return match ( true ) {
				$status === 429 => 'rate_limited',
				in_array( $status, array( 401, 403, 451 ), true ) => 'restricted',
				$status >= 500 => 'unreachable',
				default => 'invalid_response',
			};
		}
		try {
			$data  = json_decode( wp_remote_retrieve_body( $response ), true, 6, JSON_THROW_ON_ERROR );
			$files = is_array( $data['checksums'] ?? null ) ? self::normalize( $data['checksums'] ) : array();
		} catch ( \JsonException ) {
			return 'invalid_response';
		}
		if ( ! isset( $files['wp-includes/version.php'], $files['wp-admin/index.php'] ) ) {
			return 'invalid_response';
		}
		$record = array(
			'release' => $release,
			'files'   => $files,
			'digest'  => hash( 'sha256', wp_json_encode( $files ) ),
			'fetched' => time(),
		);
		return update_option( self::OPTION, $record, false ) || get_option( self::OPTION ) === $record ? 'available' : 'storage_error';
	}

	public static function normalize( array $checksums ): array {
		if ( count( $checksums ) > 24000 ) {
			return array();
		}
		$files = array();
		foreach ( $checksums as $path => $digest ) {
			if ( ! is_string( $path ) || strlen( $path ) > 350 || ! is_string( $digest ) || ! preg_match( '/\A[a-f0-9]{32}\z/D', $digest ) ||
				( ! in_array( $path, self::ROOT_FILES, true ) && ! preg_match( '~\Awp-(?:admin|includes)/(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*\z~D', $path ) ) ) {
				continue;
			}
			$files[ $path ] = $digest;
		}
		ksort( $files, SORT_STRING );
		return $files;
	}

	public static function inspect( string $root, string $relative, string $expected ): array {
		$path = FileInspector::path( $root, $relative );
		if ( $path && ! file_exists( $path ) ) {
			return array( 'Missing File', '', array( 'reason' => 'core_file_missing' ) );
		}
		$file = FileInspector::open( $root, $relative );
		if ( ! is_resource( $file ) ) {
			return array( 'Unreadable', '', array( 'reason' => 'core_path_unreadable' ) );
		}
		try {
			$before = fstat( $file );
			if ( ! $before || $before['size'] > self::MAX_HASH_FILE ) {
				return array( 'Not Scanned', '', array( 'reason' => 'file_budget' ) );
			}
			$md5       = hash_init( 'md5' );
			$sha       = hash_init( 'sha256' );
			$remaining = self::MAX_HASH_FILE + 1;
			while ( ! feof( $file ) && $remaining > 0 ) {
				$chunk = fread( $file, min( 65536, $remaining ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Use bounded reads on the verified file handle.
				if ( $chunk === false || ( $chunk === '' && ! feof( $file ) ) ) {
					return array( 'Unreadable', '', array( 'reason' => 'read_failed' ) );
				}
				$remaining -= strlen( $chunk );
				hash_update( $md5, $chunk );
				hash_update( $sha, $chunk );
			}
			$after = fstat( $file );
			if ( ! $after || $remaining === 0 || $before['size'] !== self::MAX_HASH_FILE + 1 - $remaining || $before['mtime'] !== $after['mtime'] || $before['ctime'] !== $after['ctime'] ) {
				return array( 'Not Scanned', '', array( 'reason' => 'file_changed_during_read' ) );
			}
			$matched = hash_equals( $expected, hash_final( $md5 ) );
			return array(
				$matched ? 'Verified Original' : 'Modified File',
				hash_final( $sha ),
				array(
					'reason'    => $matched ? 'official_core_checksum_match' : 'official_core_checksum_mismatch',
					'algorithm' => 'MD5',
					'expected'  => $expected,
					'bytes'     => $before['size'],
				),
			);
		} finally {
			fclose( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the verified file handle.
		}
	}
}
