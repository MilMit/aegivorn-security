<?php

namespace Aegivorn\Security\Scan;

final class PluginHealth {
	private const ABANDONED_SECONDS = 63072000; // 730 days (2 years).

	/**
	 * Check WordPress.org plugin status for closed/removed or abandoned (>2 years unmaintained) plugins.
	 *
	 * @return array{slug:string,status:string,last_updated:string}
	 */
	public static function checkWordPressOrg( string $slug, ?array $apiData = null, ?int $now = null ): array {
		$empty = array(
			'slug'         => $slug,
			'status'       => 'unknown',
			'last_updated' => '',
		);
		if ( ! preg_match( '/\A[a-z0-9\-_]{1,100}\z/', $slug ) ) {
			return $empty;
		}
		if ( $apiData === null ) {
			$apiData = self::fetchInfo( $slug );
		}
		if ( $apiData === null ) {
			return $empty;
		}
		if ( ! empty( $apiData['error'] ) ) {
			return array(
				'slug'         => $slug,
				'status'       => 'closed_or_removed',
				'last_updated' => '',
			);
		}
		$updatedRaw = is_string( $apiData['last_updated'] ?? null ) ? $apiData['last_updated'] : '';
		$updatedTs  = $updatedRaw !== '' ? strtotime( $updatedRaw ) : false;
		$refNow     = $now ?? time();
		if ( $updatedTs !== false && ( $refNow - $updatedTs ) > self::ABANDONED_SECONDS ) {
			return array(
				'slug'         => $slug,
				'status'       => 'abandoned',
				'last_updated' => $updatedRaw,
			);
		}
		return array(
			'slug'         => $slug,
			'status'       => 'active',
			'last_updated' => $updatedRaw,
		);
	}

	private static function fetchInfo( string $slug ): ?array {
		if ( ! function_exists( 'wp_safe_remote_get' ) ) {
			return null;
		}
		$cacheKey = 'aegivorn_wporg_' . md5( $slug );
		$cached   = function_exists( 'get_transient' ) ? get_transient( $cacheKey ) : false;
		if ( is_array( $cached ) ) {
			return $cached;
		}
		$url      = 'https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&slug=' . rawurlencode( $slug );
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => 6,
				'user-agent'          => 'Aegivorn Security/' . ( defined( 'AEGIVORN_VERSION' ) ? AEGIVORN_VERSION : '1.0' ),
				'redirection'         => 0,
				'limit_response_size' => 1048576,
			)
		);
		if ( is_wp_error( $response ) ) {
			return null;
		}
		$code = wp_remote_retrieve_response_code( $response );
		if ( $code === 404 ) {
			return array( 'error' => 'Plugin not found.' );
		}
		if ( $code !== 200 ) {
			return null;
		}
		$decoded = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( is_array( $decoded ) && function_exists( 'set_transient' ) ) {
			set_transient( $cacheKey, $decoded, 43200 );
		}
		return is_array( $decoded ) ? $decoded : null;
	}
}
