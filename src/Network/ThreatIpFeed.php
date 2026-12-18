<?php

namespace Aegivorn\Security\Network;

use Aegivorn\Security\Core\Settings;

/** Syncs and evaluates free public threat IP feeds (Spamhaus DROP, Blocklist.de) and optional AbuseIPDB. */
final class ThreatIpFeed {
	public const OPTION       = 'aegivorn_threat_ips';
	public const LAST_SYNC    = 'aegivorn_last_threat_feed';
	private const MAX_ENTRIES = 2500;

	public static function cached(): array {
		if ( ! function_exists( 'get_option' ) ) {
			return array();
		}
		$saved = get_option( self::OPTION, array() );
		return is_array( $saved ) ? $saved : array();
	}

	public static function sync( array $settings ): array {
		$prev    = self::cached();
		$prevSrc = is_array( $prev['sources'] ?? null ) ? $prev['sources'] : array();
		if ( ChecksumRefresh::mode() !== 'wordpress' || ! function_exists( 'wp_safe_remote_get' ) ) {
			return array(
				'ok'      => false,
				'status'  => 'offline',
				'count'   => self::totalCount( $prev ),
				'sources' => $prevSrc,
			);
		}
		$now     = time();
		$sources = array();
		$urls    = array(
			'spamhaus_drop' => 'https://www.spamhaus.org/drop/drop.txt',
			'blocklist_de'  => 'https://lists.blocklist.de/lists/all.txt',
		);
		foreach ( $urls as $sid => $url ) {
			$resp = wp_safe_remote_get( $url, array( 'timeout' => 8 ) );
			if ( is_wp_error( $resp ) ) {
				$sources[ $sid ] = self::processSourceResponse( $sid, null, '', $prevSrc[ $sid ] ?? null, $now, true, $resp->get_error_message() );
			} else {
				$sources[ $sid ] = self::processSourceResponse(
					$sid,
					(int) wp_remote_retrieve_response_code( $resp ),
					(string) wp_remote_retrieve_body( $resp ),
					$prevSrc[ $sid ] ?? null,
					$now
				);
			}
		}

		$abuseKey = trim( (string) ( $settings['abuseipdb_api_key'] ?? '' ) );
		if ( $abuseKey !== '' ) {
			$conf = max( 50, min( 100, (int) ( $settings['abuseipdb_min_confidence'] ?? 90 ) ) );
			$resp = wp_safe_remote_get(
				'https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=' . $conf . '&limit=1000',
				array(
					'timeout' => 8,
					'headers' => array(
						'Key'    => $abuseKey,
						'Accept' => 'application/json',
					),
				)
			);
			if ( is_wp_error( $resp ) ) {
				$sources['abuseipdb'] = self::processSourceResponse( 'abuseipdb', null, '', $prevSrc['abuseipdb'] ?? null, $now, true, $resp->get_error_message() );
			} else {
				$sources['abuseipdb'] = self::processSourceResponse(
					'abuseipdb',
					(int) wp_remote_retrieve_response_code( $resp ),
					(string) wp_remote_retrieve_body( $resp ),
					$prevSrc['abuseipdb'] ?? null,
					$now
				);
			}
		}

		$merged = self::mergeSources( $sources, $now );
		update_option( self::OPTION, $merged, false );
		if ( $merged['status'] !== 'failed' ) {
			update_option( self::LAST_SYNC, $now, false );
		}
		return array(
			'ok'      => $merged['status'] !== 'failed',
			'status'  => $merged['status'],
			'count'   => $merged['count'],
			'sources' => $merged['sources'],
		);
	}

	/** Evaluate one source HTTP response, preserving prior healthy data on error or invalid payload. */
	public static function processSourceResponse( string $sourceId, ?int $httpCode, string $body, ?array $prevSource, int $now, bool $isWpError = false, string $errMsg = '' ): array {
		$prevExact   = is_array( $prevSource['exact'] ?? null ) ? $prevSource['exact'] : array();
		$prevCidrs   = is_array( $prevSource['cidrs'] ?? null ) ? $prevSource['cidrs'] : array();
		$prevSuccess = (int) ( $prevSource['last_success'] ?? 0 );

		if ( $isWpError || $httpCode === null || $httpCode < 200 || $httpCode >= 300 ) {
			return array(
				'last_attempt' => $now,
				'last_success' => $prevSuccess,
				'status'       => 'error',
				'error'        => $errMsg !== '' ? $errMsg : ( $httpCode !== null ? 'HTTP ' . $httpCode : 'connection_error' ),
				'count'        => count( $prevExact ) + count( $prevCidrs ),
				'exact'        => $prevExact,
				'cidrs'        => $prevCidrs,
			);
		}

		$exact = array();
		$cidrs = array();
		if ( $sourceId === 'abuseipdb' ) {
			$json = json_decode( $body, true );
			if ( ! is_array( $json ) || ! array_key_exists( 'data', $json ) || ! is_array( $json['data'] ) ) {
				return array(
					'last_attempt' => $now,
					'last_success' => $prevSuccess,
					'status'       => 'invalid',
					'error'        => 'invalid_json',
					'count'        => count( $prevExact ) + count( $prevCidrs ),
					'exact'        => $prevExact,
					'cidrs'        => $prevCidrs,
				);
			}
			foreach ( $json['data'] as $row ) {
				$ip = is_array( $row ) && is_string( $row['ipAddress'] ?? null ) ? trim( $row['ipAddress'] ) : '';
				if ( $ip !== '' && filter_var( $ip, FILTER_VALIDATE_IP ) !== false && count( $exact ) < self::MAX_ENTRIES ) {
					$exact[ strtolower( $ip ) ] = true;
				}
			}
			$status = ( $exact === array() && $json['data'] === array() ) ? 'empty' : ( $exact === array() ? 'invalid' : 'ok' );
		} else {
			$trimmed = trim( $body );
			if ( $trimmed === '' ) {
				$status = 'empty';
			} else {
				self::parseLines( $body, $exact, $cidrs );
				$hasContent = false;
				foreach ( preg_split( '/\R+/', $trimmed, -1, PREG_SPLIT_NO_EMPTY ) ?: array() as $ln ) {
					$clean = trim( explode( ';', explode( '#', $ln, 2 )[0], 2 )[0] );
					if ( $clean !== '' ) {
						$hasContent = true;
						break;
					}
				}
				if ( $exact === array() && $cidrs === array() ) {
					$status = $hasContent ? 'invalid' : 'empty';
				} else {
					$status = 'ok';
				}
			}
		}

		if ( $status === 'invalid' ) {
			return array(
				'last_attempt' => $now,
				'last_success' => $prevSuccess,
				'status'       => 'invalid',
				'error'        => 'invalid_payload',
				'count'        => count( $prevExact ) + count( $prevCidrs ),
				'exact'        => $prevExact,
				'cidrs'        => $prevCidrs,
			);
		}

		return array(
			'last_attempt' => $now,
			'last_success' => $now,
			'status'       => $status,
			'error'        => '',
			'count'        => count( $exact ) + count( $cidrs ),
			'exact'        => $exact,
			'cidrs'        => $cidrs,
		);
	}

	/** Merge per-source results into the cached feed option and compute overall status (ok|partial|failed). */
	public static function mergeSources( array $sources, int $now ): array {
		$exact   = array();
		$cidrs   = array();
		$okCount = 0;
		$failed  = 0;
		foreach ( $sources as $src ) {
			$st = (string) ( $src['status'] ?? 'error' );
			if ( in_array( $st, array( 'ok', 'empty' ), true ) ) {
				++$okCount;
			} else {
				++$failed;
			}
			foreach ( (array) ( $src['exact'] ?? array() ) as $ip => $flag ) {
				if ( $flag && count( $exact ) < self::MAX_ENTRIES ) {
					$exact[ (string) $ip ] = true;
				}
			}
			foreach ( (array) ( $src['cidrs'] ?? array() ) as $cidr ) {
				if ( is_string( $cidr ) && count( $cidrs ) < 1000 ) {
					$cidrs[] = $cidr;
				}
			}
		}
		$cidrs  = array_values( array_unique( $cidrs ) );
		$status = $okCount === 0 ? 'failed' : ( $failed > 0 ? 'partial' : 'ok' );
		$prev   = self::cached();
		return array(
			'exact'        => $exact,
			'cidrs'        => $cidrs,
			'sources'      => $sources,
			'status'       => $status,
			'count'        => count( $exact ) + count( $cidrs ),
			'last_attempt' => $now,
			'updated'      => $okCount > 0 ? $now : (int) ( $prev['updated'] ?? 0 ),
		);
	}

	private static function totalCount( array $data ): int {
		return count( is_array( $data['exact'] ?? null ) ? $data['exact'] : array() )
			+ count( is_array( $data['cidrs'] ?? null ) ? $data['cidrs'] : array() );
	}

	public static function parseLines( string $body, array &$exact, array &$cidrs ): void {
		foreach ( preg_split( '/\R+/', $body, -1, PREG_SPLIT_NO_EMPTY ) ?: array() as $line ) {
			if ( count( $exact ) + count( $cidrs ) >= self::MAX_ENTRIES ) {
				break;
			}
			$line = trim( explode( ';', explode( '#', $line, 2 )[0], 2 )[0] );
			if ( $line === '' ) {
				continue;
			}
			if ( str_contains( $line, '/' ) ) {
				[$net, $bits] = explode( '/', $line, 2 );
				$packed       = inet_pton( trim( $net ) );
				if ( $packed !== false && ctype_digit( trim( $bits ) ) && (int) trim( $bits ) <= strlen( $packed ) * 8 ) {
					$cidrs[] = strtolower( inet_ntop( $packed ) . '/' . (int) trim( $bits ) );
				}
			} elseif ( filter_var( $line, FILTER_VALIDATE_IP ) !== false ) {
				$exact[ strtolower( $line ) ] = true;
			}
		}
	}

	public static function isBlocked( string $ip, ?array $cached = null ): bool {
		if ( $ip === '' || filter_var( $ip, FILTER_VALIDATE_IP ) === false ) {
			return false;
		}
		$data = $cached ?? self::cached();
		if ( ! $data ) {
			return false;
		}
		$norm = strtolower( $ip );
		if ( ! empty( $data['exact'][ $norm ] ) ) {
			return true;
		}
		$cidrs = is_array( $data['cidrs'] ?? null ) ? $data['cidrs'] : array();
		return $cidrs !== array() && Settings::adminIpAllowed( $ip, implode( "\n", $cidrs ) );
	}
}
