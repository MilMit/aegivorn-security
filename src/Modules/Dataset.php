<?php

namespace Aegivorn\Security\Modules;

final class Dataset {
	private const OPTION = 'aegivorn_dataset';
	private const STATE  = 'aegivorn-dataset-state-v1';

	private static function bundled(): array {
		static $builtIn;
		if ( $builtIn === null ) {
			$file                    = dirname( __DIR__, 2 ) . '/resources/advisories.json';
			$builtIn                 = json_decode( file_get_contents( $file ), true, 12, JSON_THROW_ON_ERROR ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Read a bounded or bundled local file.
			$builtIn['digest']       = hash_file( 'sha256', $file );
			$builtIn['verification'] = 'bundled';
		}
		return $builtIn;
	}

	public static function get(): array {
		$saved = self::saved();
		if ( ( $saved['format'] ?? '' ) === self::STATE ) {
			$active = $saved['active'] ?? null;
			if ( $active === '' ) {
				return self::bundled();
			}
			$data = is_string( $active ) ? self::verify( $active ) : null;
			return $data === null ? self::bundled() + array( 'untrusted_active_release' => true ) : $data + array( 'imported' => (int) ( $saved['imported'] ?? 0 ) );
		}
		if ( $saved && ! defined( 'AEGIVORN_DATASET_PUBLIC_KEYS' ) && self::hasTrustedKeys() && self::valid( $saved ) ) {
			return array_replace( $saved, array( 'verification' => 'legacy-cached' ) );
		}
		return $saved ? self::bundled() + array( 'untrusted_active_release' => true ) : self::bundled();
	}

	private static function saved(): array {
		$saved = get_option( self::OPTION );
		return is_array( $saved ) ? $saved : array();
	}

	public static function highestVersion(): int {
		return self::highWater( self::saved() );
	}

	private static function highWater( array $saved ): int {
		return max( self::bundled()['version'], (int) ( $saved['highest'] ?? $saved['version'] ?? 0 ) );
	}

	public static function import( string $envelope ): bool {
		$saved = self::saved();
		$data  = self::verify( $envelope );
		if ( $data === null || $data['version'] <= self::highWater( $saved ) ) {
			return false;
		}
		$before = $saved['active'] ?? '';
		return update_option(
			self::OPTION,
			array(
				'format'            => self::STATE,
				'active'            => $envelope,
				'previous'          => is_string( $before ) && self::verify( $before ) !== null ? $before : '',
				'previous_imported' => (int) ( $saved['imported'] ?? 0 ),
				'highest'           => $data['version'],
				'imported'          => time(),
			),
			false
		);
	}

	public static function canRollback(): bool {
		$saved    = self::saved();
		$previous = $saved['previous'] ?? null;
		return ( $saved['format'] ?? '' ) === self::STATE && is_string( $previous ) &&
			( $previous === '' || self::verify( $previous ) !== null );
	}

	public static function rollback(): bool {
		if ( ! self::canRollback() ) {
			return false;
		}
		$saved             = self::saved();
		$saved['active']   = $saved['previous'];
		$saved['imported'] = (int) ( $saved['previous_imported'] ?? 0 );
		unset( $saved['previous'], $saved['previous_imported'] );
		return update_option( self::OPTION, $saved, false );
	}

	public static function hasTrustedKeys(): bool {
		return (bool) self::keys();
	}

	public static function signer( string $message, string $signature ): string {
		if ( strlen( $signature ) !== 64 || ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
			return '';
		}
		foreach ( self::keys() as $id => $key ) {
			if ( sodium_crypto_sign_verify_detached( $signature, $message, $key ) ) {
				return $id;
			}
		}
		return '';
	}

	private static function keys(): array {
		$config = defined( 'AEGIVORN_DATASET_PUBLIC_KEYS' ) ? AEGIVORN_DATASET_PUBLIC_KEYS :
			( defined( 'AEGIVORN_DATASET_PUBLIC_KEY' ) ? array( 'legacy' => AEGIVORN_DATASET_PUBLIC_KEY ) : array() );
		$keys   = array();
		if ( ! is_array( $config ) || count( $config ) > 8 ) {
			return $keys;
		}
		foreach ( $config as $id => $encoded ) {
			if ( ! is_string( $id ) || ! preg_match( '/\A[a-z][a-z0-9_-]{0,31}\z/D', $id ) || ! is_string( $encoded ) || strlen( $encoded ) !== 44 ) {
				continue;
			}
			$key = base64_decode( $encoded, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decode a configured public key.
			if ( is_string( $key ) && strlen( $key ) === 32 ) {
				$keys[ $id ] = $key;
			}
		}
		return $keys;
	}

	public static function preview( string $envelope ): ?array {
		$data = self::verify( $envelope );
		if ( $data === null ) {
			return null;
		}
		return array_intersect_key( $data, array_flip( array( 'version', 'date', 'source', 'license', 'digest', 'verification', 'pack_manifest', 'signing_key' ) ) ) + array(
			'eligible_for_import' => $data['version'] > self::highestVersion(),
			'advisory_count'      => count( $data['advisories'] ),
			'domain_count'        => count( $data['domains'] ),
			'hash_count'          => count( $data['hashes'] ),
		);
	}

	private static function verify( string $envelope ): ?array {
		if ( $envelope === '' || strlen( $envelope ) > 700000 ||
			! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
			return null;
		}
		// Avoid repeating verification when multiple modules read the same release in one request.
		static $lastEnvelope;
		static $lastData;
		if ( $lastEnvelope === $envelope ) {
			return $lastData;
		}
		$lastEnvelope = $envelope;
		$lastData     = null;
		try {
			$wrapper = json_decode( $envelope, true, 6, JSON_THROW_ON_ERROR );
			if ( ! is_array( $wrapper ) || count( $wrapper ) !== 2 ) {
				return null;
			}
			$body      = isset( $wrapper['payload'] ) && is_string( $wrapper['payload'] ) ? base64_decode( $wrapper['payload'], true ) : false; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decode binary protocol fields, without executing the result.
			$signature = isset( $wrapper['signature'] ) && is_string( $wrapper['signature'] ) ? base64_decode( $wrapper['signature'], true ) : false; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decode binary protocol fields, without executing the result.
			if ( ! is_string( $signature ) || strlen( $signature ) !== 64 || ! is_string( $body ) || strlen( $body ) > 500000 ) {
				return null;
			}
			$signer = self::signer( $body, $signature );
			if ( $signer === '' ) {
				return null;
			}
			$data = json_decode( $body, true, 12, JSON_THROW_ON_ERROR );
			if ( ! is_array( $data ) ) {
				return null;
			}
			if ( array_key_exists( 'manifest', $data ) ) {
				$data = self::unpack( $data );
			} elseif ( self::valid( $data ) ) {
				$data = array_intersect_key( $data, array_flip( array( 'version', 'date', 'source', 'license', 'advisories', 'domains', 'hashes' ) ) );
			} else {
				$data = null;
			}
			if ( $data === null ) {
				return null;
			}
			$data['digest']       = hash( 'sha256', $body );
			$data['verification'] = 'administrator-key';
			$data['signing_key']  = $signer;
			$lastData             = $data;
			return $lastData;
		} catch ( \JsonException | \SodiumException | \TypeError ) {
			return null;
		}
	}

	private static function unpack( array $pack ): ?array {
		$manifest = $pack['manifest'];
		if ( count( $pack ) !== 2 || ! is_array( $manifest ) || ! is_string( $pack['dataset_payload'] ?? null ) ||
			( $manifest['format'] ?? '' ) !== 'aegivorn-intelligence-pack' || ( $manifest['schema'] ?? null ) !== 1 || count( $manifest ) !== 9 ) {
			return null;
		}
		$minimum = $manifest['aegivorn_min'] ?? null;
		$maximum = $manifest['aegivorn_max_exclusive'] ?? null;
		foreach ( array( $minimum, $maximum ) as $version ) {
			if ( ! is_string( $version ) || ! preg_match( '/\A\d{1,5}\.\d{1,5}\.\d{1,5}(?:-(?:alpha|beta|rc)\.\d{1,5})?\z/iD', $version ) ) {
				return null;
			}
		}
		if ( version_compare( AEGIVORN_VERSION, $minimum, '<' ) || version_compare( AEGIVORN_VERSION, $maximum, '>=' ) ) {
			return null;
		}
		$bytes = base64_decode( $pack['dataset_payload'], true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decode bounded signed JSON data.
		$hash  = $manifest['dataset_sha256'] ?? null;
		if ( ! is_string( $bytes ) || ! is_string( $hash ) || ! hash_equals( hash( 'sha256', $bytes ), $hash ) ) {
			return null;
		}
		$data = json_decode( $bytes, true, 12, JSON_THROW_ON_ERROR );
		if ( ! is_array( $data ) || count( $data ) !== 7 || ! self::valid( $data ) ) {
			return null;
		}
		$metadata = array(
			'dataset_version' => 'version',
			'created'         => 'date',
			'source'          => 'source',
			'license'         => 'license',
		);
		foreach ( $metadata as $manifestKey => $dataKey ) {
			if ( ( $manifest[ $manifestKey ] ?? null ) !== $data[ $dataKey ] ) {
				return null;
			}
		}
		$data['pack_manifest'] = $manifest;
		return $data;
	}

	public static function valid( array $data ): bool {
		foreach ( array( 'source', 'license', 'date' ) as $metadata ) {
			if ( ! isset( $data[ $metadata ] ) || ! is_string( $data[ $metadata ] ) || strlen( $data[ $metadata ] ) > 200 || trim( $data[ $metadata ] ) === '' ) {
				return false;
			}
		}
		if ( ! preg_match( '/\A(\d{4})-(\d{2})-(\d{2})\z/D', $data['date'], $date ) || ! checkdate( (int) $date[2], (int) $date[3], (int) $date[1] ) ||
			! isset( $data['version'] ) || ! is_int( $data['version'] ) || $data['version'] < 1 ) {
			return false;
		}
		foreach ( array( 'advisories', 'domains', 'hashes' ) as $collection ) {
			if ( ! isset( $data[ $collection ] ) || ! is_array( $data[ $collection ] ) || count( $data[ $collection ] ) > 5000 ) {
				return false;
			}
		}
		if ( ! array_is_list( $data['advisories'] ) || ! array_is_list( $data['domains'] ) ) {
			return false;
		}
		foreach ( $data['advisories'] as $record ) {
			if ( ! is_array( $record ) || count( $record ) !== 6 ) {
				return false;
			}
			foreach ( array( 'id', 'product', 'from', 'fixed', 'severity', 'url' ) as $field ) {
				if ( ! isset( $record[ $field ] ) || ! is_string( $record[ $field ] ) || strlen( $record[ $field ] ) > 300 ) {
					return false;
				}
			}
			if ( ! preg_match( '~\A(?:core:wordpress|php:php|(?:plugin|mu|theme):[a-zA-Z0-9._/-]{1,190})\z~D', $record['product'] ) ||
				! preg_match( '/\A[A-Za-z0-9_.-]{1,80}\z/D', $record['id'] ) ||
				! preg_match( '/\A\d+(?:\.\d+){1,3}\z/D', $record['from'] ) || ! preg_match( '/\A\d+(?:\.\d+){1,3}\z/D', $record['fixed'] ) ||
				! version_compare( $record['from'], $record['fixed'], '<' ) ||
				! str_starts_with( $record['url'], 'https://' ) || ! filter_var( $record['url'], FILTER_VALIDATE_URL ) ||
				! in_array( $record['severity'], array( 'low', 'medium', 'high', 'critical' ), true ) ) {
				return false;
			}
		}
		foreach ( $data['domains'] as $domain ) {
			if ( ! is_string( $domain ) || ! preg_match( '/\A[a-z0-9.-]{3,253}\z/D', $domain ) || ! filter_var( $domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME ) ) {
				return false;
			}
		}
		foreach ( $data['hashes'] as $digest => $id ) {
			if ( ! is_string( $digest ) || ! preg_match( '/\A[a-f0-9]{64}\z/D', $digest ) ||
				! is_string( $id ) || ! preg_match( '/\A[a-zA-Z0-9_.-]{1,80}\z/D', $id ) ) {
				return false;
			}
		}
		return true;
	}

	public static function applies( array $record, string $product, string $version ): bool {
		if ( preg_match( '/\A[0-9]+\.[0-9]+\z/D', $version ) ) {
			$version .= '.0';
		}
		return $record['product'] === $product && version_compare( $version, $record['from'], '>=' ) && version_compare( $version, $record['fixed'], '<' );
	}
}
