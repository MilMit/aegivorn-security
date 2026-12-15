<?php

namespace Aegivorn\Security\Network;

use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Modules\Dataset;

final class GitHubFeed {
	public const HOOK   = 'aegivorn_github_feed_tick';
	public const OPTION = 'aegivorn_github_feed';
	private const ASSET = 'vulnerabilities.agip';

	public function __construct( private readonly Store $storage ) {}

	public static function repository(): string {
		$repo = defined( 'AEGIVORN_FEED_REPOSITORY' ) ? AEGIVORN_FEED_REPOSITORY : '';
		return is_string( $repo ) && preg_match( '~\A[A-Za-z0-9][A-Za-z0-9-]{0,38}/aegivorn-intelligence\z~D', $repo ) ? $repo : '';
	}

	private static function enabled(): bool {
		return self::repository() !== '' && ! Settings::safeMode() && ChecksumRefresh::mode() === 'wordpress' &&
			extension_loaded( 'sodium' ) && Dataset::hasTrustedKeys();
	}

	public static function state(): array {
		$state = get_option( self::OPTION );
		return is_array( $state ) && ( $state['repository'] ?? '' ) === self::repository() ? $state : array();
	}

	public function schedule(): void {
		if ( self::enabled() && ! wp_next_scheduled( self::HOOK ) ) {
			wp_schedule_single_event( max( time() + wp_rand( 300, 1800 ), (int) ( self::state()['next'] ?? 0 ) ), self::HOOK );
		}
	}

	public function run(): bool {
		if ( ! self::enabled() ) {
			return false;
		}
		return $this->storage->synchronized(
			'github-feed',
			function (): bool {
				$state = self::state();
				$now   = time();
				if ( (int) ( $state['next'] ?? 0 ) > $now || ! self::enabled() ) {
					return false;
				}
				$state['repository'] = self::repository();
				$state['attempted']  = $now;
				$state['failures']   = min( 6, 1 + (int) ( $state['failures'] ?? 0 ) );
				$state['status']     = 'interrupted';
				$state['next']       = $now + 300 * ( 2 ** $state['failures'] ) + wp_rand( 0, 300 );
				if ( ! update_option( self::OPTION, $state, false ) ) {
					return false;
				}
				try {
					$state['status']   = $this->refresh();
					$state['success']  = time();
					$state['next']     = time() + DAY_IN_SECONDS + wp_rand( 0, 1800 );
					$state['failures'] = 0;
				} catch ( \RuntimeException | \JsonException $error ) {
					$state['status'] = $error instanceof \JsonException ? 'invalid_metadata' : $error->getMessage();
					if ( $state['status'] === 'rate_limited' ) {
						$state['next'] = max( $state['next'], time() + HOUR_IN_SECONDS + wp_rand( 0, 900 ) );
					}
				}
				update_option( self::OPTION, $state, false );
				return in_array( $state['status'], array( 'installed', 'up_to_date' ), true );
			}
		) === true;
	}

	private function refresh(): string {
		$repo = self::repository();
		$data = json_decode( self::request( 'https://api.github.com/repos/' . $repo . '/releases/latest', 65536 ), true, 12, JSON_THROW_ON_ERROR );
		$tag  = $data['tag_name'] ?? null;
		if ( ! is_string( $tag ) || ! preg_match( '/\Afeed-v([1-9][0-9]{0,9})\z/D', $tag, $match ) ||
			( $data['draft'] ?? null ) !== false || ( $data['prerelease'] ?? null ) !== false ) {
			throw new \RuntimeException( 'invalid_release' );
		}
		if ( (int) $match[1] <= Dataset::highestVersion() ) {
			return 'up_to_date';
		}
		$base      = 'https://github.com/' . $repo . '/releases/download/' . $tag . '/';
		$body      = self::request( $base . 'manifest.json', 8192 );
		$signature = base64_decode( trim( self::request( $base . 'manifest.sig', 128 ) ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decode a detached signature.
		$signer    = is_string( $signature ) ? Dataset::signer( $body, $signature ) : '';
		if ( $signer === '' ) {
			throw new \RuntimeException( 'untrusted_manifest' );
		}
		$manifest = json_decode( $body, true, 6, JSON_THROW_ON_ERROR );
		if ( ! is_array( $manifest ) || ( $manifest['schema'] ?? null ) !== 1 || ( $manifest['tag'] ?? null ) !== $tag ||
			( $manifest['version'] ?? null ) !== (int) $match[1] || ( $manifest['asset'] ?? null ) !== self::ASSET ||
			! is_int( $manifest['size'] ?? null ) || $manifest['size'] < 1 || $manifest['size'] > 700000 ||
			! is_string( $manifest['sha256'] ?? null ) || ! preg_match( '/\A[a-f0-9]{64}\z/D', $manifest['sha256'] ) ) {
			throw new \RuntimeException( 'invalid_manifest' );
		}
		$pack = self::request( $base . self::ASSET, $manifest['size'] );
		if ( strlen( $pack ) !== $manifest['size'] || ! hash_equals( $manifest['sha256'], hash( 'sha256', $pack ) ) ) {
			throw new \RuntimeException( 'checksum_mismatch' );
		}
		$preview = Dataset::preview( $pack );
		if ( ! isset( $preview['pack_manifest'] ) || $preview['version'] !== $manifest['version'] || $preview['signing_key'] !== $signer ) {
			throw new \RuntimeException( 'untrusted_pack' );
		}
		if ( ! $this->storage->synchronized( 'dataset', static fn () => self::enabled() && Dataset::import( $pack ) ) ) {
			throw new \RuntimeException( 'import_rejected' );
		}
		return 'installed';
	}

	private static function request( string $url, int $limit ): string {
		for ( $hop = 0; $hop < 2; ++$hop ) {
			if ( ! self::enabled() ) {
				throw new \RuntimeException( 'offline' );
			}
			$response = wp_safe_remote_get(
				$url,
				array(
					'timeout'             => 6,
					'redirection'         => 0,
					'limit_response_size' => $limit + 1,
					'user-agent'          => 'Aegivorn-Feed',
				)
			);
			if ( is_wp_error( $response ) ) {
				throw new \RuntimeException( 'unreachable' );
			}
			$status = wp_remote_retrieve_response_code( $response );
			if ( $status === 429 || ( $status === 403 && wp_remote_retrieve_header( $response, 'x-ratelimit-remaining' ) === '0' ) ) {
				throw new \RuntimeException( 'rate_limited' );
			}
			if ( $status === 200 ) {
				$body = wp_remote_retrieve_body( $response );
				if ( $body === '' || strlen( $body ) > $limit ) {
					throw new \RuntimeException( 'invalid_size' );
				}
				return $body;
			}
			$location = wp_remote_retrieve_header( $response, 'location' );
			if ( $hop !== 0 || ! str_starts_with( $url, 'https://github.com/' ) || ! in_array( $status, array( 301, 302, 307, 308 ), true ) ||
				! is_string( $location ) || strlen( $location ) > 4096 ||
				! preg_match( '~\Ahttps://release-assets\.githubusercontent\.com/~D', $location ) ) {
				throw new \RuntimeException( 'unexpected_response' );
			}
			$url = $location;
		}
		throw new \RuntimeException( 'unexpected_response' );
	}
}
