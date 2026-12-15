<?php

namespace Aegivorn\Security\Network;

use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Scan\CoreChecksums;

final class ChecksumRefresh {
	public const HOOK   = 'aegivorn_refresh_checksums';
	public const OPTION = 'aegivorn_checksum_worker';
	public const MODE   = 'aegivorn_network_mode';
	public const MODES  = array( 'wordpress', 'offline', 'air_gapped' );
	private const RETRY = array( 'timeout', 'dns', 'unreachable', 'rate_limited' );

	public function __construct( private readonly Store $storage ) {}

	public static function mode(): string {
		$mode = get_option( self::MODE, 'wordpress' );
		return in_array( $mode, self::MODES, true ) ? $mode : 'offline';
	}

	public static function state(): array {
		$saved = get_option( self::OPTION, array() );
		return is_array( $saved ) ? $saved : array();
	}

	public function setMode( string $mode ): bool {
		if ( ! in_array( $mode, self::MODES, true ) ) {
			return false;
		}
		return $this->storage->synchronized(
			'core-manifest',
			static function () use ( $mode ): bool {
				if ( ! update_option( self::MODE, $mode, false ) && self::mode() !== $mode ) {
					return false;
				}
				if ( $mode !== 'wordpress' ) {
					wp_clear_scheduled_hook( self::HOOK );
					wp_clear_scheduled_hook( GitHubFeed::HOOK );
					$state = self::state();
					if ( ! empty( $state['next'] ) ) {
						$state['next']   = 0;
						$state['status'] = 'disabled';
						update_option( self::OPTION, $state, false );
					}
				}
				return true;
			}
		);
	}

	public function enqueue(): bool {
		return $this->storage->synchronized(
			'core-manifest',
			static function (): bool {
				if ( self::mode() !== 'wordpress' ) {
					return false;
				}
				$state = self::state();
				if ( ! empty( $state['next'] ) ) {
					return true;
				}
				$state = array(
					'release'   => CoreChecksums::release(),
					'status'    => 'queued',
					'next'      => max( time(), (int) ( $state['attempted'] ?? 0 ) + 60 ),
					'tries'     => 0,
					'attempted' => (int) ( $state['attempted'] ?? 0 ),
				);
				if ( ! update_option( self::OPTION, $state, false ) ) {
					return false;
				}
				// Explicit WP-CLI runs can also process a queued job if Cron is unavailable.
				wp_schedule_single_event( $state['next'], self::HOOK );
				return true;
			}
		);
	}

	public function run(): bool {
		return $this->storage->synchronized(
			'core-manifest',
			static function (): bool {
				$state = self::state();
				$now   = time();
				if ( self::mode() !== 'wordpress' || empty( $state['next'] ) || $state['next'] > $now ) {
					return false;
				}
				$state['next'] = 0;
				if ( $state['release'] !== CoreChecksums::release() ) {
					$state['status'] = 'release_changed';
					update_option( self::OPTION, $state, false );
					wp_clear_scheduled_hook( self::HOOK );
					return false;
				}

				++$state['tries'];
				$state['attempted'] = $now;
				$state['status']    = 'interrupted';
				if ( $state['tries'] < 3 ) {
					$state['next'] = $now + 300 * ( 2 ** ( $state['tries'] - 1 ) ) + wp_rand( 0, 60 );
				}
				if ( ! update_option( self::OPTION, $state, false ) ) {
					return false;
				}
				wp_clear_scheduled_hook( self::HOOK );
				if ( $state['next'] ) {
					wp_schedule_single_event( $state['next'], self::HOOK );
				}

				$state['status'] = CoreChecksums::refresh();
				if ( ! in_array( $state['status'], self::RETRY, true ) ) {
					$state['next'] = 0;
					wp_clear_scheduled_hook( self::HOOK );
				}
				update_option( self::OPTION, $state, false );
				return $state['status'] === 'available';
			}
		);
	}
}
