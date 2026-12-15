<?php

namespace Aegivorn\Security\Network;

use Aegivorn\Security\Database\Store;

final class AlertDelivery {
	public const OPTION = 'aegivorn_alert_delivery';

	public function __construct( private readonly Store $storage ) {}

	public static function state(): array {
		$saved = get_option( self::OPTION, array() );
		return is_array( $saved ) ? $saved : array();
	}

	public function run( int $now ): void {
		$this->storage->synchronized(
			'alert-delivery',
			function () use ( $now ): void {
				$state = self::state();
				if ( ( $state['status'] ?? '' ) !== 'pending' ) {
					$state = $this->queue( $now, (int) ( $state['end'] ?? 0 ) );
				}
				if ( ! $state ) {
					return;
				}
				if ( $state['end'] <= $now - DAY_IN_SECONDS || $state['tries'] >= 3 ) {
					$state['status'] = $state['tries'] >= 3 ? 'failed' : 'expired';
					update_option( self::OPTION, $state, false );
					return;
				}
				if ( ChecksumRefresh::mode() !== 'wordpress' || $state['next'] > $now ) {
					return;
				}

				++$state['tries'];
				$state['next'] = $now + HOUR_IN_SECONDS * ( 2 ** ( $state['tries'] - 1 ) );
				if ( ! update_option( self::OPTION, $state, false ) ) {
					return;
				}
				$sent = wp_mail(
					get_option( 'admin_email' ),
					__( 'Aegivorn critical security activity', 'aegivorn-security' ),
					sprintf(
						/* translators: %1$s: number of security events, %2$s and %3$s: UTC period boundaries. */
						__( '%1$s critical events from %2$s to %3$s. Sign in to Aegivorn Security Center to review them.', 'aegivorn-security' ),
						number_format_i18n( $state['count'] ),
						gmdate( DATE_ATOM, $state['start'] ),
						gmdate( DATE_ATOM, $state['end'] )
					)
				);
				if ( $sent || $state['tries'] >= 3 ) {
					$state['status'] = $sent ? 'accepted' : 'failed';
					update_option( self::OPTION, $state, false );
				}
				if ( $sent ) {
					update_option( 'aegivorn_last_alert', $state['end'], false );
				}
			}
		);
	}

	private function queue( int $now, int $previousEnd ): array {
		$start = max( $now - DAY_IN_SECONDS, $previousEnd, (int) get_option( 'aegivorn_last_alert' ) );
		$db    = $this->storage->db;
		$count = (int) $db->get_var(
			$db->prepare(
				"SELECT COUNT(*) FROM %i WHERE severity='critical' AND created >= %d AND created < %d",
				$this->storage->table( 'events' ),
				$start,
				$now
			)
		);
		if ( $count === 0 ) {
			return array();
		}
		$state = array(
			'status' => 'pending',
			'start'  => $start,
			'end'    => $now,
			'count'  => $count,
			'tries'  => 0,
			'next'   => $now,
		);
		return update_option( self::OPTION, $state, false ) ? $state : array();
	}
}
