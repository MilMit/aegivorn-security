<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Database\Store;

/**
 * Simulates the impact of switching from Monitor mode to Balanced or Strict
 * using real logged events from the last 24-72 hours.
 */
final class ShadowSimulator {
	public static function analyze( Store $storage, int $hours = 72 ): array {
		$hours = max( 1, min( 168, $hours ) );
		$since = time() - ( $hours * HOUR_IN_SECONDS );
		$table = $storage->table( 'events' );
		$db    = $storage->db;

		$rows = $db->get_results(
			$db->prepare(
				'SELECT module, reason, severity, outcome, COUNT(*) AS hits FROM %i WHERE created >= %d AND outcome IN (%s, %s) GROUP BY module, reason, severity, outcome ORDER BY hits DESC LIMIT 40',
				$table,
				$since,
				'log',
				'monitor'
			),
			ARRAY_A
		);

		$balancedWouldBlock = array();
		$strictWouldBlock   = array();
		$totalBalancedHits  = 0;
		$totalStrictHits    = 0;

		foreach ( is_array( $rows ) ? $rows : array() as $row ) {
			$hits = (int) ( $row['hits'] ?? 0 );
			$sev  = strtolower( (string) ( $row['severity'] ?? 'low' ) );
			$item = array(
				'category'   => (string) ( $row['module'] ?? '' ),
				'event_type' => (string) ( $row['reason'] ?? '' ),
				'severity'   => $sev,
				'hits'       => $hits,
			);
			if ( in_array( $sev, array( 'high', 'critical' ), true ) ) {
				$balancedWouldBlock[] = $item;
				$totalBalancedHits   += $hits;
			}
			if ( in_array( $sev, array( 'medium', 'high', 'critical' ), true ) ) {
				$strictWouldBlock[] = $item;
				$totalStrictHits   += $hits;
			}
		}

		return array(
			'window_hours'         => $hours,
			'since_utc'            => gmdate( 'Y-m-d H:i:s', $since ),
			'balanced_would_block' => $balancedWouldBlock,
			'strict_would_block'   => $strictWouldBlock,
			'balanced_total_hits'  => $totalBalancedHits,
			'strict_total_hits'    => $totalStrictHits,
		);
	}
}
