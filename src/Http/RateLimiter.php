<?php

namespace Aegivorn\Security\Http;

use Aegivorn\Security\Database\Store;

final class RateLimiter {
	public function __construct( private readonly Store $storage ) {}

	/** Returns null when persistent state is unavailable, otherwise seconds before retry. */
	public function consume( string $scope, string $identity, int $limit, int $period ): ?int {
		$now    = time();
		$expiry = $now - ( $now % $period ) + $period;
		$key    = hash_hmac( 'sha256', $scope . ':' . $expiry . ':' . $identity, wp_salt( 'auth' ) );
		$db     = $this->storage->db;
		$table  = $this->storage->table( 'rate_limits' );
		$result = $db->query(
			$db->prepare(
				'INSERT INTO %i (bucket,hits,expires) VALUES (%s,1,%d) ON DUPLICATE KEY UPDATE hits=LEAST(hits+1,%d)',
				$table,
				$key,
				$expiry,
				$limit + 1
			)
		);
		if ( false === $result ) {
			return null;
		}
		$hits = $db->get_var( $db->prepare( 'SELECT hits FROM %i WHERE bucket=%s', $table, $key ) );
		return $hits === null ? null : ( (int) $hits > $limit ? max( 1, $expiry - $now ) : 0 );
	}

	/** Read-only check returning seconds before retry if the bucket already exceeds its limit. */
	public function blocked( string $scope, string $identity, int $limit, int $period ): int {
		$now    = time();
		$expiry = $now - ( $now % $period ) + $period;
		$key    = hash_hmac( 'sha256', $scope . ':' . $expiry . ':' . $identity, wp_salt( 'auth' ) );
		$db     = $this->storage->db;
		$hits   = $db->get_var( $db->prepare( 'SELECT hits FROM %i WHERE bucket=%s', $this->storage->table( 'rate_limits' ), $key ) );
		return $hits !== null && (int) $hits > $limit ? max( 1, $expiry - $now ) : 0;
	}
}
