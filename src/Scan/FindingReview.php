<?php

namespace Aegivorn\Security\Scan;

use Aegivorn\Security\Database\Store;

final class FindingReview {
	public const STATES = array( 'reviewing', 'confirmed', 'false_positive', 'ignored', 'reopened' );

	public function __construct( private readonly Store $storage ) {}

	public static function reviewableClass( string $classification ): bool {
		return in_array( $classification, array( 'Matched Hash', 'Suspicious', 'Review Content' ), true );
	}

	public static function eligible( array $finding ): bool {
		return self::reviewableClass( $finding['classification'] ) &&
			preg_match( '/\A[a-f0-9]{64}\z/D', $finding['digest'] ) === 1;
	}

	public static function intelligenceReport( array $finding, string $kind ): ?array {
		if ( ! self::eligible( $finding ) || ! in_array( $kind, array( 'possible-malware', 'false-positive' ), true ) ) {
			return null;
		}
		return array(
			'schema' => 1,
			'kind'   => $kind,
			'sha256' => $finding['digest'],
		);
	}

	private static function key( array $finding ): string {
		$details  = json_decode( $finding['details'], true );
		$detector = $details['detector'] ?? 'legacy-' . $finding['job_id'];
		return 'finding:' . $finding['fingerprint'] . ':' . $finding['digest'] . ':' . $finding['classification'] . ':' . $detector;
	}

	public function status( array $finding ): string {
		$row = $this->storage->state( self::key( $finding ) );
		if ( ! $row || (int) $row['expires'] <= time() ) {
			return 'new';
		}
		$state = json_decode( $row['value'], true );
		return in_array( $state, self::STATES, true ) ? $state : 'new';
	}

	public function save( array $finding, string $next ): bool {
		if ( ! self::eligible( $finding ) || ! in_array( $next, self::STATES, true ) ) {
			return false;
		}
		$key   = self::key( $finding );
		$old   = $this->storage->state( $key );
		$now   = time();
		$ttl   = $next === 'ignored' ? DAY_IN_SECONDS : 30 * DAY_IN_SECONDS;
		$value = wp_json_encode( $next );
		if ( $old && (int) $old['expires'] > $now && $old['value'] === $value ) {
			return true;
		}
		return $this->storage->changeState( $key, $old, $value, $now + $ttl );
	}
}
