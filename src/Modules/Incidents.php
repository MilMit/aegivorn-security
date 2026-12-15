<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Database\Store;

final class Incidents {
	public function __construct( private readonly Store $store ) {}

	public function correlate( int $now ): void {
		$db     = $this->store->db;
		$recent = $db->get_results(
			$db->prepare(
				"SELECT id,created,actor,source,module,reason FROM %i WHERE created>=%d AND
				(reason IN ('login_failed','login_rate','registration_rate','rest_auth_denied','privileged_login','account_created','role_set','role_added','role_removed')
				OR (module='firewall' AND outcome='reject')) ORDER BY id DESC LIMIT 2000",
				$this->store->table( 'events' ),
				$now - 3600
			),
			ARRAY_A
		) ?: array();
		$groups = array();
		foreach ( $recent as $event ) {
			$subject = $event['source'] !== '' ? 'source:' . $event['source'] : 'user:' . $event['actor'];
			if ( $subject !== 'user:0' ) {
				$groups[ $subject ][ $event['module'] ][] = (int) $event['id'];
			}
		}
		$table = $this->store->table( 'incidents' );
		foreach ( $groups as $subject => $modules ) {
			$events = array_merge( ...array_values( $modules ) );
			if ( count( $modules ) < 2 || count( $events ) < 3 ) {
				continue;
			}
			sort( $events, SORT_NUMERIC );
			$ids         = implode( ',', array_slice( $events, -50 ) );
			$fingerprint = hash( 'sha256', $subject . ':' . gmdate( 'Ym', $now ) );
			$db->query(
				$db->prepare(
					"INSERT INTO %i (fingerprint,first_seen,last_seen,last_event,status,evidence) VALUES (%s,%d,%d,%d,'open',%s)
				ON DUPLICATE KEY UPDATE
				evidence=IF(last_event<%d,%s,evidence),last_seen=IF(last_event<%d,%d,last_seen),last_event=GREATEST(last_event,%d)",
					$table,
					$fingerprint,
					$now,
					$now,
					end( $events ),
					$ids,
					end( $events ),
					$ids,
					end( $events ),
					$now,
					end( $events )
				)
			);
		}
		$db->query( $db->prepare( 'DELETE FROM %i WHERE last_seen<%d ORDER BY last_seen LIMIT 200', $table, $now - 30 * DAY_IN_SECONDS ) );
	}

	public function recent(): array {
		$db = $this->store->db;
		return $db->get_results(
			$db->prepare(
				'SELECT id,last_seen,status,evidence FROM %i ORDER BY last_seen DESC,id DESC LIMIT 50',
				$this->store->table( 'incidents' )
			),
			ARRAY_A
		) ?: array();
	}

	public function update( int $id, string $status ): bool {
		if ( ! in_array( $status, array( 'open', 'investigating', 'contained', 'resolved', 'false_positive', 'archived' ), true ) ) {
			return false;
		}
		return $this->store->db->update( $this->store->table( 'incidents' ), array( 'status' => $status ), array( 'id' => $id ), array( '%s' ), array( '%d' ) ) === 1;
	}

	public function evidence( int $id ): array {
		$db  = $this->store->db;
		$ids = $db->get_var( $db->prepare( 'SELECT evidence FROM %i WHERE id=%d', $this->store->table( 'incidents' ), $id ) );
		if ( ! is_string( $ids ) || ! preg_match( '/\A\d+(?:,\d+){0,49}\z/D', $ids ) ) {
			return array();
		}
		// Only integer identifiers obtained from a local incident row are interpolated.
		return $db->get_results( $db->prepare( "SELECT * FROM %i WHERE id IN ($ids) ORDER BY id DESC", $this->store->table( 'events' ) ), ARRAY_A ) ?: array();
	}
}
