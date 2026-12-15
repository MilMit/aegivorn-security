<?php

namespace Aegivorn\Security\Core;

use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Firewall\Traffic;
use Aegivorn\Security\Scan\Jobs;
use Aegivorn\Security\Modules\Incidents;
use Aegivorn\Security\Network\AlertDelivery;

final class Maintenance {
	public function __construct( private readonly Store $storage, private readonly Policy $policy ) {}

	public function run(): void {
		$db     = $this->storage->db;
		$now    = time();
		$cutoff = $now - DAY_IN_SECONDS * $this->policy->settings['retention'];
		$events = $this->storage->table( 'events' );
		$db->query( $db->prepare( 'DELETE FROM %i WHERE created<%d ORDER BY created LIMIT 2000', $events, $cutoff ) );
		$oldest = $db->get_var( $db->prepare( 'SELECT id FROM %i ORDER BY id DESC LIMIT 1 OFFSET 49999', $events ) );
		if ( $oldest ) {
			$db->query( $db->prepare( 'DELETE FROM %i WHERE id<%d ORDER BY id LIMIT 10000', $events, $oldest ) );
		}
		$db->query( $db->prepare( 'DELETE FROM %i WHERE expires<%d ORDER BY expires LIMIT 10000', $this->storage->table( 'rate_limits' ), $now ) );
		$db->query( $db->prepare( 'DELETE FROM %i WHERE expires>0 AND expires<%d ORDER BY expires LIMIT 1000', $this->storage->table( 'state' ), $now ) );
		( new Traffic( $this->storage ) )->prune();
		$jobs    = $this->storage->table( 'scan_jobs' );
		$results = $this->storage->table( 'scan_results' );
		$expired = $db->get_col(
			$db->prepare(
				"SELECT id FROM %i WHERE updated<%d AND status IN ('completed','cancelled','failed','limited') AND id<>%d ORDER BY id LIMIT 2",
				$jobs,
				$cutoff,
				(int) get_option( 'aegivorn_baseline' )
			)
		);
		foreach ( $expired as $id ) {
			$removed = $db->query( $db->prepare( 'DELETE FROM %i WHERE job_id=%d LIMIT 10000', $results, $id ) );
			if ( $removed !== false && $removed < 10000 ) {
				$db->delete( $jobs, array( 'id' => $id ), array( '%d' ) );
			}
		}
		if ( $db->get_var( $db->prepare( "SELECT id FROM %i WHERE status IN ('queued','running') LIMIT 1", $jobs ) ) ) {
			Jobs::schedule();
		}
		if ( $this->policy->enabled( 'alerts' ) ) {
			( new AlertDelivery( $this->storage ) )->run( $now );
		}
		( new Incidents( $this->storage ) )->correlate( $now );
		update_option( 'aegivorn_last_maintenance', $now, false );
	}
}
