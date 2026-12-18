<?php

namespace Aegivorn\Security\Core;

use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Firewall\Traffic;
use Aegivorn\Security\Modules\AccountQuarantine;
use Aegivorn\Security\Modules\Dataset;
use Aegivorn\Security\Modules\IdentityRisk;
use Aegivorn\Security\Modules\Incidents;
use Aegivorn\Security\Network\AlertDelivery;
use Aegivorn\Security\Network\ThreatIpFeed;
use Aegivorn\Security\Scan\Jobs;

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
		} else {
			$schedule = (string) ( $this->policy->settings['scheduled_scan'] ?? 'off' );
			if ( in_array( $schedule, array( 'daily', 'weekly' ), true ) ) {
				$interval = $schedule === 'weekly' ? 7 * DAY_IN_SECONDS : DAY_IN_SECONDS;
				$lastAuto = (int) get_option( 'aegivorn_last_scheduled_scan', 0 );
				if ( $now - $lastAuto >= $interval ) {
					$eventLog = new EventLog( $this->storage );
					$runner   = new Jobs( $this->storage, new \Aegivorn\Security\Scan\BatchScanner( $this->storage, new \Aegivorn\Security\Scan\FileInspector() ), $eventLog );
					if ( $runner->start( 'files' ) > 0 ) {
						update_option( 'aegivorn_last_scheduled_scan', $now, false );
					}
				}
			}
		}
		if ( $this->policy->enabled( 'alerts' ) ) {
			( new AlertDelivery( $this->storage ) )->run( $now );
		}
		( new AlertDelivery( $this->storage ) )->sendWeeklyDigest( $now, $this->policy->settings );
		if ( $this->policy->enabled( 'threat_ip_feed' ) && $now - (int) get_option( ThreatIpFeed::LAST_SYNC, 0 ) >= 6 * HOUR_IN_SECONDS ) {
			ThreatIpFeed::sync( $this->policy->settings );
		}
		$this->cleanupSpamAccounts( $now );
		( new Incidents( $this->storage ) )->correlate( $now );
		\Aegivorn\Security\AdminShield\ServerRules::syncIpBlocks();
		update_option( 'aegivorn_last_maintenance', $now, false );
	}

	private function cleanupSpamAccounts( int $now ): void {
		$action = (string) ( $this->policy->settings['auto_spam_cleanup'] ?? 'off' );
		if ( ! in_array( $action, array( 'quarantine', 'delete' ), true ) || Settings::safeMode() ) {
			return;
		}
		$last = (int) get_option( 'aegivorn_last_spam_cleanup', 0 );
		if ( $now - $last < DAY_IN_SECONDS ) {
			return;
		}
		update_option( 'aegivorn_last_spam_cleanup', $now, false );
		$days     = max( 1, min( 90, (int) ( $this->policy->settings['auto_spam_cleanup_days'] ?? 7 ) ) );
		$cutoff   = gmdate( 'Y-m-d H:i:s', $now - $days * DAY_IN_SECONDS );
		$keywords = (string) ( $this->policy->settings['blocked_username_keywords'] ?? '' );
		$domains  = Dataset::get()['domains'];
		$users    = get_users(
			array(
				'role__in'   => array( 'customer', 'subscriber' ),
				'number'     => 50,
				'fields'     => array( 'ID', 'user_login', 'user_email', 'user_registered' ),
				'date_query' => array(
					array(
						'before'    => $cutoff,
						'inclusive' => true,
					),
				),
			)
		);
		$eventLog = new EventLog( $this->storage );
		$aq       = new AccountQuarantine( $eventLog );
		$count    = 0;
		if ( $action === 'delete' ) {
			$userInclude = ABSPATH . 'wp-admin/includes/user.php';
			if ( ! function_exists( 'wp_delete_user' ) && is_file( $userInclude ) ) {
				// @phpstan-ignore requireOnce.fileNotFound
				require_once $userInclude;
			}
		}
		foreach ( $users as $u ) {
			$uid        = (int) $u->ID;
			$risk       = IdentityRisk::evaluate( (string) $u->user_login, (string) $u->user_email, $domains, $keywords );
			$orderCount = AccountQuarantine::orderCountOrNull( $uid );
			if ( ! AccountQuarantine::canCleanupUser( user_can( $uid, 'manage_options' ), false, $risk['score'], $orderCount, $action === 'delete' ) ) {
				continue;
			}
			if ( $action === 'quarantine' ) {
				if ( $aq->quarantine( $uid, 'scheduled_spam_cleanup', 0 ) ) {
					++$count;
				}
			} elseif ( wp_delete_user( $uid ) ) {
				++$count;
			}
		}
		if ( $count > 0 ) {
			$eventLog->write( 'registration', 'scheduled_spam_cleanup', 'medium', $action, 0 );
		}
	}
}
