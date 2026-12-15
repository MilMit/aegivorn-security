<?php

namespace Aegivorn\Security\Scan;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Database\Store;

final class Jobs {
	public const TYPES = array( 'files', 'baseline', 'integrity', 'database', 'users', 'advisories', 'core', 'core_extra', 'plugins', 'secrets' );

	public function __construct( private readonly Store $storage, private readonly BatchScanner $scanner, private readonly EventLog $log ) {}

	public function start( string $kind ): int {
		if ( ! in_array( $kind, self::TYPES, true ) || ( is_multisite() && ! is_super_admin() ) ) {
			return 0;
		}
		return (int) $this->storage->synchronized(
			'scan-settings',
			function () use ( $kind ): int {
				$db     = $this->storage->db;
				$table  = $this->storage->table( 'scan_jobs' );
				$active = $db->get_var( $db->prepare( "SELECT id FROM %i WHERE status IN ('queued','running','paused') LIMIT 1", $table ) );
				if ( $db->last_error || $active ) {
					return 0;
				}
				$count = $db->get_var( $db->prepare( 'SELECT COUNT(*) FROM %i', $table ) );
				if ( $count === null || (int) $count >= 12 ) {
					return 0;
				}
				$baseline = $kind === 'integrity' ? (int) get_option( 'aegivorn_baseline', 0 ) : 0;
				if ( $kind === 'integrity' && ! $baseline ) {
					return 0;
				}
				$needsCore = in_array( $kind, array( 'core', 'core_extra' ), true );
				$core      = $needsCore ? CoreChecksums::cached() : null;
				if ( $needsCore && ! $core ) {
					return 0;
				}
				$result = $db->insert(
					$table,
					array(
						'kind'        => $kind,
						'status'      => 'queued',
						'scan_cursor' => wp_json_encode(
							array(
								'baseline'    => $baseline,
								'core_digest' => $core['digest'] ?? '',
							)
						),
						'created'     => time(),
						'updated'     => time(),
					),
					array( '%s', '%s', '%s', '%d', '%d' )
				);
				if ( $result !== 1 ) {
					return 0;
				}
				$id = (int) $db->insert_id;
				self::schedule();
				$this->log->write( 'scanner', 'scan_queued', 'info', 'change', get_current_user_id() );
				return $id;
			}
		);
	}

	public static function schedule( int $delay = 5 ): void {
		$pending = wp_next_scheduled( 'aegivorn_scan_tick' );
		if ( ! $pending || ( $pending > time() + $delay + 5 && wp_unschedule_event( $pending, 'aegivorn_scan_tick' ) ) ) {
			wp_schedule_single_event( time() + $delay, 'aegivorn_scan_tick' );
		}
	}

	public function tick(): bool {
		$completed = $this->storage->synchronized(
			'scan-worker',
			function (): bool {
				$db    = $this->storage->db;
				$table = $this->storage->table( 'scan_jobs' );
				$now   = time();
				$job   = $db->get_row(
					$db->prepare(
						"SELECT * FROM %i WHERE (status='queued' OR (status='running' AND lease_until<%d)) ORDER BY id LIMIT 1",
						$table,
						$now
					),
					ARRAY_A
				);
				if ( ! $job ) {
					return false;
				}
				$id = (int) $job['id'];
				if ( (int) $job['attempts'] >= 5 ) {
					$db->update(
						$table,
						array(
							'status'  => 'failed',
							'updated' => $now,
						),
						array(
							'id'     => $id,
							'status' => $job['status'],
						)
					);
					$this->log->write( 'scanner', 'scan_retry_limit', 'high' );
					return false;
				}
				$lease  = bin2hex( random_bytes( 16 ) );
				$leased = $db->query(
					$db->prepare(
						"UPDATE %i SET status='running', lease=%s, lease_until=%d, attempts=attempts+1, updated=%d WHERE id=%d AND status=%s AND lease=%s",
						$table,
						$lease,
						$now + 90,
						$now,
						$id,
						$job['status'],
						$job['lease']
					)
				);
				if ( $leased !== 1 ) {
					return false;
				}
				self::schedule( 95 );
				try {
					$cursor                                 = json_decode( $job['scan_cursor'], true, 80, JSON_THROW_ON_ERROR );
					$profile                                = Settings::get()['scan_profile'];
					$budget                                 = ResourceBudget::runtime( $profile, (int) ( $cursor['batch_ms'] ?? 0 ) );
					$begin                                  = microtime( true );
					[$done, $processed, $skipped, $limited] = $this->scanner->batch( $job, $cursor, fn ( string $target, string $classification, string $hash, array $metadata ) => $this->record( $id, $target, $classification, $hash, $metadata ), $budget );
					$cursor['batch_ms']                     = (int) round( ( microtime( true ) - $begin ) * 1000 );
					$status                                 = $done ? ( $limited ? 'limited' : 'completed' ) : 'queued';
					$updated                                = $db->update(
						$table,
						array(
							'status'      => $status,
							'scan_cursor' => wp_json_encode( $cursor ),
							'processed'   => (int) $job['processed'] + $processed,
							'skipped'     => (int) $job['skipped'] + $skipped,
							'attempts'    => 0,
							'lease'       => '',
							'lease_until' => 0,
							'updated'     => time(),
						),
						array(
							'id'     => $id,
							'lease'  => $lease,
							'status' => 'running',
						)
					);
					if ( $updated === 1 && $done ) {
						$this->log->write( 'scanner', $limited ? 'scan_budget_reached' : 'scan_completed', $limited ? 'medium' : 'info' );
					}
					if ( $updated === 1 && ! $done ) {
						self::schedule( ResourceBudget::runtime( $profile, $cursor['batch_ms'] )->delay() );
					}
				} catch ( \Throwable ) {
					$db->update(
						$table,
						array( 'lease_until' => time() + 15 ),
						array(
							'id'    => $id,
							'lease' => $lease,
						)
					);
					$this->log->write( 'scanner', 'scan_batch_interrupted', 'medium' );
				}
				return true;
			}
		);
		return $completed === true;
	}

	private function record( int $job, string $target, string $classification, string $hash, array $details ): void {
		$db            = $this->storage->db;
		$encodedTarget = wp_check_invalid_utf8( $target, true );
		$result        = $db->query(
			$db->prepare(
				'INSERT INTO %i (job_id,fingerprint,target,classification,digest,details) VALUES (%d,%s,%s,%s,%s,%s) ON DUPLICATE KEY UPDATE classification=%s,digest=%s,details=%s',
				$this->storage->table( 'scan_results' ),
				$job,
				hash( 'sha256', $target ),
				$encodedTarget,
				$classification,
				$hash,
				wp_json_encode( $details ),
				$classification,
				$hash,
				wp_json_encode( $details )
			)
		);
		if ( $result === false ) {
			throw new \RuntimeException( 'Cannot store finding' );
		}
	}

	public function transition( int $id, string $operation ): bool {
		$change = match ( $operation ) {
			'pause' => array( 'paused', 'queued', 'running' ),
			'resume' => array( 'queued', 'paused' ),
			'cancel' => array( 'cancelled', 'queued', 'running', 'paused' ),
			default => array(),
		};
		if ( ! $change ) {
			return false;
		}
		$db              = $this->storage->db;
		[$status, $from] = $change;
		$changed         = $db->query(
			$db->prepare(
				'UPDATE %i SET status=%s, lease=%s, lease_until=0, updated=%d WHERE id=%d AND status IN (%s,%s,%s)',
				$this->storage->table( 'scan_jobs' ),
				$status,
				'',
				time(),
				$id,
				$from,
				$change[2] ?? $from,
				$change[3] ?? $from
			)
		);
		if ( $changed === 1 ) {
			if ( $status === 'queued' ) {
				self::schedule();
			}
			$this->log->write( 'scanner', 'scan_' . $operation, 'info', 'change', get_current_user_id() );
		}
		return $changed === 1;
	}

	public function pin( int $id ): bool {
		$job = $this->get( $id );
		return $job && $job['kind'] === 'baseline' && $job['status'] === 'completed' &&
			( (int) get_option( 'aegivorn_baseline' ) === $id || update_option( 'aegivorn_baseline', $id, false ) );
	}

	public function get( int $id ): ?array {
		$db  = $this->storage->db;
		$job = $db->get_row( $db->prepare( 'SELECT * FROM %i WHERE id=%d', $this->storage->table( 'scan_jobs' ), $id ), ARRAY_A );
		return $job ?: null;
	}

	public function recent(): array {
		$db = $this->storage->db;
		return $db->get_results( $db->prepare( 'SELECT id,kind,status,processed,skipped,created,updated FROM %i ORDER BY id DESC LIMIT 12', $this->storage->table( 'scan_jobs' ) ), ARRAY_A ) ?: array();
	}

	public function findings( int $job, int $after = 0, bool $all = false ): array {
		$db    = $this->storage->db;
		$table = $this->storage->table( 'scan_results' );
		$sql   = $all
			? $db->prepare( 'SELECT * FROM %i WHERE job_id=%d AND id>%d ORDER BY id LIMIT 25', $table, $job, $after )
			: $db->prepare( "SELECT * FROM %i WHERE job_id=%d AND id>%d AND classification NOT IN ('No Match','Hash Only','Verified Original','Outside Scope') ORDER BY id LIMIT 25", $table, $job, $after );
		return $db->get_results( $sql, ARRAY_A ) ?: array();
	}

	public function finding( int $id ): ?array {
		$db = $this->storage->db;
		return $db->get_row( $db->prepare( 'SELECT * FROM %i WHERE id=%d', $this->storage->table( 'scan_results' ), $id ), ARRAY_A ) ?: null;
	}
}
