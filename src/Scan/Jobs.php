<?php

namespace Aegivorn\Security\Scan;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Database\Store;

final class Jobs {
	public const TYPES                 = array( 'files', 'baseline', 'integrity', 'database', 'users', 'advisories', 'core', 'core_extra', 'plugins', 'secrets' );
	public const CLEAN_CLASSIFICATIONS = array( 'No Match', 'Hash Only', 'Verified Original', 'Outside Scope', 'Recorded', 'Clean', 'Verified', 'Baseline', 'Expected' );

	private string $last_error = '';

	public function __construct( private readonly Store $storage, private readonly BatchScanner $scanner, private readonly EventLog $log ) {}

	public function lastError(): string {
		return $this->last_error;
	}

	public function start( string $kind ): int {
		$this->last_error = '';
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
					if ( $active ) {
						$this->last_error = 'active_job';
					}
					return 0;
				}
				$count = $db->get_var( $db->prepare( 'SELECT COUNT(*) FROM %i', $table ) );
				if ( $count === null ) {
					return 0;
				}
				if ( (int) $count >= 12 ) {
					$oldestId = (int) $db->get_var(
						$db->prepare(
							"SELECT id FROM %i WHERE status IN ('completed','cancelled','failed','limited') AND id<>%d ORDER BY id ASC LIMIT 1",
							$table,
							(int) get_option( 'aegivorn_baseline' )
						)
					);
					if ( $oldestId > 0 ) {
						$db->delete( $this->storage->table( 'scan_results' ), array( 'job_id' => $oldestId ), array( '%d' ) );
						$db->delete( $table, array( 'id' => $oldestId ), array( '%d' ) );
					} else {
						$this->last_error = 'job_limit';
						return 0;
					}
				}
				$baseline = $kind === 'integrity' ? (int) get_option( 'aegivorn_baseline', 0 ) : 0;
				if ( $kind === 'integrity' && ! $baseline ) {
					$this->last_error = 'missing_baseline';
					return 0;
				}
				$needsCore = in_array( $kind, array( 'core', 'core_extra' ), true );
				$core      = $needsCore ? CoreChecksums::cached() : null;
				if ( $needsCore && ! $core ) {
					$this->last_error = 'missing_core_checksums';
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

	public function tick( bool $forceLease = false ): bool {
		$completed = $this->storage->synchronized(
			'scan-worker',
			function () use ( $forceLease ): bool {
				$db    = $this->storage->db;
				$table = $this->storage->table( 'scan_jobs' );
				$now   = time();
				$stale = $forceLease ? $now - 15 : 0;
				$job   = $forceLease
					? $db->get_row(
						$db->prepare(
							"SELECT * FROM %i WHERE (status='queued' OR (status='running' AND (lease_until<%d OR updated<%d))) ORDER BY id LIMIT 1",
							$table,
							$now,
							$stale
						),
						ARRAY_A
					)
					: $db->get_row(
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
						$now + 30,
						$now,
						$id,
						$job['status'],
						$job['lease']
					)
				);
				if ( $leased !== 1 ) {
					return false;
				}
				self::schedule( 35 );
				try {
					$cursor                                 = json_decode( $job['scan_cursor'], true, 80, JSON_THROW_ON_ERROR );
					$profile                                = Settings::get()['scan_profile'];
					$budget                                 = ResourceBudget::runtime( $profile, (int) ( $cursor['batch_ms'] ?? 0 ), $forceLease );
					$begin                                  = microtime( true );
					[$done, $processed, $skipped, $limited] = $this->scanner->batch( $job, $cursor, fn ( string $target, string $classification, string $hash, array $metadata ) => $this->record( $id, $target, $classification, $hash, $metadata, (string) $job['kind'] ), $budget );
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

	public function estimateTotal( array $job ): ?int {
		$kind = (string) ( $job['kind'] ?? '' );
		if ( in_array( $kind, array( 'core', 'core_extra' ), true ) ) {
			$core = CoreChecksums::cached();
			if ( is_array( $core ) && is_array( $core['files'] ?? null ) && $kind === 'core' ) {
				return count( $core['files'] );
			}
		}
		if ( $kind === 'plugins' && function_exists( 'get_plugins' ) ) {
			return max( 1, count( get_plugins() ) );
		}
		if ( $kind === 'users' && function_exists( 'count_users' ) ) {
			$cu = count_users();
			return max( 1, (int) ( $cu['total_users'] ?? 0 ) );
		}
		$db   = $this->storage->db;
		$prev = (int) $db->get_var(
			$db->prepare(
				"SELECT processed FROM %i WHERE kind=%s AND status IN ('completed','limited') AND id<>%d AND processed>0 ORDER BY id DESC LIMIT 1",
				$this->storage->table( 'scan_jobs' ),
				$kind,
				(int) ( $job['id'] ?? 0 )
			)
		);
		return $prev > 0 ? $prev : null;
	}

	public function threatCount( int $job ): int {
		$db = $this->storage->db;
		return (int) $db->get_var(
			$db->prepare(
				"SELECT COUNT(*) FROM %i WHERE job_id=%d AND classification NOT IN ('No Match','Hash Only','Verified Original','Outside Scope','Recorded','Clean','Verified','Baseline','Expected')",
				$this->storage->table( 'scan_results' ),
				$job
			)
		);
	}

	public function topThreats( int $job, int $limit = 5 ): array {
		$db = $this->storage->db;
		return $db->get_results(
			$db->prepare(
				"SELECT target, classification FROM %i WHERE job_id=%d AND classification NOT IN ('No Match','Hash Only','Verified Original','Outside Scope','Recorded','Clean','Verified','Baseline','Expected') ORDER BY id DESC LIMIT %d",
				$this->storage->table( 'scan_results' ),
				$job,
				$limit
			),
			ARRAY_A
		) ?: array();
	}

	private function record( int $job, string $target, string $classification, string $hash, array $details, string $kind = '' ): void {
		if ( $kind === 'files' && in_array( $classification, self::CLEAN_CLASSIFICATIONS, true ) ) {
			return;
		}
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

	/** Compare all recorded targets/digests between two scan jobs in bounded batches. */
	public function compare( int $olderId, int $newerId, int $page = 1, int $perPage = 25 ): ?array {
		$jobA = $this->get( $olderId );
		$jobB = $this->get( $newerId );
		if ( ! $jobA || ! $jobB ) {
			return null;
		}
		$mapA = $this->streamTargetDigests( $olderId );
		$mapB = $this->streamTargetDigests( $newerId );
		return self::diffMaps( $mapA, $mapB, $jobA, $jobB, $page, $perPage );
	}

	private function streamTargetDigests( int $jobId ): array {
		$db     = $this->storage->db;
		$table  = $this->storage->table( 'scan_results' );
		$after  = 0;
		$result = array();
		do {
			$rows = $db->get_results(
				$db->prepare( 'SELECT id,target,digest FROM %i WHERE job_id=%d AND id>%d ORDER BY id ASC LIMIT 500', $table, $jobId, $after ),
				ARRAY_A
			) ?: array();
			foreach ( $rows as $row ) {
				$after                             = (int) $row['id'];
				$result[ (string) $row['target'] ] = (string) $row['digest'];
			}
			$rowCount = count( $rows );
		} while ( $rowCount === 500 );
		return $result;
	}

	/** Pure diff calculator for two target=>digest maps with completeness and pagination. */
	public static function diffMaps( array $older, array $newer, array $jobA, array $jobB, int $page = 1, int $perPage = 25 ): array {
		$page        = max( 1, $page );
		$perPage     = max( 1, min( 100, $perPage ) );
		$addedAll    = array_keys( array_diff_key( $newer, $older ) );
		$removedAll  = array_keys( array_diff_key( $older, $newer ) );
		$modifiedAll = array();
		foreach ( $newer as $target => $digest ) {
			if ( isset( $older[ $target ] ) && $older[ $target ] !== $digest ) {
				$modifiedAll[] = (string) $target;
			}
		}
		sort( $addedAll );
		sort( $removedAll );
		sort( $modifiedAll );
		$offset     = ( $page - 1 ) * $perPage;
		$maxItems   = max( count( $addedAll ), count( $removedAll ), count( $modifiedAll ), 1 );
		$totalPages = (int) ceil( $maxItems / $perPage );
		return array(
			'kind_a'           => (string) ( $jobA['kind'] ?? '' ),
			'kind_b'           => (string) ( $jobB['kind'] ?? '' ),
			'status_a'         => (string) ( $jobA['status'] ?? '' ),
			'status_b'         => (string) ( $jobB['status'] ?? '' ),
			'same_kind'        => ( $jobA['kind'] ?? '' ) === ( $jobB['kind'] ?? '' ),
			'older_incomplete' => ( $jobA['status'] ?? '' ) !== 'completed',
			'newer_incomplete' => ( $jobB['status'] ?? '' ) !== 'completed',
			'added_count'      => count( $addedAll ),
			'removed_count'    => count( $removedAll ),
			'modified_count'   => count( $modifiedAll ),
			'added'            => array_slice( $addedAll, $offset, $perPage ),
			'removed'          => array_slice( $removedAll, $offset, $perPage ),
			'modified'         => array_slice( $modifiedAll, $offset, $perPage ),
			'page'             => $page,
			'total_pages'      => $totalPages,
		);
	}
}
