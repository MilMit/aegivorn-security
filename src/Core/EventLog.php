<?php

namespace Aegivorn\Security\Core;

use Aegivorn\Security\Database\Schema;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Http\Request;

final class EventLog {
	public function __construct( private readonly Store $storage ) {}

	public function write( string $module, string $reason, string $severity = 'info', string $outcome = 'log', int $actor = 0, bool $network = false, string $reference = '' ): int {
		// During multisite setup, WordPress assigns roles before the new site's plugin storage exists.
		if ( is_multisite() && ms_is_switched() && (int) get_option( 'aegivorn_schema' ) !== Schema::VERSION ) {
			return 0;
		}
		$source = $network ? Request::networkFingerprint() : '';
		$saved  = $this->storage->db->insert(
			$this->storage->table( 'events' ),
			array(
				'created'   => time(),
				'module'    => $module,
				'reason'    => $reason,
				'severity'  => $severity,
				'outcome'   => $outcome,
				'actor'     => $actor,
				'source'    => $source,
				'reference' => $reference,
			),
			array( '%d', '%s', '%s', '%s', '%s', '%d', '%s', '%s' )
		);
		return $saved === 1 ? (int) $this->storage->db->insert_id : 0;
	}

	public function byModule( string $module, int $limit = 25, int $before = PHP_INT_MAX ): array {
		$db = $this->storage->db;
		return $db->get_results(
			$db->prepare( 'SELECT * FROM %i WHERE module=%s AND id<%d ORDER BY id DESC LIMIT %d', $this->storage->table( 'events' ), $module, $before, $limit ),
			ARRAY_A
		) ?: array();
	}

	public function recentAlerts(): array {
		$db = $this->storage->db;
		return $db->get_results(
			$db->prepare( "SELECT reason FROM %i WHERE created>=%d AND severity IN ('high','critical') ORDER BY id DESC LIMIT 5", $this->storage->table( 'events' ), time() - DAY_IN_SECONDS * 7 ),
			ARRAY_A
		) ?: array();
	}

	public function observeUpdates(): void {
		add_action(
			'upgrader_process_complete',
			function ( mixed $upgrader, array $context ): void {
				$type   = $context['type'] ?? '';
				$action = $context['action'] ?? '';
				if ( ! in_array( $type, array( 'core', 'plugin', 'theme', 'translation' ), true ) || ! in_array( $action, array( 'update', 'install' ), true ) ) {
					return;
				}
				$failed = is_wp_error( $upgrader->result ?? null ) || ( $upgrader->result ?? null ) === false;
				$this->write( 'updates', $type . '_' . $action . ( $failed ? '_reported_failure' : '_hook_completed' ), $failed ? 'medium' : 'info', 'log', get_current_user_id() );
			},
			10,
			2
		);
	}

	public function filter( int $before, string $reason, string $module, string $outcome, int $since ): array {
		$db    = $this->storage->db;
		$table = $this->storage->table( 'events' );
		return $db->get_results(
			$db->prepare(
				"SELECT * FROM %i WHERE id < %d AND created >= %d AND (%s='' OR reason=%s) AND (%s='' OR module=%s) AND (%s='' OR outcome=%s) ORDER BY id DESC LIMIT 25",
				$table,
				$before,
				$since,
				$reason,
				$reason,
				$module,
				$module,
				$outcome,
				$outcome
			),
			ARRAY_A
		) ?: array();
	}

	public function recent( int $before = PHP_INT_MAX, int $limit = 25, string $reason = '' ): array {
		$db    = $this->storage->db;
		$table = $this->storage->table( 'events' );
		$query = $reason === ''
			? $db->prepare( 'SELECT * FROM %i WHERE id < %d ORDER BY id DESC LIMIT %d', $table, $before, $limit )
			: $db->prepare( 'SELECT * FROM %i WHERE id < %d AND reason=%s ORDER BY id DESC LIMIT %d', $table, $before, $reason, $limit );
		return $db->get_results( $query, ARRAY_A ) ?: array();
	}

	public function byReference( string $reference ): array {
		if ( ! preg_match( '/\A[a-f0-9]{16}\z/D', $reference ) ) {
			return array();
		}
		$db = $this->storage->db;
		return $db->get_results(
			$db->prepare( 'SELECT * FROM %i WHERE reference=%s ORDER BY id DESC LIMIT 25', $this->storage->table( 'events' ), $reference ),
			ARRAY_A
		) ?: array();
	}
}
