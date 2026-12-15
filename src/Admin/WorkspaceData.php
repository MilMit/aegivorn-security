<?php

namespace Aegivorn\Security\Admin;

use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Modules\Firewall;
use Aegivorn\Security\Scan\CoreChecksums;

final class WorkspaceData {
	public function __construct( private readonly Store $storage ) {}

	public function activity( int $days ): array {
		$days  = min( 30, max( 1, $days ) );
		$now   = time();
		$db    = $this->storage->db;
		$table = $this->storage->table( 'events' );
		$rows  = $db->get_results(
			$db->prepare(
				"SELECT FLOOR(created/86400) day_index, COUNT(*) total, SUM(outcome='reject') blocked, SUM(reason='login_failed') failed
				FROM %i WHERE created >= %d GROUP BY day_index ORDER BY day_index",
				$table,
				( intdiv( $now, 86400 ) - $days + 1 ) * 86400
			),
			ARRAY_A
		);
		if ( ! is_array( $rows ) || $db->last_error ) {
			return array(
				'blocked' => null,
				'failed'  => null,
				'total'   => null,
				'bins'    => array(),
			);
		}
		$indexed = array_column( $rows, null, 'day_index' );
		$rollup  = array(
			'blocked' => 0,
			'failed'  => 0,
			'total'   => 0,
			'bins'    => array(),
		);
		$today   = intdiv( $now, 86400 );
		for ( $day = $today - $days + 1; $day <= $today; ++$day ) {
			$row                = $indexed[ $day ] ?? array();
			$rollup['blocked'] += (int) ( $row['blocked'] ?? 0 );
			$rollup['failed']  += (int) ( $row['failed'] ?? 0 );
			$rollup['total']   += (int) ( $row['total'] ?? 0 );
			$rollup['bins'][]   = array(
				'date'   => $day * 86400,
				'events' => (int) ( $row['total'] ?? 0 ),
			);
		}
		return $rollup;
	}

	public function findingCount( string $kind, array $classes ): ?array {
		$db  = $this->storage->db;
		$job = $db->get_row(
			$db->prepare(
				"SELECT id,updated,processed,skipped FROM %i WHERE kind=%s AND status='completed' ORDER BY id DESC LIMIT 1",
				$this->storage->table( 'scan_jobs' ),
				$kind
			),
			ARRAY_A
		);
		if ( ! $job || ! $classes ) {
			return null;
		}
		$placeholders = implode( ',', array_fill( 0, count( $classes ), '%s' ) );
		$count        = $db->get_var(
			$db->prepare(
				"SELECT COUNT(*) FROM %i WHERE job_id=%d AND classification IN ($placeholders)",
				array_merge( array( $this->storage->table( 'scan_results' ), (int) $job['id'] ), $classes )
			)
		);
		return $count === null ? null : array(
			'count'     => (int) $count,
			'job'       => (int) $job['id'],
			'updated'   => (int) $job['updated'],
			'processed' => (int) $job['processed'],
			'skipped'   => (int) $job['skipped'],
		);
	}

	public function incidents(): ?int {
		$db    = $this->storage->db;
		$count = $db->get_var(
			$db->prepare(
				"SELECT COUNT(*) FROM %i WHERE status IN ('open','investigating','contained')",
				$this->storage->table( 'incidents' )
			)
		);
		return $count === null ? null : (int) $count;
	}

	public function simulator( string $mode, int $since ): array {
		$db     = $this->storage->db;
		$rows   = $db->get_results(
			$db->prepare( "SELECT reason,outcome FROM %i WHERE module='firewall' AND created >= %d ORDER BY id DESC LIMIT 1000", $this->storage->table( 'events' ), $since ),
			ARRAY_A
		);
		$policy = new Policy(
			array(
				'mode'            => $mode,
				'firewall'        => true,
				'firewall_shadow' => Settings::get()['firewall_shadow'],
			) + Settings::DEFAULTS
		);
		$result = array(
			'total'   => 0,
			'allow'   => 0,
			'reject'  => 0,
			'changed' => 0,
			'unknown' => 0,
			'rules'   => array(),
		);
		foreach ( $rows ?: array() as $row ) {
			++$result['total'];
			$confidence = Firewall::CONFIDENCE[ $row['reason'] ] ?? null;
			if ( $confidence === null ) {
				++$result['unknown'];
				continue;
			}
			$actual    = $row['outcome'] === 'reject' ? 'reject' : 'allow';
			$predicted = $policy->firewallDecision( $confidence, $row['reason'] ) === 'reject' ? 'reject' : 'allow';
			++$result[ $predicted ];
			if ( $actual !== $predicted ) {
				++$result['changed'];
			}
			$rule = $result['rules'][ $row['reason'] ] ?? array(
				'allow'      => 0,
				'reject'     => 0,
				'confidence' => $confidence,
			);
			++$rule[ $predicted ];
			$result['rules'][ $row['reason'] ] = $rule;
		}
		return $result;
	}

	public static function coverage( array $settings ): array {
		$policy   = new Policy( $settings );
		$firewall = match ( $policy->firewallDecision( 100 ) ) {
			'allow' => 'disabled',
			'log' => 'monitor',
			default => 'partial',
		};
		$commerce = class_exists( 'WooCommerce' );
		return array(
			array( __( 'Login and password reset', 'aegivorn-security' ), $settings['authentication'] ? 'partial' : 'disabled', __( 'Per-IP throttling on WordPress authentication hooks.', 'aegivorn-security' ) ),
			array( __( 'Registration', 'aegivorn-security' ), $settings['registration'] ? ( $policy->enforceControls() ? 'partial' : 'monitor' ) : 'disabled', __( 'Core and WooCommerce My Account forms.', 'aegivorn-security' ) ),
			array( __( 'Request firewall', 'aegivorn-security' ), $firewall, __( 'Selected paths and structured URL fields in WordPress.', 'aegivorn-security' ) ),
			array( __( 'Checkout', 'aegivorn-security' ), $commerce ? ( $settings['commerce'] && $settings['checkout_guard'] && $policy->enforceControls() ? 'partial' : ( $settings['commerce'] ? 'monitor' : 'disabled' ) ) : 'unsupported', __( 'Classic Checkout and Store API submission hooks.', 'aegivorn-security' ) ),
			array( __( 'Uploads', 'aegivorn-security' ), $settings['uploads'] ? 'partial' : 'disabled', __( 'WordPress upload and sideload prefilters.', 'aegivorn-security' ) ),
			array( __( 'REST API', 'aegivorn-security' ), 'monitor', __( 'Selected authorization errors and Aegivorn route checks.', 'aegivorn-security' ) ),
			array( __( 'Repeated frontend 404 requests', 'aegivorn-security' ), $settings['monitor_404'] ? 'monitor' : 'disabled', __( 'Bounded WordPress 404 observations for GET and HEAD.', 'aegivorn-security' ) ),
			array( __( 'Static files and downloads', 'aegivorn-security' ), 'unsupported', __( 'Requests handled outside WordPress are outside this scope.', 'aegivorn-security' ) ),
			array( __( 'File system', 'aegivorn-security' ), 'partial', CoreChecksums::cached() ? __( 'Local scans and cached WordPress core checksums.', 'aegivorn-security' ) : __( 'On-demand local scans and integrity baselines.', 'aegivorn-security' ) ),
			array( __( 'Database', 'aegivorn-security' ), 'partial', __( 'Bounded on-demand checks of selected WordPress tables.', 'aegivorn-security' ) ),
			array( __( 'Payment webhooks', 'aegivorn-security' ), 'untested', __( 'Processing and signature checks depend on the gateway.', 'aegivorn-security' ) ),
			array( __( 'Scheduled tasks', 'aegivorn-security' ), wp_next_scheduled( 'aegivorn_maintenance' ) ? 'monitor' : 'unknown', __( 'Aegivorn scan and maintenance worker state.', 'aegivorn-security' ) ),
		);
	}
}
