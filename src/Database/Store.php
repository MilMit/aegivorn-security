<?php

namespace Aegivorn\Security\Database;

use wpdb;

final class Store {
	public function __construct( public readonly wpdb $db ) {}

	public function table( string $name ): string {
		if ( ! in_array( $name, Schema::TABLES, true ) ) {
			throw new \InvalidArgumentException( 'Unknown storage table' );
		}
		return $this->db->prefix . 'aegivorn_' . $name;
	}

	public function state( string $key ): ?array {
		$row = $this->db->get_row(
			$this->db->prepare(
				'SELECT value,expires FROM %i WHERE state_key=%s',
				$this->table( 'state' ),
				hash( 'sha256', $key )
			),
			ARRAY_A
		);
		if ( $this->db->last_error ) {
			throw new \RuntimeException( 'Security state is unavailable' );
		}
		return $row ?: null;
	}

	/**
	 * Compare against the entire previously read state, including expiry.
	 */
	public function changeState( string $key, ?array $old, string $value, int $expires = 0 ): bool {
		$table  = $this->table( 'state' );
		$digest = hash( 'sha256', $key );
		$sql    = null === $old
			? $this->db->prepare( 'INSERT IGNORE INTO %i (state_key,value,expires) VALUES (%s,%s,%d)', $table, $digest, $value, $expires )
			: $this->db->prepare( 'UPDATE %i SET value=%s,expires=%d WHERE state_key=%s AND BINARY value=BINARY %s AND expires=%d', $table, $value, $expires, $digest, $old['value'], $old['expires'] );
		return 1 === $this->db->query( $sql );
	}

	public function synchronized( string $purpose, callable $work ): mixed {
		$lock = 'aegivorn:' . substr( hash( 'sha256', DB_NAME . ':' . $this->db->prefix . ':' . $purpose ), 0, 48 );
		if ( '1' !== (string) $this->db->get_var( $this->db->prepare( 'SELECT GET_LOCK(%s, 0)', $lock ) ) ) {
			return false;
		}
		try {
			return $work();
		} finally {
			$this->db->get_var( $this->db->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
		}
	}
}
