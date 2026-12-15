<?php

namespace Aegivorn\Security\Core;

use Aegivorn\Security\Database\Store;

final class Privacy {
	public function __construct( private readonly Store $storage ) {}

	public function register(): void {
		add_filter(
			'wp_privacy_personal_data_exporters',
			function ( array $registered ): array {
				$registered['aegivorn-security'] = array(
					'exporter_friendly_name' => __( 'Aegivorn Security', 'aegivorn-security' ),
					'callback'               => array( $this, 'export' ),
				);
				return $registered;
			}
		);
		add_filter(
			'wp_privacy_personal_data_erasers',
			function ( array $registered ): array {
				$registered['aegivorn-security'] = array(
					'eraser_friendly_name' => __( 'Aegivorn Security', 'aegivorn-security' ),
					'callback'             => array( $this, 'erase' ),
				);
				return $registered;
			}
		);
		add_action( 'deleted_user', array( $this, 'removeAccountState' ) );
	}

	public function removeAccountState( int $id ): void {
		$db = $this->storage->db;
		$db->delete( $this->storage->table( 'passkeys' ), array( 'user_id' => $id ), array( '%d' ) );
		$db->query(
			$db->prepare(
				'DELETE FROM %i WHERE state_key IN (%s,%s,%s)',
				$this->storage->table( 'state' ),
				hash( 'sha256', 'factor:' . $id ),
				hash( 'sha256', 'otp:' . $id ),
				hash( 'sha256', 'enrollment:' . $id )
			)
		);
	}

	public function export( string $email, int $page = 1 ): array {
		$user = get_user_by( 'email', $email );
		if ( ! $user || ( is_multisite() && ! is_user_member_of_blog( $user->ID ) ) ) {
			return array(
				'data' => array(),
				'done' => true,
			);
		}
		$db   = $this->storage->db;
		$rows = $db->get_results(
			$db->prepare(
				'SELECT id,created,reason FROM %i WHERE actor=%d ORDER BY id LIMIT 100 OFFSET %d',
				$this->storage->table( 'events' ),
				$user->ID,
				max( 0, $page - 1 ) * 100
			),
			ARRAY_A
		) ?: array();
		$data = array();
		foreach ( $rows as $row ) {
			$data[] = array(
				'group_id'    => 'aegivorn-events',
				'group_label' => __( 'Aegivorn security events', 'aegivorn-security' ),
				'item_id'     => 'event-' . $row['id'],
				'data'        => array(
					array(
						'name'  => __( 'Time (UTC)', 'aegivorn-security' ),
						'value' => gmdate( DATE_ATOM, (int) $row['created'] ),
					),
					array(
						'name'  => __( 'Reason', 'aegivorn-security' ),
						'value' => $row['reason'],
					),
				),
			);
		}
		return array(
			'data' => $data,
			'done' => count( $rows ) < 100,
		);
	}

	public function erase( string $email ): array {
		$user = get_user_by( 'email', $email );
		if ( ! $user || ( is_multisite() && ! is_user_member_of_blog( $user->ID ) ) ) {
			return array(
				'items_removed'  => false,
				'items_retained' => false,
				'messages'       => array(),
				'done'           => true,
			);
		}
		$db       = $this->storage->db;
		$events   = $db->query( $db->prepare( "UPDATE %i SET actor=0,source='' WHERE actor=%d ORDER BY id LIMIT 100", $this->storage->table( 'events' ), $user->ID ) );
		$findings = $db->query( $db->prepare( 'DELETE FROM %i WHERE classification=%s AND target=%s LIMIT 100', $this->storage->table( 'scan_results' ), 'Review Account', 'user#' . $user->ID ) );
		$removed  = delete_user_meta( $user->ID, '_aegivorn_email_verified' );
		return array(
			'items_removed'  => $events > 0 || $findings > 0 || $removed,
			'items_retained' => true,
			'messages'       => array( __( 'Active sign-in factors and file recovery records are retained for security.', 'aegivorn-security' ) ),
			'done'           => $events !== 100 && $findings !== 100,
		);
	}
}
