<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;

final class AccountQuarantine {
	public const META_KEY = '_aegivorn_quarantined';

	public function __construct( private readonly EventLog $log ) {}

	public function register(): void {
		add_filter( 'authenticate', array( $this, 'blockAuthentication' ), 90, 1 );
		add_filter( 'wp_is_application_passwords_available_for_user', array( $this, 'blockApplicationPasswords' ), 999, 2 );
	}

	public function blockAuthentication( mixed $user ): mixed {
		if ( $user instanceof \WP_User && self::isQuarantined( $user->ID ) ) {
			return new \WP_Error(
				'aegivorn_account_quarantined',
				__( 'This account has been temporarily quarantined by a site administrator.', 'aegivorn-security' )
			);
		}
		return $user;
	}

	public function blockApplicationPasswords( bool $available, \WP_User $user ): bool {
		return self::isQuarantined( $user->ID ) ? false : $available;
	}

	public static function isQuarantined( int $userId ): bool {
		if ( $userId <= 0 || ! function_exists( 'get_user_meta' ) ) {
			return false;
		}
		$meta = get_user_meta( $userId, self::META_KEY, true );
		return is_array( $meta ) && ! empty( $meta['active'] );
	}

	/** Determine spam cleanup eligibility without treating missing WooCommerce data as zero orders. */
	public static function canCleanupUser( bool $isAdmin, bool $isCurrentUser, int $riskScore, ?int $orderCount, bool $requireKnownZeroOrders ): bool {
		if ( $isAdmin || $isCurrentUser || $riskScore < 65 ) {
			return false;
		}
		if ( $orderCount !== null && $orderCount > 0 ) {
			return false;
		}
		if ( $requireKnownZeroOrders && $orderCount === null ) {
			return false;
		}
		return true;
	}

	public static function orderCountOrNull( int $userId ): ?int {
		if ( class_exists( 'WooCommerce' ) && function_exists( 'wc_get_customer_order_count' ) ) {
			return (int) wc_get_customer_order_count( $userId );
		}
		return null;
	}

	public function quarantine( int $userId, string $reason = 'manual_review', int $actorId = 0 ): bool {
		if ( $userId <= 0 || ( $actorId > 0 && $userId === $actorId ) ) {
			return false;
		}
		$user = get_userdata( $userId );
		if ( ! $user instanceof \WP_User ) {
			return false;
		}
		if ( user_can( $user, 'manage_options' ) && self::activeAdminCount( $userId ) < 1 ) {
			return false;
		}
		$cleanReason = substr( preg_replace( '/[^a-zA-Z0-9_\- ]/', '', $reason ) ?? 'manual_review', 0, 64 );
		$record      = array(
			'active'         => true,
			'reason'         => $cleanReason !== '' ? $cleanReason : 'manual_review',
			'quarantined_at' => time(),
			'actor_id'       => $actorId,
		);
		update_user_meta( $userId, self::META_KEY, $record );
		if ( class_exists( '\WP_Session_Tokens' ) ) {
			\WP_Session_Tokens::get_instance( $userId )->destroy_all();
		}
		$this->log->write( 'account', 'account_quarantined', 'high', 'quarantine', $userId );
		return true;
	}

	public function release( int $userId ): bool {
		if ( $userId <= 0 || ! self::isQuarantined( $userId ) ) {
			return false;
		}
		delete_user_meta( $userId, self::META_KEY );
		$this->log->write( 'account', 'account_released', 'info', 'release', $userId );
		return true;
	}

	public function listQuarantined( int $limit = 50 ): array {
		$users = get_users(
			array(
				'meta_key' => self::META_KEY, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Bounded admin-only query.
				'number'   => max( 1, min( 100, $limit ) ),
				'fields'   => array( 'ID', 'user_login', 'user_email' ),
			)
		);
		$rows  = array();
		foreach ( $users as $user ) {
			$meta = get_user_meta( (int) $user->ID, self::META_KEY, true );
			if ( is_array( $meta ) && ! empty( $meta['active'] ) ) {
				$rows[] = array(
					'user_id'        => (int) $user->ID,
					'user_login'     => (string) $user->user_login,
					'reason'         => (string) ( $meta['reason'] ?? '' ),
					'quarantined_at' => (int) ( $meta['quarantined_at'] ?? 0 ),
				);
			}
		}
		return $rows;
	}

	private static function activeAdminCount( int $excludingUserId ): int {
		$admins = get_users(
			array(
				'role'   => 'administrator',
				'fields' => 'ID',
				'number' => 20,
			)
		);
		$count  = 0;
		foreach ( $admins as $id ) {
			$uid = (int) $id;
			if ( $uid !== $excludingUserId && ! self::isQuarantined( $uid ) ) {
				++$count;
			}
		}
		return $count;
	}
}
