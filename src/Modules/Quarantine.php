<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Crypto\Cipher;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Http\Request;
use Aegivorn\Security\Scan\FileInspector;

final class Quarantine {
	private const MAX_BYTES = 1048576;

	public function __construct( private readonly Store $storage, private readonly EventLog $log ) {}

	public function eligible( array $finding ): bool {
		return ! Settings::safeMode() && ! is_multisite() && function_exists( 'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt' ) &&
			in_array( $finding['classification'], array( 'Suspicious', 'Matched Hash' ), true ) &&
			preg_match( '/\A[a-f0-9]{64}\z/D', $finding['digest'] ) && FileInspector::looksLikeUploadExecutable( $finding['target'] );
	}

	public function put( array $finding ): bool {
		if ( ! $this->eligible( $finding ) ) {
			return false;
		}
		return true === $this->storage->synchronized(
			'quarantine',
			function () use ( $finding ): bool {
				$db    = $this->storage->db;
				$table = $this->storage->table( 'file_quarantine' );
				$size  = $db->get_var( $db->prepare( 'SELECT COALESCE(SUM(OCTET_LENGTH(ciphertext)),0) FROM %i', $table ) );
				$count = $db->get_var( $db->prepare( 'SELECT COUNT(*) FROM %i', $table ) );
				if ( $size === null || $count === null || (int) $size >= 25000000 || (int) $count >= 200 ) {
					return false;
				}
				$root     = wp_normalize_path( realpath( ABSPATH ) ?: '' );
				$target   = $finding['target'];
				$absolute = $root ? FileInspector::path( $root, $target ) : null;
				$handle   = $absolute ? FileInspector::open( $root, $target ) : false;
				if ( ! $handle ) {
					return false;
				}
				try {
					if ( ! flock( $handle, LOCK_EX | LOCK_NB ) ) {
						return false;
					}
					$original = fstat( $handle );
					$bytes    = stream_get_contents( $handle, self::MAX_BYTES + 1 );
					if ( ! is_string( $bytes ) || strlen( $bytes ) > self::MAX_BYTES || $original['nlink'] !== 1 ||
					! hash_equals( $finding['digest'], hash( 'sha256', $bytes ) ) ) {
						return false;
					}
					$ciphertext = Cipher::encrypt( $bytes, $target . ':' . $finding['digest'] );
					if ( (int) $size + strlen( $ciphertext ) > 25000000 || 1 !== $db->insert(
						$table,
						array(
							'target'     => $target,
							'digest'     => $finding['digest'],
							'ciphertext' => $ciphertext,
							'created'    => time(),
							'actor'      => get_current_user_id(),
							'status'     => 'prepared',
						)
					) ) {
						return false;
					}
					$id       = (int) $db->insert_id;
					$absolute = FileInspector::path( $root, $target );
					$last     = $absolute && is_file( $absolute ) ? lstat( $absolute ) : false;
					if ( ! $last || $last['ino'] !== $original['ino'] || $last['dev'] !== $original['dev'] ||
					$last['size'] !== $original['size'] || $last['mtime'] !== $original['mtime'] || $last['ctime'] !== $original['ctime'] ||
					$last['nlink'] !== 1 || ! unlink( $absolute ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Use the verified local path without a filter that could substitute another target.
						$this->log->write( 'quarantine', 'quarantine_prepared_only', 'medium', 'hold', get_current_user_id() );
						return false;
					}
					$db->update( $table, array( 'status' => 'stored' ), array( 'id' => $id ) );
					$this->log->write( 'quarantine', 'file_quarantined', 'high', 'change', get_current_user_id() );
					return true;
				} finally {
					fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the local file lock.
				}
			}
		);
	}

	public function recent(): array {
		$db = $this->storage->db;
		return $db->get_results( $db->prepare( 'SELECT id,target,digest,status,created,actor FROM %i ORDER BY id DESC LIMIT 200', $this->storage->table( 'file_quarantine' ) ), ARRAY_A ) ?: array();
	}

	public function restore( int $id ): bool {
		if ( Settings::safeMode() || is_multisite() ) {
			return false;
		}
		return true === $this->storage->synchronized(
			'quarantine',
			function () use ( $id ): bool {
				$db    = $this->storage->db;
				$table = $this->storage->table( 'file_quarantine' );
				$row   = $db->get_row( $db->prepare( "SELECT * FROM %i WHERE id=%d AND status IN ('prepared','stored')", $table, $id ), ARRAY_A );
				if ( ! $row || ! FileInspector::looksLikeUploadExecutable( $row['target'] ) ) {
					return false;
				}
				$root = wp_normalize_path( realpath( ABSPATH ) ?: '' );
				$path = $root ? FileInspector::path( $root, $row['target'] ) : null;
				$work = defined( 'AEGIVORN_PRIVATE_DIRECTORY' ) ? realpath( AEGIVORN_PRIVATE_DIRECTORY ) : realpath( sys_get_temp_dir() );
				$web  = realpath( Request::input( $_SERVER, 'DOCUMENT_ROOT', 1024 ) ?: ABSPATH ) ?: $root;
				if ( ! $path || file_exists( $path ) || ! is_dir( dirname( $path ) ) || ! is_string( $work ) || $work === $web || $work === $root ||
				str_starts_with( $work, $web . '/' ) || str_starts_with( $work, $root . '/' ) ) {
					return false;
				}
				$stageStats       = stat( $work );
				$destinationStats = stat( dirname( $path ) );
				if ( ! $stageStats || ! $destinationStats || $stageStats['dev'] !== $destinationStats['dev'] ) {
					return false;
				}
				$bytes = Cipher::decrypt( $row['ciphertext'], $row['target'] . ':' . $row['digest'] );
				if ( ! hash_equals( $row['digest'], hash( 'sha256', $bytes ) ) ) {
					return false;
				}
				$temp = tempnam( $work, 'aegivorn-' );
				if ( ! $temp ) {
					return false;
				}
				try {
					if ( dirname( $temp ) !== $work || ! chmod( $temp, 0600 ) || file_put_contents( $temp, $bytes ) !== strlen( $bytes ) || // phpcs:ignore WordPress.WP.AlternativeFunctions -- Direct local staging and private mode are required before the atomic link.
					FileInspector::path( $root, $row['target'] ) !== $path || file_exists( $path ) ||
					! link( $temp, $path ) ) {
						return false;
					}
					$db->update( $table, array( 'status' => 'restored' ), array( 'id' => $id ) );
					$this->log->write( 'quarantine', 'file_restored', 'high', 'change', get_current_user_id() );
					return true;
				} finally {
					unlink( $temp ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Clean up only the locally allocated private staging file.
				}
			}
		);
	}
}
