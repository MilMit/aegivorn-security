<?php

namespace Aegivorn\Security\Scan;

use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Modules\Dataset;
use Aegivorn\Security\Modules\IdentityRisk;

final class BatchScanner {
	public const FILE_LIMIT = 150000;
	private const DATABASE  = array(
		array( 'options', 'option_id', 'option_value' ),
		array( 'posts', 'ID', 'post_content' ),
		array( 'postmeta', 'meta_id', 'meta_value' ),
		array( 'comments', 'comment_ID', 'comment_content' ),
		array( 'commentmeta', 'meta_id', 'meta_value' ),
		array( 'usermeta', 'umeta_id', 'meta_value' ),
	);

	public function __construct( private readonly Store $storage, private readonly FileInspector $files ) {}

	public function batch( array $job, array &$cursor, callable $finding, ResourceBudget $budget ): array {
		if ( ! $budget->hasMemory() ) {
			$finding( '.', 'Not Scanned', '', array( 'reason' => 'worker_memory_budget' ) );
			return array( true, 0, 1, true );
		}
		return match ( $job['kind'] ) {
			'files', 'baseline', 'integrity', 'core_extra', 'secrets' => $this->fileBatch( $job, $cursor, $finding, $budget ),
			'database' => $this->databaseBatch( $cursor, $finding, $budget ),
			'users' => $this->userBatch( $cursor, $finding, $budget ),
			'advisories' => $this->advisoryBatch( $finding ),
			'core' => $this->coreBatch( $cursor, $finding, $budget ),
			'plugins' => $this->pluginsBatch( $cursor, $finding ),
			default => throw new \RuntimeException( 'Unknown scan type' ),
		};
	}

	private function coreBatch( array &$cursor, callable $finding, ResourceBudget $budget ): array {
		$manifest = CoreChecksums::cached();
		$root     = realpath( ABSPATH );
		if ( ! $manifest || $manifest['digest'] !== ( $cursor['core_digest'] ?? '' ) || ! $root ) {
			$finding( '.', 'Not Scanned', '', array( 'reason' => 'manifest_or_root_changed' ) );
			return array( true, 0, 1, true );
		}
		$offset    = (int) ( $cursor['offset'] ?? 0 );
		$batch     = array_slice( $manifest['files'], $offset, $budget->size( 36 ), true );
		$processed = 0;
		$skipped   = 0;
		$deadline  = microtime( true ) + $budget->seconds();
		foreach ( $batch as $relative => $expected ) {
			[$classification, $digest, $evidence] = CoreChecksums::inspect( wp_normalize_path( $root ), $relative, $expected );
			$finding( $relative, $classification, $digest, $evidence );
			++$processed;
			if ( in_array( $classification, array( 'Unreadable', 'Not Scanned' ), true ) ) {
				++$skipped;
			}
			if ( microtime( true ) >= $deadline ) {
				break;
			}
		}
		$cursor['offset'] = $offset + $processed;
		return array( $cursor['offset'] >= count( $manifest['files'] ), $processed, $skipped, false );
	}

	private function pluginsBatch( array &$cursor, callable $finding ): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$installed = array_values( get_plugins() );
		$keys      = array_keys( get_plugins() );
		$offset    = (int) ( $cursor['offset'] ?? 0 );
		if ( $offset >= count( $keys ) ) {
			return array( true, 0, 0, false );
		}
		$pluginFile = $keys[ $offset ];
		$meta       = $installed[ $offset ];
		$slug       = str_contains( $pluginFile, '/' ) ? explode( '/', $pluginFile, 2 )[0] : '';
		$version    = is_string( $meta['Version'] ?? null ) ? $meta['Version'] : '';
		$skipped    = 0;
		if ( $slug !== '' && $version !== '' ) {
			$check = PluginChecksums::verify( $slug, $version );
			if ( $check['status'] === 'manifest_unavailable' ) {
				++$skipped;
			}
			foreach ( $check['modified'] as $rel ) {
				$finding(
					$slug . ':' . $version . ':' . $rel,
					'Modified Plugin File',
					'',
					array(
						'slug'    => $slug,
						'version' => $version,
						'path'    => $rel,
					)
				);
			}
			foreach ( $check['missing'] as $rel ) {
				$finding(
					$slug . ':' . $version . ':' . $rel,
					'Missing Plugin File',
					'',
					array(
						'slug'    => $slug,
						'version' => $version,
						'path'    => $rel,
					)
				);
			}
			$health = PluginHealth::checkWordPressOrg( $slug );
			if ( in_array( $health['status'], array( 'closed_or_removed', 'abandoned' ), true ) ) {
				$finding(
					$slug,
					'Abandoned or Closed Plugin',
					'',
					$health
				);
			}
		} else {
			++$skipped;
		}
		$cursor['offset'] = $offset + 1;
		return array( $cursor['offset'] >= count( $keys ), 1, $skipped, false );
	}

	private function fileBatch( array $job, array &$cursor, callable $finding, ResourceBudget $budget ): array {
		$root = realpath( ABSPATH );
		if ( ! is_string( $root ) ) {
			throw new \RuntimeException( 'Site root unavailable' );
		}
		$root                      = wp_normalize_path( $root );
		$cursor['stack']         ??= array( array( '', 0 ) );
		$cursor['missing_after'] ??= 0;
		$coreScope                 = $job['kind'] === 'core_extra';
		$manifest                  = $coreScope ? CoreChecksums::cached() : null;
		if ( $coreScope && ( ! $manifest || $manifest['digest'] !== ( $cursor['core_digest'] ?? '' ) ) ) {
			$finding( '.', 'Not Scanned', '', array( 'reason' => 'unknown_core_provenance' ) );
			return array( true, 0, 1, true );
		}
		$secretScope = $job['kind'] === 'secrets';
		$dataset     = $secretScope ? array() : Dataset::get();
		$hashes      = $dataset['hashes'] ?? array();
		$detector    = hash( 'sha256', AEGIVORN_VERSION . ':' . get_bloginfo( 'version' ) . ':' . ( $dataset['digest'] ?? '' ) );
		if ( $job['kind'] === 'files' && isset( $cursor['detector'] ) && $cursor['detector'] !== $detector ) {
			$finding( '.', 'Not Scanned', '', array( 'reason' => 'detector_changed_between_batches' ) );
			return array( true, 0, 1, true );
		}
		if ( $job['kind'] === 'files' ) {
			$cursor['detector'] = $detector;
		}
		$db        = $this->storage->db;
		$table     = $this->storage->table( 'scan_results' );
		$baseline  = (int) ( $cursor['baseline'] ?? 0 );
		$processed = 0;
		$skipped   = 0;
		$steps     = 0;
		$stop      = microtime( true ) + $budget->seconds();
		$iterators = array();
		$size      = $budget->size( 75 );
		$settings  = \Aegivorn\Security\Core\Settings::get();
		$excludes  = preg_split( '/\R+/', (string) ( $settings['scan_exclude'] ?? '' ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
		$scanMedia = ! empty( $settings['scan_images'] ) || in_array( $job['kind'], array( 'baseline', 'integrity' ), true );
		while ( $cursor['stack'] && $steps < $size && microtime( true ) < $stop ) {
			$last           = array_key_last( $cursor['stack'] );
			[$dir, $offset] = $cursor['stack'][ $last ];
			$absolute       = $dir === '' ? $root : FileInspector::path( $root, $dir );
			if ( $absolute === null || ! is_dir( $absolute ) || ! is_readable( $absolute ) || $offset >= 100000 ) {
				$finding( $dir === '' ? '.' : $dir, 'Not Scanned', '', array( 'reason' => 'directory_unavailable_or_budget' ) );
				++$skipped;
				array_pop( $cursor['stack'] );
				continue;
			}
			try {
				$iterator = $iterators[ $dir ] ?? new \DirectoryIterator( $absolute );
				if ( $iterator->key() !== $offset ) {
					$iterator->seek( $offset );
				}
				$iterators[ $dir ] = $iterator;
			} catch ( \OutOfBoundsException ) {
				array_pop( $cursor['stack'] );
				continue;
			} catch ( \UnexpectedValueException ) {
				$finding( $dir === '' ? '.' : $dir, 'Not Scanned', '', array( 'reason' => 'directory_unreadable' ) );
				++$skipped;
				array_pop( $cursor['stack'] );
				continue;
			}
			if ( ! $iterator->valid() ) {
				array_pop( $cursor['stack'] );
				continue;
			}
			++$cursor['stack'][ $last ][1];
			$name        = $iterator->getFilename();
			$isDirectory = $iterator->isDir() && ! $iterator->isLink();
			$iterator->next();
			if ( $name === '.' || $name === '..' ) {
				continue;
			}
			$relative = ltrim( $dir . '/' . $name, '/' );
			$excluded = false;
			foreach ( $excludes as $ex ) {
				if ( $ex !== '' && str_contains( $relative, $ex ) ) {
					$excluded = true;
					break;
				}
			}
			if ( $excluded ) {
				continue;
			}
			++$steps;
			if ( $coreScope ) {
				$cursor['entries'] = (int) ( $cursor['entries'] ?? 0 ) + 1;
				if ( $cursor['entries'] > self::FILE_LIMIT ) {
					return array( true, $processed, $skipped, true );
				}
				if ( isset( $manifest['files'][ $relative ] ) || ( $dir === '' && ! $this->coreRootEntry( $name, $isDirectory ) ) ) {
					continue;
				}
			}
			// A site root can contain its deployment repository. The repository is outside scan scope.
			$metadata = $secretScope && in_array( $name, array( '.git', '.svn' ), true );
			if ( $isDirectory && $name === '.git' && ! $metadata ) {
				continue;
			}
			if ( $isDirectory && ! $metadata && count( $cursor['stack'] ) < 32 && FileInspector::path( $root, $relative ) !== null ) {
				$cursor['stack'][] = array( $relative, 0 );
				continue;
			}
			++$processed;
			[$class, $hash, $details] = $secretScope ? SecretInspector::review( $root, $relative ) : $this->files->review( $root, $relative, $hashes, $scanMedia );
			if ( $job['kind'] === 'files' && FindingReview::reviewableClass( $class ) ) {
				$details['detector'] = $detector;
			}
			if ( $secretScope ? ( in_array( $class, array( 'Unreadable', 'Not Scanned', 'Outside Scope' ), true ) || ! empty( $details['partial_sample'] ) ) : $hash === '' ) {
				++$skipped;
			}
			if ( $coreScope ) {
				$details['provenance'] = 'absent_from_official_core_manifest';
				if ( in_array( $class, array( 'No Match', 'Hash Only' ), true ) ) {
					$class = 'Unexpected Core File';
				}
			}
			if ( $baseline && $hash !== '' ) {
				$previous = $db->get_row(
					$db->prepare(
						'SELECT digest,details FROM %i WHERE job_id=%d AND fingerprint=%s',
						$table,
						$baseline,
						hash( 'sha256', $relative )
					),
					ARRAY_A
				);
				if ( $db->last_error ) {
					throw new \RuntimeException( 'Baseline lookup failed' );
				}
				$previousDetails = $previous ? json_decode( $previous['details'], true ) : array();
				$change          = ! $previous || $previous['digest'] === '' ? 'new_or_unverified' :
					( $previous['digest'] !== $hash ? 'content_changed' : ( ( $previousDetails['mode'] ?? '' ) !== $details['mode'] ? 'permissions_changed' : '' ) );
				if ( $change !== '' ) {
					$details['integrity'] = $change;
					if ( in_array( $class, array( 'No Match', 'Hash Only' ), true ) ) {
						$class = $change === 'new_or_unverified' ? 'New File' : 'Modified File';
					}
				}
			}
			$finding( $relative, $class, $hash, $details );
			if ( (int) $job['processed'] + $processed >= self::FILE_LIMIT ) {
				return array( true, $processed, $skipped, true );
			}
		}
		if ( $cursor['stack'] || ! $baseline ) {
			return array( ! $cursor['stack'], $processed, $skipped, false );
		}
		$missing = $db->get_results(
			$db->prepare(
				"SELECT origin.id,origin.target FROM %i origin LEFT JOIN %i current ON current.job_id=%d AND current.fingerprint=origin.fingerprint WHERE origin.job_id=%d AND origin.id>%d AND origin.digest<>'' AND current.id IS NULL ORDER BY origin.id LIMIT 30",
				$table,
				$table,
				$job['id'],
				$baseline,
				$cursor['missing_after']
			),
			ARRAY_A
		);
		if ( $db->last_error ) {
			throw new \RuntimeException( 'Baseline comparison failed' );
		}
		foreach ( $missing as $row ) {
			$cursor['missing_after'] = (int) $row['id'];
			$absolute                = FileInspector::path( $root, $row['target'] );
			if ( $absolute !== null && ! file_exists( $absolute ) ) {
				$finding( $row['target'], 'Missing File', '', array( 'reason' => 'baseline_path_absent' ) );
			}
		}
		return array( count( $missing ) < 30, $processed, $skipped, false );
	}

	private function coreRootEntry( string $name, bool $isDirectory ): bool {
		if ( in_array( $name, array( 'wp-admin', 'wp-includes' ), true ) ) {
			return true;
		}
		return ! $isDirectory && strtolower( $name ) !== 'wp-config.php' && (bool) preg_match( \Aegivorn\Security\Modules\UploadGuard::EXECUTABLE, $name );
	}

	private function databaseBatch( array &$cursor, callable $finding, ResourceBudget $budget ): array {
		$db                   = $this->storage->db;
		$cursor['table']    ??= 0;
		$cursor['id']       ??= 0;
		$sources              = is_multisite() ? array_slice( self::DATABASE, 0, -1 ) : self::DATABASE;
		[$table, $id, $value] = $sources[ $cursor['table'] ];
		$size                 = $budget->size( 24 );
		$rows                 = $db->get_results(
			$db->prepare(
				'SELECT %i AS row_id, LEFT(%i, 32768) AS sample, CHAR_LENGTH(%i) AS content_length FROM %i WHERE %i>%d ORDER BY %i ASC LIMIT %d',
				$id,
				$value,
				$value,
				$db->$table,
				$id,
				$cursor['id'],
				$id,
				$size
			),
			ARRAY_A
		);
		if ( $db->last_error ) {
			throw new \RuntimeException( 'Database scan failed' );
		}
		$skipped = 0;
		foreach ( $rows as $row ) {
			$cursor['id'] = (int) $row['row_id'];
			$sample       = (string) $row['sample'];
			$reason       = FileInspector::htmlIndicators( $sample ) ? 'hidden_remote_frame' :
				( FileInspector::phpIndicators( $sample ) ? 'php_behavior_combination' :
				( self::hasSuspiciousDbUrl( $sample ) ? 'suspicious_url_or_script' : '' ) );
			$encoded      = $reason === '' && str_contains( $sample, '<?' ) ? EncodedContent::inspect( $sample ) : null;
			$target       = $table . '#' . $cursor['id'];
			$partial      = (int) $row['content_length'] > 32768;
			if ( $partial ) {
				++$skipped;
			}
			if ( $reason !== '' ) {
				$finding(
					$target,
					'Suspicious',
					'',
					array(
						'reason'         => $reason,
						'confidence'     => 'low',
						'partial_sample' => $partial,
					)
				);
			} elseif ( $encoded !== null ) {
				$finding( $target, 'Review Content', '', $encoded + array( 'partial_sample' => $partial ) );
			} elseif ( $partial ) {
				$finding( $target, 'Not Scanned', '', array( 'reason' => 'database_value_sampled' ) );
			}
		}
		if ( count( $rows ) < $size ) {
			++$cursor['table'];
			$cursor['id'] = 0;
		}
		return array( $cursor['table'] >= count( $sources ), count( $rows ), $skipped, false );
	}

	public static function hasSuspiciousDbUrl( string $sample ): bool {
		return (bool) preg_match( '~<\s*script\b[^>]*src=|String\.fromCharCode\s*\(|https?://[a-z0-9-]+\.blogspot\.[a-z]{2,12}/|\b(?:eval|atob)\s*\(\s*[\'"]~i', $sample );
	}

	private function userBatch( array &$cursor, callable $finding, ResourceBudget $budget ): array {
		$db             = $this->storage->db;
		$cursor['id'] ??= 0;
		$size           = $budget->size( 50 );
		$query          = is_multisite()
			? $db->prepare( 'SELECT ID,user_login,user_email,user_pass FROM %i users WHERE ID>%d AND EXISTS(SELECT 1 FROM %i meta WHERE meta.user_id=users.ID AND meta.meta_key=%s) ORDER BY ID LIMIT %d', $db->users, $cursor['id'], $db->usermeta, $db->prefix . 'capabilities', $size )
			: $db->prepare( 'SELECT ID,user_login,user_email,user_pass FROM %i WHERE ID>%d ORDER BY ID LIMIT %d', $db->users, $cursor['id'], $size );
		$rows           = $db->get_results( $query, ARRAY_A );
		if ( $db->last_error ) {
			throw new \RuntimeException( 'User scan failed' );
		}
		$dataset  = Dataset::get();
		$weakList = array( '123456', 'password', 'admin', 'admin123', '12345678', 'qwerty', '111111', '123123', 'letmein', 'welcome', 'pass123', 'root', 'test', '12345', '000000' );
		$keywords = (string) ( \Aegivorn\Security\Core\Settings::get()['blocked_username_keywords'] ?? '' );
		foreach ( $rows as $user ) {
			$id           = (int) $user['ID'];
			$cursor['id'] = $id;
			$risk         = IdentityRisk::evaluate( $user['user_login'], $user['user_email'], $dataset['domains'], $keywords );
			if ( $risk['score'] >= 25 ) {
				$risk['verified']         = false;
				$risk['commerce_history'] = 'unknown';
				$finding( 'user#' . $id, 'Review Account', '', $risk );
			}
			if ( user_can( $id, 'edit_others_posts' ) && ! empty( $user['user_pass'] ) ) {
				foreach ( $weakList as $candidate ) {
					if ( wp_check_password( $candidate, (string) $user['user_pass'], $id ) ) {
						$finding( 'user#' . $id, 'Weak Password', '', array( 'reason' => 'weak_password' ) );
						break;
					}
				}
			}
		}
		return array( count( $rows ) < $size, count( $rows ), 0, false );
	}

	private function advisoryBatch( callable $finding ): array {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		$inventory = array(
			'core:wordpress' => get_bloginfo( 'version' ),
			'php:php'        => PHP_VERSION,
		);
		foreach ( get_plugins() as $slug => $details ) {
			$inventory[ 'plugin:' . $slug ] = $details['Version'];
		}
		foreach ( get_mu_plugins() as $slug => $details ) {
			$inventory[ 'mu:' . $slug ] = $details['Version'];
		}
		foreach ( wp_get_themes() as $slug => $theme ) {
			$inventory[ 'theme:' . $slug ] = $theme->get( 'Version' );
		}
		$dataset = Dataset::get();
		foreach ( $dataset['advisories'] as $record ) {
			$version = $inventory[ $record['product'] ] ?? '';
			if ( $version !== '' && Dataset::applies( $record, $record['product'], $version ) ) {
				$finding(
					$record['product'] . ' / ' . $record['id'],
					'Known Advisory',
					'',
					$record + array(
						'installed'       => $version,
						'dataset_version' => $dataset['version'],
					)
				);
			}
		}
		$checkedPlugins = 0;
		foreach ( array_keys( get_plugins() ) as $pluginFile ) {
			if ( $checkedPlugins >= 10 ) {
				break;
			}
			$slug = str_contains( $pluginFile, '/' ) ? dirname( $pluginFile ) : '';
			if ( $slug === '' || $slug === 'aegivorn-security' ) {
				continue;
			}
			++$checkedPlugins;
			$health = PluginHealth::checkWordPressOrg( $slug );
			if ( ( $health['status'] ?? '' ) === 'abandoned' ) {
				$finding( 'plugin:' . $slug, 'Abandoned Plugin', '', $health );
			} elseif ( ( $health['status'] ?? '' ) === 'removed' ) {
				$finding( 'plugin:' . $slug, 'Removed Plugin', '', $health );
			}
		}
		$contentDir = defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : ABSPATH . 'wp-content';
		foreach ( array( ABSPATH . '.env', ABSPATH . '.git/HEAD', ABSPATH . 'wp-config.php~', ABSPATH . 'wp-config.php.bak', $contentDir . '/debug.log' ) as $exposed ) {
			if ( is_file( $exposed ) ) {
				$finding( $exposed, 'Exposed Sensitive File', '', array( 'reason' => 'exposed_sensitive_file' ) );
			}
		}
		$free = function_exists( 'disk_free_space' ) && is_readable( ABSPATH ) ? disk_free_space( ABSPATH ) : false;
		if ( is_float( $free ) && $free < 104857600.0 ) {
			$finding( ABSPATH, 'Low Disk Space', '', array( 'reason' => 'low_disk_space' ) );
		}
		return array( true, count( $inventory ), 0, false );
	}
}
