<?php

namespace Aegivorn\Security\Scan;

use Aegivorn\Security\Core\EventLog;

/**
 * Monitors plugin updates (`upgrader_process_complete`) for potential supply-chain
 * compromises introducing obfuscated eval/shell primitives or suspicious outbound calls.
 */
final class UpdateSupplyChainGuard {
	public function __construct( private readonly EventLog $log ) {}

	public function register(): void {
		add_action( 'upgrader_process_complete', array( $this, 'inspectUpdatedPlugins' ), 20, 2 );
	}

	public function inspectUpdatedPlugins( mixed $upgrader, array $hookExtra ): void {
		if ( ( $hookExtra['type'] ?? '' ) !== 'plugin' || ! defined( 'WP_PLUGIN_DIR' ) ) {
			return;
		}
		$plugins = array();
		if ( ! empty( $hookExtra['plugins'] ) && is_array( $hookExtra['plugins'] ) ) {
			$plugins = $hookExtra['plugins'];
		} elseif ( ! empty( $hookExtra['plugin'] ) && is_string( $hookExtra['plugin'] ) ) {
			$plugins = array( $hookExtra['plugin'] );
		}

		$findings = array();
		foreach ( array_slice( $plugins, 0, 15 ) as $pluginFile ) {
			$slug = dirname( (string) $pluginFile );
			if ( $slug === '.' || $slug === '' || $slug === 'aegivorn-security' ) {
				continue;
			}
			$dir = trailingslashit( WP_PLUGIN_DIR ) . $slug;
			if ( ! is_dir( $dir ) ) {
				continue;
			}
			$findings = array_merge( $findings, $this->scanPluginDir( $dir ) );
		}

		if ( ! empty( $findings ) ) {
			update_option( 'aegivorn_supply_chain_alerts', array_slice( $findings, 0, 50 ), false );
			$this->log->write( 'integrity', 'supply_chain_suspicious_update', 'high', 'alert', get_current_user_id(), true );
		}
	}

	public function scanPluginDir( string $dir ): array {
		$hits  = array();
		$count = 0;
		try {
			$it = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS ) );
			foreach ( $it as $file ) {
				if ( ! $file->isFile() || strtolower( $file->getExtension() ) !== 'php' ) {
					continue;
				}
				if ( ++$count > 200 || $file->getSize() > 524288 ) {
					continue;
				}
				$code = file_get_contents( $file->getPathname() ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Read a bounded local plugin file during an offline integrity scan.
				if ( ! is_string( $code ) ) {
					continue;
				}
				if ( preg_match( '/\beval\s*\(\s*(?:base64_decode|gzinflate|str_rot13)\s*\(|\b(?:shell_exec|passthru|proc_open)\s*\(\s*\$_(?:GET|POST|REQUEST)/i', $code ) ) {
					$hits[] = array(
						'file'     => str_replace( ABSPATH, '', $file->getPathname() ),
						'severity' => 'critical',
						'time'     => gmdate( 'Y-m-d H:i:s' ),
					);
				}
			}
		} catch ( \Throwable $error ) {
			do_action( 'aegivorn_scan_warning', 'update_supply_chain_incomplete' );
		}
		return $hits;
	}
}
