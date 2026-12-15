<?php

namespace Aegivorn\Security\Admin;

use Aegivorn\Security\Scan\FileInspector;

final class ComponentInventory {
	public static function inspect(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$plugins = get_plugins();
		$active  = (array) get_option( 'active_plugins', array() );
		$network = is_multisite() ? array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) : array();
		$result  = array(
			'registered' => count( $plugins ),
			'mu'         => count( get_mu_plugins() ),
			'dropins'    => count( get_dropins() ),
			'entries'    => array(),
			'complete'   => false,
		);
		$root    = realpath( WP_PLUGIN_DIR );
		if ( $root === false ) {
			return $result;
		}
		$root = wp_normalize_path( $root );
		foreach ( array_slice( array_merge( $active, $network ), 0, 1000 ) as $entry ) {
			if ( ! is_string( $entry ) || strlen( $entry ) > 255 || ! preg_match( '~\A[A-Za-z0-9._/-]+\.php\z~iD', $entry ) ) {
				continue;
			}
			$path = FileInspector::path( $root, $entry );
			if ( $path === null ) {
				$result['entries'][ $entry ] = 'unresolved';
			} elseif ( ! is_file( $path ) ) {
				$result['entries'][ $entry ] = 'active_file_missing';
			} elseif ( ! isset( $plugins[ $entry ] ) ) {
				$result['entries'][ $entry ] = 'active_metadata_missing';
			}
			if ( count( $result['entries'] ) >= 80 ) {
				return $result;
			}
		}

		$owned = array();
		foreach ( array_keys( $plugins ) as $file ) {
			if ( str_contains( $file, '/' ) ) {
				$owned[ explode( '/', $file, 2 )[0] ] = true;
			}
		}
		$budget = 2000;
		try {
			foreach ( new \FilesystemIterator( $root, \FilesystemIterator::SKIP_DOTS ) as $entry ) {
				if ( --$budget < 0 || count( $result['entries'] ) >= 80 ) {
					return $result;
				}
				$name = $entry->getFilename();
				if ( str_starts_with( $name, '.' ) || isset( $owned[ $name ] ) || $entry->isLink() ) {
					continue;
				}
				if ( $entry->isFile() && self::isPhp( $name ) && ! isset( $plugins[ $name ] ) && $name !== 'index.php' ) {
					$result['entries'][ $name ] ??= 'file_without_header';
				} elseif ( $entry->isDir() ) {
					foreach ( new \FilesystemIterator( $entry->getPathname(), \FilesystemIterator::SKIP_DOTS ) as $child ) {
						if ( --$budget < 0 ) {
							return $result;
						}
						if ( ! $child->isLink() && $child->isFile() && self::isPhp( $child->getFilename() ) ) {
							$result['entries'][ $name . '/' ] = 'directory_without_header';
							break;
						}
					}
				}
			}
		} catch ( \UnexpectedValueException ) {
			return $result;
		}
		$result['complete'] = count( $active ) + count( $network ) <= 1000 && count( $result['entries'] ) < 80;
		return $result;
	}

	private static function isPhp( string $name ): bool {
		return strtolower( pathinfo( $name, PATHINFO_EXTENSION ) ) === 'php';
	}

	public static function render(): void {
		$inventory = self::inspect();
		echo '<div class="ag-metrics">';
		Workspace::metric( __( 'Registered plugins', 'aegivorn-security' ), number_format_i18n( $inventory['registered'] ), '', 'plugin', 'violet' );
		Workspace::metric( __( 'Must-use plugins', 'aegivorn-security' ), number_format_i18n( $inventory['mu'] ), '', 'core', 'blue' );
		Workspace::metric( __( 'Drop-ins', 'aegivorn-security' ), number_format_i18n( $inventory['dropins'] ), '', 'layers', 'green' );
		echo '</div><section class="ag-panel"><h2>' . esc_html__( 'Plugin inventory differences', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Libraries and custom loaders can legitimately appear without a plugin header. Review the origin and purpose of each entry.', 'aegivorn-security' ) . '</p>';
		if ( ! $inventory['complete'] ) {
			echo '<p>' . esc_html__( 'The filesystem inventory ended early because of an access or scan limit.', 'aegivorn-security' ) . '</p>';
		}
		$labels = array(
			'unresolved'               => __( 'Active path could not be resolved locally', 'aegivorn-security' ),
			'active_metadata_missing'  => __( 'Active file without an inventory entry', 'aegivorn-security' ),
			'active_file_missing'      => __( 'Active registry entry with missing file', 'aegivorn-security' ),
			'file_without_header'      => __( 'PHP file without a registered header', 'aegivorn-security' ),
			'directory_without_header' => __( 'Directory with unregistered PHP files', 'aegivorn-security' ),
		);
		if ( $inventory['entries'] ) {
			echo '<ul class="ag-status-list">';
			foreach ( $inventory['entries'] as $path => $kind ) {
				echo '<li><code>' . esc_html( $path ) . '</code><span>' . esc_html( $labels[ $kind ] ) . '</span></li>';
			}
			echo '</ul>';
		} else {
			echo '<p>' . esc_html__( 'No differences were observed in the checked entries.', 'aegivorn-security' ) . '</p>';
		}
		echo '</section>';
	}
}
