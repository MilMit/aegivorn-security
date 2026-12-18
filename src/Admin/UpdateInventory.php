<?php

namespace Aegivorn\Security\Admin;

use Aegivorn\Security\Modules\Dataset;

final class UpdateInventory {
	public static function read(): array {
		$core    = get_site_transient( 'update_core' );
		$plugins = get_site_transient( 'update_plugins' );
		$themes  = get_site_transient( 'update_themes' );
		$cache   = array(
			'core'   => $core,
			'plugin' => $plugins,
			'theme'  => $themes,
		);
		$counts  = array();
		$items   = array();
		$latest  = 0;
		foreach ( $cache as $type => $record ) {
			$checked         = (int) ( $record->last_checked ?? 0 );
			$counts[ $type ] = $checked > 0 ? 0 : null;
			$latest          = max( $latest, $checked );
		}

		$current   = get_bloginfo( 'version' );
		$coreEntry = null;
		foreach ( (array) ( $core->updates ?? array() ) as $entry ) {
			$version = $entry->version ?? $entry->current ?? '';
			if ( ( $entry->response ?? '' ) !== 'upgrade' || ! self::validVersion( $version ) || ! version_compare( $version, $current, '>' ) ||
				( $coreEntry && ! version_compare( $version, $coreEntry['next'], '>' ) ) ) {
				continue;
			}
			$coreEntry = self::item( 'core', 'wordpress', 'WordPress', $current, $version, (array) $entry );
		}
		if ( $coreEntry ) {
			$items[]        = $coreEntry;
			$counts['core'] = 1;
		}

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$installed = $plugins && ! empty( $plugins->response ) ? get_plugins() : array();
		foreach ( (array) ( $plugins->response ?? array() ) as $file => $entry ) {
			if ( ! isset( $installed[ $file ] ) || ! self::validVersion( $entry->new_version ?? '' ) ) {
				continue;
			}
			$name    = $file === plugin_basename( AEGIVORN_FILE ) ? __( 'Aegivorn Security', 'aegivorn-security' ) : (string) $installed[ $file ]['Name'];
			$version = (string) $installed[ $file ]['Version'];
			if ( $version !== '' && version_compare( $entry->new_version, $version, '>' ) ) {
				$items[] = self::item( 'plugin', $file, $name, $version, $entry->new_version, (array) $entry );
			}
		}
		foreach ( (array) ( $themes->response ?? array() ) as $slug => $entry ) {
			$entry = (array) $entry;
			if ( ! self::validVersion( $entry['new_version'] ?? '' ) ) {
				continue;
			}
			$theme   = wp_get_theme( $slug );
			$version = (string) $theme->get( 'Version' );
			if ( $theme->exists() && $version !== '' && version_compare( $entry['new_version'], $version, '>' ) ) {
				$items[] = self::item( 'theme', $slug, (string) $theme->get( 'Name' ), $version, $entry['new_version'], $entry );
			}
		}
		$dataset  = Dataset::get();
		$security = 0;
		foreach ( $items as &$item ) {
			$product = $item['type'] . ':' . $item['key'];
			foreach ( $dataset['advisories'] as $record ) {
				if ( Dataset::applies( $record, $product, $item['current'] ) &&
					version_compare( $item['next'], $record['fixed'], '>=' ) ) {
					$item['advisory'] = $record['id'];
					++$security;
					break;
				}
			}
			if ( $item['type'] !== 'core' ) {
				$counts[ $item['type'] ] = (int) $counts[ $item['type'] ] + 1;
			}
		}
		unset( $item );
		return array(
			'items'    => $items,
			'counts'   => $counts,
			'checked'  => $latest,
			'security' => $security,
		);
	}

	private static function validVersion( mixed $version ): bool {
		return is_string( $version ) && (bool) preg_match( '/\A[0-9][A-Za-z0-9.+_-]{0,40}\z/D', $version );
	}

	private static function item( string $type, string $key, string $name, string $current, string $next, array $metadata ): array {
		$php = $metadata['requires_php'] ?? $metadata['php_version'] ?? '';
		$wp  = $metadata['requires'] ?? '';
		$gap = explode( '.', $current )[0] !== explode( '.', $next )[0];
		return array(
			'id'       => substr( hash( 'sha256', $type . ':' . $key ), 0, 24 ),
			'key'      => $key,
			'type'     => $type,
			'name'     => wp_strip_all_tags( $name, true ),
			'current'  => $current,
			'next'     => $next,
			'major'    => $gap,
			'advisory' => '',
			'php'      => self::validVersion( $php ) ? $php : '',
			'wp'       => self::validVersion( $wp ) ? $wp : '',
		);
	}

	public static function compatibility( array $item ): string {
		if ( $item['php'] === '' && $item['wp'] === '' ) {
			return 'unknown';
		}
		if ( ( $item['php'] !== '' && version_compare( PHP_VERSION, $item['php'], '<' ) ) ||
			( $item['wp'] !== '' && version_compare( get_bloginfo( 'version' ), $item['wp'], '<' ) ) ) {
			return 'incompatible';
		}
		return $item['php'] !== '' && ( $item['wp'] !== '' || $item['type'] === 'core' ) ? 'meets' : 'partial';
	}

	public static function nativeUrl( array $item ): string {
		return match ( $item['type'] ) {
			'plugin' => current_user_can( 'update_plugins' ) ? network_admin_url( 'plugins.php' ) : '',
			'theme' => current_user_can( 'update_themes' ) ? network_admin_url( 'themes.php' ) : '',
			'core' => current_user_can( 'update_core' ) ? network_admin_url( 'update-core.php' ) : '',
			default => '',
		};
	}
}
