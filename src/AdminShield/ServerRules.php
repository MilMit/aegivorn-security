<?php

namespace Aegivorn\Security\AdminShield;

final class ServerRules {
	private const FILES = '(?:^|/)(?:\.(?:git|svn)(?:/|$)|(?:\.env(?:\.[^/]+)?|\.htaccess|\.htpasswd|\.user\.ini|debug\.log|error_log|phpinfo\.php|wp-config\.php(?:[.~][^/]*)?|[^/]+\.sql(?:\.gz)?)(?:/|$))';
	private const PHP   = '\.(?:php[0-9]*|phtml|pht|phar)(?:[./]|$)';

	public static function uploadPath(): string {
		$upload = wp_parse_url( (string) ( wp_get_upload_dir()['baseurl'] ?? '' ) );
		$site   = wp_parse_url( home_url() );
		if ( ! is_array( $upload ) || ! is_array( $site ) || empty( $upload['host'] ) || strcasecmp( $upload['host'], $site['host'] ?? '' ) !== 0 ||
			( $upload['port'] ?? null ) !== ( $site['port'] ?? null ) ) {
			return '';
		}
		return rtrim( $upload['path'] ?? '', '/' );
	}

	public static function supportsUploadPath( string $path ): bool {
		return preg_match( '~\A/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\z~D', $path ) === 1;
	}

	public static function render( string $server, string $uploads ): string {
		$paths = array( self::FILES );
		if ( self::supportsUploadPath( $uploads ) ) {
			$prefix  = $server === 'litespeed' ? '^/?' . ltrim( $uploads, '/' ) : '^' . $uploads;
			$paths[] = $prefix . '/.*' . self::PHP;
		}
		$output = '';
		if ( $server === 'litespeed' ) {
			$output = "RewriteEngine On\n";
		}
		foreach ( $paths as $pattern ) {
			$output .= match ( $server ) {
				'apache' => '<LocationMatch "(?i)' . $pattern . '"' . ">\n    Require all denied\n</LocationMatch>\n\n",
				'nginx' => 'location ~* "' . $pattern . '"' . " {\n    return 403;\n}\n\n",
				'litespeed' => 'RewriteRule ' . $pattern . " - [F,L,NC]\n",
				default => '',
			};
		}
		return rtrim( $output );
	}

	public static function uploadsHtaccessPath(): string {
		$dir = wp_get_upload_dir()['basedir'] ?? '';
		return is_string( $dir ) && $dir !== '' ? rtrim( $dir, '/\\' ) . '/.htaccess' : '';
	}

	public static function uploadsHardened(): bool {
		$file = self::uploadsHtaccessPath();
		if ( $file === '' || ! is_file( $file ) ) {
			return false;
		}
		$content = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Read local uploads .htaccess marker state.
		return is_string( $content ) && str_contains( $content, '# BEGIN Aegivorn Uploads PHP Guard' );
	}

	public static function hardenUploads( bool $enable ): bool {
		$file = self::uploadsHtaccessPath();
		if ( $file === '' ) {
			return false;
		}
		$misc = ABSPATH . 'wp-admin/includes/misc.php';
		if ( ! function_exists( 'insert_with_markers' ) && is_file( $misc ) ) {
			// @phpstan-ignore requireOnce.fileNotFound
			require_once $misc;
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			return false;
		}
		$lines = $enable ? array(
			'<FilesMatch "\.(?:php[0-9]*|phtml|pht|phar)$">',
			'    <IfModule mod_authz_core.c>',
			'        Require all denied',
			'    </IfModule>',
			'    <IfModule !mod_authz_core.c>',
			'        Order allow,deny',
			'        Deny from all',
			'    </IfModule>',
			'</FilesMatch>',
		) : array();
		return insert_with_markers( $file, 'Aegivorn Uploads PHP Guard', $lines );
	}

	public static function litespeedNoabortEnabled(): bool {
		$file = ABSPATH . '.htaccess';
		if ( ! is_file( $file ) ) {
			return false;
		}
		$content = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Read root .htaccess marker state.
		return is_string( $content ) && str_contains( $content, '# BEGIN Aegivorn LiteSpeed Noabort' );
	}

	public static function litespeedNoabort( bool $enable ): bool {
		$file = ABSPATH . '.htaccess';
		$misc = ABSPATH . 'wp-admin/includes/misc.php';
		if ( ! function_exists( 'insert_with_markers' ) && is_file( $misc ) ) {
			// @phpstan-ignore requireOnce.fileNotFound
			require_once $misc;
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			return false;
		}
		$lines = $enable ? array(
			'<IfModule Litespeed>',
			'    RewriteEngine On',
			'    RewriteRule .* - [E=noabort:1]',
			'</IfModule>',
		) : array();
		return insert_with_markers( $file, 'Aegivorn LiteSpeed Noabort', $lines );
	}

	/**
	 * Automatically syncs active whole-IP temporary blocks to root .htaccess (Apache/LiteSpeed)
	 * so blocked attackers are dropped before PHP executes.
	 */
	public static function syncIpBlocks( ?bool $forceEnable = null ): bool {
		if ( ! defined( 'ABSPATH' ) ) {
			return false;
		}
		$file = ABSPATH . '.htaccess';
		if ( ! is_file( $file ) || ! wp_is_writable( $file ) ) {
			return false;
		}
		$software = strtolower( is_string( $_SERVER['SERVER_SOFTWARE'] ?? null ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '' );
		if ( $software !== '' && str_contains( $software, 'nginx' ) && ! str_contains( $software, 'apache' ) && ! str_contains( $software, 'litespeed' ) ) {
			return false;
		}
		$misc = ABSPATH . 'wp-admin/includes/misc.php';
		if ( ! function_exists( 'insert_with_markers' ) && is_file( $misc ) ) {
			// @phpstan-ignore requireOnce.fileNotFound
			require_once $misc;
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			return false;
		}
		$settings = \Aegivorn\Security\Core\Settings::get();
		$enabled  = $forceEnable ?? ! empty( $settings['htaccess_ip_sync'] );
		$proxies  = trim( (string) ( $settings['trusted_proxies'] ?? '' ) );
		if ( ! $enabled || $proxies !== '' ) {
			return insert_with_markers( $file, 'Aegivorn IP Block', array() );
		}
		$allowlist = (string) ( $settings['admin_ip_allowlist'] ?? '' );
		$selfIp    = \Aegivorn\Security\Http\Request::ip();
		$rules     = \Aegivorn\Security\Firewall\NetworkRules::active();
		$ips       = array();
		foreach ( $rules as $rule ) {
			if ( ( $rule['method'] ?? '' ) !== 'ALL' || ( $rule['path'] ?? '' ) !== '/*' ) {
				continue;
			}
			$net = trim( (string) ( $rule['network'] ?? '' ) );
			if ( $net === '' || str_contains( $net, "\n" ) ) {
				continue;
			}
			$baseIp = explode( '/', $net, 2 )[0];
			if ( filter_var( $baseIp, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) === false ) {
				continue;
			}
			if ( $selfIp !== '' && \Aegivorn\Security\Core\Settings::ipInNetworks( $selfIp, $net ) ) {
				continue;
			}
			if ( $allowlist !== '' && \Aegivorn\Security\Core\Settings::ipInNetworks( $baseIp, $allowlist ) ) {
				continue;
			}
			$ips[] = $net;
			if ( count( $ips ) >= 40 ) {
				break;
			}
		}
		$ips = array_values( array_unique( $ips ) );
		if ( ! $ips ) {
			return insert_with_markers( $file, 'Aegivorn IP Block', array() );
		}
		$lines = array(
			'<IfModule mod_authz_core.c>',
			'    <RequireAll>',
			'        Require all granted',
		);
		foreach ( $ips as $ip ) {
			$lines[] = '        Require not ip ' . $ip;
		}
		$lines[] = '    </RequireAll>';
		$lines[] = '</IfModule>';
		$lines[] = '<IfModule !mod_authz_core.c>';
		$lines[] = '    Order Allow,Deny';
		$lines[] = '    Allow from all';
		foreach ( $ips as $ip ) {
			$lines[] = '    Deny from ' . $ip;
		}
		$lines[] = '</IfModule>';
		return insert_with_markers( $file, 'Aegivorn IP Block', $lines );
	}

	/**
	 * Counts IPs currently enforced in the root .htaccess Aegivorn IP Block section.
	 */
	public static function htaccessBlockedCount(): int {
		if ( ! defined( 'ABSPATH' ) ) {
			return 0;
		}
		$file = ABSPATH . '.htaccess';
		if ( ! is_file( $file ) ) {
			return 0;
		}
		$content = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Read local .htaccess block count.
		if ( ! is_string( $content ) || ! preg_match( '/# BEGIN Aegivorn IP Block(.*?)# END Aegivorn IP Block/s', $content, $m ) ) {
			return 0;
		}
		return (int) preg_match_all( '/^\s*Require not ip\s+/m', $m[1] );
	}
}
