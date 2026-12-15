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
}
