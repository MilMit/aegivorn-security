<?php

namespace Aegivorn\Security\Firewall;

final class VirtualPatches {
	private const SCANNER_UA = '/\b(?:wpscan|nuclei|sqlmap|nikto|acunetix|netsparker|nessus|masscan|gobuster|dirbuster|zgrab|python-requests\/2\.)\b/i';

	/**
	 * Evaluate curated virtual patches for common plugin/core exploit vectors and automated vulnerability scanners.
	 *
	 * @return array<string,int>
	 */
	public static function signals( string $path, string $query, string $userAgent, bool $virtualPatching = true, bool $scannerBlocking = true ): array {
		$signals = array();
		$target  = rawurldecode( $path . ( $query !== '' ? '?' . $query : '' ) );

		if ( $scannerBlocking ) {
			if ( $userAgent !== '' && preg_match( self::SCANNER_UA, $userAgent ) ) {
				$signals['waf_scanner_probe'] = 95;
			}
			if ( preg_match( '#(?:^|/)(?:\.git/HEAD|\.svn/entries|\.DS_Store|wp-config\.php~|backup\.sql|dump\.sql)$#i', $path ) ) {
				$signals['waf_scanner_probe'] = 95;
			}
		}

		if ( $virtualPatching ) {
			// WP File Manager / arbitrary file connector patterns.
			if ( preg_match( '~wp-content/plugins/wp-file-manager/lib/php/connector\.minimal\.php~i', $target ) ) {
				$signals['waf_virtual_patch'] = 100;
			}
			// RevSlider / Showbiz LFI & arbitrary download patterns.
			if ( preg_match( '~(?:revslider|showbiz)_show_image.*?(?:img=|file=).*?(?:\.\./|wp-config\.php)~i', $target ) ) {
				$signals['waf_virtual_patch'] = 100;
			}
			// Duplicator / BackupGuard arbitrary file read.
			if ( preg_match( '~action=duplicator_download|wp-content/backups-dup-pro/~i', $target ) && str_contains( $target, '..' ) ) {
				$signals['waf_virtual_patch'] = 95;
			}
			// Generic plugin/theme PHP short-circuit LFI / SSRF in query.
			if ( preg_match( '~(?:template|view|layout|file|download)=[^&]{0,120}(?:\.\./|\.\.\\\\|php://|phar://)~i', $target ) ) {
				$signals['waf_virtual_patch'] = 95;
			}
			// Elementor / Formidable / CF7 / WooCommerce REST/AJAX unauthenticated option-update probes.
			if ( preg_match( '~action=(?:elementor_pro_forms_send_form|wpforms_submit|wpcf7).*?(?:<\s*script|union\s+select|php://)~is', $target ) ) {
				$signals['waf_virtual_patch'] = 90;
			}
		}

		return $signals;
	}
}
