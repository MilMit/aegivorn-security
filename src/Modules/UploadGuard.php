<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;

final class UploadGuard {
	public const EXECUTABLE = '/(?:^|\.)(?:php[0-9]*|phtml|pht|phar|cgi|pl|py|sh)(?:\.|$)/iD';

	public function __construct( private readonly EventLog $log ) {}

	public function register(): void {
		add_filter( 'wp_handle_upload_prefilter', array( $this, 'check' ) );
		add_filter( 'wp_handle_sideload_prefilter', array( $this, 'check' ) );
	}

	public function check( array $file ): array {
		if ( ! empty( $file['error'] ) || empty( $file['tmp_name'] ) || empty( $file['name'] ) ) {
			return $file;
		}
		$name       = (string) $file['name'];
		$extension  = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
		$executable = (bool) preg_match( self::EXECUTABLE, $name );
		$prefix     = is_file( $file['tmp_name'] ) && is_readable( $file['tmp_name'] ) ? file_get_contents( $file['tmp_name'], false, null, 0, 131072 ) : false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Read a bounded or bundled local file.
		$activeSvg  = is_string( $prefix ) && in_array( $extension, array( 'svg', 'svgz' ), true )
			&& ( $extension === 'svgz' || $file['size'] > 131072 || preg_match( '~<(?:[\w.-]+:)?(?:script|foreignObject)\b|\bon[a-z]+\s*=|<!DOCTYPE|\b(?:href|src)\s*=|\burl\s*\(~i', $prefix ) );
		$php        = is_string( $prefix ) && preg_match( '/<\?(?:php\b|=)/i', $prefix );
		if ( $executable || $activeSvg || $php ) {
			$this->log->write( 'uploads', 'upload_active_content', 'high', 'reject', get_current_user_id() );
			$file['error'] = __( 'This upload contains active content blocked by the site security policy.', 'aegivorn-security' );
		}
		return $file;
	}
}
