<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;

final class XmlRpc {
	public const OPTION  = 'aegivorn_xmlrpc_policy';
	public const METHODS = array( 'wp.getUsersBlogs', 'wp.getProfile', 'wp.getPost', 'wp.getPosts', 'wp.newPost', 'wp.editPost', 'wp.uploadFile' );

	public function __construct( private readonly RateLimiter $rates, private readonly EventLog $log ) {}

	public static function config(): array {
		$saved = get_option( self::OPTION );
		$mode  = $saved['mode'] ?? 'default';
		return array(
			'mode'    => in_array( $mode, array( 'monitor', 'restricted', 'disabled' ), true ) ? $mode : 'default',
			'methods' => is_array( $saved['methods'] ?? null ) ? array_values( array_intersect( self::METHODS, array_filter( $saved['methods'], 'is_string' ) ) ) : array(),
		);
	}

	public static function save( string $mode, array $methods ): bool {
		if ( ! in_array( $mode, array( 'default', 'monitor', 'restricted', 'disabled' ), true ) || array_diff( $methods, self::METHODS ) ||
			( $mode === 'restricted' && ! $methods ) ) {
			return false;
		}
		$options = array(
			'mode'    => $mode,
			'methods' => array_values( array_unique( $methods ) ),
		);
		return update_option( self::OPTION, $options, false ) || self::config() === $options;
	}

	public function register(): void {
		if ( ! defined( 'XMLRPC_REQUEST' ) || ! XMLRPC_REQUEST || Settings::safeMode() ) {
			return;
		}
		$config = self::config();
		if ( $config['mode'] === 'default' ) {
			return;
		}
		if ( $config['mode'] === 'restricted' ) {
			add_filter( 'xmlrpc_methods', static fn ( array $methods ): array => array_intersect_key( $methods, array_flip( $config['methods'] ) ), PHP_INT_MAX );
		}
		add_action( 'init', fn () => $this->observe( $config['mode'] ), -90 );
	}

	private function observe( string $mode ): void {
		if ( $mode === 'disabled' ) {
			$this->reject( 'xmlrpc_disabled', 403 );
		}
		if ( $mode === 'restricted' ) {
			$length = Request::input( $_SERVER, 'CONTENT_LENGTH', 20 );
			if ( ctype_digit( $length ) && (int) $length > 2_097_152 ) {
				$this->reject( 'xmlrpc_size_limit', 413 );
			}
			$peer  = Request::ip();
			$retry = $peer === '' ? null : $this->rates->consume( 'xmlrpc-requests', $peer, 30, 60 );
			if ( $retry !== null && $retry > 0 ) {
				if ( ! empty( Settings::get()['auto_block_ip'] ) && NetworkRules::blockIp( $peer, 60 ) !== '' ) {
					$this->log->write( 'firewall', 'ip_auto_blocked', 'high', 'block', 0, true );
				}
				header( 'Retry-After: ' . $retry );
				$this->reject( 'xmlrpc_rate_limit', 429 );
			}
		}
		if ( $this->rates->consume( 'xmlrpc-audit', 'site', 30, 60 ) === 0 ) {
			$this->log->write( 'xmlrpc', 'xmlrpc_request', 'info', 'log', 0, true );
		}
	}

	private function reject( string $reason, int $status ): never {
		if ( $this->rates->consume( 'xmlrpc-audit', 'site', 30, 60 ) === 0 ) {
			$this->log->write( 'xmlrpc', $reason, 'medium', 'reject', 0, true );
		}
		nocache_headers();
		status_header( $status );
		wp_die( esc_html__( 'XML-RPC access is restricted by site policy.', 'aegivorn-security' ), '', array( 'response' => absint( $status ) ) );
		exit;
	}
}
