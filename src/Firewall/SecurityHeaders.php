<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;

/**
 * Emits standard HTTP Security Headers and optional CSP Report-Only policy
 * with a local violation logging endpoint.
 */
final class SecurityHeaders {
	public function __construct( private readonly Policy $policy, private readonly EventLog $log ) {}

	public function register(): void {
		add_action( 'send_headers', array( $this, 'emit' ), 20 );
		add_action( 'rest_api_init', array( $this, 'registerReportRoute' ) );
	}

	public function emit(): void {
		if ( headers_sent() || Settings::safeMode() || empty( $this->policy->settings['security_headers_enabled'] ?? 1 ) ) {
			return;
		}
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Frame-Options: SAMEORIGIN' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
		header( 'Permissions-Policy: camera=(), microphone=(), geolocation=()' );
		if ( function_exists( 'is_ssl' ) && is_ssl() && ! empty( $this->policy->settings['hsts_enabled'] ) ) {
			header( 'Strict-Transport-Security: max-age=31536000; includeSubDomains' );
		}
		$csp = trim( (string) ( $this->policy->settings['csp_report_only'] ?? '' ) );
		if ( $csp !== '' ) {
			$reportUri = rest_url( 'aegivorn/v1/csp-report' );
			header( 'Content-Security-Policy-Report-Only: ' . $csp . '; report-uri ' . $reportUri );
		}
	}

	public function registerReportRoute(): void {
		register_rest_route(
			'aegivorn/v1',
			'/csp-report',
			array(
				'methods'             => 'POST',
				'permission_callback' => '__return_true',
				'callback'            => function (): \WP_REST_Response {
					$this->log->write( 'firewall', 'csp_violation_reported', 'low', 'log', 0, true );
					return new \WP_REST_Response( array( 'recorded' => true ), 204 );
				},
			)
		);
	}
}
