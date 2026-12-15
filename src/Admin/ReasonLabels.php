<?php

namespace Aegivorn\Security\Admin;

final class ReasonLabels {
	public static function describe( string $reason ): string {
		if ( str_starts_with( $reason, 'waf_network_' ) ) {
			return __( 'Matched a temporary IP/path network block rule.', 'aegivorn-security' );
		}
		return match ( $reason ) {
			'waf_path_budget' => __( 'Request URL path exceeded the maximum allowed length (4096 bytes).', 'aegivorn-security' ),
			'waf_path_traversal' => __( 'Attempted directory traversal (../) in the request URL path.', 'aegivorn-security' ),
			'waf_sensitive_path' => __( 'Attempted access to a sensitive file (.env, .git, wp-config backup).', 'aegivorn-security' ),
			'waf_control_character' => __( 'Null byte or control character detected in the request path.', 'aegivorn-security' ),
			'waf_unsafe_scheme' => __( 'Dangerous URI scheme (php:, phar:, data:, javascript:) in a URL parameter.', 'aegivorn-security' ),
			'waf_active_url_parameter' => __( 'Active HTML/script tag (<script>, <iframe>, <svg>) in a URL parameter.', 'aegivorn-security' ),
			'waf_parameter_traversal' => __( 'Directory traversal (../) detected inside a file or path parameter.', 'aegivorn-security' ),
			'waf_database_grammar_in_id' => __( 'SQL injection pattern (UNION SELECT) detected in an ID parameter.', 'aegivorn-security' ),
			'waf_repeated_parameter' => __( 'Duplicate URL parameter (HTTP parameter pollution attempt).', 'aegivorn-security' ),
			'waf_body_sqli' => __( 'SQL injection pattern detected in the request body.', 'aegivorn-security' ),
			'waf_body_xss' => __( 'Active HTML/XSS markup detected in the request body.', 'aegivorn-security' ),
			'waf_body_php_injection' => __( 'PHP code or command execution pattern detected in the request body.', 'aegivorn-security' ),
			'waf_body_object_injection' => __( 'Serialized PHP object injection pattern detected in the request body.', 'aegivorn-security' ),
			'waf_blocked_country' => __( 'Request originated from a country code listed in Blocked Countries.', 'aegivorn-security' ),
			'waf_spoofed_crawler' => __( 'Fake search engine bot User-Agent failed DNS verification.', 'aegivorn-security' ),
			'login_rate' => __( 'Too many failed login attempts from this IP address.', 'aegivorn-security' ),
			'reset_rate' => __( 'Too many password reset requests from this IP address.', 'aegivorn-security' ),
			'checkout_rate' => __( 'Repeated checkout submissions exceeded the rate limit.', 'aegivorn-security' ),
			'download_rate_limited' => __( 'Repeated file downloads exceeded the rate limit.', 'aegivorn-security' ),
			'account_quarantined' => __( 'User account was placed in quarantine and its sessions were revoked.', 'aegivorn-security' ),
			'account_released' => __( 'User account was released from quarantine.', 'aegivorn-security' ),
			'trusted_devices_revoked' => __( 'All trusted 2FA devices were revoked for this account.', 'aegivorn-security' ),
			'core_file_repaired' => __( 'A modified WordPress core file was restored from official checksums.', 'aegivorn-security' ),
			'plugin_file_repaired' => __( 'A modified plugin file was restored from official checksums.', 'aegivorn-security' ),
			'totp_enrolled' => __( 'Two-factor authenticator app was enabled.', 'aegivorn-security' ),
			'totp_removed' => __( 'Two-factor authenticator app was disabled.', 'aegivorn-security' ),
			'account_created' => __( 'A new WordPress user account was created.', 'aegivorn-security' ),
			'role_set' => __( 'A user role was assigned or changed.', 'aegivorn-security' ),
			'role_added' => __( 'An additional role was added to a user account.', 'aegivorn-security' ),
			'application_password_created' => __( 'A WordPress application password was created for a user.', 'aegivorn-security' ),
			'application_password_revoked' => __( 'A WordPress application password was revoked.', 'aegivorn-security' ),
			'registration_risk' => __( 'Registration blocked or flagged due to bot/disposable email risk signals.', 'aegivorn-security' ),
			'scan_retry_limit' => __( 'Background scan stopped after reaching the retry limit.', 'aegivorn-security' ),
			default => ucwords( str_replace( '_', ' ', $reason ) ),
		};
	}

	public static function jobStatus( string $status ): string {
		return match ( $status ) {
			'queued' => __( 'Queued', 'aegivorn-security' ),
			'running' => __( 'Running', 'aegivorn-security' ),
			'paused' => __( 'Paused', 'aegivorn-security' ),
			'completed' => __( 'Completed', 'aegivorn-security' ),
			'limited' => __( 'Limited', 'aegivorn-security' ),
			'cancelled' => __( 'Cancelled', 'aegivorn-security' ),
			'failed' => __( 'Failed', 'aegivorn-security' ),
			default => $status,
		};
	}
}
