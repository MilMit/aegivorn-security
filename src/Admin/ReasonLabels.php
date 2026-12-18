<?php

namespace Aegivorn\Security\Admin;

final class ReasonLabels {
	public static function describe( string $reason ): string {
		if ( str_starts_with( $reason, 'waf_network_' ) ) {
			return __( 'Matched a temporary IP/path network block rule.', 'aegivorn-security' );
		}
		if ( str_starts_with( $reason, 'aegivorn_download_' ) ) {
			return __( 'Administrator exported a security report or configuration file.', 'aegivorn-security' );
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
			'waf_virtual_patch' => __( 'Matched a virtual patch rule for a known plugin exploit pattern.', 'aegivorn-security' ),
			'waf_scanner_probe' => __( 'Automated vulnerability scanner or sensitive backup probe was blocked.', 'aegivorn-security' ),
			'waf_human_rate_limit' => __( 'Human request rate limit exceeded.', 'aegivorn-security' ),
			'waf_crawler_rate_limit' => __( 'Crawler request rate limit exceeded.', 'aegivorn-security' ),
			'waf_banned_url' => __( 'Request matched a trap/banned URL rule.', 'aegivorn-security' ),
			'waf_threat_ip_feed' => __( 'Client IP matched an open Threat Intelligence IP/CIDR blocklist.', 'aegivorn-security' ),
			'file_budget' => __( 'File exceeds the 8 MB scan size limit (e.g. large log or archive).', 'aegivorn-security' ),
			'hidden_remote_frame' => __( 'Hidden HTML/iframe or remote link pattern detected (review for spam or legitimate plugin UI).', 'aegivorn-security' ),
			'php_behavior_combination' => __( 'Suspicious PHP execution/obfuscation pattern detected.', 'aegivorn-security' ),
			'polyglot_media_header' => __( 'Embedded PHP tag found in media file header.', 'aegivorn-security' ),
			'login_blacklisted_username' => __( 'Login attempted with a blacklisted username; IP locked out.', 'aegivorn-security' ),
			'registration_admin_username_blocked' => __( 'Blocked registration attempting to use reserved admin username.', 'aegivorn-security' ),
			'author_scan_blocked' => __( 'Blocked an author username enumeration attempt.', 'aegivorn-security' ),
			'login_captcha_failed' => __( 'Login security check answer was incorrect or expired.', 'aegivorn-security' ),
			'new_network_login_alert' => __( 'Privileged account without 2FA signed in from a new network.', 'aegivorn-security' ),
			'rest_rate_limited' => __( 'Anonymous REST API requests exceeded the rate limit.', 'aegivorn-security' ),
			'login_rate' => __( 'Too many failed login attempts from this IP address.', 'aegivorn-security' ),
			'login_failed' => __( 'Failed WordPress login attempt recorded.', 'aegivorn-security' ),
			'privileged_login' => __( 'An administrator or privileged user signed in.', 'aegivorn-security' ),
			'rest_auth_denied' => __( 'Unauthorized REST API request was denied.', 'aegivorn-security' ),
			'reset_rate' => __( 'Too many password reset requests from this IP address.', 'aegivorn-security' ),
			'checkout_rate' => __( 'Repeated checkout submissions exceeded the rate limit.', 'aegivorn-security' ),
			'checkout_card_testing' => __( 'Repeated failed payment attempts detected (possible card testing).', 'aegivorn-security' ),
			'coupon_enumeration' => __( 'Repeated invalid WooCommerce coupon attempts detected.', 'aegivorn-security' ),
			'ip_auto_blocked' => __( 'IP address was temporarily blocked automatically after repeated abuse.', 'aegivorn-security' ),
			'download_rate_limited' => __( 'Repeated file downloads exceeded the rate limit.', 'aegivorn-security' ),
			'account_quarantined' => __( 'User account was placed in quarantine and its sessions were revoked.', 'aegivorn-security' ),
			'account_released' => __( 'User account was released from quarantine.', 'aegivorn-security' ),
			'trusted_devices_revoked' => __( 'All trusted 2FA devices were revoked for this account.', 'aegivorn-security' ),
			'core_file_repaired' => __( 'A modified WordPress core file was restored from official checksums.', 'aegivorn-security' ),
			'plugin_file_repaired' => __( 'A modified plugin file was restored from official checksums.', 'aegivorn-security' ),
			'totp_enrolled' => __( 'Two-factor authenticator app was enabled.', 'aegivorn-security' ),
			'totp_removed' => __( 'Two-factor authenticator app was disabled.', 'aegivorn-security' ),
			'passkey_enrolled' => __( 'A WebAuthn Passkey was added to a user account.', 'aegivorn-security' ),
			'passkey_revoked' => __( 'A WebAuthn Passkey was removed from a user account.', 'aegivorn-security' ),
			'passkey_login' => __( 'User signed in using a WebAuthn Passkey.', 'aegivorn-security' ),
			'account_created' => __( 'A new WordPress user account was created.', 'aegivorn-security' ),
			'role_set' => __( 'A user role was assigned or changed.', 'aegivorn-security' ),
			'role_added' => __( 'An additional role was added to a user account.', 'aegivorn-security' ),
			'default_role_admin_blocked' => __( 'Blocked an attempt to set the WordPress default user role to Administrator.', 'aegivorn-security' ),
			'unexpected_admin_registration' => __( 'New public registration received Administrator privileges; automatically demoted and quarantined.', 'aegivorn-security' ),
			'admin_fix_default_role' => __( 'Administrator reset the WordPress default user role away from Administrator.', 'aegivorn-security' ),
			'admin_demote_quarantine_admin' => __( 'Administrator demoted and quarantined an Administrator account.', 'aegivorn-security' ),
			'bulk_demote_spam_admins' => __( 'Administrator bulk-demoted and quarantined suspicious Administrator accounts.', 'aegivorn-security' ),
			'application_password_created' => __( 'A WordPress application password was created for a user.', 'aegivorn-security' ),
			'application_password_revoked' => __( 'A WordPress application password was revoked.', 'aegivorn-security' ),
			'registration_risk' => __( 'Registration blocked or flagged due to bot/disposable email risk signals.', 'aegivorn-security' ),
			'username_promo_spam' => __( 'Registration blocked: promo/crypto spam keywords detected in username.', 'aegivorn-security' ),
			'username_bot_promo_pattern' => __( 'Registration blocked: automated bot promo code pattern in username.', 'aegivorn-security' ),
			'username_blocked_keyword' => __( 'Registration blocked: matched custom blocked username keyword.', 'aegivorn-security' ),
			'registration_campaign_burst' => __( 'Registration blocked: repeated spam campaign pattern detected.', 'aegivorn-security' ),
			'registration_post_create_quarantined' => __( 'Bypassed spam account was automatically quarantined upon creation.', 'aegivorn-security' ),
			'upload_active_content' => __( 'Blocked an upload containing executable or active markup.', 'aegivorn-security' ),
			'file_quarantined' => __( 'A flagged file was moved to encrypted quarantine.', 'aegivorn-security' ),
			'file_restored' => __( 'A quarantined file was restored to its original path.', 'aegivorn-security' ),
			'repeated_frontend_404' => __( 'Repeated 404 Not Found probing detected from this network.', 'aegivorn-security' ),
			'comment_burst' => __( 'Rapid automated comment burst detected.', 'aegivorn-security' ),
			'comment_honeypot' => __( 'Comment blocked: hidden honeypot field was filled by a bot.', 'aegivorn-security' ),
			'comment_promo_spam' => __( 'Comment blocked: promotional or bot spam pattern detected.', 'aegivorn-security' ),
			'elementor_form_spam' => __( 'Elementor form submission blocked by anti-spam rules.', 'aegivorn-security' ),
			'ajax_form_burst' => __( 'Anonymous AJAX form/registration burst was rate-limited.', 'aegivorn-security' ),
			'scheduled_spam_cleanup' => __( 'Scheduled Cron cleaned up unverified 0-order spam accounts.', 'aegivorn-security' ),
			'http_private_destination' => __( 'WordPress attempted an outbound HTTP request to a private IP.', 'aegivorn-security' ),
			'xmlrpc_request' => __( 'XML-RPC request observed.', 'aegivorn-security' ),
			'refund_created' => __( 'A WooCommerce order refund was processed.', 'aegivorn-security' ),
			'store_api_checkout' => __( 'WooCommerce Store API checkout order was processed.', 'aegivorn-security' ),
			'classic_checkout' => __( 'WooCommerce Classic Checkout order was processed.', 'aegivorn-security' ),
			'plugin_activated' => __( 'A WordPress plugin was activated.', 'aegivorn-security' ),
			'plugin_deactivated' => __( 'A WordPress plugin was deactivated.', 'aegivorn-security' ),
			'plugin_install_hook_completed' => __( 'A WordPress plugin installation completed.', 'aegivorn-security' ),
			'plugin_update_hook_completed' => __( 'A WordPress plugin update completed.', 'aegivorn-security' ),
			'theme_install_hook_completed' => __( 'A WordPress theme installation completed.', 'aegivorn-security' ),
			'theme_update_hook_completed' => __( 'A WordPress theme update completed.', 'aegivorn-security' ),
			'scan_queued' => __( 'A security scan was queued.', 'aegivorn-security' ),
			'scan_pause' => __( 'A running security scan was paused.', 'aegivorn-security' ),
			'scan_resume' => __( 'A paused security scan was resumed.', 'aegivorn-security' ),
			'scan_cancel' => __( 'A security scan was cancelled.', 'aegivorn-security' ),
			'scan_completed' => __( 'A security scan completed.', 'aegivorn-security' ),
			'scan_budget_reached' => __( 'Scan stopped after reaching the configured resource budget.', 'aegivorn-security' ),
			'scan_batch_interrupted' => __( 'Scan batch was interrupted and rescheduled.', 'aegivorn-security' ),
			'scan_retry_limit' => __( 'Background scan stopped after reaching the retry limit.', 'aegivorn-security' ),
			'admin_wizard_apply' => __( 'Easy Setup Wizard configuration was applied.', 'aegivorn-security' ),
			'admin_save' => __( 'Security settings were saved by an administrator.', 'aegivorn-security' ),
			'admin_quick_firewall_mode' => __( 'Firewall protection mode was updated.', 'aegivorn-security' ),
			'admin_firewall_shadow' => __( 'Firewall rule shadow settings were updated.', 'aegivorn-security' ),
			'admin_early_waf_install' => __( 'Early WAF MU-Plugin loader was installed.', 'aegivorn-security' ),
			'admin_early_waf_remove' => __( 'Early WAF MU-Plugin loader was removed.', 'aegivorn-security' ),
			'admin_account_quarantine' => __( 'An account was quarantined by an administrator.', 'aegivorn-security' ),
			'admin_account_release' => __( 'An account was released from quarantine by an administrator.', 'aegivorn-security' ),
			'dataset_imported' => __( 'Signed threat intelligence dataset was imported.', 'aegivorn-security' ),
			'dataset_rollback' => __( 'Threat intelligence dataset was rolled back.', 'aegivorn-security' ),
			default => ucwords( str_replace( '_', ' ', $reason ) ),
		};
	}

	public static function classification( string $classification ): string {
		return match ( $classification ) {
			'No Match' => __( 'Clean (no threat matched)', 'aegivorn-security' ),
			'Hash Only' => __( 'Hash recorded (oversized file)', 'aegivorn-security' ),
			'Verified Original' => __( 'Verified original file', 'aegivorn-security' ),
			'Outside Scope' => __( 'Outside scan scope', 'aegivorn-security' ),
			'Review Account' => __( 'Review account', 'aegivorn-security' ),
			'Suspicious' => __( 'Suspicious', 'aegivorn-security' ),
			'Matched Hash' => __( 'Matched malware hash', 'aegivorn-security' ),
			'Review Content' => __( 'Review content', 'aegivorn-security' ),
			'Modified Plugin File' => __( 'Modified plugin file', 'aegivorn-security' ),
			'Modified' => __( 'Modified', 'aegivorn-security' ),
			'Unexpected' => __( 'Unexpected file', 'aegivorn-security' ),
			'Vulnerable' => __( 'Known vulnerability', 'aegivorn-security' ),
			'Secret' => __( 'Sensitive credential', 'aegivorn-security' ),
			'Recorded' => __( 'Clean / recorded', 'aegivorn-security' ),
			'Clean' => __( 'Clean', 'aegivorn-security' ),
			'Expected' => __( 'Expected (verified)', 'aegivorn-security' ),
			'Verified' => __( 'Verified', 'aegivorn-security' ),
			'Unreadable' => __( 'Unreadable', 'aegivorn-security' ),
			'Not Scanned' => __( 'Not scanned', 'aegivorn-security' ),
			default => $classification,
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

	public static function scanKind( string $kind ): string {
		return match ( $kind ) {
			'files' => __( 'Malware and files', 'aegivorn-security' ),
			'database' => __( 'Database content', 'aegivorn-security' ),
			'users' => __( 'Existing accounts', 'aegivorn-security' ),
			'core' => __( 'Official WordPress core checksums', 'aegivorn-security' ),
			'core_extra' => __( 'Unexpected WordPress core files', 'aegivorn-security' ),
			'plugins' => __( 'Plugin checksums and abandoned status', 'aegivorn-security' ),
			'secrets' => __( 'Sensitive file inventory', 'aegivorn-security' ),
			'advisories' => __( 'Known advisories', 'aegivorn-security' ),
			'baseline' => __( 'Integrity baseline', 'aegivorn-security' ),
			'integrity' => __( 'Compare file integrity', 'aegivorn-security' ),
			default => $kind,
		};
	}

	public static function severity( string $severity ): string {
		return match ( $severity ) {
			'critical' => __( 'Critical', 'aegivorn-security' ),
			'high' => __( 'High', 'aegivorn-security' ),
			'medium' => __( 'Medium', 'aegivorn-security' ),
			'low' => __( 'Low', 'aegivorn-security' ),
			'info' => __( 'Info', 'aegivorn-security' ),
			default => $severity,
		};
	}

	public static function outcome( string $outcome ): string {
		return match ( $outcome ) {
			'reject' => __( 'Blocked', 'aegivorn-security' ),
			'log' => __( 'Logged', 'aegivorn-security' ),
			'change' => __( 'Changed', 'aegivorn-security' ),
			'allow' => __( 'Allowed', 'aegivorn-security' ),
			'hold' => __( 'Held', 'aegivorn-security' ),
			'quarantine' => __( 'Quarantined', 'aegivorn-security' ),
			'release' => __( 'Released', 'aegivorn-security' ),
			'repair' => __( 'Repaired', 'aegivorn-security' ),
			'export' => __( 'Exported', 'aegivorn-security' ),
			'revoke' => __( 'Revoked', 'aegivorn-security' ),
			default => $outcome,
		};
	}

	public static function module( string $module ): string {
		return match ( $module ) {
			'firewall' => __( 'Firewall', 'aegivorn-security' ),
			'authentication' => __( 'Authentication', 'aegivorn-security' ),
			'registration' => __( 'Registration', 'aegivorn-security' ),
			'privilege' => __( 'Privilege', 'aegivorn-security' ),
			'api' => __( 'REST API', 'aegivorn-security' ),
			'updates' => __( 'Updates', 'aegivorn-security' ),
			'runtime' => __( 'Runtime', 'aegivorn-security' ),
			'admin' => __( 'Admin', 'aegivorn-security' ),
			'scanner', 'scan' => __( 'Scanner', 'aegivorn-security' ),
			'commerce' => __( 'WooCommerce', 'aegivorn-security' ),
			'uploads' => __( 'Uploads', 'aegivorn-security' ),
			'quarantine' => __( 'Quarantine', 'aegivorn-security' ),
			'account' => __( 'Accounts', 'aegivorn-security' ),
			'dataset' => __( 'Datasets', 'aegivorn-security' ),
			'settings' => __( 'Settings', 'aegivorn-security' ),
			'traffic' => __( 'Traffic', 'aegivorn-security' ),
			'antispam' => __( 'Anti-spam', 'aegivorn-security' ),
			'outbound' => __( 'Outbound HTTP', 'aegivorn-security' ),
			'xmlrpc' => __( 'XML-RPC', 'aegivorn-security' ),
			default => $module,
		};
	}

	public static function incidentStatus( string $status ): string {
		return match ( $status ) {
			'open' => __( 'Open', 'aegivorn-security' ),
			'investigating' => __( 'Investigating', 'aegivorn-security' ),
			'contained' => __( 'Contained', 'aegivorn-security' ),
			'resolved' => __( 'Resolved', 'aegivorn-security' ),
			'false_positive' => __( 'False positive', 'aegivorn-security' ),
			'archived' => __( 'Archived', 'aegivorn-security' ),
			default => $status,
		};
	}
}
