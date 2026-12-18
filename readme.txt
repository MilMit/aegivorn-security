=== Aegivorn Security ===
Contributors: milmit
Tags: security, firewall, malware scanner, two-factor authentication, woocommerce
Requires at least: 6.9
Tested up to: 7.2
Requires PHP: 8.3
Stable tag: 1.0.2
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html

Self-hosted WordPress security monitoring, bounded scans, and account protection.

== Description ==

Aegivorn Security runs locally. The Security Center includes activity logs, read-only malware and database content scans, file baseline comparison, local advisory matching, and diagnostics. Account security includes rate limits, email verification, optional TOTP and HTTPS passkeys. Standard registration forms can use locally served ALTCHA or a one-use email code. WooCommerce checkout is monitored by default, with optional submission rate limits. An administrator may fetch and cache the official WordPress checksums for offline verification.

Monitor only is the default firewall mode. WordPress password rate limits and upload checks have individual settings. See docs/coverage.md for the supported hooks and feature limits. Review the documented release status before installing outside a test site.

== Installation ==

Install with Plugins > Add Plugin > Upload Plugin, activate, and open Aegivorn Security. See docs/installation.md for prerequisites, scheduled workers, and emergency recovery.

== Frequently Asked Questions ==

= Does this plugin need an external service? =

Local protection and scans do not require a cloud account or an external scanning service. Email delivery uses the site's configured WordPress mail transport. Notifications are opt-in.

= Does it protect static files or direct network traffic? =

Request inspection runs inside WordPress. Host and upstream security controls cover web server routes and network traffic.

= What does uninstall remove? =

By default security data is retained. The deletion option in Settings removes Aegivorn-owned data, including encrypted quarantine, when the plugin is uninstalled.

== Changelog ==

= 1.0.2 =
* Set distinct plugin and author URLs for WordPress.org directory submission.

= 1.0.1 =
* Hardened security event handling, admin reporting, request inspection, account verification, and checkout edge cases.
* Improved CI coverage, package validation, and release documentation.

= 1.0.0 =
* Added custom/Elementor/AJAX anti-spam protection and comment honeypot validation.
* Added WooCommerce card-testing and coupon enumeration protection.
* Added scheduled Cron spam account cleanup, automatic IP blocking for repeated 404/REST/XML-RPC abuse, active session IP/browser visibility, and weekly email/webhook digests.

= 1.0.0-beta.7 =
* Added opt-in background GitHub advisory feed updates and signed Release manifest verification.

= 1.0.0-beta.6 =
* Added an independent offline AGIP workflow, local AGIP upload, configurable public key rotation, and verified rollback.
* Added dataset provenance and release metrics, hash-only report export and a local research inbox.

= 1.0.0-beta.5 =
* Added temporary network rules, searchable block references, optional traffic sampling, and XML-RPC access controls.
* Added file-finding review states and detector-change handling in resumed scans.

= 1.0.0-beta.4 =
* Added the optional single-site login URL, temporary admin lockdown, targeted account lookup control, and selected sensitive action password confirmation.
* Added web server rule previews and WP-CLI recovery commands to Admin Shield.

= 1.0.0-beta.3 =
* Added file and media evidence, bounded Base64 inspection, sensitive file inventory, and plugin registry comparison.
* Added the Antivirus and Components views, selected runtime change logging, and audit events for authorized exports.
