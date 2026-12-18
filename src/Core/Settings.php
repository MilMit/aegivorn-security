<?php

namespace Aegivorn\Security\Core;

use Aegivorn\Security\Scan\ResourceBudget;
use Aegivorn\Security\Modules\Firewall;

final class Settings {
	public const DEFAULTS = array(
		'mode'                      => 'monitor',
		'scan_profile'              => 'adaptive',
		'firewall'                  => true,
		'firewall_shadow'           => array(),
		'authentication'            => true,
		'passkeys'                  => false,
		'registration'              => true,
		'registration_proof'        => false,
		'uploads'                   => true,
		'download_guard'            => false,
		'antispam'                  => true,
		'commerce'                  => true,
		'checkout_guard'            => false,
		'outbound'                  => true,
		'monitor_404'               => false,
		'hardening'                 => false,
		'alerts'                    => false,
		'retention'                 => 30,
		'delete_data'               => false,
		'admin_ip_allowlist'        => '',
		'trusted_proxies'           => '',
		'trusted_proxy_header'      => 'X-Forwarded-For',
		'firewall_inspect_body'     => false,
		'firewall_exceptions'       => '',
		'trusted_devices'           => false,
		'blocked_countries'         => '',
		'country_header'            => 'CF-IPCountry',
		'traffic_mode'              => 'off',
		'enforce_2fa_roles'         => '',
		'enforce_2fa_grace_days'    => 7,
		'lockout_invalid_usernames' => false,
		'verify_crawlers'           => false,
		'virtual_patching'          => true,
		'scanner_blocking'          => true,
		'rest_rate_limit'           => false,
		'scheduled_scan'            => 'off',
		'auto_spam_cleanup'         => 'off',
		'auto_spam_cleanup_days'    => 7,
		'auto_block_ip'             => false,
		'auto_block_threshold'      => 20,
		'htaccess_ip_sync'          => true,
		'weekly_digest'             => false,
		'blocked_username_keywords' => '',
		'alert_webhook_url'         => '',
		'waf_allowlist_ips'         => '',
		'human_rate_limit'          => 0,
		'crawler_rate_limit'        => 0,
		'rate_limit_action'         => 'throttle',
		'scan_sensitivity'          => 'standard',
		'login_captcha'             => false,
		'login_email_verify'        => false,
		'alert_events'              => '',
		'mask_login_errors'         => false,
		'disable_author_scan'       => false,
		'hide_wp_version'           => false,
		'block_admin_registration'  => false,
		'enforce_strong_passwords'  => false,
		'login_user_blacklist'      => '',
		'login_max_failures'        => 20,
		'login_max_forgot'          => 5,
		'login_fail_window_mins'    => 5,
		'login_lockout_mins'        => 15,
		'banned_urls'               => '',
		'block_custom_text'         => '',
		'country_block_redirect'    => '',
		'allowed_404s'              => '',
		'human_404_limit'           => 20,
		'crawler_404_limit'         => 40,
		'whitelisted_services'      => '',
		'scan_exclude'              => '',
		'alert_emails'              => '',
		'alert_max_hourly'          => 10,
		'traffic_ignore_users'      => false,
		'traffic_ignore_ips'        => '',
		'traffic_ignore_ua'         => '',
		'threat_ip_feed'            => false,
		'scan_images'               => false,
		'abuseipdb_api_key'         => '',
		'abuseipdb_min_confidence'  => 90,
	);

	public static function get(): array {
		$saved = get_option( 'aegivorn_settings', array() );
		return self::normalize( is_array( $saved ) ? $saved : array() );
	}

	public static function normalize( array $input ): array {
		$result = self::DEFAULTS;
		foreach ( $result as $key => $default ) {
			if ( is_bool( $default ) && isset( $input[ $key ] ) ) {
				$result[ $key ] = true === $input[ $key ] || '1' === $input[ $key ];
			}
		}
		if ( in_array( $input['mode'] ?? '', array( 'disabled', 'monitor', 'learning', 'balanced', 'strict', 'custom' ), true ) ) {
			$result['mode'] = $input['mode'];
		}
		if ( in_array( $input['scan_profile'] ?? '', ResourceBudget::PROFILES, true ) ) {
			$result['scan_profile'] = $input['scan_profile'];
		}
		if ( is_array( $input['firewall_shadow'] ?? null ) ) {
			$result['firewall_shadow'] = array_values( array_intersect( array_keys( Firewall::CONFIDENCE ), array_filter( $input['firewall_shadow'], 'is_string' ) ) );
		}
		if ( isset( $input['retention'] ) && is_scalar( $input['retention'] ) ) {
			$result['retention'] = max( 7, min( 90, (int) $input['retention'] ) );
		}
		if ( is_string( $input['admin_ip_allowlist'] ?? null ) ) {
			$entries                      = preg_split( '/[\r\n,]+/', $input['admin_ip_allowlist'] ) ?: array();
			$valid                        = array_filter( array_map( array( self::class, 'validNetwork' ), $entries ) );
			$result['admin_ip_allowlist'] = implode( "\n", array_values( array_unique( $valid ) ) );
		}
		if ( is_string( $input['trusted_proxies'] ?? null ) ) {
			$entries                   = preg_split( '/[\r\n,]+/', $input['trusted_proxies'] ) ?: array();
			$valid                     = array_filter( array_map( array( self::class, 'validNetwork' ), $entries ) );
			$result['trusted_proxies'] = implode( "\n", array_values( array_unique( $valid ) ) );
		}
		if ( in_array( $input['trusted_proxy_header'] ?? '', array( 'X-Forwarded-For', 'CF-Connecting-IP', 'X-Real-IP', 'True-Client-IP' ), true ) ) {
			$result['trusted_proxy_header'] = $input['trusted_proxy_header'];
		}
		if ( is_string( $input['firewall_exceptions'] ?? null ) ) {
			$lines = preg_split( '/\R+/', trim( $input['firewall_exceptions'] ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
			$clean = array();
			foreach ( array_slice( $lines, 0, 100 ) as $line ) {
				$line = trim( $line );
				if ( $line !== '' && strlen( $line ) <= 256 && preg_match( '/\A\/[A-Za-z0-9\-._~\/]*(?:\|[a-z0-9_]+)?\z/', $line ) ) {
					$clean[ $line ] = true;
				}
			}
			$result['firewall_exceptions'] = implode( "\n", array_keys( $clean ) );
		}
		if ( is_string( $input['blocked_countries'] ?? null ) ) {
			$codes                       = preg_split( '/[\r\n,\s]+/', strtoupper( $input['blocked_countries'] ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
			$valid                       = array_values( array_unique( array_filter( $codes, static fn ( string $c ): bool => (bool) preg_match( '/\A[A-Z]{2}\z/', $c ) ) ) );
			$result['blocked_countries'] = implode( ',', array_slice( $valid, 0, 250 ) );
		}
		if ( in_array( $input['country_header'] ?? '', array( 'CF-IPCountry', 'X-Country-Code', 'GeoIP-Country-Code' ), true ) ) {
			$result['country_header'] = $input['country_header'];
		}
		if ( in_array( $input['traffic_mode'] ?? '', array( 'off', 'sampled', 'full' ), true ) ) {
			$result['traffic_mode'] = $input['traffic_mode'];
		}
		if ( in_array( $input['scheduled_scan'] ?? '', array( 'off', 'daily', 'weekly' ), true ) ) {
			$result['scheduled_scan'] = $input['scheduled_scan'];
		}
		if ( in_array( $input['auto_spam_cleanup'] ?? '', array( 'off', 'quarantine', 'delete' ), true ) ) {
			$result['auto_spam_cleanup'] = $input['auto_spam_cleanup'];
		}
		if ( isset( $input['auto_spam_cleanup_days'] ) && is_scalar( $input['auto_spam_cleanup_days'] ) ) {
			$result['auto_spam_cleanup_days'] = max( 1, min( 90, (int) $input['auto_spam_cleanup_days'] ) );
		}
		if ( isset( $input['auto_block_threshold'] ) && is_scalar( $input['auto_block_threshold'] ) ) {
			$result['auto_block_threshold'] = max( 5, min( 200, (int) $input['auto_block_threshold'] ) );
		}
		if ( is_string( $input['waf_allowlist_ips'] ?? null ) ) {
			$entries                     = preg_split( '/[\r\n,]+/', $input['waf_allowlist_ips'] ) ?: array();
			$valid                       = array_filter( array_map( array( self::class, 'validNetwork' ), $entries ) );
			$result['waf_allowlist_ips'] = implode( "\n", array_values( array_unique( $valid ) ) );
		}
		if ( isset( $input['human_rate_limit'] ) && is_scalar( $input['human_rate_limit'] ) ) {
			$val                        = (int) $input['human_rate_limit'];
			$result['human_rate_limit'] = $val <= 0 ? 0 : max( 10, min( 600, $val ) );
		}
		if ( isset( $input['crawler_rate_limit'] ) && is_scalar( $input['crawler_rate_limit'] ) ) {
			$val                          = (int) $input['crawler_rate_limit'];
			$result['crawler_rate_limit'] = $val <= 0 ? 0 : max( 10, min( 600, $val ) );
		}
		if ( in_array( $input['rate_limit_action'] ?? '', array( 'throttle', 'block' ), true ) ) {
			$result['rate_limit_action'] = $input['rate_limit_action'];
		}
		if ( in_array( $input['scan_sensitivity'] ?? '', array( 'low', 'standard', 'high' ), true ) ) {
			$result['scan_sensitivity'] = $input['scan_sensitivity'];
		}
		if ( is_string( $input['alert_events'] ?? null ) ) {
			$evts                   = preg_split( '/[\r\n,\s]+/', strtolower( $input['alert_events'] ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
			$valid                  = array_values( array_unique( array_filter( $evts, static fn ( string $e ): bool => (bool) preg_match( '/\A[a-z0-9_]{2,64}\z/', $e ) ) ) );
			$result['alert_events'] = implode( ',', array_slice( $valid, 0, 50 ) );
		}
		if ( is_string( $input['login_user_blacklist'] ?? null ) ) {
			$users                          = preg_split( '/[\r\n,]+/', strtolower( $input['login_user_blacklist'] ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
			$result['login_user_blacklist'] = implode( "\n", array_slice( array_values( array_unique( array_filter( array_map( 'trim', $users ) ) ) ), 0, 100 ) );
		}
		if ( isset( $input['login_max_failures'] ) && is_scalar( $input['login_max_failures'] ) ) {
			$result['login_max_failures'] = max( 3, min( 100, (int) $input['login_max_failures'] ) );
		}
		if ( isset( $input['login_max_forgot'] ) && is_scalar( $input['login_max_forgot'] ) ) {
			$result['login_max_forgot'] = max( 2, min( 50, (int) $input['login_max_forgot'] ) );
		}
		if ( isset( $input['login_fail_window_mins'] ) && is_scalar( $input['login_fail_window_mins'] ) ) {
			$result['login_fail_window_mins'] = max( 1, min( 60, (int) $input['login_fail_window_mins'] ) );
		}
		if ( isset( $input['login_lockout_mins'] ) && is_scalar( $input['login_lockout_mins'] ) ) {
			$result['login_lockout_mins'] = max( 5, min( 1440, (int) $input['login_lockout_mins'] ) );
		}
		foreach ( array( 'banned_urls', 'allowed_404s', 'scan_exclude', 'traffic_ignore_ua' ) as $lineField ) {
			if ( is_string( $input[ $lineField ] ?? null ) ) {
				$lines                = preg_split( '/\R+/', trim( $input[ $lineField ] ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
				$result[ $lineField ] = implode( "\n", array_slice( array_values( array_unique( array_map( 'trim', $lines ) ) ), 0, 100 ) );
			}
		}
		if ( is_string( $input['block_custom_text'] ?? null ) ) {
			$stripped                    = function_exists( 'wp_strip_all_tags' ) ? wp_strip_all_tags( $input['block_custom_text'] ) : strip_tags( $input['block_custom_text'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.strip_tags_strip_tags -- Fallback for isolated unit tests without WordPress loaded.
			$result['block_custom_text'] = substr( trim( $stripped ), 0, 500 );
		}
		if ( is_string( $input['country_block_redirect'] ?? null ) ) {
			$url                              = trim( $input['country_block_redirect'] );
			$result['country_block_redirect'] = ( $url === '' || ( strlen( $url ) <= 512 && filter_var( $url, FILTER_VALIDATE_URL ) !== false && str_starts_with( $url, 'https://' ) ) ) ? $url : '';
		}
		if ( isset( $input['human_404_limit'] ) && is_scalar( $input['human_404_limit'] ) ) {
			$result['human_404_limit'] = max( 5, min( 200, (int) $input['human_404_limit'] ) );
		}
		if ( isset( $input['crawler_404_limit'] ) && is_scalar( $input['crawler_404_limit'] ) ) {
			$result['crawler_404_limit'] = max( 5, min( 400, (int) $input['crawler_404_limit'] ) );
		}
		if ( is_string( $input['whitelisted_services'] ?? null ) ) {
			$svcs                           = preg_split( '/[\r\n,\s]+/', strtolower( $input['whitelisted_services'] ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
			$result['whitelisted_services'] = implode( ',', array_values( array_intersect( array( 'uptimerobot', 'cloudflare', 'jetpack' ), $svcs ) ) );
		}
		if ( is_string( $input['alert_emails'] ?? null ) ) {
			$emails                 = preg_split( '/[\r\n,\s]+/', $input['alert_emails'], -1, PREG_SPLIT_NO_EMPTY ) ?: array();
			$valid                  = array_values( array_unique( array_filter( $emails, static fn ( string $e ): bool => filter_var( $e, FILTER_VALIDATE_EMAIL ) !== false ) ) );
			$result['alert_emails'] = implode( ',', array_slice( $valid, 0, 20 ) );
		}
		if ( isset( $input['alert_max_hourly'] ) && is_scalar( $input['alert_max_hourly'] ) ) {
			$result['alert_max_hourly'] = max( 1, min( 100, (int) $input['alert_max_hourly'] ) );
		}
		if ( is_string( $input['traffic_ignore_ips'] ?? null ) ) {
			$entries                      = preg_split( '/[\r\n,]+/', $input['traffic_ignore_ips'] ) ?: array();
			$valid                        = array_filter( array_map( array( self::class, 'validNetwork' ), $entries ) );
			$result['traffic_ignore_ips'] = implode( "\n", array_values( array_unique( $valid ) ) );
		}
		if ( is_string( $input['abuseipdb_api_key'] ?? null ) ) {
			$key                         = trim( $input['abuseipdb_api_key'] );
			$result['abuseipdb_api_key'] = preg_match( '/\A[A-Za-z0-9]{20,128}\z/', $key ) ? $key : '';
		}
		if ( isset( $input['abuseipdb_min_confidence'] ) && is_scalar( $input['abuseipdb_min_confidence'] ) ) {
			$result['abuseipdb_min_confidence'] = max( 50, min( 100, (int) $input['abuseipdb_min_confidence'] ) );
		}
		if ( is_string( $input['blocked_username_keywords'] ?? null ) ) {
			$words = preg_split( '/[\r\n,]+/', strtolower( $input['blocked_username_keywords'] ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
			$clean = array();
			foreach ( array_slice( $words, 0, 100 ) as $word ) {
				$word = trim( $word );
				if ( strlen( $word ) >= 2 && strlen( $word ) <= 64 ) {
					$clean[ $word ] = true;
				}
			}
			$result['blocked_username_keywords'] = implode( ', ', array_keys( $clean ) );
		}
		if ( is_string( $input['enforce_2fa_roles'] ?? null ) ) {
			$roles                       = preg_split( '/[\r\n,\s]+/', strtolower( $input['enforce_2fa_roles'] ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
			$valid                       = array_values( array_unique( array_filter( $roles, static fn ( string $r ): bool => (bool) preg_match( '/\A[a-z0-9_\-]{1,40}\z/', $r ) ) ) );
			$result['enforce_2fa_roles'] = implode( ',', array_slice( $valid, 0, 20 ) );
		}
		if ( isset( $input['enforce_2fa_grace_days'] ) && is_scalar( $input['enforce_2fa_grace_days'] ) ) {
			$result['enforce_2fa_grace_days'] = max( 0, min( 30, (int) $input['enforce_2fa_grace_days'] ) );
		}
		if ( is_string( $input['alert_webhook_url'] ?? null ) ) {
			$url = trim( $input['alert_webhook_url'] );
			if ( $url === '' ) {
				$result['alert_webhook_url'] = '';
			} elseif ( strlen( $url ) <= 512 && str_starts_with( $url, 'https://' ) && filter_var( $url, FILTER_VALIDATE_URL ) !== false ) {
				$result['alert_webhook_url'] = $url;
			}
		}
		return $result;
	}

	private static function validNetwork( string $entry ): string {
		$entry = trim( $entry );
		if ( ! preg_match( '/\A([0-9a-f:.]+)(?:\/(\d{1,3}))?\z/iD', $entry, $matches ) ) {
			return '';
		}
		$packed = inet_pton( $matches[1] );
		if ( $packed === false ) {
			return '';
		}
		$max  = strlen( $packed ) * 8;
		$bits = isset( $matches[2] ) ? (int) $matches[2] : $max;
		return $bits <= $max ? strtolower( inet_ntop( $packed ) . '/' . $bits ) : '';
	}

	public static function parseAdminNetworks( string $input ): ?string {
		if ( strlen( $input ) > 2048 ) {
			return null;
		}
		$networks = array();
		foreach ( preg_split( '/[\r\n,]+/', trim( $input ), -1, PREG_SPLIT_NO_EMPTY ) ?: array() as $entry ) {
			$network = self::validNetwork( $entry );
			if ( $network === '' ) {
				return null;
			}
			$networks[ $network ] = true;
		}
		$normalized = implode( "\n", array_keys( $networks ) );
		return strlen( $normalized ) <= 2048 ? $normalized : null;
	}

	public static function adminIpAllowed( string $address, string $networks ): bool {
		if ( trim( $networks ) === '' ) {
			return true;
		}
		return self::ipInNetworks( $address, $networks );
	}

	public static function ipInNetworks( string $address, string $networks ): bool {
		if ( trim( $networks ) === '' ) {
			return false;
		}
		$ip = inet_pton( $address );
		if ( $ip === false ) {
			return false;
		}
		foreach ( preg_split( '/\R+/', $networks ) ?: array() as $network ) {
			[$base, $bits] = array_pad( explode( '/', $network, 2 ), 2, '' );
			$packed        = inet_pton( $base );
			if ( $packed === false || strlen( $packed ) !== strlen( $ip ) ) {
				continue;
			}
			$prefix    = (int) $bits;
			$bytes     = intdiv( $prefix, 8 );
			$remainder = $prefix % 8;
			if ( substr( $packed, 0, $bytes ) !== substr( $ip, 0, $bytes ) ) {
				continue;
			}
			if ( $remainder === 0 || ( ord( $packed[ $bytes ] ) & ( 255 << ( 8 - $remainder ) ) ) === ( ord( $ip[ $bytes ] ) & ( 255 << ( 8 - $remainder ) ) ) ) {
				return true;
			}
		}
		return false;
	}

	public static function portable(): array {
		$settings = self::get();
		unset( $settings['delete_data'], $settings['admin_ip_allowlist'] );
		return $settings;
	}

	public static function import( string $json ): bool {
		if ( $json === '' || strlen( $json ) > 4096 ) {
			return false;
		}
		$incoming = json_decode( $json, true, 4, JSON_THROW_ON_ERROR );
		if ( ! is_array( $incoming ) || ! isset( $incoming['mode'], $incoming['retention'] ) || array_diff_key( $incoming, self::DEFAULTS ) ) {
			return false;
		}
		foreach ( $incoming as $key => $value ) {
			if ( is_bool( self::DEFAULTS[ $key ] ) && ! is_bool( $value ) ) {
				return false;
			}
		}
		if ( ! is_int( $incoming['retention'] ) || ! is_string( $incoming['mode'] ) ) {
			return false;
		}
		$normalized = self::normalize( $incoming );
		if ( $normalized['retention'] !== $incoming['retention'] || $normalized['mode'] !== $incoming['mode'] || ( array_key_exists( 'scan_profile', $incoming ) && $normalized['scan_profile'] !== $incoming['scan_profile'] ) ||
			( array_key_exists( 'firewall_shadow', $incoming ) && $normalized['firewall_shadow'] !== $incoming['firewall_shadow'] ) ) {
			return false;
		}
		unset( $incoming['delete_data'], $incoming['admin_ip_allowlist'] );
		return self::save( array_replace( self::get(), $incoming ) );
	}

	public static function save( array $settings ): bool {
		$current  = self::get();
		$settings = self::normalize( $settings );
		if ( $current === $settings ) {
			return true;
		}
		update_option( 'aegivorn_previous_settings', $current, false );
		return update_option( 'aegivorn_settings', $settings, false );
	}

	public static function safeMode(): bool {
		return defined( 'AEGIVORN_SAFE_MODE' ) && AEGIVORN_SAFE_MODE;
	}
}
