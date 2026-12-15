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
		'traffic_mode'              => 'sampled',
		'enforce_2fa_roles'         => '',
		'enforce_2fa_grace_days'    => 7,
		'lockout_invalid_usernames' => false,
		'verify_crawlers'           => false,
		'alert_webhook_url'         => '',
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
