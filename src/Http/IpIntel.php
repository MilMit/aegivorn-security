<?php

namespace Aegivorn\Security\Http;

use Aegivorn\Security\Core\Settings;

/**
 * Local, privacy-preserving IP, country flag, datacenter, and User-Agent intelligence.
 */
final class IpIntel {
	/**
	 * Representative hosting/cloud/datacenter CIDR prefixes (local lookup, zero external calls).
	 */
	private const DATACENTER_CIDRS = array(
		'Hetzner'      => array( '5.9.0.0/16', '78.46.0.0/15', '88.198.0.0/16', '95.216.0.0/15', '116.202.0.0/15', '135.181.0.0/16', '138.201.0.0/16', '144.76.0.0/16', '148.251.0.0/16', '157.90.0.0/16', '159.69.0.0/16', '162.55.0.0/16', '167.235.0.0/16', '168.119.0.0/16', '176.9.0.0/16', '188.40.0.0/16', '195.201.0.0/16', '213.133.96.0/19', '2a01:4f8::/29', '2a01:4f9::/29' ),
		'OVH'          => array( '51.38.0.0/16', '51.68.0.0/16', '51.75.0.0/16', '51.77.0.0/16', '51.83.0.0/16', '51.89.0.0/16', '51.91.0.0/16', '54.36.0.0/15', '137.74.0.0/16', '141.94.0.0/15', '145.239.0.0/16', '149.202.0.0/16', '151.80.0.0/16', '178.32.0.0/15', '188.165.0.0/16', '193.70.0.0/17', '2001:41d0::/32' ),
		'DigitalOcean' => array( '45.55.0.0/16', '64.225.0.0/16', '68.183.0.0/16', '104.131.0.0/16', '104.236.0.0/16', '128.199.0.0/16', '134.122.0.0/16', '134.209.0.0/16', '137.184.0.0/16', '138.68.0.0/16', '138.197.0.0/16', '139.59.0.0/16', '142.93.0.0/16', '143.110.0.0/16', '143.198.0.0/16', '143.244.0.0/16', '144.126.0.0/16', '146.190.0.0/16', '147.182.0.0/16', '157.230.0.0/16', '157.245.0.0/16', '159.65.0.0/16', '159.89.0.0/16', '159.203.0.0/16', '161.35.0.0/16', '164.90.0.0/16', '164.92.0.0/16', '165.22.0.0/16', '165.227.0.0/16', '167.71.0.0/16', '167.99.0.0/16', '167.172.0.0/16', '174.138.0.0/16', '178.62.0.0/16', '178.128.0.0/16', '188.166.0.0/16', '192.241.128.0/17', '206.189.0.0/16', '209.97.128.0/17' ),
		'AWS'          => array( '3.0.0.0/9', '13.32.0.0/15', '18.128.0.0/9', '34.192.0.0/10', '35.153.0.0/16', '52.0.0.0/11', '54.64.0.0/11', '54.144.0.0/12', '54.224.0.0/12' ),
		'Google Cloud' => array( '34.64.0.0/10', '35.184.0.0/13', '35.192.0.0/12', '35.208.0.0/12', '35.224.0.0/12', '35.240.0.0/13' ),
		'Contabo'      => array( '5.189.128.0/18', '38.242.128.0/17', '62.171.128.0/18', '89.116.0.0/16', '144.91.64.0/18', '161.97.64.0/18', '167.86.64.0/18', '173.212.192.0/18', '173.249.0.0/18', '185.187.168.0/22', '194.163.128.0/18', '207.180.192.0/18', '209.126.0.0/17', '213.136.64.0/18' ),
		'Vultr'        => array( '45.32.0.0/16', '45.63.0.0/16', '45.76.0.0/16', '45.77.0.0/16', '66.42.0.0/16', '78.141.192.0/18', '95.179.128.0/17', '104.156.224.0/19', '104.207.128.0/19', '104.238.128.0/17', '108.61.0.0/16', '140.82.0.0/16', '149.28.0.0/16', '155.138.128.0/17', '199.247.0.0/16', '207.148.0.0/16', '207.246.64.0/18', '209.250.224.0/19' ),
	);

	/**
	 * Converts an ISO 3166-1 alpha-2 country code into a regional indicator flag emoji.
	 */
	public static function flag( string $code ): string {
		$code = strtoupper( trim( $code ) );
		if ( ! preg_match( '/\A[A-Z]{2}\z/', $code ) ) {
			return '🌐';
		}
		if ( ! function_exists( 'mb_chr' ) ) {
			return $code;
		}
		$first  = mb_chr( 0x1F1E6 + ( ord( $code[0] ) - 65 ), 'UTF-8' );
		$second = mb_chr( 0x1F1E6 + ( ord( $code[1] ) - 65 ), 'UTF-8' );
		return ( $first && $second ) ? $first . $second : $code;
	}

	/**
	 * Human-readable country name for common ISO codes.
	 */
	public static function countryName( string $code ): string {
		$code = strtoupper( trim( $code ) );
		if ( $code === '' ) {
			return __( 'Unknown', 'aegivorn-security' );
		}
		$names = array(
			'IR' => 'ایران (IR)',
			'US' => 'United States (US)',
			'DE' => 'Germany (DE)',
			'NL' => 'Netherlands (NL)',
			'FR' => 'France (FR)',
			'GB' => 'United Kingdom (GB)',
			'TR' => 'Turkey (TR)',
			'AE' => 'UAE (AE)',
			'RU' => 'Russia (RU)',
			'CN' => 'China (CN)',
			'SG' => 'Singapore (SG)',
			'FI' => 'Finland (FI)',
			'CA' => 'Canada (CA)',
			'UA' => 'Ukraine (UA)',
			'IN' => 'India (IN)',
			'BR' => 'Brazil (BR)',
			'PL' => 'Poland (PL)',
			'HK' => 'Hong Kong (HK)',
			'JP' => 'Japan (JP)',
			'KR' => 'South Korea (KR)',
		);
		return $names[ $code ] ?? $code;
	}

	/**
	 * Detects whether an IP belongs to a local/private network or a known datacenter/cloud provider.
	 */
	public static function networkType( string $ip ): array {
		if ( $ip === '' || filter_var( $ip, FILTER_VALIDATE_IP ) === false ) {
			return array(
				'kind'     => 'unknown',
				'provider' => '',
			);
		}
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) === false ) {
			return array(
				'kind'     => 'local',
				'provider' => 'Private/Local',
			);
		}
		foreach ( self::DATACENTER_CIDRS as $provider => $cidrs ) {
			if ( Settings::ipInNetworks( $ip, implode( "\n", $cidrs ) ) ) {
				return array(
					'kind'     => 'datacenter',
					'provider' => $provider,
				);
			}
		}
		return array(
			'kind'     => 'standard',
			'provider' => '',
		);
	}

	/**
	 * Summarizes a User-Agent string into a compact safe label and category.
	 */
	public static function classifyUserAgent( string $ua ): array {
		$ua = trim( preg_replace( '/[\x00-\x1f\x7f]/', '', $ua ) ?? '' );
		if ( $ua === '' ) {
			return array(
				'kind'  => 'unknown',
				'label' => 'Empty UA',
			);
		}
		$lower = strtolower( $ua );
		if ( preg_match( '/\b(curl|wget|python-requests|python-urllib|go-http-client|httpie|libwww-perl|nikto|sqlmap|nuclei|masscan|nmap|zgrab|wpscan|scrapy|aiohttp|axios)\b/i', $ua, $m ) ) {
			return array(
				'kind'  => 'bot',
				'label' => $m[1],
			);
		}
		if ( preg_match( '/\b(bot|crawler|spider|headlesschrome|phantomjs|slurp|ahrefs|semrush|mj12bot|dotbot|bytespider|gptbot)\b/i', $ua, $m ) ) {
			return array(
				'kind'  => 'bot',
				'label' => $m[1],
			);
		}
		$browser = 'Browser';
		if ( str_contains( $lower, 'edg/' ) ) {
			$browser = 'Edge';
		} elseif ( str_contains( $lower, 'firefox/' ) ) {
			$browser = 'Firefox';
		} elseif ( str_contains( $lower, 'chrome/' ) || str_contains( $lower, 'crios/' ) ) {
			$browser = 'Chrome';
		} elseif ( str_contains( $lower, 'safari/' ) ) {
			$browser = 'Safari';
		}
		$os   = '';
		$kind = 'desktop';
		if ( str_contains( $lower, 'android' ) ) {
			$os   = 'Android';
			$kind = 'mobile';
		} elseif ( str_contains( $lower, 'iphone' ) || str_contains( $lower, 'ipad' ) ) {
			$os   = 'iOS';
			$kind = 'mobile';
		} elseif ( str_contains( $lower, 'windows' ) ) {
			$os = 'Windows';
		} elseif ( str_contains( $lower, 'mac os' ) || str_contains( $lower, 'macintosh' ) ) {
			$os = 'macOS';
		} elseif ( str_contains( $lower, 'linux' ) ) {
			$os = 'Linux';
		}
		return array(
			'kind'  => $kind,
			'label' => $os !== '' ? $browser . ' / ' . $os : $browser,
		);
	}

	/**
	 * Computes a 0-100 risk score for an event based on severity, reason, and network/UA context.
	 */
	public static function riskScore( string $severity, string $reason, string $netKind, string $uaKind ): int {
		$base = match ( $severity ) {
			'critical' => 88,
			'high'     => 70,
			'medium'   => 45,
			'low'      => 20,
			default    => 5,
		};
		if ( str_contains( $reason, 'sqli' ) || str_contains( $reason, 'php_injection' ) || str_contains( $reason, 'malware' ) || str_contains( $reason, 'virtual_patch' ) ) {
			$base += 10;
		}
		if ( $netKind === 'datacenter' ) {
			$base += 6;
		}
		if ( $uaKind === 'bot' ) {
			$base += 6;
		}
		return max( 0, min( 100, $base ) );
	}
}
