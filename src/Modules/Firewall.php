<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Firewall\BlockPage;
use Aegivorn\Security\Firewall\CountryPolicy;
use Aegivorn\Security\Firewall\CrawlerVerifier;
use Aegivorn\Security\Firewall\NetworkRules;
use Aegivorn\Security\Firewall\PatternRules;
use Aegivorn\Security\Firewall\VirtualPatches;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;
use Aegivorn\Security\Network\ThreatIpFeed;

final class Firewall {
	public const CONFIDENCE   = array(
		'waf_path_budget'            => 80,
		'waf_path_traversal'         => 95,
		'waf_sensitive_path'         => 95,
		'waf_control_character'      => 100,
		'waf_unsafe_scheme'          => 80,
		'waf_active_url_parameter'   => 85,
		'waf_parameter_traversal'    => 80,
		'waf_database_grammar_in_id' => 90,
		'waf_repeated_parameter'     => 70,
		'waf_body_sqli'              => 90,
		'waf_body_xss'               => 85,
		'waf_body_php_injection'     => 95,
		'waf_body_object_injection'  => 90,
		'waf_blocked_country'        => 95,
		'waf_spoofed_crawler'        => 95,
		'waf_virtual_patch'          => 100,
		'waf_scanner_probe'          => 95,
		'waf_threat_ip_feed'         => 95,
	);
	private const BODY_BUDGET = 65536;
	private const URL_FIELDS  = array( 'redirect_to', 'return_url', 'file', 'path' );
	private const ID_FIELDS   = array( 'p', 'page_id', 'attachment_id', 'post', 'product_id' );

	public function __construct( private readonly Policy $policy, private readonly EventLog $log, private readonly ?RateLimiter $rates = null ) {}

	public function register(): void {
		add_action( 'init', array( $this, 'inspect' ), -100 );
	}

	/** Inspect path and explicitly selected URL-valued parameters. */
	public static function signals( string $path, array $parameters, string $query = '' ): array {
		$signals = array();
		if ( strlen( $path ) > 4096 ) {
			return array( 'waf_path_budget' => self::CONFIDENCE['waf_path_budget'] );
		}
		$path = rawurldecode( rawurldecode( $path ) );
		if ( preg_match( '~(?:^|[/\\\\])\.{2}(?:[/\\\\]|$)~D', $path ) ) {
			$signals['waf_path_traversal'] = self::CONFIDENCE['waf_path_traversal'];
		}
		if ( preg_match( '~(?:^|/)(?:\.env(?:\.[a-z0-9]+)?|\.git/(?:config|HEAD)|wp-config\.php(?:\.bak|\.old|\~))$~iD', $path ) ) {
			$signals['waf_sensitive_path'] = self::CONFIDENCE['waf_sensitive_path'];
		}
		if ( preg_match( '/[\x00-\x1f\x7f]/', $path ) ) {
			$signals['waf_control_character'] = self::CONFIDENCE['waf_control_character'];
		}
		foreach ( self::URL_FIELDS as $key ) {
			$value = $parameters[ $key ] ?? '';
			if ( ! is_string( $value ) || strlen( $value ) > 2048 ) {
				continue;
			}
			$value = rawurldecode( $value );
			if ( preg_match( '~^\s*(?:php|phar|data|zip|expect|javascript)\s*:~i', $value ) ) {
				$signals['waf_unsafe_scheme'] = self::CONFIDENCE['waf_unsafe_scheme'];
			}
			if ( preg_match( '~<\s*(?:script|iframe|object|embed|svg)\b~i', $value ) ) {
				$signals['waf_active_url_parameter'] = self::CONFIDENCE['waf_active_url_parameter'];
			}
			if ( in_array( $key, array( 'file', 'path' ), true ) && preg_match( '~(?:^|[/\\\\])\.{2}(?:[/\\\\]|$)~D', $value ) ) {
				$signals['waf_parameter_traversal'] = self::CONFIDENCE['waf_parameter_traversal'];
			}
		}
		foreach ( self::ID_FIELDS as $key ) {
			$value = $parameters[ $key ] ?? '';
			if ( is_string( $value ) && strlen( $value ) <= 256 && preg_match( '/\bunion\s+(?:all\s+)?select\b/i', rawurldecode( $value ) ) ) {
				$signals['waf_database_grammar_in_id'] = self::CONFIDENCE['waf_database_grammar_in_id'];
			}
		}
		if ( $query !== '' && strlen( $query ) <= 8192 ) {
			$seen = array();
			foreach ( explode( '&', $query, 129 ) as $pair ) {
				$name = rawurldecode( explode( '=', $pair, 2 )[0] );
				if ( ! in_array( $name, self::URL_FIELDS, true ) && ! in_array( $name, self::ID_FIELDS, true ) ) {
					continue;
				}
				if ( isset( $seen[ $name ] ) ) {
					$signals['waf_repeated_parameter'] = self::CONFIDENCE['waf_repeated_parameter'];
					break;
				}
				$seen[ $name ] = true;
			}
		}
		return $signals;
	}

	/** Inspect bounded request body fields and raw payload for high-signal abuse patterns. */
	public static function bodySignals( array $post, string $rawBody = '' ): array {
		$signals = array();
		$chunks  = array();
		$budget  = self::BODY_BUDGET;
		foreach ( $post as $value ) {
			if ( ! is_string( $value ) || $value === '' ) {
				continue;
			}
			$slice    = substr( $value, 0, $budget );
			$chunks[] = $slice;
			$budget  -= strlen( $slice );
			if ( $budget <= 0 ) {
				break;
			}
		}
		if ( $rawBody !== '' && $budget > 0 ) {
			$chunks[] = substr( $rawBody, 0, $budget );
		}
		foreach ( $chunks as $sample ) {
			if ( preg_match( '/\bunion\s+(?:all\s+)?select\b|\binto\s+outfile\b|\bsleep\s*\(\s*\d+\s*\)/i', $sample ) ) {
				$signals['waf_body_sqli'] = self::CONFIDENCE['waf_body_sqli'];
			}
			if ( preg_match( '~<\s*(?:script|iframe|object|embed|svg)\b~i', $sample ) ) {
				$signals['waf_body_xss'] = self::CONFIDENCE['waf_body_xss'];
			}
			if ( preg_match( '/<\?(?:php|=)|\b(?:eval|assert|system|shell_exec|passthru)\s*\(/i', $sample ) ) {
				$signals['waf_body_php_injection'] = self::CONFIDENCE['waf_body_php_injection'];
			}
			if ( preg_match( '/(?<![a-z0-9_])O:\d+:"[^"]+":\d+:\{/', $sample ) ) {
				$signals['waf_body_object_injection'] = self::CONFIDENCE['waf_body_object_injection'];
			}
		}
		return $signals;
	}

	public function inspect(): void {
		if ( $this->policy->firewallDecision( 0 ) === 'allow' || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		$peer         = Request::ip();
		$wafAllowlist = (string) ( $this->policy->settings['waf_allowlist_ips'] ?? '' );
		if ( $peer !== '' && $wafAllowlist !== '' && Settings::adminIpAllowed( $peer, $wafAllowlist ) ) {
			return;
		}
		$ua = Request::input( $_SERVER, 'HTTP_USER_AGENT', 512 );
		if ( $this->isWhitelistedService( $ua, $peer ) ) {
			return;
		}
		if ( $peer !== '' && $this->policy->enabled( 'threat_ip_feed' ) && ThreatIpFeed::isBlocked( $peer ) ) {
			$this->record( 'waf_threat_ip_feed', $this->policy->firewallDecision( self::CONFIDENCE['waf_threat_ip_feed'], 'waf_threat_ip_feed' ), $this->canRecord() );
		}
		$rawTarget = $_SERVER['REQUEST_URI'] ?? '/'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Bounded and parsed as request syntax below.
		if ( ! is_string( $rawTarget ) ) {
			return;
		}
		$path       = explode( '?', wp_unslash( substr( $rawTarget, 0, 4097 ) ), 2 )[0];
		$bannedUrls = preg_split( '/\R+/', (string) ( $this->policy->settings['banned_urls'] ?? '' ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
		foreach ( $bannedUrls as $trap ) {
			if ( $trap !== '' && str_starts_with( strtolower( $path ), strtolower( $trap ) ) ) {
				$outcome = $this->policy->enforceControls() ? 'reject' : 'log';
				if ( $outcome === 'reject' && $peer !== '' && $this->policy->enabled( 'auto_block_ip' ) ) {
					NetworkRules::blockIp( $peer, 60 );
				}
				$this->record( 'waf_banned_url', $outcome, $this->canRecord() );
			}
		}
		$rule = NetworkRules::match( $peer, Request::input( $_SERVER, 'REQUEST_METHOD', 8 ), $path );
		if ( $rule !== '' ) {
			$outcome = $this->policy->enforceControls() ? 'reject' : 'log';
			$this->record( 'waf_network_' . $rule, $outcome, $this->canRecord() );
		}
		$referer = Request::input( $_SERVER, 'HTTP_REFERER', 512 );
		$host    = Request::input( $_SERVER, 'HTTP_HOST', 256 );
		$patId   = PatternRules::match( $ua, $referer, $host );
		if ( $patId !== '' ) {
			$outcome = $this->policy->enforceControls() ? 'reject' : 'log';
			$this->record( 'waf_pattern_' . $patId, $outcome, $this->canRecord() );
		}
		$this->enforceHumanCrawlerRate( $peer, $ua );
		$blockedCountries = is_string( $this->policy->settings['blocked_countries'] ?? null ) ? $this->policy->settings['blocked_countries'] : '';
		if ( $blockedCountries !== '' ) {
			$country = CountryPolicy::resolveCountry(
				Request::ip(),
				is_string( $this->policy->settings['trusted_proxies'] ?? null ) ? $this->policy->settings['trusted_proxies'] : '',
				is_string( $this->policy->settings['country_header'] ?? null ) ? $this->policy->settings['country_header'] : 'CF-IPCountry'
			);
			if ( CountryPolicy::isBlocked( $country, $blockedCountries ) && ! $this->policy->isFirewallException( $path, 'waf_blocked_country' ) ) {
				$decision = $this->policy->firewallDecision( self::CONFIDENCE['waf_blocked_country'], 'waf_blocked_country' );
				$redir    = (string) ( $this->policy->settings['country_block_redirect'] ?? '' );
				if ( $decision === 'reject' && $redir !== '' && function_exists( 'wp_redirect' ) ) {
					if ( $this->canRecord() ) {
						$this->log->write( 'firewall', 'waf_blocked_country', 'high', 'reject', 0, true );
					}
					wp_redirect( $redir, 302 ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- Administrator-configured external/custom country block redirect URL.
					exit;
				}
				$this->record( 'waf_blocked_country', $decision, $this->canRecord() );
			}
		}
		// WordPress has already applied its request slashing at init.
		$params = array();
		foreach ( array_merge( self::URL_FIELDS, self::ID_FIELDS ) as $key ) {
			$params[ $key ] = Request::input( $_GET, $key, 2048 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only input.
		}
		$query    = Request::input( $_SERVER, 'QUERY_STRING', 8192 );
		$signals  = self::signals( $path, $params, $query );
		$ua       = Request::input( $_SERVER, 'HTTP_USER_AGENT', 512 );
		$signals += VirtualPatches::signals(
			$path,
			$query,
			$ua,
			$this->policy->enabled( 'virtual_patching' ),
			$this->policy->enabled( 'scanner_blocking' )
		);
		$method   = strtoupper( Request::input( $_SERVER, 'REQUEST_METHOD', 8 ) );
		if ( $this->policy->enabled( 'firewall_inspect_body' ) && in_array( $method, array( 'POST', 'PUT', 'PATCH' ), true ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Bounded read-only WAF inspection.
			$post    = array_filter( $_POST, 'is_string' );
			$rawBody = '';
			if ( $post === array() ) {
				$raw     = file_get_contents( 'php://input', false, null, 0, self::BODY_BUDGET ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded read-only request body inspection.
				$rawBody = is_string( $raw ) ? $raw : '';
			}
			$signals += self::bodySignals( $post, $rawBody );
		}
		foreach ( array_keys( $signals ) as $reason ) {
			if ( $this->policy->isFirewallException( $path, $reason ) ) {
				unset( $signals[ $reason ] );
			}
		}
		if ( $this->policy->enabled( 'verify_crawlers' ) ) {
			$ua = Request::input( $_SERVER, 'HTTP_USER_AGENT', 512 );
			if ( $ua !== '' && CrawlerVerifier::detectFamily( $ua ) !== '' ) {
				$check = CrawlerVerifier::verify( Request::ip(), $ua );
				if ( ! $check['verified'] && ! $this->policy->isFirewallException( $path, 'waf_spoofed_crawler' ) ) {
					$signals['waf_spoofed_crawler'] = self::CONFIDENCE['waf_spoofed_crawler'];
				}
			}
		}
		if ( ( $this->policy->settings['mode'] ?? '' ) === 'learning' && $signals !== array() ) {
			$this->recordLearnedExceptions( $path, $signals );
		}
		$record = $signals && $this->canRecord();
		arsort( $signals, SORT_NUMERIC );
		foreach ( $signals as $reason => $confidence ) {
			$this->record( $reason, $this->policy->firewallDecision( $confidence, $reason ), $record );
		}
	}

	private function recordLearnedExceptions( string $path, array $signals ): void {
		if ( ! function_exists( 'get_option' ) || strlen( $path ) > 200 ) {
			return;
		}
		$learned = get_option( 'aegivorn_learned_exceptions', array() );
		$learned = is_array( $learned ) ? $learned : array();
		$changed = false;
		foreach ( $signals as $reason => $confidence ) {
			if ( $confidence < 95 && count( $learned ) < 50 ) {
				$entry = $path . '|' . $reason;
				if ( ! in_array( $entry, $learned, true ) ) {
					$learned[] = $entry;
					$changed   = true;
				}
			}
		}
		if ( $changed ) {
			update_option( 'aegivorn_learned_exceptions', $learned, false );
		}
	}

	private function isWhitelistedService( string $ua, string $peer ): bool {
		$svcs = array_filter( explode( ',', (string) ( $this->policy->settings['whitelisted_services'] ?? '' ) ) );
		if ( ! $svcs ) {
			return false;
		}
		if ( in_array( 'uptimerobot', $svcs, true ) && stripos( $ua, 'UptimeRobot' ) !== false ) {
			return true;
		}
		if ( in_array( 'jetpack', $svcs, true ) && stripos( $ua, 'Jetpack' ) !== false ) {
			return true;
		}
		if ( in_array( 'cloudflare', $svcs, true ) && $peer !== '' && ( Settings::adminIpAllowed( $peer, "173.245.48.0/20\n103.21.244.0/22\n103.22.200.0/22\n103.31.4.0/22\n141.101.64.0/18\n108.162.192.0/18\n190.93.240.0/20\n188.114.96.0/20\n197.234.240.0/22\n198.41.128.0/17\n162.158.0.0/15\n104.16.0.0/13\n104.24.0.0/14\n172.64.0.0/13\n131.0.72.0/22" ) ) ) {
			return true;
		}
		return false;
	}

	private function enforceHumanCrawlerRate( string $peer, string $ua ): void {
		if ( $peer === '' || $this->rates === null ) {
			return;
		}
		$isCrawler = $ua !== '' && (bool) preg_match( '/\b(?:bot|crawl|spider|slurp|mediapartners|bingpreview|duckduck)\b/i', $ua );
		$limit     = (int) ( $this->policy->settings[ $isCrawler ? 'crawler_rate_limit' : 'human_rate_limit' ] ?? 0 );
		if ( $limit <= 0 ) {
			return;
		}
		$scope = $isCrawler ? 'waf-crawler-rate' : 'waf-human-rate';
		$retry = $this->rates->consume( $scope, $peer, $limit, 60 );
		if ( $retry === null || $retry === 0 ) {
			return;
		}
		$enforce = $this->policy->enforceControls();
		$reason  = $isCrawler ? 'waf_crawler_rate_limit' : 'waf_human_rate_limit';
		$action  = ( $this->policy->settings['rate_limit_action'] ?? 'throttle' ) === 'block' ? 403 : 503;
		if ( $this->canRecord() ) {
			$this->log->write( 'firewall', $reason, 'medium', $enforce ? 'reject' : 'log', 0, true );
		}
		if ( $enforce ) {
			BlockPage::render(
				$action,
				__( 'Request rate limit exceeded. Please slow down and try again shortly.', 'aegivorn-security' ),
				'',
				$action === 503 ? $retry : 0
			);
		}
	}

	private function canRecord(): bool {
		return $this->rates === null || $this->rates->consume( 'firewall-audit', 'site', 120, 60 ) === 0;
	}

	private function record( string $reason, string $outcome, bool $record ): void {
		$reference = $record && $outcome === 'reject' ? bin2hex( random_bytes( 8 ) ) : '';
		$id        = $record ? $this->log->write( 'firewall', $reason, 'high', $outcome, 0, true, $reference ) : 0;
		if ( $outcome !== 'reject' ) {
			return;
		}
		$message = __( 'This request was blocked by the site security policy. Contact the site administrator if you need access.', 'aegivorn-security' );
		if ( $id > 0 ) {
			/* translators: %s: The reference to provide to the site administrator. */
			$message .= ' ' . sprintf( __( 'Reference %s.', 'aegivorn-security' ), $reference );
		}
		BlockPage::render( 403, $message, $reference );
	}
}
