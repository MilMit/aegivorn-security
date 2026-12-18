<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Http\Request;

/**
 * Blocks or throttles heavy AI LLM training crawlers and bulk scrapers
 * (GPTBot, CCBot, Bytespider, ClaudeBot, Scrapy, etc.) while preserving
 * legitimate search engines (Googlebot, Bingbot).
 */
final class AiScraperGuard {
	private const SCRAPER_AGENTS = array(
		'gptbot',
		'chatgpt-user',
		'oai-searchbot',
		'ccbot',
		'bytespider',
		'claudebot',
		'anthropic-ai',
		'facebookbot',
		'scrapy',
		'dataforseobot',
		'semrushbot',
		'ahrefsbot',
		'mj12bot',
		'petalbot',
	);

	public function __construct( private readonly Policy $policy, private readonly EventLog $log ) {}

	public function register(): void {
		add_action( 'init', array( $this, 'inspect' ), -95 );
	}

	public function inspect(): void {
		if ( Settings::safeMode() || is_admin() || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		if ( empty( $this->policy->settings['ai_scraper_block'] ?? 0 ) ) {
			return;
		}
		$ua = strtolower( Request::input( $_SERVER, 'HTTP_USER_AGENT', 256 ) );
		if ( $ua === '' ) {
			return;
		}
		// Never block verified search engines.
		if ( str_contains( $ua, 'googlebot' ) || str_contains( $ua, 'bingbot' ) || str_contains( $ua, 'duckduckbot' ) ) {
			return;
		}

		foreach ( self::SCRAPER_AGENTS as $bot ) {
			if ( str_contains( $ua, $bot ) ) {
				$enforce = $this->policy->enforceControls();
				$this->log->write( 'firewall', 'ai_scraper_blocked', 'medium', $enforce ? 'block' : 'log', 0, true );
				if ( $enforce ) {
					BlockPage::render( 403, __( 'Automated AI scraping is not permitted on this site.', 'aegivorn-security' ), 'ai_scraper' );
				}
				return;
			}
		}
	}
}
