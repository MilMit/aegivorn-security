<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;

final class DownloadProtection {
	public function __construct( private readonly Policy $policy, private readonly RateLimiter $rates, private readonly EventLog $log ) {}

	public function register(): void {
		add_action( 'woocommerce_download_product', array( $this, 'guardWooDownload' ), 1, 0 );
	}

	public function guardWooDownload(): void {
		$ip = Request::ip();
		if ( $ip === '' ) {
			return;
		}
		$retry = $this->rates->consume( 'download-ip', $ip, 30, 60 );
		if ( $retry !== 0 ) {
			$this->log->write( 'commerce', 'download_rate_limited', 'medium', $this->policy->enforceControls() ? 'reject' : 'log', get_current_user_id(), true );
			if ( $this->policy->enforceControls() ) {
				if ( ! headers_sent() && $retry > 0 ) {
					header( 'Retry-After: ' . $retry );
				}
				wp_die( esc_html__( 'Download rate limit exceeded. Please try again shortly.', 'aegivorn-security' ), '', array( 'response' => 429 ) );
			}
		}
		if ( ! headers_sent() ) {
			header( 'X-Content-Type-Options: nosniff' );
			header( 'X-Robots-Tag: noindex, nofollow' );
		}
	}
}
