<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;
use WP_Error;

final class RestGuard {
	public function __construct( private readonly Policy $policy, private readonly RateLimiter $rates, private readonly EventLog $log ) {}

	public function register(): void {
		add_filter( 'rest_pre_dispatch', array( $this, 'inspect' ), 10, 3 );
	}

	public function inspect( mixed $result, \WP_REST_Server $server, \WP_REST_Request $request ): mixed {
		if ( $result !== null || is_user_logged_in() || ! $this->policy->enabled( 'rest_rate_limit' ) ) {
			return $result;
		}
		$route = $request->get_route();
		if ( ! str_starts_with( $route, '/wp/v2/' ) ) {
			return $result;
		}
		$ip = Request::ip();
		if ( $ip === '' ) {
			return $result;
		}
		$retry = $this->rates->consume( 'rest-anon-ip', $ip, 60, 60 );
		if ( $retry !== 0 ) {
			$this->log->write( 'api', 'rest_rate_limited', 'medium', $this->policy->enforceControls() ? 'reject' : 'log', 0, true );
			if ( $this->policy->enforceControls() ) {
				return new WP_Error(
					'aegivorn_rest_rate',
					__( 'REST API rate limit exceeded. Please try again shortly.', 'aegivorn-security' ),
					array( 'status' => 429 )
				);
			}
		}
		return $result;
	}
}
