<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;
use WP_Error;
use WP_REST_Request;
use WP_REST_Response;

final class CheckoutProtection {
	public function __construct( private readonly Policy $policy, private readonly RateLimiter $rates, private readonly EventLog $log ) {}

	public function register(): void {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return;
		}
		add_action( 'woocommerce_after_checkout_validation', array( $this, 'classic' ), 90, 2 );
		add_filter( 'rest_dispatch_request', array( $this, 'storeApi' ), 90, 2 );
	}

	public function classic( array $checkout, WP_Error $errors ): void {
		if ( $errors->has_errors() ) {
			return;
		}
		if ( $this->retryAfter( 'classic' ) > 0 ) {
			$errors->add( 'aegivorn_checkout_rate', $this->message() );
		}
	}

	public function storeApi( mixed $response, WP_REST_Request $request ): mixed {
		if ( $response !== null || $request->get_method() !== 'POST' || $request->get_route() !== '/wc/store/v1/checkout' ) {
			return $response;
		}
		$retry = $this->retryAfter( 'store-api' );
		if ( $retry === 0 ) {
			return $response;
		}
		return new WP_REST_Response(
			array(
				'code'    => 'aegivorn_checkout_rate',
				'message' => $this->message(),
				'data'    => array( 'status' => 429 ),
			),
			429,
			array(
				'Retry-After'   => (string) $retry,
				'Cache-Control' => 'no-store',
			)
		);
	}

	private function message(): string {
		return __( 'Too many checkout attempts. Wait briefly and try again.', 'aegivorn-security' );
	}

	private function retryAfter( string $flow ): int {
		$user = get_current_user_id();
		$ip   = Request::ip();
		if ( $user === 0 && $ip === '' ) {
			return 0;
		}
		$identity = $user > 0 ? 'user:' . $user : 'ip:' . $ip;
		$retry    = $this->rates->consume( 'checkout-' . $flow, $identity, $user > 0 ? 10 : 24, 60 );
		if ( $retry === null || $retry === 0 ) {
			return 0;
		}
		$enforce = $this->policy->enforceControls();
		if ( $retry > 0 && $this->rates->consume( 'checkout-rate-audit-' . $flow, 'site', 15, 60 ) === 0 ) {
			$this->log->write( 'commerce', 'checkout_rate', 'medium', $enforce ? 'reject' : 'log', $user, true );
		}
		return $enforce ? $retry : 0;
	}
}
