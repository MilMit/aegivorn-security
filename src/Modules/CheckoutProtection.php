<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Firewall\NetworkRules;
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
		add_action( 'woocommerce_order_status_failed', array( $this, 'recordFailedPayment' ) );
		add_filter( 'woocommerce_coupon_error', array( $this, 'recordInvalidCoupon' ), 20, 1 );
		add_filter( 'woocommerce_coupon_is_valid', array( $this, 'guardCoupon' ), 90, 1 );
	}

	public function recordFailedPayment(): void {
		$identity = $this->identity();
		if ( $identity === '' ) {
			return;
		}
		$retry = $this->rates->consume( 'checkout-card-fail', $identity, 4, 900 );
		if ( $retry !== null && $retry > 0 && $this->rates->consume( 'checkout-card-audit', $identity, 1, 900 ) === 0 ) {
			$this->log->write( 'commerce', 'checkout_card_testing', 'high', $this->policy->enforceControls() ? 'reject' : 'log', get_current_user_id(), true );
		}
		$severe = $this->rates->consume( 'checkout-card-severe', $identity, 6, 900 );
		if ( $severe !== null && $severe > 0 && $this->policy->enforceControls() ) {
			$ip = Request::ip();
			if ( $ip !== '' ) {
				NetworkRules::blockIp( $ip, 60 );
			}
		}
	}

	public function recordInvalidCoupon( string $err ): string {
		$identity = $this->identity();
		if ( $identity !== '' ) {
			$retry = $this->rates->consume( 'coupon-invalid', $identity, 6, 600 );
			if ( $retry !== null && $retry > 0 && $this->rates->consume( 'coupon-audit', $identity, 1, 600 ) === 0 ) {
				$this->log->write( 'commerce', 'coupon_enumeration', 'medium', $this->policy->enforceControls() ? 'reject' : 'log', get_current_user_id(), true );
			}
		}
		return $err;
	}

	public function guardCoupon( bool $valid ): bool {
		if ( ! $valid || ! $this->policy->enforceControls() ) {
			return $valid;
		}
		$identity = $this->identity();
		if ( $identity !== '' && $this->rates->blocked( 'coupon-invalid', $identity, 6, 600 ) > 0 ) {
			return false;
		}
		return $valid;
	}

	public function classic( array $checkout, WP_Error $errors ): void {
		if ( $errors->has_errors() ) {
			return;
		}
		$identity = $this->identity();
		if ( $identity !== '' && $this->policy->enforceControls() && $this->rates->blocked( 'checkout-card-fail', $identity, 4, 900 ) > 0 ) {
			$errors->add( 'aegivorn_card_testing', __( 'Checkout temporarily blocked due to repeated failed payment attempts.', 'aegivorn-security' ) );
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
		$identity = $this->identity();
		if ( $identity !== '' && $this->policy->enforceControls() ) {
			$cardRetry = $this->rates->blocked( 'checkout-card-fail', $identity, 4, 900 );
			if ( $cardRetry > 0 ) {
				return new WP_REST_Response(
					array(
						'code'    => 'aegivorn_card_testing',
						'message' => __( 'Checkout temporarily blocked due to repeated failed payment attempts.', 'aegivorn-security' ),
						'data'    => array( 'status' => 429 ),
					),
					429,
					array(
						'Retry-After'   => (string) $cardRetry,
						'Cache-Control' => 'no-store',
					)
				);
			}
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

	private function identity(): string {
		$user = get_current_user_id();
		$ip   = Request::ip();
		if ( $user === 0 && $ip === '' ) {
			return '';
		}
		return $user > 0 ? 'user:' . $user : 'ip:' . $ip;
	}

	private function retryAfter( string $flow ): int {
		$identity = $this->identity();
		if ( $identity === '' ) {
			return 0;
		}
		$user    = get_current_user_id();
		$enforce = $this->policy->enforceControls();
		$card    = $this->rates->blocked( 'checkout-card-fail', $identity, 4, 900 );
		if ( $card > 0 && $enforce ) {
			return $card;
		}
		$retry = $this->rates->consume( 'checkout-' . $flow, $identity, $user > 0 ? 10 : 24, 60 );
		if ( $retry === null || $retry === 0 ) {
			return 0;
		}
		if ( $retry > 0 && $this->rates->consume( 'checkout-rate-audit-' . $flow, 'site', 15, 60 ) === 0 ) {
			$this->log->write( 'commerce', 'checkout_rate', 'medium', $enforce ? 'reject' : 'log', $user, true );
		}
		return $enforce ? $retry : 0;
	}
}
