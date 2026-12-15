<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;
use WP_Error;

final class Registration {
	public function __construct( private readonly Policy $policy, private readonly RateLimiter $rates, private readonly EventLog $log, private readonly ?RegistrationChallenge $challenge = null, private readonly ?RegistrationProof $proof = null ) {}

	public function register(): void {
		add_filter( 'registration_errors', array( $this, 'check' ), 20, 3 );
		add_filter( 'woocommerce_process_registration_errors', array( $this, 'checkCommerce' ), 20, 4 );
		add_action( 'user_register', array( $this, 'created' ) );
		$this->challenge?->register();
		$this->proof?->register();
	}

	public function checkCommerce( WP_Error $errors, mixed $login, #[\SensitiveParameter] mixed $password, mixed $email ): WP_Error {
		if ( ! is_string( $login ) || ! is_string( $email ) || ! is_string( $password ) ) {
			$errors->add( 'aegivorn_registration_input', __( 'Registration could not be completed. Check the form fields.', 'aegivorn-security' ) );
			return $errors;
		}
		return $this->check( $errors, $login, $email, 'commerce' );
	}

	public function check( WP_Error $errors, string $login, string $email, string $form = 'core' ): WP_Error {
		if ( $errors->has_errors() ) {
			return $errors;
		}
		if ( ! \Aegivorn\Security\Core\Settings::safeMode() && (int) get_option( 'aegivorn_lockdown' ) > time() ) {
			$errors->add( 'aegivorn_registration_paused', __( 'Public registration is temporarily paused.', 'aegivorn-security' ) );
			return $errors;
		}
		// Browser and programmatic registration share this hook. The form signal applies to rendered forms.
		$challenge       = $this->challenge?->signal( $form, $_POST ) ?? ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The challenge verifies its own signed token.
		$raw             = Request::input( $_POST, 'user_login' ) ?: Request::input( $_POST, 'username' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Read-only signal in the public registration callback.
		$disposable      = Dataset::get()['domains'];
		$risk            = IdentityRisk::evaluate( $raw ?: $login, $email, $disposable );
		$normalized      = IdentityRisk::evaluate( $login, $email, $disposable );
		$risk            = $normalized['score'] > $risk['score'] ? $normalized : $risk;
		$ip              = Request::ip();
		$retry           = $ip === '' ? 0 : $this->rates->consume( 'register-ip', $ip, 5, 600 );
		$reason          = $challenge !== '' ? $challenge : ( $retry !== 0 ? 'registration_rate' : ( array_key_first( $risk['signals'] ) ?? '' ) );
		$challengeDenied = $challenge === 'registration_honeypot' || ( $challenge === 'registration_form_replayed' && $this->policy->settings['mode'] === 'strict' );
		$blocked         = $this->policy->enforceControls() && ( $retry !== 0 || $risk['score'] >= 65 || $challengeDenied );
		if ( $reason !== '' ) {
			$this->log->write( 'registration', $reason, 'medium', $blocked ? 'reject' : 'log', 0, true );
		}
		if ( $blocked ) {
			$errors->add( 'aegivorn_registration', __( 'Registration could not be completed. Try again later or contact the site administrator.', 'aegivorn-security' ) );
		}
		if ( ! $errors->has_errors() && $this->proof?->required( $form ) ) {
			try {
				$passed = $this->proof->verify( $form, $email, $_POST ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Independent signed or single-use email challenge verification.
			} catch ( \RuntimeException ) {
				$passed = false;
			}
			if ( ! $passed ) {
				$errors->add( 'aegivorn_registration_proof', __( 'Verify the registration challenge or enter the email code, then try again.', 'aegivorn-security' ) );
			}
		}
		return $errors;
	}

	public function created( int $id ): void {
		$user = get_userdata( $id );
		if ( $user ) {
			$this->log->write( 'registration', 'account_created', user_can( $user, 'manage_options' ) ? 'critical' : 'info', 'log', $id );
		}
	}
}
