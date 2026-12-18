<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Firewall\NetworkRules;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;
use WP_Error;

final class Registration {
	public function __construct( private readonly Policy $policy, private readonly RateLimiter $rates, private readonly EventLog $log, private readonly ?RegistrationChallenge $challenge = null, private readonly ?RegistrationProof $proof = null ) {}

	public function register(): void {
		add_filter( 'registration_errors', array( $this, 'check' ), 20, 3 );
		add_filter( 'woocommerce_process_registration_errors', array( $this, 'checkCommerce' ), 20, 4 );
		add_filter( 'woocommerce_registration_errors', array( $this, 'checkCommerceErrors' ), 20, 3 );
		add_action( 'user_register', array( $this, 'created' ), 5 );
		$this->challenge?->register();
		$this->proof?->register();
	}

	public function checkCommerceErrors( WP_Error $errors, mixed $login, mixed $email ): WP_Error {
		if ( ! is_string( $login ) || ! is_string( $email ) ) {
			return $errors;
		}
		return $this->check( $errors, $login, $email, 'commerce' );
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
		if ( ! empty( $this->policy->settings['block_admin_registration'] ) && in_array( strtolower( trim( $login ) ), array( 'admin', 'administrator' ), true ) ) {
			$this->log->write( 'registration', 'registration_admin_username_blocked', 'high', 'reject', 0, true );
			$errors->add( 'aegivorn_admin_username', __( 'That username is reserved and cannot be registered.', 'aegivorn-security' ) );
			return $errors;
		}
		// Browser and programmatic registration share this hook. The form signal applies to rendered forms.
		$challenge       = $this->challenge?->signal( $form, $_POST ) ?? ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The challenge verifies its own signed token.
		$raw             = Request::input( $_POST, 'user_login' ) ?: Request::input( $_POST, 'username' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Read-only signal in the public registration callback.
		$disposable      = Dataset::get()['domains'];
		$keywords        = (string) ( $this->policy->settings['blocked_username_keywords'] ?? '' );
		$risk            = IdentityRisk::evaluate( $raw ?: $login, $email, $disposable, $keywords );
		$normalized      = IdentityRisk::evaluate( $login, $email, $disposable, $keywords );
		$risk            = $normalized['score'] > $risk['score'] ? $normalized : $risk;
		$campaignToken   = IdentityRisk::campaignToken( $raw ?: $login );
		$campaignHit     = $campaignToken !== '' && $this->rates->consume( 'register-campaign', $campaignToken, 2, 1800 ) !== 0;
		$ip              = Request::ip();
		$retry           = $ip === '' ? 0 : $this->rates->consume( 'register-ip', $ip, 5, 600 );
		$reason          = $challenge !== '' ? $challenge : ( $campaignHit ? 'registration_campaign_burst' : ( $retry !== 0 ? 'registration_rate' : ( array_key_first( $risk['signals'] ) ?? '' ) ) );
		$challengeDenied = $challenge === 'registration_honeypot' || ( $challenge === 'registration_form_replayed' && $this->policy->settings['mode'] === 'strict' );
		$blocked         = $this->policy->enforceControls() && ( $retry !== 0 || $campaignHit || $risk['score'] >= 65 || $challengeDenied );
		if ( $reason !== '' ) {
			$this->log->write( 'registration', $reason, 'medium', $blocked ? 'reject' : 'log', 0, true );
		}
		if ( $blocked ) {
			if ( $ip !== '' && ( $risk['score'] >= 65 || $campaignHit || $challengeDenied || $retry !== 0 ) ) {
				$blockMinutes = ( $risk['score'] >= 85 || $campaignHit || $challengeDenied ) ? 1440 : 60;
				NetworkRules::blockIp( $ip, $blockMinutes );
			}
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
		if ( ! $user ) {
			return;
		}
		$keywords = (string) ( $this->policy->settings['blocked_username_keywords'] ?? '' );
		$risk     = IdentityRisk::evaluate( (string) $user->user_login, (string) $user->user_email, Dataset::get()['domains'], $keywords );
		if ( $this->policy->enforceControls() && ! user_can( $user, 'manage_options' ) && $risk['score'] >= 65 ) {
			( new AccountQuarantine( $this->log ) )->quarantine( $id, 'registration_spam_auto_quarantine', 0 );
			$this->log->write( 'registration', 'registration_post_create_quarantined', 'high', 'quarantine', $id );
			return;
		}
		$this->log->write( 'registration', 'account_created', user_can( $user, 'manage_options' ) ? 'critical' : 'info', 'log', $id );
	}
}
