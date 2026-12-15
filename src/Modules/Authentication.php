<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;
use WP_Error;

final class Authentication {
	private ?int $retry = 0;

	public function __construct( private readonly RateLimiter $rates, private readonly EventLog $log ) {}

	public function register(): void {
		add_filter( 'authenticate', array( $this, 'count' ), 5, 3 );
		add_filter( 'wp_authenticate_user', array( $this, 'protectPasswordCheck' ), 1 );
		add_filter( 'authenticate', array( $this, 'finish' ), 90 );
		add_filter( 'lostpassword_errors', array( $this, 'reset' ), 20 );
	}

	public function count( mixed $result, string $login, #[\SensitiveParameter] string $password ): mixed {
		$this->retry = 0;
		if ( $login === '' || $password === '' || Request::ip() === '' ) {
			return $result;
		}
		if ( ! empty( Settings::get()['lockout_invalid_usernames'] ) && function_exists( 'get_user_by' ) ) {
			if ( get_user_by( 'login', $login ) === false && get_user_by( 'email', $login ) === false ) {
				$this->rates->consume( 'login-invalid-ip', Request::ip(), 1, 900 );
				$this->retry = 900;
				return $result;
			}
		}
		$this->retry = $this->rates->consume( 'login-ip', Request::ip(), 20, 300 );
		return $result;
	}

	public function protectPasswordCheck( mixed $user ): mixed {
		return $this->retry !== 0
			? new WP_Error( 'aegivorn_login_rate', __( 'Sign-in is temporarily unavailable. Try again shortly.', 'aegivorn-security' ) )
			: $user;
	}

	public function finish( mixed $result ): mixed {
		if ( $this->retry !== 0 ) {
			if ( ! headers_sent() && $this->retry > 0 ) {
				header( 'Retry-After: ' . $this->retry );
			}
			if ( $this->rates->consume( 'login-rate-audit', 'site', 20, 60 ) === 0 ) {
				$this->log->write( 'authentication', 'login_rate', 'medium', 'reject', 0, true );
			}
			return $this->protectPasswordCheck( $result );
		}
		return $result;
	}

	public function reset( WP_Error $errors ): WP_Error {
		if ( Request::ip() === '' ) {
			return $errors;
		}
		$retry = $this->rates->consume( 'reset-ip', Request::ip(), 5, 900 );
		if ( $retry !== 0 ) {
			$errors->add( 'aegivorn_reset_rate', __( 'Password reset is temporarily unavailable. Try again later.', 'aegivorn-security' ) );
		}
		return $errors;
	}
}
