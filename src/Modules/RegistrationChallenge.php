<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Http\Request;

final class RegistrationChallenge {
	public function __construct( private readonly Store $storage ) {}

	public function register(): void {
		add_action( 'register_form', fn () => $this->render( 'core' ) );
		add_action( 'woocommerce_register_form', fn () => $this->render( 'commerce' ) );
		add_action( 'comment_form_after_fields', fn () => $this->render( 'comment' ) );
	}

	private function signature( string $payload ): string {
		return hash_hmac( 'sha256', get_current_blog_id() . ':' . $payload, wp_salt( 'nonce' ) );
	}

	private function render( string $form ): void {
		$payload   = $form . ':' . ( time() + 1800 ) . ':' . bin2hex( random_bytes( 12 ) );
		$signature = $this->signature( $payload );
		$name      = 'aegivorn_contact_' . substr( $signature, 0, 20 );
		echo '<input type="hidden" name="aegivorn_form" value="' . esc_attr( $payload . ':' . $signature ) . '">';
		echo '<div hidden aria-hidden="true"><label>' . esc_html__( 'Leave this field empty', 'aegivorn-security' ) . ' <input type="text" name="' . esc_attr( $name ) . '" tabindex="-1" autocomplete="off"></label></div>';
	}

	public function signal( string $form, array $input ): string {
		if ( ! array_key_exists( 'aegivorn_form', $input ) ) {
			return '';
		}
		$token = Request::input( $input, 'aegivorn_form', 120 );
		if ( ! preg_match( '/\A(core|commerce|comment):(\d{10}):([a-f0-9]{24}):([a-f0-9]{64})\z/D', $token, $parts ) ||
			$parts[1] !== $form || (int) $parts[2] <= time() ) {
			return 'registration_form_stale';
		}
		$signature = $this->signature( $parts[1] . ':' . $parts[2] . ':' . $parts[3] );
		if ( ! hash_equals( $signature, $parts[4] ) ) {
			return 'registration_form_stale';
		}
		$honeypot = 'aegivorn_contact_' . substr( $signature, 0, 20 );
		if ( array_key_exists( $honeypot, $input ) && $input[ $honeypot ] !== '' ) {
			return 'registration_honeypot';
		}
		if ( ! $this->storage->changeState( 'registration:' . $signature, null, 'used', (int) $parts[2] ) ) {
			return 'registration_form_replayed';
		}
		return '';
	}
}
