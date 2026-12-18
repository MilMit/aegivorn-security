<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;

/**
 * Universal Anti-Spam Guard for WordPress Comments, Contact Form 7, and Elementor Pro Forms.
 */
final class FormAntiSpam {
	public function __construct( private readonly Policy $policy, private readonly RateLimiter $rates, private readonly EventLog $log ) {}

	public function register(): void {
		add_filter( 'preprocess_comment', array( $this, 'guardComment' ), 10, 1 );
		add_filter( 'wpcf7_spam', array( $this, 'guardCf7' ), 10, 2 );
		add_action( 'elementor_pro/forms/validation', array( $this, 'guardElementor' ), 10, 2 );
	}

	public function guardComment( array $commentData ): array {
		if ( is_user_logged_in() || is_admin() ) {
			return $commentData;
		}
		$content = (string) ( $commentData['comment_content'] ?? '' );
		$reason  = $this->evaluatePayload( $content, 'comment' );
		if ( $reason !== '' ) {
			$enforce = $this->policy->enforceControls();
			$this->log->write( 'antispam', $reason, 'medium', $enforce ? 'reject' : 'log', 0, true );
			if ( $enforce ) {
				wp_die( esc_html__( 'Your comment was flagged by anti-spam protection.', 'aegivorn-security' ), '', array( 'response' => 403 ) );
			}
		}
		return $commentData;
	}

	public function guardCf7( bool $spam, mixed $submission ): bool {
		if ( $spam || ! is_object( $submission ) || ! method_exists( $submission, 'get_posted_data' ) ) {
			return $spam;
		}
		$posted = (array) $submission->get_posted_data();
		$text   = implode( ' ', array_map( static fn ( mixed $v ): string => is_scalar( $v ) ? (string) $v : '', $posted ) );
		$reason = $this->evaluatePayload( $text, 'cf7' );
		if ( $reason !== '' ) {
			$enforce = $this->policy->enforceControls();
			$this->log->write( 'antispam', $reason, 'medium', $enforce ? 'reject' : 'log', 0, true );
			if ( $enforce ) {
				return true;
			}
		}
		return $spam;
	}

	public function guardElementor( mixed $record, mixed $ajaxHandler ): void {
		if ( ! is_object( $record ) || ! method_exists( $record, 'get' ) || ! is_object( $ajaxHandler ) ) {
			return;
		}
		$fields = (array) $record->get( 'fields' );
		$text   = '';
		$first  = '';
		foreach ( $fields as $id => $f ) {
			if ( $first === '' ) {
				$first = (string) $id;
			}
			if ( is_array( $f ) && isset( $f['value'] ) && is_scalar( $f['value'] ) ) {
				$text .= ' ' . (string) $f['value'];
			}
		}
		$reason = $this->evaluatePayload( $text, 'elementor' );
		if ( $reason !== '' ) {
			$enforce = $this->policy->enforceControls();
			$this->log->write( 'antispam', $reason, 'medium', $enforce ? 'reject' : 'log', 0, true );
			if ( $enforce && $first !== '' && method_exists( $ajaxHandler, 'add_error' ) ) {
				$ajaxHandler->add_error( $first, __( 'Submission blocked by anti-spam protection.', 'aegivorn-security' ) );
			}
		}
	}

	private function evaluatePayload( string $text, string $channel ): string {
		$ip = Request::ip();
		if ( $ip !== '' && $this->rates->consume( 'form-submit-' . $channel, $ip, 6, 300 ) > 0 ) {
			return 'form_rate_limit_' . $channel;
		}
		$links = preg_match_all( '~https?://~i', $text );
		if ( is_int( $links ) && $links > 3 ) {
			return 'form_link_spam_' . $channel;
		}
		return '';
	}
}
