<?php

namespace Aegivorn\Security\Modules;

final class IdentityRisk {
	public static function evaluate( string $login, string $email, array $disposable = array() ): array {
		$signals = array();
		if ( preg_match( '/(?:^|\.)blogspot\.[a-z]{2,12}(?:\.[a-z]{2})?$/iD', $login ) ) {
			$signals['username_blogging_domain'] = 65;
		} elseif ( preg_match( '~^https?://|^[a-z0-9][a-z0-9.-]*\.[a-z]{2,12}$~iD', $login ) ) {
			$signals['username_url_like'] = 30;
		}
		if ( preg_match( '/[\x{202A}-\x{202E}\x{2066}-\x{2069}\x{200B}\x{FEFF}]/u', $login ) ) {
			$signals['username_invisible'] = 25;
		}
		$domain = strtolower( substr( strrchr( $email, '@' ) ?: '', 1 ) );
		if ( function_exists( 'idn_to_ascii' ) && $domain !== '' ) {
			$domain = idn_to_ascii( $domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46 ) ?: $domain;
		}
		if ( in_array( $domain, $disposable, true ) ) {
			$signals['email_disposable_domain'] = 35;
		}
		return array(
			'score'   => min( 100, array_sum( $signals ) ),
			'signals' => $signals,
		);
	}
}
