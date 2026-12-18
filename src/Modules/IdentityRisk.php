<?php

namespace Aegivorn\Security\Modules;

final class IdentityRisk {
	public static function evaluate( string $login, string $email, array $disposable = array(), string $customKeywords = '' ): array {
		$signals = array();
		if ( preg_match( '/(?:^|\.|[a-z0-9-]+\.)blogspot\.[a-z]{2,12}\b/i', $login ) ) {
			$signals['username_blogging_domain'] = 65;
		} elseif ( preg_match( '~^https?://|^[a-z0-9][a-z0-9.-]*\.[a-z]{2,12}$~iD', $login ) ) {
			$signals['username_url_like'] = 30;
		}
		if ( preg_match( '/[\x{202A}-\x{202E}\x{2066}-\x{2069}\x{200B}\x{FEFF}]/u', $login ) ) {
			$signals['username_invisible'] = 25;
		}
		if ( preg_match( '/\b(?:promocode|promo\s*code|bingx|binance|coinbase|co1nbase|bybit|okx|kucoin|kraken|airdrop|usdt|casino|betting|jackpot|free\s*money|bonus\s*code|vip\s*code)\b|\b(?:USD|EUR|EURO)\s*[\d.,]{2,8}\b|\b[\d.,]{2,8}\s*(?:USD|EUR|EURO)\b/i', $login ) ) {
			$signals['username_promo_spam'] = 85;
		}
		if ( strlen( $login ) >= 18 && preg_match( '/\A[A-Z0-9\s\-_.]+\z/', $login ) && preg_match( '/\d{2,}.*-\s*[A-Z0-9]{4,}\z/', $login ) ) {
			$signals['username_bot_promo_pattern'] = 70;
		}
		if ( trim( $customKeywords ) !== '' ) {
			$lower = strtolower( $login );
			foreach ( preg_split( '/[\r\n,]+/', strtolower( $customKeywords ), -1, PREG_SPLIT_NO_EMPTY ) ?: array() as $kw ) {
				$kw = trim( $kw );
				if ( strlen( $kw ) >= 2 && str_contains( $lower, $kw ) ) {
					$signals['username_blocked_keyword'] = 95;
					break;
				}
			}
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

	/** Extract a normalized campaign token from structured spam usernames (e.g. "- 34B5JU"). */
	public static function campaignToken( string $login ): string {
		if ( preg_match( '/-\s*([A-Z0-9]{4,16})\z/i', trim( $login ), $m ) ) {
			return 'suffix:' . strtolower( $m[1] );
		}
		if ( preg_match( '/\A(USD\s*\d{2,5})\b/i', trim( $login ), $m ) ) {
			return 'prefix:usd';
		}
		return '';
	}
}
