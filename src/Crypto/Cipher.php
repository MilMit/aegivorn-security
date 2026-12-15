<?php

namespace Aegivorn\Security\Crypto;

final class Cipher {
	public static function key( string $purpose ): string {
		$source = defined( 'AEGIVORN_SECRET_KEY' ) && is_string( AEGIVORN_SECRET_KEY ) && strlen( AEGIVORN_SECRET_KEY ) >= 32
			? AEGIVORN_SECRET_KEY
			: wp_salt( 'auth' ) . wp_salt( 'secure_auth' );
		return hash_hkdf( 'sha256', $source, 32, 'aegivorn/v1/' . $purpose );
	}

	public static function encrypt( #[\SensitiveParameter] string $plain, string $context ): string {
		if ( ! function_exists( 'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt' ) ) {
			throw new \RuntimeException( 'Sodium is required' );
		}
		$nonce = random_bytes( SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES );
		return base64_encode( $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt( $plain, $context, $nonce, self::key( 'encryption' ) ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Store binary authenticated ciphertext as text.
	}

	public static function decrypt( string $sealed, string $context ): string {
		$bytes = base64_decode( $sealed, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Decode binary protocol fields, without executing the result.
		if ( ! function_exists( 'sodium_crypto_aead_xchacha20poly1305_ietf_decrypt' ) || ! is_string( $bytes ) || strlen( $bytes ) < 40 ) {
			throw new \RuntimeException( 'Encrypted data is unavailable' );
		}
		$plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt( substr( $bytes, 24 ), $context, substr( $bytes, 0, 24 ), self::key( 'encryption' ) );
		if ( $plain === false ) {
			throw new \RuntimeException( 'Encrypted data failed authentication' );
		}
		return $plain;
	}
}
