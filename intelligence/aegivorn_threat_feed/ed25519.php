<?php
/** Local signing helper. The WordPress package does not include this tool. */
if ( PHP_SAPI !== 'cli' || ! extension_loaded( 'sodium' ) ) {
	exit( 2 );
}

function signing_fail( string $message ): never {
	fwrite( STDERR, $message . PHP_EOL );
	exit( 1 );
}

function private_key_path( string $path ): string {
	$directory = realpath( dirname( $path ) );
	$project   = realpath( dirname( __DIR__, 2 ) );
	if ( ! $directory || ! $project || $directory === $project || str_starts_with( $directory, $project . DIRECTORY_SEPARATOR ) ) {
		signing_fail( 'Use a key path outside the source checkout.' );
	}
	$path = $directory . DIRECTORY_SEPARATOR . basename( $path );
	if ( is_link( $path ) ) {
		signing_fail( 'Use a regular key file.' );
	}
	return $path;
}

$action = $argv[1] ?? '';
if ( $action === 'keygen' ) {
	$path = private_key_path( $argv[2] ?? '' );
	umask( 0077 );
	$stream = @fopen( $path, 'xb' );
	if ( ! $stream ) {
		signing_fail( 'Could not create an exclusive private key file.' );
	}
	$pair    = sodium_crypto_sign_keypair();
	$private = sodium_crypto_sign_secretkey( $pair );
	$key     = base64_encode( $private ) . PHP_EOL;
	$public  = sodium_crypto_sign_publickey( $pair );
	$written = fwrite( $stream, $key );
	fclose( $stream );
	if ( $written !== strlen( $key ) ) {
		signing_fail( 'Private key write was incomplete.' );
	}
	sodium_memzero( $private );
	sodium_memzero( $pair );
	sodium_memzero( $key );
	echo base64_encode( $public ) . PHP_EOL;
	exit;
}

$body = stream_get_contents( STDIN, 500001 );
if ( ! is_string( $body ) || $body === '' || strlen( $body ) > 500000 ) {
	signing_fail( 'Invalid input length.' );
}
if ( $action === 'sign' ) {
	$path = private_key_path( $argv[2] ?? '' );
	if ( ! is_file( $path ) || ( fileperms( $path ) & 0077 ) !== 0 ) {
		signing_fail( 'The private key must be a regular file readable only by its owner.' );
	}
	$encoded = file_get_contents( $path, false, null, 0, 100 );
	$private = is_string( $encoded ) ? base64_decode( trim( $encoded ), true ) : false;
	if ( ! is_string( $private ) || strlen( $private ) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES ) {
		signing_fail( 'Invalid private key format.' );
	}
	echo base64_encode( sodium_crypto_sign_detached( $body, $private ) ) . PHP_EOL;
	sodium_memzero( $private );
	sodium_memzero( $encoded );
	exit;
}
if ( $action !== 'verify' ) {
	signing_fail( 'Unknown signing command.' );
}
$key       = base64_decode( $argv[2] ?? '', true );
$signature = base64_decode( $argv[3] ?? '', true );
if ( ! is_string( $key ) || strlen( $key ) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES ||
	! is_string( $signature ) || strlen( $signature ) !== SODIUM_CRYPTO_SIGN_BYTES ||
	! sodium_crypto_sign_verify_detached( $signature, $body, $key ) ) {
	signing_fail( 'Signature verification failed.' );
}
