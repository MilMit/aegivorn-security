<?php
/** Verify a publisher-produced release through the real WordPress import path. */

use Aegivorn\Security\Modules\Dataset;
use Aegivorn\Security\Scan\FindingReview;

if ( ! defined( 'AEGIVORN_TEST_ENVIRONMENT' ) || ! AEGIVORN_TEST_ENVIRONMENT ) {
	throw new RuntimeException( 'Use a disposable test installation.' );
}

function aegivorn_intel_check( bool $passed, string $test ): void {
	if ( ! $passed ) {
		throw new RuntimeException( $test );
	}
	echo "PASS $test\n";
}

[$packPath, $publicKeyPath] = $args;
$pack = file_get_contents( $packPath );
$key  = trim( file_get_contents( $publicKeyPath ) );
$next = sodium_crypto_sign_keypair();
$rogue = sodium_crypto_sign_keypair();
define( 'AEGIVORN_DATASET_PUBLIC_KEY', base64_encode( sodium_crypto_sign_publickey( $rogue ) ) );
define(
	'AEGIVORN_DATASET_PUBLIC_KEYS',
	array(
		'initial' => $key,
		'rotated' => base64_encode( sodium_crypto_sign_publickey( $next ) ),
	)
);
$original = get_option( 'aegivorn_dataset', null );
$sign = static function ( array $data, string $pair ): string {
	$payload = wp_json_encode( $data );
	return wp_json_encode(
		array(
			'payload'   => base64_encode( $payload ),
			'signature' => base64_encode( sodium_crypto_sign_detached( $payload, sodium_crypto_sign_secretkey( $pair ) ) ),
		)
	);
};
try {
	delete_option( 'aegivorn_dataset' );
	$preview = Dataset::preview( $pack );
	aegivorn_intel_check( $preview && $preview['eligible_for_import'] && $preview['signing_key'] === 'initial' && $preview['advisory_count'] === 3 && Dataset::get()['version'] === 1, 'Python-produced AGIP preview verifies without activating the release' );
	aegivorn_intel_check( Dataset::import( $pack ) && Dataset::get()['version'] === 2, 'Publisher-produced release activates offline in WordPress' );

	$data = array_intersect_key( Dataset::get(), array_flip( array( 'version', 'date', 'source', 'license', 'advisories', 'domains', 'hashes' ) ) );
	$data['version'] = 3;
	$rotated = $sign( $data, $next );
	$untrusted = $sign( $data, $rogue );
	aegivorn_intel_check( Dataset::preview( $untrusted ) === null && ! Dataset::import( $untrusted ), 'A key outside the configured trust set cannot activate a release' );
	$bad = $data;
	$bad['advisories'][0]['extra_code'] = 'ordinary inert fixture text';
	aegivorn_intel_check( ! Dataset::import( $sign( $bad, $next ) ), 'A valid signature does not permit additional advisory fields' );
	$bad = $data;
	$bad['date'] = '2026-02-31';
	aegivorn_intel_check( ! Dataset::import( $sign( $bad, $next ) ), 'Impossible signed calendar dates are rejected' );
	aegivorn_intel_check( Dataset::import( $rotated ) && Dataset::get()['signing_key'] === 'rotated', 'A second installed public key can rotate the signer' );
	$state = get_option( 'aegivorn_dataset' );

	aegivorn_intel_check( Dataset::rollback() && Dataset::get()['version'] === 2 && Dataset::highestVersion() === 3, 'Explicit recovery restores the previous verified release and preserves the high-water mark' );
	aegivorn_intel_check( ! Dataset::canRollback() && ! Dataset::import( $rotated ) && ! Dataset::import( $pack ), 'Consumed recovery cannot be replayed and the old versions cannot activate again' );

	update_option( 'aegivorn_dataset', array_replace( $state, array( 'active' => $untrusted ) ), false );
	aegivorn_intel_check( Dataset::get()['version'] === 1 && Dataset::get()['untrusted_active_release'] === true && Dataset::highestVersion() === 3, 'Untrusted stored release falls back to bundled data without lowering the accepted version floor' );
	aegivorn_intel_check( Dataset::rollback() && Dataset::get()['version'] === 2, 'A verified previous release can recover an untrusted active release' );
	$finding = array(
		'classification' => 'Suspicious',
		'digest'         => str_repeat( 'a', 64 ),
		'target'         => '/private-fixture',
		'details'        => 'private sample bytes',
	);
	aegivorn_intel_check(
		FindingReview::intelligenceReport( $finding, 'false-positive' ) === array( 'schema' => 1, 'kind' => 'false-positive', 'sha256' => str_repeat( 'a', 64 ) ) &&
		FindingReview::intelligenceReport( $finding, 'arbitrary' ) === null,
		'Research export contains only the approved report type and hash'
	);
} finally {
	$original === null ? delete_option( 'aegivorn_dataset' ) : update_option( 'aegivorn_dataset', $original, false );
}
