<?php
/** Verify bounded GitHub transport, trust and offline behavior using WordPress HTTP fixtures. */

use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Modules\Dataset;
use Aegivorn\Security\Network\ChecksumRefresh;
use Aegivorn\Security\Network\GitHubFeed;

if ( ! defined( 'AEGIVORN_TEST_ENVIRONMENT' ) || ! AEGIVORN_TEST_ENVIRONMENT ) {
	throw new RuntimeException( 'Use a disposable test installation.' );
}
if ( ! class_exists( Store::class ) && is_file( __DIR__ . '/../src/autoload.php' ) ) {
	require_once __DIR__ . '/../src/autoload.php';
}

function aegivorn_github_check( bool $passed, string $test ): void {
	if ( ! $passed ) {
		throw new RuntimeException( $test );
	}
	echo "PASS $test\n";
}

$keys = sodium_crypto_sign_keypair();
$private = sodium_crypto_sign_secretkey( $keys );
define( 'AEGIVORN_DATASET_PUBLIC_KEYS', array( 'test' => base64_encode( sodium_crypto_sign_publickey( $keys ) ) ) );
define( 'AEGIVORN_FEED_REPOSITORY', 'fixture/aegivorn-intelligence' );
$stored = array();
foreach ( array( ChecksumRefresh::MODE, GitHubFeed::OPTION, 'aegivorn_dataset' ) as $option ) {
	$stored[ $option ] = get_option( $option, null );
}
delete_option( 'aegivorn_dataset' );
$source = array_intersect_key( Dataset::get(), array_flip( array( 'version', 'date', 'source', 'license', 'advisories', 'domains', 'hashes' ) ) );
$source['version'] = 2;
$payload = wp_json_encode( $source );
$pack = wp_json_encode( array(
	'manifest' => array(
		'format' => 'aegivorn-intelligence-pack', 'schema' => 1,
		'aegivorn_min' => '1.0.0-beta.2', 'aegivorn_max_exclusive' => '2.0.0',
		'dataset_version' => 2, 'created' => $source['date'], 'source' => $source['source'], 'license' => $source['license'],
		'dataset_sha256' => hash( 'sha256', $payload ),
	),
	'dataset_payload' => base64_encode( $payload ),
) );
$envelope = wp_json_encode( array( 'payload' => base64_encode( $pack ), 'signature' => base64_encode( sodium_crypto_sign_detached( $pack, $private ) ) ) );
$manifest = wp_json_encode( array(
	'schema' => 1, 'version' => 2, 'tag' => 'feed-v2', 'asset' => 'vulnerabilities.agip',
	'size' => strlen( $envelope ), 'sha256' => hash( 'sha256', $envelope ),
) );
$signature = base64_encode( sodium_crypto_sign_detached( $manifest, $private ) );
$requests = array();
$case = 'correct';
$mock = static function ( mixed $pre, array $parameters, string $url ) use ( &$requests, &$case, $manifest, $signature, $envelope ): array {
	$requests[] = $url;
	$reply = static fn ( string $body, int $code = 200, array $headers = array() ): array => array(
		'body' => $body, 'response' => array( 'code' => $code ), 'headers' => $headers,
	);
	return match ( $url ) {
		'https://api.github.com/repos/fixture/aegivorn-intelligence/releases/latest' => $case === 'rate'
			? $reply( '{}', 429 ) : $reply( '{"tag_name":"feed-v2","draft":false,"prerelease":false}' ),
		'https://github.com/fixture/aegivorn-intelligence/releases/download/feed-v2/manifest.json' => $reply( $case === 'bad-signature' ? '{}' : $manifest ),
		'https://github.com/fixture/aegivorn-intelligence/releases/download/feed-v2/manifest.sig' => $reply( $signature ),
		'https://github.com/fixture/aegivorn-intelligence/releases/download/feed-v2/vulnerabilities.agip' => $reply( '', 302, array(
			'location' => $case === 'bad-redirect' ? 'https://other.example.test/pack' : 'https://release-assets.githubusercontent.com/fixture/pack',
		) ),
		'https://release-assets.githubusercontent.com/fixture/pack' => $reply( $case === 'tampered' ? '0' . substr( $envelope, 1 ) : $envelope ),
		default => throw new RuntimeException( 'Unexpected outbound request' ),
	};
};
add_filter( 'pre_http_request', $mock, 10, 3 );
try {
	$worker = new GitHubFeed( new Store( $GLOBALS['wpdb'] ) );
	update_option( ChecksumRefresh::MODE, 'offline', false );
	aegivorn_github_check( ! $worker->run() && ! $requests, 'GitHub feed makes no HTTP requests in offline mode' );
	update_option( ChecksumRefresh::MODE, 'wordpress', false );
	foreach ( array( 'rate' => 'rate_limited', 'bad-signature' => 'untrusted_manifest', 'bad-redirect' => 'unexpected_response', 'tampered' => 'checksum_mismatch' ) as $case => $expected ) {
		delete_option( GitHubFeed::OPTION );
		aegivorn_github_check( ! $worker->run() && GitHubFeed::state()['status'] === $expected && Dataset::get()['version'] === 1, 'GitHub feed preserves the active dataset after ' . $case );
		$before = count( $requests );
		aegivorn_github_check( ! $worker->run() && count( $requests ) === $before, 'GitHub feed backoff suppresses repeated requests after ' . $case );
	}
	delete_option( GitHubFeed::OPTION );
	$case = 'correct';
	aegivorn_github_check( $worker->run() && Dataset::get()['version'] === 2, 'Verified GitHub release publishes a dataset through the normal importer' );
	aegivorn_github_check( Dataset::rollback() && Dataset::get()['version'] === 1 && Dataset::highestVersion() === 2, 'GitHub imported dataset can roll back with the version floor intact' );
	delete_option( GitHubFeed::OPTION );
	$before = count( $requests );
	aegivorn_github_check( $worker->run() && GitHubFeed::state()['status'] === 'up_to_date' && count( $requests ) === $before + 1, 'Old GitHub release cannot be downloaded and reactivated after recovery' );
} finally {
	remove_filter( 'pre_http_request', $mock, 10 );
	foreach ( $stored as $option => $old ) {
		$old === null ? delete_option( $option ) : update_option( $option, $old, false );
	}
}
