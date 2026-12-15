<?php
/** End-to-end scan engine checks on a disposable standard WordPress installation. */

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Scan\BatchScanner;
use Aegivorn\Security\Scan\FileInspector;
use Aegivorn\Security\Scan\Jobs;

if ( ! defined( 'AEGIVORN_TEST_ENVIRONMENT' ) || ! AEGIVORN_TEST_ENVIRONMENT || is_multisite() ) {
	throw new RuntimeException( 'Run only on a disposable single-site WordPress installation.' );
}
if ( ! class_exists( Store::class ) && is_file( __DIR__ . '/../src/autoload.php' ) ) {
	require_once __DIR__ . '/../src/autoload.php';
}

global $wpdb;
$store = new Store( $wpdb );
$jobs = new Jobs( $store, new BatchScanner( $store, new FileInspector() ), new EventLog( $store ) );

function aegivorn_test_complete_scan( Jobs $jobs, string $kind ): array {
	$id = $jobs->start( $kind );
	if ( ! $id ) {
		throw new RuntimeException( "Could not queue $kind scan." );
	}
	$start = microtime( true );
	for ( $batch = 0; $batch < 2500; ++$batch ) {
		$jobs->tick();
		$job = $jobs->get( $id );
		if ( $job['status'] === 'completed' ) {
			WP_CLI::log( sprintf( 'PASS %s scans %d entries, with %d skipped, in %.3f seconds (%d batches)', $kind, $job['processed'], $job['skipped'], microtime( true ) - $start, $batch + 1 ) );
			return $job;
		}
		if ( $job['status'] !== 'queued' ) {
			throw new RuntimeException( "Unexpected $kind scan state: " . $job['status'] );
		}
	}
	throw new RuntimeException( "Reached the batch limit for $kind." );
}

$fixture = ABSPATH . 'aegivorn-integrity-' . bin2hex( random_bytes( 6 ) ) . '.txt';
$option = 'aegivorn-test-db-' . bin2hex( random_bytes( 6 ) );
try {
	file_put_contents( $fixture, 'First harmless file snapshot.' );
	$baseline = aegivorn_test_complete_scan( $jobs, 'baseline' );
	if ( ! $jobs->pin( (int) $baseline['id'] ) ) {
		throw new RuntimeException( 'Unable to select completed baseline.' );
	}
	file_put_contents( $fixture, 'Updated harmless snapshot.' );
	$integrity = aegivorn_test_complete_scan( $jobs, 'integrity' );
	$result = $wpdb->get_row( $wpdb->prepare(
		'SELECT classification,digest FROM %i WHERE job_id=%d AND fingerprint=%s',
		$store->table( 'scan_results' ), $integrity['id'], hash( 'sha256', basename( $fixture ) )
	), ARRAY_A );
	if ( ( $result['classification'] ?? '' ) !== 'Modified File' || $result['digest'] !== hash_file( 'sha256', $fixture ) ) {
		throw new RuntimeException( 'Updated file did not match the recorded integrity finding.' );
	}
	WP_CLI::log( 'PASS Integrity scanner reports the modified file and new SHA-256' );

	add_option( $option, str_repeat( 'q', 40000 ), '', false );
	$database = aegivorn_test_complete_scan( $jobs, 'database' );
	if ( (int) $database['skipped'] < 1 ) {
		throw new RuntimeException( 'Oversized database value was not reported as sampled.' );
	}
	WP_CLI::log( 'PASS Database scan distinguishes a partially sampled record' );
} finally {
	if ( file_exists( $fixture ) ) {
		unlink( $fixture );
	}
	delete_option( $option );
}
