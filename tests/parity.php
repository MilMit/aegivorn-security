<?php
/** Defensive regressions on a disposable installed WordPress site. */

use Aegivorn\Security\Admin\MigrationAudit;
use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Modules\Monitoring;
use Aegivorn\Security\Network\AlertDelivery;
use Aegivorn\Security\Network\ChecksumRefresh;
use Aegivorn\Security\Scan\BatchScanner;
use Aegivorn\Security\Scan\CoreChecksums;
use Aegivorn\Security\Scan\FileInspector;
use Aegivorn\Security\Scan\Jobs;

if ( ! class_exists( Store::class ) && is_file( __DIR__ . '/../src/autoload.php' ) ) {
	require_once __DIR__ . '/../src/autoload.php';
}

if ( ! defined( 'AEGIVORN_TEST_ENVIRONMENT' ) || ! AEGIVORN_TEST_ENVIRONMENT || is_multisite() ) {
	throw new RuntimeException( 'Use a disposable single-site WordPress installation.' );
}

function aegivorn_test_parity( bool $passed, string $test ): void {
	if ( ! $passed ) {
		throw new RuntimeException( $test );
	}
	WP_CLI::log( 'PASS ' . $test );
}

global $wpdb, $wp_query;
$storage = new Store( $wpdb );
$log = new EventLog( $storage );
$worker = new ChecksumRefresh( $storage );
$prior = array();
foreach ( array( ChecksumRefresh::OPTION, ChecksumRefresh::MODE, CoreChecksums::OPTION, AlertDelivery::OPTION, 'aegivorn_last_alert' ) as $option ) {
	$prior[ $option ] = get_option( $option );
}
$requests = 0;
$reply = 'dns';
$mock = static function ( $response, $arguments, string $url ) use ( &$requests, &$reply ) {
	if ( ! str_starts_with( $url, 'https://api.wordpress.org/core/checksums/1.0/' ) ) {
		return $response;
	}
	++$requests;
	if ( $reply === 'rate_limited' ) {
		return array( 'response' => array( 'code' => 429 ), 'body' => '' );
	}
	return new WP_Error( 'http_request_failed', 'cURL error 6: Could not resolve host' );
};
add_filter( 'pre_http_request', $mock, 10, 3 );

try {
	delete_option( ChecksumRefresh::OPTION );
	aegivorn_test_parity( $worker->setMode( 'air_gapped' ) && ! $worker->enqueue() && ! $worker->run() && $requests === 0, 'Air-gapped mode prevents checksum requests' );
	aegivorn_test_parity( $worker->setMode( 'wordpress' ) && $worker->enqueue() && $worker->enqueue() && $requests === 0, 'Repeated admin queue submissions make no HTTP requests' );

	$paths = array( 'index.php' => md5_file( ABSPATH . 'index.php' ) );
	foreach ( array( 'wp-admin', 'wp-includes' ) as $directory ) {
		$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( ABSPATH . $directory, FilesystemIterator::SKIP_DOTS ) );
		foreach ( $iterator as $entry ) {
			if ( $entry->isFile() && ! $entry->isLink() ) {
				$paths[ substr( $entry->getPathname(), strlen( ABSPATH ) ) ] = md5_file( $entry->getPathname() );
			}
		}
	}
	$paths = CoreChecksums::normalize( $paths );
	$manifest = array(
		'release' => CoreChecksums::release(),
		'files' => $paths,
		'digest' => hash( 'sha256', wp_json_encode( $paths ) ),
		'fetched' => time(),
	);
	update_option( CoreChecksums::OPTION, $manifest, false );
	aegivorn_test_parity( ! $worker->run() && $requests === 1 && ChecksumRefresh::state()['status'] === 'dns', 'DNS failure is classified by the checksum worker' );
	aegivorn_test_parity( ! $worker->run() && $requests === 1 && ChecksumRefresh::state()['next'] > time() && CoreChecksums::cached() === $manifest, 'Cooldown preserves the last good manifest' );
	$reply = 'rate_limited';
	$state = ChecksumRefresh::state();
	$state['next'] = time();
	$state['tries'] = 2;
	update_option( ChecksumRefresh::OPTION, $state, false );
	aegivorn_test_parity( ! $worker->run() && $requests === 2 && ChecksumRefresh::state()['status'] === 'rate_limited' && ChecksumRefresh::state()['next'] === 0, 'HTTP 429 at the retry limit leaves no queued retry' );

	$now = time() + 1;
	$delivery = new AlertDelivery( $storage );
	$mailAttempts = 0;
	$mailCapture = static function () use ( &$mailAttempts ): bool {
		return ++$mailAttempts === 2;
	};
	$log->write( 'test', 'offline_queue_fixture', 'critical' );
	delete_option( AlertDelivery::OPTION );
	delete_option( 'aegivorn_last_alert' );
	add_filter( 'pre_wp_mail', $mailCapture );
	try {
		$worker->setMode( 'offline' );
		$delivery->run( $now );
		$delivery->run( $now );
		aegivorn_test_parity( AlertDelivery::state()['status'] === 'pending' && $mailAttempts === 0, 'Offline mode holds one summary without invoking the mail transport' );
		$worker->setMode( 'wordpress' );
		$delivery->run( $now );
		$delivery->run( $now + 1 );
		aegivorn_test_parity( AlertDelivery::state()['status'] === 'pending' && $mailAttempts === 1, 'Mail failure leaves one deduplicated pending summary with a cooldown' );
		$delivery->run( $now + HOUR_IN_SECONDS );
		$delivery->run( $now + HOUR_IN_SECONDS + 1 );
		aegivorn_test_parity( AlertDelivery::state()['status'] === 'accepted' && $mailAttempts === 2, 'The same summary is retried and accepted after recovery' );
	} finally {
		remove_filter( 'pre_wp_mail', $mailCapture );
	}

	$name = 'wp-admin/aegivorn-qa-' . bin2hex( random_bytes( 6 ) ) . '.php';
	file_put_contents( ABSPATH . $name, "<?php // Harmless parity regression fixture.\n" );
	try {
		$jobs = new Jobs( $storage, new BatchScanner( $storage, new FileInspector() ), $log );
		$id = $jobs->start( 'core_extra' );
		aegivorn_test_parity( $id > 0, 'Core inventory scan accepts the stored manifest' );
		for ( $batch = 0; $batch < 1000 && $jobs->get( $id )['status'] === 'queued'; ++$batch ) {
			$jobs->tick();
		}
		$found = $wpdb->get_row( $wpdb->prepare( 'SELECT classification,digest FROM %i WHERE job_id=%d AND fingerprint=%s', $storage->table( 'scan_results' ), $id, hash( 'sha256', $name ) ), ARRAY_A );
		aegivorn_test_parity( $jobs->get( $id )['status'] === 'completed' && $found['classification'] === 'Unexpected Core File' && $found['digest'] === hash_file( 'sha256', ABSPATH . $name ), 'Core scanner records unexpected file and SHA-256 without mutating it' );
	} finally {
		unlink( ABSPATH . $name );
	}

	$detection = new Monitoring( new Policy( Settings::DEFAULTS ), new RateLimiter( $storage ), $log );
	$wp_query->set_404();
	$_SERVER['REQUEST_METHOD'] = 'GET';
	$_SERVER['REMOTE_ADDR'] = '192.0.2.47';
	$_SERVER['REQUEST_URI'] = '/fixture/favicon.ico';
	$before = count( $log->byModule( 'traffic' ) );
	for ( $hit = 0; $hit < 23; ++$hit ) {
		$detection->observeNotFound();
	}
	aegivorn_test_parity( count( $log->byModule( 'traffic' ) ) === $before, 'Common missing static assets do not count toward a 404 event' );
	$_SERVER['REQUEST_URI'] = '/fixture/content-moved';
	for ( $hit = 0; $hit < 24; ++$hit ) {
		$detection->observeNotFound();
	}
	$events = $log->byModule( 'traffic' );
	aegivorn_test_parity( count( $events ) === $before + 1 && $events[0]['reason'] === 'repeated_frontend_404' && $events[0]['outcome'] === 'log' && $events[0]['source'] !== $_SERVER['REMOTE_ADDR'], '404 observation records a deduplicated event with a pseudonymous source' );

	require_once ABSPATH . 'wp-admin/includes/plugin.php';
	$file = WP_PLUGIN_DIR . '/aegivorn-qa-wordfence-marker.php';
	file_put_contents( $file, "<?php\n/*\nPlugin Name: Inert compatibility metadata\nText Domain: wordfence\n*/\n" );
	try {
		wp_clean_plugins_cache( false );
		$audit = MigrationAudit::inspect();
		aegivorn_test_parity( $audit['installed'] && ! $audit['active'], 'Migration readiness detects inactive plugin metadata without activation' );
	} finally {
		unlink( $file );
		wp_clean_plugins_cache( false );
	}
} finally {
	remove_filter( 'pre_http_request', $mock, 10 );
	wp_clear_scheduled_hook( ChecksumRefresh::HOOK );
	foreach ( $prior as $option => $value ) {
		if ( $value === false ) {
			delete_option( $option );
		} else {
			update_option( $option, $value, false );
		}
	}
}
