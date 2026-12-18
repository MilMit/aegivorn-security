<?php
/** Harmless end-to-end file and registry observations on a disposable WordPress site. */

use Aegivorn\Security\Admin\ComponentInventory;
use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Scan\BatchScanner;
use Aegivorn\Security\Scan\FileInspector;
use Aegivorn\Security\Scan\Jobs;
use Aegivorn\Security\Modules\Monitoring;

if ( ! defined( 'AEGIVORN_TEST_ENVIRONMENT' ) || ! AEGIVORN_TEST_ENVIRONMENT || is_multisite() ) {
	throw new RuntimeException( 'Use a disposable single-site WordPress installation.' );
}
if ( ! class_exists( Store::class ) && is_file( __DIR__ . '/../src/autoload.php' ) ) {
	require_once __DIR__ . '/../src/autoload.php';
}

function aegivorn_test_antivirus( bool $passed, string $test ): void {
	if ( ! $passed ) {
		throw new RuntimeException( $test );
	}
	WP_CLI::log( 'PASS ' . $test );
}

global $wpdb;
$store  = new Store( $wpdb );
$log    = new EventLog( $store );
$worker = new Jobs( $store, new BatchScanner( $store, new FileInspector() ), $log );

$marker  = 'aegivorn-av-' . bin2hex( random_bytes( 5 ) );
$fixture = ABSPATH . $marker;
$plugin  = WP_PLUGIN_DIR . '/' . $marker;
mkdir( $fixture, 0700 );
mkdir( $plugin, 0700 );
$secretValue = 'fixture_only_' . bin2hex( random_bytes( 12 ) );
$phpSource = '<?php /* inert synthetic scanner marker */';
$media = "\x89PNG\r\n\x1a\n" . $phpSource;
$fixtures = array(
	'encoded.php' => "<?php\nbase64_decode('" . base64_encode( base64_encode( $phpSource ) ) . "');",
	'marker.png'  => $media,
	'plain.php'   => '<?php /* harmless PHP */',
	'.env'        => "SMTP_PASSWORD=$secretValue\n",
);
try {
	foreach ( $fixtures as $name => $bytes ) {
		file_put_contents( $fixture . '/' . $name, $bytes );
	}
	file_put_contents( $plugin . '/helper.php', "<?php\n/* Library fixture without a plugin header. */" );
	require_once ABSPATH . 'wp-admin/includes/plugin.php';
	wp_clean_plugins_cache( false );
	$originalActive = get_option( 'active_plugins' );
	$missing = $marker . '/missing.php';
	$filter = static fn (): array => array_merge( $originalActive, array( $missing ) );
	add_filter( 'pre_option_active_plugins', $filter );
	try {
		$inventory = ComponentInventory::inspect();
		aegivorn_test_antivirus( $inventory['entries'][ $marker . '/' ] === 'directory_without_header', 'Component checker describes a library without a registered header' );
		aegivorn_test_antivirus( $inventory['entries'][ $missing ] === 'active_file_missing', 'Component checker flags a stale active registry entry' );
	} finally {
		remove_filter( 'pre_option_active_plugins', $filter );
	}

	$registration = get_option( 'users_can_register' );
	// WP-CLI eval-file skips request-only modules; register the module whose hook this fixture exercises.
	( new Monitoring( new Policy( Settings::get() ), new RateLimiter( $store ), $log ) )->register();
	update_option( 'users_can_register', ! $registration );
	update_option( 'users_can_register', $registration );
	aegivorn_test_antivirus( ( $log->byModule( 'runtime', 1 )[0]['reason'] ?? '' ) === 'registration_setting_changed', 'Runtime captures the registration setting change' );

	$jobs = array();
	foreach ( array( 'files', 'secrets' ) as $kind ) {
		$id = $worker->start( $kind );
		aegivorn_test_antivirus( $id > 0, "Queues the $kind scan" );
		for ( $batch = 0; $batch < 2500 && $worker->get( $id )['status'] === 'queued'; ++$batch ) {
			$worker->tick();
		}
		aegivorn_test_antivirus( $worker->get( $id )['status'] === 'completed', "Completes the $kind scan without WordPress loopback" );
		$jobs[ $kind ] = $id;
	}
	$record = static function ( int $job, string $name ) use ( $wpdb, $store, $marker ): array {
		return $wpdb->get_row( $wpdb->prepare( 'SELECT classification,digest,details FROM %i WHERE job_id=%d AND fingerprint=%s', $store->table( 'scan_results' ), $job, hash( 'sha256', $marker . '/' . $name ) ), ARRAY_A ) ?: array();
	};
	$encoded = $record( $jobs['files'], 'encoded.php' );
	$details = json_decode( $encoded['details'], true );
	aegivorn_test_antivirus( $encoded['classification'] === 'Review Content' && $details['indicators']['encoded_content']['layers'] === 2 && ! str_contains( $encoded['details'], $phpSource ), 'Encoded PHP produces bounded evidence without recovered bytes' );
	$mediaResult = ( new FileInspector() )->review( $fixture, 'marker.png', array(), true );
	aegivorn_test_antivirus( $mediaResult[0] === 'Review Content' && $mediaResult[2]['indicators']['media']['reason'] === 'php_marker_in_media', 'Media scan records a PHP marker as review evidence' );
	$plainResult = ( new FileInspector() )->review( $fixture, 'plain.php', array(), false );
	aegivorn_test_antivirus( $plainResult[0] === 'No Match', 'Ordinary PHP stays outside content review' );
	$secret = $record( $jobs['secrets'], '.env' );
	$secretDetails = json_decode( $secret['details'], true );
	aegivorn_test_antivirus( $secret['classification'] === 'Sensitive Data Review' && $secret['digest'] === '' && $secretDetails['indicator_types'] === array( 'sensitive_filename', 'literal_credential_assignment' ) && $secretDetails['exposure'] === 'public_access_unverified' && ! str_contains( $secret['details'], $secretValue ), 'Credential review stores only types and exposure status' );
	aegivorn_test_antivirus( file_get_contents( $fixture . '/marker.png' ) === $media && file_get_contents( $fixture . '/.env' ) === $fixtures['.env'], 'File scans preserve the original bytes' );
} finally {
	foreach ( array_keys( $fixtures ) as $name ) {
		if ( is_file( $fixture . '/' . $name ) ) {
			unlink( $fixture . '/' . $name );
		}
	}
	rmdir( $fixture );
	if ( is_file( $plugin . '/helper.php' ) ) {
		unlink( $plugin . '/helper.php' );
	}
	rmdir( $plugin );
	wp_clean_plugins_cache( false );
}
