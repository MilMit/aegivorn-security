<?php
/**
 * Run with wp eval-file against a disposable single-site installation.
 *
 * The database must be dedicated to Aegivorn integration testing.
 */

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Crypto\Cipher;
use Aegivorn\Security\Crypto\Totp;
use Aegivorn\Security\Database\Schema;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Modules\Dataset;
use Aegivorn\Security\Modules\IdentityVerification;
use Aegivorn\Security\Modules\Incidents;
use Aegivorn\Security\Modules\Quarantine;
use Aegivorn\Security\Modules\Registration;
use Aegivorn\Security\Modules\RegistrationChallenge;
use Aegivorn\Security\Scan\BatchScanner;
use Aegivorn\Security\Scan\FileInspector;
use Aegivorn\Security\Scan\Jobs;

if ( ! defined( 'AEGIVORN_TEST_ENVIRONMENT' ) || ! AEGIVORN_TEST_ENVIRONMENT || is_multisite() ) {
	throw new RuntimeException( 'Run only on a disposable single-site test database with AEGIVORN_TEST_ENVIRONMENT enabled.' );
}
if ( ! class_exists( Store::class ) && is_file( __DIR__ . '/../src/autoload.php' ) ) {
	require_once __DIR__ . '/../src/autoload.php';
}

function aegivorn_test_assert( bool $condition, string $test ): void {
	if ( ! $condition ) {
		throw new RuntimeException( 'Failed: ' . $test );
	}
	WP_CLI::log( 'PASS ' . $test );
}

global $wpdb;
$store = new Store( $wpdb );
$log = new EventLog( $store );
$rates = new RateLimiter( $store );
$jobs = new Jobs( $store, new BatchScanner( $store, new FileInspector() ), $log );

aegivorn_test_assert( Schema::ensure(), 'Schema is available' );
delete_option( 'aegivorn_schema' );
aegivorn_test_assert( Schema::ensure() && (int) get_option( 'aegivorn_schema' ) === Schema::VERSION, 'Migration is idempotent on existing tables' );

$scope = bin2hex( random_bytes( 8 ) );
aegivorn_test_assert( $rates->consume( 'test', $scope, 1, 120 ) === 0, 'First rate limit attempt accepted' );
aegivorn_test_assert( $rates->consume( 'test', $scope, 1, 120 ) > 0, 'Second attempt throttled' );
aegivorn_test_assert( $store->changeState( $scope, null, 'first' ) && ! $store->changeState( $scope, null, 'second' ), 'State compare-and-insert rejects duplicates' );

$job = $jobs->start( 'users' );
aegivorn_test_assert( $job > 0 && $jobs->start( 'database' ) === 0, 'Concurrent scan admission is bounded' );
aegivorn_test_assert( $jobs->transition( $job, 'pause' ) && ! $jobs->tick(), 'Paused scan does not run' );
aegivorn_test_assert( $jobs->transition( $job, 'resume' ) && $jobs->tick() && $jobs->get( $job )['status'] === 'completed', 'Resume and complete account scan' );

$user = new WP_User( wp_create_user( 'aegivorn-test-' . $scope, wp_generate_password(), $scope . '@example.test' ) );
add_filter( 'pre_wp_mail', static function ( mixed $prior, array $mail ) use ( &$otp ): bool {
	preg_match( '/<p dir="ltr"[^>]*>([0-9]{6})<\/p>/', $mail['message'], $matches );
	$otp = $matches[1] ?? '';
	return true;
}, 10, 2 );
$identity = new IdentityVerification( $store, $rates, $log );
$send = new ReflectionMethod( $identity, 'sendOtp' );
$verify = new ReflectionMethod( $identity, 'verifyOtp' );
aegivorn_test_assert( $send->invoke( $identity, $user ) && is_string( $otp ) && strlen( $otp ) === 6, 'Email OTP generation with isolated mail capture' );
aegivorn_test_assert( ! $send->invoke( $identity, $user ), 'Email OTP resend cooldown' );
aegivorn_test_assert( $verify->invoke( $identity, $user, $otp ) && ! $verify->invoke( $identity, $user, $otp ), 'Email OTP is single-use' );

$secret = random_bytes( 20 );
$recovery = bin2hex( random_bytes( 10 ) );
$value = array( 'secret' => Cipher::encrypt( $secret, 'totp:' . $user->ID ), 'last' => -1, 'recovery' => array( hash_hmac( 'sha256', $recovery, Cipher::key( 'recovery' ) ) ) );
aegivorn_test_assert( $store->changeState( 'factor:' . $user->ID, null, wp_json_encode( $value ) ), 'Authenticator state stored encrypted' );
$authenticate = $identity->checkLogin( $user );
aegivorn_test_assert( is_wp_error( $authenticate ), 'Enrolled login requires a code' );
aegivorn_test_assert( ! $identity->applicationPasswords( true, $user ), 'Enrolled account disables application passwords' );
$_POST['aegivorn_factor'] = Totp::code( $secret, intdiv( time(), 30 ) );
aegivorn_test_assert( $identity->checkLogin( $user ) instanceof WP_User, 'TOTP accepted after primary authentication' );
aegivorn_test_assert( is_wp_error( $identity->checkLogin( $user ) ), 'TOTP replay rejected with persistent state' );
$_POST['aegivorn_factor'] = $recovery;
aegivorn_test_assert( $identity->checkLogin( $user ) instanceof WP_User && is_wp_error( $identity->checkLogin( $user ) ), 'Recovery code can be used once' );
unset( $_POST['aegivorn_factor'] );

$pair = sodium_crypto_sign_keypair();
define( 'AEGIVORN_DATASET_PUBLIC_KEY', base64_encode( sodium_crypto_sign_publickey( $pair ) ) );
$data = Dataset::get();
++$data['version'];
$body = wp_json_encode( $data );
$signature = sodium_crypto_sign_detached( $body, sodium_crypto_sign_secretkey( $pair ) );
$envelope = wp_json_encode( array( 'payload' => base64_encode( $body ), 'signature' => base64_encode( $signature ) ) );
$tampered = wp_json_encode( array( 'payload' => base64_encode( $body ), 'signature' => base64_encode( str_repeat( 'x', 64 ) ) ) );
aegivorn_test_assert( ! Dataset::import( $tampered ), 'Offline dataset rejects invalid signatures' );
aegivorn_test_assert( Dataset::preview( $tampered ) === null && Dataset::preview( $envelope )['eligible_for_import'] === true && Dataset::get()['version'] < $data['version'], 'Signed preview verifies the envelope without activating it' );
aegivorn_test_assert( Dataset::import( $envelope ) && ! Dataset::import( $envelope ), 'Offline dataset rejects replay and downgrade' );
$packData = array_intersect_key( $data, array_flip( array( 'version', 'date', 'source', 'license', 'advisories', 'domains', 'hashes' ) ) );
++$packData['version'];
$bytes = wp_json_encode( $packData );
$pack = array(
	'manifest' => array(
		'format' => 'aegivorn-intelligence-pack',
		'schema' => 1,
		'aegivorn_min' => '1.0.0-beta.2',
		'aegivorn_max_exclusive' => '2.0.0',
		'dataset_version' => $packData['version'],
		'created' => $packData['date'],
		'source' => $packData['source'],
		'license' => $packData['license'],
		'dataset_sha256' => hash( 'sha256', $bytes ),
	),
	'dataset_payload' => base64_encode( $bytes ),
);
$signPack = static function ( array $input ) use ( $pair ): string {
	$body = wp_json_encode( $input );
	return wp_json_encode( array( 'payload' => base64_encode( $body ), 'signature' => base64_encode( sodium_crypto_sign_detached( $body, sodium_crypto_sign_secretkey( $pair ) ) ) ) );
};
$badPack = $pack;
$badPack['manifest']['dataset_sha256'] = str_repeat( '0', 64 );
aegivorn_test_assert( Dataset::preview( $signPack( $badPack ) ) === null, 'Signed AGIP rejects an incorrect content digest' );
$badPack = $pack;
$badPack['manifest']['aegivorn_min'] = '2.0.0';
aegivorn_test_assert( ! Dataset::import( $signPack( $badPack ) ), 'Signed AGIP rejects an incompatible version range' );
$signedPack = $signPack( $pack );
aegivorn_test_assert( Dataset::preview( $signedPack )['pack_manifest'] === $pack['manifest'] && Dataset::import( $signedPack ) && ! Dataset::import( $signedPack ), 'Signed AGIP preview, activation and replay protection work offline' );
delete_option( 'aegivorn_dataset' );

$previous = get_current_user_id();
wp_set_current_user( 0 );
aegivorn_test_assert( rest_do_request( '/aegivorn/v1/status' )->get_status() === 401, 'REST status denies anonymous clients' );
$admin = get_users( array( 'role' => 'administrator', 'number' => 1 ) )[0];
wp_set_current_user( $admin->ID );
aegivorn_test_assert( rest_do_request( '/aegivorn/v1/status' )->get_status() === 200, 'REST status accessible to administrators' );
$policy = new Policy( array( 'mode' => 'balanced' ) + Settings::DEFAULTS );
$registration = new Registration( $policy, $rates, $log );
aegivorn_test_assert( ! $registration->check( new WP_Error(), 'کاربر', 'legit@example.test' )->has_errors(), 'Registration policy accepts legitimate Persian identity sample' );
aegivorn_test_assert( $registration->check( new WP_Error(), 'vsevbzs.blogspot.ca', 'example@example.test' )->has_errors(), 'Registration policy rejects the supplied regression sample in balanced mode' );

$challenge = new RegistrationChallenge( $store );
$render = new ReflectionMethod( $challenge, 'render' );
ob_start();
$render->invoke( $challenge, 'core' );
$html = ob_get_clean();
preg_match( '/name="aegivorn_form" value="([^"]+)"/', $html, $matches );
$submitted = array( 'aegivorn_form' => $matches[1] );
aegivorn_test_assert( $challenge->signal( 'commerce', $submitted ) === 'registration_form_stale', 'Rendered registration token is bound to the form' );
aegivorn_test_assert( $challenge->signal( 'core', $submitted ) === '' && $challenge->signal( 'core', $submitted ) === 'registration_form_replayed', 'Registration token is consumed atomically' );

update_option( 'aegivorn_lockdown', time() + HOUR_IN_SECONDS, false );
aegivorn_test_assert( $registration->check( new WP_Error(), 'example', 'legit@example.test' )->get_error_code() === 'aegivorn_registration_paused', 'Registration pause has an active enforcement window' );
delete_option( 'aegivorn_lockdown' );
$log->write( 'privilege', 'role_set', 'high', 'log', $user->ID );
$log->write( 'authentication', 'privileged_login', 'info', 'log', $user->ID );
$log->write( 'firewall', 'waf_path_traversal', 'high', 'reject', $user->ID );
$incidents = new Incidents( $store );
$incidents->correlate( time() );
$incident = null;
foreach ( $incidents->recent() as $candidate ) {
	foreach ( $incidents->evidence( (int) $candidate['id'] ) as $event ) {
		if ( (int) $event['actor'] === $user->ID ) {
			$incident = $candidate;
			break 2;
		}
	}
}
aegivorn_test_assert( $incident && $incidents->update( (int) $incident['id'], 'investigating' ), 'Correlated incident includes evidence and accepts a lifecycle update' );

$uploads = wp_upload_dir();
$relative = ltrim( substr( $uploads['basedir'], strlen( untrailingslashit( ABSPATH ) ) ), '/' ) . '/aegivorn-' . $scope . '.php';
$fixture = trailingslashit( ABSPATH ) . $relative;
wp_mkdir_p( dirname( $fixture ) );
$content = "<?php\n// Harmless test fixture.\n";
file_put_contents( $fixture, $content );
$quarantine = new Quarantine( $store, $log );
try {
	$finding = array( 'target' => $relative, 'digest' => hash( 'sha256', $content ), 'classification' => 'Suspicious' );
	aegivorn_test_assert( ! $quarantine->put( array( 'digest' => str_repeat( '0', 64 ) ) + $finding ), 'Quarantine rejects an unexpected original hash' );
	aegivorn_test_assert( $quarantine->put( $finding ) && ! file_exists( $fixture ), 'Quarantine stores ciphertext and removes original fixture' );
	$item = $quarantine->recent()[0];
	file_put_contents( $fixture, 'replacement' );
	aegivorn_test_assert( ! $quarantine->restore( (int) $item['id'] ) && file_get_contents( $fixture ) === 'replacement', 'Restore preserves a replacement file' );
	unlink( $fixture );
	aegivorn_test_assert( $quarantine->restore( (int) $item['id'] ) && file_get_contents( $fixture ) === $content, 'Restore authenticates bytes and recreates original fixture' );
} finally {
	if ( is_file( $fixture ) ) {
		unlink( $fixture );
	}
}

if ( class_exists( 'WooCommerce' ) ) {
	// WP-CLI eval-file is not an interactive request, so boot() intentionally skips front-end modules.
	( new Registration( new Policy( Settings::get() ), $rates, $log ) )->register();
	aegivorn_test_assert( has_filter( 'woocommerce_process_registration_errors' ) !== false, 'WooCommerce pre-creation My Account hook registered' );
	aegivorn_test_assert( ! apply_filters( 'woocommerce_process_registration_errors', new WP_Error(), 'ordinaryuser', '', 'ordinary@example.test' )->has_errors(), 'WooCommerce registration uses the email argument, including when password generation is enabled' );
	if ( ! \Automattic\WooCommerce\Utilities\OrderUtil::custom_orders_table_usage_is_enabled() ) {
		throw new RuntimeException( 'Run the WooCommerce integration with HPOS enabled.' );
	}
	$order = wc_create_order( array( 'customer_id' => $user->ID, 'status' => 'pending' ) );
	aegivorn_test_assert( $order instanceof WC_Order && wc_get_order( $order->get_id() )->get_customer_id() === $user->ID, 'WooCommerce HPOS order CRUD retains the customer relationship' );
	aegivorn_test_assert( rest_do_request( '/wc/store/v1/products' )->get_status() === 200, 'WooCommerce Store API product route available' );
	$order->delete( true );
}

require_once ABSPATH . 'wp-admin/includes/user.php';
wp_delete_user( $user->ID );
wp_set_current_user( $previous );
WP_CLI::success( 'Aegivorn integration checks completed.' );
