<?php
/** Regression checks for extended Aegivorn security controls on a disposable WooCommerce installation. */

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Modules\CheckoutProtection;
use Aegivorn\Security\Modules\RegistrationProof;
use Aegivorn\Security\Scan\CoreChecksums;

if ( ! defined( 'AEGIVORN_TEST_ENVIRONMENT' ) || ! AEGIVORN_TEST_ENVIRONMENT || is_multisite() ) {
	throw new RuntimeException( 'Run only on a disposable single-site WordPress installation.' );
}
if ( ! class_exists( Store::class ) && is_file( __DIR__ . '/../src/autoload.php' ) ) {
	require_once __DIR__ . '/../src/autoload.php';
}

function aegivorn_test_extension( bool $passed, string $test ): void {
	if ( ! $passed ) {
		throw new RuntimeException( 'Failed: ' . $test );
	}
	WP_CLI::log( 'PASS ' . $test );
}

global $wpdb;
$store = new Store( $wpdb );
$rates = new RateLimiter( $store );
$log = new EventLog( $store );
$previous = Settings::get();
try {
	$settings = Settings::get();
	aegivorn_test_extension( ! Settings::import( '{"mode":"strict","retention":29,"secret":"no"}' ), 'Settings import rejects unrecognized keys' );
	aegivorn_test_extension( ! Settings::import( '{"mode":"invalid","retention":30}' ), 'Settings import rejects invalid modes' );
	aegivorn_test_extension( Settings::import( '{"mode":"balanced","retention":29,"delete_data":true}' ) && Settings::get()['mode'] === 'balanced' && Settings::get()['delete_data'] === $previous['delete_data'], 'Settings import preserves local uninstall consent' );
	aegivorn_test_extension( $previous === get_option( 'aegivorn_previous_settings' ), 'Settings import records previous configuration' );
} finally {
	Settings::save( $previous );
}

$checksums = CoreChecksums::normalize( array( 'wp-includes/version.php' => str_repeat( 'a', 32 ), 'wp-config.php' => str_repeat( 'b', 32 ), 'wp-admin/../index.php' => str_repeat( 'c', 32 ) ) );
aegivorn_test_extension( array_keys( $checksums ) === array( 'wp-includes/version.php' ), 'Checksum scope limits the manifest to core paths' );
$root = wp_normalize_path( realpath( ABSPATH ) );
$fixture = 'wp-includes/version.php';
[$status] = CoreChecksums::inspect( $root, $fixture, md5_file( $root . '/' . $fixture ) );
aegivorn_test_extension( $status === 'Verified Original', 'A matching core checksum is reported as verified' );
[$status] = CoreChecksums::inspect( $root, $fixture, str_repeat( '0', 32 ) );
aegivorn_test_extension( $status === 'Modified File', 'A core checksum mismatch is reported' );

$old = get_option( 'users_can_register' );
$oldIp = $_SERVER['REMOTE_ADDR'] ?? '';
$_SERVER['REMOTE_ADDR'] = '192.0.2.31';
$policy = new Policy( array( 'mode' => 'balanced' ) + Settings::DEFAULTS );
$proof = new RegistrationProof( $policy, $store, $rates );
try {
	update_option( 'users_can_register', 1 );
	$request = new WP_REST_Request( 'GET' );
	$request['form'] = 'core';
	$result = $proof->issue( $request );
	$challenge = $result->get_data();
	aegivorn_test_extension( $result->get_status() === 200 && $challenge['algorithm'] === 'SHA-256', 'ALTCHA challenges are locally issued using SHA-256' );
	for ( $number = 0; $number <= $challenge['maxnumber']; ++$number ) {
		if ( hash_equals( $challenge['challenge'], hash( 'sha256', $challenge['salt'] . $number ) ) ) {
			break;
		}
	}
	$payload = array( 'aegivorn_altcha' => base64_encode( wp_json_encode( array( 'number' => $number ) + $challenge ) ) );
	aegivorn_test_extension( ! $proof->verify( 'commerce', 'qa@example.test', $payload ) && $proof->verify( 'core', 'qa@example.test', $payload ) && ! $proof->verify( 'core', 'qa@example.test', $payload ), 'ALTCHA proof is form-bound and single-use' );

	$email = 'qa-' . bin2hex( random_bytes( 6 ) ) . '@example.test';
	$capture = static function ( mixed $prior, array $mail ) use ( &$code ): bool {
		preg_match( '/<p dir="ltr"[^>]*>([0-9]{6})<\/p>/', $mail['message'], $result );
		$code = $result[1] ?? '';
		return true;
	};
	add_filter( 'pre_wp_mail', $capture, 10, 2 );
	( new ReflectionMethod( $proof, 'sendEmail' ) )->invoke( $proof, 'core', $email );
	remove_filter( 'pre_wp_mail', $capture, 10 );
	$codeInput = array( 'aegivorn_registration_otp' => $code );
	aegivorn_test_extension( ! $proof->verify( 'core', 'different@example.test', $codeInput ) && ! $proof->verify( 'core', strtoupper( $email ), $codeInput ) && $proof->verify( 'core', $email, $codeInput ) && ! $proof->verify( 'core', $email, $codeInput ), 'Registration email fallback binds the one-use code to the address' );
} finally {
	update_option( 'users_can_register', $old );
	$_SERVER['REMOTE_ADDR'] = $oldIp;
}

if ( class_exists( 'WooCommerce' ) ) {
	$user = wp_create_user( 'qa-checkout-' . bin2hex( random_bytes( 6 ) ), wp_generate_password() );
	if ( is_wp_error( $user ) ) {
		throw new RuntimeException( 'Could not create checkout fixture user' );
	}
	wp_set_current_user( $user );
	$guard = new CheckoutProtection( $policy, $rates, $log );
	$guard->register();
	try {
		$request = new WP_REST_Request( 'POST', '/wc/store/v1/checkout' );
		$request->set_param( 'billing_address', array( 'country' => 'US' ) );
		aegivorn_test_extension( $guard->storeApi( null, $request ) === null, 'Store API initial checkout submission is admitted' );
		for ( $attempt = 0; $attempt < 10; ++$attempt ) {
			$guard->storeApi( null, $request );
		}
		$result = rest_do_request( $request );
		aegivorn_test_extension( $result->get_status() === 429 && isset( array_change_key_case( $result->get_headers() )['retry-after'] ), 'Store API dispatch returns a real 429 with Retry-After' );
		$other = new WP_REST_Request( 'PUT', '/wc/store/v1/checkout' );
		aegivorn_test_extension( $guard->storeApi( null, $other ) === null, 'Store API checkout updates do not consume the placement window' );
		$existingOrder = new WP_REST_Request( 'POST', '/wc/store/v1/checkout/123' );
		aegivorn_test_extension( $guard->storeApi( null, $existingOrder ) === null, 'Existing order payment route is out of the limiter scope' );
		for ( $attempt = 0; $attempt < 10; ++$attempt ) {
			do_action( 'woocommerce_after_checkout_validation', array(), new WP_Error() );
		}
		$errors = new WP_Error();
		do_action( 'woocommerce_after_checkout_validation', array(), $errors );
		aegivorn_test_extension( $errors->get_error_code() === 'aegivorn_checkout_rate', 'Classic Checkout attaches a validation error when throttled' );
	} finally {
		wp_set_current_user( 0 );
		require_once ABSPATH . 'wp-admin/includes/user.php';
		wp_delete_user( $user );
	}
}
