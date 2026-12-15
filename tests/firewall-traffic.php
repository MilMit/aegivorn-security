<?php
/** Local database integration coverage for the parity controls. */

use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Firewall\NetworkRules;
use Aegivorn\Security\Firewall\Traffic;
use Aegivorn\Security\Firewall\XmlRpc;
use Aegivorn\Security\Scan\BatchScanner;
use Aegivorn\Security\Scan\FileInspector;
use Aegivorn\Security\Scan\FindingReview;
use Aegivorn\Security\Scan\ResourceBudget;

if ( ! defined( 'AEGIVORN_TEST_ENVIRONMENT' ) || ! AEGIVORN_TEST_ENVIRONMENT ) {
	throw new RuntimeException( 'Use a disposable test installation.' );
}
if ( ! class_exists( Store::class ) && is_file( __DIR__ . '/../src/autoload.php' ) ) {
	require_once __DIR__ . '/../src/autoload.php';
}

function aegivorn_parity_check( bool $assertion, string $test ): void {
	if ( ! $assertion ) {
		throw new RuntimeException( $test );
	}
	echo "PASS $test\n";
}

global $wpdb;
$store    = new Store( $wpdb );
$traffic  = new Traffic( $store );
$previous = get_option( NetworkRules::OPTION, null );
$rpc      = get_option( XmlRpc::OPTION, null );
http_response_code( 201 );

try {
	delete_option( NetworkRules::OPTION );
	$id = NetworkRules::add( '2001:db8:14::/48', 'GET', '/fixture/', 15, '203.0.113.5' );
	aegivorn_parity_check( $id !== '' && NetworkRules::match( '2001:db8:14::a', 'GET', '/fixture/' ) === $id, 'IPv6 CIDR rule matches the requested method and exact path' );
	aegivorn_parity_check( NetworkRules::match( '2001:db8:14::a', 'POST', '/fixture/' ) === '' && NetworkRules::match( '2001:db8:14::a', 'GET', '/fixture/more' ) === '', 'Network rules preserve different methods and paths' );
	aegivorn_parity_check( NetworkRules::add( '203.0.113.0/24', 'GET', '/fixture/', 15, '203.0.113.5' ) === '', 'A rule cannot include the administrator peer saving it' );
	aegivorn_parity_check( NetworkRules::add( '192.0.2.0/24', 'GET', '/a/../fixture', 15, '203.0.113.5' ) === '', 'A rule rejects ambiguous stored paths' );
	$second = NetworkRules::add( '192.0.2.0/24', 'HEAD', '/fixture/', 15, '203.0.113.5' );
	aegivorn_parity_check( $second !== '' && NetworkRules::match( '192.0.2.100', 'HEAD', '/fixture/' ) === $second && NetworkRules::remove( $second ), 'IPv4 CIDR rule can be removed' );
	$rules = NetworkRules::active();
	$rules[ $id ]['expires'] = time() - 1;
	update_option( NetworkRules::OPTION, $rules, false );
	aegivorn_parity_check( NetworkRules::match( '2001:db8:14::a', 'GET', '/fixture/' ) === '', 'Expired network rules stop matching' );

	aegivorn_parity_check( ! XmlRpc::save( 'restricted', array( 'pingback.ping' ) ) && ! XmlRpc::save( 'restricted', array() ), 'XML-RPC restricted policy requires an approved method' );
	aegivorn_parity_check( XmlRpc::save( 'restricted', array( 'wp.getUsersBlogs' ) ) && XmlRpc::config()['methods'] === array( 'wp.getUsersBlogs' ), 'XML-RPC method policy round trips' );

	$traffic->clear();
	$_SERVER['REMOTE_ADDR']         = '2001:db8:14::a';
	$_SERVER['REQUEST_METHOD']      = 'GET';
	$_SERVER['REQUEST_URI']         = '/private-path-marker/?secret=query-fixture';
	$_SERVER['HTTP_AUTHORIZATION']  = 'Bearer traffic-fixture';
	$_SERVER['HTTP_COOKIE']         = 'session=traffic-fixture';
	$_SERVER['HTTP_X_FORWARDED_FOR'] = '192.0.2.55';
	$traffic->capture();
	$samples = $traffic->recent( '', 2 );
	$json    = wp_json_encode( $samples );
	aegivorn_parity_check( count( $samples ) === 1 && (int) $samples[0]['ip_family'] === 6 && (int) $samples[0]['status'] === 201, 'Traffic records status and the immediate peer family' );
	aegivorn_parity_check( ! str_contains( $json, 'fixture' ) && ! str_contains( $json, 'private-path' ) && ! str_contains( $json, '2001:db8' ) && ! str_contains( $json, '192.0.2.55' ), 'Traffic samples omit URLs, parameters, credentials and raw addresses' );
	aegivorn_parity_check( ! $traffic->recent( '', 4 ) && $traffic->clear() && ! $traffic->recent( '', 0 ), 'Status filter and traffic purge operate on actual rows' );

	$review  = new FindingReview( $store );
	$finding = array(
		'job_id'         => 400,
		'fingerprint'    => hash( 'sha256', 'independent-test-file' ),
		'digest'         => hash( 'sha256', 'synthetic evidence' ),
		'details'        => wp_json_encode( array( 'detector' => 'qa-detector' ) ),
		'classification' => 'Suspicious',
	);
	aegivorn_parity_check( $review->save( $finding, 'ignored' ) && $review->status( $finding ) === 'ignored', 'File findings support temporary review decisions' );
	aegivorn_parity_check( $review->status( array_replace( $finding, array( 'job_id' => 401 ) ) ) === 'ignored', 'Review follows the same content and detection context across scans' );
	aegivorn_parity_check( $review->status( array_replace( $finding, array( 'digest' => hash( 'sha256', 'modified evidence' ) ) ) ) === 'new' &&
		$review->status( array_replace( $finding, array( 'details' => wp_json_encode( array( 'detector' => 'changed-detector' ) ) ) ) ) === 'new', 'Content or detector changes require fresh review' );
	aegivorn_parity_check( $review->save( $finding, 'reopened' ) && $review->status( $finding ) === 'reopened', 'A reviewed finding can be reopened' );

	$scanner = new BatchScanner( $store, new FileInspector() );
	$cursor  = array( 'detector' => 'different-scan-detector' );
	$reason  = '';
	$record  = static function ( string $target, string $classification, string $digest, array $metadata ) use ( &$reason ): void {
		$reason = $metadata['reason'];
	};
	$result = $scanner->batch( array( 'id' => 1, 'kind' => 'files' ), $cursor, $record, ResourceBudget::runtime( 'adaptive' ) );
	aegivorn_parity_check( $result === array( true, 0, 1, true ) && $reason === 'detector_changed_between_batches', 'A changed detector stops a resumed file scan with a limited result' );
} finally {
	$previous === null ? delete_option( NetworkRules::OPTION ) : update_option( NetworkRules::OPTION, $previous, false );
	$rpc === null ? delete_option( XmlRpc::OPTION ) : update_option( XmlRpc::OPTION, $rpc, false );
	$traffic->clear();
}
