<?php
/** Local synthetic timing for the WAF signal parser and file inspector. */

if ( PHP_SAPI !== 'cli' ) {
	exit;
}

define( 'ABSPATH', __DIR__ . '/' );
require dirname( __DIR__ ) . '/src/autoload.php';

use Aegivorn\Security\Modules\Firewall;
use Aegivorn\Security\Scan\FileInspector;

$requests = array(
	array( '/product/example/', array( 'product_id' => '42' ), 'product_id=42' ),
	array( '/account/', array( 'return_url' => '/orders/' ), 'return_url=%2Forders%2F' ),
	array( '/wp-json/wp/v2/posts', array(), '' ),
	array( '/search/', array( 'q' => 'A sample article' ), 'q=A+sample+article' ),
);
$rounds = array();
for ( $round = 0; $round < 25; ++$round ) {
	$start = hrtime( true );
	for ( $batch = 0; $batch < 4000; ++$batch ) {
		foreach ( $requests as $request ) {
			Firewall::signals( ...$request );
		}
	}
	$rounds[] = ( hrtime( true ) - $start ) / ( 16000 * 1000 );
}
sort( $rounds, SORT_NUMERIC );
printf( "WAF parser, 400000 synthetic legitimate requests: median round mean %.3f µs/request, p95 round mean %.3f µs/request\n", $rounds[12], $rounds[23] );

$root = sys_get_temp_dir() . '/aegivorn-detection-' . bin2hex( random_bytes( 8 ) );
mkdir( $root, 0700 );
$files = array(
	'unchanged.txt' => str_repeat( "Harmless test data.\n", 500 ),
	'known.txt' => 'An inert local signature fixture.',
	'code.php' => '<?php /* inert script with static metadata */',
);
$record = array( hash( 'sha256', $files['known.txt'] ) => 'fixture-marker' );
$scanner = new FileInspector();
try {
	foreach ( $files as $name => $content ) {
		file_put_contents( $root . '/' . $name, $content );
	}
	$stats = array();
	$begin = hrtime( true );
	for ( $index = 0; $index < 300; ++$index ) {
		foreach ( $files as $name => $content ) {
			[$classification] = $scanner->review( $root, $name, $record );
			$stats[ $classification ] = ( $stats[ $classification ] ?? 0 ) + 1;
		}
	}
	printf( "File inspector, 900 scans of three inert files: %.2f ms, results %s\n", ( hrtime( true ) - $begin ) / 1000000, json_encode( $stats, JSON_THROW_ON_ERROR ) );
	if ( $stats !== array( 'No Match' => 600, 'Matched Hash' => 300 ) ) {
		throw new RuntimeException( 'Unexpected classification totals.' );
	}
} finally {
	foreach ( array_keys( $files ) as $name ) {
		unlink( $root . '/' . $name );
	}
	rmdir( $root );
}
