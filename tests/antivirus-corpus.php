<?php
/** Synthetic indicator quality and throughput. No file in this corpus is executed. */

if ( PHP_SAPI !== 'cli' ) {
	exit;
}
define( 'ABSPATH', __DIR__ . '/' );
require dirname( __DIR__ ) . '/src/autoload.php';

use Aegivorn\Security\Scan\FileInspector;

$root = sys_get_temp_dir() . '/aegivorn-corpus-' . bin2hex( random_bytes( 8 ) );
mkdir( $root, 0700 );
$pngChunk = static fn ( string $name, string $bytes ): string => pack( 'N', strlen( $bytes ) ) . $name . $bytes . hash( 'crc32b', $name . $bytes, true );
$png = "\x89PNG\r\n\x1a\n" . $pngChunk( 'IHDR', pack( 'NNCCCCC', 1, 1, 8, 2, 0, 0, 0 ) ) .
	$pngChunk( 'IDAT', gzcompress( "\0\0\0\0" ) ) . $pngChunk( 'IEND', '' );
$source = '<?php /* inert scanner marker */';
$fixtures = array(
	'plain.php' => array( '<?php /* ordinary application code */', false ),
	'asset.php' => array( "<?php base64_decode('" . base64_encode( 'a benign asset string' ) . "');", false ),
	'pixel.png' => array( $png, false ),
	'icon.svg' => array( '<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>', false ),
	'notes.txt' => array( 'Local release documentation.', false ),
	'encoded.php' => array( "<?php base64_decode('" . base64_encode( base64_encode( $source ) ) . "');", true ),
	'wrong-extension.jpeg' => array( $png, true ),
	'marker.png' => array( $png . $source, true ),
	'signed-hit.txt' => array( 'Harmless exact hash fixture.', true ),
	'markup.svg' => array( '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject/></svg>', true ),
);
$signatures = array( hash( 'sha256', $fixtures['signed-hit.txt'][0] ) => 'benchmark-fixture' );
$results = array_fill_keys( array( 'true_positive', 'false_positive', 'true_negative', 'false_negative' ), 0 );
$scanner = new FileInspector();
try {
	foreach ( $fixtures as $name => [$bytes] ) {
		file_put_contents( $root . '/' . $name, $bytes );
	}
	foreach ( $fixtures as $name => [$bytes, $expected] ) {
		[$classification] = $scanner->review( $root, $name, $signatures );
		$observed = in_array( $classification, array( 'Suspicious', 'Matched Hash', 'Review Content' ), true );
		$results[ ( $expected === $observed ? 'true_' : 'false_' ) . ( $observed ? 'positive' : 'negative' ) ]++;
	}
	$start = hrtime( true );
	for ( $round = 0; $round < 200; ++$round ) {
		foreach ( array_keys( $fixtures ) as $name ) {
			$scanner->review( $root, $name, $signatures );
		}
	}
	$duration = ( hrtime( true ) - $start ) / 1000000000;
	echo json_encode(
		$results + array(
			'precision'                  => $results['true_positive'] / max( 1, $results['true_positive'] + $results['false_positive'] ),
			'recall'                     => $results['true_positive'] / max( 1, $results['true_positive'] + $results['false_negative'] ),
			'isolated_fixture_reads'     => count( $fixtures ) * 200,
			'file_reads_per_second'      => round( count( $fixtures ) * 200 / $duration, 1 ),
			'php_peak_allocated_bytes'   => memory_get_peak_usage( true ),
		),
		JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT
	), PHP_EOL;

	if ( $results['false_positive'] || $results['false_negative'] ) {
		throw new RuntimeException( 'Unexpected classification in the synthetic indicator corpus.' );
	}
} finally {
	foreach ( array_keys( $fixtures ) as $name ) {
		if ( is_file( $root . '/' . $name ) ) {
			unlink( $root . '/' . $name );
		}
	}
	rmdir( $root );
}
