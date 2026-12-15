<?php
/** Standalone, read-only rescue scan. This script belongs in the source kit. */

if ( PHP_SAPI !== 'cli' ) {
	exit;
}

$options = getopt( '', array( 'root:', 'format:', 'limit:', 'baseline:', 'hashes:' ) );
$root = isset( $options['root'] ) && is_string( $options['root'] ) ? realpath( $options['root'] ) : false;
$format = $options['format'] ?? 'text';
$limit = filter_var( $options['limit'] ?? 20000, FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => 1, 'max_range' => 100000 ) ) );
if ( $root === false || ! is_dir( $root ) || $root === DIRECTORY_SEPARATOR || ! in_array( $format, array( 'text', 'jsonl' ), true ) || $limit === false ) {
	fwrite( STDERR, "Usage: php tools/rescue.php --root=/path/to/site [--format=text|jsonl] [--limit=20000] [--baseline=/path/to/report.jsonl] [--hashes=/path/to/hashes.json]\n" );
	exit( 2 );
}

define( 'ABSPATH', $root . DIRECTORY_SEPARATOR );
require dirname( __DIR__ ) . '/src/autoload.php';

use Aegivorn\Security\Scan\FileInspector;

$normalize = static fn ( string $path ): string => str_replace( DIRECTORY_SEPARATOR, '/', $path );
$root = $normalize( $root );
$manifest = array();
$hashes = array();
try {
	if ( isset( $options['hashes'] ) ) {
		$file = is_string( $options['hashes'] ) ? realpath( $options['hashes'] ) : false;
		if ( ! $file || ! is_file( $file ) || filesize( $file ) > 1048576 ) {
			throw new RuntimeException( 'Cannot read the bounded indicator file.' );
		}
		$source = json_decode( file_get_contents( $file ), true, 6, JSON_THROW_ON_ERROR );
		if ( ! is_array( $source ) ) {
			throw new RuntimeException( 'Invalid indicator format.' );
		}
		foreach ( $source as $digest => $label ) {
			if ( ! is_string( $digest ) || ! preg_match( '/\A[a-f0-9]{64}\z/D', $digest ) || ! is_string( $label ) || ! preg_match( '/\A[A-Za-z0-9._-]{1,80}\z/D', $label ) ) {
				throw new RuntimeException( 'Invalid SHA-256 indicator.' );
			}
			$hashes[ $digest ] = $label;
		}
	}
	if ( isset( $options['baseline'] ) ) {
		$file = is_string( $options['baseline'] ) ? realpath( $options['baseline'] ) : false;
		if ( ! $file || ! is_file( $file ) || filesize( $file ) > 16777216 ) {
			throw new RuntimeException( 'Cannot read the bounded baseline file.' );
		}
		$input = new SplFileObject( $file, 'rb' );
		while ( ! $input->eof() ) {
			$line = $input->fgets();
			if ( trim( $line ) === '' ) {
				continue;
			}
			$row = json_decode( $line, true, 8, JSON_THROW_ON_ERROR );
			if ( ( $row['record'] ?? null ) === 'file' && ( $row['digest'] ?? '' ) !== '' ) {
				if ( ! is_string( $row['path'] ?? null ) || strlen( $row['path'] ) > 1024 || ! is_string( $row['digest'] ) || ! preg_match( '/\A[a-f0-9]{64}\z/D', $row['digest'] ) || count( $manifest ) >= 100000 ) {
					throw new RuntimeException( 'Invalid baseline entry.' );
				}
				$manifest[ $row['path'] ] = $row['digest'];
			}
		}
	}
} catch ( Throwable $error ) {
	fwrite( STDERR, $error->getMessage() . PHP_EOL );
	exit( 2 );
}

$write = static function ( array $row ) use ( $format ): void {
	if ( $format === 'jsonl' ) {
		echo json_encode( $row, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR ) . PHP_EOL;
		return;
	}
	if ( $row['record'] === 'summary' ) {
		printf( "Processed: %d | Review: %d | Unavailable: %d | Complete: %s\n", $row['processed'], $row['findings'], $row['unavailable'], $row['complete'] ? 'yes' : 'no' );
	} elseif ( ! in_array( $row['status'], array( 'No Match', 'Hash Only' ), true ) ) {
		printf( "%-19s %s\n", $row['status'], preg_replace( '/[\x00-\x1f\x7f]/', '?', $row['path'] ) );
	}
};

$scan = new FileInspector();
$processed = 0;
$findings = 0;
$unavailable = 0;
$complete = true;
$stack = array( array( $root, '', 0 ) );
while ( $stack && $processed < $limit ) {
	[$directory, $prefix, $depth] = array_pop( $stack );
	if ( $depth > 32 || ( $prefix !== '' && FileInspector::path( $root, $prefix ) !== $directory ) || ! is_readable( $directory ) ) {
		++$unavailable;
		$write( array( 'record' => 'file', 'path' => $prefix ?: '.', 'status' => 'Not Scanned', 'digest' => '' ) );
		continue;
	}
	try {
		$entries = new DirectoryIterator( $directory );
	} catch ( UnexpectedValueException ) {
		++$unavailable;
		$write( array( 'record' => 'file', 'path' => $prefix ?: '.', 'status' => 'Unreadable', 'digest' => '' ) );
		continue;
	}
	foreach ( $entries as $entry ) {
		if ( $entry->isDot() || $entry->getFilename() === '.git' ) {
			continue;
		}
		if ( $processed >= $limit ) {
			$complete = false;
			break;
		}
		++$processed;
		$relative = ltrim( $prefix . '/' . $entry->getFilename(), '/' );
		if ( $entry->isDir() && ! $entry->isLink() ) {
			$stack[] = array( $directory . '/' . $entry->getFilename(), $relative, $depth + 1 );
			continue;
		}
		[$status, $digest, $details] = $scan->review( $root, $relative, $hashes );
		if ( isset( $manifest[ $relative ] ) && $digest !== '' && ! hash_equals( $manifest[ $relative ], $digest ) ) {
			$details['integrity'] = 'changed';
			if ( in_array( $status, array( 'No Match', 'Hash Only' ), true ) ) {
				$status = 'Modified File';
			}
		}
		unset( $manifest[ $relative ] );
		$unavailable += $digest === '' ? 1 : 0;
		$findings += in_array( $status, array( 'Suspicious', 'Matched Hash', 'Modified File', 'Review Content' ), true ) ? 1 : 0;
		$write( array( 'record' => 'file', 'path' => $relative, 'status' => $status, 'digest' => $digest, 'details' => $details ) );
	}
}
$complete = $complete && ! $stack && $unavailable === 0;
if ( $complete ) {
	foreach ( $manifest as $relative => $digest ) {
		$absolute = FileInspector::path( $root, $relative );
		if ( $absolute && ! file_exists( $absolute ) ) {
			++$findings;
			$write( array( 'record' => 'file', 'path' => $relative, 'status' => 'Missing File', 'digest' => '' ) );
		}
	}
}
$write( array( 'record' => 'summary', 'processed' => $processed, 'findings' => $findings, 'unavailable' => $unavailable, 'complete' => $complete ) );
