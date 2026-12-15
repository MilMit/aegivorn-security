<?php
/** Write a CycloneDX inventory for the runtime package. */

$root = dirname( __DIR__ );
$manifest = json_decode( file_get_contents( "$root/composer.lock" ), true, 512, JSON_THROW_ON_ERROR );
$info = json_decode( file_get_contents( "$root/package.json" ), true, 512, JSON_THROW_ON_ERROR );
$version = $info['version'];
$artifact = "$root/dist/aegivorn-security-$version.zip";
$packages = array_map(
	static fn ( array $package ): array => array(
		'type' => 'library',
		'name' => $package['name'],
		'version' => $package['version'],
		'purl' => 'pkg:composer/' . $package['name'] . '@' . $package['version'],
	),
	$manifest['packages']
);
$npm = json_decode( file_get_contents( "$root/package-lock.json" ), true, 512, JSON_THROW_ON_ERROR );
foreach ( $npm['packages'] as $path => $package ) {
	if ( $path === '' || ! empty( $package['dev'] ) ) {
		continue;
	}
	$name = substr( $path, strlen( 'node_modules/' ) );
	$packages[] = array( 'type' => 'library', 'name' => $name, 'version' => $package['version'], 'purl' => 'pkg:npm/' . $name . '@' . $package['version'] );
}
$bom = array(
	'bomFormat' => 'CycloneDX',
	'specVersion' => '1.6',
	'version' => 1,
	'metadata' => array(
		'component' => array(
			'type' => 'application',
			'name' => 'Aegivorn Security',
			'version' => $version,
			'licenses' => array( array( 'license' => array( 'id' => 'GPL-2.0-or-later' ) ) ),
			'hashes' => array( array( 'alg' => 'SHA-256', 'content' => hash_file( 'sha256', $artifact ) ) ),
		),
	),
	'components' => $packages,
);
echo json_encode( $bom, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . PHP_EOL;
