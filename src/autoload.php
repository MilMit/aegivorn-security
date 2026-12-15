<?php

defined( 'ABSPATH' ) || exit;

spl_autoload_register(
	static function ( string $className ): void {
		$prefix = 'Aegivorn\\Security\\';
		if ( ! str_starts_with( $className, $prefix ) ) {
			return;
		}
		$relative = substr( $className, strlen( $prefix ) );
		if ( ! preg_match( '/\A[A-Za-z0-9_]+(?:\\\\[A-Za-z0-9_]+)*\z/D', $relative ) ) {
			return;
		}
		$file = __DIR__ . '/' . str_replace( '\\', '/', $relative ) . '.php';
		if ( is_file( $file ) ) {
			require $file;
		}
	}
);
