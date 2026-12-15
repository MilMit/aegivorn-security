<?php

define( 'ABSPATH', __DIR__ . '/' );
require dirname( __DIR__ ) . '/src/autoload.php';
if ( ! function_exists( '__' ) ) {
	function __( string $text ): string {
		return $text;
	}
}
