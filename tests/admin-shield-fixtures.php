<?php
/** Test-only public endpoint handlers for the local Admin Shield browser suite. */

if ( ! defined( 'AEGIVORN_TEST_ENVIRONMENT' ) || ! AEGIVORN_TEST_ENVIRONMENT ) {
	return;
}

$respond = static fn () => wp_send_json_success( array( 'fixture' => true ) );
add_action( 'wp_ajax_nopriv_aegivorn_shield_fixture', $respond );
add_action( 'admin_post_aegivorn_shield_fixture', $respond );
add_action( 'woocommerce_api_aegivorn_shield_fixture', $respond );
