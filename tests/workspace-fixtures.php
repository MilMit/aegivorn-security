<?php
/** Seed update and event fixtures on a disposable local WordPress installation. */

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Database\Store;

if ( ! defined( 'AEGIVORN_TEST_ENVIRONMENT' ) || ! AEGIVORN_TEST_ENVIRONMENT || is_multisite() ) {
	throw new RuntimeException( 'A disposable single-site WordPress test installation is required.' );
}

require_once ABSPATH . 'wp-admin/includes/plugin.php';
$now = time();
$plugins = get_plugins();
$response = array();
$sequence = 0;
foreach ( $plugins as $path => $plugin ) {
	$version = preg_replace( '/-.*/', '', $plugin['Version'] );
	if ( ! preg_match( '/\A\d+\.\d+/', $version ) ) {
		continue;
	}
	++$sequence;
	$parts = explode( '.', $version );
	$next = (int) $parts[0] . '.' . ( (int) $parts[1] + 1 ) . '.0';
	$response[ $path ] = (object) array(
		'new_version' => $next,
		'requires_php' => $sequence === 2 ? '99.0' : '8.3',
		'requires' => '6.9',
	);
}
set_site_transient( 'update_plugins', (object) array( 'last_checked' => $now, 'checked' => array_map( static fn ( array $plugin ): string => $plugin['Version'], $plugins ), 'response' => $response ) );

$themes = array();
$checkedThemes = array();
foreach ( wp_get_themes() as $slug => $theme ) {
	$checkedThemes[ $slug ] = (string) $theme->get( 'Version' );
	$version = explode( '.', $checkedThemes[ $slug ] );
	$themes[ $slug ] = array( 'new_version' => (int) $version[0] . '.' . ( (int) ( $version[1] ?? 0 ) + 1 ) . '.0', 'requires_php' => '8.3', 'requires' => '6.9' );
}
set_site_transient( 'update_themes', (object) array( 'last_checked' => $now, 'response' => $themes, 'checked' => $checkedThemes ) );

$core = explode( '.', get_bloginfo( 'version' ) );
$nextCore = $core[0] . '.' . $core[1] . '.' . ( (int) ( $core[2] ?? 0 ) + 1 );
set_site_transient( 'update_core', (object) array( 'last_checked' => $now, 'version_checked' => get_bloginfo( 'version' ), 'updates' => array( (object) array( 'response' => 'upgrade', 'version' => $nextCore, 'current' => $nextCore, 'locale' => 'en_US', 'php_version' => '8.3' ) ) ) );
update_option( 'blogname', 'Aegivorn QA Lab' );

global $wpdb;
$store = new Store( $wpdb );
$event = new EventLog( $store );
$event->write( 'updates', 'plugin_update_hook_completed', 'info' );
$event->write( 'updates', 'theme_update_reported_failure', 'medium' );
$event->write( 'firewall', 'waf_path_traversal', 'high', 'log' );
$event->write( 'firewall', 'waf_active_url_parameter', 'high', 'reject' );
$event->write( 'firewall', 'waf_repeated_parameter', 'medium', 'log' );
$event->write( 'authentication', 'login_failed', 'medium' );

for ( $day = 1; $day < 7; ++$day ) {
	for ( $sample = 0; $sample <= $day; ++$sample ) {
		$wpdb->insert(
			$store->table( 'events' ),
			array( 'created' => $now - $day * DAY_IN_SECONDS, 'module' => 'firewall', 'reason' => 'waf_sensitive_path', 'severity' => 'high', 'outcome' => 'log' )
		);
	}
}
WP_CLI::success( 'Synthetic workspace fixtures saved in the disposable WordPress site.' );
