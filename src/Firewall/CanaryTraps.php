<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Http\Request;

/**
 * Active Deception Canary Traps: detects scanners probing bait paths
 * (/.env, /wp-config.php.bak, /backup.sql, /phpinfo.php, /adminer.php, etc.)
 * and automatically blocks their IP in NetworkRules.
 */
final class CanaryTraps {
	private const BAIT_PATHS = array(
		'/.env',
		'/.env.local',
		'/.env.production',
		'/.git/config',
		'/wp-config.php.bak',
		'/wp-config.bak',
		'/wp-config.old',
		'/backup.sql',
		'/db.sql',
		'/dump.sql',
		'/database.sql',
		'/phpinfo.php',
		'/info.php',
		'/adminer.php',
		'/shell.php',
	);

	public function __construct( private readonly Policy $policy, private readonly EventLog $log ) {}

	public function register(): void {
		add_action( 'init', array( $this, 'inspect' ), -120 );
	}

	public function inspect(): void {
		if ( Settings::safeMode() || is_admin() || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		if ( empty( $this->policy->settings['canary_traps_enabled'] ?? 1 ) ) {
			return;
		}
		$ip = Request::ip();
		if ( $ip !== '' ) {
			$allowlist = (string) ( Settings::get()['admin_ip_allowlist'] ?? '' );
			if ( $allowlist !== '' && Settings::adminIpAllowed( $ip, $allowlist ) ) {
				return;
			}
		}

		$uri  = Request::input( $_SERVER, 'REQUEST_URI', 300 );
		$path = strtolower( (string) strtok( $uri, '?' ) );
		if ( $path === '' || ! in_array( $path, self::BAIT_PATHS, true ) ) {
			return;
		}

		$enforce = $this->policy->enforceControls();
		$this->log->write( 'firewall', 'canary_trap_triggered', 'high', $enforce ? 'block' : 'log', 0, true );

		if ( $enforce ) {
			if ( $ip !== '' ) {
				NetworkRules::blockIp( $ip, 1440 );
			}
			BlockPage::render( 403, __( 'Access denied (Canary Trap).', 'aegivorn-security' ), 'canary' );
		}
	}
}
