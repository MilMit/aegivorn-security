<?php

namespace Aegivorn\Security\Network;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Firewall\NetworkRules;
use Aegivorn\Security\Firewall\Traffic;
use Aegivorn\Security\Scan\CronWatchdog;

/**
 * Sends a clean weekly HTML Security Posture Digest to site administrators.
 */
final class WeeklyDigest {
	public const HOOK = 'aegivorn_weekly_digest';

	public function __construct( private readonly Store $storage, private readonly EventLog $log ) {}

	public function register(): void {
		add_action( self::HOOK, array( $this, 'send' ) );
		add_filter(
			'cron_schedules',
			static function ( array $schedules ): array {
				$schedules['aegivorn_weekly'] = array(
					'interval' => 7 * DAY_IN_SECONDS,
					'display'  => __( 'Once Weekly', 'aegivorn-security' ),
				);
				return $schedules;
			}
		);
		if ( ! wp_next_scheduled( self::HOOK ) ) {
			wp_schedule_event( time() + ( 7 * DAY_IN_SECONDS ), 'aegivorn_weekly', self::HOOK );
		}
	}

	public function send(): bool {
		$settings = Settings::get();
		if ( empty( $settings['weekly_digest_enabled'] ?? 1 ) ) {
			return false;
		}
		$recipients = AlertDelivery::recipients( $settings );
		if ( empty( $recipients ) ) {
			return false;
		}

		$counts     = $this->log->counts( 7 );
		$blockedIps = count( NetworkRules::active() );
		$rogueCrons = count( CronWatchdog::audit() );
		$autoload   = Traffic::autoloadHealth( $this->storage->db );

		$body = sprintf(
			/* translators: 1: total events, 2: blocked events, 3: active blocked IPs, 4: rogue crons, 5: autoload bytes. */
			__( "Weekly Security Summary (Last 7 Days):\n• Total Security Events: %1\$d\n• Blocked / Rejected Requests: %2\$d\n• Active Blocked IPs: %3\$d\n• Suspicious Cron Hooks: %4\$d\n• Autoload Options Size: %5\$s", 'aegivorn-security' ),
			(int) ( $counts['total'] ?? 0 ),
			(int) ( $counts['blocked'] ?? 0 ),
			$blockedIps,
			$rogueCrons,
			size_format( (int) ( $autoload['autoload_bytes'] ?? 0 ) )
		);

		return SecurityMail::send(
			$recipients,
			__( 'Aegivorn Weekly Security Posture Digest', 'aegivorn-security' ),
			$body,
			actionUrl: admin_url( 'admin.php?page=aegivorn-security' )
		);
	}
}
