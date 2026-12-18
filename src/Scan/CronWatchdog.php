<?php

namespace Aegivorn\Security\Scan;

use Aegivorn\Security\Core\EventLog;

/**
 * Audits WordPress scheduled cron events for rogue/orphaned or suspicious
 * persistence tasks planted by malware inside wp_options -> cron.
 */
final class CronWatchdog {
	private const TRUSTED_PREFIXES = array(
		'wp_',
		'wc_',
		'woocommerce_',
		'action_scheduler_',
		'as_',
		'aegivorn_',
		'mmc_',
		'milmit_',
		'dokan_',
		'wpml_',
		'icl_',
		'rank_math_',
		'litespeed_',
		'swcfpc_',
		'updraft_',
		'delete_expired_transients',
		'recovery_mode_clean_expired_keys',
		'do_pings',
		'publish_future_post',
		'update_network_counts',
	);

	public function __construct( private readonly EventLog $log ) {}

	public function register(): void {
		add_action( 'aegivorn_maintenance', array( $this, 'run' ) );
	}

	public function run(): void {
		$findings = self::audit();
		update_option( 'aegivorn_rogue_cron_alerts', $findings, false );
		if ( ! empty( $findings ) ) {
			$this->log->write( 'integrity', 'rogue_cron_detected', 'high', 'alert', 0, true );
		}
	}

	public static function audit(): array {
		$cron = function_exists( '_get_cron_array' ) ? _get_cron_array() : get_option( 'cron', array() );
		if ( ! is_array( $cron ) ) {
			return array();
		}

		$suspicious = array();
		foreach ( $cron as $ts => $hooks ) {
			if ( ! is_array( $hooks ) ) {
				continue;
			}
			foreach ( $hooks as $hook => $events ) {
				$hookName = (string) $hook;
				if ( $hookName === '' ) {
					continue;
				}
				$isTrusted = false;
				foreach ( self::TRUSTED_PREFIXES as $prefix ) {
					if ( str_starts_with( $hookName, $prefix ) ) {
						$isTrusted = true;
						break;
					}
				}
				$looksEvil = (bool) preg_match( '/\b(eval|base64|shell|backdoor|exec|payload|miner)\b/i', $hookName );
				$orphaned  = function_exists( 'has_action' ) && ! $isTrusted && ! has_action( $hookName );

				if ( $looksEvil || $orphaned ) {
					$suspicious[] = array(
						'hook'      => $hookName,
						'reason'    => $looksEvil ? 'suspicious_hook_name' : 'unrecognized_orphaned_hook',
						'next_run'  => is_numeric( $ts ) ? gmdate( 'Y-m-d H:i:s', (int) $ts ) : '',
						'severity'  => $looksEvil ? 'critical' : 'medium',
					);
				}
			}
		}
		return array_slice( $suspicious, 0, 50 );
	}
}
