<?php

namespace Aegivorn\Security\Core;

use Aegivorn\Security\AdminShield\Access;
use Aegivorn\Security\AdminShield\LoginRoute;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Firewall\EarlyBootstrap;
use Aegivorn\Security\Modules\AccountQuarantine;
use Aegivorn\Security\Modules\Dataset;
use Aegivorn\Security\Modules\Quarantine;
use Aegivorn\Security\Modules\TrustedDevices;
use Aegivorn\Security\Network\ChecksumRefresh;
use Aegivorn\Security\Network\GitHubFeed;
use Aegivorn\Security\Scan\CoreRepair;
use Aegivorn\Security\Scan\Jobs;
use Aegivorn\Security\Scan\PluginChecksums;
use WP_CLI;

final class Cli {
	public static function register( Jobs $jobs, Quarantine $quarantine, Store $storage, EventLog $log ): void {
		WP_CLI::add_command(
			'aegivorn status',
			static function () use ( $jobs ): void {
				self::output(
					array(
						'version'   => AEGIVORN_VERSION,
						'mode'      => Settings::get()['mode'],
						'safe_mode' => Settings::safeMode(),
						'jobs'      => $jobs->recent(),
					)
				);
			}
		);
		WP_CLI::add_command(
			'aegivorn doctor',
			static function (): void {
				self::output(
					array(
						'wordpress'        => get_bloginfo( 'version' ),
						'php'              => PHP_VERSION,
						'woocommerce'      => defined( 'WC_VERSION' ) ? WC_VERSION : null,
						'sodium'           => extension_loaded( 'sodium' ),
						'last_maintenance' => (int) get_option( 'aegivorn_last_maintenance' ),
						'dataset_version'  => Dataset::get()['version'],
					)
				);
			}
		);
		WP_CLI::add_command(
			'aegivorn scan start',
			static function ( array $args ) use ( $jobs ): void {
				$id = $jobs->start( $args[0] ?? 'files' );
				if ( ! $id ) {
					WP_CLI::error( 'Scan could not be queued. Check job limits, scan type and baseline requirements.' );
				}
				WP_CLI::success( "Queued scan $id." );
			},
			array( 'synopsis' => '[<kind>]' )
		);
		WP_CLI::add_command(
			'aegivorn scan status',
			static function () use ( $jobs ): void {
				self::output( $jobs->recent() );
			}
		);
		WP_CLI::add_command(
			'aegivorn scan tick',
			static function () use ( $jobs ): void {
				WP_CLI::log( $jobs->tick() ? 'Processed one batch.' : 'No eligible scan batch.' );
			}
		);
		foreach ( array( 'pause', 'resume', 'cancel' ) as $action ) {
			WP_CLI::add_command(
				'aegivorn scan ' . $action,
				static function ( array $args ) use ( $jobs, $action ): void {
					$jobs->transition( (int) $args[0], $action ) ? WP_CLI::success( 'Scan updated.' ) : WP_CLI::error( 'Scan transition rejected.' );
				},
				array( 'synopsis' => '<id>' )
			);
		}
		WP_CLI::add_command(
			'aegivorn firewall disable',
			static function ( array $args, array $flags ) use ( $log ): void {
				WP_CLI::confirm( 'Disable firewall monitoring and enforcement?', $flags );
				$config             = Settings::get();
				$config['firewall'] = false;
				if ( ! Settings::save( $config ) ) {
					WP_CLI::error( 'Could not change firewall settings.' );
				}
				$log->write( 'settings', 'firewall_disabled', 'high', 'change', get_current_user_id() );
				WP_CLI::success( 'Firewall disabled.' );
			},
			array( 'synopsis' => '[--yes]' )
		);
		WP_CLI::add_command( 'aegivorn settings export', static fn () => self::output( Settings::portable() ) );
		WP_CLI::add_command(
			'aegivorn checksums refresh',
			static function ( array $args, array $flags ) use ( $storage, $log ): void {
				WP_CLI::confirm( 'Send the WordPress version and package locale to WordPress.org?', $flags );
				$worker = new ChecksumRefresh( $storage );
				if ( ! $worker->enqueue() || ! $worker->run() ) {
					WP_CLI::error( 'Checksum refresh did not succeed. Inspect the queued time and connection result with wp aegivorn checksums status.' );
				}
				$log->write( 'admin', 'admin_refresh_core', 'info', 'change', get_current_user_id() );
				WP_CLI::success( 'Official core checksum manifest refreshed.' );
			},
			array( 'synopsis' => '[--yes]' )
		);
		WP_CLI::add_command(
			'aegivorn checksums status',
			static fn () => self::output(
				array(
					'network_mode' => ChecksumRefresh::mode(),
					'worker'       => ChecksumRefresh::state(),
				)
			)
		);
		WP_CLI::add_command(
			'aegivorn admin-shield clear-ip-policy',
			static function ( array $args, array $flags ) use ( $storage, $log ): void {
				WP_CLI::confirm( 'Clear the administrative IP policy on this site?', $flags );
				if ( ! $storage->synchronized( 'configuration', static fn () => Settings::save( array_replace( Settings::get(), array( 'admin_ip_allowlist' => '' ) ) ) ) ) {
					WP_CLI::error( 'Could not change the administrative IP policy.' );
				}
				$log->write( 'admin', 'admin_ip_policy_cleared', 'info', 'change', get_current_user_id() );
				WP_CLI::success( 'Administrative IP policy cleared.' );
			},
			array( 'synopsis' => '[--yes]' )
		);
		WP_CLI::add_command(
			'aegivorn admin-shield reset-login',
			static function ( array $args, array $flags ) use ( $storage, $log ): void {
				WP_CLI::confirm( 'Restore the default WordPress login URL on this site?', $flags );
				if ( ! $storage->synchronized( 'configuration', array( LoginRoute::class, 'reset' ) ) ) {
					WP_CLI::error( 'Could not restore the default WordPress login URL.' );
				}
				$log->write( 'admin', 'admin_login_route_reset', 'info', 'change', get_current_user_id() );
				WP_CLI::success( 'Default WordPress login URL restored.' );
			},
			array( 'synopsis' => '[--yes]' )
		);
		WP_CLI::add_command(
			'aegivorn admin-shield unlock',
			static function ( array $args, array $flags ) use ( $storage, $log ): void {
				WP_CLI::confirm( 'End the temporary administrator lockdown on this site?', $flags );
				if ( ! $storage->synchronized( 'configuration', array( Access::class, 'unlock' ) ) ) {
					WP_CLI::error( 'Could not end the temporary administrator lockdown.' );
				}
				$log->write( 'admin', 'admin_lockdown_ended', 'info', 'change', get_current_user_id() );
				WP_CLI::success( 'Temporary administrator lockdown ended.' );
			},
			array( 'synopsis' => '[--yes]' )
		);
		WP_CLI::add_command(
			'aegivorn settings import',
			static function ( array $args, array $flags ) use ( $storage ): void {
				WP_CLI::confirm( 'Apply the validated settings to this site?', $flags );
				$path  = realpath( $args[0] );
				$bytes = $path && is_file( $path ) ? file_get_contents( $path, false, null, 0, 4097 ) : false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Read a bounded local CLI file.
				try {
					$ok = is_string( $bytes ) && $storage->synchronized( 'configuration', static fn () => Settings::import( $bytes ) );
				} catch ( \JsonException ) {
					$ok = false;
				}
				$ok ? WP_CLI::success( 'Settings imported.' ) : WP_CLI::error( 'Settings import rejected.' );
			},
			array( 'synopsis' => '<file> [--yes]' )
		);
		WP_CLI::add_command(
			'aegivorn signatures status',
			static function (): void {
				$data = Dataset::get();
				self::output( array_intersect_key( $data, array_flip( array( 'version', 'source', 'license', 'date', 'digest', 'verification', 'signing_key', 'untrusted_active_release' ) ) ) + array( 'highest_version' => Dataset::highestVersion() ) );
			}
		);
		WP_CLI::add_command( 'aegivorn feed status', static fn () => self::output( GitHubFeed::state() + array( 'repository' => GitHubFeed::repository() ) ) );
		WP_CLI::add_command(
			'aegivorn feed check',
			static function ( array $args, array $flags ) use ( $storage ): void {
				WP_CLI::confirm( 'Check the configured GitHub release feed now?', $flags );
				if ( ! ( new GitHubFeed( $storage ) )->run() ) {
					WP_CLI::error( 'Feed check unavailable, deferred or rejected. Inspect wp aegivorn feed status.' );
				}
				WP_CLI::success( 'Feed checked.' );
			},
			array( 'synopsis' => '[--yes]' )
		);
		WP_CLI::add_command(
			'aegivorn signatures import',
			static function ( array $args ) use ( $storage, $log ): void {
				$path  = realpath( $args[0] );
				$bytes = $path && is_file( $path ) && is_readable( $path ) ? file_get_contents( $path, false, null, 0, 700001 ) : false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Read a bounded or bundled local file.
				if ( ! is_string( $bytes ) || ! $storage->synchronized( 'dataset', static fn () => Dataset::import( $bytes ) ) ) {
					WP_CLI::error( 'Dataset rejected. Check size, format, version and signing key.' );
				}
				$log->write( 'dataset', 'dataset_imported', 'info', 'change', get_current_user_id() );
				WP_CLI::success( 'Dataset imported.' );
			},
			array( 'synopsis' => '<file>' )
		);
		WP_CLI::add_command(
			'aegivorn signatures rollback',
			static function ( array $args, array $flags ) use ( $storage, $log ): void {
				WP_CLI::confirm( 'Restore the prior verified dataset and retain the highest accepted version?', $flags );
				if ( ! $storage->synchronized( 'dataset', array( Dataset::class, 'rollback' ) ) ) {
					WP_CLI::error( 'No eligible previous dataset was found.' );
				}
				$log->write( 'dataset', 'dataset_rollback', 'info', 'change', get_current_user_id() );
				WP_CLI::success( 'Previous dataset restored.' );
			},
			array( 'synopsis' => '[--yes]' )
		);
		WP_CLI::add_command( 'aegivorn quarantine list', static fn () => self::output( $quarantine->recent() ) );
		WP_CLI::add_command(
			'aegivorn quarantine restore',
			static function ( array $args, array $flags ) use ( $quarantine ): void {
				WP_CLI::confirm( 'Restore a flagged executable to its original uploads path?', $flags );
				$quarantine->restore( (int) $args[0] ) ? WP_CLI::success( 'File restored.' ) : WP_CLI::error( 'Restore rejected.' );
			},
			array( 'synopsis' => '<id> [--yes]' )
		);
		WP_CLI::add_command( 'aegivorn firewall early-status', static fn () => self::output( EarlyBootstrap::status() ) );
		WP_CLI::add_command(
			'aegivorn firewall early-install',
			static function ( array $args, array $flags ) use ( $log ): void {
				WP_CLI::confirm( __( 'Install the Aegivorn Early WAF MU-plugin loader?', 'aegivorn-security' ), $flags );
				if ( ! EarlyBootstrap::installMuPlugin() ) {
					WP_CLI::error( 'Could not install Early WAF MU-plugin.' );
				}
				$log->write( 'settings', 'early_waf_installed', 'info', 'change', get_current_user_id() );
				WP_CLI::success( 'Early WAF MU-plugin installed.' );
			},
			array( 'synopsis' => '[--yes]' )
		);
		WP_CLI::add_command(
			'aegivorn firewall early-remove',
			static function ( array $args, array $flags ) use ( $log ): void {
				WP_CLI::confirm( __( 'Remove the Aegivorn Early WAF MU-plugin loader?', 'aegivorn-security' ), $flags );
				if ( ! EarlyBootstrap::uninstallMuPlugin() ) {
					WP_CLI::error( 'Could not remove Early WAF MU-plugin.' );
				}
				$log->write( 'settings', 'early_waf_removed', 'info', 'change', get_current_user_id() );
				WP_CLI::success( 'Early WAF MU-plugin removed.' );
			},
			array( 'synopsis' => '[--yes]' )
		);
		$accounts = new AccountQuarantine( $log );
		WP_CLI::add_command( 'aegivorn account quarantined', static fn () => self::output( $accounts->listQuarantined() ) );
		WP_CLI::add_command(
			'aegivorn account quarantine',
			static function ( array $args, array $flags ) use ( $accounts ): void {
				WP_CLI::confirm( 'Quarantine this user account and revoke all active sessions?', $flags );
				$reason = is_string( $flags['reason'] ?? null ) ? $flags['reason'] : 'cli_quarantine';
				$accounts->quarantine( (int) $args[0], $reason, get_current_user_id() ) ? WP_CLI::success( 'Account quarantined.' ) : WP_CLI::error( 'Could not quarantine account.' );
			},
			array( 'synopsis' => '<user_id> [--reason=<reason>] [--yes]' )
		);
		WP_CLI::add_command(
			'aegivorn account release',
			static function ( array $args, array $flags ) use ( $accounts ): void {
				WP_CLI::confirm( 'Release this user account from quarantine?', $flags );
				$accounts->release( (int) $args[0] ) ? WP_CLI::success( 'Account released.' ) : WP_CLI::error( 'Account was not quarantined.' );
			},
			array( 'synopsis' => '<user_id> [--yes]' )
		);
		WP_CLI::add_command(
			'aegivorn core repair',
			static function ( array $args, array $flags ) use ( $log ): void {
				WP_CLI::confirm( 'Replace the core file from official WordPress sources after verifying checksums?', $flags );
				$result = ( new CoreRepair( $log ) )->repair( (string) ( $args[0] ?? '' ) );
				$result['ok'] ? WP_CLI::success( 'Repaired ' . $result['path'] ) : WP_CLI::error( 'Core repair failed: ' . $result['status'] );
			},
			array( 'synopsis' => '<relative_path> [--yes]' )
		);
		WP_CLI::add_command(
			'aegivorn scan plugin',
			static function ( array $args ): void {
				$slug = (string) ( $args[0] ?? '' );
				if ( $slug === '' || ! function_exists( 'get_plugins' ) ) {
					WP_CLI::error( 'Supply an installed WordPress.org plugin slug.' );
				}
				$version = '';
				foreach ( get_plugins() as $file => $data ) {
					if ( str_starts_with( $file, $slug . '/' ) ) {
						$version = (string) ( $data['Version'] ?? '' );
						break;
					}
				}
				if ( $version === '' ) {
					WP_CLI::error( 'Plugin version not found for ' . $slug );
				}
				self::output( PluginChecksums::verify( $slug, $version ) );
			},
			array( 'synopsis' => '<slug>' )
		);
		WP_CLI::add_command(
			'aegivorn account revoke-devices',
			static function ( array $args, array $flags ) use ( $log ): void {
				WP_CLI::confirm( 'Revoke all trusted 2FA devices for this user?', $flags );
				$uid = (int) ( $args[0] ?? 0 );
				if ( ! TrustedDevices::revokeAll( $uid ) ) {
					WP_CLI::error( 'Could not revoke trusted devices.' );
				}
				$log->write( 'account', 'trusted_devices_revoked', 'info', 'revoke', $uid );
				WP_CLI::success( 'Trusted devices revoked.' );
			},
			array( 'synopsis' => '<user_id> [--yes]' )
		);
	}

	private static function output( array $value ): void {
		WP_CLI::line( wp_json_encode( $value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) );
	}
}
