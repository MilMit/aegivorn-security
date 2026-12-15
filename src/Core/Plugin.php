<?php

namespace Aegivorn\Security\Core;

use Aegivorn\Security\Admin\Center;
use Aegivorn\Security\Admin\Workspace;
use Aegivorn\Security\AdminShield\Access;
use Aegivorn\Security\AdminShield\LoginRoute;
use Aegivorn\Security\Database\Schema;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Firewall\Traffic;
use Aegivorn\Security\Firewall\XmlRpc;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Modules\AccountQuarantine;
use Aegivorn\Security\Modules\Authentication;
use Aegivorn\Security\Modules\CheckoutProtection;
use Aegivorn\Security\Modules\DownloadProtection;
use Aegivorn\Security\Modules\Firewall;
use Aegivorn\Security\Modules\IdentityVerification;
use Aegivorn\Security\Modules\Monitoring;
use Aegivorn\Security\Modules\Passkeys;
use Aegivorn\Security\Modules\Quarantine;
use Aegivorn\Security\Modules\Registration;
use Aegivorn\Security\Modules\RegistrationChallenge;
use Aegivorn\Security\Modules\RegistrationProof;
use Aegivorn\Security\Modules\UploadGuard;
use Aegivorn\Security\Network\ChecksumRefresh;
use Aegivorn\Security\Network\GitHubFeed;
use Aegivorn\Security\Scan\BatchScanner;
use Aegivorn\Security\Scan\FileInspector;
use Aegivorn\Security\Scan\Jobs;

final class Plugin {
	public static function boot(): void {
		global $wpdb;
		if ( ! Schema::ensure() ) {
			add_action(
				'admin_notices',
				static function (): void {
					echo '<div class="notice notice-error"><p>' . esc_html__( 'Aegivorn is offline because security storage is unavailable.', 'aegivorn-security' ) . '</p></div>';
				}
			);
			if ( ! is_multisite() ) {
				add_filter(
					'authenticate',
					static function ( mixed $user ): mixed {
						return $user instanceof \WP_User ? new \WP_Error( 'aegivorn_storage', __( 'Security verification is unavailable.', 'aegivorn-security' ) ) : $user;
					},
					999
				);
				add_filter( 'wp_is_application_passwords_available_for_user', '__return_false', 999 );
			}
			return;
		}

		if ( is_multisite() && array_key_exists( plugin_basename( AEGIVORN_FILE ), (array) get_site_option( 'active_sitewide_plugins', array() ) ) ) {
			add_action(
				'wp_initialize_site',
				static function ( \WP_Site $site ): void {
					switch_to_blog( (int) $site->blog_id );
					try {
						Schema::ensure();
					} finally {
						restore_current_blog();
					}
				},
				20
			);
		}

		$storage = new Store( $wpdb );
		$policy  = new Policy( Settings::get() );
		$log     = new EventLog( $storage );
		$log->observeUpdates();
		$rates     = new RateLimiter( $storage );
		$jobs      = new Jobs( $storage, new BatchScanner( $storage, new FileInspector() ), $log );
		$checksums = new ChecksumRefresh( $storage );
		$feed      = new GitHubFeed( $storage );
		( new Traffic( $storage ) )->register();
		( new XmlRpc( $rates, $log ) )->register();
		( new Access( $log, $rates ) )->register();
		$login = LoginRoute::config();
		( new LoginRoute( $login['slug'], $login['hide'] ) )->register();

		$proof = $policy->enabled( 'registration_proof' ) ? new RegistrationProof( $policy, $storage, $rates ) : null;

		$identity = new IdentityVerification( $storage, $rates, $log );
		$modules  = array(
			array( 'firewall', new Firewall( $policy, $log, $rates ), $policy->enabled( 'firewall' ) ),
			array( 'registration', new Registration( $policy, $rates, $log, new RegistrationChallenge( $storage ), $proof ), $policy->enabled( 'registration' ) ),
			array( 'authentication', new Authentication( $rates, $log ), $policy->enabled( 'authentication' ) ),
			array( 'account_quarantine', new AccountQuarantine( $log ), true ),
			array( 'uploads', new UploadGuard( $log ), $policy->enabled( 'uploads' ) ),
			array( 'download_guard', new DownloadProtection( $policy, $rates, $log ), $policy->enabled( 'download_guard' ) ),
			array( 'checkout', new CheckoutProtection( $policy, $rates, $log ), $policy->enabled( 'commerce' ) && $policy->enabled( 'checkout_guard' ) ),
			array( 'monitoring', new Monitoring( $policy, $rates, $log ), true ),
			array( 'identity', $identity, true ),
			array( 'passkeys', new Passkeys( $storage, $rates, $log, $identity ), $policy->enabled( 'passkeys' ) ),
			array( 'privacy', new Privacy( $storage ), true ),
		);
		foreach ( $modules as [$name, $module, $enabled] ) {
			if ( ! $enabled ) {
				continue;
			}
			try {
				$module->register();
			} catch ( \Throwable ) {
				$log->write( 'core', $name . '_initialization_failed', 'high' );
			}
		}

		$quarantine = new Quarantine( $storage, $log );
		if ( is_admin() ) {
			( new Center( $storage, $jobs, $quarantine, $log ) )->register();
		}
		add_action(
			'admin_bar_menu',
			static function ( \WP_Admin_Bar $bar ): void {
				if ( current_user_can( 'manage_options' ) && ( ! is_multisite() || is_super_admin() ) ) {
					$bar->add_node(
						array(
							'id'    => 'aegivorn-security',
							'title' => __( 'Aegivorn Security', 'aegivorn-security' ),
							'href'  => Workspace::url(),
						)
					);
				}
			},
			90
		);
		add_action( 'aegivorn_scan_tick', array( $jobs, 'tick' ) );
		add_action( ChecksumRefresh::HOOK, array( $checksums, 'run' ) );
		add_action( GitHubFeed::HOOK, array( $feed, 'run' ) );
		add_action( 'aegivorn_maintenance', array( $feed, 'schedule' ) );
		add_action( 'aegivorn_maintenance', array( $checksums, 'run' ) );
		add_action( 'aegivorn_maintenance', array( new Maintenance( $storage, $policy ), 'run' ) );
		add_action(
			'rest_api_init',
			static function () use ( $jobs ): void {
				register_rest_route(
					'aegivorn/v1',
					'/status',
					array(
						'methods'             => 'GET',
						'permission_callback' => static fn (): bool => current_user_can( 'manage_options' ) && ( ! is_multisite() || is_super_admin() ) && Access::denial() === '',
						'callback'            => static fn () => rest_ensure_response(
							array(
								'version'   => AEGIVORN_VERSION,
								'mode'      => Settings::get()['mode'],
								'safe_mode' => Settings::safeMode(),
								'scans'     => $jobs->recent(),
							)
						),
					)
				);
			}
		);
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			Cli::register( $jobs, $quarantine, $storage, $log );
		}
	}
}
