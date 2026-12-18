<?php

namespace Aegivorn\Security\Core;

use Aegivorn\Security\Admin\Center;
use Aegivorn\Security\Admin\Workspace;
use Aegivorn\Security\AdminShield\Access;
use Aegivorn\Security\AdminShield\LoginRoute;
use Aegivorn\Security\Database\Schema;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Firewall\AiScraperGuard;
use Aegivorn\Security\Firewall\ApiShield;
use Aegivorn\Security\Firewall\BlockPage;
use Aegivorn\Security\Firewall\CanaryTraps;
use Aegivorn\Security\Firewall\NetworkRules;
use Aegivorn\Security\Firewall\RestGuard;
use Aegivorn\Security\Firewall\RestPiiGuard;
use Aegivorn\Security\Firewall\SecurityHeaders;
use Aegivorn\Security\Firewall\ShadowSimulator;
use Aegivorn\Security\Firewall\Traffic;
use Aegivorn\Security\Firewall\XmlRpc;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Modules\AccountQuarantine;
use Aegivorn\Security\Modules\Authentication;
use Aegivorn\Security\Modules\CheckoutProtection;
use Aegivorn\Security\Modules\DownloadProtection;
use Aegivorn\Security\Modules\Firewall;
use Aegivorn\Security\Modules\FormAntiSpam;
use Aegivorn\Security\Modules\IdentityVerification;
use Aegivorn\Security\Modules\MagicLinkLogin;
use Aegivorn\Security\Modules\Monitoring;
use Aegivorn\Security\Modules\Passkeys;
use Aegivorn\Security\Modules\Quarantine;
use Aegivorn\Security\Modules\Registration;
use Aegivorn\Security\Modules\RegistrationChallenge;
use Aegivorn\Security\Modules\RegistrationProof;
use Aegivorn\Security\Modules\UploadGuard;
use Aegivorn\Security\Network\ChecksumRefresh;
use Aegivorn\Security\Network\GitHubFeed;
use Aegivorn\Security\Network\WeeklyDigest;
use Aegivorn\Security\Scan\BatchScanner;
use Aegivorn\Security\Scan\CronWatchdog;
use Aegivorn\Security\Scan\FileInspector;
use Aegivorn\Security\Scan\Jobs;
use Aegivorn\Security\Scan\UpdateSupplyChainGuard;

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
		BlockPage::register();
		( new XmlRpc( $rates, $log ) )->register();
		( new RestGuard( $policy, $rates, $log ) )->register();
		( new ApiShield( $policy, $log ) )->register();
		( new CanaryTraps( $policy, $log ) )->register();
		( new RestPiiGuard( $policy, $log ) )->register();
		( new SecurityHeaders( $policy, $log ) )->register();
		( new AiScraperGuard( $policy, $log ) )->register();
		$reqMethod     = strtoupper( is_string( $_SERVER['REQUEST_METHOD'] ?? null ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET' );
		$reqUri        = is_string( $_SERVER['REQUEST_URI'] ?? null ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$isInteractive = is_admin()
			|| $reqMethod === 'POST'
			|| ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() )
			|| ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() )
			|| str_contains( $reqUri, 'wp-login' )
			|| str_contains( $reqUri, 'wp-json' )
			|| str_contains( $reqUri, 'my-account' )
			|| str_contains( $reqUri, 'checkout' )
			|| str_contains( $reqUri, 'wc-ajax' );

		( new MagicLinkLogin( $rates, $log ) )->register();
		if ( $isInteractive ) {
			( new FormAntiSpam( $policy, $rates, $log ) )->register();
		}
		( new WeeklyDigest( $storage, $log ) )->register();
		( new UpdateSupplyChainGuard( $log ) )->register();
		( new CronWatchdog( $log ) )->register();
		( new Access( $log, $rates ) )->register();
		$login = LoginRoute::config();
		( new LoginRoute( $login['slug'], $login['hide'] ) )->register();
		if ( function_exists( 'add_shortcode' ) ) {
			add_shortcode( 'aegivorn_login', array( LoginRoute::class, 'shortcode' ) );
		}

		$proof     = $isInteractive && $policy->enabled( 'registration_proof' ) ? new RegistrationProof( $policy, $storage, $rates ) : null;
		$challenge = $isInteractive ? new RegistrationChallenge( $storage ) : null;

		$identity = $isInteractive ? new IdentityVerification( $storage, $rates, $log ) : null;
		$modules  = array(
			array( 'firewall', new Firewall( $policy, $log, $rates ), $policy->enabled( 'firewall' ) ),
			array( 'registration', $challenge ? new Registration( $policy, $rates, $log, $challenge, $proof ) : null, $isInteractive && $policy->enabled( 'registration' ) ),
			array( 'authentication', new Authentication( $rates, $log ), $policy->enabled( 'authentication' ) ),
			array( 'account_quarantine', new AccountQuarantine( $log ), true ),
			array( 'uploads', new UploadGuard( $log ), $isInteractive && $policy->enabled( 'uploads' ) ),
			array( 'download_guard', new DownloadProtection( $policy, $rates, $log ), $policy->enabled( 'download_guard' ) ),
			array( 'checkout', new CheckoutProtection( $policy, $rates, $log ), $isInteractive && $policy->enabled( 'commerce' ) && $policy->enabled( 'checkout_guard' ) ),
			array( 'monitoring', $challenge ? new Monitoring( $policy, $rates, $log, $challenge ) : null, $isInteractive ),
			array( 'identity', $identity, $isInteractive ),
			array( 'passkeys', $identity ? new Passkeys( $storage, $rates, $log, $identity ) : null, $isInteractive && $policy->enabled( 'passkeys' ) ),
			array( 'privacy', new Privacy( $storage ), true ),
		);
		foreach ( $modules as [$name, $module, $enabled] ) {
			if ( ! $enabled || $module === null ) {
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
			static function () use ( $jobs, $storage ): void {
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
				register_rest_route(
					'aegivorn/v1',
					'/shadow-impact',
					array(
						'methods'             => 'GET',
						'permission_callback' => static fn (): bool => current_user_can( 'manage_options' ) && ( ! is_multisite() || is_super_admin() ) && Access::denial() === '',
						'callback'            => static function ( \WP_REST_Request $request ) use ( $storage ): \WP_REST_Response {
							$hours = max( 1, min( 168, (int) ( $request->get_param( 'hours' ) ?? 72 ) ) );
							return rest_ensure_response(
								array(
									'shadow'   => ShadowSimulator::analyze( $storage, $hours ),
									'autoload' => Traffic::autoloadHealth( $storage->db ),
								)
							);
						},
					)
				);
				register_rest_route(
					'aegivorn/v1',
					'/central-sync',
					array(
						'methods'             => array( 'GET', 'POST' ),
						'permission_callback' => static function ( \WP_REST_Request $request ): bool {
							$stored = (string) get_option( 'aegivorn_central_key', '' );
							$header = (string) $request->get_header( 'X-Aegivorn-Central-Key' );
							return $stored !== '' && $header !== '' && hash_equals( $stored, $header );
						},
						'callback'            => static function ( \WP_REST_Request $request ) use ( $storage, $jobs ): \WP_REST_Response {
							if ( $request->get_method() === 'POST' ) {
								$payload = $request->get_json_params();
								if ( is_array( $payload['settings'] ?? null ) ) {
									$storage->synchronized( 'configuration', static fn () => Settings::save( array_replace( Settings::get(), $payload['settings'] ) ) );
								}
							}
							return rest_ensure_response(
								array(
									'site'     => home_url(),
									'version'  => AEGIVORN_VERSION,
									'settings' => Settings::get(),
									'scans'    => $jobs->recent(),
								)
							);
						},
					)
				);
			}
		);
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			Cli::register( $jobs, $quarantine, $storage, $log );
		}
	}
}
