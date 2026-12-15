<?php

namespace Aegivorn\Security\Admin;

use Aegivorn\Security\AdminShield\Access;
use Aegivorn\Security\AdminShield\LoginRoute;
use Aegivorn\Security\AdminShield\ServerRules;
use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Database\Schema;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Firewall\CountryPolicy;
use Aegivorn\Security\Firewall\EarlyBootstrap;
use Aegivorn\Security\Firewall\NetworkRules;
use Aegivorn\Security\Firewall\Traffic;
use Aegivorn\Security\Firewall\XmlRpc;
use Aegivorn\Security\Http\Request;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Modules\AccountQuarantine;
use Aegivorn\Security\Modules\Dataset;
use Aegivorn\Security\Modules\Firewall;
use Aegivorn\Security\Modules\Incidents;
use Aegivorn\Security\Modules\Quarantine;
use Aegivorn\Security\Modules\Passkeys;
use Aegivorn\Security\Network\AlertDelivery;
use Aegivorn\Security\Network\ChecksumRefresh;
use Aegivorn\Security\Network\GitHubFeed;
use Aegivorn\Security\Scan\CoreRepair;
use Aegivorn\Security\Scan\Jobs;
use Aegivorn\Security\Scan\FindingReview;
use Aegivorn\Security\Scan\CoreChecksums;
use Aegivorn\Security\Scan\PluginRepair;

final class Center {
	private const SLUG = 'aegivorn-security';

	public function __construct( private readonly Store $storage, private readonly Jobs $jobs, private readonly Quarantine $quarantine, private readonly EventLog $log ) {}

	private function allowed(): bool {
		return current_user_can( 'manage_options' ) && ( ! is_multisite() || is_super_admin() );
	}

	public function register(): void {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action(
			'admin_enqueue_scripts',
			static function ( string $page ): void {
				if ( $page === 'toplevel_page_aegivorn-security' ) {
					wp_enqueue_style( 'aegivorn-security-center', plugins_url( 'assets/css/center.css', AEGIVORN_FILE ), array(), AEGIVORN_VERSION );
					wp_enqueue_script( 'aegivorn-workspace', plugins_url( 'assets/js/workspace.js', AEGIVORN_FILE ), array(), AEGIVORN_VERSION, true );
				}
			}
		);
		add_action( 'admin_post_aegivorn_action', array( $this, 'dispatch' ) );
		add_action( 'wp_ajax_aegivorn_scan_tick', array( $this, 'ajaxScanTick' ) );
		add_action(
			'wp_dashboard_setup',
			function (): void {
				if ( $this->allowed() ) {
					wp_add_dashboard_widget( 'aegivorn_security_summary', __( 'Aegivorn Security Center', 'aegivorn-security' ), array( $this, 'widget' ) );
				}
			}
		);
	}

	public function menu(): void {
		if ( $this->allowed() ) {
			$hook = add_menu_page( __( 'Aegivorn Security Center', 'aegivorn-security' ), __( 'Aegivorn Security', 'aegivorn-security' ), 'manage_options', self::SLUG, array( $this, 'page' ), 'dashicons-shield-alt', 66 );
			add_action(
				'load-' . $hook,
				static function (): void {
					if ( Workspace::preferences()['layout'] === 'workspace' ) {
						add_filter( 'admin_body_class', static fn ( string $classes ): string => $classes . ' aegivorn-full' );
					}
				}
			);
		}
	}

	private function url( string $tab = 'overview', array $params = array() ): string {
		return Workspace::url( $tab, $params );
	}

	public function dispatch(): void {
		if ( ! $this->allowed() || Request::input( $_SERVER, 'REQUEST_METHOD', 12 ) !== 'POST' ) {
			wp_die( esc_html__( 'Access denied.', 'aegivorn-security' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'aegivorn_action' );
		$operation = Request::input( $_POST, 'operation', 25 );
		if ( $operation === 'import_dataset' && Request::input( $_POST, 'dataset_action', 25 ) === 'preview' ) {
			$operation = 'preview_dataset';
		}
		$section   = Request::input( $_POST, 'section', 25 );
		$target    = absint( Request::input( $_POST, 'target', 20 ) );
		$confirmed = Request::input( $_POST, 'confirm', 1 ) === '1';
		$ok        = false;
		$return    = array();
		if ( Access::requiresPassword( $operation ) && ! Access::verifyPassword( new RateLimiter( $this->storage ), Request::input( $_POST, 'aegivorn_current_password', 4096 ) ) ) {
			$this->redirectResult( $section, false );
		}
		try {
			switch ( $operation ) {
				case 'start':
					$ok = $this->jobs->start( Request::input( $_POST, 'kind', 20 ) ) > 0;
					break;
				case 'scan_tick':
					$ok = $this->jobs->tick();
					break;
				case 'pause':
				case 'resume':
				case 'cancel':
					$ok = $this->jobs->transition( $target, $operation );
					break;
				case 'pin':
					$ok = $confirmed && $this->jobs->pin( $target );
					break;
				case 'quarantine':
					$finding = $this->jobs->finding( $target );
					$ok      = $confirmed && $finding && $this->quarantine->put( $finding );
					break;
				case 'restore':
					$ok = $confirmed && $this->quarantine->restore( $target );
					break;
				case 'finding_review':
				case 'export_finding_intel':
					$finding = $this->jobs->finding( $target );
					$job     = $finding ? $this->jobs->get( (int) $finding['job_id'] ) : null;
					if ( $job && $job['kind'] === 'files' && in_array( $job['status'], array( 'completed', 'limited' ), true ) ) {
						$return = array( 'job' => (int) $job['id'] );
						if ( $operation === 'export_finding_intel' ) {
							$report = FindingReview::intelligenceReport( $finding, Request::input( $_POST, 'report_kind', 20 ) );
							if ( $confirmed && $report !== null ) {
								$this->download( 'research-report', $report );
							}
							break;
						}
						$state = Request::input( $_POST, 'finding_state', 20 );
						$ok    = ( new FindingReview( $this->storage ) )->save( $finding, $state );
						if ( $ok ) {
							$this->log->write( 'scanner', 'finding_' . $target . '_' . $state, 'info', 'change', get_current_user_id() );
						}
					}
					break;
				case 'appearance':
					$currentPrefs = Workspace::preferences();
					$ok           = Workspace::save(
						array(
							'layout'  => Request::input( $_POST, 'layout', 20 ),
							'theme'   => Request::input( $_POST, 'theme', 20 ),
							'density' => Request::input( $_POST, 'density', 20 ),
							'motion'  => Request::input( $_POST, 'motion', 20 ),
							'locale'  => Request::input( $_POST, 'locale', 16 ),
							'ui_mode' => $currentPrefs['ui_mode'],
						)
					);
					break;
				case 'admin_ip_policy':
					$submitted = $_POST['admin_ip_allowlist'] ?? null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Strict network parsing below validates all entries and the full input length.
					$networks  = is_string( $submitted ) ? Settings::parseAdminNetworks( wp_unslash( $submitted ) ) : null;
					$ok        = $networks !== null && Settings::adminIpAllowed( Request::ip(), $networks )
						&& $this->storage->synchronized( 'configuration', static fn () => Settings::save( array_replace( Settings::get(), array( 'admin_ip_allowlist' => $networks ) ) ) );
					break;
				case 'admin_login_route':
					$rawSlug = $_POST['login_slug'] ?? null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- LoginRoute validates the complete slug.
					$hide    = Request::input( $_POST, 'hide_default_login', 1 ) === '1';
					$ok      = $confirmed && is_string( $rawSlug ) && $this->storage->synchronized( 'configuration', static fn () => LoginRoute::save( wp_unslash( $rawSlug ), $hide ) );
					break;
				case 'admin_reauth':
					$reauth = Request::input( $_POST, 'require_reauth', 1 ) === '1';
					$mask   = Request::input( $_POST, 'restrict_enumeration', 1 ) === '1';
					$hours  = Request::input( $_POST, 'session_hours', 2 );
					$ok     = in_array( $hours, array( '0', '1', '4', '12' ), true ) && $this->storage->synchronized( 'configuration', static fn () => Access::setControls( $reauth, $mask, (int) $hours ) );
					break;
				case 'admin_lock':
					$minutes = (int) Request::input( $_POST, 'lock_minutes', 2 );
					$ok      = $confirmed && $this->storage->synchronized( 'configuration', static fn () => Access::lock( $minutes ) );
					break;
				case 'admin_unlock':
					$ok = $this->storage->synchronized( 'configuration', array( Access::class, 'unlock' ) );
					break;
				case 'network_mode':
					$ok = ( new ChecksumRefresh( $this->storage ) )->setMode( Request::input( $_POST, 'network_mode', 20 ) );
					break;
				case 'firewall_add_network':
					$network = Request::input( $_POST, 'network', 64 );
					$method  = Request::input( $_POST, 'method', 8 );
					$path    = Request::input( $_POST, 'path', 240 );
					$minutes = Request::input( $_POST, 'minutes', 4 );
					$ok      = $confirmed && ctype_digit( $minutes ) && $this->storage->synchronized(
						'configuration',
						static fn () => NetworkRules::add( $network, $method, $path, (int) $minutes, Request::ip() ) !== ''
					);
					break;
				case 'firewall_remove_network':
					$id = Request::input( $_POST, 'rule_id', 16 );
					$ok = $confirmed && $this->storage->synchronized( 'configuration', static fn () => NetworkRules::remove( $id ) );
					break;
				case 'xmlrpc_policy':
					$mode    = Request::input( $_POST, 'xmlrpc_mode', 16 );
					$methods = array();
					foreach ( XmlRpc::METHODS as $index => $method ) {
						if ( Request::input( $_POST, 'xmlrpc_method_' . $index, 1 ) === '1' ) {
							$methods[] = $method;
						}
					}
					$ok = $confirmed && $this->storage->synchronized( 'configuration', static fn () => XmlRpc::save( $mode, $methods ) );
					break;
				case 'traffic_sampling':
					$sampling = Request::input( $_POST, 'sample_traffic', 1 ) === '1';
					$ok       = update_option( Traffic::OPTION, $sampling, false ) || Traffic::enabled() === $sampling;
					break;
				case 'traffic_clear':
					$ok = $confirmed && ( new Traffic( $this->storage ) )->clear();
					break;
				case 'export_traffic':
					$this->download( 'traffic', array( 'samples' => ( new Traffic( $this->storage ) )->recent( '', 0 ) ) );
					break;
				case 'firewall_shadow':
					$shadow = array();
					foreach ( array_keys( Firewall::CONFIDENCE ) as $rule ) {
						if ( Request::input( $_POST, 'shadow_' . $rule, 1 ) === '1' ) {
							$shadow[] = $rule;
						}
					}
					$ok = $confirmed && $this->storage->synchronized( 'configuration', static fn () => Settings::save( array_replace( Settings::get(), array( 'firewall_shadow' => $shadow ) ) ) );
					break;
				case 'export_report':
					$this->download( 'security-report', ( new SecurityViews( new WorkspaceData( $this->storage ), $this->jobs, $this->log ) )->report() );
					break;
				case 'export_csv':
					$this->exportCsv();
					break;
				case 'save':
					$next = array(
						'mode'         => Request::input( $_POST, 'mode', 20 ),
						'retention'    => Request::input( $_POST, 'retention', 3 ),
						'scan_profile' => Request::input( $_POST, 'scan_profile', 12 ),
					);
					foreach ( Settings::DEFAULTS as $key => $default ) {
						if ( is_bool( $default ) ) {
							$next[ $key ] = Request::input( $_POST, $key, 1 ) === '1';
						}
					}
					foreach ( array(
						'trusted_proxies'        => 2048,
						'trusted_proxy_header'   => 32,
						'firewall_exceptions'    => 4096,
						'blocked_countries'      => 1024,
						'country_header'         => 32,
						'traffic_mode'           => 16,
						'enforce_2fa_roles'      => 256,
						'enforce_2fa_grace_days' => 4,
						'alert_webhook_url'      => 512,
					) as $field => $limit ) {
						if ( isset( $_POST[ $field ] ) ) {
							$next[ $field ] = Request::input( $_POST, $field, $limit );
						}
					}
					$ok = $this->storage->synchronized( 'configuration', static fn () => Settings::save( array_replace( Settings::get(), $next ) ) );
					if ( $ok && EarlyBootstrap::status()['mu_plugin_installed'] ) {
						EarlyBootstrap::syncPolicy( Settings::get() );
					}
					break;
				case 'rollback':
					$ok = $confirmed && $this->storage->synchronized(
						'configuration',
						static function (): bool {
							$previous = get_option( 'aegivorn_previous_settings' );
							if ( ! is_array( $previous ) ) {
								return false;
							}
							$previous['admin_ip_allowlist'] = Settings::get()['admin_ip_allowlist'];
							return Settings::save( $previous );
						}
					);
					break;
				case 'import_settings':
					$bytes = Request::input( $_POST, 'configuration', 8192 );
					$ok    = $confirmed && $this->storage->synchronized( 'configuration', static fn () => Settings::import( $bytes ) );
					break;
				case 'restore_defaults':
					$ok = $confirmed && $this->storage->synchronized(
						'configuration',
						static fn () => Settings::save(
							array_intersect_key(
								Settings::get(),
								array(
									'delete_data'        => true,
									'admin_ip_allowlist' => true,
								)
							)
						)
					);
					break;
				case 'refresh_core':
					$ok = $confirmed && ( new ChecksumRefresh( $this->storage ) )->enqueue();
					break;
				case 'import_dataset':
					$bytes = $this->datasetInput();
					$ok    = $confirmed && $this->storage->synchronized( 'dataset', static fn () => Dataset::import( $bytes ) );
					break;
				case 'preview_dataset':
					$preview = Dataset::preview( $this->datasetInput() );
					if ( $preview !== null ) {
						$this->download( 'dataset-preview', $preview );
					}
					break;
				case 'dataset_rollback':
					$ok = $confirmed && $this->storage->synchronized( 'dataset', array( Dataset::class, 'rollback' ) );
					if ( $ok ) {
						$this->log->write( 'dataset', 'dataset_rollback', 'info', 'change', get_current_user_id() );
					}
					break;
				case 'incident':
					$ok = ( new Incidents( $this->storage ) )->update( $target, Request::input( $_POST, 'status', 20 ) );
					break;
				case 'lockdown':
					$ok = $confirmed && ! Settings::safeMode() && Settings::get()['registration'] && update_option( 'aegivorn_lockdown', time() + HOUR_IN_SECONDS, false );
					break;
				case 'unlock':
					$ok = delete_option( 'aegivorn_lockdown' );
					break;
				case 'export_settings':
					$this->download( 'settings', Settings::portable() );
					break;
				case 'export_events':
					$this->download( 'events', $this->log->recent( PHP_INT_MAX, 500 ) );
					break;
				case 'export_diagnostics':
					$this->download( 'diagnostics', $this->diagnostics() );
					break;
				case 'revoke':
					$ok = $confirmed && wp_get_session_token() !== '';
					if ( $ok ) {
						\WP_Session_Tokens::get_instance( get_current_user_id() )->destroy_others( wp_get_session_token() );
					}
					break;
				case 'early_waf_install':
					$ok = $confirmed && EarlyBootstrap::installMuPlugin();
					break;
				case 'early_waf_remove':
					$ok = $confirmed && EarlyBootstrap::uninstallMuPlugin();
					break;
				case 'account_quarantine':
					$uid    = absint( Request::input( $_POST, 'user_id', 20 ) );
					$reason = Request::input( $_POST, 'reason', 64 );
					$ok     = $confirmed && ( new AccountQuarantine( $this->log ) )->quarantine( $uid, $reason, get_current_user_id() );
					break;
				case 'account_release':
					$ok = $confirmed && ( new AccountQuarantine( $this->log ) )->release( $target );
					break;
				case 'core_repair':
					$ok = $confirmed && ( new CoreRepair( $this->log ) )->repair( Request::input( $_POST, 'relative_path', 255 ) )['ok'];
					break;
				case 'plugin_repair':
					$slug    = Request::input( $_POST, 'plugin_slug', 100 );
					$version = Request::input( $_POST, 'plugin_version', 32 );
					$relPath = Request::input( $_POST, 'relative_path', 255 );
					$ok      = $confirmed && ( new PluginRepair( $this->log ) )->repair( $slug, $version, $relPath )['ok'];
					break;
				case 'toggle_ui_mode':
					$prefs            = Workspace::preferences();
					$prefs['ui_mode'] = Request::input( $_POST, 'ui_mode', 12 ) === 'advanced' ? 'advanced' : 'simple';
					$ok               = Workspace::save( $prefs );
					break;
				case 'wizard_apply':
					$preset   = Request::input( $_POST, 'preset', 16 );
					$siteType = Request::input( $_POST, 'site_type', 16 );
					$locale   = Request::input( $_POST, 'panel_locale', 16 );
					$next     = SetupWizard::presetSettings( $preset, $siteType );
					$ok       = $this->storage->synchronized( 'configuration', static fn () => Settings::save( $next ) );
					if ( $ok ) {
						update_option( 'aegivorn_setup_completed', time(), false );
						$prefs            = Workspace::preferences();
						$prefs['locale']  = $locale;
						$prefs['ui_mode'] = Request::input( $_POST, 'ui_mode_simple', 1 ) === '1' ? 'simple' : 'advanced';
						Workspace::save( $prefs );
						if ( Request::input( $_POST, 'queue_baseline', 1 ) === '1' ) {
							$this->jobs->start( 'baseline' );
						}
					}
					break;
				case 'quick_firewall_mode':
					$mode = Request::input( $_POST, 'mode', 16 );
					if ( in_array( $mode, array( 'monitor', 'balanced', 'strict', 'disabled' ), true ) ) {
						$ok = $this->storage->synchronized( 'configuration', static fn () => Settings::save( array_replace( Settings::get(), array( 'mode' => $mode ) ) ) );
					}
					break;
			}
			if ( $ok && in_array( $operation, array( 'save', 'rollback', 'pin', 'import_dataset', 'revoke', 'import_settings', 'restore_defaults', 'refresh_core', 'incident', 'lockdown', 'unlock', 'admin_ip_policy', 'admin_login_route', 'admin_reauth', 'admin_lock', 'admin_unlock', 'network_mode', 'firewall_shadow', 'firewall_add_network', 'firewall_remove_network', 'xmlrpc_policy', 'traffic_sampling', 'traffic_clear', 'early_waf_install', 'early_waf_remove', 'account_quarantine', 'account_release', 'core_repair', 'plugin_repair', 'wizard_apply', 'quick_firewall_mode' ), true ) ) {
				$this->log->write( 'admin', 'admin_' . $operation, 'info', 'change', get_current_user_id() );
			}
		} catch ( \RuntimeException | \JsonException ) {
			$ok = false;
		}
		$this->redirectResult( $section, $ok, $return );
	}

	private function redirectResult( string $section, bool $ok, array $params = array() ): never {
		wp_safe_redirect( $this->url( array_key_exists( $section, Workspace::pages() ) ? $section : 'overview', array( 'result' => $ok ? 'completed' : 'error' ) + $params ) );
		exit;
	}

	private function download( string $name, array $data ): never {
		$this->log->write( 'runtime', 'aegivorn_download_' . $name, 'info', 'export', get_current_user_id() );
		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="aegivorn-' . $name . '.json"' );
		header( 'X-Content-Type-Options: nosniff' );
		echo wp_json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE );
		exit;
	}

	private function startForm( string $operation, string $tab, int $target = 0 ): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"' . ( $operation === 'import_dataset' ? ' enctype="multipart/form-data"' : '' ) . '>';
		echo '<input type="hidden" name="action" value="aegivorn_action">';
		echo '<input type="hidden" name="operation" value="' . esc_attr( $operation ) . '">';
		echo '<input type="hidden" name="section" value="' . esc_attr( $tab ) . '">';
		if ( $target > 0 ) {
			echo '<input type="hidden" name="target" value="' . esc_attr( (string) $target ) . '">';
		}
		wp_nonce_field( 'aegivorn_action' );
		if ( Access::requiresPassword( $operation ) ) {
			echo '<p><label>' . esc_html__( 'Current account password', 'aegivorn-security' ) . ' <input type="password" name="aegivorn_current_password" autocomplete="current-password" maxlength="4096" required></label></p>';
		}
	}

	private function button( string $operation, string $tab, string $label, int $id = 0, string $confirm = '' ): void {
		$this->startForm( $operation, $tab, $id );
		if ( $confirm !== '' ) {
			echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html( $confirm ) . '</label></p>';
		}
		echo '<button class="button">' . esc_html( $label ) . '</button></form>';
	}

	public function widget(): void {
		$recent = $this->jobs->recent();
		echo '<p>' . esc_html( $recent ? $this->scanLabel( $recent[0]['kind'] ) . ' · ' . $recent[0]['status'] : __( 'No scan history', 'aegivorn-security' ) ) . '</p>';
		echo '<p><a href="' . esc_url( $this->url() ) . '">' . esc_html__( 'Open Security Center', 'aegivorn-security' ) . '</a></p>';
		$this->startForm( 'start', 'scans' );
		echo '<input type="hidden" name="kind" value="users"><button class="button">' . esc_html__( 'Queue account scan', 'aegivorn-security' ) . '</button></form>';
	}

	public function page(): void {
		if ( ! $this->allowed() ) {
			wp_die( esc_html__( 'Access denied.', 'aegivorn-security' ), '', array( 'response' => 403 ) );
		}

		$pages    = Workspace::pages();
		$tab      = Request::input( $_GET, 'section', 25 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only navigation.
		$tab      = isset( $pages[ $tab ] ) ? $tab : 'overview';
		$settings = Settings::get();
		$notice   = Request::input( $_GET, 'result', 12 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- This only selects fixed status text.
		$views    = new SecurityViews( new WorkspaceData( $this->storage ), $this->jobs, $this->log );

		Workspace::open( $tab, $pages, $settings, $this->log->recentAlerts() );
		if ( $notice === 'completed' || $notice === 'error' ) {
			echo '<div class="notice ' . ( $notice === 'error' ? 'notice-error' : 'notice-success' ) . '" role="status"><p>';
			echo $notice === 'error' ? esc_html__( 'Action could not be completed. Check the target, prerequisites and confirmation.', 'aegivorn-security' ) : esc_html__( 'Action completed.', 'aegivorn-security' );
			echo '</p></div>';
		}
		if ( $tab === 'overview' && ! get_option( 'aegivorn_setup_completed' ) ) {
			echo '<section class="ag-panel" style="margin-bottom:16px"><h2>' . esc_html__( 'Quick Start: Easy Setup Wizard', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Not sure where to start? Use the 4-step guided setup to choose a safe protection preset and language in under two minutes.', 'aegivorn-security' ) . '</p><p><a class="button button-primary" href="' . esc_url( Workspace::url( 'setup' ) ) . '">' . esc_html__( 'Launch Easy Setup', 'aegivorn-security' ) . '</a></p></section>';
		}
		match ( $tab ) {
			'setup' => SetupWizard::render( $settings ),
			'scans' => $this->scans(),
			'antivirus' => $views->antivirus(),
			'components' => ComponentInventory::render(),
			'events' => $this->events(),
			'incidents' => $this->incidents(),
			'quarantine' => $this->quarantine(),
			'datasets' => $this->datasets( Dataset::get() ),
			'diagnostics' => $this->renderDiagnostics(),
			'admin-shield' => $this->adminShield(),
			'network' => $this->network(),
			'migration' => MigrationAudit::render(),
			'settings' => $this->settings( $settings ),
			'updates' => ( new UpdateCenter( $this->log ) )->render(),
			'coverage' => $views->coverage( $settings ),
			'firewall' => $this->firewall( $views, $settings ),
			'traffic' => $this->traffic(),
			'sites' => $views->sites(),
			'users' => $this->users(),
			'reports' => $this->reports( $views ),
			default => $views->overview( $settings, Dataset::get() ),
		};
		Workspace::close( $pages );
	}

	private function adminShield(): void {
		$settings = Settings::get();
		$session  = wp_get_session_token();
		$sessions = $session !== '' ? \WP_Session_Tokens::get_instance( get_current_user_id() )->get_all() : array();
		$recent   = $this->log->byModule( 'admin', 10 );
		echo '<div class="ag-metrics">';
		$ipStatus = match ( true ) {
			Settings::safeMode() => __( 'Safe mode', 'aegivorn-security' ),
			$settings['admin_ip_allowlist'] === '' => __( 'Open', 'aegivorn-security' ),
			default => __( 'Restricted', 'aegivorn-security' ),
		};
		Workspace::metric( __( 'Admin IP policy', 'aegivorn-security' ), $ipStatus, __( 'Current administrator requests', 'aegivorn-security' ), 'shield', 'violet' );
		Workspace::metric( __( 'Active sessions', 'aegivorn-security' ), number_format_i18n( count( $sessions ) ), __( 'For your account', 'aegivorn-security' ), 'users', 'blue' );
		$denials = array_filter( $recent, static fn ( array $event ): bool => $event['outcome'] === 'reject' );
		Workspace::metric( __( 'Recent admin denials', 'aegivorn-security' ), number_format_i18n( count( $denials ) ), __( 'Among the latest 10 admin events', 'aegivorn-security' ), 'pulse', 'green', Workspace::url( 'events', array( 'module' => 'admin' ) ) );
		Workspace::metric( __( 'Sensitive file exposure', 'aegivorn-security' ), __( 'Not checked', 'aegivorn-security' ), __( 'Requires web server testing', 'aegivorn-security' ), 'alert', 'amber' );
		echo '</div><section class="ag-panel"><h2>' . esc_html__( 'Administrative IP networks', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Optional IPv4 or IPv6 addresses and CIDR networks. The server REMOTE_ADDR is checked. Forwarded headers are not trusted. Keep an out-of-band recovery path before enabling this policy.', 'aegivorn-security' ) . '</p>';
		echo '<p>' . esc_html__( 'Current connection address', 'aegivorn-security' ) . ' <code id="ag-admin-peer">' . esc_html( Request::ip() ?: __( 'Unknown', 'aegivorn-security' ) ) . '</code></p>';
		$forwarding = array();
		$headers    = array(
			'HTTP_FORWARDED'        => 'Forwarded',
			'HTTP_X_FORWARDED_FOR'  => 'X-Forwarded-For',
			'HTTP_X_REAL_IP'        => 'X-Real-IP',
			'HTTP_CF_CONNECTING_IP' => 'CF-Connecting-IP',
		);
		foreach ( $headers as $key => $header ) {
			if ( isset( $_SERVER[ $key ] ) ) {
				$forwarding[] = $header;
			}
		}
		echo '<p>' . esc_html__( 'Forwarding headers present in PHP', 'aegivorn-security' ) . ' <code dir="ltr">' . esc_html( $forwarding ? implode( ', ', $forwarding ) : '—' ) . '</code></p>';
		echo '<p>' . esc_html__( 'Review the web server or proxy configuration to verify how it sets REMOTE_ADDR.', 'aegivorn-security' ) . '</p>';
		$this->startForm( 'admin_ip_policy', 'admin-shield' );
		echo '<label for="ag-admin-ips">' . esc_html__( 'One IP address or CIDR network per line', 'aegivorn-security' ) . '</label><textarea class="large-text code" id="ag-admin-ips" name="admin_ip_allowlist" maxlength="2048" rows="6">' . esc_textarea( $settings['admin_ip_allowlist'] ) . '</textarea><p>' . esc_html__( 'A nonempty policy must contain valid entries and allow your current connection. Clear the list to disable the policy.', 'aegivorn-security' ) . '</p><button class="button button-primary">' . esc_html__( 'Save IP policy', 'aegivorn-security' ) . '</button></form></section>';
		$this->adminLoginRoute();
		$this->adminAccessControls();
		$this->adminServerRules();
	}

	private function adminLoginRoute(): void {
		$login = LoginRoute::config();
		echo '<section class="ag-panel ag-section-gap" id="ag-login-route"><h2>' . esc_html__( 'Custom login URL', 'aegivorn-security' ) . '</h2>';
		if ( ! LoginRoute::supported() ) {
			echo '<p>' . esc_html__( 'This control requires single-site WordPress, matching home and site URLs, and pretty permalinks.', 'aegivorn-security' ) . '</p>';
		} elseif ( Settings::safeMode() ) {
			echo '<p>' . esc_html__( 'Safe mode uses the default WordPress login URL.', 'aegivorn-security' ) . '</p>';
		} elseif ( $login['slug'] !== '' ) {
			$url = LoginRoute::url( $login['slug'] );
			echo '<p><a id="ag-custom-login-link" href="' . esc_url( $url ) . '">' . esc_html( $url ) . '</a></p>';
		}
		echo '<p>' . esc_html__( 'Test the custom URL in a private window before hiding the default sign-in form. Exclude the login URL from edge caches. Keep your current session open while testing.', 'aegivorn-security' ) . '</p>';
		$this->startForm( 'admin_login_route', 'admin-shield' );
		echo '<p><label>' . esc_html__( 'Login path slug', 'aegivorn-security' ) . ' <input type="text" name="login_slug" value="' . esc_attr( $login['slug'] ) . '" pattern="[a-z][a-z0-9\-]{3,47}" maxlength="48" autocomplete="off" spellcheck="false" dir="ltr"></label></p>';
		echo '<p>' . esc_html__( 'Use 4 to 48 lowercase letters, digits or hyphens, starting with a letter. Clear the slug to restore the default URL.', 'aegivorn-security' ) . '</p>';
		echo '<p><label><input type="checkbox" name="hide_default_login" value="1" ' . checked( $login['hide'], true, false ) . '> ' . esc_html__( 'Hide the default WordPress sign-in form', 'aegivorn-security' ) . '</label></p>';
		echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'I have a way to restore the default login URL from the server.', 'aegivorn-security' ) . '</label></p>';
		echo '<button class="button button-primary">' . esc_html__( 'Save login URL', 'aegivorn-security' ) . '</button></form>';
		echo '<p><code dir="ltr">wp aegivorn admin-shield reset-login --yes</code></p></section>';
	}

	private function adminAccessControls(): void {
		$access = Access::config();
		echo '<section class="ag-panel ag-section-gap" id="ag-admin-access"><h2>' . esc_html__( 'Administrative access controls', 'aegivorn-security' ) . '</h2>';
		$this->startForm( 'admin_reauth', 'admin-shield' );
		echo '<p><label><input type="checkbox" name="require_reauth" value="1" ' . checked( $access['reauth'], true, false ) . '> ' . esc_html__( 'Require the account password for sensitive Aegivorn actions', 'aegivorn-security' ) . '</label></p>';
		echo '<p><label><input type="checkbox" name="restrict_enumeration" value="1" ' . checked( $access['enumeration'], true, false ) . '> ' . esc_html__( 'Limit public account lookup through numeric author queries, core REST user routes and common sign-in errors', 'aegivorn-security' ) . '</label></p>';
		echo '<p><label>' . esc_html__( 'Maximum admin session age', 'aegivorn-security' ) . ' <select name="session_hours">';
		echo '<option value="0" ' . selected( $access['session_hours'], 0, false ) . '>' . esc_html__( 'WordPress default', 'aegivorn-security' ) . '</option>';
		foreach ( array( 1, 4, 12 ) as $hours ) {
			/* translators: %s: Number of hours. */
			$label = sprintf( _n( '%s hour', '%s hours', $hours, 'aegivorn-security' ), number_format_i18n( $hours ) );
			echo '<option value="' . esc_attr( (string) $hours ) . '" ' . selected( $access['session_hours'], $hours, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select></label></p>';
		echo '<button class="button button-primary">' . esc_html__( 'Save access controls', 'aegivorn-security' ) . '</button></form></section>';
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Temporary admin lockdown', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'During lockdown, the current administrator session retains dashboard access. Keep the session open or use the server recovery command.', 'aegivorn-security' ) . '</p>';
		if ( (int) $access['lock_until'] > time() ) {
			echo '<p><strong>' . esc_html__( 'Lockdown ends at', 'aegivorn-security' ) . '</strong> <time>' . esc_html( wp_date( 'Y-m-d H:i T', (int) $access['lock_until'] ) ) . '</time></p>';
			$this->button( 'admin_unlock', 'admin-shield', __( 'End admin lockdown', 'aegivorn-security' ) );
		} else {
			$this->startForm( 'admin_lock', 'admin-shield' );
			echo '<p><label>' . esc_html__( 'Lockdown duration', 'aegivorn-security' ) . ' <select name="lock_minutes"><option value="15">15</option><option value="30">30</option><option value="60">60</option></select> ' . esc_html__( 'minutes', 'aegivorn-security' ) . '</label></p>';
			echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'I understand that other administrator sessions will lose dashboard access temporarily.', 'aegivorn-security' ) . '</label></p>';
			echo '<button class="button">' . esc_html__( 'Start admin lockdown', 'aegivorn-security' ) . '</button></form>';
		}
		echo '<p><code dir="ltr">wp aegivorn admin-shield unlock --yes</code></p></section>';
	}

	private function adminServerRules(): void {
		$endpoints = array(
			'wp-login.php'                       => __( 'WordPress sign-in, recovery and logout. The custom URL can hide the default sign-in form.', 'aegivorn-security' ),
			'wp-admin/*'                         => __( 'WordPress permissions and the administrator IP or lockdown policy.', 'aegivorn-security' ),
			'wp-admin/admin-ajax.php'            => __( 'WordPress and plugin handlers retain their existing permissions.', 'aegivorn-security' ),
			'wp-admin/admin-post.php'            => __( 'Admin Shield applies to Aegivorn changes. Other handlers keep their own permissions.', 'aegivorn-security' ),
			'wp-json/*, wp-cron.php, xmlrpc.php' => __( 'Existing endpoint permissions apply. The optional lookup control limits public core REST user reads.', 'aegivorn-security' ),
			'wp-admin/install.php, setup-config.php, upgrade.php' => __( 'WordPress controls installation and upgrades. Review access at the host.', 'aegivorn-security' ),
		);
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Endpoint policies', 'aegivorn-security' ) . '</h2><div class="aegivorn-table"><table><thead><tr><th scope="col">' . esc_html__( 'Endpoint', 'aegivorn-security' ) . '</th><th scope="col">' . esc_html__( 'Access policy', 'aegivorn-security' ) . '</th></tr></thead><tbody>';
		foreach ( $endpoints as $endpoint => $policy ) {
			echo '<tr><th scope="row"><code dir="ltr">' . esc_html( $endpoint ) . '</code></th><td>' . esc_html( $policy ) . '</td></tr>';
		}
		echo '</tbody></table></div></section><section class="ag-panel ag-section-gap" id="ag-host-rules"><h2>' . esc_html__( 'Web server rule previews', 'aegivorn-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'These previews require deployment by your host administrator. Save the original configuration, validate syntax, and test with harmless files before applying to a live site. Roll back by restoring the original configuration.', 'aegivorn-security' ) . '</p>';
		$uploadPath = ServerRules::uploadPath();
		if ( ! ServerRules::supportsUploadPath( $uploadPath ) ) {
			echo '<p>' . esc_html__( 'The upload URL needs a host-specific rule. The previews cover only sensitive file paths for this site.', 'aegivorn-security' ) . '</p>';
		}
		foreach ( array(
			'apache'    => 'Apache',
			'nginx'     => 'Nginx',
			'litespeed' => 'LiteSpeed / OpenLiteSpeed',
		) as $server => $label ) {
			echo '<details><summary>' . esc_html( $label ) . '</summary><pre dir="ltr"><code>' . esc_html( ServerRules::render( $server, $uploadPath ) ) . '</code></pre></details>';
		}
		echo '</section>';
	}

	private function firewall( SecurityViews $views, array $settings ): void {
		$views->firewall();
		$isAdvanced = Workspace::preferences()['ui_mode'] === 'advanced';
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Firewall protection mode', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Choose whether the firewall only logs suspicious requests or actively blocks them.', 'aegivorn-security' ) . '</p>';
		$this->startForm( 'quick_firewall_mode', 'firewall' );
		echo '<p><label for="ag-quick-fw-mode">' . esc_html__( 'Protection mode', 'aegivorn-security' ) . '</label> <select id="ag-quick-fw-mode" name="mode">';
		foreach ( array( 'monitor', 'balanced', 'strict', 'disabled' ) as $mode ) {
			echo '<option value="' . esc_attr( $mode ) . '" ' . selected( $settings['mode'], $mode, false ) . '>' . esc_html( $this->modeLabel( $mode ) ) . '</option>';
		}
		echo '</select> <button class="button button-primary">' . esc_html__( 'Save firewall mode', 'aegivorn-security' ) . '</button></p></form></section>';
		if ( ! $isAdvanced ) {
			return;
		}
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Firewall rule shadow mode', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Selected rules record matches in Balanced and Strict modes. Other matching rules can still block the request.', 'aegivorn-security' ) . '</p>';
		$this->startForm( 'firewall_shadow', 'firewall' );
		foreach ( Firewall::CONFIDENCE as $rule => $confidence ) {
			echo '<p><label><input type="checkbox" name="' . esc_attr( 'shadow_' . $rule ) . '" value="1" ' . checked( in_array( $rule, $settings['firewall_shadow'], true ), true, false ) . '> <strong>' . esc_html( ReasonLabels::describe( $rule ) ) . '</strong> <small>(<code>' . esc_html( $rule ) . '</code> · ' . esc_html( number_format_i18n( $confidence ) ) . ')</small></label></p>';
		}
		echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Apply the selected changes to firewall enforcement.', 'aegivorn-security' ) . '</label></p>';
		echo '<button class="button button-primary">' . esc_html__( 'Save rule shadow settings', 'aegivorn-security' ) . '</button></form></section>';
		$early = EarlyBootstrap::status();
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Early pre-bootstrap WAF', 'aegivorn-security' ) . '</h2><p>' . esc_html( $early['mu_plugin_installed'] ? __( 'MU-Plugin early loader is installed and active before WordPress loads.', 'aegivorn-security' ) : __( 'Install the MU-Plugin loader to evaluate firewall rules before WordPress core loads.', 'aegivorn-security' ) ) . '</p>';
		$this->startForm( $early['mu_plugin_installed'] ? 'early_waf_remove' : 'early_waf_install', 'firewall' );
		echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Modify the MU-Plugin early firewall loader.', 'aegivorn-security' ) . '</label></p>';
		echo '<button class="button">' . esc_html( $early['mu_plugin_installed'] ? __( 'Remove early WAF loader', 'aegivorn-security' ) : __( 'Install early WAF loader', 'aegivorn-security' ) ) . '</button></form>';
		echo '<p><small>' . esc_html__( 'Optional php.ini / .user.ini pre-bootstrap directive:', 'aegivorn-security' ) . ' <code dir="ltr">' . esc_html( EarlyBootstrap::autoPrependSnippet() ) . '</code></small></p></section>';
		$this->networkRules();
		$this->xmlRpcPolicy();
	}

	private function networkRules(): void {
		echo '<section class="ag-panel ag-section-gap" id="ag-network-rules"><h2>' . esc_html__( 'Temporary network rules', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'A rule matches one IP network, HTTP method and exact request path. Balanced, Strict and Custom enforce matches. Monitor and Learning record matches for review.', 'aegivorn-security' ) . '</p>';
		$this->startForm( 'firewall_add_network', 'firewall' );
		echo '<p><label>' . esc_html__( 'IPv4 or IPv6 address or CIDR', 'aegivorn-security' ) . ' <input name="network" type="text" dir="ltr" maxlength="64" required></label></p>';
		echo '<p><label>' . esc_html__( 'HTTP method', 'aegivorn-security' ) . ' <select name="method">';
		foreach ( NetworkRules::METHODS as $method ) {
			echo '<option>' . esc_html( $method ) . '</option>';
		}
		echo '</select></label></p><p><label>' . esc_html__( 'Exact path', 'aegivorn-security' ) . ' <input name="path" type="text" dir="ltr" maxlength="240" required></label></p>';
		echo '<p><label>' . esc_html__( 'Expires after', 'aegivorn-security' ) . ' <select name="minutes"><option value="15">' . esc_html__( '15 minutes', 'aegivorn-security' ) . '</option><option value="60">' . esc_html__( '1 hour', 'aegivorn-security' ) . '</option><option value="1440">' . esc_html__( '1 day', 'aegivorn-security' ) . '</option></select></label></p>';
		echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Apply this rule to matching requests.', 'aegivorn-security' ) . '</label></p><button class="button button-primary">' . esc_html__( 'Add temporary rule', 'aegivorn-security' ) . '</button></form>';
		$rules = NetworkRules::active();
		if ( $rules ) {
			$this->tableStart( array( __( 'Network', 'aegivorn-security' ), __( 'Method', 'aegivorn-security' ), __( 'Path', 'aegivorn-security' ), __( 'Expiry (UTC)', 'aegivorn-security' ), __( 'Actions', 'aegivorn-security' ) ) );
			foreach ( $rules as $id => $rule ) {
				echo '<tr><td><code dir="ltr">' . esc_html( $rule['network'] ) . '</code></td><td>' . esc_html( $rule['method'] ) . '</td><td><code dir="ltr">' . esc_html( $rule['path'] ) . '</code></td><td>' . esc_html( gmdate( 'Y-m-d H:i:s', $rule['expires'] ) ) . '</td><td>';
				echo '<a href="' . esc_url( $this->url( 'events', array( 'reason' => 'waf_network_' . $id ) ) ) . '">' . esc_html__( 'Recorded matches', 'aegivorn-security' ) . '</a>';
				$this->startForm( 'firewall_remove_network', 'firewall' );
				echo '<input type="hidden" name="rule_id" value="' . esc_attr( (string) $id ) . '"><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm removal', 'aegivorn-security' ) . '</label> <button class="button">' . esc_html__( 'Remove rule', 'aegivorn-security' ) . '</button></form></td></tr>';
			}
			echo '</tbody></table></div>';
		}
		echo '</section>';
	}

	private function xmlRpcPolicy(): void {
		$config = XmlRpc::config();
		$modes  = array(
			'default'    => __( 'WordPress default', 'aegivorn-security' ),
			'monitor'    => __( 'Monitor requests', 'aegivorn-security' ),
			'restricted' => __( 'Restrict WordPress methods', 'aegivorn-security' ),
			'disabled'   => __( 'Disable XML-RPC access', 'aegivorn-security' ),
		);
		echo '<section class="ag-panel ag-section-gap" id="ag-xmlrpc"><h2>' . esc_html__( 'XML-RPC access', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Restricted mode allows the selected WordPress methods and applies request limits. Check clients that depend on XML-RPC before selecting a restrictive mode.', 'aegivorn-security' ) . '</p>';
		$this->startForm( 'xmlrpc_policy', 'firewall' );
		echo '<p><label>' . esc_html__( 'XML-RPC mode', 'aegivorn-security' ) . ' <select name="xmlrpc_mode">';
		foreach ( $modes as $value => $label ) {
			echo '<option value="' . esc_attr( $value ) . '" ' . selected( $config['mode'], $value, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select></label></p><fieldset><legend>' . esc_html__( 'Allowed in restricted mode', 'aegivorn-security' ) . '</legend>';
		foreach ( XmlRpc::METHODS as $index => $method ) {
			echo '<p><label><input type="checkbox" name="xmlrpc_method_' . esc_attr( (string) $index ) . '" value="1" ' . checked( in_array( $method, $config['methods'], true ), true, false ) . '> <code dir="ltr">' . esc_html( $method ) . '</code></label></p>';
		}
		echo '</fieldset><p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Apply the selected XML-RPC policy.', 'aegivorn-security' ) . '</label></p><button class="button button-primary">' . esc_html__( 'Save XML-RPC policy', 'aegivorn-security' ) . '</button></form></section>';
	}

	private function traffic(): void {
		$kind   = Request::input( $_GET, 'kind', 10 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only request filter.
		$status = (int) Request::input( $_GET, 'status_class', 1 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only request filter.
		$kind   = in_array( $kind, Traffic::KINDS, true ) ? $kind : '';
		$status = in_array( $status, array( 2, 3, 4, 5 ), true ) ? $status : 0;
		$rows   = ( new Traffic( $this->storage ) )->recent( $kind, $status );
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Traffic recording', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Security events are recorded separately. Optional traffic sampling stores request categories and masked network identifiers for up to 24 hours.', 'aegivorn-security' ) . '</p>';
		$this->startForm( 'traffic_sampling', 'traffic' );
		echo '<label><input type="checkbox" name="sample_traffic" value="1" ' . checked( Traffic::enabled(), true, false ) . '> ' . esc_html__( 'Sample requests handled by WordPress', 'aegivorn-security' ) . '</label> <button class="button button-primary">' . esc_html__( 'Save traffic setting', 'aegivorn-security' ) . '</button></form>';
		echo '<p><a href="' . esc_url( $this->url( 'events' ) ) . '">' . esc_html__( 'Open activity log', 'aegivorn-security' ) . '</a></p></section>';
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Latest request samples', 'aegivorn-security' ) . '</h2>';
		echo '<form method="get" class="aegivorn-filter"><input type="hidden" name="page" value="aegivorn-security"><input type="hidden" name="section" value="traffic">';
		echo '<label>' . esc_html__( 'Request category', 'aegivorn-security' ) . ' <select name="kind"><option value="">' . esc_html__( 'All categories', 'aegivorn-security' ) . '</option>';
		foreach ( Traffic::KINDS as $value ) {
			echo '<option ' . selected( $kind, $value, false ) . '>' . esc_html( $value ) . '</option>';
		}
		echo '</select></label> <label>' . esc_html__( 'HTTP status range', 'aegivorn-security' ) . ' <select name="status_class"><option value="0">' . esc_html__( 'All statuses', 'aegivorn-security' ) . '</option>';
		foreach ( array( 2, 3, 4, 5 ) as $value ) {
			echo '<option value="' . esc_attr( (string) $value ) . '" ' . selected( $status, $value, false ) . '>' . esc_html( $value . 'xx' ) . '</option>';
		}
		echo '</select></label> <button class="button">' . esc_html__( 'Apply filters', 'aegivorn-security' ) . '</button></form>';
		if ( $rows ) {
			$this->tableStart( array( __( 'Time (UTC)', 'aegivorn-security' ), __( 'Request category', 'aegivorn-security' ), __( 'Method', 'aegivorn-security' ), __( 'HTTP status', 'aegivorn-security' ), __( 'PHP duration (ms)', 'aegivorn-security' ), __( 'Network', 'aegivorn-security' ) ) );
			foreach ( $rows as $row ) {
				$network = (int) $row['ip_family'] === 0 ? '—' : 'IPv' . $row['ip_family'] . ' ' . $row['source'];
				echo '<tr><td>' . esc_html( gmdate( 'Y-m-d H:i:s', (int) $row['observed'] ) ) . '</td><td>' . esc_html( $row['kind'] ) . '</td><td>' . esc_html( $row['method'] ) . '</td><td>' . esc_html( $row['status'] ) . '</td><td>' . esc_html( $row['duration_ms'] ) . '</td><td><code dir="ltr">' . esc_html( $network ) . '</code></td></tr>';
			}
			echo '</tbody></table></div>';
		} else {
			echo '<p>' . esc_html__( 'No traffic samples match these filters.', 'aegivorn-security' ) . '</p>';
		}
		$this->button( 'export_traffic', 'traffic', __( 'Export latest samples as JSON', 'aegivorn-security' ) );
		$this->button( 'traffic_clear', 'traffic', __( 'Clear samples', 'aegivorn-security' ), 0, __( 'Delete stored request samples.', 'aegivorn-security' ) );
		echo '</section>';
	}

	private function network(): void {
		$mode     = ChecksumRefresh::mode();
		$state    = ChecksumRefresh::state();
		$core     = CoreChecksums::cached();
		$last     = empty( $state['attempted'] ) ? __( 'No run recorded', 'aegivorn-security' ) : wp_date( DATE_ATOM, $state['attempted'] );
		$next     = empty( $state['next'] ) ? __( 'None', 'aegivorn-security' ) : wp_date( DATE_ATOM, $state['next'] );
		$modes    = array(
			'wordpress'  => __( 'Follow WordPress restrictions', 'aegivorn-security' ),
			'offline'    => __( 'Offline', 'aegivorn-security' ),
			'air_gapped' => __( 'Air-gapped', 'aegivorn-security' ),
		);
		$statuses = array(
			'queued'           => __( 'Queued', 'aegivorn-security' ),
			'disabled'         => __( 'Administratively disabled', 'aegivorn-security' ),
			'available'        => __( 'Available at last check', 'aegivorn-security' ),
			'restricted'       => __( 'Access restricted', 'aegivorn-security' ),
			'dns'              => __( 'DNS failure reported', 'aegivorn-security' ),
			'timeout'          => __( 'Connection timed out', 'aegivorn-security' ),
			'tls'              => __( 'TLS failure reported', 'aegivorn-security' ),
			'unreachable'      => __( 'Unreachable at last check', 'aegivorn-security' ),
			'rate_limited'     => __( 'Service rate limited', 'aegivorn-security' ),
			'invalid_release'  => __( 'Unsupported WordPress release or locale', 'aegivorn-security' ),
			'invalid_response' => __( 'Invalid checksum response', 'aegivorn-security' ),
			'storage_error'    => __( 'Could not save checksum manifest', 'aegivorn-security' ),
			'interrupted'      => __( 'Attempt started or interrupted', 'aegivorn-security' ),
			'release_changed'  => __( 'WordPress release changed during queueing', 'aegivorn-security' ),
		);
		$status   = $mode === 'wordpress' ? ( $statuses[ $state['status'] ?? '' ] ?? __( 'Unknown', 'aegivorn-security' ) ) : $statuses['disabled'];
		$alerts   = AlertDelivery::state();
		$mail     = match ( Settings::get()['alerts'] ? ( $alerts['status'] ?? '' ) : 'disabled' ) {
			'pending' => $mode === 'wordpress' ? __( 'One summary pending', 'aegivorn-security' ) : __( 'One summary held offline', 'aegivorn-security' ),
			'accepted' => __( 'Accepted by the mail transport', 'aegivorn-security' ),
			'failed' => __( 'Mail attempt limit reached', 'aegivorn-security' ),
			'expired' => __( 'Pending summary expired', 'aegivorn-security' ),
			'disabled' => __( 'Administratively disabled', 'aegivorn-security' ),
			default => __( 'No mail summary recorded', 'aegivorn-security' ),
		};
		echo '<div class="ag-metrics">';
		Workspace::metric( __( 'Network mode', 'aegivorn-security' ), $modes[ $mode ], '', 'globe', 'violet' );
		Workspace::metric( __( 'WordPress.org checksums', 'aegivorn-security' ), $status, $last, 'refresh', 'blue' );
		Workspace::metric( __( 'Cached core manifest', 'aegivorn-security' ), $core ? wp_date( 'Y-m-d', $core['fetched'] ) : __( 'Unavailable', 'aegivorn-security' ), __( 'Current installed release', 'aegivorn-security' ), 'database', 'green' );
		Workspace::metric( __( 'Critical email summaries', 'aegivorn-security' ), $mail, '', 'bell', 'amber' );
		echo '</div><section class="ag-panel"><h2>' . esc_html__( 'Aegivorn network settings', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'This policy controls Aegivorn checksum downloads and opt-in critical email summaries. WordPress updates and account verification email use their own settings.', 'aegivorn-security' ) . '</p>';
		$this->startForm( 'network_mode', 'network' );
		echo '<p><label for="ag-network-mode">' . esc_html__( 'Network mode', 'aegivorn-security' ) . '</label> <select id="ag-network-mode" name="network_mode">';
		foreach ( $modes as $value => $label ) {
			echo '<option value="' . esc_attr( $value ) . '" ' . selected( $mode, $value, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select> <button class="button button-primary">' . esc_html__( 'Save network mode', 'aegivorn-security' ) . '</button></p></form><dl class="ag-site-data">';
		echo '<dt>' . esc_html__( 'Next eligible attempt', 'aegivorn-security' ) . '</dt><dd>' . esc_html( $next ) . '</dd>';
		echo '<dt>' . esc_html__( 'WordPress external HTTP policy', 'aegivorn-security' ) . '</dt><dd>' . esc_html( defined( 'WP_HTTP_BLOCK_EXTERNAL' ) && WP_HTTP_BLOCK_EXTERNAL ? __( 'Restricted by WordPress', 'aegivorn-security' ) : __( 'No WordPress-wide block configured', 'aegivorn-security' ) ) . '</dd>';
		echo '<dt>' . esc_html__( 'Server UTC time', 'aegivorn-security' ) . '</dt><dd><time>' . esc_html( gmdate( DATE_ATOM ) ) . '</time></dd>';
		echo '<dt>' . esc_html__( 'WordPress time zone', 'aegivorn-security' ) . '</dt><dd>' . esc_html( wp_timezone_string() ) . '</dd></dl>';
		if ( (int) get_option( 'aegivorn_last_maintenance' ) > time() + MINUTE_IN_SECONDS ) {
			echo '<p>' . esc_html__( 'The last maintenance timestamp is ahead of the current UTC clock. Check the host clock.', 'aegivorn-security' ) . '</p>';
		}
		if ( $mode === 'wordpress' ) {
			$this->button( 'refresh_core', 'network', __( 'Queue checksum download', 'aegivorn-security' ), 0, __( 'Send the installed WordPress version and package locale to WordPress.org.', 'aegivorn-security' ) );
		}
		echo '</section>';
	}

	private function exportCsv(): never {
		$this->log->write( 'runtime', 'aegivorn_download_events_csv', 'info', 'export', get_current_user_id() );
		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="aegivorn-events.csv"' );
		header( 'X-Content-Type-Options: nosniff' );
		$stream = fopen( 'php://output', 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Stream the authorized CSV download.
		if ( is_resource( $stream ) ) {
			fputcsv( $stream, array( 'utc', 'module', 'reason', 'severity', 'outcome' ), ',', '"', '' );
			foreach ( $this->log->recent( PHP_INT_MAX, 500 ) as $event ) {
				$values = array( gmdate( DATE_ATOM, (int) $event['created'] ), $event['module'], $event['reason'], $event['severity'], $event['outcome'] );
				$values = array_map( static fn ( string $value ): string => preg_match( '/^(?:[\x00-\x20]|\xEF\xBB\xBF)*[=+@-]/', $value ) ? "'" . $value : $value, $values );
				fputcsv( $stream, $values, ',', '"', '' );
			}
			fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the response stream.
		}
		exit;
	}

	private function users(): void {
		$findings = ( new WorkspaceData( $this->storage ) )->findingCount( 'users', array( 'Review Account' ) );
		echo '<section class="ag-panel"><div class="ag-panel-header"><h2>' . esc_html__( 'Account scan', 'aegivorn-security' ) . '</h2>';
		$this->startForm( 'start', 'users' );
		echo '<input type="hidden" name="kind" value="users"><button class="button button-primary">' . esc_html__( 'Queue account scan', 'aegivorn-security' ) . '</button></form></div>';
		if ( $findings ) {
			echo '<p>' . esc_html( sprintf( /* translators: %s: number of flagged accounts. */ __( '%s accounts flagged for review in the latest completed scan.', 'aegivorn-security' ), number_format_i18n( $findings['count'] ) ) ) . '</p>';
			echo '<a class="button" href="' . esc_url( $this->url( 'scans', array( 'job' => $findings['job'] ) ) ) . '">' . esc_html__( 'View account findings', 'aegivorn-security' ) . '</a>';
		} else {
			echo '<p>' . esc_html__( 'No completed account scan is available.', 'aegivorn-security' ) . '</p>';
		}
		echo '</section>';
		$quarantineList = ( new AccountQuarantine( $this->log ) )->listQuarantined();
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Account quarantine', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Temporarily block sign-in and revoke active sessions without deleting user content.', 'aegivorn-security' ) . '</p>';
		$this->startForm( 'account_quarantine', 'users' );
		echo '<p><label>' . esc_html__( 'User ID', 'aegivorn-security' ) . ' <input name="user_id" type="number" min="1" required></label> <label>' . esc_html__( 'Reason', 'aegivorn-security' ) . ' <input name="reason" type="text" maxlength="64" value="manual_review"></label></p>';
		echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Quarantine this account and revoke its sessions.', 'aegivorn-security' ) . '</label></p><button class="button">' . esc_html__( 'Quarantine account', 'aegivorn-security' ) . '</button></form>';
		if ( $quarantineList ) {
			$this->tableStart( array( __( 'User ID', 'aegivorn-security' ), __( 'Username', 'aegivorn-security' ), __( 'Reason', 'aegivorn-security' ), __( 'Quarantined (UTC)', 'aegivorn-security' ), __( 'Actions', 'aegivorn-security' ) ) );
			foreach ( $quarantineList as $row ) {
				echo '<tr><td>' . esc_html( (string) $row['user_id'] ) . '</td><td>' . esc_html( $row['user_login'] ) . '</td><td>' . esc_html( $row['reason'] ) . '</td><td>' . esc_html( gmdate( 'Y-m-d H:i', $row['quarantined_at'] ) ) . '</td><td>';
				$this->startForm( 'account_release', 'users', (int) $row['user_id'] );
				echo '<label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm', 'aegivorn-security' ) . '</label> <button class="button">' . esc_html__( 'Release', 'aegivorn-security' ) . '</button></form></td></tr>';
			}
			echo '</tbody></table></div>';
		}
		echo '</section>';
	}

	private function reports( SecurityViews $views ): void {
		$report = $views->report();
		echo '<section class="ag-panel"><div class="ag-panel-header"><h2>' . esc_html__( 'Security activity report', 'aegivorn-security' ) . '</h2><button class="button" type="button" data-ag-print hidden>' . esc_html__( 'Print report', 'aegivorn-security' ) . '</button></div><p>' . esc_html( sprintf( /* translators: %s: number of UTC reporting days. */ __( 'Reporting period: %s UTC calendar days.', 'aegivorn-security' ), number_format_i18n( $report['period_days'] ) ) ) . '</p><div class="ag-metrics">';
		Workspace::metric( __( 'Recorded blocks', 'aegivorn-security' ), $report['activity']['blocked'] === null ? '—' : number_format_i18n( $report['activity']['blocked'] ), '', 'lock', 'violet' );
		Workspace::metric( __( 'Failed logins', 'aegivorn-security' ), $report['activity']['failed'] === null ? '—' : number_format_i18n( $report['activity']['failed'] ), '', 'pulse', 'blue' );
		echo '</div><div class="ag-panel-actions">';
		$this->button( 'export_report', 'reports', __( 'Export security report as JSON', 'aegivorn-security' ) );
		$this->button( 'export_csv', 'reports', __( 'Export latest 500 events as CSV', 'aegivorn-security' ) );
		echo '</div></section>';
	}

	private function modeLabel( string $mode ): string {
		return match ( $mode ) {
			'monitor' => __( 'Monitor only', 'aegivorn-security' ),
			'learning' => __( 'Learning', 'aegivorn-security' ),
			'balanced' => __( 'Balanced', 'aegivorn-security' ),
			'strict' => __( 'Strict', 'aegivorn-security' ),
			'custom' => __( 'Custom', 'aegivorn-security' ),
			default => __( 'Firewall off', 'aegivorn-security' ),
		};
	}

	private function scanLabel( string $kind ): string {
		return match ( $kind ) {
			'files' => __( 'Malware and files', 'aegivorn-security' ),
			'database' => __( 'Database content', 'aegivorn-security' ),
			'users' => __( 'Existing accounts', 'aegivorn-security' ),
			'core' => __( 'Official WordPress core checksums', 'aegivorn-security' ),
			'core_extra' => __( 'Unexpected WordPress core files', 'aegivorn-security' ),
			'plugins' => __( 'Plugin checksums and abandoned status', 'aegivorn-security' ),
			'secrets' => __( 'Sensitive file inventory', 'aegivorn-security' ),
			'advisories' => __( 'Known advisories', 'aegivorn-security' ),
			'baseline' => __( 'Integrity baseline', 'aegivorn-security' ),
			'integrity' => __( 'Compare file integrity', 'aegivorn-security' ),
			default => $kind,
		};
	}

	private function scans(): void {
		$job = absint( Request::input( $_GET, 'job', 20 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only input.
		if ( $job > 0 && $this->jobs->get( $job ) ) {
			$this->report( $job );
			return;
		}
		echo '<section class="aegivorn-panel"><h3>' . esc_html__( 'Queue a read-only scan', 'aegivorn-security' ) . '</h3>';
		$this->startForm( 'start', 'scans' );
		echo '<label for="aegivorn-kind">' . esc_html__( 'Scan type', 'aegivorn-security' ) . '</label> <select id="aegivorn-kind" name="kind">';
		$core = CoreChecksums::cached();
		foreach ( Jobs::TYPES as $kind ) {
			if ( in_array( $kind, array( 'core', 'core_extra' ), true ) && ! $core ) {
				continue;
			}
			if ( $kind === 'integrity' && ! get_option( 'aegivorn_baseline' ) ) {
				continue;
			}
			echo '<option value="' . esc_attr( $kind ) . '">' . esc_html( $this->scanLabel( $kind ) ) . '</option>';
		}
		echo '</select> <button class="button button-primary">' . esc_html__( 'Queue scan', 'aegivorn-security' ) . '</button></form>';
		echo '<p>' . esc_html__( 'One active job is allowed per site. Jobs run through WordPress Cron or WP-CLI. An integrity baseline records local files and their hashes at scan time.', 'aegivorn-security' ) . '</p></section>';
		$recentJobs = $this->jobs->recent();
		$activeJob  = null;
		foreach ( $recentJobs as $candidate ) {
			if ( in_array( $candidate['status'], array( 'queued', 'running' ), true ) ) {
				$activeJob = $candidate;
				break;
			}
		}
		if ( $activeJob !== null ) {
			echo '<section class="ag-panel" data-ag-scan-autotick data-ajax-url="' . esc_url( admin_url( 'admin-ajax.php' ) ) . '" data-nonce="' . esc_attr( wp_create_nonce( 'aegivorn_scan_tick' ) ) . '">';
			echo '<h3>' . esc_html__( 'Scan in progress', 'aegivorn-security' ) . '</h3>';
			echo '<p data-ag-scan-status>' . esc_html( sprintf( /* translators: 1: processed count, 2: skipped count. */ __( 'Running scan batches automatically… Processed: %1$s · Skipped: %2$s', 'aegivorn-security' ), number_format_i18n( (int) $activeJob['processed'] ), number_format_i18n( (int) $activeJob['skipped'] ) ) ) . '</p>';
			echo '</section>';
		}
		echo '<p title="' . esc_attr__( 'Manually process the next batch of files or records immediately instead of waiting for WP-Cron.', 'aegivorn-security' ) . '">';
		$this->button( 'scan_tick', 'scans', __( 'Run one pending scan batch', 'aegivorn-security' ) );
		echo '</p>';
		echo '<section class="aegivorn-panel"><h3>' . esc_html__( 'Official WordPress core checksums', 'aegivorn-security' ) . '</h3>';
		if ( $core ) {
			echo '<p>' . esc_html( $core['release']['version'] . ' · ' . $core['release']['locale'] . ' · ' . gmdate( DATE_ATOM, $core['fetched'] ) ) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'No checksum manifest is cached for the current WordPress release.', 'aegivorn-security' ) . '</p>';
		}
		echo '<p><a class="button" href="' . esc_url( $this->url( 'network' ) ) . '">' . esc_html__( 'Manage checksum downloads', 'aegivorn-security' ) . '</a></p>';
		echo '</section>';
		if ( Workspace::preferences()['ui_mode'] === 'advanced' ) {
			echo '<section class="aegivorn-panel"><h3>' . esc_html__( 'Core and plugin file repair', 'aegivorn-security' ) . '</h3><p>' . esc_html__( 'Restore a modified core or WordPress.org plugin file after verifying its official checksum.', 'aegivorn-security' ) . '</p>';
			$this->startForm( 'core_repair', 'scans' );
			echo '<p><label>' . esc_html__( 'Core relative path', 'aegivorn-security' ) . ' <input name="relative_path" type="text" dir="ltr" maxlength="255" placeholder="wp-includes/version.php" required></label></p>';
			echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Replace core file after checksum verification.', 'aegivorn-security' ) . '</label></p><button class="button">' . esc_html__( 'Repair core file', 'aegivorn-security' ) . '</button></form>';
			$this->startForm( 'plugin_repair', 'scans' );
			echo '<p><label>' . esc_html__( 'Plugin slug', 'aegivorn-security' ) . ' <input name="plugin_slug" type="text" dir="ltr" maxlength="100" required></label> <label>' . esc_html__( 'Version', 'aegivorn-security' ) . ' <input name="plugin_version" type="text" dir="ltr" maxlength="32" required></label> <label>' . esc_html__( 'Relative path', 'aegivorn-security' ) . ' <input name="relative_path" type="text" dir="ltr" maxlength="255" required></label></p>';
			echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Replace plugin file after checksum verification.', 'aegivorn-security' ) . '</label></p><button class="button">' . esc_html__( 'Repair plugin file', 'aegivorn-security' ) . '</button></form></section>';
		}
		$this->tableStart( array( __( 'Scan', 'aegivorn-security' ), __( 'Status', 'aegivorn-security' ), __( 'Processed / skipped', 'aegivorn-security' ), __( 'Updated (UTC)', 'aegivorn-security' ), __( 'Actions', 'aegivorn-security' ) ) );
		foreach ( $recentJobs as $row ) {
			$id = (int) $row['id'];
			echo '<tr><td><a href="' . esc_url( $this->url( 'scans', array( 'job' => $id ) ) ) . '">' . esc_html( '#' . $id . ' ' . $this->scanLabel( $row['kind'] ) ) . '</a></td><td>' . esc_html( ReasonLabels::jobStatus( (string) $row['status'] ) ) . '</td><td>' . esc_html( $row['processed'] . ' / ' . $row['skipped'] ) . '</td><td>' . esc_html( gmdate( 'Y-m-d H:i', (int) $row['updated'] ) ) . '</td><td class="aegivorn-actions">';
			if ( in_array( $row['status'], array( 'queued', 'running', 'paused' ), true ) ) {
				$this->button( $row['status'] === 'paused' ? 'resume' : 'pause', 'scans', $row['status'] === 'paused' ? __( 'Resume', 'aegivorn-security' ) : __( 'Pause', 'aegivorn-security' ), $id );
				$this->button( 'cancel', 'scans', __( 'Cancel', 'aegivorn-security' ), $id );
			}
			if ( $row['kind'] === 'baseline' && $row['status'] === 'completed' ) {
				$this->button( 'pin', 'scans', __( 'Use baseline', 'aegivorn-security' ), $id, __( 'Use this snapshot as the comparison baseline.', 'aegivorn-security' ) );
			}
			echo '</td></tr>';
		}
		echo '</tbody></table></div>';
	}

	private function report( int $job ): void {
		$after  = absint( Request::input( $_GET, 'after', 20 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only input.
		$all    = Request::input( $_GET, 'all', 1 ) === '1'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only input.
		$rows   = $this->jobs->findings( $job, $after, $all );
		$record = $this->jobs->get( $job );
		echo '<p><a href="' . esc_url( $this->url( 'scans' ) ) . '">' . esc_html__( 'Scan history', 'aegivorn-security' ) . '</a> · <a href="' . esc_url(
			$this->url(
				'scans',
				array(
					'job' => $job,
					'all' => $all ? '0' : '1',
				)
			)
		) . '">' . esc_html( $all ? __( 'Show findings only', 'aegivorn-security' ) : __( 'Show all recorded entries', 'aegivorn-security' ) ) . '</a></p>';
		echo '<p>' . esc_html( '#' . $job . ' · ' . $this->scanLabel( $record['kind'] ) . ' · ' . $record['status'] ) . '</p>';
		if ( ! $rows ) {
			echo '<p>' . esc_html__( 'No entries for this view.', 'aegivorn-security' ) . '</p>';
			return;
		}
		$this->tableStart( array( __( 'Target', 'aegivorn-security' ), __( 'Classification', 'aegivorn-security' ), __( 'Evidence', 'aegivorn-security' ) ) );
		foreach ( $rows as $row ) {
			echo '<tr><td><code>' . esc_html( $row['target'] ) . '</code></td><td>' . esc_html( $row['classification'] ) . '</td><td><details><summary>' . esc_html__( 'Evidence', 'aegivorn-security' ) . '</summary><pre>' . esc_html( wp_json_encode( json_decode( $row['details'], true ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) ) . '</pre><code>' . esc_html( $row['digest'] ) . '</code></details>';
			if ( in_array( $record['kind'], array( 'files', 'integrity' ), true ) && $this->quarantine->eligible( $row ) ) {
				$this->button( 'quarantine', 'quarantine', __( 'Quarantine file', 'aegivorn-security' ), (int) $row['id'], __( 'I reviewed this path and verified that an independent backup exists.', 'aegivorn-security' ) );
			}
			if ( $record['kind'] === 'core' && $row['classification'] !== 'Expected' ) {
				$this->startForm( 'core_repair', 'scans' );
				echo '<input type="hidden" name="relative_path" value="' . esc_attr( (string) $row['target'] ) . '"><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm', 'aegivorn-security' ) . '</label> <button class="button">' . esc_html__( 'Repair core file', 'aegivorn-security' ) . '</button></form>';
			}
			if ( $record['kind'] === 'plugins' && $row['classification'] === 'Modified Plugin File' ) {
				$meta = json_decode( (string) $row['details'], true );
				if ( is_array( $meta ) && ! empty( $meta['slug'] ) && ! empty( $meta['version'] ) && ! empty( $meta['path'] ) ) {
					$this->startForm( 'plugin_repair', 'scans' );
					echo '<input type="hidden" name="plugin_slug" value="' . esc_attr( (string) $meta['slug'] ) . '">';
					echo '<input type="hidden" name="plugin_version" value="' . esc_attr( (string) $meta['version'] ) . '">';
					echo '<input type="hidden" name="relative_path" value="' . esc_attr( (string) $meta['path'] ) . '">';
					echo '<label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm', 'aegivorn-security' ) . '</label> <button class="button">' . esc_html__( 'Repair plugin file', 'aegivorn-security' ) . '</button></form>';
				}
			}
			if ( $record['kind'] === 'files' && in_array( $record['status'], array( 'completed', 'limited' ), true ) && FindingReview::eligible( $row ) ) {
				$this->findingReview( $row );
			}
			echo '</td></tr>';
		}
		echo '</tbody></table></div>';
		if ( count( $rows ) === 25 ) {
			echo '<p><a class="button" href="' . esc_url(
				$this->url(
					'scans',
					array(
						'job'   => $job,
						'after' => end( $rows )['id'],
						'all'   => $all ? '1' : '0',
					)
				)
			) . '">' . esc_html__( 'Next results', 'aegivorn-security' ) . '</a></p>';
		}
	}

	private function findingReview( array $row ): void {
		$review = new FindingReview( $this->storage );
		try {
			$state = $review->status( $row );
		} catch ( \RuntimeException ) {
			echo '<p>' . esc_html__( 'Finding review is temporarily unavailable.', 'aegivorn-security' ) . '</p>';
			return;
		}
		$labels = array(
			'new'            => __( 'New finding', 'aegivorn-security' ),
			'reviewing'      => __( 'Under review', 'aegivorn-security' ),
			'confirmed'      => __( 'Confirmed finding', 'aegivorn-security' ),
			'false_positive' => __( 'False positive', 'aegivorn-security' ),
			'ignored'        => __( 'Ignored for 24 hours', 'aegivorn-security' ),
			'reopened'       => __( 'Reopened', 'aegivorn-security' ),
		);
		echo '<p>' . esc_html( $labels[ $state ] ) . '</p>';
		$this->startForm( 'finding_review', 'scans', (int) $row['id'] );
		echo '<label>' . esc_html__( 'Review status', 'aegivorn-security' ) . ' <select name="finding_state">';
		foreach ( FindingReview::STATES as $value ) {
			echo '<option value="' . esc_attr( $value ) . '" ' . selected( $state, $value, false ) . '>' . esc_html( $labels[ $value ] ) . '</option>';
		}
		echo '</select></label> <button class="button">' . esc_html__( 'Save review status', 'aegivorn-security' ) . '</button></form>';
		echo '<details><summary>' . esc_html__( 'Research report', 'aegivorn-security' ) . '</summary><p>' . esc_html__( 'The JSON file contains your selected report type and this SHA-256:', 'aegivorn-security' ) . ' <code dir="ltr">' . esc_html( $row['digest'] ) . '</code></p>';
		$this->startForm( 'export_finding_intel', 'scans', (int) $row['id'] );
		echo '<p><label>' . esc_html__( 'Report type', 'aegivorn-security' ) . ' <select name="report_kind"><option value="possible-malware">' . esc_html__( 'Possible malware', 'aegivorn-security' ) . '</option><option value="false-positive">' . esc_html__( 'False positive', 'aegivorn-security' ) . '</option></select></label></p>';
		echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'I reviewed the report to download.', 'aegivorn-security' ) . '</label></p><button class="button">' . esc_html__( 'Download research report', 'aegivorn-security' ) . '</button></form></details>';
	}

	private function incidents(): void {
		$incidents = new Incidents( $this->storage );
		$id        = absint( Request::input( $_GET, 'incident', 20 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only display.
		if ( $id ) {
			echo '<p><a href="' . esc_url( $this->url( 'incidents' ) ) . '">' . esc_html__( 'Incident list', 'aegivorn-security' ) . '</a></p>';
			$this->eventTable( $incidents->evidence( $id ) );
			return;
		}
		echo '<p>' . esc_html__( 'Aegivorn groups related activity during maintenance. Review the event sequence before deciding how to respond.', 'aegivorn-security' ) . '</p>';
		$this->tableStart( array( __( 'Incident', 'aegivorn-security' ), __( 'Updated (UTC)', 'aegivorn-security' ), __( 'Status', 'aegivorn-security' ) ) );
		foreach ( $incidents->recent() as $row ) {
			echo '<tr><td><a href="' . esc_url( $this->url( 'incidents', array( 'incident' => $row['id'] ) ) ) . '">' . esc_html( '#' . $row['id'] ) . '</a></td><td>' . esc_html( gmdate( DATE_ATOM, (int) $row['last_seen'] ) ) . '</td><td>';
			$this->startForm( 'incident', 'incidents', (int) $row['id'] );
			echo '<label><span class="screen-reader-text">' . esc_html__( 'Incident status', 'aegivorn-security' ) . '</span><select name="status">';
			foreach ( array( 'open', 'investigating', 'contained', 'resolved', 'false_positive', 'archived' ) as $status ) {
				echo '<option value="' . esc_attr( $status ) . '" ' . selected( $row['status'], $status, false ) . '>' . esc_html( $status ) . '</option>';
			}
			echo '</select></label> <button class="button">' . esc_html__( 'Update status', 'aegivorn-security' ) . '</button></form></td></tr>';
		}
		echo '</tbody></table></div>';
	}

	private function events(): void {
		$before = absint( Request::input( $_GET, 'before', 20 ) ) ?: PHP_INT_MAX; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only input.
		$reason = sanitize_key( Request::input( $_GET, 'reason', 64 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only input.
		$ref    = strtolower( Request::input( $_GET, 'reference', 16 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only input.
		echo '<form method="get" class="aegivorn-filter"><input type="hidden" name="page" value="aegivorn-security"><input type="hidden" name="section" value="events">';
		echo '<label for="aegivorn-reason">' . esc_html__( 'Reason code', 'aegivorn-security' ) . '</label> <input id="aegivorn-reason" name="reason" value="' . esc_attr( $reason ) . '"> <label for="ag-event-reference">' . esc_html__( 'Request reference', 'aegivorn-security' ) . '</label> <input id="ag-event-reference" name="reference" dir="ltr" maxlength="16" value="' . esc_attr( $ref ) . '"> <button class="button">' . esc_html__( 'Filter', 'aegivorn-security' ) . '</button></form>';
		$module  = sanitize_key( Request::input( $_GET, 'module', 24 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only log filter.
		$outcome = Request::input( $_GET, 'outcome', 20 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only log filter.
		$period  = Request::input( $_GET, 'days', 2 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only log filter.
		$since   = $period === '' ? 0 : ( intdiv( time(), 86400 ) - SecurityViews::days() + 1 ) * 86400;
		$rows    = $ref !== '' ? $this->log->byReference( $ref ) : $this->log->filter( $before, $reason, $module, $outcome === 'reject' ? 'reject' : '', $since );
		$this->eventTable( $rows );
		if ( $ref === '' && count( $rows ) === 25 ) {
			echo '<p><a class="button" href="' . esc_url(
				$this->url(
					'events',
					array(
						'before'  => end( $rows )['id'],
						'reason'  => $reason,
						'module'  => $module,
						'outcome' => $outcome,
						'days'    => $period,
					)
				)
			) . '">' . esc_html__( 'Older events', 'aegivorn-security' ) . '</a></p>';
		}
		$this->button( 'export_events', 'events', __( 'Export latest 500 events as JSON', 'aegivorn-security' ) );
	}

	private function tableStart( array $columns ): void {
		echo '<div class="aegivorn-table" tabindex="0" role="region" aria-label="' . esc_attr__( 'Data table', 'aegivorn-security' ) . '"><table class="widefat striped"><thead><tr>';
		foreach ( $columns as $column ) {
			echo '<th scope="col">' . esc_html( $column ) . '</th>';
		}
		echo '</tr></thead><tbody>';
	}

	private function eventTable( array $rows ): void {
		if ( ! $rows ) {
			echo '<p>' . esc_html__( 'No recorded events for this view.', 'aegivorn-security' ) . '</p>';
			return;
		}
		$this->tableStart( array( __( 'Time (UTC)', 'aegivorn-security' ), __( 'Module', 'aegivorn-security' ), __( 'Reason', 'aegivorn-security' ), __( 'Severity', 'aegivorn-security' ), __( 'Outcome', 'aegivorn-security' ), __( 'Request reference', 'aegivorn-security' ) ) );
		foreach ( $rows as $row ) {
			$reference = ( $row['reference'] ?? '' ) ?: '—';
			$reason    = (string) $row['reason'];
			echo '<tr><td>' . esc_html( gmdate( 'Y-m-d H:i:s', (int) $row['created'] ) ) . '</td><td>' . esc_html( $row['module'] ) . '</td><td><strong>' . esc_html( ReasonLabels::describe( $reason ) ) . '</strong><br><small><code>' . esc_html( $reason ) . '</code></small></td><td>' . esc_html( $row['severity'] ) . '</td><td>' . esc_html( $row['outcome'] ) . '</td><td><code dir="ltr">' . esc_html( $reference ) . '</code></td></tr>';
		}
		echo '</tbody></table></div>';
	}

	private function quarantine(): void {
		$rows = $this->quarantine->recent();
		if ( ! $rows ) {
			echo '<p>' . esc_html__( 'No file recovery records.', 'aegivorn-security' ) . '</p>';
			return;
		}
		$this->tableStart( array( __( 'File', 'aegivorn-security' ), __( 'Status', 'aegivorn-security' ), __( 'Recovery', 'aegivorn-security' ) ) );
		foreach ( $rows as $row ) {
			echo '<tr><td><code>' . esc_html( $row['target'] ) . '</code><br><code>' . esc_html( $row['digest'] ) . '</code></td><td>' . esc_html( $row['status'] ) . '</td><td>';
			if ( in_array( $row['status'], array( 'stored', 'prepared' ), true ) && ! Settings::safeMode() && ! is_multisite() ) {
				$this->button( 'restore', 'quarantine', __( 'Restore file', 'aegivorn-security' ), (int) $row['id'], __( 'I verified the file and accept that restoring it may reintroduce active code.', 'aegivorn-security' ) );
			}
			echo '</td></tr>';
		}
		echo '</tbody></table></div>';
	}

	private function datasets( array $dataset ): void {
		echo '<div class="ag-metrics">';
		Workspace::metric( __( 'Advisory identifiers', 'aegivorn-security' ), number_format_i18n( count( array_unique( array_column( $dataset['advisories'], 'id' ) ) ) ), __( 'Active dataset', 'aegivorn-security' ), 'alert', 'violet' );
		Workspace::metric( __( 'Affected version ranges', 'aegivorn-security' ), number_format_i18n( count( $dataset['advisories'] ) ), __( 'Exact advisory ranges', 'aegivorn-security' ), 'layers', 'blue' );
		Workspace::metric( __( 'Exact file hashes', 'aegivorn-security' ), number_format_i18n( count( $dataset['hashes'] ) ), __( 'SHA-256 lookup', 'aegivorn-security' ), 'scan', 'green' );
		Workspace::metric( __( 'Disposable email domains', 'aegivorn-security' ), number_format_i18n( count( $dataset['domains'] ) ), __( 'Registration filtering', 'aegivorn-security' ), 'shield', 'amber' );
		echo '</div>';
		$metadata = array(
			'version'      => __( 'Dataset version', 'aegivorn-security' ),
			'source'       => __( 'Source', 'aegivorn-security' ),
			'license'      => __( 'License', 'aegivorn-security' ),
			'date'         => __( 'Dataset date (UTC)', 'aegivorn-security' ),
			'digest'       => __( 'SHA-256', 'aegivorn-security' ),
			'verification' => __( 'Verification', 'aegivorn-security' ),
		);
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Active intelligence release', 'aegivorn-security' ) . '</h2><dl class="ag-site-data">';
		foreach ( $metadata as $key => $label ) {
			echo '<dt>' . esc_html( $label ) . '</dt><dd id="' . esc_attr( 'ag-dataset-' . $key ) . '"><bdi>' . esc_html( (string) $dataset[ $key ] ) . '</bdi></dd>';
		}
		echo '<dt>' . esc_html__( 'Highest accepted version', 'aegivorn-security' ) . '</dt><dd id="ag-dataset-highest">' . esc_html( number_format_i18n( Dataset::highestVersion() ) ) . '</dd>';
		if ( isset( $dataset['signing_key'] ) ) {
			echo '<dt>' . esc_html__( 'Signing key identifier', 'aegivorn-security' ) . '</dt><dd><code dir="ltr">' . esc_html( $dataset['signing_key'] ) . '</code></dd>';
		}
		$feed = GitHubFeed::state();
		echo '<dt>' . esc_html__( 'GitHub feed', 'aegivorn-security' ) . '</dt><dd><bdi>' . esc_html( GitHubFeed::repository() ?: __( 'Not configured', 'aegivorn-security' ) ) . '</bdi></dd>';
		if ( isset( $feed['status'] ) ) {
			echo '<dt>' . esc_html__( 'Latest feed result', 'aegivorn-security' ) . '</dt><dd><bdi>' . esc_html( $feed['status'] ) . '</bdi></dd>';
		}
		echo '</dl><p>' . esc_html__( 'Advisory matches are limited to the exact products and version ranges in the dataset. A report without matches leaves all other products and vulnerabilities unassessed.', 'aegivorn-security' ) . '</p>';
		if ( ! empty( $dataset['untrusted_active_release'] ) ) {
			echo '<p class="aegivorn-warning">' . esc_html__( 'The saved release failed verification with the current keys. The bundled dataset is active.', 'aegivorn-security' ) . '</p>';
		}
		if ( strtotime( $dataset['date'] . ' UTC' ) < time() - 30 * DAY_IN_SECONDS ) {
			echo '<p class="aegivorn-warning">' . esc_html__( 'Dataset is older than 30 days.', 'aegivorn-security' ) . '</p>';
		}
		echo '</section>';
		if ( Dataset::hasTrustedKeys() && extension_loaded( 'sodium' ) ) {
			echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Import an offline release', 'aegivorn-security' ) . '</h2>';
			$this->startForm( 'import_dataset', 'datasets' );
			echo '<p><label for="ag-dataset-file">' . esc_html__( 'Choose a local AGIP file', 'aegivorn-security' ) . '</label> <input type="file" id="ag-dataset-file" name="dataset_file" accept=".agip,.json"></p>';
			echo '<label for="aegivorn-dataset">' . esc_html__( 'Or paste the signed JSON envelope', 'aegivorn-security' ) . '</label><textarea class="large-text code" id="aegivorn-dataset" name="dataset" rows="8" maxlength="700000"></textarea>';
			echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'I reviewed the source and redistribution rights.', 'aegivorn-security' ) . '</label></p>';
			echo '<button class="button button-primary">' . esc_html__( 'Import signed dataset', 'aegivorn-security' ) . '</button> ';
			echo '<button class="button" name="dataset_action" value="preview" formnovalidate>' . esc_html__( 'Download verified preview', 'aegivorn-security' ) . '</button></form></section>';
		} else {
			echo '<p>' . esc_html__( 'Signed import requires Sodium and an administrator-configured Ed25519 public key.', 'aegivorn-security' ) . '</p>';
		}
		if ( Dataset::canRollback() ) {
			echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Dataset recovery', 'aegivorn-security' ) . '</h2>';
			$this->button( 'dataset_rollback', 'datasets', __( 'Restore the previous verified dataset', 'aegivorn-security' ), 0, __( 'Restore the prior dataset and retain the highest accepted version.', 'aegivorn-security' ) );
			echo '</section>';
		}
	}

	private function datasetInput(): string {
		$paste  = Request::input( $_POST, 'dataset', 700000 ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The dispatch entry point checks permissions and the nonce before reading the envelope.
		$upload = $_FILES['dataset_file'] ?? null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification.Missing -- Dispatch validates the nonce. The upload is read only from its verified temporary path.
		if ( ! is_array( $upload ) || ( $upload['error'] ?? null ) === UPLOAD_ERR_NO_FILE ) {
			return $paste;
		}
		$path = $upload['tmp_name'] ?? '';
		if ( trim( $paste ) !== '' || ( $upload['error'] ?? null ) !== UPLOAD_ERR_OK || ! is_string( $path ) || ! is_uploaded_file( $path ) ) {
			return '';
		}
		$bytes = file_get_contents( $path, false, null, 0, 700001 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Read a PHP-managed upload with a fixed size limit and no permanent copy.
		return is_string( $bytes ) ? $bytes : '';
	}

	private function settings( array $settings ): void {
		$tabs         = array(
			'firewall'   => __( 'Firewall & Network', 'aegivorn-security' ),
			'auth'       => __( 'Auth & Accounts', 'aegivorn-security' ),
			'commerce'   => __( 'WooCommerce & Uploads', 'aegivorn-security' ),
			'scans'      => __( 'Scans & Alerts', 'aegivorn-security' ),
			'appearance' => __( 'Appearance & Backup', 'aegivorn-security' ),
		);
		$labels       = array(
			'firewall'                  => array( 'firewall', __( 'Firewall rules', 'aegivorn-security' ), __( 'Evaluates path and query rules on incoming requests.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'firewall_inspect_body'     => array( 'firewall', __( 'Inspect bounded request bodies (POST/PUT/PATCH)', 'aegivorn-security' ), __( 'Checks form and JSON payloads up to 64 KiB for SQLi, XSS, and PHP injection.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
			'verify_crawlers'           => array( 'firewall', __( 'Verify search crawlers via DNS (FCrDNS)', 'aegivorn-security' ), __( 'Blocks spoofed Googlebot/Bingbot/Yandex User-Agents using reverse+forward DNS.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
			'authentication'            => array( 'auth', __( 'Password sign-in and reset rate limits', 'aegivorn-security' ), __( 'Throttles repeated failed logins and password reset bursts per IP.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'lockout_invalid_usernames' => array( 'auth', __( 'Immediately lock out non-existent login usernames', 'aegivorn-security' ), __( 'Blocks the client IP for 15 minutes on login attempts with unknown usernames.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
			'trusted_devices'           => array( 'auth', __( 'Allow users to trust a browser for 30 days in 2FA', 'aegivorn-security' ), __( 'Issues a signed HttpOnly cookie bound to the browser after TOTP verification.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'passkeys'                  => array( 'auth', __( 'Enable passkeys for eligible single-site HTTPS accounts', 'aegivorn-security' ), __( 'Allows WebAuthn biometric or hardware security key sign-in over HTTPS.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'registration_proof'        => array( 'auth', __( 'Require local proof of work or an email code on registration forms', 'aegivorn-security' ), __( 'Blocks automated account spam using self-hosted ALTCHA or email OTP.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
			'registration'              => array( 'auth', __( 'Registration monitoring and rules', 'aegivorn-security' ), __( 'Scores new account signups for disposable emails and bot patterns.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'uploads'                   => array( 'commerce', __( 'Upload guard', 'aegivorn-security' ), __( 'Inspects uploaded files for disguised executables and active markup.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'download_guard'            => array( 'commerce', __( 'Rate-limit and harden WooCommerce file downloads', 'aegivorn-security' ), __( 'Prevents download abuse and adds nosniff/noindex headers.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'checkout_guard'            => array( 'commerce', __( 'Limit repeated checkout submissions (WooCommerce)', 'aegivorn-security' ), __( 'Prevents card-testing bursts on Classic Checkout and Store API.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
			'commerce'                  => array( 'commerce', __( 'WooCommerce activity monitoring', 'aegivorn-security' ), __( 'Logs order, refund, and My Account security events.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'antispam'                  => array( 'commerce', __( 'Comment burst detection', 'aegivorn-security' ), __( 'Detects and limits rapid automated comment submissions.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'outbound'                  => array( 'scans', __( 'Private destination monitoring for WordPress HTTP requests', 'aegivorn-security' ), __( 'Flags outbound WordPress HTTP requests targeting private/loopback IPs.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'monitor_404'               => array( 'scans', __( 'Record repeated frontend 404 requests', 'aegivorn-security' ), __( 'Tracks scanners probing missing PHP or backup paths.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'hardening'                 => array( 'scans', __( 'Response headers and XML-RPC pingback restriction', 'aegivorn-security' ), __( 'Adds security headers and disables XML-RPC pingbacks.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'alerts'                    => array( 'scans', __( 'Send critical activity counts to the WordPress administration email', 'aegivorn-security' ), __( 'Sends periodic summaries when high-severity events occur.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'delete_data'               => array( 'scans', __( 'Delete Aegivorn data, including encrypted quarantine, when uninstalling', 'aegivorn-security' ), __( 'Permanently removes all plugin tables and settings on uninstall.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
		);
		$renderChecks = static function ( string $group ) use ( $labels, $settings ): void {
			foreach ( $labels as $key => [$tabKey, $label, $help, $risk] ) {
				if ( $tabKey !== $group ) {
					continue;
				}
				echo '<p class="ag-setting-item" data-ag-setting-row><label><input type="checkbox" name="' . esc_attr( $key ) . '" value="1" ' . checked( $settings[ $key ], true, false ) . '> <strong>' . esc_html( $label ) . '</strong></label><br><small>[' . esc_html( $risk ) . '] — ' . esc_html( $help ) . '</small></p>';
			}
		};

		echo '<div class="ag-tabs" role="tablist" data-ag-tabs>';
		foreach ( $tabs as $id => $title ) {
			echo '<button type="button" class="ag-tab" role="tab" aria-selected="' . ( $id === 'firewall' ? 'true' : 'false' ) . '" data-ag-tab="' . esc_attr( $id ) . '">' . esc_html( $title ) . '</button>';
		}
		echo '</div>';
		echo '<p><label for="ag-settings-search"><strong>' . esc_html__( 'Search all settings', 'aegivorn-security' ) . '</strong></label><br><input id="ag-settings-search" class="regular-text" type="search" data-ag-settings-search placeholder="' . esc_attr__( 'Filter settings by keyword…', 'aegivorn-security' ) . '"></p>';

		$this->startForm( 'save', 'settings' );

		echo '<section class="aegivorn-panel ag-tab-panel" data-ag-tab-panel="firewall"><h3>' . esc_html( $tabs['firewall'] ) . '</h3>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="aegivorn-mode"><strong>' . esc_html__( 'Protection mode', 'aegivorn-security' ) . '</strong></label> <select name="mode" id="aegivorn-mode">';
		foreach ( array( 'monitor', 'learning', 'balanced', 'strict', 'custom', 'disabled' ) as $mode ) {
			echo '<option value="' . esc_attr( $mode ) . '" ' . selected( $settings['mode'], $mode, false ) . '>' . esc_html( $this->modeLabel( $mode ) ) . '</option>';
		}
		echo '</select></p>';
		$renderChecks( 'firewall' );
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-traffic-mode"><strong>' . esc_html__( 'Traffic recording mode', 'aegivorn-security' ) . '</strong></label> <select id="ag-traffic-mode" name="traffic_mode">';
		foreach ( array(
			'sampled' => __( 'Sampled (25%)', 'aegivorn-security' ),
			'full'    => __( 'Full (100%)', 'aegivorn-security' ),
			'off'     => __( 'Off', 'aegivorn-security' ),
		) as $val => $lbl ) {
			echo '<option value="' . esc_attr( $val ) . '" ' . selected( $settings['traffic_mode'], $val, false ) . '>' . esc_html( $lbl ) . '</option>';
		}
		echo '</select></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-proxy-header"><strong>' . esc_html__( 'Trusted proxy IP header', 'aegivorn-security' ) . '</strong></label> <select id="ag-proxy-header" name="trusted_proxy_header">';
		foreach ( array( 'X-Forwarded-For', 'CF-Connecting-IP', 'X-Real-IP', 'True-Client-IP' ) as $hdr ) {
			echo '<option value="' . esc_attr( $hdr ) . '" ' . selected( $settings['trusted_proxy_header'], $hdr, false ) . '>' . esc_html( $hdr ) . '</option>';
		}
		echo '</select></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-trusted-proxies"><strong>' . esc_html__( 'Trusted proxy CIDRs (one per line)', 'aegivorn-security' ) . '</strong></label><br><textarea class="large-text code" id="ag-trusted-proxies" name="trusted_proxies" rows="2" dir="ltr">' . esc_textarea( (string) $settings['trusted_proxies'] ) . '</textarea></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-country-header"><strong>' . esc_html__( 'Country header (requires trusted proxy)', 'aegivorn-security' ) . '</strong></label> <select id="ag-country-header" name="country_header">';
		foreach ( CountryPolicy::HEADERS as $ch ) {
			echo '<option value="' . esc_attr( $ch ) . '" ' . selected( $settings['country_header'], $ch, false ) . '>' . esc_html( $ch ) . '</option>';
		}
		echo '</select></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-blocked-countries"><strong>' . esc_html__( 'Blocked country ISO codes (comma-separated, e.g. XX,YY)', 'aegivorn-security' ) . '</strong></label><br><input class="regular-text code" id="ag-blocked-countries" name="blocked_countries" type="text" dir="ltr" value="' . esc_attr( (string) $settings['blocked_countries'] ) . '"></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-fw-exceptions"><strong>' . esc_html__( 'Firewall path/rule exceptions (one per line: /path or /path|rule)', 'aegivorn-security' ) . '</strong></label><br><textarea class="large-text code" id="ag-fw-exceptions" name="firewall_exceptions" rows="2" dir="ltr">' . esc_textarea( (string) $settings['firewall_exceptions'] ) . '</textarea></p>';
		echo '</section>';

		echo '<section class="aegivorn-panel ag-tab-panel" data-ag-tab-panel="auth"><h3>' . esc_html( $tabs['auth'] ) . '</h3>';
		$renderChecks( 'auth' );
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-2fa-roles"><strong>' . esc_html__( 'Enforce 2FA for roles (comma-separated, e.g. administrator,editor)', 'aegivorn-security' ) . '</strong></label><br><input class="regular-text code" id="ag-2fa-roles" name="enforce_2fa_roles" type="text" dir="ltr" value="' . esc_attr( (string) $settings['enforce_2fa_roles'] ) . '"></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-2fa-grace"><strong>' . esc_html__( '2FA enforcement grace period (days, 0–30)', 'aegivorn-security' ) . '</strong></label> <input id="ag-2fa-grace" name="enforce_2fa_grace_days" type="number" min="0" max="30" value="' . esc_attr( (string) $settings['enforce_2fa_grace_days'] ) . '"></p>';
		echo '</section>';

		echo '<section class="aegivorn-panel ag-tab-panel" data-ag-tab-panel="commerce"><h3>' . esc_html( $tabs['commerce'] ) . '</h3>';
		$renderChecks( 'commerce' );
		echo '</section>';

		echo '<section class="aegivorn-panel ag-tab-panel" data-ag-tab-panel="scans"><h3>' . esc_html( $tabs['scans'] ) . '</h3>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="aegivorn-retention"><strong>' . esc_html__( 'Log and scan retention in days', 'aegivorn-security' ) . '</strong></label> <input type="number" id="aegivorn-retention" name="retention" min="7" max="90" value="' . esc_attr( (string) $settings['retention'] ) . '"></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-scan-profile"><strong>' . esc_html__( 'Scan worker profile', 'aegivorn-security' ) . '</strong></label> <select name="scan_profile" id="ag-scan-profile">';
		$profiles = array(
			'adaptive' => __( 'Adaptive', 'aegivorn-security' ),
			'low'      => __( 'Low resource', 'aegivorn-security' ),
			'balanced' => __( 'Balanced', 'aegivorn-security' ),
			'high'     => __( 'High performance', 'aegivorn-security' ),
		);
		foreach ( $profiles as $key => $label ) {
			echo '<option value="' . esc_attr( $key ) . '" ' . selected( $settings['scan_profile'], $key, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select></p>';
		$renderChecks( 'scans' );
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-webhook-url"><strong>' . esc_html__( 'Alert webhook URL (HTTPS only, Slack/Telegram/custom)', 'aegivorn-security' ) . '</strong></label><br><input class="regular-text code" id="ag-webhook-url" name="alert_webhook_url" type="url" dir="ltr" value="' . esc_attr( (string) $settings['alert_webhook_url'] ) . '"></p>';
		echo '</section>';

		echo '<p><button class="button button-primary">' . esc_html__( 'Save settings', 'aegivorn-security' ) . '</button></p></form>';

		echo '<div class="ag-tab-panel" data-ag-tab-panel="appearance">';
		$this->appearance();
		echo '<section class="aegivorn-panel"><h3>' . esc_html__( 'Configuration and sessions', 'aegivorn-security' ) . '</h3>';
		$this->button( 'export_settings', 'settings', __( 'Export settings', 'aegivorn-security' ) );
		$this->startForm( 'import_settings', 'settings' );
		echo '<p><label for="aegivorn-configuration">' . esc_html__( 'Import exported configuration JSON', 'aegivorn-security' ) . '</label></p><textarea class="large-text code" id="aegivorn-configuration" name="configuration" rows="5" maxlength="4096" required></textarea>';
		echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Apply the validated settings on this site.', 'aegivorn-security' ) . '</label></p><button class="button">' . esc_html__( 'Import settings', 'aegivorn-security' ) . '</button></form>';
		$this->button( 'restore_defaults', 'settings', __( 'Restore protection defaults', 'aegivorn-security' ), 0, __( 'Restore the default protection settings for this site.', 'aegivorn-security' ) );
		if ( is_array( get_option( 'aegivorn_previous_settings' ) ) ) {
			$this->button( 'rollback', 'settings', __( 'Roll back settings', 'aegivorn-security' ), 0, __( 'Apply the previous saved settings.', 'aegivorn-security' ) );
		}
		if ( (int) get_option( 'aegivorn_lockdown' ) > time() ) {
			$this->button( 'unlock', 'settings', __( 'Resume public registration', 'aegivorn-security' ) );
		} elseif ( $settings['registration'] && ! Settings::safeMode() ) {
			$this->button( 'lockdown', 'settings', __( 'Pause public registration for one hour', 'aegivorn-security' ), 0, __( 'Pause WordPress and WooCommerce My Account registration. Checkout keeps operating.', 'aegivorn-security' ) );
		}
		$this->button( 'revoke', 'settings', __( 'Revoke other sessions', 'aegivorn-security' ), 0, __( 'Sign out my other WordPress sessions.', 'aegivorn-security' ) );
		echo '</section></div>';
	}

	private function appearance(): void {
		$preferences = Workspace::preferences();
		$fields      = array(
			'layout'  => array(
				__( 'Layout', 'aegivorn-security' ),
				array(
					'workspace' => __( 'Full workspace', 'aegivorn-security' ),
					'native'    => __( 'WordPress admin', 'aegivorn-security' ),
				),
			),
			'theme'   => array(
				__( 'Theme', 'aegivorn-security' ),
				array(
					'light'    => __( 'Light', 'aegivorn-security' ),
					'dark'     => __( 'Dark', 'aegivorn-security' ),
					'system'   => __( 'System', 'aegivorn-security' ),
					'contrast' => __( 'High contrast', 'aegivorn-security' ),
				),
			),
			'density' => array(
				__( 'Density', 'aegivorn-security' ),
				array(
					'comfortable' => __( 'Comfortable', 'aegivorn-security' ),
					'compact'     => __( 'Compact', 'aegivorn-security' ),
				),
			),
			'motion'  => array(
				__( 'Motion', 'aegivorn-security' ),
				array(
					'system'  => __( 'System preference', 'aegivorn-security' ),
					'reduced' => __( 'Reduced motion', 'aegivorn-security' ),
				),
			),
			'locale'  => array(
				__( 'Panel language', 'aegivorn-security' ),
				Workspace::LOCALES,
			),
		);
		echo '<section class="aegivorn-panel"><h3>' . esc_html__( 'Workspace appearance', 'aegivorn-security' ) . '</h3>';
		$this->startForm( 'appearance', 'settings' );
		echo '<div class="ag-filter-controls">';
		foreach ( $fields as $key => [$label, $options] ) {
			echo '<label>' . esc_html( $label ) . ' <select name="' . esc_attr( $key ) . '">';
			foreach ( $options as $value => $text ) {
				echo '<option value="' . esc_attr( $value ) . '" ' . selected( $preferences[ $key ], $value, false ) . '>' . esc_html( $text ) . '</option>';
			}
			echo '</select></label>';
		}
		echo '</div><button class="button button-primary">' . esc_html__( 'Save appearance', 'aegivorn-security' ) . '</button></form></section>';
	}

	private function diagnostics(): array {
		$db           = $this->storage->db;
		$values       = wp_autoload_values_to_autoload();
		$placeholders = implode( ',', array_fill( 0, count( $values ), '%s' ) );
		$autoload     = $values ? $db->get_var(
			$db->prepare(
				"SELECT COALESCE(SUM(OCTET_LENGTH(option_value)),0) FROM %i WHERE autoload IN ($placeholders)",
				array_merge( array( $db->options ), $values )
			)
		) : null;
		$registration = Settings::get()['registration'];
		$disk         = function_exists( 'disk_free_space' ) && is_readable( ABSPATH ) ? disk_free_space( ABSPATH ) : false;
		return array(
			'WordPress'                                    => get_bloginfo( 'version' ),
			'PHP'                                          => PHP_VERSION,
			'WooCommerce'                                  => defined( 'WC_VERSION' ) ? WC_VERSION : __( 'Inactive', 'aegivorn-security' ),
			'HTTPS'                                        => is_ssl() ? __( 'Detected', 'aegivorn-security' ) : __( 'Unavailable for this request', 'aegivorn-security' ),
			'Sodium'                                       => extension_loaded( 'sodium' ) ? __( 'Available', 'aegivorn-security' ) : __( 'Unavailable', 'aegivorn-security' ),
			'Object cache'                                 => wp_using_ext_object_cache() ? __( 'External cache active', 'aegivorn-security' ) : __( 'WordPress default', 'aegivorn-security' ),
			'Available bytes on the WordPress volume'      => $disk === false ? __( 'Unavailable', 'aegivorn-security' ) : size_format( $disk ),
			'Schema'                                       => (int) get_option( 'aegivorn_schema' ) . ' / ' . Schema::VERSION,
			'Autoloaded option bytes'                      => $autoload ?? __( 'Unavailable', 'aegivorn-security' ),
			'Last maintenance (UTC)'                       => get_option( 'aegivorn_last_maintenance' ) ? gmdate( DATE_ATOM, (int) get_option( 'aegivorn_last_maintenance' ) ) : __( 'No run recorded', 'aegivorn-security' ),
			'Firewall coverage'                            => __( 'WordPress init; selected URL inputs', 'aegivorn-security' ),
			'Core and WooCommerce My Account registration' => $registration ? __( 'Pre-creation validation hook', 'aegivorn-security' ) : __( 'Disabled', 'aegivorn-security' ),
			'Checkout Blocks, Classic Checkout and Store API registration' => $registration ? __( 'Account creation monitored after the fact', 'aegivorn-security' ) : __( 'Disabled', 'aegivorn-security' ),
			'Other registration providers'                 => __( 'Provider compatibility unknown', 'aegivorn-security' ),
			'Passkeys'                                     => ( Settings::get()['passkeys'] && Passkeys::available() ? __( 'Available', 'aegivorn-security' ) : __( 'Unavailable', 'aegivorn-security' ) ),
		);
	}

	public function ajaxScanTick(): void {
		if ( ! $this->allowed() ) {
			wp_send_json_error( array( 'message' => 'forbidden' ), 403 );
		}
		check_ajax_referer( 'aegivorn_scan_tick', 'nonce' );
		$progressed = $this->jobs->tick();
		$recent     = $this->jobs->recent();
		$latest     = $recent[0] ?? null;
		$active     = is_array( $latest ) && in_array( $latest['status'], array( 'queued', 'running' ), true );
		wp_send_json_success(
			array(
				'progressed' => $progressed,
				'active'     => $active,
				'processed'  => is_array( $latest ) ? (int) $latest['processed'] : 0,
				'skipped'    => is_array( $latest ) ? (int) $latest['skipped'] : 0,
				'status'     => is_array( $latest ) ? ReasonLabels::jobStatus( (string) $latest['status'] ) : '',
			)
		);
	}

	private function renderDiagnostics(): void {
		$this->tableStart( array( __( 'Check', 'aegivorn-security' ), __( 'Observed state', 'aegivorn-security' ) ) );
		foreach ( $this->diagnostics() as $key => $value ) {
			echo '<tr><th scope="row">' . esc_html( $key ) . '</th><td>' . esc_html( (string) $value ) . '</td></tr>';
		}
		echo '</tbody></table></div><p>';
		$this->button( 'export_diagnostics', 'diagnostics', __( 'Export diagnostics', 'aegivorn-security' ) );
		echo '</p>';
	}
}
