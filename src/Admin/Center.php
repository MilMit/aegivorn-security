<?php

namespace Aegivorn\Security\Admin;

use Aegivorn\Security\Network\SecurityMail;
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
use Aegivorn\Security\Firewall\PatternRules;
use Aegivorn\Security\Firewall\Traffic;
use Aegivorn\Security\Firewall\XmlRpc;
use Aegivorn\Security\Http\IpIntel;
use Aegivorn\Security\Http\Request;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Modules\AccountQuarantine;
use Aegivorn\Security\Modules\Dataset;
use Aegivorn\Security\Modules\Firewall;
use Aegivorn\Security\Modules\IdentityRisk;
use Aegivorn\Security\Modules\IdentityVerification;
use Aegivorn\Security\Modules\Incidents;
use Aegivorn\Security\Modules\Quarantine;
use Aegivorn\Security\Modules\Passkeys;
use Aegivorn\Security\Network\AlertDelivery;
use Aegivorn\Security\Network\ChecksumRefresh;
use Aegivorn\Security\Network\GitHubFeed;
use Aegivorn\Security\Network\ThreatIpFeed;
use Aegivorn\Security\Network\Whois;
use Aegivorn\Security\Scan\CoreRepair;
use Aegivorn\Security\Scan\Jobs;
use Aegivorn\Security\Scan\FindingReview;
use Aegivorn\Security\Scan\CoreChecksums;
use Aegivorn\Security\Scan\PluginRepair;
use Aegivorn\Security\Scan\SiteHealthAudit;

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
					$cssPath = dirname( AEGIVORN_FILE ) . '/assets/css/center.css';
					$jsPath  = dirname( AEGIVORN_FILE ) . '/assets/js/workspace.js';
					wp_enqueue_style( 'aegivorn-security-center', plugins_url( 'assets/css/center.css', AEGIVORN_FILE ), array(), AEGIVORN_VERSION . '.' . ( is_file( $cssPath ) ? (string) filemtime( $cssPath ) : '0' ) );
					wp_enqueue_script( 'aegivorn-workspace', plugins_url( 'assets/js/workspace.js', AEGIVORN_FILE ), array(), AEGIVORN_VERSION . '.' . ( is_file( $jsPath ) ? (string) filemtime( $jsPath ) : '0' ), true );
				}
			}
		);
		add_action( 'admin_post_aegivorn_action', array( $this, 'dispatch' ) );
		add_action( 'wp_ajax_aegivorn_scan_tick', array( $this, 'ajaxScanTick' ) );
		add_action( 'wp_ajax_aegivorn_cleanup_batch', array( $this, 'ajaxCleanupBatch' ) );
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
			$icon = plugins_url( 'assets/icon-256x256.png', AEGIVORN_FILE );
			$hook = add_menu_page( __( 'Aegivorn Security Center', 'aegivorn-security' ), __( 'Aegivorn Security', 'aegivorn-security' ), 'manage_options', self::SLUG, array( $this, 'page' ), $icon, 66 );
			add_action(
				'admin_head',
				static function (): void {
					echo '<style>#adminmenu #toplevel_page_' . esc_attr( self::SLUG ) . ' .wp-menu-image img{width:20px!important;height:20px!important;padding:7px 0 0!important;opacity:1!important;object-fit:cover;border-radius:4px}</style>';
				}
			);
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
		if ( $operation === 'import_dataset' ) {
			$datasetAction = Request::input( $_POST, 'dataset_action', 25 );
			if ( $datasetAction === 'preview' ) {
				$operation = 'preview_dataset';
			} elseif ( $datasetAction === 'stage' ) {
				$operation = 'stage_dataset';
			} elseif ( $datasetAction === 'activate_staged' ) {
				$operation = 'activate_staged_dataset';
			}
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
					if ( $ok ) {
						$return = array( 'tab' => 'runs' );
					} elseif ( $this->jobs->lastError() !== '' ) {
						$this->redirectResult( $section, false, array( 'aegivorn_reason' => $this->jobs->lastError() ) );
					}
					break;
				case 'scan_tick':
					$ok     = $this->jobs->tick( true );
					$return = array( 'tab' => 'runs' );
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
					$settingsTab = Request::input( $_POST, 'settings_tab', 20 );
					$curSettings = Settings::get();
					if ( $settingsTab === 'traffic' ) {
						$next = array(
							'traffic_ignore_users' => Request::input( $_POST, 'traffic_ignore_users', 1 ) === '1',
							'traffic_ignore_ips'   => Request::input( $_POST, 'traffic_ignore_ips', 2048 ),
							'traffic_ignore_ua'    => Request::input( $_POST, 'traffic_ignore_ua', 2048 ),
						);
						$ok   = $this->storage->synchronized( 'configuration', static fn () => Settings::save( array_replace( $curSettings, $next ) ) );
						$this->redirectResult( 'traffic', $ok, array( 'tab' => 'settings' ) );
					}
					$next = array(
						'mode'         => Request::input( $_POST, 'mode', 20 ),
						'retention'    => Request::input( $_POST, 'retention', 3 ),
						'scan_profile' => Request::input( $_POST, 'scan_profile', 12 ),
					);
					foreach ( Settings::DEFAULTS as $key => $default ) {
						if ( is_bool( $default ) && $key !== 'traffic_ignore_users' ) {
							$next[ $key ] = Request::input( $_POST, $key, 1 ) === '1';
						}
					}
					foreach ( array( 'enforce_2fa_roles', 'alert_events', 'whitelisted_services', 'blocked_countries' ) as $multiKey ) {
						// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce already verified in dispatch().
						if ( isset( $_POST[ $multiKey . '_present' ] ) ) {
							// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce already verified in dispatch().
							$picked            = isset( $_POST[ $multiKey . '_arr' ] ) && is_array( $_POST[ $multiKey . '_arr' ] ) ? array_map( 'sanitize_key', wp_unslash( $_POST[ $multiKey . '_arr' ] ) ) : array();
							$extraRaw          = Request::input( $_POST, $multiKey . '_extra', 512 );
							$extra             = $extraRaw !== '' ? ( preg_split( '/[\r\n,\s]+/', $extraRaw, -1, PREG_SPLIT_NO_EMPTY ) ?: array() ) : array();
							$merged            = array_values( array_unique( array_filter( array_merge( $picked, $extra ) ) ) );
							$next[ $multiKey ] = $multiKey === 'blocked_countries'
								? strtoupper( implode( ',', $merged ) )
								: strtolower( implode( ',', $merged ) );
						}
					}
					foreach ( array(
						'trusted_proxies'           => 2048,
						'trusted_proxy_header'      => 32,
						'firewall_exceptions'       => 4096,
						'blocked_countries'         => 1024,
						'country_header'            => 32,
						'traffic_mode'              => 16,
						'enforce_2fa_roles'         => 256,
						'enforce_2fa_grace_days'    => 4,
						'scheduled_scan'            => 16,
						'auto_spam_cleanup'         => 16,
						'auto_spam_cleanup_days'    => 3,
						'auto_block_threshold'      => 4,
						'blocked_username_keywords' => 2048,
						'alert_webhook_url'         => 512,
						'waf_allowlist_ips'         => 2048,
						'human_rate_limit'          => 4,
						'crawler_rate_limit'        => 4,
						'rate_limit_action'         => 16,
						'scan_sensitivity'          => 16,
						'alert_events'              => 1024,
						'login_user_blacklist'      => 2048,
						'login_max_failures'        => 3,
						'login_max_forgot'          => 2,
						'login_fail_window_mins'    => 2,
						'login_lockout_mins'        => 4,
						'banned_urls'               => 2048,
						'block_custom_text'         => 500,
						'country_block_redirect'    => 512,
						'allowed_404s'              => 2048,
						'human_404_limit'           => 3,
						'crawler_404_limit'         => 3,
						'whitelisted_services'      => 128,
						'scan_exclude'              => 2048,
						'alert_emails'              => 1024,
						'alert_max_hourly'          => 3,
						'traffic_ignore_ips'        => 2048,
						'traffic_ignore_ua'         => 2048,
						'abuseipdb_api_key'         => 128,
						'abuseipdb_min_confidence'  => 3,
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
				case 'stage_dataset':
					$bytes   = $this->datasetInput();
					$preview = Dataset::preview( $bytes );
					if ( is_array( $preview ) ) {
						set_transient(
							'aegivorn_staged_dataset_' . get_current_user_id(),
							array(
								'bytes'   => $bytes,
								'preview' => $preview,
							),
							900
						);
						$ok = true;
					}
					break;
				case 'activate_staged_dataset':
					$staged = get_transient( 'aegivorn_staged_dataset_' . get_current_user_id() );
					$bytes  = is_array( $staged ) && is_string( $staged['bytes'] ?? null ) ? $staged['bytes'] : '';
					$ok     = $confirmed && $bytes !== '' && $this->storage->synchronized( 'dataset', static fn () => Dataset::import( $bytes ) );
					if ( $ok ) {
						delete_transient( 'aegivorn_staged_dataset_' . get_current_user_id() );
					}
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
				case 'bulk_incidents':
					$bulkStatus = Request::input( $_POST, 'bulk_status', 20 );
					// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce already verified in dispatch().
					$incIds  = isset( $_POST['incident_ids'] ) && is_array( $_POST['incident_ids'] ) ? array_map( 'absint', wp_unslash( $_POST['incident_ids'] ) ) : array();
					$incIds  = array_values( array_filter( array_unique( $incIds ) ) );
					$incRepo = new Incidents( $this->storage );
					$notes   = get_option( 'aegivorn_incident_notes', array() );
					$notes   = is_array( $notes ) ? $notes : array();
					$actor   = wp_get_current_user()->user_login ?: (string) get_current_user_id();
					$updated = 0;
					foreach ( $incIds as $iid ) {
						if ( $incRepo->update( $iid, $bulkStatus ) ) {
							++$updated;
							$cur              = is_array( $notes[ $iid ] ?? null ) ? $notes[ $iid ] : array( 'history' => array() );
							$cur['history'][] = array(
								'time'   => time(),
								'actor'  => $actor,
								'status' => $bulkStatus,
								'note'   => 'bulk',
							);
							$cur['history']   = array_slice( $cur['history'], -20 );
							$notes[ $iid ]    = $cur;
						}
					}
					if ( $updated > 0 ) {
						update_option( 'aegivorn_incident_notes', $notes, false );
						$ok = true;
					}
					break;
				case 'incident':
					$newStatus = Request::input( $_POST, 'status', 20 );
					$ok        = ( new Incidents( $this->storage ) )->update( $target, $newStatus );
					if ( $ok ) {
						$owner = Request::input( $_POST, 'incident_owner', 64 );
						$note  = Request::input( $_POST, 'incident_note', 240 );
						$notes = get_option( 'aegivorn_incident_notes', array() );
						$notes = is_array( $notes ) ? $notes : array();
						$cur   = is_array( $notes[ $target ] ?? null ) ? $notes[ $target ] : array( 'history' => array() );
						if ( $owner !== '' ) {
							$cur['owner'] = $owner;
						}
						if ( $note !== '' ) {
							$cur['note'] = $note;
						}
						$actor            = wp_get_current_user()->user_login ?: (string) get_current_user_id();
						$cur['history'][] = array(
							'time'   => time(),
							'actor'  => $actor,
							'status' => $newStatus,
							'note'   => $note,
						);
						$cur['history']   = array_slice( $cur['history'], -20 );
						$notes[ $target ] = $cur;
						update_option( 'aegivorn_incident_notes', $notes, false );
					}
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
					$this->download( 'events', $this->log->query( $this->eventFiltersFromRequest( $_POST, 500 ) ) );
					break;
				case 'export_events_csv':
					$this->downloadCsv( 'events', $this->log->query( $this->eventFiltersFromRequest( $_POST, 500 ) ) );
					break;
				case 'event_block_ip':
					$ip      = Request::input( $_POST, 'ip', 45 );
					$minutes = (int) Request::input( $_POST, 'minutes', 10 );
					$minutes = in_array( $minutes, NetworkRules::DURATIONS, true ) ? $minutes : 1440;
					$ok      = $ip !== '' && filter_var( $ip, FILTER_VALIDATE_IP ) !== false && NetworkRules::blockIp( $ip, $minutes ) !== '';
					break;
				case 'event_allowlist_ip':
					$ip = Request::input( $_POST, 'ip', 45 );
					if ( $ip !== '' && filter_var( $ip, FILTER_VALIDATE_IP ) !== false ) {
						$cur   = Settings::get();
						$list  = trim( (string) ( $cur['admin_ip_allowlist'] ?? '' ) );
						$lines = $list !== '' ? preg_split( '/[\r\n,]+/', $list, -1, PREG_SPLIT_NO_EMPTY ) : array();
						if ( ! in_array( $ip, $lines, true ) ) {
							$lines[] = $ip;
						}
						$networks = Settings::parseAdminNetworks( implode( "\n", $lines ) );
						$ok       = is_string( $networks ) && $this->storage->synchronized( 'configuration', static fn () => Settings::save( array_replace( Settings::get(), array( 'admin_ip_allowlist' => $networks ) ) ) );
					}
					break;
				case 'event_bulk_block_ips':
					$rawIps     = isset( $_POST['ips'] ) && is_array( $_POST['ips'] ) ? array_slice(
						array_map(
							static fn ( mixed $ip ): string => is_string( $ip ) ? sanitize_text_field( $ip ) : '',
							wp_unslash( $_POST['ips'] ) // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Each value is type-checked, sanitized, and IP-validated below.
						),
						0,
						25
					) : array();
					$blockedAny = false;
					foreach ( $rawIps as $candidateIp ) {
						if ( is_string( $candidateIp ) && filter_var( $candidateIp, FILTER_VALIDATE_IP ) !== false ) {
							if ( NetworkRules::blockIp( $candidateIp, 1440 ) !== '' ) {
								$blockedAny = true;
							}
						}
					}
					$ok = $blockedAny;
					break;
				case 'firewall_ip_note':
					$ip   = Request::input( $_POST, 'ip', 45 );
					$note = sanitize_text_field( Request::input( $_POST, 'note', 140 ) );
					if ( $ip !== '' && filter_var( $ip, FILTER_VALIDATE_IP ) !== false ) {
						$notes = get_option( 'aegivorn_ip_notes', array() );
						$notes = is_array( $notes ) ? $notes : array();
						if ( $note === '' ) {
							unset( $notes[ $ip ] );
						} else {
							$notes[ $ip ] = $note;
						}
						$ok = update_option( 'aegivorn_ip_notes', array_slice( $notes, -100, 100, true ), false );
					}
					break;
				case 'send_executive_digest':
					$settings = Settings::get();
					$counts   = $this->log->counts( 7 );
					$summary  = sprintf(
						"Aegivorn Executive Security Digest (%s)\n7-Day Events: %d | Blocked: %d | Firewall: %d | Auth: %d",
						home_url(),
						(int) ( $counts['total'] ?? 0 ),
						(int) ( $counts['blocked'] ?? 0 ),
						(int) ( $counts['firewall'] ?? 0 ),
						(int) ( $counts['authentication'] ?? 0 )
					);
					$sentMail = function_exists( 'wp_mail' ) && SecurityMail::send( AlertDelivery::recipients( $settings ), __( 'Aegivorn Executive Security Digest', 'aegivorn-security' ), $summary );
					$webhook  = is_string( $settings['alert_webhook_url'] ?? null ) ? $settings['alert_webhook_url'] : '';
					if ( $webhook !== '' ) {
						AlertDelivery::sendWebhook(
							$webhook,
							array(
								'type' => 'executive_digest',
								'site' => home_url(),
								'text' => $summary,
							)
						);
					}
					$ok = $sentMail || $webhook !== '';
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
				case 'htaccess_ip_sync_toggle':
					$cur    = Settings::get();
					$enable = empty( $cur['htaccess_ip_sync'] );
					$ok     = $this->storage->synchronized( 'configuration', static fn () => Settings::save( array_replace( Settings::get(), array( 'htaccess_ip_sync' => $enable ) ) ) );
					if ( $ok ) {
						ServerRules::syncIpBlocks( $enable );
					}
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
						$scanQueued = 'skipped';
						if ( Request::input( $_POST, 'queue_baseline', 1 ) === '1' ) {
							$scanQueued = $this->jobs->start( 'baseline' ) > 0 ? 'queued' : ( $this->jobs->lastError() ?: 'failed' );
						}
						$this->redirectResult( 'overview', true, array( 'aegivorn_scan_queued' => $scanQueued ) );
					}
					break;
				case 'quick_firewall_mode':
					$mode = Request::input( $_POST, 'mode', 16 );
					if ( in_array( $mode, array( 'monitor', 'balanced', 'strict', 'disabled' ), true ) ) {
						$ok = $this->storage->synchronized( 'configuration', static fn () => Settings::save( array_replace( Settings::get(), array( 'mode' => $mode ) ) ) );
					}
					break;
				case 'test_email':
					$adminEmail = (string) get_option( 'admin_email' );
					$ok         = is_email( $adminEmail ) && SecurityMail::send( $adminEmail, __( 'Aegivorn Security test email', 'aegivorn-security' ), __( 'This is a test message from Aegivorn Security confirming WordPress mail delivery.', 'aegivorn-security' ) );
					break;
				case 'test_webhook':
					$hookUrl = (string) ( Settings::get()['alert_webhook_url'] ?? '' );
					$ok      = $hookUrl !== '' && AlertDelivery::sendWebhook(
						$hookUrl,
						array(
							'source'  => 'aegivorn-security',
							'event'   => 'webhook_test',
							'site'    => get_bloginfo( 'name' ),
							'message' => __( 'Aegivorn Security webhook test message.', 'aegivorn-security' ),
						)
					);
					break;
				case 'apply_learned_exceptions':
					$learned = get_option( 'aegivorn_learned_exceptions', array() );
					if ( is_array( $learned ) && $learned !== array() ) {
						$cur      = Settings::get();
						$existing = array_filter( preg_split( '/\R+/', (string) $cur['firewall_exceptions'] ) ?: array() );
						$merged   = implode( "\n", array_values( array_unique( array_merge( $existing, $learned ) ) ) );
						$ok       = $this->storage->synchronized( 'configuration', static fn () => Settings::save( array_replace( $cur, array( 'firewall_exceptions' => $merged ) ) ) );
						if ( $ok ) {
							delete_option( 'aegivorn_learned_exceptions' );
						}
					}
					break;
				case 'clear_learned_exceptions':
					$ok = delete_option( 'aegivorn_learned_exceptions' );
					break;
				case 'allowlist_event_rule':
					$rule = sanitize_key( Request::input( $_POST, 'rule', 64 ) );
					if ( $confirmed && str_starts_with( $rule, 'waf_' ) ) {
						$cur    = Settings::get();
						$shadow = array_values( array_unique( array_merge( $cur['firewall_shadow'], array( $rule ) ) ) );
						$ok     = $this->storage->synchronized( 'configuration', static fn () => Settings::save( array_replace( $cur, array( 'firewall_shadow' => $shadow ) ) ) );
					}
					break;
				case 'force_logout_user':
					if ( $confirmed && $target > 0 && $target !== get_current_user_id() ) {
						\WP_Session_Tokens::get_instance( $target )->destroy_all();
						$ok = true;
					}
					break;
				case 'bulk_quarantine_spam_users':
				case 'bulk_delete_spam_users':
					$deleteConfirmed = $operation !== 'bulk_delete_spam_users' || Request::input( $_POST, 'confirm_delete_permanent', 1 ) === '1'; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked alongside startForm nonce.
					if ( $confirmed && $deleteConfirmed ) {
						// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked alongside startForm nonce.
						$submitted   = isset( $_POST['spam_user_ids'] ) && is_array( $_POST['spam_user_ids'] ) ? array_map( 'absint', wp_unslash( $_POST['spam_user_ids'] ) ) : array();
						$submitted   = array_values( array_filter( array_unique( $submitted ) ) );
						$aq          = new AccountQuarantine( $this->log );
						$count       = 0;
						$keywords    = (string) ( Settings::get()['blocked_username_keywords'] ?? '' );
						$domains     = Dataset::get()['domains'];
						$userInclude = ABSPATH . 'wp-admin/includes/user.php';
						if ( $operation === 'bulk_delete_spam_users' && ! function_exists( 'wp_delete_user' ) && is_file( $userInclude ) ) {
							// @phpstan-ignore requireOnce.fileNotFound
							require_once $userInclude;
						}
						foreach ( $submitted as $sid ) {
							$uObj = get_userdata( $sid );
							if ( ! $uObj instanceof \WP_User ) {
								continue;
							}
							$risk       = IdentityRisk::evaluate( (string) $uObj->user_login, (string) $uObj->user_email, $domains, $keywords );
							$orderCount = AccountQuarantine::orderCountOrNull( $sid );
							if ( ! AccountQuarantine::canCleanupUser( user_can( $sid, 'manage_options' ), $sid === get_current_user_id(), $risk['score'], $orderCount, $operation === 'bulk_delete_spam_users' ) ) {
								continue;
							}
							if ( $operation === 'bulk_quarantine_spam_users' ) {
								if ( $aq->quarantine( $sid, 'bulk_spam_cleanup', get_current_user_id() ) ) {
									++$count;
								}
							} elseif ( wp_delete_user( $sid ) ) {
								++$count;
							}
						}
						$ok = $count > 0;
					}
					break;
				case 'fix_default_role':
					if ( $confirmed ) {
						$safeRole = class_exists( 'WooCommerce' ) && function_exists( 'wp_roles' ) && wp_roles()->is_role( 'customer' ) ? 'customer' : 'subscriber';
						$ok       = update_option( 'default_role', $safeRole ) || get_option( 'default_role' ) === $safeRole;
					}
					break;
				case 'demote_quarantine_admin':
					if ( $confirmed && $target > 0 && $target !== get_current_user_id() ) {
						$targetUser = get_userdata( $target );
						if ( $targetUser ) {
							$targetUser->set_role( 'subscriber' );
							$ok = ( new AccountQuarantine( $this->log ) )->quarantine( $target, 'admin_emergency_demote', get_current_user_id() );
						}
					}
					break;
				case 'bulk_demote_spam_admins':
					if ( $confirmed ) {
						$admins   = get_users(
							array(
								'role'   => 'administrator',
								'number' => 100,
								'fields' => array( 'ID', 'user_login', 'user_email' ),
							)
						);
						$keywords = (string) ( Settings::get()['blocked_username_keywords'] ?? '' );
						$domains  = Dataset::get()['domains'];
						$aq       = new AccountQuarantine( $this->log );
						$count    = 0;
						foreach ( $admins as $adm ) {
							$aid = (int) $adm->ID;
							if ( $aid === get_current_user_id() ) {
								continue;
							}
							if ( IdentityRisk::evaluate( (string) $adm->user_login, (string) $adm->user_email, $domains, $keywords )['score'] >= 65 ) {
								$uObj = get_userdata( $aid );
								if ( $uObj ) {
									$uObj->set_role( 'subscriber' );
									if ( $aq->quarantine( $aid, 'bulk_spam_admin_demote', get_current_user_id() ) ) {
										++$count;
									}
								}
							}
						}
						$ok = $count > 0;
					}
					break;
				case 'firewall_add_pattern':
					$ok = $confirmed && PatternRules::add(
						Request::input( $_POST, 'pattern_type', 16 ),
						Request::input( $_POST, 'pattern', 120 ),
						Request::input( $_POST, 'pattern_reason', 120 )
					) !== '';
					break;
				case 'firewall_remove_pattern':
					$ok = $confirmed && PatternRules::remove( Request::input( $_POST, 'rule_id', 32 ) );
					break;
				case 'harden_uploads':
					$ok = $confirmed && ServerRules::hardenUploads( true );
					break;
				case 'remove_uploads_hardening':
					$ok = $confirmed && ServerRules::hardenUploads( false );
					break;
				case 'reset_2fa_grace':
					if ( $confirmed && $target > 0 ) {
						$ok = (bool) update_user_meta( $target, '_aegivorn_2fa_grace_start', time() );
					}
					break;
				case 'rotate_central_key':
					if ( $confirmed ) {
						$ok = update_option( 'aegivorn_central_key', bin2hex( random_bytes( 24 ) ), false );
					}
					break;
				case 'enable_litespeed_noabort':
					$ok = $confirmed && ServerRules::litespeedNoabort( true );
					break;
				case 'disable_litespeed_noabort':
					$ok = $confirmed && ServerRules::litespeedNoabort( false );
					break;
				case 'refresh_threat_ips':
					$ok = ThreatIpFeed::sync( Settings::get() )['ok'];
					break;
				case 'central_add_site':
					if ( $confirmed ) {
						$siteUrl = esc_url_raw( Request::input( $_POST, 'central_site_url', 256 ) );
						$siteKey = Request::input( $_POST, 'central_site_key', 128 );
						if ( str_starts_with( $siteUrl, 'https://' ) && strlen( $siteKey ) >= 16 ) {
							$sites         = get_option( 'aegivorn_central_sites', array() );
							$sites         = is_array( $sites ) ? $sites : array();
							$sid           = substr( md5( $siteUrl ), 0, 12 );
							$sites[ $sid ] = array(
								'url' => untrailingslashit( $siteUrl ),
								'key' => $siteKey,
							);
							$ok            = update_option( 'aegivorn_central_sites', array_slice( $sites, 0, 25, true ), false );
						}
					}
					break;
				case 'central_remove_site':
					if ( $confirmed ) {
						$sid   = Request::input( $_POST, 'central_site_id', 32 );
						$sites = get_option( 'aegivorn_central_sites', array() );
						if ( is_array( $sites ) && isset( $sites[ $sid ] ) ) {
							unset( $sites[ $sid ] );
							$ok = update_option( 'aegivorn_central_sites', $sites, false );
						}
					}
					break;
				case 'central_push_site':
					if ( $confirmed ) {
						$sid   = Request::input( $_POST, 'central_site_id', 32 );
						$sites = get_option( 'aegivorn_central_sites', array() );
						if ( is_array( $sites ) && isset( $sites[ $sid ]['url'], $sites[ $sid ]['key'] ) ) {
							$resp = wp_safe_remote_post(
								$sites[ $sid ]['url'] . '/wp-json/aegivorn/v1/central-sync',
								array(
									'timeout' => 8,
									'headers' => array(
										'Content-Type' => 'application/json; charset=utf-8',
										'X-Aegivorn-Central-Key' => (string) $sites[ $sid ]['key'],
									),
									'body'    => wp_json_encode( array( 'settings' => Settings::get() ) ),
								)
							);
							$ok   = ! is_wp_error( $resp ) && (int) wp_remote_retrieve_response_code( $resp ) === 200;
						}
					}
					break;
			}
			if ( $ok && in_array( $operation, array( 'save', 'rollback', 'pin', 'import_dataset', 'revoke', 'import_settings', 'restore_defaults', 'refresh_core', 'incident', 'lockdown', 'unlock', 'admin_ip_policy', 'admin_login_route', 'admin_reauth', 'admin_lock', 'admin_unlock', 'network_mode', 'firewall_shadow', 'firewall_add_network', 'firewall_remove_network', 'xmlrpc_policy', 'traffic_sampling', 'traffic_clear', 'early_waf_install', 'early_waf_remove', 'account_quarantine', 'account_release', 'core_repair', 'plugin_repair', 'wizard_apply', 'quick_firewall_mode', 'apply_learned_exceptions', 'allowlist_event_rule', 'force_logout_user', 'bulk_quarantine_spam_users', 'bulk_delete_spam_users', 'fix_default_role', 'demote_quarantine_admin', 'bulk_demote_spam_admins', 'firewall_add_pattern', 'firewall_remove_pattern', 'harden_uploads', 'remove_uploads_hardening', 'reset_2fa_grace', 'rotate_central_key', 'enable_litespeed_noabort', 'disable_litespeed_noabort', 'central_add_site', 'central_remove_site', 'central_push_site', 'refresh_threat_ips', 'event_block_ip', 'event_allowlist_ip', 'event_bulk_block_ips', 'firewall_ip_note', 'send_executive_digest', 'htaccess_ip_sync_toggle' ), true ) ) {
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

	private function renderTabBar( array $tabs, string $label ): void {
		$first = (string) array_key_first( $tabs );
		echo '<div class="ag-tabs" role="tablist" aria-label="' . esc_attr( $label ) . '" data-ag-tabs>';
		foreach ( $tabs as $id => $title ) {
			echo '<button type="button" class="ag-tab" role="tab" aria-selected="' . ( $id === $first ? 'true' : 'false' ) . '" data-ag-tab="' . esc_attr( (string) $id ) . '">' . esc_html( (string) $title ) . '</button>';
		}
		echo '</div>';
		echo '<p class="ag-mobile-tab-select" hidden><label><span class="screen-reader-text">' . esc_html( $label ) . '</span><select data-ag-tab-select aria-label="' . esc_attr( $label ) . '">';
		foreach ( $tabs as $id => $title ) {
			echo '<option value="' . esc_attr( (string) $id ) . '">' . esc_html( (string) $title ) . '</option>';
		}
		echo '</select></label></p>';
	}

	private function startForm( string $operation, string $tab, int $target = 0, string $style = '' ): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"' . ( $operation === 'import_dataset' ? ' enctype="multipart/form-data"' : '' ) . ( $style !== '' ? ' style="' . esc_attr( $style ) . '"' : '' ) . '>';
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
			$reasonKey = isset( $_GET['aegivorn_reason'] ) && is_string( $_GET['aegivorn_reason'] ) ? sanitize_key( wp_unslash( $_GET['aegivorn_reason'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status notice reason.
			$errorText = match ( $reasonKey ) {
				'active_job' => __( 'Another scan is already queued, running, or paused. Open Scans to run or cancel it first.', 'aegivorn-security' ),
				'missing_baseline' => __( 'Create an integrity baseline scan first before running an integrity check.', 'aegivorn-security' ),
				'missing_core_checksums' => __( 'Download official WordPress core checksums on the Scans page first.', 'aegivorn-security' ),
				'job_limit' => __( 'Maximum scan history limit reached. Cancel or wait for existing scans to finish.', 'aegivorn-security' ),
				default => __( 'Action could not be completed. Check the target, prerequisites and confirmation.', 'aegivorn-security' ),
			};
			echo '<div class="notice ' . ( $notice === 'error' ? 'notice-error' : 'notice-success' ) . '" role="status"><p>';
			echo $notice === 'error' ? esc_html( $errorText ) : esc_html__( 'Action completed.', 'aegivorn-security' );
			if ( $notice === 'error' && $reasonKey === 'active_job' ) {
				echo ' <a href="' . esc_url( $this->url( 'scans' ) ) . '">' . esc_html__( 'Go to Scans', 'aegivorn-security' ) . '</a>';
			}
			echo '</p></div>';
		}
		if ( get_option( 'default_role' ) === 'administrator' ) {
			echo '<div class="notice notice-error" role="alert"><p><strong>' . esc_html__( 'CRITICAL SECURITY WARNING:', 'aegivorn-security' ) . '</strong> ' . esc_html__( 'WordPress "New User Default Role" is currently set to Administrator! Every new registration receives full admin privileges.', 'aegivorn-security' ) . '</p>';
			$this->button( 'fix_default_role', $tab, __( 'Fix default role now', 'aegivorn-security' ), 0, __( 'Reset WordPress default new user role away from Administrator?', 'aegivorn-security' ) );
			echo '</div>';
		}
		if ( $tab === 'overview' && ! get_option( 'aegivorn_setup_completed' ) ) {
			echo '<section class="ag-panel" style="margin-bottom:16px"><h2>' . esc_html__( 'Quick Start: Easy Setup Wizard', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Not sure where to start? Use the 4-step guided setup to choose a safe protection preset and language in under two minutes.', 'aegivorn-security' ) . '</p><p><a class="button button-primary" href="' . esc_url( Workspace::url( 'setup' ) ) . '">' . esc_html__( 'Launch Easy Setup', 'aegivorn-security' ) . '</a></p></section>';
		}
		$activeSetupJob = null;
		if ( $tab === 'setup' ) {
			foreach ( $this->jobs->recent() as $rj ) {
				if ( in_array( (string) ( $rj['status'] ?? '' ), array( 'queued', 'running', 'paused' ), true ) ) {
					$activeSetupJob = $rj;
					break;
				}
			}
		}
		match ( $tab ) {
			'setup' => SetupWizard::render( $settings, $activeSetupJob ),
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
			'sites' => $this->sites( $views ),
			'users' => $this->users(),
			'reports' => $this->reports( $views ),
			default => $views->overview( $settings, Dataset::get(), $this->storage ),
		};
		Workspace::close( $pages );
	}

	private function adminShield(): void {
		$settings   = Settings::get();
		$session    = wp_get_session_token();
		$sessions   = $session !== '' ? \WP_Session_Tokens::get_instance( get_current_user_id() )->get_all() : array();
		$recent     = $this->log->byModule( 'admin', 10 );
		$recentJobs = $this->jobs->recent();
		$activeJob  = null;
		foreach ( $recentJobs as $candidate ) {
			if ( in_array( $candidate['status'], array( 'queued', 'running' ), true ) ) {
				$activeJob = $candidate;
				break;
			}
		}
		if ( $activeJob !== null ) {
			$aid          = (int) $activeJob['id'];
			$findingsInit = $this->jobs->threatCount( $aid );
			$elapsedInit  = max( 1, time() - (int) ( $activeJob['created'] ?? time() ) );
			$estTotal     = $this->jobs->estimateTotal( $activeJob );
			echo '<section class="ag-panel ag-scan-live" style="margin-bottom:16px" data-ag-scan-autotick data-ajax-url="' . esc_url( admin_url( 'admin-ajax.php' ) ) . '" data-nonce="' . esc_attr( wp_create_nonce( 'aegivorn_scan_tick' ) ) . '" data-started="' . esc_attr( (string) ( (int) ( $activeJob['created'] ?? time() ) ) ) . '" data-initial-processed="' . esc_attr( (string) (int) $activeJob['processed'] ) . '" data-est-total="' . esc_attr( (string) ( $estTotal ?? 0 ) ) . '" data-report-url="' . esc_url( $this->url( 'scans', array( 'job' => $aid ) ) ) . '" data-lbl-batch="' . esc_attr__( 'Batch', 'aegivorn-security' ) . '" data-lbl-checked="' . esc_attr__( 'items checked', 'aegivorn-security' ) . '" data-lbl-findings="' . esc_attr__( 'threats', 'aegivorn-security' ) . '" data-lbl-done="' . esc_attr__( 'Scan completed!', 'aegivorn-security' ) . '" data-lbl-retry="' . esc_attr__( 'Temporary timeout — click Run now to continue.', 'aegivorn-security' ) . '" data-lbl-speed="' . esc_attr__( '/s', 'aegivorn-security' ) . '" data-lbl-sec="' . esc_attr__( 'sec', 'aegivorn-security' ) . '" data-lbl-clean="' . esc_attr__( 'No threats found so far', 'aegivorn-security' ) . '" data-lbl-eta="' . esc_attr__( 'remaining', 'aegivorn-security' ) . '">';
			echo '<div class="ag-scan-live-head"><div class="ag-scan-radar-wrap"><div class="ag-scan-radar" data-ag-scan-radar style="--ag-pct:8%"><span data-ag-scan-radar-pct>0%</span></div><div class="ag-scan-live-title"><h3>' . esc_html( sprintf( /* translators: 1: scan id, 2: scan type. */ __( 'Scan #%1$d in progress (%2$s)', 'aegivorn-security' ), $aid, $this->scanLabel( (string) $activeJob['kind'] ) ) ) . '</h3></div></div>';
			echo '<span class="ag-badge" data-ag-scan-badge>' . esc_html( ReasonLabels::jobStatus( (string) $activeJob['status'] ) ) . '</span></div>';
			echo '<ol class="ag-scan-stepper" data-ag-scan-stepper>';
			echo '<li class="is-done" data-step="1">' . esc_html__( '1. Prepare & lock', 'aegivorn-security' ) . '</li>';
			echo '<li class="is-active" data-step="2">' . esc_html__( '2. Inspect files & records', 'aegivorn-security' ) . '</li>';
			echo '<li data-step="3">' . esc_html__( '3. Match hashes & threats', 'aegivorn-security' ) . '</li>';
			echo '<li data-step="4">' . esc_html__( '4. Report ready', 'aegivorn-security' ) . '</li>';
			echo '</ol>';
			echo '<div class="ag-scan-progress" role="progressbar" aria-valuetext="' . esc_attr__( 'Scanning in progress', 'aegivorn-security' ) . '"><div class="ag-scan-progress-bar"></div></div>';
			echo '<div class="ag-scan-stats">';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Processed', 'aegivorn-security' ) . '</span><strong data-ag-stat-processed>' . esc_html( number_format_i18n( (int) $activeJob['processed'] ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat ' . ( $findingsInit > 0 ? 'is-warn' : 'is-ok' ) . '" data-ag-stat-findings-box><span>' . esc_html__( 'Threats found', 'aegivorn-security' ) . '</span><strong data-ag-stat-findings>' . esc_html( number_format_i18n( $findingsInit ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Skipped', 'aegivorn-security' ) . '</span><strong data-ag-stat-skipped>' . esc_html( number_format_i18n( (int) $activeJob['skipped'] ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Elapsed & speed', 'aegivorn-security' ) . '</span><strong data-ag-stat-elapsed>' . esc_html( $elapsedInit . ' ' . __( 'sec', 'aegivorn-security' ) ) . '</strong></div>';
			echo '</div>';
			echo '<p class="description" data-ag-scan-status>' . esc_html__( 'Running scan batches automatically…', 'aegivorn-security' ) . '</p>';
			echo '<ul class="ag-scan-feed" data-ag-scan-threats aria-live="polite"></ul>';
			echo '<ul class="ag-scan-feed" data-ag-scan-feed aria-live="polite"></ul>';
			echo '<div class="ag-scan-complete" data-ag-scan-complete hidden><a class="button button-primary" href="' . esc_url( $this->url( 'scans', array( 'job' => $aid ) ) ) . '">' . esc_html__( 'View report & findings', 'aegivorn-security' ) . '</a></div>';
			echo '<div class="aegivorn-actions" data-ag-scan-actions>';
			$this->button( 'scan_tick', 'scans', __( 'Run now', 'aegivorn-security' ) );
			$this->button( 'pause', 'scans', __( 'Pause', 'aegivorn-security' ), $aid );
			$this->button( 'cancel', 'scans', __( 'Cancel', 'aegivorn-security' ), $aid );
			echo '</div></section>';
		}
		$this->renderTabBar(
			array(
				'login'  => __( 'Login & sessions', 'aegivorn-security' ),
				'access' => __( 'Access restrictions', 'aegivorn-security' ),
				'server' => __( 'Web server & recovery', 'aegivorn-security' ),
			),
			__( 'Admin Shield sections', 'aegivorn-security' )
		);
		echo '<div class="ag-tab-panel" data-ag-tab-panel="login">';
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
		echo '</div>';
		$this->adminLoginRoute();
		echo '</div>';
		echo '<div class="ag-tab-panel" data-ag-tab-panel="access">';
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Administrative IP networks', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Optional IPv4 or IPv6 addresses and CIDR networks. The server REMOTE_ADDR is checked. Forwarded headers are not trusted. Keep an out-of-band recovery path before enabling this policy.', 'aegivorn-security' ) . '</p>';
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
		$this->adminAccessControls();
		echo '</div>';
		echo '<div class="ag-tab-panel" data-ag-tab-panel="server">';
		$this->adminServerRules();
		echo '</div>';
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
		$isAdvanced = Workspace::preferences()['ui_mode'] === 'advanced';
		$tabs       = array(
			'status'    => __( 'Status & active policy', 'aegivorn-security' ),
			'rules'     => __( 'Rules & exceptions', 'aegivorn-security' ),
			'simulator' => __( 'Simulator', 'aegivorn-security' ),
			'server'    => __( 'Server settings', 'aegivorn-security' ),
		);
		$recentJobs = $this->jobs->recent();
		$activeJob  = null;
		foreach ( $recentJobs as $candidate ) {
			if ( in_array( $candidate['status'], array( 'queued', 'running' ), true ) ) {
				$activeJob = $candidate;
				break;
			}
		}
		if ( $activeJob !== null ) {
			$aid          = (int) $activeJob['id'];
			$findingsInit = $this->jobs->threatCount( $aid );
			$elapsedInit  = max( 1, time() - (int) ( $activeJob['created'] ?? time() ) );
			$estTotal     = $this->jobs->estimateTotal( $activeJob );
			echo '<section class="ag-panel ag-scan-live" style="margin-bottom:16px" data-ag-scan-autotick data-ajax-url="' . esc_url( admin_url( 'admin-ajax.php' ) ) . '" data-nonce="' . esc_attr( wp_create_nonce( 'aegivorn_scan_tick' ) ) . '" data-started="' . esc_attr( (string) ( (int) ( $activeJob['created'] ?? time() ) ) ) . '" data-initial-processed="' . esc_attr( (string) (int) $activeJob['processed'] ) . '" data-est-total="' . esc_attr( (string) ( $estTotal ?? 0 ) ) . '" data-report-url="' . esc_url( $this->url( 'scans', array( 'job' => $aid ) ) ) . '" data-lbl-batch="' . esc_attr__( 'Batch', 'aegivorn-security' ) . '" data-lbl-checked="' . esc_attr__( 'items checked', 'aegivorn-security' ) . '" data-lbl-findings="' . esc_attr__( 'threats', 'aegivorn-security' ) . '" data-lbl-done="' . esc_attr__( 'Scan completed!', 'aegivorn-security' ) . '" data-lbl-retry="' . esc_attr__( 'Temporary timeout — click Run now to continue.', 'aegivorn-security' ) . '" data-lbl-speed="' . esc_attr__( '/s', 'aegivorn-security' ) . '" data-lbl-sec="' . esc_attr__( 'sec', 'aegivorn-security' ) . '" data-lbl-clean="' . esc_attr__( 'No threats found so far', 'aegivorn-security' ) . '" data-lbl-eta="' . esc_attr__( 'remaining', 'aegivorn-security' ) . '">';
			echo '<div class="ag-scan-live-head"><div class="ag-scan-radar-wrap"><div class="ag-scan-radar" data-ag-scan-radar style="--ag-pct:8%"><span data-ag-scan-radar-pct>0%</span></div><div class="ag-scan-live-title"><h3>' . esc_html( sprintf( /* translators: 1: scan id, 2: scan type. */ __( 'Scan #%1$d in progress (%2$s)', 'aegivorn-security' ), $aid, $this->scanLabel( (string) $activeJob['kind'] ) ) ) . '</h3></div></div>';
			echo '<span class="ag-badge" data-ag-scan-badge>' . esc_html( ReasonLabels::jobStatus( (string) $activeJob['status'] ) ) . '</span></div>';
			echo '<ol class="ag-scan-stepper" data-ag-scan-stepper>';
			echo '<li class="is-done" data-step="1">' . esc_html__( '1. Prepare & lock', 'aegivorn-security' ) . '</li>';
			echo '<li class="is-active" data-step="2">' . esc_html__( '2. Inspect files & records', 'aegivorn-security' ) . '</li>';
			echo '<li data-step="3">' . esc_html__( '3. Match hashes & threats', 'aegivorn-security' ) . '</li>';
			echo '<li data-step="4">' . esc_html__( '4. Report ready', 'aegivorn-security' ) . '</li>';
			echo '</ol>';
			echo '<div class="ag-scan-progress" role="progressbar" aria-valuetext="' . esc_attr__( 'Scanning in progress', 'aegivorn-security' ) . '"><div class="ag-scan-progress-bar"></div></div>';
			echo '<div class="ag-scan-stats">';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Processed', 'aegivorn-security' ) . '</span><strong data-ag-stat-processed>' . esc_html( number_format_i18n( (int) $activeJob['processed'] ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat ' . ( $findingsInit > 0 ? 'is-warn' : 'is-ok' ) . '" data-ag-stat-findings-box><span>' . esc_html__( 'Threats found', 'aegivorn-security' ) . '</span><strong data-ag-stat-findings>' . esc_html( number_format_i18n( $findingsInit ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Skipped', 'aegivorn-security' ) . '</span><strong data-ag-stat-skipped>' . esc_html( number_format_i18n( (int) $activeJob['skipped'] ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Elapsed & speed', 'aegivorn-security' ) . '</span><strong data-ag-stat-elapsed>' . esc_html( $elapsedInit . ' ' . __( 'sec', 'aegivorn-security' ) ) . '</strong></div>';
			echo '</div>';
			echo '<p class="description" data-ag-scan-status>' . esc_html__( 'Running scan batches automatically…', 'aegivorn-security' ) . '</p>';
			echo '<ul class="ag-scan-feed" data-ag-scan-threats aria-live="polite"></ul>';
			echo '<ul class="ag-scan-feed" data-ag-scan-feed aria-live="polite"></ul>';
			echo '<div class="ag-scan-complete" data-ag-scan-complete hidden><a class="button button-primary" href="' . esc_url( $this->url( 'scans', array( 'job' => $aid ) ) ) . '">' . esc_html__( 'View report & findings', 'aegivorn-security' ) . '</a></div>';
			echo '<div class="aegivorn-actions" data-ag-scan-actions>';
			$this->button( 'scan_tick', 'scans', __( 'Run now', 'aegivorn-security' ) );
			$this->button( 'pause', 'scans', __( 'Pause', 'aegivorn-security' ), $aid );
			$this->button( 'cancel', 'scans', __( 'Cancel', 'aegivorn-security' ), $aid );
			echo '</div></section>';
		}
		$this->renderTabBar( $tabs, __( 'Firewall sections', 'aegivorn-security' ) );

		echo '<div class="ag-tab-panel" data-ag-tab-panel="status">';
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Active firewall policy', 'aegivorn-security' ) . '</h2>';
		echo '<p><strong>' . esc_html__( 'Current mode:', 'aegivorn-security' ) . '</strong> ' . esc_html( $this->modeLabel( (string) $settings['mode'] ) ) . ' · <a href="' . esc_url( $this->url( 'settings', array( 'tab' => 'appearance' ) ) ) . '">' . esc_html__( 'Rollback / Settings backup', 'aegivorn-security' ) . '</a></p>';
		$this->startForm( 'quick_firewall_mode', 'firewall' );
		echo '<p><label for="ag-quick-fw-mode">' . esc_html__( 'Protection mode', 'aegivorn-security' ) . '</label> <select id="ag-quick-fw-mode" name="mode">';
		foreach ( array( 'monitor', 'learning', 'balanced', 'strict', 'custom', 'disabled' ) as $mode ) {
			echo '<option value="' . esc_attr( $mode ) . '" ' . selected( $settings['mode'], $mode, false ) . '>' . esc_html( $this->modeLabel( $mode ) ) . '</option>';
		}
		echo '</select> <button class="button button-primary">' . esc_html__( 'Save firewall mode', 'aegivorn-security' ) . '</button></p></form></section>';
		$activeTemp = NetworkRules::active();
		$ipNotes    = get_option( 'aegivorn_ip_notes', array() );
		$ipNotes    = is_array( $ipNotes ) ? $ipNotes : array();
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Active temporary IP & path rules (Live countdown)', 'aegivorn-security' ) . '</h2>';
		if ( ! $activeTemp ) {
			echo '<p>' . esc_html__( 'No active temporary blocks right now.', 'aegivorn-security' ) . '</p>';
		} else {
			$this->tableStart( array( __( 'Network / IP', 'aegivorn-security' ), __( 'Scope', 'aegivorn-security' ), __( 'Remaining', 'aegivorn-security' ), __( 'Note / Reason', 'aegivorn-security' ), __( 'Actions', 'aegivorn-security' ) ) );
			foreach ( $activeTemp as $rid => $rule ) {
				$rem = max( 0, (int) $rule['expires'] - time() );
				$net = (string) $rule['network'];
				echo '<tr><td><code dir="ltr">' . esc_html( $net ) . '</code></td><td><code dir="ltr">' . esc_html( $rule['method'] . ' ' . $rule['path'] ) . '</code></td>';
				echo '<td><span class="ag-ev-badge ag-ev-badge--high ag-countdown" data-ag-rem="' . (int) $rem . '">' . esc_html( gmdate( 'H:i:s', $rem ) ) . '</span></td>';
				echo '<td>';
				$this->startForm( 'firewall_ip_note', 'firewall', 0, 'display:flex;gap:4px;align-items:center' );
				echo '<input type="hidden" name="ip" value="' . esc_attr( $net ) . '"><input type="text" name="note" maxlength="140" value="' . esc_attr( (string) ( $ipNotes[ $net ] ?? '' ) ) . '" placeholder="' . esc_attr__( 'Add note…', 'aegivorn-security' ) . '" style="width:150px"><button class="button button-small">' . esc_html__( 'Save', 'aegivorn-security' ) . '</button></form></td>';
				echo '<td>';
				$this->startForm( 'firewall_remove_network', 'firewall', 0, 'display:inline' );
				echo '<input type="hidden" name="rule_id" value="' . esc_attr( (string) $rid ) . '"><button class="button button-small">' . esc_html__( 'Release now', 'aegivorn-security' ) . '</button></form> ';
				$this->startForm( 'event_block_ip', 'firewall', 0, 'display:inline' );
				echo '<input type="hidden" name="ip" value="' . esc_attr( $net ) . '"><input type="hidden" name="minutes" value="1440"><button class="button button-small">' . esc_html__( 'Extend 24h', 'aegivorn-security' ) . '</button></form></td></tr>';
			}
			echo '</tbody></table></div>';
			echo '<script>setInterval(function(){document.querySelectorAll(".ag-countdown").forEach(function(el){var s=parseInt(el.getAttribute("data-ag-rem")||"0",10);if(s>0){s--;el.setAttribute("data-ag-rem",s);var h=String(Math.floor(s/3600)).padStart(2,"0"),m=String(Math.floor((s%3600)/60)).padStart(2,"0"),sc=String(s%60).padStart(2,"0");el.textContent=h+":"+m+":"+sc;}});},1000);</script>';
		}
		echo '</section>';
		echo '</div>';

		echo '<div class="ag-tab-panel" data-ag-tab-panel="simulator">';
		$simIp     = Request::input( $_GET, 'sim_ip', 45 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only simulator.
		$simMethod = Request::input( $_GET, 'sim_method', 8 ) ?: 'GET'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only simulator.
		$simPath   = Request::input( $_GET, 'sim_path', 191 ) ?: '/wp-login.php'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only simulator.
		echo '<section class="ag-panel" style="margin-bottom:16px"><h2>' . esc_html__( 'Live Rule Simulator', 'aegivorn-security' ) . '</h2>';
		echo '<form method="get" class="aegivorn-filter"><input type="hidden" name="page" value="aegivorn-security"><input type="hidden" name="section" value="firewall"><input type="hidden" name="ag_tab" value="simulator">';
		echo '<label>' . esc_html__( 'IP', 'aegivorn-security' ) . ' <input name="sim_ip" dir="ltr" value="' . esc_attr( $simIp ) . '" placeholder="185.x.x.x"></label> ';
		echo '<label>' . esc_html__( 'Method', 'aegivorn-security' ) . ' <select name="sim_method">';
		foreach ( array( 'GET', 'POST', 'PUT', 'DELETE' ) as $sm ) {
			echo '<option ' . selected( $simMethod, $sm, false ) . '>' . esc_html( $sm ) . '</option>';
		}
		echo '</select></label> ';
		echo '<label>' . esc_html__( 'Path / Payload', 'aegivorn-security' ) . ' <input name="sim_path" dir="ltr" value="' . esc_attr( $simPath ) . '" style="width:240px"></label> ';
		echo '<button class="button button-primary">' . esc_html__( 'Test rule', 'aegivorn-security' ) . '</button></form>';
		if ( isset( $_GET['sim_path'] ) || isset( $_GET['sim_ip'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only simulator.
			$simRes = ReportEnhancer::simulateFirewall( $simIp, $simMethod, $simPath, $settings );
			$decCls = $simRes['decision'] === 'BLOCK' ? 'reject' : ( $simRes['decision'] === 'LOG_ONLY' ? 'medium' : 'allow' );
			echo '<p><span class="ag-ev-badge ag-ev-badge--' . esc_attr( $decCls ) . '">' . esc_html( $simRes['decision'] ) . '</span> <code>' . esc_html( $simRes['rule'] ) . '</code> — ' . esc_html( $simRes['detail'] ) . '</p>';
		}
		echo '</section>';
		echo '<p class="notice notice-info">' . esc_html__( 'Simulation compares historical events without changing live traffic. Save the mode under Status & active policy to enforce changes.', 'aegivorn-security' ) . '</p>';
		$views->firewall();
		echo '</div>';

		echo '<div class="ag-tab-panel" data-ag-tab-panel="rules">';
		if ( $isAdvanced ) {
			echo '<section class="ag-panel"><h2>' . esc_html__( 'Firewall rule shadow mode', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Selected rules record matches in Balanced and Strict modes. Other matching rules can still block the request.', 'aegivorn-security' ) . '</p>';
			$this->startForm( 'firewall_shadow', 'firewall' );
			foreach ( Firewall::CONFIDENCE as $rule => $confidence ) {
				echo '<p><label><input type="checkbox" name="' . esc_attr( 'shadow_' . $rule ) . '" value="1" ' . checked( in_array( $rule, $settings['firewall_shadow'], true ), true, false ) . '> <strong>' . esc_html( ReasonLabels::describe( $rule ) ) . '</strong> <small>(<code>' . esc_html( $rule ) . '</code> · ' . esc_html( number_format_i18n( $confidence ) ) . ')</small></label> · <a href="' . esc_url( $this->url( 'events', array( 'reason' => $rule ) ) ) . '">' . esc_html__( 'Events', 'aegivorn-security' ) . '</a></p>';
			}
			echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Apply the selected changes to firewall enforcement.', 'aegivorn-security' ) . '</label></p>';
			echo '<button class="button button-primary">' . esc_html__( 'Save rule shadow settings', 'aegivorn-security' ) . '</button></form></section>';
			$learned = get_option( 'aegivorn_learned_exceptions', array() );
			if ( is_array( $learned ) && $learned !== array() ) {
				echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Learned firewall exceptions', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Paths recorded during Learning mode that can be added to your firewall exceptions.', 'aegivorn-security' ) . '</p><ul>';
				foreach ( array_slice( $learned, 0, 20 ) as $entry ) {
					echo '<li><code dir="ltr">' . esc_html( (string) $entry ) . '</code></li>';
				}
				echo '</ul><div class="ag-panel-actions">';
				$this->button( 'apply_learned_exceptions', 'firewall', __( 'Apply all learned exceptions', 'aegivorn-security' ) );
				$this->button( 'clear_learned_exceptions', 'firewall', __( 'Clear learned list', 'aegivorn-security' ) );
				echo '</div></section>';
			}
		}
		$this->networkRules();
		echo '</div>';

		echo '<div class="ag-tab-panel" data-ag-tab-panel="server">';
		$early = EarlyBootstrap::status();
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Early pre-bootstrap WAF', 'aegivorn-security' ) . '</h2><p>' . esc_html( $early['mu_plugin_installed'] ? __( 'MU-Plugin early loader is installed and active before WordPress loads.', 'aegivorn-security' ) : __( 'Install the MU-Plugin loader to evaluate firewall rules before WordPress core loads.', 'aegivorn-security' ) ) . '</p>';
		$this->startForm( $early['mu_plugin_installed'] ? 'early_waf_remove' : 'early_waf_install', 'firewall' );
		echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Modify the MU-Plugin early firewall loader.', 'aegivorn-security' ) . '</label></p>';
		echo '<button class="button">' . esc_html( $early['mu_plugin_installed'] ? __( 'Remove early WAF loader', 'aegivorn-security' ) : __( 'Install early WAF loader', 'aegivorn-security' ) ) . '</button></form>';
		echo '<p><small>' . esc_html__( 'Optional php.ini / .user.ini pre-bootstrap directive:', 'aegivorn-security' ) . ' <code dir="ltr">' . esc_html( EarlyBootstrap::autoPrependSnippet() ) . '</code></small></p></section>';
		$htSyncOn  = ! empty( $settings['htaccess_ip_sync'] );
		$htCount   = ServerRules::htaccessBlockedCount();
		$htProxies = trim( (string) ( $settings['trusted_proxies'] ?? '' ) ) !== '';
		$htWrite   = defined( 'ABSPATH' ) && is_file( ABSPATH . '.htaccess' ) && wp_is_writable( ABSPATH . '.htaccess' );
		echo '<section class="ag-panel ag-section-gap"><h2>⚡ ' . esc_html__( 'Automatic .htaccess IP blocking (Zero-PHP CPU)', 'aegivorn-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'When enabled on Apache/LiteSpeed, whole-IP firewall blocks are automatically synced to root .htaccess so attackers are dropped before PHP starts.', 'aegivorn-security' ) . '</p>';
		echo '<p><strong>' . esc_html__( 'Status:', 'aegivorn-security' ) . '</strong> ';
		if ( $htProxies ) {
			echo '<span class="ag-ev-badge ag-ev-badge--medium">' . esc_html__( 'Paused (Trusted Proxy / Cloudflare active)', 'aegivorn-security' ) . '</span>';
		} elseif ( ! $htWrite ) {
			echo '<span class="ag-ev-badge ag-ev-badge--high">' . esc_html__( '.htaccess not writable', 'aegivorn-security' ) . '</span>';
		} elseif ( $htSyncOn ) {
			echo '<span class="ag-ev-badge ag-ev-badge--low">' . esc_html( sprintf( /* translators: %d: count of IP addresses in .htaccess. */ __( 'Active (%d IPs in .htaccess)', 'aegivorn-security' ), $htCount ) ) . '</span>';
		} else {
			echo '<span class="ag-ev-badge ag-ev-badge--info">' . esc_html__( 'Disabled', 'aegivorn-security' ) . '</span>';
		}
		echo '</p>';
		$this->startForm( 'htaccess_ip_sync_toggle', 'firewall' );
		echo '<button class="button">' . esc_html( $htSyncOn ? __( 'Disable & clean .htaccess blocks', 'aegivorn-security' ) : __( 'Enable automatic .htaccess IP sync', 'aegivorn-security' ) ) . '</button></form></section>';
		$this->xmlRpcPolicy();
		echo '</div>';
	}

	private function networkRules(): void {
		$rules    = NetworkRules::active();
		$patterns = PatternRules::active();
		$ipCount  = count( $rules );
		$patCount = count( $patterns );
		$totalNet = max( 1, $ipCount + $patCount );
		$this->renderScoutRings(
			array(
				array(
					'label'  => __( 'همه قوانین شبکه', 'aegivorn-security' ),
					'count'  => $ipCount + $patCount,
					'pct'    => 100,
					'color'  => '#2563eb',
					'url'    => '#ag-network-rules',
					'active' => true,
				),
				array(
					'label'  => __( 'IPهای مسدودشده', 'aegivorn-security' ),
					'count'  => $ipCount,
					'pct'    => (int) round( ( $ipCount / $totalNet ) * 100 ),
					'color'  => '#ef4444',
					'url'    => '#ag-network-rules',
					'active' => false,
				),
				array(
					'label'  => __( 'الگوهای مسدودشده (UA/Host)', 'aegivorn-security' ),
					'count'  => $patCount,
					'pct'    => (int) round( ( $patCount / $totalNet ) * 100 ),
					'color'  => '#f59e0b',
					'url'    => '#ag-network-rules',
					'active' => false,
				),
				array(
					'label'  => __( 'سپر Uploads PHP', 'aegivorn-security' ),
					'count'  => ServerRules::uploadsHardened() ? 1 : 0,
					'pct'    => ServerRules::uploadsHardened() ? 100 : 0,
					'color'  => '#10b981',
					'url'    => '#ag-network-rules',
					'active' => false,
				),
			)
		);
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
				echo '<tr><td><code dir="ltr">' . esc_html( $rule['network'] ) . '</code></td><td>' . esc_html( $rule['method'] ) . '</td><td><code dir="ltr">' . esc_html( $rule['path'] ) . '</code></td><td>' . esc_html( Workspace::formatTime( (int) $rule['expires'], true ) ) . '</td><td>';
				echo '<a href="' . esc_url( $this->url( 'events', array( 'reason' => 'waf_network_' . $id ) ) ) . '">' . esc_html__( 'Recorded matches', 'aegivorn-security' ) . '</a>';
				$this->startForm( 'firewall_remove_network', 'firewall' );
				echo '<input type="hidden" name="rule_id" value="' . esc_attr( (string) $id ) . '"><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm removal', 'aegivorn-security' ) . '</label> <button class="button">' . esc_html__( 'Remove rule', 'aegivorn-security' ) . '</button></form></td></tr>';
			}
			echo '</tbody></table></div>';
		}
		echo '</section>';
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'User-Agent, Referer & Hostname blocking', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Block requests matching specific User-Agent, Referer, or Hostname substrings.', 'aegivorn-security' ) . '</p>';
		$this->startForm( 'firewall_add_pattern', 'firewall' );
		echo '<p><label>' . esc_html__( 'Header type', 'aegivorn-security' ) . ' <select name="pattern_type"><option value="user_agent">User-Agent</option><option value="referer">Referer</option><option value="hostname">Hostname</option></select></label> ';
		echo '<label>' . esc_html__( 'Pattern', 'aegivorn-security' ) . ' <input name="pattern" type="text" dir="ltr" maxlength="120" required></label> ';
		echo '<label>' . esc_html__( 'Reason', 'aegivorn-security' ) . ' <input name="pattern_reason" type="text" maxlength="120"></label></p>';
		echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Apply this pattern block.', 'aegivorn-security' ) . '</label></p><button class="button button-primary">' . esc_html__( 'Add pattern rule', 'aegivorn-security' ) . '</button></form>';
		$patterns = PatternRules::active();
		if ( $patterns ) {
			$this->tableStart( array( __( 'Type', 'aegivorn-security' ), __( 'Pattern', 'aegivorn-security' ), __( 'Reason', 'aegivorn-security' ), __( 'Actions', 'aegivorn-security' ) ) );
			foreach ( $patterns as $pid => $p ) {
				echo '<tr><td>' . esc_html( $p['type'] ) . '</td><td><code dir="ltr">' . esc_html( $p['pattern'] ) . '</code></td><td>' . esc_html( $p['reason'] ?: '—' ) . '</td><td>';
				$this->startForm( 'firewall_remove_pattern', 'firewall' );
				echo '<input type="hidden" name="rule_id" value="' . esc_attr( (string) $pid ) . '"><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm', 'aegivorn-security' ) . '</label> <button class="button">' . esc_html__( 'Remove', 'aegivorn-security' ) . '</button></form></td></tr>';
			}
			echo '</tbody></table></div>';
		}
		echo '</section>';
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Disable PHP execution in Uploads (.htaccess)', 'aegivorn-security' ) . '</h2><p>' . esc_html( ServerRules::uploadsHardened() ? __( 'Uploads PHP execution guard is active.', 'aegivorn-security' ) : __( 'Protect wp-content/uploads against direct PHP execution on Apache/LiteSpeed.', 'aegivorn-security' ) ) . '</p>';
		if ( ServerRules::uploadsHardened() ) {
			$this->button( 'remove_uploads_hardening', 'firewall', __( 'Remove Uploads PHP Guard', 'aegivorn-security' ), 0, __( 'Remove the .htaccess PHP guard from wp-content/uploads?', 'aegivorn-security' ) );
		} else {
			$this->button( 'harden_uploads', 'firewall', __( 'Enable Uploads PHP Guard', 'aegivorn-security' ), 0, __( 'Write .htaccess rules to block PHP execution in wp-content/uploads?', 'aegivorn-security' ) );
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
		$kind       = Request::input( $_GET, 'kind', 10 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only request filter.
		$status     = (int) Request::input( $_GET, 'status_class', 1 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only request filter.
		$kind       = in_array( $kind, Traffic::KINDS, true ) ? $kind : '';
		$status     = in_array( $status, array( 2, 3, 4, 5 ), true ) ? $status : 0;
		$traffic    = new Traffic( $this->storage );
		$rows       = $traffic->recent( $kind, $status );
		$settings   = Settings::get();
		$recentJobs = $this->jobs->recent();
		$activeJob  = null;
		foreach ( $recentJobs as $candidate ) {
			if ( in_array( $candidate['status'], array( 'queued', 'running' ), true ) ) {
				$activeJob = $candidate;
				break;
			}
		}
		if ( $activeJob !== null ) {
			$aid          = (int) $activeJob['id'];
			$findingsInit = $this->jobs->threatCount( $aid );
			$elapsedInit  = max( 1, time() - (int) ( $activeJob['created'] ?? time() ) );
			$estTotal     = $this->jobs->estimateTotal( $activeJob );
			echo '<section class="ag-panel ag-scan-live" style="margin-bottom:16px" data-ag-scan-autotick data-ajax-url="' . esc_url( admin_url( 'admin-ajax.php' ) ) . '" data-nonce="' . esc_attr( wp_create_nonce( 'aegivorn_scan_tick' ) ) . '" data-started="' . esc_attr( (string) ( (int) ( $activeJob['created'] ?? time() ) ) ) . '" data-initial-processed="' . esc_attr( (string) (int) $activeJob['processed'] ) . '" data-est-total="' . esc_attr( (string) ( $estTotal ?? 0 ) ) . '" data-report-url="' . esc_url( $this->url( 'scans', array( 'job' => $aid ) ) ) . '" data-lbl-batch="' . esc_attr__( 'Batch', 'aegivorn-security' ) . '" data-lbl-checked="' . esc_attr__( 'items checked', 'aegivorn-security' ) . '" data-lbl-findings="' . esc_attr__( 'threats', 'aegivorn-security' ) . '" data-lbl-done="' . esc_attr__( 'Scan completed!', 'aegivorn-security' ) . '" data-lbl-retry="' . esc_attr__( 'Temporary timeout — click Run now to continue.', 'aegivorn-security' ) . '" data-lbl-speed="' . esc_attr__( '/s', 'aegivorn-security' ) . '" data-lbl-sec="' . esc_attr__( 'sec', 'aegivorn-security' ) . '" data-lbl-clean="' . esc_attr__( 'No threats found so far', 'aegivorn-security' ) . '" data-lbl-eta="' . esc_attr__( 'remaining', 'aegivorn-security' ) . '">';
			echo '<div class="ag-scan-live-head"><div class="ag-scan-radar-wrap"><div class="ag-scan-radar" data-ag-scan-radar style="--ag-pct:8%"><span data-ag-scan-radar-pct>0%</span></div><div class="ag-scan-live-title"><h3>' . esc_html( sprintf( /* translators: 1: scan id, 2: scan type. */ __( 'Scan #%1$d in progress (%2$s)', 'aegivorn-security' ), $aid, $this->scanLabel( (string) $activeJob['kind'] ) ) ) . '</h3></div></div>';
			echo '<span class="ag-badge" data-ag-scan-badge>' . esc_html( ReasonLabels::jobStatus( (string) $activeJob['status'] ) ) . '</span></div>';
			echo '<ol class="ag-scan-stepper" data-ag-scan-stepper>';
			echo '<li class="is-done" data-step="1">' . esc_html__( '1. Prepare & lock', 'aegivorn-security' ) . '</li>';
			echo '<li class="is-active" data-step="2">' . esc_html__( '2. Inspect files & records', 'aegivorn-security' ) . '</li>';
			echo '<li data-step="3">' . esc_html__( '3. Match hashes & threats', 'aegivorn-security' ) . '</li>';
			echo '<li data-step="4">' . esc_html__( '4. Report ready', 'aegivorn-security' ) . '</li>';
			echo '</ol>';
			echo '<div class="ag-scan-progress" role="progressbar" aria-valuetext="' . esc_attr__( 'Scanning in progress', 'aegivorn-security' ) . '"><div class="ag-scan-progress-bar"></div></div>';
			echo '<div class="ag-scan-stats">';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Processed', 'aegivorn-security' ) . '</span><strong data-ag-stat-processed>' . esc_html( number_format_i18n( (int) $activeJob['processed'] ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat ' . ( $findingsInit > 0 ? 'is-warn' : 'is-ok' ) . '" data-ag-stat-findings-box><span>' . esc_html__( 'Threats found', 'aegivorn-security' ) . '</span><strong data-ag-stat-findings>' . esc_html( number_format_i18n( $findingsInit ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Skipped', 'aegivorn-security' ) . '</span><strong data-ag-stat-skipped>' . esc_html( number_format_i18n( (int) $activeJob['skipped'] ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Elapsed & speed', 'aegivorn-security' ) . '</span><strong data-ag-stat-elapsed>' . esc_html( $elapsedInit . ' ' . __( 'sec', 'aegivorn-security' ) ) . '</strong></div>';
			echo '</div>';
			echo '<p class="description" data-ag-scan-status>' . esc_html__( 'Running scan batches automatically…', 'aegivorn-security' ) . '</p>';
			echo '<ul class="ag-scan-feed" data-ag-scan-threats aria-live="polite"></ul>';
			echo '<ul class="ag-scan-feed" data-ag-scan-feed aria-live="polite"></ul>';
			echo '<div class="ag-scan-complete" data-ag-scan-complete hidden><a class="button button-primary" href="' . esc_url( $this->url( 'scans', array( 'job' => $aid ) ) ) . '">' . esc_html__( 'View report & findings', 'aegivorn-security' ) . '</a></div>';
			echo '<div class="aegivorn-actions" data-ag-scan-actions>';
			$this->button( 'scan_tick', 'scans', __( 'Run now', 'aegivorn-security' ) );
			$this->button( 'pause', 'scans', __( 'Pause', 'aegivorn-security' ), $aid );
			$this->button( 'cancel', 'scans', __( 'Cancel', 'aegivorn-security' ), $aid );
			echo '</div></section>';
		}
		$this->renderTabBar(
			array(
				'requests' => __( 'Requests', 'aegivorn-security' ),
				'settings' => __( 'Recording settings', 'aegivorn-security' ),
			),
			__( 'Traffic sections', 'aegivorn-security' )
		);
		echo '<div class="ag-tab-panel" data-ag-tab-panel="requests">';
		if ( $rows ) {
			$okCnt   = 0;
			$errCnt  = 0;
			$slowCnt = 0;
			foreach ( $rows as $tr ) {
				$st = (int) $tr['status'];
				if ( $st >= 400 ) {
					++$errCnt;
				} else {
					++$okCnt;
				}
				if ( (int) $tr['duration_ms'] >= 800 ) {
					++$slowCnt;
				}
			}
			$totT   = max( 1, $okCnt + $errCnt );
			$okPct  = (int) round( ( $okCnt / $totT ) * 100 );
			$errPct = 100 - $okPct;
			echo '<section class="ag-panel" style="margin-bottom:16px"><div class="ag-panel-header"><h2>' . esc_html__( 'Traffic Health vs Errors (4xx/5xx)', 'aegivorn-security' ) . '</h2><span class="ag-ev-badge ' . ( $slowCnt > 0 ? 'ag-ev-badge--high' : 'ag-ev-badge--low' ) . '">' . esc_html( sprintf( /* translators: %d: number of slow PHP requests. */ __( 'Slow PHP (>800ms): %d', 'aegivorn-security' ), $slowCnt ) ) . '</span></div>';
			echo '<div class="ag-stacked-bar"><span class="is-ok" style="width:' . (int) $okPct . '%" title="2xx/3xx: ' . (int) $okCnt . '"></span><span class="is-err" style="width:' . (int) $errPct . '%" title="4xx/5xx: ' . (int) $errCnt . '"></span></div>';
			echo '<p class="ag-caption">' . esc_html( sprintf( /* translators: 1: successful request count, 2: success percentage, 3: error or blocked request count, 4: error percentage. */ __( 'Healthy (2xx/3xx): %1$d (%2$d%%) · Errors/Blocked (4xx/5xx): %3$d (%4$d%%)', 'aegivorn-security' ), $okCnt, $okPct, $errCnt, $errPct ) ) . '</p>';
			echo '<div class="ag-quick-fixes"><a class="button button-small" href="' . esc_url( $this->url( 'traffic' ) ) . '">' . esc_html__( 'All', 'aegivorn-security' ) . '</a> ';
			echo '<a class="button button-small" href="' . esc_url( $this->url( 'traffic', array( 'status_class' => 4 ) ) ) . '">' . esc_html__( '4xx Errors', 'aegivorn-security' ) . '</a> ';
			echo '<a class="button button-small" href="' . esc_url( $this->url( 'traffic', array( 'status_class' => 5 ) ) ) . '">' . esc_html__( '5xx Errors', 'aegivorn-security' ) . '</a> ';
			echo '<a class="button button-small" href="' . esc_url( $this->url( 'traffic', array( 'kind' => 'rest' ) ) ) . '">' . esc_html__( 'wp-json (REST)', 'aegivorn-security' ) . '</a> ';
			echo '<a class="button button-small" href="' . esc_url( $this->url( 'traffic', array( 'kind' => 'ajax' ) ) ) . '">' . esc_html__( 'wc-ajax / admin-ajax', 'aegivorn-security' ) . '</a> ';
			echo '<a class="button button-small" href="' . esc_url( $this->url( 'traffic', array( 'kind' => 'login' ) ) ) . '">' . esc_html__( 'Login', 'aegivorn-security' ) . '</a></div></section>';
		}
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Latest request samples', 'aegivorn-security' ) . '</h2>';
		echo '<p class="ag-caption">' . esc_html( sprintf( /* translators: %s: sampling mode. */ __( 'Sampling mode: %s · Retention: up to 24 hours (max 8,640 slots). Security events are stored separately in Activity log.', 'aegivorn-security' ), (string) $settings['traffic_mode'] ) ) . '</p>';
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
				echo '<tr><td>' . esc_html( Workspace::formatTime( (int) $row['observed'], true ) ) . '</td><td>' . esc_html( $row['kind'] ) . '</td><td>' . esc_html( $row['method'] ) . '</td><td>' . esc_html( $row['status'] ) . '</td><td>' . esc_html( $row['duration_ms'] ) . '</td><td><code dir="ltr">' . esc_html( $network ) . '</code></td></tr>';
			}
			echo '</tbody></table></div>';
		} elseif ( ! Traffic::enabled() ) {
			echo '<p class="notice notice-info">' . esc_html__( 'Traffic recording is currently off. Enable sampling under Recording settings to observe requests.', 'aegivorn-security' ) . '</p>';
		} elseif ( $kind === '' && $status === 0 ) {
			echo '<p>' . esc_html__( 'Traffic recording is active and waiting for the first sampled WordPress request.', 'aegivorn-security' ) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'No traffic samples match these filters.', 'aegivorn-security' ) . ' <a class="button button-small" href="' . esc_url( $this->url( 'traffic' ) ) . '">' . esc_html__( 'Clear filters', 'aegivorn-security' ) . '</a></p>';
		}
		$this->button( 'export_traffic', 'traffic', __( 'Export latest samples as JSON', 'aegivorn-security' ) );
		$this->button( 'traffic_clear', 'traffic', __( 'Clear samples', 'aegivorn-security' ), 0, __( 'Delete stored request samples.', 'aegivorn-security' ) );
		echo '</section></div>';
		echo '<div class="ag-tab-panel" data-ag-tab-panel="settings">';
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Traffic recording', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Security events are recorded separately. Optional traffic sampling stores request categories and masked network identifiers for up to 24 hours.', 'aegivorn-security' ) . '</p>';
		$this->startForm( 'traffic_sampling', 'traffic' );
		echo '<p><label><input type="checkbox" name="sample_traffic" value="1" ' . checked( Traffic::enabled(), true, false ) . '> ' . esc_html__( 'Sample requests handled by WordPress', 'aegivorn-security' ) . '</label> <button class="button button-primary">' . esc_html__( 'Save traffic setting', 'aegivorn-security' ) . '</button></p></form>';
		$this->startForm( 'save', 'traffic' );
		echo '<input type="hidden" name="settings_tab" value="traffic">';
		echo '<p><label><input type="checkbox" name="traffic_ignore_users" value="1" ' . checked( $settings['traffic_ignore_users'], true, false ) . '> ' . esc_html__( 'Exclude logged-in users from traffic sampling', 'aegivorn-security' ) . '</label></p>';
		echo '<p><label for="ag-tr-ips"><strong>' . esc_html__( 'Ignore IPs/CIDRs in traffic sampling (one per line)', 'aegivorn-security' ) . '</strong></label><br><textarea class="large-text code" id="ag-tr-ips" name="traffic_ignore_ips" rows="2" dir="ltr">' . esc_textarea( (string) $settings['traffic_ignore_ips'] ) . '</textarea></p>';
		echo '<p><label for="ag-tr-ua"><strong>' . esc_html__( 'Ignore User-Agent substrings in traffic sampling (one per line)', 'aegivorn-security' ) . '</strong></label><br><textarea class="large-text code" id="ag-tr-ua" name="traffic_ignore_ua" rows="2" dir="ltr">' . esc_textarea( (string) $settings['traffic_ignore_ua'] ) . '</textarea></p>';
		echo '<button class="button button-primary">' . esc_html__( 'Save exclusions', 'aegivorn-security' ) . '</button></form></section></div>';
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
		$threatCache  = ThreatIpFeed::cached();
		$threatCount  = count( is_array( $threatCache['exact'] ?? null ) ? $threatCache['exact'] : array() ) + count( is_array( $threatCache['cidrs'] ?? null ) ? $threatCache['cidrs'] : array() );
		$threatTime   = ! empty( $threatCache['updated'] ) ? Workspace::formatTime( (int) $threatCache['updated'] ) : __( 'Never synced', 'aegivorn-security' );
		$threatStatus = (string) ( $threatCache['status'] ?? '' );
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Open Threat IP Feeds (Spamhaus DROP, Blocklist.de & AbuseIPDB)', 'aegivorn-security' ) . '</h2><p>' . esc_html( sprintf( /* translators: 1: cached IP/CIDR count, 2: last sync time. */ __( 'Cached malicious IPs/CIDRs: %1$s · Last sync: %2$s', 'aegivorn-security' ), number_format_i18n( $threatCount ), $threatTime ) );
		if ( $threatStatus !== '' ) {
			echo ' · <strong>' . esc_html( $threatStatus ) . '</strong>';
		}
		echo '</p>';
		$sources = is_array( $threatCache['sources'] ?? null ) ? $threatCache['sources'] : array();
		if ( $sources ) {
			$this->tableStart( array( __( 'Source', 'aegivorn-security' ), __( 'Status', 'aegivorn-security' ), __( 'Records', 'aegivorn-security' ), __( 'Last attempt (UTC)', 'aegivorn-security' ), __( 'Last success (UTC)', 'aegivorn-security' ) ) );
			foreach ( $sources as $sid => $sdata ) {
				echo '<tr><td><code dir="ltr">' . esc_html( (string) $sid ) . '</code></td><td>' . esc_html( (string) ( $sdata['status'] ?? '—' ) ) . ( ! empty( $sdata['error'] ) ? ' (' . esc_html( (string) $sdata['error'] ) . ')' : '' ) . '</td><td>' . esc_html( number_format_i18n( (int) ( $sdata['count'] ?? 0 ) ) ) . '</td><td>' . esc_html( ! empty( $sdata['last_attempt'] ) ? Workspace::formatTime( (int) $sdata['last_attempt'] ) : '—' ) . '</td><td>' . esc_html( ! empty( $sdata['last_success'] ) ? Workspace::formatTime( (int) $sdata['last_success'] ) : '—' ) . '</td></tr>';
			}
			echo '</tbody></table></div>';
		}
		if ( $mode === 'wordpress' ) {
			$this->button( 'refresh_threat_ips', 'network', __( 'Sync Threat IP Feeds Now', 'aegivorn-security' ) );
		}
		echo ' <a class="button" href="' . esc_url( $this->url( 'datasets' ) ) . '">' . esc_html__( 'Manage datasets & sources', 'aegivorn-security' ) . '</a>';
		echo ' <a class="button" href="' . esc_url( $this->url( 'sites' ) ) . '">' . esc_html__( 'Central Multi-Site Sync', 'aegivorn-security' ) . '</a></section>';
		$whoisTarget = Request::input( $_GET, 'whois', 253 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only Whois lookup query.
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'IP / Domain RDAP Lookup', 'aegivorn-security' ) . '</h2>';
		echo '<form method="get" class="aegivorn-filter"><input type="hidden" name="page" value="aegivorn-security"><input type="hidden" name="section" value="network"><label>' . esc_html__( 'IP or Domain', 'aegivorn-security' ) . ' <input type="text" name="whois" dir="ltr" value="' . esc_attr( $whoisTarget ) . '" placeholder="8.8.8.8"></label> <button class="button button-primary">' . esc_html__( 'Lookup', 'aegivorn-security' ) . '</button></form>';
		if ( $whoisTarget !== '' ) {
			$w = Whois::lookup( $whoisTarget );
			if ( isset( $w['error'] ) ) {
				echo '<p class="notice notice-error">' . esc_html( (string) $w['error'] ) . '</p>';
			} else {
				echo '<dl class="ag-site-data"><dt>Handle</dt><dd>' . esc_html( $w['handle'] ) . '</dd><dt>Name</dt><dd>' . esc_html( $w['name'] ) . '</dd><dt>Country</dt><dd>' . esc_html( $w['country'] ) . '</dd><dt>CIDR</dt><dd><code dir="ltr">' . esc_html( $w['cidr'] ) . '</code></dd></dl>';
			}
		}
		echo '</section>';
	}

	private function sites( SecurityViews $views ): void {
		$views->sites();
		$centralKey   = (string) get_option( 'aegivorn_central_key', '' );
		$centralSites = get_option( 'aegivorn_central_sites', array() );
		$centralSites = is_array( $centralSites ) ? $centralSites : array();
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Independent Multi-Site Central Sync (REST API)', 'aegivorn-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'Separate from WordPress Multisite: connect independent WordPress installs to push validated settings or read status.', 'aegivorn-security' ) . '</p>';
		echo '<p><strong>' . esc_html__( 'Endpoint:', 'aegivorn-security' ) . '</strong> <code dir="ltr">' . esc_html( rest_url( 'aegivorn/v1/central-sync' ) ) . '</code></p>';
		if ( $centralKey !== '' ) {
			echo '<details><summary>' . esc_html__( 'Reveal Central API Key (X-Aegivorn-Central-Key)', 'aegivorn-security' ) . '</summary><p><code dir="ltr">' . esc_html( $centralKey ) . '</code></p></details>';
		}
		$this->button( 'rotate_central_key', 'sites', $centralKey !== '' ? __( 'Rotate Central API Key', 'aegivorn-security' ) : __( 'Generate Central API Key', 'aegivorn-security' ), 0, __( 'Generate a new Central sync key? Existing remote connections using the old key will stop working.', 'aegivorn-security' ) );
		echo '<hr>';
		$this->startForm( 'central_add_site', 'sites' );
		echo '<p><label>' . esc_html__( 'Remote Site URL (HTTPS)', 'aegivorn-security' ) . ' <input name="central_site_url" type="url" dir="ltr" placeholder="https://example.com" required></label> ';
		echo '<label>' . esc_html__( 'Remote Central Key', 'aegivorn-security' ) . ' <input name="central_site_key" type="password" dir="ltr" required></label></p>';
		echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Add this remote site to Central sync.', 'aegivorn-security' ) . '</label></p><button class="button">' . esc_html__( 'Add remote site', 'aegivorn-security' ) . '</button></form>';
		if ( $centralSites ) {
			$curMode = (string) ( Settings::get()['mode'] ?? 'monitor' );
			echo '<p><small>' . esc_html( sprintf( /* translators: %s: current mode. */ __( 'Pushing settings will apply this site\'s current configuration (Mode: %s) to the selected remote site.', 'aegivorn-security' ), $curMode ) ) . '</small></p>';
			$this->tableStart( array( __( 'Site URL', 'aegivorn-security' ), __( 'Actions', 'aegivorn-security' ) ) );
			foreach ( $centralSites as $sid => $site ) {
				echo '<tr><td><code dir="ltr">' . esc_html( (string) ( $site['url'] ?? '' ) ) . '</code></td><td>';
				$this->startForm( 'central_push_site', 'sites' );
				echo '<input type="hidden" name="central_site_id" value="' . esc_attr( (string) $sid ) . '"><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm push', 'aegivorn-security' ) . '</label> <button class="button button-primary">' . esc_html__( 'Push settings', 'aegivorn-security' ) . '</button></form> ';
				$this->startForm( 'central_remove_site', 'sites' );
				echo '<input type="hidden" name="central_site_id" value="' . esc_attr( (string) $sid ) . '"><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm', 'aegivorn-security' ) . '</label> <button class="button">' . esc_html__( 'Remove', 'aegivorn-security' ) . '</button></form></td></tr>';
			}
			echo '</tbody></table></div>';
		} else {
			echo '<p><small>' . esc_html__( 'No remote sites connected yet. Add your first remote site above.', 'aegivorn-security' ) . '</small></p>';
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
		$recentJobs = $this->jobs->recent();
		$activeJob  = null;
		foreach ( $recentJobs as $candidate ) {
			if ( in_array( $candidate['status'], array( 'queued', 'running' ), true ) ) {
				$activeJob = $candidate;
				break;
			}
		}
		if ( $activeJob !== null ) {
			$aid          = (int) $activeJob['id'];
			$findingsInit = $this->jobs->threatCount( $aid );
			$elapsedInit  = max( 1, time() - (int) ( $activeJob['created'] ?? time() ) );
			$estTotal     = $this->jobs->estimateTotal( $activeJob );
			echo '<section class="ag-panel ag-scan-live" style="margin-bottom:16px" data-ag-scan-autotick data-ajax-url="' . esc_url( admin_url( 'admin-ajax.php' ) ) . '" data-nonce="' . esc_attr( wp_create_nonce( 'aegivorn_scan_tick' ) ) . '" data-started="' . esc_attr( (string) ( (int) ( $activeJob['created'] ?? time() ) ) ) . '" data-initial-processed="' . esc_attr( (string) (int) $activeJob['processed'] ) . '" data-est-total="' . esc_attr( (string) ( $estTotal ?? 0 ) ) . '" data-report-url="' . esc_url( $this->url( 'scans', array( 'job' => $aid ) ) ) . '" data-lbl-batch="' . esc_attr__( 'Batch', 'aegivorn-security' ) . '" data-lbl-checked="' . esc_attr__( 'items checked', 'aegivorn-security' ) . '" data-lbl-findings="' . esc_attr__( 'threats', 'aegivorn-security' ) . '" data-lbl-done="' . esc_attr__( 'Scan completed!', 'aegivorn-security' ) . '" data-lbl-retry="' . esc_attr__( 'Temporary timeout — click Run now to continue.', 'aegivorn-security' ) . '" data-lbl-speed="' . esc_attr__( '/s', 'aegivorn-security' ) . '" data-lbl-sec="' . esc_attr__( 'sec', 'aegivorn-security' ) . '" data-lbl-clean="' . esc_attr__( 'No threats found so far', 'aegivorn-security' ) . '" data-lbl-eta="' . esc_attr__( 'remaining', 'aegivorn-security' ) . '">';
			echo '<div class="ag-scan-live-head"><div class="ag-scan-radar-wrap"><div class="ag-scan-radar" data-ag-scan-radar style="--ag-pct:8%"><span data-ag-scan-radar-pct>0%</span></div><div class="ag-scan-live-title"><h3>' . esc_html( sprintf( /* translators: 1: scan id, 2: scan type. */ __( 'Scan #%1$d in progress (%2$s)', 'aegivorn-security' ), $aid, $this->scanLabel( (string) $activeJob['kind'] ) ) ) . '</h3></div></div>';
			echo '<span class="ag-badge" data-ag-scan-badge>' . esc_html( ReasonLabels::jobStatus( (string) $activeJob['status'] ) ) . '</span></div>';
			echo '<ol class="ag-scan-stepper" data-ag-scan-stepper>';
			echo '<li class="is-done" data-step="1">' . esc_html__( '1. Prepare & lock', 'aegivorn-security' ) . '</li>';
			echo '<li class="is-active" data-step="2">' . esc_html__( '2. Inspect files & records', 'aegivorn-security' ) . '</li>';
			echo '<li data-step="3">' . esc_html__( '3. Match hashes & threats', 'aegivorn-security' ) . '</li>';
			echo '<li data-step="4">' . esc_html__( '4. Report ready', 'aegivorn-security' ) . '</li>';
			echo '</ol>';
			echo '<div class="ag-scan-progress" role="progressbar" aria-valuetext="' . esc_attr__( 'Scanning in progress', 'aegivorn-security' ) . '"><div class="ag-scan-progress-bar"></div></div>';
			echo '<div class="ag-scan-stats">';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Processed', 'aegivorn-security' ) . '</span><strong data-ag-stat-processed>' . esc_html( number_format_i18n( (int) $activeJob['processed'] ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat ' . ( $findingsInit > 0 ? 'is-warn' : 'is-ok' ) . '" data-ag-stat-findings-box><span>' . esc_html__( 'Threats found', 'aegivorn-security' ) . '</span><strong data-ag-stat-findings>' . esc_html( number_format_i18n( $findingsInit ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Skipped', 'aegivorn-security' ) . '</span><strong data-ag-stat-skipped>' . esc_html( number_format_i18n( (int) $activeJob['skipped'] ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Elapsed & speed', 'aegivorn-security' ) . '</span><strong data-ag-stat-elapsed>' . esc_html( $elapsedInit . ' ' . __( 'sec', 'aegivorn-security' ) ) . '</strong></div>';
			echo '</div>';
			echo '<p class="description" data-ag-scan-status>' . esc_html__( 'Running scan batches automatically…', 'aegivorn-security' ) . '</p>';
			echo '<ul class="ag-scan-feed" data-ag-scan-threats aria-live="polite"></ul>';
			echo '<ul class="ag-scan-feed" data-ag-scan-feed aria-live="polite"></ul>';
			echo '<div class="ag-scan-complete" data-ag-scan-complete hidden><a class="button button-primary" href="' . esc_url( $this->url( 'scans', array( 'job' => $aid ) ) ) . '">' . esc_html__( 'View report & findings', 'aegivorn-security' ) . '</a></div>';
			echo '<div class="aegivorn-actions" data-ag-scan-actions>';
			$this->button( 'scan_tick', 'scans', __( 'Run now', 'aegivorn-security' ) );
			$this->button( 'pause', 'scans', __( 'Pause', 'aegivorn-security' ), $aid );
			$this->button( 'cancel', 'scans', __( 'Cancel', 'aegivorn-security' ), $aid );
			echo '</div></section>';
		}
		$this->renderTabBar(
			array(
				'review'     => __( 'Needs review', 'aegivorn-security' ),
				'sessions'   => __( 'Logins & sessions', 'aegivorn-security' ),
				'auth'       => __( 'Authentication (2FA)', 'aegivorn-security' ),
				'quarantine' => __( 'Quarantine', 'aegivorn-security' ),
			),
			__( 'Account security sections', 'aegivorn-security' )
		);
		$findings  = ( new WorkspaceData( $this->storage ) )->findingCount( 'users', array( 'Review Account' ) );
		$activeJob = array_values(
			array_filter(
				$this->jobs->recent(),
				static fn ( array $j ): bool => in_array( (string) ( $j['status'] ?? '' ), array( 'queued', 'running', 'paused' ), true )
			)
		);
		echo '<div class="ag-tab-panel" data-ag-tab-panel="review">';
		$riskUsers = ReportEnhancer::highRiskUsers( $this->storage );
		$campaigns = ReportEnhancer::registrationCampaigns();
		if ( $riskUsers ) {
			echo '<section class="ag-panel" style="margin-bottom:16px"><h2>⚠️ ' . esc_html__( 'High-Risk Users (Multi-IP / Failed Logins)', 'aegivorn-security' ) . '</h2>';
			$this->tableStart( array( __( 'User', 'aegivorn-security' ), __( 'Alerts (7d)', 'aegivorn-security' ), __( 'Distinct IPs', 'aegivorn-security' ), __( 'Countries', 'aegivorn-security' ), __( 'Actions', 'aegivorn-security' ) ) );
			foreach ( $riskUsers as $ru ) {
				$ruid = (int) $ru['actor'];
				echo '<tr><td><strong>' . esc_html( (string) $ru['user_login'] ) . '</strong> (#' . (int) $ruid . ')<br><small>' . esc_html( (string) $ru['user_email'] ) . '</small></td>';
				echo '<td>' . esc_html( number_format_i18n( (int) $ru['hits'] ) ) . '</td>';
				echo '<td>' . esc_html( number_format_i18n( (int) $ru['distinct_ips'] ) ) . '</td>';
				echo '<td>' . esc_html( number_format_i18n( (int) $ru['distinct_countries'] ) ) . '</td><td>';
				$this->button( 'force_logout_user', 'users', __( 'Revoke sessions', 'aegivorn-security' ), $ruid );
				echo '</td></tr>';
			}
			echo '</tbody></table></div></section>';
		}
		if ( $campaigns ) {
			echo '<section class="ag-panel" style="margin-bottom:16px"><h2>🕸️ ' . esc_html__( 'Detected Registration Pattern Campaigns', 'aegivorn-security' ) . '</h2>';
			foreach ( $campaigns as $ckey => $cusers ) {
				echo '<details style="margin-bottom:8px;padding:10px;border:1px solid #e2e8f0;border-radius:10px"><summary><strong>' . esc_html( $ckey ) . '</strong> — ' . esc_html( sprintf( /* translators: %d: number of accounts matching the registration pattern. */ __( '%d matching accounts', 'aegivorn-security' ), count( $cusers ) ) ) . '</summary><ul>';
				foreach ( array_slice( $cusers, 0, 20 ) as $cu ) {
					echo '<li><code>' . esc_html( (string) $cu->user_login ) . '</code> · ' . esc_html( (string) $cu->user_email ) . ' (' . esc_html( (string) $cu->user_registered ) . ')</li>';
				}
				echo '</ul></details>';
			}
			echo '</section>';
		}
		echo '<section class="ag-panel"><div class="ag-panel-header"><h2>' . esc_html__( 'Account scan', 'aegivorn-security' ) . '</h2>';
		if ( $activeJob ) {
			echo '<a class="button" href="' . esc_url( $this->url( 'scans' ) ) . '">' . esc_html__( 'Active scan in progress — View Scans', 'aegivorn-security' ) . '</a></div>';
			echo '<p><small>' . esc_html__( 'Only one scan can run or be queued at a time. Run or cancel the current scan on the Scans page first.', 'aegivorn-security' ) . '</small></p>';
		} else {
			$this->startForm( 'start', 'users' );
			echo '<input type="hidden" name="kind" value="users"><button class="button button-primary">' . esc_html__( 'Queue account scan', 'aegivorn-security' ) . '</button></form></div>';
		}
		if ( $findings ) {
			echo '<p>' . esc_html( sprintf( /* translators: %s: number of flagged accounts. */ __( '%s accounts flagged for review in the latest completed scan.', 'aegivorn-security' ), number_format_i18n( $findings['count'] ) ) ) . '</p>';
			echo '<a class="button" href="' . esc_url( $this->url( 'scans', array( 'job' => $findings['job'] ) ) ) . '">' . esc_html__( 'View account findings', 'aegivorn-security' ) . '</a>';
		} else {
			echo '<p>' . esc_html__( 'No completed account scan is available.', 'aegivorn-security' ) . '</p>';
		}
		echo '</section>';
		$quarantineList = ( new AccountQuarantine( $this->log ) )->listQuarantined();
		$selectable     = get_users(
			array(
				'number'  => 100,
				'orderby' => 'registered',
				'order'   => 'DESC',
				'fields'  => array( 'ID', 'user_login' ),
			)
		);
		echo '</div>';
		echo '<div class="ag-tab-panel" data-ag-tab-panel="quarantine">';
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Account quarantine', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Temporarily block sign-in and revoke active sessions without deleting user content.', 'aegivorn-security' ) . '</p>';
		$this->startForm( 'account_quarantine', 'users' );
		echo '<p><label>' . esc_html__( 'Select account', 'aegivorn-security' ) . ' <select name="user_id" required>';
		foreach ( $selectable as $su ) {
			if ( (int) $su->ID === get_current_user_id() ) {
				continue;
			}
			$suObj  = get_userdata( (int) $su->ID );
			$suRole = $suObj && $suObj->roles ? implode( ',', $suObj->roles ) : '—';
			$suHist = get_user_meta( (int) $su->ID, '_aegivorn_login_history', true );
			$suLast = is_array( $suHist ) && isset( $suHist[0]['time'] ) ? Workspace::formatDate( (int) $suHist[0]['time'] ) : __( 'Never', 'aegivorn-security' );
			echo '<option value="' . esc_attr( (string) $su->ID ) . '">' . esc_html( (string) $su->user_login . ' (' . $suRole . ' · ' . $suLast . ')' ) . '</option>';
		}
		$quarantineReasons = array(
			'manual_review'          => __( 'Manual security review', 'aegivorn-security' ),
			'spam_account'           => __( 'Spam / promotional registration', 'aegivorn-security' ),
			'suspicious_session'     => __( 'Suspicious login or session', 'aegivorn-security' ),
			'unauthorized_privilege' => __( 'Unauthorized role or privilege change', 'aegivorn-security' ),
		);
		echo '</select></label> <label>' . esc_html__( 'Reason', 'aegivorn-security' ) . ' <select name="reason">';
		foreach ( $quarantineReasons as $qKey => $qLbl ) {
			echo '<option value="' . esc_attr( $qKey ) . '">' . esc_html( $qLbl ) . '</option>';
		}
		echo '</select></label></p>';
		echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Quarantine this account and revoke its sessions.', 'aegivorn-security' ) . '</label></p><button class="button">' . esc_html__( 'Quarantine account', 'aegivorn-security' ) . '</button></form>';
		if ( $quarantineList ) {
			$this->tableStart( array( __( 'User ID', 'aegivorn-security' ), __( 'Username', 'aegivorn-security' ), __( 'Reason', 'aegivorn-security' ), __( 'Quarantined (UTC)', 'aegivorn-security' ), __( 'Actions', 'aegivorn-security' ) ) );
			foreach ( $quarantineList as $row ) {
				echo '<tr><td>' . esc_html( (string) $row['user_id'] ) . '</td><td>' . esc_html( $row['user_login'] ) . '</td><td>' . esc_html( $row['reason'] ) . '</td><td>' . esc_html( Workspace::formatTime( (int) $row['quarantined_at'] ) ) . '</td><td>';
				$this->startForm( 'account_release', 'users', (int) $row['user_id'] );
				echo '<label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm', 'aegivorn-security' ) . '</label> <button class="button">' . esc_html__( 'Release', 'aegivorn-security' ) . '</button></form></td></tr>';
			}
			echo '</tbody></table></div>';
		}
		echo '</section></div>';
		echo '<div class="ag-tab-panel" data-ag-tab-panel="sessions">';
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Recent user logins & session control', 'aegivorn-security' ) . '</h2>';
		$recentUsers = get_users(
			array(
				'number'  => 50,
				'orderby' => 'registered',
				'order'   => 'DESC',
				'fields'  => array( 'ID', 'user_login' ),
			)
		);
		$loginRows   = array();
		foreach ( $recentUsers as $u ) {
			$uid         = (int) $u->ID;
			$hist        = get_user_meta( $uid, '_aegivorn_login_history', true );
			$last        = is_array( $hist ) && isset( $hist[0] ) && is_array( $hist[0] ) ? $hist[0] : null;
			$loginRows[] = array(
				'user' => $u,
				'last' => $last,
				'time' => $last ? (int) ( $last['time'] ?? 0 ) : 0,
			);
		}
		usort( $loginRows, static fn ( array $a, array $b ): int => $b['time'] <=> $a['time'] );
		$loginRows  = array_slice( $loginRows, 0, 20 );
		$hasHistory = false;
		$this->tableStart( array( __( 'Username', 'aegivorn-security' ), __( 'Active sessions', 'aegivorn-security' ), __( 'IP / Network', 'aegivorn-security' ), __( 'Browser', 'aegivorn-security' ), __( 'Last login', 'aegivorn-security' ), __( 'Status', 'aegivorn-security' ), __( 'Actions', 'aegivorn-security' ) ) );
		foreach ( $loginRows as $lr ) {
			$u        = $lr['user'];
			$last     = $lr['last'];
			$uid      = (int) $u->ID;
			$sessions = class_exists( 'WP_Session_Tokens' ) ? \WP_Session_Tokens::get_instance( $uid )->get_all() : array();
			$latest   = $sessions ? end( $sessions ) : null;
			$ipText   = is_array( $latest ) && ! empty( $latest['ip'] ) ? (string) $latest['ip'] : ( $last && ! empty( $last['network'] ) ? (string) $last['network'] : '—' );
			$uaRaw    = is_array( $latest ) && ! empty( $latest['ua'] ) ? (string) $latest['ua'] : ( $last && ! empty( $last['ua'] ) ? (string) $last['ua'] : '' );
			if ( $last !== null ) {
				$hasHistory = true;
			}
			echo '<tr><td>' . esc_html( (string) $u->user_login ) . '</td><td>' . esc_html( number_format_i18n( count( $sessions ) ) ) . '</td><td><code dir="ltr">' . esc_html( $ipText ) . '</code></td><td>' . esc_html( $this->summarizeUserAgent( $uaRaw ) ) . '</td><td>' . esc_html( $last ? Workspace::formatTime( (int) $last['time'] ) : '—' ) . '</td><td>' . esc_html( $last ? (string) $last['status'] : '—' ) . '</td><td>';
			if ( $uid !== get_current_user_id() ) {
				$this->button( 'force_logout_user', 'users', __( 'Force logout', 'aegivorn-security' ), $uid, __( 'Terminate all active sessions for this user?', 'aegivorn-security' ) );
			}
			$this->button( 'reset_2fa_grace', 'users', __( 'Reset 2FA grace', 'aegivorn-security' ), $uid, __( 'Reset the 2FA enrollment grace period for this user?', 'aegivorn-security' ) );
			echo '</td></tr>';
		}
		echo '</tbody></table></div>';
		if ( ! $hasHistory ) {
			echo '<p><small>' . esc_html__( 'Login history is recorded automatically on new sign-in attempts.', 'aegivorn-security' ) . '</small></p>';
		}
		echo '<div class="ag-panel-actions">';
		$this->button( 'revoke', 'users', __( 'Revoke my other sessions', 'aegivorn-security' ), 0, __( 'Sign out my other WordPress sessions.', 'aegivorn-security' ) );
		if ( (int) get_option( 'aegivorn_lockdown' ) > time() ) {
			$this->button( 'unlock', 'users', __( 'Resume public registration', 'aegivorn-security' ) );
		} elseif ( Settings::get()['registration'] && ! Settings::safeMode() ) {
			$this->button( 'lockdown', 'users', __( 'Pause public registration for one hour', 'aegivorn-security' ), 0, __( 'Pause WordPress and WooCommerce My Account registration. Checkout keeps operating.', 'aegivorn-security' ) );
		}
		echo '</div></section></div>';
		echo '<div class="ag-tab-panel" data-ag-tab-panel="auth">';
		$cov = IdentityVerification::coverageStats( $this->storage, Settings::get() );
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Two-Factor Authentication & Passkey Coverage', 'aegivorn-security' ) . '</h2>';
		echo '<div class="ag-metrics">';
		Workspace::metric( __( 'Managers with TOTP', 'aegivorn-security' ), number_format_i18n( $cov['admins_with_totp'] ) . ' / ' . number_format_i18n( $cov['admins_total'] ), '', 'lock', 'violet' );
		Workspace::metric( __( 'Policy-eligible accounts', 'aegivorn-security' ), number_format_i18n( $cov['eligible_with_totp'] ) . ' / ' . number_format_i18n( $cov['eligible_total'] ), sprintf( /* translators: 1: in grace, 2: expired. */ __( 'In grace: %1$s · Grace expired: %2$s', 'aegivorn-security' ), number_format_i18n( $cov['in_grace'] ), number_format_i18n( $cov['grace_expired'] ) ), 'shield', 'blue' );
		Workspace::metric( __( 'Passkeys', 'aegivorn-security' ), $cov['passkeys_enabled'] ? __( 'Feature enabled', 'aegivorn-security' ) : __( 'Feature disabled', 'aegivorn-security' ), sprintf( /* translators: %s: accounts with registered passkeys. */ __( 'Registered accounts: %s', 'aegivorn-security' ), number_format_i18n( $cov['passkeys_enrolled_cnt'] ) ), 'key', 'green' );
		echo '</div><p><a class="button" href="' . esc_url( $this->url( 'settings', array( 'tab' => 'auth' ) ) ) . '">' . esc_html__( 'Configure 2FA & Passkeys policy', 'aegivorn-security' ) . '</a></p></section></div>';
		echo '<div class="ag-tab-panel" data-ag-tab-panel="review">';

		$spamPage    = max( 1, absint( Request::input( $_GET, 'spam_page', 6 ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only pagination.
		$spamPreview = $this->findSpamUserPreview( $spamPage, 25 );
		$wooKnown    = class_exists( 'WooCommerce' ) && function_exists( 'wc_get_customer_order_count' );
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Spam customer review & cleanup', 'aegivorn-security' ) . '</h2>';
		echo '<p>' . esc_html( sprintf( /* translators: %s: total detected spam accounts. */ __( 'Detected %s customer/subscriber account(s) matching spam patterns. Quarantine is reversible; permanent deletion requires verified zero WooCommerce orders.', 'aegivorn-security' ), number_format_i18n( $spamPreview['total'] ) ) ) . '</p>';
		if ( ! $wooKnown ) {
			echo '<p class="notice notice-warning"><strong>' . esc_html__( 'WooCommerce order data is unavailable:', 'aegivorn-security' ) . '</strong> ' . esc_html__( 'Order counts cannot be verified as zero, so permanent deletion is disabled. Reversible quarantine remains available.', 'aegivorn-security' ) . '</p>';
		}
		if ( $spamPreview['items'] ) {
			$this->startForm( 'bulk_quarantine_spam_users', 'users' );
			echo '<div class="aegivorn-table" data-ag-no-search="1" tabindex="0" role="region" aria-label="' . esc_attr__( 'Data table', 'aegivorn-security' ) . '"><table class="widefat striped"><thead><tr>';
			echo '<th scope="col"><input type="checkbox" data-ag-check-all="spam_user_ids[]" checked aria-label="' . esc_attr__( 'Select all on page', 'aegivorn-security' ) . '"></th>';
			foreach ( array( __( 'ID', 'aegivorn-security' ), __( 'Username', 'aegivorn-security' ), __( 'Role', 'aegivorn-security' ), __( 'Flag reason', 'aegivorn-security' ), __( 'Order status', 'aegivorn-security' ) ) as $col ) {
				echo '<th scope="col">' . esc_html( $col ) . '</th>';
			}
			echo '</tr></thead><tbody>';
			foreach ( $spamPreview['items'] as $sp ) {
				$ordText = $sp['orders'] === null ? __( 'WooCommerce inactive — unverified', 'aegivorn-security' ) : sprintf( /* translators: %s: order count. */ __( '%s orders', 'aegivorn-security' ), number_format_i18n( $sp['orders'] ) );
				echo '<tr><td><input type="checkbox" name="spam_user_ids[]" value="' . esc_attr( (string) $sp['id'] ) . '" checked></td><td>' . esc_html( (string) $sp['id'] ) . '</td><td>' . esc_html( $sp['login'] ) . '</td><td>' . esc_html( $sp['role'] ) . '</td><td>' . esc_html( ReasonLabels::describe( $sp['reason'] ) ) . '</td><td>' . esc_html( $ordText ) . '</td></tr>';
			}
			echo '</tbody></table></div>';
			echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Quarantine the selected accounts and revoke their active sessions (reversible).', 'aegivorn-security' ) . '</label></p>';
			echo '<p><button class="button button-primary">' . esc_html__( 'Quarantine selected accounts', 'aegivorn-security' ) . '</button></p></form>';
			if ( $wooKnown ) {
				echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-ag-sync-checks="spam_user_ids[]">';
				wp_nonce_field( 'aegivorn_action' );
				echo '<input type="hidden" name="action" value="aegivorn_action"><input type="hidden" name="operation" value="bulk_delete_spam_users"><input type="hidden" name="section" value="users"><input type="hidden" name="target" value="0">';
				echo '<div data-ag-synced-inputs>';
				foreach ( $spamPreview['items'] as $sp ) {
					echo '<input type="hidden" name="spam_user_ids[]" value="' . esc_attr( (string) $sp['id'] ) . '">';
				}
				echo '</div>';
				echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm selection for deletion.', 'aegivorn-security' ) . '</label><br>';
				echo '<label><input type="checkbox" name="confirm_delete_permanent" value="1" required> ' . esc_html__( 'Permanently delete these accounts (only accounts still having 0 verified orders at execution time will be deleted).', 'aegivorn-security' ) . '</label></p>';
				echo '<p><button class="button">' . esc_html__( 'Permanently delete selected (0 orders)', 'aegivorn-security' ) . '</button></p></form>';
			}
			if ( $spamPreview['total'] > 25 ) {
				echo '<div class="aegivorn-panel" style="margin-top:12px" data-ag-bulk-cleanup data-nonce="' . esc_attr( wp_create_nonce( 'aegivorn_cleanup_batch' ) ) . '" data-total="' . esc_attr( (string) $spamPreview['total'] ) . '">';
				echo '<h3>' . esc_html__( 'Safe batched cleanup (all matching accounts)', 'aegivorn-security' ) . '</h3>';
				echo '<p class="description">' . esc_html__( 'Processes 20 accounts per background request so the site stays fast and never times out.', 'aegivorn-security' ) . '</p>';
				echo '<p><label>' . esc_html__( 'Action', 'aegivorn-security' ) . ' <select data-ag-cleanup-mode><option value="quarantine">' . esc_html__( 'Quarantine all matching (reversible)', 'aegivorn-security' ) . '</option>';
				if ( $wooKnown ) {
					echo '<option value="delete">' . esc_html__( 'Permanently delete all matching (0 orders only)', 'aegivorn-security' ) . '</option>';
				}
				echo '</select></label></p>';
				echo '<p><label><input type="checkbox" data-ag-cleanup-confirm> ' . esc_html__( 'I confirm running batched cleanup across all matching spam accounts.', 'aegivorn-security' ) . '</label></p>';
				echo '<p><button type="button" class="button button-primary" data-ag-cleanup-start>' . esc_html__( 'Start safe batched cleanup', 'aegivorn-security' ) . '</button> <button type="button" class="button" data-ag-cleanup-stop hidden>' . esc_html__( 'Stop', 'aegivorn-security' ) . '</button></p>';
				echo '<p class="description" data-ag-cleanup-status aria-live="polite"></p></div>';
			}
			if ( $spamPreview['total_pages'] > 1 ) {
				echo '<p>';
				if ( $spamPage > 1 ) {
					echo '<a class="button" href="' . esc_url( $this->url( 'users', array( 'spam_page' => $spamPage - 1 ) ) ) . '">' . esc_html__( 'Previous page', 'aegivorn-security' ) . '</a> ';
				}
				echo esc_html( sprintf( /* translators: 1: current page, 2: total pages. */ __( 'Page %1$s of %2$s', 'aegivorn-security' ), number_format_i18n( $spamPage ), number_format_i18n( $spamPreview['total_pages'] ) ) );
				if ( $spamPage < $spamPreview['total_pages'] ) {
					echo ' <a class="button" href="' . esc_url( $this->url( 'users', array( 'spam_page' => $spamPage + 1 ) ) ) . '">' . esc_html__( 'Next page', 'aegivorn-security' ) . '</a>';
				}
				echo '</p>';
			}
		}
		echo '</section>';
		$this->emergencyAdminAudit();
		echo '</div>';
	}

	private function emergencyAdminAudit(): void {
		$admins = get_users(
			array(
				'role'    => 'administrator',
				'number'  => 100,
				'orderby' => 'registered',
				'order'   => 'DESC',
				'fields'  => array( 'ID', 'user_login', 'user_email', 'user_registered' ),
			)
		);
		$others = array_values( array_filter( $admins, static fn ( object $u ): bool => (int) $u->ID !== get_current_user_id() ) );
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Emergency Administrator Audit', 'aegivorn-security' ) . '</h2><p>' . esc_html__( 'Review all other Administrator accounts. Immediately demote and quarantine any unknown or spam administrator.', 'aegivorn-security' ) . '</p>';
		if ( ! $others ) {
			echo '<p>' . esc_html__( 'No other Administrator accounts exist on this site.', 'aegivorn-security' ) . '</p></section>';
			return;
		}
		$keywords     = (string) ( Settings::get()['blocked_username_keywords'] ?? '' );
		$domains      = Dataset::get()['domains'];
		$hasSpamAdmin = false;
		$this->tableStart( array( __( 'Username', 'aegivorn-security' ), __( 'Email', 'aegivorn-security' ), __( 'Registered (UTC)', 'aegivorn-security' ), __( 'Risk', 'aegivorn-security' ), __( 'Actions', 'aegivorn-security' ) ) );
		foreach ( $others as $adm ) {
			$aid  = (int) $adm->ID;
			$risk = IdentityRisk::evaluate( (string) $adm->user_login, (string) $adm->user_email, $domains, $keywords );
			if ( $risk['score'] >= 65 ) {
				$hasSpamAdmin = true;
			}
			echo '<tr><td>' . esc_html( (string) $adm->user_login ) . '</td><td><code dir="ltr">' . esc_html( (string) $adm->user_email ) . '</code></td><td>' . esc_html( (string) $adm->user_registered ) . '</td><td>' . esc_html( $risk['score'] >= 65 ? __( 'Suspicious', 'aegivorn-security' ) : __( 'Review', 'aegivorn-security' ) ) . '</td><td>';
			$this->button( 'demote_quarantine_admin', 'users', __( 'Demote & Quarantine', 'aegivorn-security' ), $aid, __( 'Demote this Administrator to Subscriber and quarantine the account?', 'aegivorn-security' ) );
			echo '</td></tr>';
		}
		echo '</tbody></table></div>';
		if ( $hasSpamAdmin ) {
			echo '<div class="ag-panel-actions">';
			$this->button( 'bulk_demote_spam_admins', 'users', __( 'Demote & quarantine all suspicious admins', 'aegivorn-security' ), 0, __( 'Demote all matching suspicious Administrator accounts to Subscriber and quarantine them?', 'aegivorn-security' ) );
			echo '</div>';
		}
		echo '</section>';
	}

	private function summarizeUserAgent( string $ua ): string {
		if ( $ua === '' ) {
			return '—';
		}
		$browser = str_contains( $ua, 'Edg/' ) ? 'Edge' : ( str_contains( $ua, 'Firefox/' ) ? 'Firefox' : ( str_contains( $ua, 'Chrome/' ) ? 'Chrome' : ( str_contains( $ua, 'Safari/' ) ? 'Safari' : 'Browser' ) ) );
		$os      = str_contains( $ua, 'Windows' ) ? 'Windows' : ( str_contains( $ua, 'Android' ) ? 'Android' : ( str_contains( $ua, 'iPhone' ) || str_contains( $ua, 'iPad' ) ? 'iOS' : ( str_contains( $ua, 'Mac OS X' ) ? 'macOS' : ( str_contains( $ua, 'Linux' ) ? 'Linux' : '' ) ) ) );
		return $os !== '' ? $browser . ' / ' . $os : $browser;
	}

	private function findSpamUserPreview( int $page = 1, int $perPage = 25 ): array {
		$keywords = (string) ( Settings::get()['blocked_username_keywords'] ?? '' );
		$domains  = Dataset::get()['domains'];
		$matched  = array();
		$offset   = 0;
		$batch    = 200;
		do {
			$users = get_users(
				array(
					'role__in' => array( 'customer', 'subscriber' ),
					'number'   => $batch,
					'offset'   => $offset,
					'orderby'  => 'ID',
					'order'    => 'DESC',
					'fields'   => array( 'ID', 'user_login', 'user_email' ),
				)
			);
			foreach ( $users as $u ) {
				$uid = (int) $u->ID;
				if ( $uid === get_current_user_id() || user_can( $uid, 'manage_options' ) || AccountQuarantine::isQuarantined( $uid ) ) {
					continue;
				}
				$risk   = IdentityRisk::evaluate( (string) $u->user_login, (string) $u->user_email, $domains, $keywords );
				$orders = AccountQuarantine::orderCountOrNull( $uid );
				if ( ! AccountQuarantine::canCleanupUser( false, false, $risk['score'], $orders, false ) ) {
					continue;
				}
				$uObj      = get_userdata( $uid );
				$matched[] = array(
					'id'     => $uid,
					'login'  => (string) $u->user_login,
					'role'   => $uObj && $uObj->roles ? implode( ', ', $uObj->roles ) : 'customer',
					'reason' => (string) ( array_key_first( $risk['signals'] ) ?? 'registration_risk' ),
					'orders' => $orders,
				);
			}
			$fetched      = count( $users );
			$matchedCount = count( $matched );
			$offset      += $batch;
		} while ( $fetched === $batch && $matchedCount < 2000 );
		$total      = count( $matched );
		$totalPages = max( 1, (int) ceil( $total / $perPage ) );
		$page       = min( $page, $totalPages );
		return array(
			'total'       => $total,
			'total_pages' => $totalPages,
			'items'       => array_slice( $matched, ( $page - 1 ) * $perPage, $perPage ),
		);
	}

	private function reports( SecurityViews $views ): void {
		$report   = $views->report();
		$days     = (int) $report['period_days'];
		$settings = Settings::get();
		$weighted = ReportEnhancer::weightedScore( $settings, $this->storage );
		$topSum   = $this->log->topSummary( $days );
		echo '<section class="ag-panel ag-print-report"><div class="ag-panel-header"><div><h2>' . esc_html__( 'Executive Security Report', 'aegivorn-security' ) . '</h2><p class="ag-caption">' . esc_html( get_bloginfo( 'name' ) . ' · ' . home_url() . ' · ' . Workspace::formatTime( time(), true ) ) . '</p></div><div class="ag-ev-toolbar-group"><button class="button button-primary" type="button" onclick="window.print()">🖨️ ' . esc_html__( 'Print / Save PDF', 'aegivorn-security' ) . '</button>';
		$this->button( 'send_executive_digest', 'reports', __( 'Send Digest Now', 'aegivorn-security' ) );
		echo '</div></div>';
		echo '<form method="get" class="ag-filter-controls"><input type="hidden" name="page" value="aegivorn-security"><input type="hidden" name="section" value="reports"><label for="ag-rep-days">' . esc_html__( 'Period', 'aegivorn-security' ) . '</label> <select id="ag-rep-days" name="days"><option value="1" ' . selected( $days, 1, false ) . '>' . esc_html__( '1 day', 'aegivorn-security' ) . '</option><option value="7" ' . selected( $days, 7, false ) . '>' . esc_html__( '7 days', 'aegivorn-security' ) . '</option><option value="30" ' . selected( $days, 30, false ) . '>' . esc_html__( '30 days', 'aegivorn-security' ) . '</option></select> <button class="button">' . esc_html__( 'Apply', 'aegivorn-security' ) . '</button></form>';
		echo '<p><strong>' . esc_html( sprintf( /* translators: %d: security score out of 100. */ __( 'Overall Security Score: %d / 100', 'aegivorn-security' ), (int) $weighted['total'] ) ) . '</strong> · ' . esc_html( sprintf( /* translators: %s: number of UTC reporting days. */ __( 'Reporting period: %s days.', 'aegivorn-security' ), number_format_i18n( $days ) ) ) . '</p><div class="ag-metrics">';
		Workspace::metric( __( 'Actions taken (blocks)', 'aegivorn-security' ), $report['actions_taken'] === null ? '—' : number_format_i18n( $report['actions_taken'] ), '', 'lock', 'violet' );
		Workspace::metric( __( 'Failed logins', 'aegivorn-security' ), $report['activity']['failed'] === null ? '—' : number_format_i18n( $report['activity']['failed'] ), '', 'pulse', 'blue' );
		Workspace::metric( __( 'Open incidents', 'aegivorn-security' ), $report['open_incidents'] === null ? '—' : number_format_i18n( $report['open_incidents'] ), '', 'target', 'amber' );
		Workspace::metric( __( 'New findings / remaining', 'aegivorn-security' ), number_format_i18n( (int) $report['new_findings'] ) . ' / ' . number_format_i18n( (int) $report['remaining_items'] ), '', 'alert', 'green' );
		echo '</div>';
		if ( ! empty( $topSum['countries'] ) || ! empty( $topSum['ips'] ) ) {
			echo '<div class="ag-ev-top-grid" style="margin-top:14px">';
			echo '<div class="ag-ev-top-card"><h4>🌍 ' . esc_html__( 'Top Countries', 'aegivorn-security' ) . '</h4><ul class="ag-ev-top-list">';
			foreach ( $topSum['countries'] as $c ) {
				echo '<li><span>' . esc_html( IpIntel::flag( (string) $c['country'] ) . ' ' . IpIntel::countryName( (string) $c['country'] ) ) . '</span><strong>' . esc_html( number_format_i18n( (int) $c['cnt'] ) ) . '</strong></li>';
			}
			echo '</ul></div><div class="ag-ev-top-card"><h4>🎯 ' . esc_html__( 'Top Attacking IPs', 'aegivorn-security' ) . '</h4><ul class="ag-ev-top-list">';
			foreach ( $topSum['ips'] as $ipr ) {
				echo '<li><span dir="ltr">' . esc_html( IpIntel::flag( (string) $ipr['country'] ) . ' ' . (string) $ipr['ip'] ) . '</span><strong>' . esc_html( number_format_i18n( (int) $ipr['cnt'] ) ) . '</strong></li>';
			}
			echo '</ul></div></div>';
		}
		echo '<div class="ag-panel-actions" style="margin-top:14px">';
		$this->button( 'export_report', 'reports', __( 'Export filtered summary report (JSON)', 'aegivorn-security' ) );
		$this->button( 'export_csv', 'reports', __( 'Export latest 500 events (CSV)', 'aegivorn-security' ) );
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
		$recentJobs = $this->jobs->recent();
		$activeJob  = null;
		foreach ( $recentJobs as $candidate ) {
			if ( in_array( $candidate['status'], array( 'queued', 'running' ), true ) ) {
				$activeJob = $candidate;
				break;
			}
		}
		if ( $activeJob !== null ) {
			$aid          = (int) $activeJob['id'];
			$findingsInit = $this->jobs->threatCount( $aid );
			$elapsedInit  = max( 1, time() - (int) ( $activeJob['created'] ?? time() ) );
			$estTotal     = $this->jobs->estimateTotal( $activeJob );
			echo '<section class="ag-panel ag-scan-live" style="margin-bottom:16px" data-ag-scan-autotick data-ajax-url="' . esc_url( admin_url( 'admin-ajax.php' ) ) . '" data-nonce="' . esc_attr( wp_create_nonce( 'aegivorn_scan_tick' ) ) . '" data-started="' . esc_attr( (string) ( (int) ( $activeJob['created'] ?? time() ) ) ) . '" data-initial-processed="' . esc_attr( (string) (int) $activeJob['processed'] ) . '" data-est-total="' . esc_attr( (string) ( $estTotal ?? 0 ) ) . '" data-report-url="' . esc_url( $this->url( 'scans', array( 'job' => $aid ) ) ) . '" data-lbl-batch="' . esc_attr__( 'Batch', 'aegivorn-security' ) . '" data-lbl-checked="' . esc_attr__( 'items checked', 'aegivorn-security' ) . '" data-lbl-findings="' . esc_attr__( 'threats', 'aegivorn-security' ) . '" data-lbl-done="' . esc_attr__( 'Scan completed!', 'aegivorn-security' ) . '" data-lbl-retry="' . esc_attr__( 'Temporary timeout — click Run now to continue.', 'aegivorn-security' ) . '" data-lbl-speed="' . esc_attr__( '/s', 'aegivorn-security' ) . '" data-lbl-sec="' . esc_attr__( 'sec', 'aegivorn-security' ) . '" data-lbl-clean="' . esc_attr__( 'No threats found so far', 'aegivorn-security' ) . '" data-lbl-eta="' . esc_attr__( 'remaining', 'aegivorn-security' ) . '">';
			echo '<div class="ag-scan-live-head"><div class="ag-scan-radar-wrap"><div class="ag-scan-radar" data-ag-scan-radar style="--ag-pct:8%"><span data-ag-scan-radar-pct>0%</span></div><div class="ag-scan-live-title"><h3>' . esc_html( sprintf( /* translators: 1: scan id, 2: scan type. */ __( 'Scan #%1$d in progress (%2$s)', 'aegivorn-security' ), $aid, $this->scanLabel( (string) $activeJob['kind'] ) ) ) . '</h3></div></div>';
			echo '<span class="ag-badge" data-ag-scan-badge>' . esc_html( ReasonLabels::jobStatus( (string) $activeJob['status'] ) ) . '</span></div>';
			echo '<ol class="ag-scan-stepper" data-ag-scan-stepper>';
			echo '<li class="is-done" data-step="1">' . esc_html__( '1. Prepare & lock', 'aegivorn-security' ) . '</li>';
			echo '<li class="is-active" data-step="2">' . esc_html__( '2. Inspect files & records', 'aegivorn-security' ) . '</li>';
			echo '<li data-step="3">' . esc_html__( '3. Match hashes & threats', 'aegivorn-security' ) . '</li>';
			echo '<li data-step="4">' . esc_html__( '4. Report ready', 'aegivorn-security' ) . '</li>';
			echo '</ol>';
			echo '<div class="ag-scan-progress" role="progressbar" aria-valuetext="' . esc_attr__( 'Scanning in progress', 'aegivorn-security' ) . '"><div class="ag-scan-progress-bar"></div></div>';
			echo '<div class="ag-scan-stats">';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Processed', 'aegivorn-security' ) . '</span><strong data-ag-stat-processed>' . esc_html( number_format_i18n( (int) $activeJob['processed'] ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat ' . ( $findingsInit > 0 ? 'is-warn' : 'is-ok' ) . '" data-ag-stat-findings-box><span>' . esc_html__( 'Threats found', 'aegivorn-security' ) . '</span><strong data-ag-stat-findings>' . esc_html( number_format_i18n( $findingsInit ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Skipped', 'aegivorn-security' ) . '</span><strong data-ag-stat-skipped>' . esc_html( number_format_i18n( (int) $activeJob['skipped'] ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Elapsed & speed', 'aegivorn-security' ) . '</span><strong data-ag-stat-elapsed>' . esc_html( $elapsedInit . ' ' . __( 'sec', 'aegivorn-security' ) ) . '</strong></div>';
			echo '</div>';
			echo '<p class="description" data-ag-scan-status>' . esc_html__( 'Running scan batches automatically…', 'aegivorn-security' ) . '</p>';
			echo '<ul class="ag-scan-feed" data-ag-scan-threats aria-live="polite"></ul>';
			echo '<ul class="ag-scan-feed" data-ag-scan-feed aria-live="polite"></ul>';
			echo '<div class="ag-scan-complete" data-ag-scan-complete hidden><a class="button button-primary" href="' . esc_url( $this->url( 'scans', array( 'job' => $aid ) ) ) . '">' . esc_html__( 'View report & findings', 'aegivorn-security' ) . '</a></div>';
			echo '<div class="aegivorn-actions" data-ag-scan-actions>';
			$this->button( 'scan_tick', 'scans', __( 'Run now', 'aegivorn-security' ) );
			$this->button( 'pause', 'scans', __( 'Pause', 'aegivorn-security' ), $aid );
			$this->button( 'cancel', 'scans', __( 'Cancel', 'aegivorn-security' ), $aid );
			echo '</div></section>';
		}
		$this->renderTabBar(
			array(
				'new'      => __( 'New scan', 'aegivorn-security' ),
				'runs'     => __( 'Runs', 'aegivorn-security' ),
				'findings' => __( 'Findings', 'aegivorn-security' ),
				'compare'  => __( 'Compare', 'aegivorn-security' ),
			),
			__( 'Scan center sections', 'aegivorn-security' )
		);
		$core        = CoreChecksums::cached();
		$hasBaseline = (bool) get_option( 'aegivorn_baseline' );
		echo '<div class="ag-tab-panel" data-ag-tab-panel="new">';
		echo '<section class="aegivorn-panel"><h3>' . esc_html__( 'Queue a read-only scan', 'aegivorn-security' ) . '</h3>';
		$this->startForm( 'start', 'scans' );
		echo '<label for="aegivorn-kind">' . esc_html__( 'Scan type', 'aegivorn-security' ) . '</label> <select id="aegivorn-kind" name="kind">';
		foreach ( Jobs::TYPES as $kind ) {
			$disabled = ( in_array( $kind, array( 'core', 'core_extra' ), true ) && ! $core ) || ( $kind === 'integrity' && ! $hasBaseline );
			$suffix   = $disabled ? ' (' . __( 'Prerequisite needed', 'aegivorn-security' ) . ')' : '';
			echo '<option value="' . esc_attr( $kind ) . '"' . ( $disabled ? ' disabled' : '' ) . '>' . esc_html( $this->scanLabel( $kind ) . $suffix ) . '</option>';
		}
		echo '</select> <button class="button button-primary">' . esc_html__( 'Start scan now', 'aegivorn-security' ) . '</button></form>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="margin-top:8px">';
		wp_nonce_field( 'aegivorn_action' );
		echo '<input type="hidden" name="action" value="aegivorn_action"><input type="hidden" name="operation" value="start"><input type="hidden" name="section" value="scans"><input type="hidden" name="target" value="0"><input type="hidden" name="kind" value="plugins">';
		echo '<button class="button">' . esc_html__( 'Quick scan (Plugins & Themes ~30s)', 'aegivorn-security' ) . '</button></form>';
		if ( ! $core ) {
			echo '<p><small>' . esc_html__( 'Core checksum scans require downloading official WordPress checksums first.', 'aegivorn-security' ) . ' <a href="' . esc_url( $this->url( 'network' ) ) . '">' . esc_html__( 'Download checksums', 'aegivorn-security' ) . '</a></small></p>';
		}
		if ( ! $hasBaseline ) {
			echo '<p><small>' . esc_html__( 'Integrity comparison requires an Integrity baseline scan first.', 'aegivorn-security' ) . '</small></p>';
		}
		echo '<p>' . esc_html__( 'One active job is allowed per site. Scans run automatically while this page is open, or via WP-Cron / WP-CLI. An integrity baseline records local files and their hashes at scan time.', 'aegivorn-security' ) . '</p></section></div>';
		echo '<div class="ag-tab-panel" data-ag-tab-panel="runs">';
		if ( $activeJob === null ) {
			echo '<p title="' . esc_attr__( 'Manually process the next batch of files or records immediately instead of waiting for WP-Cron.', 'aegivorn-security' ) . '">';
			$this->button( 'scan_tick', 'scans', __( 'Run one pending scan batch', 'aegivorn-security' ) );
			echo '</p>';
		}
		echo '<section class="aegivorn-panel"><h3>' . esc_html__( 'LiteSpeed Noabort Compatibility (.htaccess)', 'aegivorn-security' ) . '</h3><p>' . esc_html( ServerRules::litespeedNoabortEnabled() ? __( 'LiteSpeed noabort rule is active in .htaccess.', 'aegivorn-security' ) : __( 'Prevent LiteSpeed servers from aborting long-running security scans.', 'aegivorn-security' ) ) . '</p>';
		if ( ServerRules::litespeedNoabortEnabled() ) {
			$this->button( 'disable_litespeed_noabort', 'scans', __( 'Remove LiteSpeed Noabort', 'aegivorn-security' ), 0, __( 'Remove the LiteSpeed noabort rule from .htaccess?', 'aegivorn-security' ) );
		} else {
			$this->button( 'enable_litespeed_noabort', 'scans', __( 'Enable LiteSpeed Noabort', 'aegivorn-security' ), 0, __( 'Write LiteSpeed noabort rule to root .htaccess?', 'aegivorn-security' ) );
		}
		echo '</section>';
		echo '<section class="aegivorn-panel"><h3>' . esc_html__( 'Official WordPress core checksums', 'aegivorn-security' ) . '</h3>';
		if ( $core ) {
			echo '<p>' . esc_html( $core['release']['version'] . ' · ' . $core['release']['locale'] . ' · ' . Workspace::formatTime( (int) $core['fetched'] ) ) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'No checksum manifest is cached for the current WordPress release.', 'aegivorn-security' ) . '</p>';
		}
		echo '<p><a class="button" href="' . esc_url( $this->url( 'network' ) ) . '">' . esc_html__( 'Manage checksum downloads', 'aegivorn-security' ) . '</a></p>';
		echo '</section>';
		$this->tableStart( array( __( 'Scan', 'aegivorn-security' ), __( 'Status', 'aegivorn-security' ), __( 'Processed / skipped', 'aegivorn-security' ), __( 'Updated', 'aegivorn-security' ), __( 'Actions', 'aegivorn-security' ) ) );
		foreach ( $recentJobs as $row ) {
			$id = (int) $row['id'];
			echo '<tr><td><a href="' . esc_url( $this->url( 'scans', array( 'job' => $id ) ) ) . '">' . esc_html( '#' . $id . ' ' . $this->scanLabel( $row['kind'] ) ) . '</a></td><td>' . esc_html( ReasonLabels::jobStatus( (string) $row['status'] ) ) . '</td><td>' . esc_html( $row['processed'] . ' / ' . $row['skipped'] ) . '</td><td>' . esc_html( Workspace::formatTime( (int) $row['updated'] ) ) . '</td><td class="aegivorn-actions">';
			if ( in_array( $row['status'], array( 'queued', 'running' ), true ) ) {
				$this->button( 'scan_tick', 'scans', __( 'Run now', 'aegivorn-security' ) );
			}
			if ( in_array( $row['status'], array( 'queued', 'running', 'paused' ), true ) ) {
				$this->button( $row['status'] === 'paused' ? 'resume' : 'pause', 'scans', $row['status'] === 'paused' ? __( 'Resume', 'aegivorn-security' ) : __( 'Pause', 'aegivorn-security' ), $id );
				$this->button( 'cancel', 'scans', __( 'Cancel', 'aegivorn-security' ), $id );
			}
			$threatCnt = $this->jobs->threatCount( $id );
			if ( $threatCnt > 0 && in_array( $row['status'], array( 'completed', 'limited', 'cancelled', 'paused' ), true ) ) {
				echo '<a class="button button-small" href="' . esc_url( $this->url( 'scans', array( 'job' => $id ) ) ) . '">' . esc_html( sprintf( /* translators: %s: threat count. */ __( 'Findings (%s)', 'aegivorn-security' ), number_format_i18n( $threatCnt ) ) ) . '</a> ';
			}
			if ( $row['kind'] === 'baseline' && $row['status'] === 'completed' ) {
				$this->button( 'pin', 'scans', __( 'Use baseline', 'aegivorn-security' ), $id, __( 'Use this snapshot as the comparison baseline.', 'aegivorn-security' ) );
			}
			echo '</td></tr>';
		}
		echo '</tbody></table></div>';
		echo '</div><div class="ag-tab-panel" data-ag-tab-panel="findings">';
		if ( Workspace::preferences()['ui_mode'] === 'advanced' ) {
			echo '<section class="aegivorn-panel"><h3>' . esc_html__( 'Core and plugin file repair', 'aegivorn-security' ) . '</h3><p>' . esc_html__( 'Restore a modified core or WordPress.org plugin file after verifying its official checksum.', 'aegivorn-security' ) . '</p>';
			$this->startForm( 'core_repair', 'scans' );
			echo '<p><label>' . esc_html__( 'Core relative path', 'aegivorn-security' ) . ' <input name="relative_path" type="text" dir="ltr" maxlength="255" placeholder="wp-includes/version.php" required></label></p>';
			echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Replace core file after checksum verification.', 'aegivorn-security' ) . '</label></p><button class="button">' . esc_html__( 'Repair core file', 'aegivorn-security' ) . '</button></form>';
			$this->startForm( 'plugin_repair', 'scans' );
			$installedPlugins = function_exists( 'get_plugins' ) ? get_plugins() : array();
			if ( $installedPlugins ) {
				echo '<p><label>' . esc_html__( 'Installed plugin (auto-fill slug & version)', 'aegivorn-security' ) . ' <select data-ag-plugin-picker data-slug-target="#ag-repair-slug" data-ver-target="#ag-repair-ver"><option value="">' . esc_html__( '— Select a plugin —', 'aegivorn-security' ) . '</option>';
				foreach ( $installedPlugins as $pFile => $pMeta ) {
					$pSlug = strpos( $pFile, '/' ) !== false ? strtok( $pFile, '/' ) : pathinfo( $pFile, PATHINFO_FILENAME );
					$pVer  = (string) ( $pMeta['Version'] ?? '' );
					echo '<option value="' . esc_attr( (string) $pSlug ) . '" data-version="' . esc_attr( $pVer ) . '">' . esc_html( (string) ( $pMeta['Name'] ?? $pSlug ) . ' (' . $pVer . ')' ) . '</option>';
				}
				echo '</select></label></p>';
			}
			echo '<p><label>' . esc_html__( 'Plugin slug', 'aegivorn-security' ) . ' <input id="ag-repair-slug" name="plugin_slug" type="text" dir="ltr" maxlength="100" required></label> <label>' . esc_html__( 'Version', 'aegivorn-security' ) . ' <input id="ag-repair-ver" name="plugin_version" type="text" dir="ltr" maxlength="32" required></label> <label>' . esc_html__( 'Relative path', 'aegivorn-security' ) . ' <input name="relative_path" type="text" dir="ltr" maxlength="255" placeholder="readme.txt" required></label></p>';
			echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Replace plugin file after checksum verification.', 'aegivorn-security' ) . '</label></p><button class="button">' . esc_html__( 'Repair plugin file', 'aegivorn-security' ) . '</button></form></section>';
		}
		echo '</div><div class="ag-tab-panel" data-ag-tab-panel="compare">';
		$completedFileJobs = array_values(
			array_filter(
				$this->jobs->recent(),
				static fn ( array $j ): bool => in_array( $j['kind'], array( 'files', 'baseline', 'integrity' ), true ) && in_array( $j['status'], array( 'completed', 'limited' ), true )
			)
		);
		if ( count( $completedFileJobs ) >= 2 && Workspace::preferences()['ui_mode'] === 'advanced' ) {
			$cmpA = absint( Request::input( $_GET, 'compare_a', 10 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only scan diff selector.
			$cmpB = absint( Request::input( $_GET, 'compare_b', 10 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only scan diff selector.
			echo '<section class="aegivorn-panel ag-section-gap"><h3>' . esc_html__( 'Compare two scans (Diff Viewer)', 'aegivorn-security' ) . '</h3>';
			echo '<form method="get" class="ag-filter-controls"><input type="hidden" name="page" value="aegivorn-security"><input type="hidden" name="section" value="scans">';
			echo '<label>' . esc_html__( 'Older scan', 'aegivorn-security' ) . ' <select name="compare_a">';
			foreach ( $completedFileJobs as $cj ) {
				echo '<option value="' . esc_attr( (string) $cj['id'] ) . '" ' . selected( $cmpA, (int) $cj['id'], false ) . '>' . esc_html( '#' . $cj['id'] . ' ' . $this->scanLabel( (string) $cj['kind'] ) ) . '</option>';
			}
			echo '</select></label> <label>' . esc_html__( 'Newer scan', 'aegivorn-security' ) . ' <select name="compare_b">';
			foreach ( $completedFileJobs as $cj ) {
				echo '<option value="' . esc_attr( (string) $cj['id'] ) . '" ' . selected( $cmpB, (int) $cj['id'], false ) . '>' . esc_html( '#' . $cj['id'] . ' ' . $this->scanLabel( (string) $cj['kind'] ) ) . '</option>';
			}
			echo '</select></label> <button class="button">' . esc_html__( 'Compare scans', 'aegivorn-security' ) . '</button></form>';
			if ( $cmpA > 0 && $cmpB > 0 && $cmpA !== $cmpB ) {
				$cmpPage = max( 1, absint( Request::input( $_GET, 'compare_page', 6 ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only pagination.
				$diff    = $this->jobs->compare( $cmpA, $cmpB, $cmpPage, 25 );
				if ( $diff !== null ) {
					if ( ! $diff['same_kind'] ) {
						echo '<p class="notice notice-warning">' . esc_html__( 'Warning: the two selected scans have different scan types/scopes.', 'aegivorn-security' ) . '</p>';
					}
					if ( $diff['older_incomplete'] || $diff['newer_incomplete'] ) {
						echo '<p class="notice notice-warning">' . esc_html__( 'One or both scans ended early (limited/incomplete). Missing paths from an incomplete scan are not guaranteed to be deleted.', 'aegivorn-security' ) . '</p>';
					}
					$removedLabel = $diff['newer_incomplete'] ? __( 'Missing (incomplete scan)', 'aegivorn-security' ) : __( 'Removed', 'aegivorn-security' );
					echo '<p><strong>' . esc_html( sprintf( /* translators: 1: added, 2: removed label, 3: removed, 4: modified. */ __( 'Added: %1$s · %2$s: %3$s · Modified: %4$s', 'aegivorn-security' ), number_format_i18n( $diff['added_count'] ), $removedLabel, number_format_i18n( $diff['removed_count'] ), number_format_i18n( $diff['modified_count'] ) ) ) . '</strong></p>';
					foreach ( array(
						__( 'Added paths', 'aegivorn-security' ) => $diff['added'],
						$removedLabel => $diff['removed'],
						__( 'Modified paths', 'aegivorn-security' ) => $diff['modified'],
					) as $groupLabel => $paths ) {
						if ( $paths ) {
							echo '<details open><summary>' . esc_html( $groupLabel ) . '</summary><ul>';
							foreach ( $paths as $pathItem ) {
								echo '<li><code dir="ltr">' . esc_html( $pathItem ) . '</code></li>';
							}
							echo '</ul></details>';
						}
					}
					if ( $diff['total_pages'] > 1 ) {
						echo '<p>';
						if ( $cmpPage > 1 ) {
							echo '<a class="button" href="' . esc_url(
								$this->url(
									'scans',
									array(
										'compare_a'    => $cmpA,
										'compare_b'    => $cmpB,
										'compare_page' => $cmpPage - 1,
									)
								)
							) . '">' . esc_html__( 'Previous page', 'aegivorn-security' ) . '</a> ';
						}
						echo esc_html( sprintf( /* translators: 1: current page, 2: total pages. */ __( 'Page %1$s of %2$s', 'aegivorn-security' ), number_format_i18n( $cmpPage ), number_format_i18n( $diff['total_pages'] ) ) );
						if ( $cmpPage < $diff['total_pages'] ) {
							echo ' <a class="button" href="' . esc_url(
								$this->url(
									'scans',
									array(
										'compare_a'    => $cmpA,
										'compare_b'    => $cmpB,
										'compare_page' => $cmpPage + 1,
									)
								)
							) . '">' . esc_html__( 'Next page', 'aegivorn-security' ) . '</a>';
						}
						echo '</p>';
					}
				}
			}
			echo '</section>';
		}
		echo '</div>';
	}

	private function report( int $job ): void {
		$after   = absint( Request::input( $_GET, 'after', 20 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only input.
		$all     = Request::input( $_GET, 'all', 1 ) === '1'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only input.
		$rows    = $this->jobs->findings( $job, $after, $all );
		$record  = $this->jobs->get( $job );
		$threats = $this->jobs->threatCount( $job );
		echo '<p class="aegivorn-actions" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center"><a class="button" href="' . esc_url( $this->url( 'scans' ) ) . '">' . esc_html__( 'Scan history', 'aegivorn-security' ) . '</a> <a class="button" href="' . esc_url(
			$this->url(
				'scans',
				array(
					'job' => $job,
					'all' => $all ? '0' : '1',
				)
			)
		) . '">' . esc_html( $all ? __( 'Show findings only', 'aegivorn-security' ) : __( 'Show all recorded entries', 'aegivorn-security' ) ) . '</a>';
		if ( $record['kind'] === 'users' ) {
			echo ' <a class="button button-primary" href="' . esc_url( $this->url( 'users' ) ) . '">' . esc_html__( 'Open Account security', 'aegivorn-security' ) . '</a>';
		}
		echo '</p>';
		echo '<div class="ag-metrics">';
		Workspace::metric( __( 'Scan type', 'aegivorn-security' ), $this->scanLabel( (string) $record['kind'] ), '#' . $job, 'scan', 'violet' );
		Workspace::metric( __( 'Status', 'aegivorn-security' ), ReasonLabels::jobStatus( (string) $record['status'] ), Workspace::formatTime( (int) ( $record['updated'] ?? 0 ) ), 'shield', 'blue' );
		Workspace::metric( __( 'Processed / skipped', 'aegivorn-security' ), number_format_i18n( (int) $record['processed'] ) . ' / ' . number_format_i18n( (int) $record['skipped'] ), __( 'Items checked', 'aegivorn-security' ), 'layers', 'green' );
		Workspace::metric( __( 'Threats found', 'aegivorn-security' ), number_format_i18n( $threats ), $threats > 0 ? __( 'Needs review', 'aegivorn-security' ) : __( 'No threats found', 'aegivorn-security' ), 'alert', $threats > 0 ? 'amber' : 'green' );
		echo '</div>';
		if ( ! $rows ) {
			echo '<p>' . esc_html__( 'No entries for this view.', 'aegivorn-security' ) . '</p>';
			return;
		}
		$this->tableStart( array( __( 'Target', 'aegivorn-security' ), __( 'Classification', 'aegivorn-security' ), __( 'Evidence & actions', 'aegivorn-security' ) ) );
		foreach ( $rows as $row ) {
			$meta      = json_decode( (string) $row['details'], true );
			$meta      = is_array( $meta ) ? $meta : array();
			$targetTxt = (string) $row['target'];
			$uid       = 0;
			echo '<tr><td>';
			if ( str_starts_with( $targetTxt, 'user#' ) ) {
				$uid  = (int) substr( $targetTxt, 5 );
				$uObj = $uid > 0 ? get_userdata( $uid ) : false;
				if ( $uObj instanceof \WP_User ) {
					$roles = $uObj->roles ? implode( ', ', $uObj->roles ) : '—';
					echo '<strong>' . esc_html( (string) $uObj->user_login ) . '</strong> <code dir="ltr">#' . esc_html( (string) $uid ) . '</code><br><small>' . esc_html( $roles . ' · ' . (string) $uObj->user_email ) . '</small>';
				} else {
					echo '<code>' . esc_html( $targetTxt ) . '</code>';
				}
			} else {
				echo '<code dir="ltr">' . esc_html( $targetTxt ) . '</code>';
			}
			echo '</td><td><span class="ag-badge">' . esc_html( ReasonLabels::classification( (string) $row['classification'] ) ) . '</span></td><td>';
			$summaryParts = array();
			if ( ! empty( $meta['reason'] ) ) {
				$summaryParts[] = '<strong>' . esc_html( ReasonLabels::describe( (string) $meta['reason'] ) ) . '</strong>';
			}
			if ( ! empty( $meta['signals'] ) && is_array( $meta['signals'] ) ) {
				$sigLabels = array();
				foreach ( array_keys( $meta['signals'] ) as $sigKey ) {
					$sigLabels[] = ReasonLabels::describe( (string) $sigKey );
				}
				if ( $sigLabels ) {
					$summaryParts[] = esc_html__( 'Signals:', 'aegivorn-security' ) . ' ' . esc_html( implode( '، ', $sigLabels ) );
				}
			}
			if ( isset( $meta['score'] ) ) {
				$summaryParts[] = esc_html__( 'Risk score:', 'aegivorn-security' ) . ' ' . esc_html( (string) $meta['score'] );
			}
			if ( ! empty( $meta['slug'] ) ) {
				$summaryParts[] = esc_html__( 'Plugin:', 'aegivorn-security' ) . ' <code dir="ltr">' . esc_html( (string) $meta['slug'] . ( ! empty( $meta['version'] ) ? ' ' . (string) $meta['version'] : '' ) ) . '</code>';
			}
			if ( isset( $meta['bytes'] ) ) {
				$summaryParts[] = esc_html__( 'Size:', 'aegivorn-security' ) . ' ' . esc_html( size_format( (int) $meta['bytes'] ) );
			}
			if ( ! empty( $meta['mtime'] ) ) {
				$summaryParts[] = esc_html__( 'Modified:', 'aegivorn-security' ) . ' ' . esc_html( Workspace::formatTime( (int) $meta['mtime'] ) );
			}
			if ( ! empty( $meta['mode'] ) ) {
				$summaryParts[] = esc_html__( 'Permissions:', 'aegivorn-security' ) . ' <code dir="ltr">' . esc_html( (string) $meta['mode'] ) . '</code>';
			}
			if ( ! empty( $meta['snippet'] ) ) {
				$summaryParts[] = esc_html__( 'Matched excerpt:', 'aegivorn-security' ) . ' <code dir="ltr">' . esc_html( (string) $meta['snippet'] ) . '</code>';
			}
			if ( ! empty( $meta['detector'] ) ) {
				$summaryParts[] = esc_html__( 'Detector:', 'aegivorn-security' ) . ' <code dir="ltr">' . esc_html( substr( (string) $meta['detector'], 0, 12 ) . '…' ) . '</code>';
			}
			if ( ! empty( $row['digest'] ) ) {
				$summaryParts[] = 'SHA-256: <code dir="ltr">' . esc_html( substr( (string) $row['digest'], 0, 16 ) . '…' ) . '</code>';
			}
			if ( $summaryParts ) {
				echo '<ul style="margin:0 0 6px;padding:0;list-style:none;font-size:12px;line-height:1.7">';
				foreach ( $summaryParts as $partHtml ) {
					echo '<li>' . $partHtml . '</li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Each segment is individually escaped above.
				}
				echo '</ul>';
			}
			if ( $record['kind'] === 'users' && $uid > 0 && $uid !== get_current_user_id() && ! AccountQuarantine::isQuarantined( $uid ) ) {
				$this->startForm( 'account_quarantine', 'users', $uid );
				echo '<input type="hidden" name="user_id" value="' . esc_attr( (string) $uid ) . '"><input type="hidden" name="reason" value="scan_review"><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm', 'aegivorn-security' ) . '</label> <button class="button button-small">' . esc_html__( 'Quarantine account', 'aegivorn-security' ) . '</button></form>';
			}
			if ( in_array( $record['kind'], array( 'files', 'integrity' ), true ) && $this->quarantine->eligible( $row ) ) {
				$this->button( 'quarantine', 'quarantine', __( 'Quarantine file', 'aegivorn-security' ), (int) $row['id'], __( 'I reviewed this path and verified that an independent backup exists.', 'aegivorn-security' ) );
			}
			if ( $record['kind'] === 'core' && $row['classification'] !== 'Expected' ) {
				$this->startForm( 'core_repair', 'scans' );
				echo '<input type="hidden" name="relative_path" value="' . esc_attr( (string) $row['target'] ) . '"><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm', 'aegivorn-security' ) . '</label> <button class="button">' . esc_html__( 'Repair core file', 'aegivorn-security' ) . '</button></form>';
			}
			if ( $record['kind'] === 'plugins' && $row['classification'] === 'Modified Plugin File' ) {
				if ( ! empty( $meta['slug'] ) && ! empty( $meta['version'] ) && ! empty( $meta['path'] ) ) {
					$this->startForm( 'plugin_repair', 'scans' );
					echo '<input type="hidden" name="plugin_slug" value="' . esc_attr( (string) $meta['slug'] ) . '">';
					echo '<input type="hidden" name="plugin_version" value="' . esc_attr( (string) $meta['version'] ) . '">';
					echo '<input type="hidden" name="relative_path" value="' . esc_attr( (string) $meta['path'] ) . '">';
					echo '<label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Confirm', 'aegivorn-security' ) . '</label> <button class="button">' . esc_html__( 'Repair plugin file', 'aegivorn-security' ) . '</button></form>';
				}
			}
			if ( $record['kind'] === 'files' && in_array( $record['status'], array( 'completed', 'limited', 'cancelled', 'paused' ), true ) && FindingReview::eligible( $row ) ) {
				$this->findingReview( $row );
			}
			echo '</td></tr>';
		}
		echo '</tbody></table></div><p class="aegivorn-actions" style="display:flex;gap:8px;margin-top:12px">';
		if ( $after > 0 ) {
			echo '<a class="button" href="' . esc_url(
				$this->url(
					'scans',
					array(
						'job' => $job,
						'all' => $all ? '1' : '0',
					)
				)
			) . '">' . esc_html__( 'Back to first page', 'aegivorn-security' ) . '</a>';
		}
		if ( count( $rows ) === 25 ) {
			echo '<a class="button" href="' . esc_url(
				$this->url(
					'scans',
					array(
						'job'   => $job,
						'after' => end( $rows )['id'],
						'all'   => $all ? '1' : '0',
					)
				)
			) . '">' . esc_html__( 'Next results', 'aegivorn-security' ) . '</a>';
		}
		echo '</p>';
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
			$notes = get_option( 'aegivorn_incident_notes', array() );
			$meta  = is_array( $notes[ $id ] ?? null ) ? $notes[ $id ] : array();
			$ev    = $incidents->evidence( $id );
			echo '<p><a href="' . esc_url( $this->url( 'incidents' ) ) . '">' . esc_html__( 'Incident list', 'aegivorn-security' ) . '</a></p>';
			echo '<section class="ag-panel" style="margin-bottom:16px"><h2>' . esc_html( sprintf( /* translators: %d: incident id. */ __( 'Incident #%d details', 'aegivorn-security' ), $id ) ) . '</h2>';
			echo '<p><strong>' . esc_html__( 'Grouping reason:', 'aegivorn-security' ) . '</strong> ' . esc_html__( 'Correlated multiple modules from the same network/actor within 60 minutes.', 'aegivorn-security' ) . '</p>';
			echo '<p><strong>' . esc_html__( 'Owner:', 'aegivorn-security' ) . '</strong> ' . esc_html( (string) ( $meta['owner'] ?? __( 'Unassigned', 'aegivorn-security' ) ) ) . ' · <strong>' . esc_html__( 'Latest note:', 'aegivorn-security' ) . '</strong> ' . esc_html( (string) ( $meta['note'] ?? '—' ) ) . '</p>';
			$this->startForm( 'incident', 'incidents', $id );
			echo '<p><label>' . esc_html__( 'Status', 'aegivorn-security' ) . ' <select name="status">';
			foreach ( array( 'open', 'investigating', 'contained', 'resolved', 'false_positive', 'archived' ) as $status ) {
				echo '<option value="' . esc_attr( $status ) . '">' . esc_html( ReasonLabels::incidentStatus( $status ) ) . '</option>';
			}
			$admins   = get_users(
				array(
					'role'   => 'administrator',
					'fields' => array( 'user_login', 'display_name' ),
				)
			);
			$curOwner = (string) ( $meta['owner'] ?? '' );
			echo '</select></label> <label>' . esc_html__( 'Owner', 'aegivorn-security' ) . ' <select name="incident_owner"><option value="">' . esc_html__( 'Unassigned', 'aegivorn-security' ) . '</option>';
			foreach ( $admins as $adm ) {
				$admLogin = (string) $adm->user_login;
				echo '<option value="' . esc_attr( $admLogin ) . '" ' . selected( $curOwner, $admLogin, false ) . '>' . esc_html( (string) $adm->display_name . ' (' . $admLogin . ')' ) . '</option>';
			}
			echo '</select></label> <label>' . esc_html__( 'Decision note', 'aegivorn-security' ) . ' <input name="incident_note" type="text" maxlength="240"></label> <button class="button button-primary">' . esc_html__( 'Save update', 'aegivorn-security' ) . '</button></form>';
			if ( ! empty( $meta['history'] ) && is_array( $meta['history'] ) ) {
				echo '<details><summary>' . esc_html__( 'Status change history', 'aegivorn-security' ) . '</summary><ul>';
				foreach ( array_reverse( $meta['history'] ) as $h ) {
					echo '<li>' . esc_html( Workspace::formatTime( (int) ( $h['time'] ?? 0 ) ) . ' · ' . (string) ( $h['actor'] ?? '' ) . ' → ' . (string) ( $h['status'] ?? '' ) . ( ! empty( $h['note'] ) ? ' (' . (string) $h['note'] . ')' : '' ) ) . '</li>';
				}
				echo '</ul></details>';
			}
			if ( $ev ) {
				$firstMod = (string) ( $ev[0]['module'] ?? '' );
				$firstRsn = (string) ( $ev[0]['reason'] ?? '' );
				$firstIp  = (string) ( $ev[0]['ip'] ?? '' );
				$firstAct = (int) ( $ev[0]['actor'] ?? 0 );
				echo '<div class="ag-playbook"><h4>📋 ' . esc_html__( 'Incident Response Playbook', 'aegivorn-security' ) . '</h4><ul>';
				echo '<li>' . esc_html__( '1. Block offending source IP for 24h', 'aegivorn-security' ) . ( $firstIp !== '' ? ' — <code dir="ltr">' . esc_html( $firstIp ) . '</code> ' : '' );
				if ( $firstIp !== '' ) {
					$this->startForm( 'event_block_ip', 'incidents', 0, 'display:inline' );
					echo '<input type="hidden" name="ip" value="' . esc_attr( $firstIp ) . '"><input type="hidden" name="minutes" value="1440"><button class="button button-small">' . esc_html__( 'Block IP (24h)', 'aegivorn-security' ) . '</button></form>';
				}
				echo '</li>';
				echo '<li>' . esc_html__( '2. Revoke active sessions for affected user', 'aegivorn-security' );
				if ( $firstAct > 0 ) {
					echo ' ';
					$this->button( 'force_logout_user', 'incidents', __( 'Revoke sessions', 'aegivorn-security' ), $firstAct );
				}
				echo '</li>';
				echo '<li>' . esc_html__( '3. Inspect related files/scans and mark incident Contained above.', 'aegivorn-security' ) . '</li>';
				echo '</ul></div>';
				echo '<p class="ag-quick-actions">';
				if ( in_array( $firstMod, array( 'registration', 'account', 'authentication', 'privilege' ), true ) ) {
					echo '<a class="button" href="' . esc_url( $this->url( 'users' ) ) . '">' . esc_html__( 'Open Account security', 'aegivorn-security' ) . '</a> ';
				} elseif ( $firstMod === 'firewall' ) {
					echo '<a class="button" href="' . esc_url( $this->url( 'firewall' ) ) . '">' . esc_html__( 'Open Firewall', 'aegivorn-security' ) . '</a> ';
				}
				if ( $firstRsn !== '' ) {
					echo '<a class="button" href="' . esc_url( $this->url( 'events', array( 'reason' => $firstRsn ) ) ) . '">' . esc_html__( 'View matching events', 'aegivorn-security' ) . '</a>';
				}
				echo '</p>';
			}
			echo '</section>';
			$this->eventTable( $ev );
			return;
		}
		$statusFilter = sanitize_key( Request::input( $_GET, 'inc_status', 20 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only filter.
		$allIncidents = $incidents->recent();
		$notes        = get_option( 'aegivorn_incident_notes', array() );
		$notes        = is_array( $notes ) ? $notes : array();
		$counts       = array( 'all' => count( $allIncidents ) );
		foreach ( array( 'open', 'investigating', 'contained', 'resolved', 'false_positive', 'archived' ) as $st ) {
			$counts[ $st ] = 0;
		}
		foreach ( $allIncidents as $incRow ) {
			$stKey            = (string) ( $incRow['status'] ?? 'open' );
			$counts[ $stKey ] = ( $counts[ $stKey ] ?? 0 ) + 1;
		}
		$filtered = $statusFilter !== '' && $statusFilter !== 'all'
			? array_values( array_filter( $allIncidents, static fn ( array $r ): bool => (string) $r['status'] === $statusFilter ) )
			: $allIncidents;

		echo '<p>' . esc_html__( 'Aegivorn groups related activity during maintenance. Review the event sequence before deciding how to respond.', 'aegivorn-security' ) . '</p>';
		echo '<div class="ag-tabs" role="navigation" aria-label="' . esc_attr__( 'Filter by status', 'aegivorn-security' ) . '">';
		$curFilter = $statusFilter !== '' ? $statusFilter : 'all';
		echo '<a class="ag-tab" ' . ( $curFilter === 'all' ? 'aria-selected="true" ' : '' ) . 'href="' . esc_url( $this->url( 'incidents', array( 'inc_status' => 'all' ) ) ) . '">' . esc_html__( 'All', 'aegivorn-security' ) . ' (' . esc_html( number_format_i18n( $counts['all'] ) ) . ')</a>';
		foreach ( array( 'open', 'investigating', 'contained', 'resolved', 'false_positive', 'archived' ) as $st ) {
			echo '<a class="ag-tab" ' . ( $curFilter === $st ? 'aria-selected="true" ' : '' ) . 'href="' . esc_url( $this->url( 'incidents', array( 'inc_status' => $st ) ) ) . '">' . esc_html( ReasonLabels::incidentStatus( $st ) ) . ' (' . esc_html( number_format_i18n( $counts[ $st ] ?? 0 ) ) . ')</a>';
		}
		echo '</div>';

		if ( ! $filtered ) {
			echo '<p class="description">' . esc_html__( 'No incidents match this status filter.', 'aegivorn-security' ) . '</p>';
			return;
		}

		echo '<div class="aegivorn-table" data-ag-no-search="1" tabindex="0" role="region" aria-label="' . esc_attr__( 'Data table', 'aegivorn-security' ) . '"><table class="widefat striped"><thead><tr>';
		echo '<th scope="col"><input type="checkbox" data-ag-check-all="incident_ids[]" aria-label="' . esc_attr__( 'Select all on page', 'aegivorn-security' ) . '"></th>';
		foreach ( array( __( 'Incident', 'aegivorn-security' ), __( 'Owner', 'aegivorn-security' ), __( 'Updated', 'aegivorn-security' ), __( 'Status', 'aegivorn-security' ), __( 'Actions', 'aegivorn-security' ) ) as $col ) {
			echo '<th scope="col">' . esc_html( $col ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $filtered as $row ) {
			$iid     = (int) $row['id'];
			$ev      = $incidents->evidence( $iid );
			$summary = $ev ? ReasonLabels::describe( (string) $ev[0]['reason'] ) . ' (' . count( $ev ) . ')' : __( 'Security incident', 'aegivorn-security' );
			$srcNet  = $ev && ! empty( $ev[0]['network'] ) ? (string) $ev[0]['network'] : '';
			$srcMod  = $ev && ! empty( $ev[0]['module'] ) ? ReasonLabels::module( (string) $ev[0]['module'] ) : '';
			$owner   = is_array( $notes[ $iid ] ?? null ) && ! empty( $notes[ $iid ]['owner'] ) ? (string) $notes[ $iid ]['owner'] : __( 'Unassigned', 'aegivorn-security' );
			echo '<tr><td><input type="checkbox" name="incident_ids[]" value="' . esc_attr( (string) $iid ) . '"></td>';
			echo '<td><a href="' . esc_url( $this->url( 'incidents', array( 'incident' => $iid ) ) ) . '"><strong>' . esc_html( '#' . $iid ) . '</strong> — ' . esc_html( $summary ) . '</a>';
			if ( $srcMod !== '' || $srcNet !== '' ) {
				echo '<br><small>' . esc_html( $srcMod ) . ( $srcNet !== '' ? ' · <code dir="ltr">' . esc_html( $srcNet ) . '</code>' : '' ) . '</small>';
			}
			echo '</td><td>' . esc_html( $owner ) . '</td><td>' . esc_html( Workspace::formatTime( (int) $row['last_seen'], true ) ) . '</td><td>';
			$this->startForm( 'incident', 'incidents', $iid );
			echo '<label><span class="screen-reader-text">' . esc_html__( 'Incident status', 'aegivorn-security' ) . '</span><select name="status">';
			foreach ( array( 'open', 'investigating', 'contained', 'resolved', 'false_positive', 'archived' ) as $status ) {
				echo '<option value="' . esc_attr( $status ) . '" ' . selected( $row['status'], $status, false ) . '>' . esc_html( ReasonLabels::incidentStatus( $status ) ) . '</option>';
			}
			echo '</select></label> <button class="button">' . esc_html__( 'Update status', 'aegivorn-security' ) . '</button></form></td>';
			echo '<td><a class="button button-small" href="' . esc_url( $this->url( 'incidents', array( 'incident' => $iid ) ) ) . '">' . esc_html__( 'Inspect', 'aegivorn-security' ) . '</a></td></tr>';
		}
		echo '</tbody></table></div>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-ag-sync-checks="incident_ids[]" style="margin-top:12px">';
		wp_nonce_field( 'aegivorn_action' );
		echo '<input type="hidden" name="action" value="aegivorn_action"><input type="hidden" name="operation" value="bulk_incidents"><input type="hidden" name="section" value="incidents"><input type="hidden" name="target" value="0"><div data-ag-synced-inputs></div>';
		echo '<label>' . esc_html__( 'Bulk status update for selected:', 'aegivorn-security' ) . ' <select name="bulk_status">';
		foreach ( array( 'resolved', 'contained', 'false_positive', 'archived', 'investigating', 'open' ) as $bStatus ) {
			echo '<option value="' . esc_attr( $bStatus ) . '">' . esc_html( ReasonLabels::incidentStatus( $bStatus ) ) . '</option>';
		}
		echo '</select></label> <button class="button button-primary">' . esc_html__( 'Apply to selected', 'aegivorn-security' ) . '</button></form>';
	}

	private function eventFiltersFromRequest( array $src, int $limit = 25 ): array {
		$daysRaw = Request::input( $src, 'days', 4 );
		$fromRaw = Request::input( $src, 'from', 16 );
		$toRaw   = Request::input( $src, 'to', 16 );
		$since   = 0;
		$until   = 0;
		if ( $fromRaw !== '' && preg_match( '/\A\d{4}-\d{2}-\d{2}\z/', $fromRaw ) ) {
			$ts = strtotime( $fromRaw . ' 00:00:00' );
			if ( $ts !== false ) {
				$since = $ts;
			}
		} elseif ( $daysRaw !== '' && ctype_digit( $daysRaw ) ) {
			$d     = max( 1, min( 90, (int) $daysRaw ) );
			$since = time() - ( $d * DAY_IN_SECONDS );
		}
		if ( $toRaw !== '' && preg_match( '/\A\d{4}-\d{2}-\d{2}\z/', $toRaw ) ) {
			$ts = strtotime( $toRaw . ' 23:59:59' );
			if ( $ts !== false ) {
				$until = $ts;
			}
		}
		return array(
			'before'    => absint( Request::input( $src, 'before', 20 ) ) ?: PHP_INT_MAX,
			'since'     => $since,
			'until'     => $until,
			'module'    => sanitize_key( Request::input( $src, 'module', 24 ) ),
			'outcome'   => Request::input( $src, 'outcome', 20 ) === 'reject' ? 'reject' : '',
			'severity'  => sanitize_key( Request::input( $src, 'severity', 16 ) ),
			'reason'    => sanitize_key( Request::input( $src, 'reason', 64 ) ),
			'reference' => strtolower( Request::input( $src, 'reference', 16 ) ),
			'ip'        => trim( Request::input( $src, 'ip', 48 ) ),
			'country'   => strtoupper( preg_replace( '/[^A-Za-z]/', '', Request::input( $src, 'country', 4 ) ) ?? '' ),
			'search'    => trim( Request::input( $src, 'q', 100 ) ),
			'limit'     => $limit,
		);
	}

	private function downloadCsv( string $name, array $rows ): never {
		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="aegivorn-' . sanitize_file_name( $name ) . '-' . gmdate( 'Y-m-d' ) . '.csv"' );
		$out = fopen( 'php://output', 'w' );
		if ( $out !== false ) {
			fwrite( $out, "\xEF\xBB\xBF" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Write a CSV response to php://output; this is not a filesystem file.
			$safe = static function ( string $v ): string {
				if ( $v !== '' && in_array( $v[0], array( '=', '+', '-', '@', "\t", "\r" ), true ) ) {
					return "'" . $v;
				}
				return $v;
			};
			fputcsv( $out, array( 'ID', 'Time', 'IP', 'Country', 'Method', 'Path', 'User', 'Module', 'Reason', 'Severity', 'Outcome', 'RiskScore', 'UserAgent', 'Reference' ) );
			foreach ( $rows as $r ) {
				fputcsv(
					$out,
					array(
						(string) ( $r['id'] ?? '' ),
						Workspace::formatTime( (int) ( $r['created'] ?? 0 ), true ),
						$safe( (string) ( $r['ip'] ?? '' ) ),
						$safe( (string) ( $r['country'] ?? '' ) ),
						$safe( (string) ( $r['method'] ?? '' ) ),
						$safe( (string) ( $r['path'] ?? '' ) ),
						$safe( (string) ( $r['actor_login'] ?? ( $r['actor'] ?? '' ) ) ),
						$safe( (string) ( $r['module'] ?? '' ) ),
						$safe( (string) ( $r['reason'] ?? '' ) ),
						$safe( (string) ( $r['severity'] ?? '' ) ),
						$safe( (string) ( $r['outcome'] ?? '' ) ),
						(string) ( $r['risk_score'] ?? 0 ),
						$safe( (string) ( $r['user_agent'] ?? '' ) ),
						$safe( (string) ( $r['reference'] ?? '' ) ),
					)
				);
			}
			fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the CSV response stream.
		}
		exit;
	}

	private function events(): void {
		$filters  = $this->eventFiltersFromRequest( $_GET, 50 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only log filter.
		$period   = Request::input( $_GET, 'days', 4 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only log filter.
		$fromDate = Request::input( $_GET, 'from', 16 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only log filter.
		$toDate   = Request::input( $_GET, 'to', 16 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only log filter.
		$grouped  = Request::input( $_GET, 'grouped', 2 ) !== '0'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only log filter.
		$liveTail = Request::input( $_GET, 'live', 2 ) === '1'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only log filter.

		$evStats = $this->log->counts( 7 );
		echo '<style>
			.aegivorn-center .notice:not([role="status"]):not([role="alert"]){display:none!important}
			.ag-ev-spark-card{background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:14px 18px;margin-bottom:16px;box-shadow:0 4px 14px rgba(15,23,42,.04)}
			.ag-ev-spark-head{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:10px;flex-wrap:wrap}
			.ag-ev-spark-title{font-size:13px;font-weight:700;color:#0f172a;margin:0}
			.ag-ev-spark-bars{display:grid;grid-template-columns:repeat(24,minmax(4px,1fr));gap:4px;align-items:end;height:48px}
			.ag-ev-spark-bar{background:linear-gradient(180deg,#3b82f6 0%,#93c5fd 100%);border-radius:4px 4px 2px 2px;min-height:3px;cursor:help}
			.ag-ev-spark-bar.is-peak{background:linear-gradient(180deg,#ef4444 0%,#fca5a5 100%)}
			.ag-ev-top-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;margin-bottom:16px}
			.ag-ev-top-card{background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:14px 16px;box-shadow:0 4px 14px rgba(15,23,42,.04)}
			.ag-ev-top-card h4{margin:0 0 10px;font-size:13px;font-weight:700;color:#0f172a;display:flex;align-items:center;gap:6px}
			.ag-ev-top-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:7px}
			.ag-ev-top-list li{display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:12.5px;color:#334155;padding:5px 8px;border-radius:8px;background:#f8fafc}
			.ag-ev-top-list a{text-decoration:none;color:#1e293b;font-weight:600}
			.ag-ev-toolbar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;margin-bottom:12px;padding:10px 14px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px}
			.ag-ev-toolbar-group{display:flex;align-items:center;flex-wrap:wrap;gap:8px}
			.ag-ev-toggle{display:inline-flex;align-items:center;gap:6px;font-size:12.5px;font-weight:600;color:#1e293b;background:#fff;border:1px solid #cbd5e1;border-radius:999px;padding:5px 12px;cursor:pointer;text-decoration:none}
			.ag-ev-live-dot{width:8px;height:8px;border-radius:50%;background:#94a3b8;display:inline-block}
			.ag-ev-live-dot.is-on{background:#10b981;box-shadow:0 0 0 4px rgba(16,185,129,.2)}
			.ag-ev-badge{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;line-height:1.5;white-space:nowrap;border:0}
			.ag-ev-badge--critical,.ag-ev-badge--reject,.ag-ev-badge--block{background:#fee2e2;color:#b91c1c}
			.ag-ev-badge--high{background:#ffedd5;color:#c2410c}
			.ag-ev-badge--medium,.ag-ev-badge--challenge{background:#fef3c7;color:#b45309}
			.ag-ev-badge--low,.ag-ev-badge--allow,.ag-ev-badge--log{background:#dcfce7;color:#15803d}
			.ag-ev-badge--info{background:#dbeafe;color:#1d4ed8}
			.ag-ev-badge--dc{background:#e0e7ff;color:#3730a3}
			.ag-ev-badge--bot{background:#fae8ff;color:#86198f}
			.ag-ev-badge--count{background:#0f172a;color:#fff;cursor:pointer}
			.ag-ev-risk{display:inline-flex;align-items:center;gap:6px;margin-top:4px;font-size:11px;font-weight:700;color:#475569}
			.ag-ev-risk-bar{width:52px;height:6px;border-radius:999px;background:#e2e8f0;overflow:hidden;display:inline-block}
			.ag-ev-risk-fill{display:block;height:100%;border-radius:999px}
			.ag-ev-actions{display:flex;flex-wrap:wrap;gap:4px;align-items:center}
			.ag-ev-copy-btn{border:1px solid #cbd5e1;background:#fff;border-radius:6px;padding:2px 6px;font-size:11px;cursor:pointer;color:#334155}
			.ag-ev-drawer-backdrop{position:fixed;inset:0;background:rgba(15,23,42,.45);z-index:100050;justify-content:flex-end}
			.ag-ev-drawer{width:min(460px,94vw);height:100%;background:#fff;padding:22px;overflow-y:auto;box-shadow:-8px 0 30px rgba(15,23,42,.18);box-sizing:border-box}
			.ag-ev-drawer-head{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #e2e8f0;padding-bottom:12px;margin-bottom:14px}
			.ag-ev-drawer-kv{display:grid;grid-template-columns:125px 1fr;gap:8px 12px;font-size:12.5px;margin-bottom:16px}
			.ag-ev-drawer-kv dt{font-weight:700;color:#475569}
			.ag-ev-drawer-kv dd{margin:0;color:#0f172a;word-break:break-word}
		</style>';
		$evAll = max( 1, (int) ( $evStats['total'] ?? 0 ) );
		$this->renderScoutRings(
			array(
				array(
					'label'  => __( 'همه رخدادها (۷ روز)', 'aegivorn-security' ),
					'count'  => (int) ( $evStats['total'] ?? 0 ),
					'pct'    => 100,
					'color'  => '#2563eb',
					'url'    => $this->url( 'events' ),
					'active' => $filters['module'] === '' && $filters['outcome'] === '',
				),
				array(
					'label'  => __( 'فایروال و IP', 'aegivorn-security' ),
					'count'  => (int) ( $evStats['firewall'] ?? 0 ),
					'pct'    => (int) round( ( (int) ( $evStats['firewall'] ?? 0 ) / $evAll ) * 100 ),
					'color'  => '#ef4444',
					'url'    => $this->url( 'events', array( 'module' => 'firewall' ) ),
					'active' => $filters['module'] === 'firewall',
				),
				array(
					'label'  => __( 'ورود و رمز', 'aegivorn-security' ),
					'count'  => (int) ( $evStats['authentication'] ?? 0 ),
					'pct'    => (int) round( ( (int) ( $evStats['authentication'] ?? 0 ) / $evAll ) * 100 ),
					'color'  => '#f59e0b',
					'url'    => $this->url( 'events', array( 'module' => 'authentication' ) ),
					'active' => $filters['module'] === 'authentication',
				),
				array(
					'label'  => __( 'ثبت‌نام اسپم', 'aegivorn-security' ),
					'count'  => (int) ( $evStats['registration'] ?? 0 ),
					'pct'    => (int) round( ( (int) ( $evStats['registration'] ?? 0 ) / $evAll ) * 100 ),
					'color'  => '#8b5cf6',
					'url'    => $this->url( 'events', array( 'module' => 'registration' ) ),
					'active' => $filters['module'] === 'registration',
				),
				array(
					'label'  => __( 'مسدودشده‌ها', 'aegivorn-security' ),
					'count'  => (int) ( $evStats['blocked'] ?? 0 ),
					'pct'    => (int) round( ( (int) ( $evStats['blocked'] ?? 0 ) / $evAll ) * 100 ),
					'color'  => '#10b981',
					'url'    => $this->url( 'events', array( 'outcome' => 'reject' ) ),
					'active' => $filters['outcome'] === 'reject',
				),
			)
		);

		$summaryDays = ( $period !== '' && ctype_digit( $period ) ) ? (int) $period : 7;
		$summary     = $this->log->topSummary( $summaryDays );
		$hourly      = $summary['hourly'] ?? array();
		$maxHour     = max( 1, ...( $hourly ?: array( 1 ) ) );
		echo '<div class="ag-ev-spark-card"><div class="ag-ev-spark-head"><h4 class="ag-ev-spark-title">' . esc_html__( '24-hour attack & event wave', 'aegivorn-security' ) . '</h4><span class="ag-ev-badge ag-ev-badge--info">' . esc_html( sprintf( /* translators: %s: peak requests per hour. */ __( 'Peak: %s/hr', 'aegivorn-security' ), number_format_i18n( $maxHour ) ) ) . '</span></div><div class="ag-ev-spark-bars">';
		foreach ( $hourly as $idx => $cnt ) {
			$hPct   = max( 6, (int) round( ( $cnt / $maxHour ) * 100 ) );
			$isPeak = $cnt > 0 && $cnt >= ( $maxHour * 0.75 );
			echo '<div class="ag-ev-spark-bar' . ( $isPeak ? ' is-peak' : '' ) . '" style="height:' . esc_attr( (string) $hPct ) . '%" title="' . esc_attr( sprintf( '%d (%dh ago)', $cnt, 23 - $idx ) ) . '"></div>';
		}
		echo '</div></div>';

		$allowlistText = (string) ( Settings::get()['admin_ip_allowlist'] ?? '' );
		echo '<div class="ag-ev-top-grid">';
		echo '<div class="ag-ev-top-card"><h4>🌍 ' . esc_html__( 'Top Countries', 'aegivorn-security' ) . '</h4><ul class="ag-ev-top-list">';
		if ( empty( $summary['countries'] ) ) {
			echo '<li><span>' . esc_html__( 'No country data recorded yet', 'aegivorn-security' ) . '</span></li>';
		} else {
			$totalC = max( 1, array_sum( array_map( static fn ( array $c ): int => (int) $c['cnt'], $summary['countries'] ) ) );
			foreach ( $summary['countries'] as $c ) {
				$cc  = (string) ( $c['country'] ?? '' );
				$cnt = (int) ( $c['cnt'] ?? 0 );
				$pct = (int) round( ( $cnt / $totalC ) * 100 );
				echo '<li><a href="' . esc_url( $this->url( 'events', array( 'country' => $cc ) ) ) . '">' . esc_html( IpIntel::flag( $cc ) . ' ' . IpIntel::countryName( $cc ) ) . '</a><span><strong>' . esc_html( number_format_i18n( $cnt ) ) . '</strong> (' . esc_html( (string) $pct ) . '%)</span></li>';
			}
		}
		echo '</ul></div>';

		echo '<div class="ag-ev-top-card"><h4>🎯 ' . esc_html__( 'Top Attacking IPs', 'aegivorn-security' ) . '</h4><ul class="ag-ev-top-list">';
		if ( empty( $summary['ips'] ) ) {
			echo '<li><span>' . esc_html__( 'No IP data recorded yet', 'aegivorn-security' ) . '</span></li>';
		} else {
			foreach ( $summary['ips'] as $ipRow ) {
				$ipVal = (string) ( $ipRow['ip'] ?? '' );
				$cc    = (string) ( $ipRow['country'] ?? '' );
				$cnt   = (int) ( $ipRow['cnt'] ?? 0 );
				echo '<li><a dir="ltr" href="' . esc_url( $this->url( 'events', array( 'ip' => $ipVal ) ) ) . '">' . esc_html( IpIntel::flag( $cc ) . ' ' . $ipVal ) . '</a><span><strong>' . esc_html( number_format_i18n( $cnt ) ) . '</strong></span></li>';
			}
		}
		echo '</ul></div>';

		echo '<div class="ag-ev-top-card"><h4>🛣️ ' . esc_html__( 'Top Targeted Paths', 'aegivorn-security' ) . '</h4><ul class="ag-ev-top-list">';
		if ( empty( $summary['paths'] ) ) {
			echo '<li><span>' . esc_html__( 'No endpoint paths recorded yet', 'aegivorn-security' ) . '</span></li>';
		} else {
			foreach ( $summary['paths'] as $pRow ) {
				$pVal = (string) ( $pRow['path'] ?? '' );
				$cnt  = (int) ( $pRow['cnt'] ?? 0 );
				echo '<li><a dir="ltr" href="' . esc_url( $this->url( 'events', array( 'q' => $pVal ) ) ) . '">' . esc_html( strlen( $pVal ) > 30 ? substr( $pVal, 0, 29 ) . '…' : $pVal ) . '</a><span><strong>' . esc_html( number_format_i18n( $cnt ) ) . '</strong></span></li>';
			}
		}
		echo '</ul></div></div>';

		echo '<form method="get" class="aegivorn-filter"><input type="hidden" name="page" value="aegivorn-security"><input type="hidden" name="section" value="events">';
		echo '<label for="ag-ev-days">' . esc_html__( 'Range', 'aegivorn-security' ) . ' <select id="ag-ev-days" name="days"><option value="">' . esc_html__( 'All', 'aegivorn-security' ) . '</option><option value="1" ' . selected( $period, '1', false ) . '>' . esc_html__( '1 day', 'aegivorn-security' ) . '</option><option value="7" ' . selected( $period, '7', false ) . '>' . esc_html__( '7 days', 'aegivorn-security' ) . '</option><option value="30" ' . selected( $period, '30', false ) . '>' . esc_html__( '30 days', 'aegivorn-security' ) . '</option><option value="90" ' . selected( $period, '90', false ) . '>' . esc_html__( '90 days', 'aegivorn-security' ) . '</option></select></label> ';
		echo '<label for="ag-ev-from">' . esc_html__( 'From', 'aegivorn-security' ) . ' <input id="ag-ev-from" type="date" name="from" value="' . esc_attr( $fromDate ) . '"></label> ';
		echo '<label for="ag-ev-to">' . esc_html__( 'To', 'aegivorn-security' ) . ' <input id="ag-ev-to" type="date" name="to" value="' . esc_attr( $toDate ) . '"></label> ';
		echo '<label for="ag-ev-mod">' . esc_html__( 'Module', 'aegivorn-security' ) . ' <select id="ag-ev-mod" name="module"><option value="">' . esc_html__( 'All', 'aegivorn-security' ) . '</option>';
		foreach ( array( 'firewall', 'authentication', 'registration', 'commerce', 'privilege', 'antispam', 'scanner', 'admin' ) as $modOpt ) {
			echo '<option value="' . esc_attr( $modOpt ) . '" ' . selected( $filters['module'], $modOpt, false ) . '>' . esc_html( ReasonLabels::module( $modOpt ) ) . '</option>';
		}
		echo '</select></label> ';
		echo '<label for="ag-ev-sev">' . esc_html__( 'Severity', 'aegivorn-security' ) . ' <select id="ag-ev-sev" name="severity"><option value="">' . esc_html__( 'All', 'aegivorn-security' ) . '</option>';
		foreach ( array( 'critical', 'high', 'medium', 'low', 'info' ) as $sevOpt ) {
			echo '<option value="' . esc_attr( $sevOpt ) . '" ' . selected( $filters['severity'], $sevOpt, false ) . '>' . esc_html( ReasonLabels::severity( $sevOpt ) ) . '</option>';
		}
		echo '</select></label> ';
		echo '<label for="ag-ev-out">' . esc_html__( 'Outcome', 'aegivorn-security' ) . ' <select id="ag-ev-out" name="outcome"><option value="">' . esc_html__( 'All', 'aegivorn-security' ) . '</option><option value="reject" ' . selected( $filters['outcome'], 'reject', false ) . '>' . esc_html__( 'Blocked / Rejected', 'aegivorn-security' ) . '</option></select></label> ';
		echo '<label for="ag-ev-ip">' . esc_html__( 'IP / CIDR', 'aegivorn-security' ) . ' <input id="ag-ev-ip" name="ip" dir="ltr" placeholder="185.x.x.x" value="' . esc_attr( $filters['ip'] ) . '" style="width:130px"></label> ';
		echo '<label for="ag-ev-cc">' . esc_html__( 'Country', 'aegivorn-security' ) . ' <input id="ag-ev-cc" name="country" dir="ltr" maxlength="2" placeholder="IR" value="' . esc_attr( $filters['country'] ) . '" style="width:58px"></label> ';
		echo '<label for="ag-ev-q">' . esc_html__( 'Search', 'aegivorn-security' ) . ' <input id="ag-ev-q" name="q" placeholder="' . esc_attr__( 'IP, user, path, reason…', 'aegivorn-security' ) . '" value="' . esc_attr( $filters['search'] ) . '"></label> ';
		$commonReasons = array(
			'ip_auto_blocked',
			'login_rate_limit',
			'firewall_block',
			'waf_body_sqli',
			'waf_body_xss',
			'waf_path_traversal',
			'privileged_login',
			'account_created',
			'account_quarantined',
			'registration_blocked',
			'default_role_blocked',
			'malware_detected',
		);
		echo '<label for="aegivorn-reason">' . esc_html__( 'Reason code', 'aegivorn-security' ) . '</label> <input id="aegivorn-reason" name="reason" list="ag-reason-list" value="' . esc_attr( $filters['reason'] ) . '" placeholder="' . esc_attr__( 'All or choose…', 'aegivorn-security' ) . '"><datalist id="ag-reason-list">';
		foreach ( $commonReasons as $rOpt ) {
			echo '<option value="' . esc_attr( $rOpt ) . '">' . esc_html( ReasonLabels::describe( $rOpt ) ) . '</option>';
		}
		echo '</datalist> ';
		echo '<label for="ag-event-reference">' . esc_html__( 'Request reference', 'aegivorn-security' ) . '</label> <input id="ag-event-reference" name="reference" dir="ltr" maxlength="16" value="' . esc_attr( $filters['reference'] ) . '" style="width:130px"> ';
		echo '<button class="button button-primary">' . esc_html__( 'Filter', 'aegivorn-security' ) . '</button> <a class="button" href="' . esc_url( $this->url( 'events' ) ) . '">' . esc_html__( 'Reset', 'aegivorn-security' ) . '</a></form>';

		$rows = $filters['reference'] !== '' ? $this->log->byReference( $filters['reference'] ) : $this->log->query( $filters );

		$groupToggleUrl = $this->url(
			'events',
			array_merge(
				$_GET, // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only URL builder.
				array( 'grouped' => $grouped ? '0' : '1' )
			)
		);
		$liveToggleUrl  = $this->url(
			'events',
			array_merge(
				$_GET, // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only URL builder.
				array( 'live' => $liveTail ? '0' : '1' )
			)
		);
		echo '<div class="ag-ev-toolbar"><div class="ag-ev-toolbar-group">';
		echo '<a class="ag-ev-toggle" href="' . esc_url( $groupToggleUrl ) . '"><input type="checkbox" ' . checked( $grouped, true, false ) . ' tabindex="-1"> ' . esc_html__( 'Group repeated events', 'aegivorn-security' ) . '</a>';
		echo '<a class="ag-ev-toggle" href="' . esc_url( $liveToggleUrl ) . '"><span class="ag-ev-live-dot' . ( $liveTail ? ' is-on' : '' ) . '"></span> ' . esc_html__( 'Live monitor (10s)', 'aegivorn-security' ) . '</a>';
		echo '</div><div class="ag-ev-toolbar-group">';
		$exportHidden = array(
			'days'      => $period,
			'from'      => $fromDate,
			'to'        => $toDate,
			'module'    => $filters['module'],
			'severity'  => $filters['severity'],
			'outcome'   => $filters['outcome'],
			'reason'    => $filters['reason'],
			'reference' => $filters['reference'],
			'ip'        => $filters['ip'],
			'country'   => $filters['country'],
			'q'         => $filters['search'],
		);
		foreach ( array(
			'export_events'     => __( 'Export filtered JSON', 'aegivorn-security' ),
			'export_events_csv' => __( 'Export filtered CSV', 'aegivorn-security' ),
		) as $expOp => $expLbl ) {
			$this->startForm( $expOp, 'events', 0, 'display:inline' );
			foreach ( $exportHidden as $hk => $hv ) {
				if ( $hv !== '' ) {
					echo '<input type="hidden" name="' . esc_attr( $hk ) . '" value="' . esc_attr( $hv ) . '">';
				}
			}
			echo '<button class="button button-small">' . esc_html( $expLbl ) . '</button></form> ';
		}
		echo '</div></div>';

		$this->eventTable( $rows, $grouped, $allowlistText );
		if ( $filters['reference'] === '' && count( $rows ) === 50 ) {
			echo '<p><a class="button" href="' . esc_url(
				$this->url(
					'events',
					array_merge(
						$exportHidden,
						array(
							'before'  => end( $rows )['id'],
							'grouped' => $grouped ? '1' : '0',
						)
					)
				)
			) . '">' . esc_html__( 'Older events', 'aegivorn-security' ) . '</a></p>';
		}
		if ( $liveTail ) {
			echo '<script>setTimeout(function(){window.location.reload();},10000);</script>';
		}
	}

	private function renderScoutRings( array $items ): void {
		echo '<div class="ag-scout-rings" role="navigation" aria-label="' . esc_attr__( 'Security filters', 'aegivorn-security' ) . '">';
		foreach ( $items as $item ) {
			$cls   = ! empty( $item['active'] ) ? 'ag-scout-ring-item is-active' : 'ag-scout-ring-item';
			$pct   = max( 0, min( 100, (int) ( $item['pct'] ?? 0 ) ) );
			$color = (string) ( $item['color'] ?? '#2563eb' );
			echo '<a class="' . esc_attr( $cls ) . '" href="' . esc_url( (string) ( $item['url'] ?? '#' ) ) . '">';
			echo '<div class="ag-scout-ring" style="--ring-pct:' . esc_attr( (string) $pct ) . '%;--ring-color:' . esc_attr( $color ) . '"><span>' . esc_html( number_format_i18n( (int) ( $item['count'] ?? 0 ) ) ) . '</span></div>';
			echo '<span class="ag-scout-ring-label"><span class="ag-scout-dot" style="background:' . esc_attr( $color ) . '"></span>' . esc_html( (string) ( $item['label'] ?? '' ) ) . '</span>';
			echo '</a>';
		}
		echo '</div>';
	}

	private function tableStart( array $columns ): void {
		echo '<div class="aegivorn-table" data-ag-no-search="1" tabindex="0" role="region" aria-label="' . esc_attr__( 'Data table', 'aegivorn-security' ) . '"><table class="widefat striped"><thead><tr>';
		foreach ( $columns as $column ) {
			echo '<th scope="col">' . esc_html( $column ) . '</th>';
		}
		echo '</tr></thead><tbody>';
	}

	private function eventTable( array $rows, bool $grouped = true, string $allowlistText = '' ): void {
		$shadowRule = sanitize_key( Request::input( $_GET, 'shadow_rule', 64 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only rule shadow preview.
		if ( $shadowRule !== '' && str_starts_with( $shadowRule, 'waf_' ) && ! str_starts_with( $shadowRule, 'waf_network_' ) ) {
			$curSettings = Settings::get();
			$isShadow    = in_array( $shadowRule, $curSettings['firewall_shadow'], true );
			echo '<section class="ag-panel" style="margin-bottom:16px"><h3>' . esc_html__( 'Review site-wide rule change', 'aegivorn-security' ) . '</h3>';
			echo '<p><strong>' . esc_html__( 'Rule:', 'aegivorn-security' ) . '</strong> ' . esc_html( ReasonLabels::describe( $shadowRule ) ) . ' (<code dir="ltr">' . esc_html( $shadowRule ) . '</code>)</p>';
			echo '<p><strong>' . esc_html__( 'Scope of effect:', 'aegivorn-security' ) . '</strong> ' . esc_html__( 'Applies site-wide across all URLs, not only this single event.', 'aegivorn-security' ) . '</p>';
			echo '<p><strong>' . esc_html__( 'Current state:', 'aegivorn-security' ) . '</strong> ' . esc_html( $isShadow ? __( 'Already in Log-only (Shadow) mode', 'aegivorn-security' ) : __( 'Active enforcement', 'aegivorn-security' ) ) . '</p>';
			echo '<p><strong>' . esc_html__( 'Rollback:', 'aegivorn-security' ) . '</strong> <a href="' . esc_url( $this->url( 'firewall' ) ) . '">' . esc_html__( 'Firewall rule settings', 'aegivorn-security' ) . '</a></p>';
			$this->startForm( 'allowlist_event_rule', 'events' );
			echo '<input type="hidden" name="rule" value="' . esc_attr( $shadowRule ) . '">';
			echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Set this rule to log-only across the entire site.', 'aegivorn-security' ) . '</label></p>';
			echo '<button class="button button-primary">' . esc_html__( 'Confirm site-wide log-only', 'aegivorn-security' ) . '</button> <a class="button" href="' . esc_url( $this->url( 'events' ) ) . '">' . esc_html__( 'Cancel', 'aegivorn-security' ) . '</a></form></section>';
		}
		if ( ! $rows ) {
			echo '<p>' . esc_html__( 'No recorded events for this view.', 'aegivorn-security' ) . '</p>';
			return;
		}

		$groups = array();
		if ( $grouped ) {
			foreach ( $rows as $r ) {
				$key = ( (string) ( $r['ip'] ?? '' ) ?: (string) ( $r['source'] ?? '' ) ) . '|' . (string) ( $r['reason'] ?? '' ) . '|' . (string) ( $r['module'] ?? '' );
				if ( $groups && $groups[ count( $groups ) - 1 ]['key'] === $key ) {
					$groups[ count( $groups ) - 1 ]['items'][] = $r;
				} else {
					$groups[] = array(
						'key'   => $key,
						'items' => array( $r ),
					);
				}
			}
		} else {
			foreach ( $rows as $r ) {
				$groups[] = array(
					'key'   => (string) $r['id'],
					'items' => array( $r ),
				);
			}
		}

		$this->startForm( 'event_bulk_block_ips', 'events', 0, 'margin-bottom:8px' );
		echo '<div style="display:flex;gap:8px;align-items:center;margin-bottom:8px"><button class="button button-small">' . esc_html__( 'Block selected IPs (24h)', 'aegivorn-security' ) . '</button></div>';
		echo '<div class="aegivorn-table" data-ag-no-search="1" tabindex="0" role="region" aria-label="' . esc_attr__( 'Data table', 'aegivorn-security' ) . '"><table class="widefat striped"><thead><tr>';
		echo '<th scope="col" style="width:28px"><input type="checkbox" onclick="document.querySelectorAll(\'.ag-ev-chk\').forEach(c=>c.checked=this.checked)"></th>';
		foreach ( array( __( 'Local time', 'aegivorn-security' ), __( 'IP & Country', 'aegivorn-security' ), __( 'Endpoint & Actor', 'aegivorn-security' ), __( 'Module & Reason', 'aegivorn-security' ), __( 'Severity & Outcome', 'aegivorn-security' ), __( 'Reference & Actions', 'aegivorn-security' ) ) as $column ) {
			echo '<th scope="col">' . esc_html( $column ) . '</th>';
		}
		echo '</tr></thead><tbody>';

		$activeRules = NetworkRules::active();
		$blockedIps  = array();
		foreach ( $activeRules as $ar ) {
			if ( ! empty( $ar['network'] ) ) {
				$blockedIps[] = (string) $ar['network'];
			}
		}

		$now = time();
		foreach ( $groups as $gIdx => $grp ) {
			$items = $grp['items'];
			$row   = $items[0];
			$count = count( $items );
			$ip    = (string) ( $row['ip'] ?? '' );
			$cc    = (string) ( $row['country'] ?? '' );
			$path  = (string) ( $row['path'] ?? '' );
			$meth  = (string) ( $row['method'] ?? '' );
			$ua    = (string) ( $row['user_agent'] ?? '' );
			$meta  = is_string( $row['meta'] ?? null ) && $row['meta'] !== '' ? ( json_decode( $row['meta'], true ) ?: array() ) : array();
			$risk  = (int) ( $row['risk_score'] ?? 0 );
			$sev   = (string) ( $row['severity'] ?? 'info' );
			$out   = (string) ( $row['outcome'] ?? 'log' );
			$ref   = ( $row['reference'] ?? '' ) ?: '—';
			$rsn   = (string) ( $row['reason'] ?? '' );
			$actor = (int) ( $row['actor'] ?? 0 );
			$login = (string) ( $row['actor_login'] ?? '' );

			$isBlocked  = $ip !== '' && $blockedIps && Settings::ipInNetworks( $ip, implode( "\n", $blockedIps ) );
			$isAllowed  = $ip !== '' && $allowlistText !== '' && Settings::ipInNetworks( $ip, $allowlistText );
			$relTime    = human_time_diff( (int) $row['created'], $now ) . ' ' . __( 'ago', 'aegivorn-security' );
			$exactTime  = Workspace::formatTime( (int) $row['created'], true );
			$riskColor  = $risk >= 75 ? '#ef4444' : ( $risk >= 45 ? '#f59e0b' : '#10b981' );
			$drawerData = wp_json_encode(
				array(
					'id'        => (int) $row['id'],
					'time'      => $exactTime,
					'ip'        => $ip ?: '—',
					'country'   => $cc !== '' ? IpIntel::flag( $cc ) . ' ' . IpIntel::countryName( $cc ) : '—',
					'provider'  => (string) ( $meta['provider'] ?? '' ),
					'method'    => $meth ?: '—',
					'path'      => $path ?: '—',
					'user'      => $login !== '' ? $login . ' (#' . $actor . ')' : ( $actor > 0 ? '#' . $actor : '—' ),
					'ua'        => $ua ?: '—',
					'module'    => ReasonLabels::module( (string) $row['module'] ),
					'reason'    => ReasonLabels::describe( $rsn ) . ' (' . $rsn . ')',
					'severity'  => ReasonLabels::severity( $sev ),
					'outcome'   => ReasonLabels::outcome( $out ),
					'risk'      => $risk . '/100',
					'reference' => $ref,
					'history7d' => $ip !== '' ? $this->log->ipHistoryCount( $ip, 7 ) : 0,
				)
			);

			echo '<tr>';
			echo '<td>' . ( $ip !== '' ? '<input type="checkbox" class="ag-ev-chk" name="ips[]" value="' . esc_attr( $ip ) . '">' : '' ) . '</td>';
			echo '<td><strong title="' . esc_attr( $exactTime ) . '">' . esc_html( $relTime ) . '</strong><br><small>' . esc_html( $exactTime ) . '</small></td>';
			echo '<td><div class="ag-ev-ip-wrap">';
			if ( $ip !== '' ) {
				echo '<span class="ag-ev-ip-main" dir="ltr"><a href="' . esc_url( $this->url( 'events', array( 'ip' => $ip ) ) ) . '">' . esc_html( IpIntel::flag( $cc ) . ' ' . $ip ) . '</a></span>';
				echo '<span class="ag-ev-meta-sub">';
				if ( $isBlocked ) {
					echo '<span class="ag-ev-badge ag-ev-badge--block">' . esc_html__( 'Blocked', 'aegivorn-security' ) . '</span>';
				} elseif ( $isAllowed ) {
					echo '<span class="ag-ev-badge ag-ev-badge--allow">' . esc_html__( 'Allowlisted', 'aegivorn-security' ) . '</span>';
				}
				if ( ( $meta['net_kind'] ?? '' ) === 'datacenter' ) {
					echo '<span class="ag-ev-badge ag-ev-badge--dc">☁️ ' . esc_html( (string) ( $meta['provider'] ?? 'Datacenter' ) ) . '</span>';
				}
				echo '</span>';
			} else {
				echo '<span>—</span>';
			}
			echo '</div></td>';
			echo '<td>';
			if ( $path !== '' ) {
				echo '<code dir="ltr">' . esc_html( ( $meth ? $meth . ' ' : '' ) . ( strlen( $path ) > 36 ? substr( $path, 0, 35 ) . '…' : $path ) ) . '</code><br>';
			}
			if ( $ua !== '' ) {
				$isBot = ( $meta['ua_kind'] ?? '' ) === 'bot';
				echo '<span class="ag-ev-badge ' . ( $isBot ? 'ag-ev-badge--bot' : 'ag-ev-badge--info' ) . '">' . ( $isBot ? '🤖 ' : '' ) . esc_html( strlen( $ua ) > 28 ? substr( $ua, 0, 27 ) . '…' : $ua ) . '</span> ';
			}
			if ( $actor > 0 ) {
				echo '<small>' . esc_html( $login !== '' ? $login : '#' . $actor ) . '</small>';
			}
			if ( $path === '' && $ua === '' && $actor === 0 ) {
				echo '<span>—</span>';
			}
			echo '</td>';
			echo '<td><span class="ag-ev-badge ag-ev-badge--info">' . esc_html( ReasonLabels::module( (string) $row['module'] ) ) . '</span> ';
			if ( $count > 1 ) {
				echo '<button type="button" class="ag-ev-badge ag-ev-badge--count" onclick="document.querySelectorAll(\'.ag-ev-sub-' . (int) $gIdx . '\').forEach(function(el){el.style.display=el.style.display===\'table-row\'?\'none\':\'table-row\';})">×' . (int) $count . '</button> ';
			}
			echo '<br><strong>' . esc_html( ReasonLabels::describe( $rsn ) ) . '</strong><br><small><code>' . esc_html( $rsn ) . '</code></small>';
			if ( $risk > 0 ) {
				echo '<div class="ag-ev-risk"><span class="ag-ev-risk-bar"><span class="ag-ev-risk-fill" style="width:' . (int) $risk . '%;background:' . esc_attr( $riskColor ) . '"></span></span><span>' . (int) $risk . '</span></div>';
			}
			if ( (string) $row['module'] === 'firewall' && str_starts_with( $rsn, 'waf_' ) && ! str_starts_with( $rsn, 'waf_network_' ) ) {
				echo '<br><a class="button button-small" href="' . esc_url( $this->url( 'events', array( 'shadow_rule' => $rsn ) ) ) . '">' . esc_html__( 'Review rule scope…', 'aegivorn-security' ) . '</a>';
			}
			echo '</td>';
			echo '<td><span class="ag-ev-badge ag-ev-badge--' . esc_attr( $sev ) . '">' . esc_html( ReasonLabels::severity( $sev ) ) . '</span><br><br><span class="ag-ev-badge ag-ev-badge--' . esc_attr( $out ) . '">' . esc_html( ReasonLabels::outcome( $out ) ) . '</span></td>';
			echo '<td><div class="ag-ev-actions">';
			if ( $ref !== '—' ) {
				echo '<code dir="ltr">' . esc_html( $ref ) . '</code> <button type="button" class="ag-ev-copy-btn" onclick="navigator.clipboard&&navigator.clipboard.writeText(\'' . esc_js( $ref ) . '\');this.textContent=\'✓\'">' . esc_html__( 'Copy', 'aegivorn-security' ) . '</button>';
			}
			echo '<button type="button" class="button button-small" data-ev="' . esc_attr( (string) $drawerData ) . '" onclick="agOpenEvDrawer(this)">' . esc_html__( 'Details', 'aegivorn-security' ) . '</button>';
			echo '</div></td>';
			echo '</tr>';

			if ( $count > 1 ) {
				foreach ( array_slice( $items, 1, 10 ) as $sub ) {
					$subTime = Workspace::formatTime( (int) $sub['created'], true );
					$subRef  = ( $sub['reference'] ?? '' ) ?: '—';
					echo '<tr class="ag-ev-subrow ag-ev-sub-' . (int) $gIdx . '" style="display:none;background:#f8fafc"><td></td><td><small>' . esc_html( $subTime ) . '</small></td><td dir="ltr"><small>' . esc_html( (string) ( $sub['ip'] ?? '—' ) ) . '</small></td><td><small dir="ltr">' . esc_html( (string) ( $sub['path'] ?? '—' ) ) . '</small></td><td><small>' . esc_html( $rsn ) . '</small></td><td><small>' . esc_html( ReasonLabels::outcome( (string) $sub['outcome'] ) ) . '</small></td><td><code dir="ltr">' . esc_html( $subRef ) . '</code></td></tr>';
				}
			}
		}
		echo '</tbody></table></div></form>';

		echo '<div id="ag-ev-drawer-backdrop" class="ag-ev-drawer-backdrop" style="display:none" onclick="if(event.target===this)this.style.display=\'none\'">';
		echo '<div class="ag-ev-drawer"><div class="ag-ev-drawer-head"><h3 style="margin:0">' . esc_html__( 'Event forensics', 'aegivorn-security' ) . '</h3><button type="button" class="button button-small" onclick="document.getElementById(\'ag-ev-drawer-backdrop\').style.display=\'none\'">✕</button></div>';
		echo '<dl id="ag-ev-drawer-body" class="ag-ev-drawer-kv"></dl>';
		echo '<div id="ag-ev-drawer-actions" style="display:flex;gap:8px;flex-wrap:wrap"></div>';
		echo '</div></div>';

		$blockNonce = wp_create_nonce( 'aegivorn_action' );
		$postUrl    = esc_url( admin_url( 'admin-post.php' ) );
		echo '<script>
		function agOpenEvDrawer(btn){
			var d=JSON.parse(btn.getAttribute("data-ev")||"{}");
			var dl=document.getElementById("ag-ev-drawer-body");
			var rows=[
				["' . esc_js( __( 'Time', 'aegivorn-security' ) ) . '",d.time],
				["' . esc_js( __( 'IP Address', 'aegivorn-security' ) ) . '",d.ip],
				["' . esc_js( __( 'Country', 'aegivorn-security' ) ) . '",d.country],
				["' . esc_js( __( 'Provider', 'aegivorn-security' ) ) . '",d.provider||"—"],
				["' . esc_js( __( '7-day IP hits', 'aegivorn-security' ) ) . '",d.history7d],
				["' . esc_js( __( 'Method & Path', 'aegivorn-security' ) ) . '",(d.method||"")+" "+(d.path||"")],
				["' . esc_js( __( 'User / Actor', 'aegivorn-security' ) ) . '",d.user],
				["' . esc_js( __( 'User-Agent', 'aegivorn-security' ) ) . '",d.ua],
				["' . esc_js( __( 'Module', 'aegivorn-security' ) ) . '",d.module],
				["' . esc_js( __( 'Reason', 'aegivorn-security' ) ) . '",d.reason],
				["' . esc_js( __( 'Severity', 'aegivorn-security' ) ) . '",d.severity],
				["' . esc_js( __( 'Outcome', 'aegivorn-security' ) ) . '",d.outcome],
				["' . esc_js( __( 'Risk Score', 'aegivorn-security' ) ) . '",d.risk],
				["' . esc_js( __( 'Reference', 'aegivorn-security' ) ) . '",d.reference]
			];
			dl.innerHTML="";
			rows.forEach(function(r){
				var dt=document.createElement("dt");dt.textContent=r[0];
				var dd=document.createElement("dd");dd.textContent=r[1]||"—";
				dl.appendChild(dt);dl.appendChild(dd);
			});
			var act=document.getElementById("ag-ev-drawer-actions");
			act.innerHTML="";
			if(d.ip && d.ip!=="—"){
				act.innerHTML=\'<form method="post" action="' . esc_js( esc_url( $postUrl ) ) . '"><input type="hidden" name="action" value="aegivorn_action"><input type="hidden" name="operation" value="event_block_ip"><input type="hidden" name="section" value="events"><input type="hidden" name="_wpnonce" value="' . esc_js( $blockNonce ) . '"><input type="hidden" name="ip" value="\'+d.ip.replace(/"/g,"")+\'"><input type="hidden" name="minutes" value="1440"><button class="button button-primary">' . esc_js( __( 'Block IP (24h)', 'aegivorn-security' ) ) . '</button></form>\'
				+\'<form method="post" action="' . esc_js( esc_url( $postUrl ) ) . '"><input type="hidden" name="action" value="aegivorn_action"><input type="hidden" name="operation" value="event_allowlist_ip"><input type="hidden" name="section" value="events"><input type="hidden" name="_wpnonce" value="' . esc_js( $blockNonce ) . '"><input type="hidden" name="ip" value="\'+d.ip.replace(/"/g,"")+\'"><button class="button">' . esc_js( __( 'Allowlist IP', 'aegivorn-security' ) ) . '</button></form>\';
			}
			document.getElementById("ag-ev-drawer-backdrop").style.display="flex";
		}
		</script>';
	}

	private function quarantine(): void {
		$rows          = $this->quarantine->recent();
		$reviewRestore = absint( Request::input( $_GET, 'review_restore', 10 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only restore preview.
		if ( ! $rows ) {
			echo '<section class="ag-panel"><p>' . esc_html__( 'No quarantined files yet. Suspect files moved from scan findings appear here for safe recovery.', 'aegivorn-security' ) . '</p><p><a class="button button-primary" href="' . esc_url( $this->url( 'scans', array( 'tab' => 'findings' ) ) ) . '">' . esc_html__( 'Go to scan findings', 'aegivorn-security' ) . '</a></p></section>';
			return;
		}
		if ( $reviewRestore > 0 ) {
			foreach ( $rows as $cand ) {
				if ( (int) $cand['id'] === $reviewRestore && in_array( $cand['status'], array( 'stored', 'prepared' ), true ) && ! Settings::safeMode() && ! is_multisite() ) {
					echo '<section class="ag-panel" style="margin-bottom:16px"><h3>' . esc_html__( 'Step 2: Confirm file restoration', 'aegivorn-security' ) . '</h3>';
					echo '<p><strong>' . esc_html__( 'Destination path:', 'aegivorn-security' ) . '</strong> <code dir="ltr">' . esc_html( (string) $cand['target'] ) . '</code><br><strong>SHA-256:</strong> <code dir="ltr">' . esc_html( (string) $cand['digest'] ) . '</code></p>';
					$this->button( 'restore', 'quarantine', __( 'Confirm & restore file', 'aegivorn-security' ), (int) $cand['id'], __( 'I verified the file and accept that restoring it may reintroduce active code.', 'aegivorn-security' ) );
					echo ' <a class="button" href="' . esc_url( $this->url( 'quarantine' ) ) . '">' . esc_html__( 'Cancel', 'aegivorn-security' ) . '</a></section>';
					break;
				}
			}
		}
		$this->tableStart( array( __( 'File & destination', 'aegivorn-security' ), __( 'Status', 'aegivorn-security' ), __( 'Recovery', 'aegivorn-security' ) ) );
		foreach ( $rows as $row ) {
			echo '<tr><td><code dir="ltr">' . esc_html( $row['target'] ) . '</code><br><small><code dir="ltr">' . esc_html( $row['digest'] ) . '</code></small></td><td>' . esc_html( $row['status'] ) . '</td><td>';
			if ( in_array( $row['status'], array( 'stored', 'prepared' ), true ) && ! Settings::safeMode() && ! is_multisite() ) {
				echo '<a class="button" href="' . esc_url( $this->url( 'quarantine', array( 'review_restore' => (int) $row['id'] ) ) ) . '">' . esc_html__( 'Review & restore…', 'aegivorn-security' ) . '</a>';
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
			$staged = get_transient( 'aegivorn_staged_dataset_' . get_current_user_id() );
			if ( is_array( $staged ) && is_array( $staged['preview'] ?? null ) ) {
				$pv = $staged['preview'];
				echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Verified dataset staged for activation', 'aegivorn-security' ) . '</h2>';
				echo '<p>' . esc_html__( 'Signature verified. Review the difference against the currently active dataset before activating:', 'aegivorn-security' ) . '</p>';
				echo '<dl class="ag-site-data">';
				echo '<dt>' . esc_html__( 'Version (current -> staged)', 'aegivorn-security' ) . '</dt><dd><code>' . esc_html( (string) ( $dataset['version'] ?? '' ) . ' -> ' . (string) ( $pv['version'] ?? '' ) ) . '</code></dd>';
				echo '<dt>' . esc_html__( 'Advisories (current -> staged)', 'aegivorn-security' ) . '</dt><dd>' . esc_html( count( $dataset['advisories'] ) . ' -> ' . count( (array) ( $pv['advisories'] ?? array() ) ) ) . '</dd>';
				echo '<dt>' . esc_html__( 'Exact hashes (current -> staged)', 'aegivorn-security' ) . '</dt><dd>' . esc_html( count( $dataset['hashes'] ) . ' -> ' . count( (array) ( $pv['hashes'] ?? array() ) ) ) . '</dd>';
				echo '<dt>' . esc_html__( 'Disposable domains (current -> staged)', 'aegivorn-security' ) . '</dt><dd>' . esc_html( count( $dataset['domains'] ) . ' -> ' . count( (array) ( $pv['domains'] ?? array() ) ) ) . '</dd>';
				echo '</dl>';
				$this->startForm( 'import_dataset', 'datasets' );
				echo '<input type="hidden" name="dataset_action" value="activate_staged">';
				echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'Activate this verified dataset on the site.', 'aegivorn-security' ) . '</label></p>';
				echo '<button class="button button-primary">' . esc_html__( 'Activate verified dataset', 'aegivorn-security' ) . '</button></form></section>';
			}
			echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Import an offline release', 'aegivorn-security' ) . '</h2>';
			$this->startForm( 'import_dataset', 'datasets' );
			echo '<p><label for="ag-dataset-file">' . esc_html__( 'Choose a local AGIP file', 'aegivorn-security' ) . '</label> <input type="file" id="ag-dataset-file" name="dataset_file" accept=".agip,.json"></p>';
			echo '<label for="aegivorn-dataset">' . esc_html__( 'Or paste the signed JSON envelope', 'aegivorn-security' ) . '</label><textarea class="large-text code" id="aegivorn-dataset" name="dataset" rows="8" maxlength="700000"></textarea>';
			echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'I reviewed the source and redistribution rights.', 'aegivorn-security' ) . '</label></p>';
			echo '<button class="button button-primary" name="dataset_action" value="stage" formnovalidate>' . esc_html__( 'Verify signature & preview diff', 'aegivorn-security' ) . '</button> ';
			echo '<button class="button">' . esc_html__( 'Import signed dataset', 'aegivorn-security' ) . '</button> ';
			echo '<button class="button" name="dataset_action" value="preview" formnovalidate>' . esc_html__( 'Download verified preview', 'aegivorn-security' ) . '</button></form></section>';
		} else {
			echo '<p>' . esc_html__( 'Signed import requires Sodium and an administrator-configured Ed25519 public key.', 'aegivorn-security' ) . '</p>';
		}
		if ( Dataset::canRollback() ) {
			echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Dataset recovery', 'aegivorn-security' ) . '</h2>';
			$this->button( 'dataset_rollback', 'datasets', __( 'Restore the previous verified dataset', 'aegivorn-security' ), 0, __( 'Restore the prior dataset and retain the highest accepted version.', 'aegivorn-security' ) );
			echo '</section>';
		}
		echo '</div>';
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
			'virtual_patching'          => array( 'firewall', __( 'Virtual patching rules for common plugin vulnerabilities', 'aegivorn-security' ), __( 'Blocks known exploit patterns targeting Elementor, File Manager, RevSlider, and CF7.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'scanner_blocking'          => array( 'firewall', __( 'Automated vulnerability scanner detection', 'aegivorn-security' ), __( 'Blocks WPScan, Nuclei, SQLmap, and sensitive backup/git probing.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'rest_rate_limit'           => array( 'firewall', __( 'Rate-limit anonymous REST API (/wp/v2/) requests', 'aegivorn-security' ), __( 'Limits unauthenticated REST API bursts to 60 requests/minute per IP.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
			'firewall_inspect_body'     => array( 'firewall', __( 'Inspect bounded request bodies (POST/PUT/PATCH)', 'aegivorn-security' ), __( 'Checks form and JSON payloads up to 64 KiB for SQLi, XSS, and PHP injection.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
			'verify_crawlers'           => array( 'firewall', __( 'Verify search crawlers via DNS (FCrDNS)', 'aegivorn-security' ), __( 'Blocks spoofed Googlebot/Bingbot/Yandex User-Agents using reverse+forward DNS.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
			'auto_block_ip'             => array( 'firewall', __( 'Automatically block abusive IPs (60 min)', 'aegivorn-security' ), __( 'Temporarily blocks IPs that exceed repeated 404, REST 401/403, or XML-RPC abuse thresholds.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
			'threat_ip_feed'            => array( 'firewall', __( 'Block IPs from open Threat Intelligence feeds (Spamhaus DROP / Blocklist.de / AbuseIPDB)', 'aegivorn-security' ), __( 'Syncs free public attacker IP/CIDR feeds every 6 hours and enforces them in the WAF.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
			'authentication'            => array( 'auth', __( 'Password sign-in and reset rate limits', 'aegivorn-security' ), __( 'Throttles repeated failed logins and password reset bursts per IP.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'lockout_invalid_usernames' => array( 'auth', __( 'Immediately lock out non-existent login usernames', 'aegivorn-security' ), __( 'Blocks the client IP for 15 minutes on login attempts with unknown usernames.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
			'trusted_devices'           => array( 'auth', __( 'Allow users to trust a browser for 30 days in 2FA', 'aegivorn-security' ), __( 'Issues a signed HttpOnly cookie bound to the browser after TOTP verification.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'passkeys'                  => array( 'auth', __( 'Enable passkeys for eligible single-site HTTPS accounts', 'aegivorn-security' ), __( 'Allows WebAuthn biometric or hardware security key sign-in over HTTPS.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'login_captcha'             => array( 'auth', __( 'Require security math challenge on login & password reset forms', 'aegivorn-security' ), __( 'Adds a signed bot-blocking challenge to wp-login.php and WooCommerce login.', 'aegivorn-security' ), __( 'Test first', 'aegivorn-security' ) ),
			'login_email_verify'        => array( 'auth', __( 'Send email alert when privileged users without 2FA sign in from a new network', 'aegivorn-security' ), __( 'Notifies editors and admins when signing in from an unrecognized IP without 2FA.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'mask_login_errors'         => array( 'auth', __( 'Mask detailed login error messages', 'aegivorn-security' ), __( 'Shows a uniform error message so attackers cannot enumerate valid usernames.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'disable_author_scan'       => array( 'auth', __( 'Block author enumeration (/?author=1, oEmbed & REST /users)', 'aegivorn-security' ), __( 'Prevents attackers from discovering admin usernames via author archives or REST.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'hide_wp_version'           => array( 'auth', __( 'Hide WordPress version from meta generator and asset URLs', 'aegivorn-security' ), __( 'Removes the WordPress version string from public HTML headers.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'block_admin_registration'  => array( 'auth', __( 'Block registering "admin" or "administrator" usernames', 'aegivorn-security' ), __( 'Rejects public registration attempts using reserved administrator usernames.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'enforce_strong_passwords'  => array( 'auth', __( 'Enforce strong passwords (10+ chars, mixed case & digit) on profile updates', 'aegivorn-security' ), __( 'Prevents weak passwords when updating user profiles.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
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
			'weekly_digest'             => array( 'scans', __( 'Send weekly security summary via email and webhook/Telegram', 'aegivorn-security' ), __( 'Delivers a 7-day digest of blocks, failed logins, and spam actions.', 'aegivorn-security' ), __( 'Safe', 'aegivorn-security' ) ),
			'scan_images'               => array( 'scans', __( 'Scan images and binary media files in full (slower)', 'aegivorn-security' ), __( 'By default only media file headers and executable names are checked for fast scans.', 'aegivorn-security' ), __( 'Optional', 'aegivorn-security' ) ),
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

		$recentJobs = $this->jobs->recent();
		$activeJob  = null;
		foreach ( $recentJobs as $candidate ) {
			if ( in_array( $candidate['status'], array( 'queued', 'running' ), true ) ) {
				$activeJob = $candidate;
				break;
			}
		}
		if ( $activeJob !== null ) {
			$aid          = (int) $activeJob['id'];
			$findingsInit = $this->jobs->threatCount( $aid );
			$elapsedInit  = max( 1, time() - (int) ( $activeJob['created'] ?? time() ) );
			$estTotal     = $this->jobs->estimateTotal( $activeJob );
			echo '<section class="ag-panel ag-scan-live" style="margin-bottom:16px" data-ag-scan-autotick data-ajax-url="' . esc_url( admin_url( 'admin-ajax.php' ) ) . '" data-nonce="' . esc_attr( wp_create_nonce( 'aegivorn_scan_tick' ) ) . '" data-started="' . esc_attr( (string) ( (int) ( $activeJob['created'] ?? time() ) ) ) . '" data-initial-processed="' . esc_attr( (string) (int) $activeJob['processed'] ) . '" data-est-total="' . esc_attr( (string) ( $estTotal ?? 0 ) ) . '" data-report-url="' . esc_url( $this->url( 'scans', array( 'job' => $aid ) ) ) . '" data-lbl-batch="' . esc_attr__( 'Batch', 'aegivorn-security' ) . '" data-lbl-checked="' . esc_attr__( 'items checked', 'aegivorn-security' ) . '" data-lbl-findings="' . esc_attr__( 'threats', 'aegivorn-security' ) . '" data-lbl-done="' . esc_attr__( 'Scan completed!', 'aegivorn-security' ) . '" data-lbl-retry="' . esc_attr__( 'Temporary timeout — click Run now to continue.', 'aegivorn-security' ) . '" data-lbl-speed="' . esc_attr__( '/s', 'aegivorn-security' ) . '" data-lbl-sec="' . esc_attr__( 'sec', 'aegivorn-security' ) . '" data-lbl-clean="' . esc_attr__( 'No threats found so far', 'aegivorn-security' ) . '" data-lbl-eta="' . esc_attr__( 'remaining', 'aegivorn-security' ) . '">';
			echo '<div class="ag-scan-live-head"><div class="ag-scan-radar-wrap"><div class="ag-scan-radar" data-ag-scan-radar style="--ag-pct:8%"><span data-ag-scan-radar-pct>0%</span></div><div class="ag-scan-live-title"><h3>' . esc_html( sprintf( /* translators: 1: scan id, 2: scan type. */ __( 'Scan #%1$d in progress (%2$s)', 'aegivorn-security' ), $aid, $this->scanLabel( (string) $activeJob['kind'] ) ) ) . '</h3></div></div>';
			echo '<span class="ag-badge" data-ag-scan-badge>' . esc_html( ReasonLabels::jobStatus( (string) $activeJob['status'] ) ) . '</span></div>';
			echo '<ol class="ag-scan-stepper" data-ag-scan-stepper>';
			echo '<li class="is-done" data-step="1">' . esc_html__( '1. Prepare & lock', 'aegivorn-security' ) . '</li>';
			echo '<li class="is-active" data-step="2">' . esc_html__( '2. Inspect files & records', 'aegivorn-security' ) . '</li>';
			echo '<li data-step="3">' . esc_html__( '3. Match hashes & threats', 'aegivorn-security' ) . '</li>';
			echo '<li data-step="4">' . esc_html__( '4. Report ready', 'aegivorn-security' ) . '</li>';
			echo '</ol>';
			echo '<div class="ag-scan-progress" role="progressbar" aria-valuetext="' . esc_attr__( 'Scanning in progress', 'aegivorn-security' ) . '"><div class="ag-scan-progress-bar"></div></div>';
			echo '<div class="ag-scan-stats">';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Processed', 'aegivorn-security' ) . '</span><strong data-ag-stat-processed>' . esc_html( number_format_i18n( (int) $activeJob['processed'] ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat ' . ( $findingsInit > 0 ? 'is-warn' : 'is-ok' ) . '" data-ag-stat-findings-box><span>' . esc_html__( 'Threats found', 'aegivorn-security' ) . '</span><strong data-ag-stat-findings>' . esc_html( number_format_i18n( $findingsInit ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Skipped', 'aegivorn-security' ) . '</span><strong data-ag-stat-skipped>' . esc_html( number_format_i18n( (int) $activeJob['skipped'] ) ) . '</strong></div>';
			echo '<div class="ag-scan-stat"><span>' . esc_html__( 'Elapsed & speed', 'aegivorn-security' ) . '</span><strong data-ag-stat-elapsed>' . esc_html( $elapsedInit . ' ' . __( 'sec', 'aegivorn-security' ) ) . '</strong></div>';
			echo '</div>';
			echo '<p class="description" data-ag-scan-status>' . esc_html__( 'Running scan batches automatically…', 'aegivorn-security' ) . '</p>';
			echo '<ul class="ag-scan-feed" data-ag-scan-threats aria-live="polite"></ul>';
			echo '<ul class="ag-scan-feed" data-ag-scan-feed aria-live="polite"></ul>';
			echo '<div class="ag-scan-complete" data-ag-scan-complete hidden><a class="button button-primary" href="' . esc_url( $this->url( 'scans', array( 'job' => $aid ) ) ) . '">' . esc_html__( 'View report & findings', 'aegivorn-security' ) . '</a></div>';
			echo '<div class="aegivorn-actions" data-ag-scan-actions>';
			$this->button( 'scan_tick', 'scans', __( 'Run now', 'aegivorn-security' ) );
			$this->button( 'pause', 'scans', __( 'Pause', 'aegivorn-security' ), $aid );
			$this->button( 'cancel', 'scans', __( 'Cancel', 'aegivorn-security' ), $aid );
			echo '</div></section>';
		}
		$this->renderTabBar( $tabs, __( 'Settings sections', 'aegivorn-security' ) );
		echo '<p><label for="ag-settings-search"><strong>' . esc_html__( 'Search all settings', 'aegivorn-security' ) . '</strong></label><br><input id="ag-settings-search" class="regular-text" type="search" data-ag-settings-search placeholder="' . esc_attr__( 'Filter settings by keyword…', 'aegivorn-security' ) . '"></p>';
		echo '<p data-ag-settings-empty hidden>' . esc_html__( 'No settings match your search.', 'aegivorn-security' ) . ' <button type="button" class="button button-small" data-ag-settings-clear>' . esc_html__( 'Clear filter', 'aegivorn-security' ) . '</button></p>';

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
		$selectedCountries = array_filter( array_map( 'strtoupper', array_map( 'trim', explode( ',', (string) $settings['blocked_countries'] ) ) ) );
		$countryChoices    = array(
			'CN' => __( 'China (CN)', 'aegivorn-security' ),
			'RU' => __( 'Russia (RU)', 'aegivorn-security' ),
			'KP' => __( 'North Korea (KP)', 'aegivorn-security' ),
			'BY' => __( 'Belarus (BY)', 'aegivorn-security' ),
			'BR' => __( 'Brazil (BR)', 'aegivorn-security' ),
			'IN' => __( 'India (IN)', 'aegivorn-security' ),
			'US' => __( 'United States (US)', 'aegivorn-security' ),
			'DE' => __( 'Germany (DE)', 'aegivorn-security' ),
			'NL' => __( 'Netherlands (NL)', 'aegivorn-security' ),
			'UA' => __( 'Ukraine (UA)', 'aegivorn-security' ),
		);
		$extraCountries    = array_diff( $selectedCountries, array_keys( $countryChoices ) );
		echo '<div class="ag-setting-item" data-ag-setting-row><input type="hidden" name="blocked_countries_present" value="1"><strong>' . esc_html__( 'Blocked countries (select or add ISO codes)', 'aegivorn-security' ) . '</strong><br>';
		foreach ( $countryChoices as $iso => $cLabel ) {
			echo '<label style="margin-inline-end:12px;display:inline-block"><input type="checkbox" name="blocked_countries_arr[]" value="' . esc_attr( $iso ) . '" ' . checked( in_array( $iso, $selectedCountries, true ), true, false ) . '> ' . esc_html( $cLabel ) . '</label>';
		}
		echo '<br><label for="ag-blocked-countries-extra"><small>' . esc_html__( 'Additional 2-letter ISO codes (optional, comma-separated)', 'aegivorn-security' ) . '</small></label> <input class="regular-text code" id="ag-blocked-countries-extra" name="blocked_countries_extra" type="text" dir="ltr" value="' . esc_attr( implode( ',', $extraCountries ) ) . '"></div>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-fw-exceptions"><strong>' . esc_html__( 'Firewall path/rule exceptions (one per line: /path or /path|rule)', 'aegivorn-security' ) . '</strong></label><br><textarea class="large-text code" id="ag-fw-exceptions" name="firewall_exceptions" rows="2" dir="ltr">' . esc_textarea( (string) $settings['firewall_exceptions'] ) . '</textarea></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-auto-block-threshold"><strong>' . esc_html__( 'Auto-block threshold (404 / REST 401-403 hits in 10 min)', 'aegivorn-security' ) . '</strong></label> <input id="ag-auto-block-threshold" name="auto_block_threshold" type="number" min="5" max="200" value="' . esc_attr( (string) $settings['auto_block_threshold'] ) . '"></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-waf-allowlist"><strong>' . esc_html__( 'Global WAF bypass IP/CIDRs (one per line)', 'aegivorn-security' ) . '</strong></label><br><textarea class="large-text code" id="ag-waf-allowlist" name="waf_allowlist_ips" rows="2" dir="ltr">' . esc_textarea( (string) $settings['waf_allowlist_ips'] ) . '</textarea></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-human-rate"><strong>' . esc_html__( 'Human request limit per min (0 = off, 10–600)', 'aegivorn-security' ) . '</strong></label> <input id="ag-human-rate" name="human_rate_limit" type="number" min="0" max="600" value="' . esc_attr( (string) $settings['human_rate_limit'] ) . '"> ';
		echo '<label for="ag-crawler-rate"><strong>' . esc_html__( 'Crawler limit per min (0 = off, 10–600)', 'aegivorn-security' ) . '</strong></label> <input id="ag-crawler-rate" name="crawler_rate_limit" type="number" min="0" max="600" value="' . esc_attr( (string) $settings['crawler_rate_limit'] ) . '"> ';
		echo '<label for="ag-rate-action"><strong>' . esc_html__( 'Limit action', 'aegivorn-security' ) . '</strong></label> <select id="ag-rate-action" name="rate_limit_action"><option value="throttle" ' . selected( $settings['rate_limit_action'], 'throttle', false ) . '>' . esc_html__( 'Throttle (503)', 'aegivorn-security' ) . '</option><option value="block" ' . selected( $settings['rate_limit_action'], 'block', false ) . '>' . esc_html__( 'Block (403)', 'aegivorn-security' ) . '</option></select></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-human-404"><strong>' . esc_html__( 'Human 404 limit (5 min)', 'aegivorn-security' ) . '</strong></label> <input id="ag-human-404" name="human_404_limit" type="number" min="5" max="200" value="' . esc_attr( (string) $settings['human_404_limit'] ) . '"> ';
		echo '<label for="ag-crawler-404"><strong>' . esc_html__( 'Crawler 404 limit (5 min)', 'aegivorn-security' ) . '</strong></label> <input id="ag-crawler-404" name="crawler_404_limit" type="number" min="5" max="400" value="' . esc_attr( (string) $settings['crawler_404_limit'] ) . '"></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-allowed-404"><strong>' . esc_html__( 'Allowed 404 path prefixes (one per line)', 'aegivorn-security' ) . '</strong></label><br><textarea class="large-text code" id="ag-allowed-404" name="allowed_404s" rows="2" dir="ltr">' . esc_textarea( (string) $settings['allowed_404s'] ) . '</textarea></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-banned-urls"><strong>' . esc_html__( 'Trap / Banned URLs (one path per line, immediate block)', 'aegivorn-security' ) . '</strong></label><br><textarea class="large-text code" id="ag-banned-urls" name="banned_urls" rows="2" dir="ltr">' . esc_textarea( (string) $settings['banned_urls'] ) . '</textarea></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-block-text"><strong>' . esc_html__( 'Custom 403/503 block page message', 'aegivorn-security' ) . '</strong></label><br><input class="large-text" id="ag-block-text" name="block_custom_text" type="text" maxlength="500" value="' . esc_attr( (string) $settings['block_custom_text'] ) . '"></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-country-redir"><strong>' . esc_html__( 'Blocked country redirect URL (HTTPS, optional)', 'aegivorn-security' ) . '</strong></label><br><input class="regular-text code" id="ag-country-redir" name="country_block_redirect" type="url" dir="ltr" value="' . esc_attr( (string) $settings['country_block_redirect'] ) . '"></p>';
		$selectedServices = array_filter( array_map( 'strtolower', array_map( 'trim', explode( ',', (string) $settings['whitelisted_services'] ) ) ) );
		$serviceChoices   = array(
			'uptimerobot' => __( 'UptimeRobot (uptime monitoring)', 'aegivorn-security' ),
			'cloudflare'  => __( 'Cloudflare (CDN & proxy)', 'aegivorn-security' ),
			'jetpack'     => __( 'Jetpack (WordPress.com)', 'aegivorn-security' ),
		);
		$extraServices    = array_diff( $selectedServices, array_keys( $serviceChoices ) );
		echo '<div class="ag-setting-item" data-ag-setting-row><input type="hidden" name="whitelisted_services_present" value="1"><strong>' . esc_html__( 'Whitelisted services', 'aegivorn-security' ) . '</strong><br>';
		foreach ( $serviceChoices as $svcKey => $svcLabel ) {
			echo '<label style="margin-inline-end:12px;display:inline-block"><input type="checkbox" name="whitelisted_services_arr[]" value="' . esc_attr( $svcKey ) . '" ' . checked( in_array( $svcKey, $selectedServices, true ), true, false ) . '> ' . esc_html( $svcLabel ) . '</label>';
		}
		echo '<br><label for="ag-whitelisted-svcs-extra"><small>' . esc_html__( 'Other service slugs (optional)', 'aegivorn-security' ) . '</small></label> <input class="regular-text code" id="ag-whitelisted-svcs-extra" name="whitelisted_services_extra" type="text" dir="ltr" value="' . esc_attr( implode( ',', $extraServices ) ) . '"></div>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-abuseipdb-key"><strong>' . esc_html__( 'Optional AbuseIPDB API Key (free tier supported)', 'aegivorn-security' ) . '</strong></label><br><input class="regular-text code" id="ag-abuseipdb-key" name="abuseipdb_api_key" type="password" autocomplete="off" dir="ltr" value="' . esc_attr( (string) $settings['abuseipdb_api_key'] ) . '"> <button type="button" class="button button-small" data-ag-toggle-secret="#ag-abuseipdb-key">' . esc_html__( 'Show / Hide', 'aegivorn-security' ) . '</button> ';
		echo '<label for="ag-abuseipdb-conf"><strong>' . esc_html__( 'Min confidence %', 'aegivorn-security' ) . '</strong></label> <input id="ag-abuseipdb-conf" name="abuseipdb_min_confidence" type="number" min="50" max="100" value="' . esc_attr( (string) $settings['abuseipdb_min_confidence'] ) . '"></p>';
		echo '</section>';

		echo '<section class="aegivorn-panel ag-tab-panel" data-ag-tab-panel="auth"><h3>' . esc_html( $tabs['auth'] ) . '</h3>';
		$renderChecks( 'auth' );
		$cov2fa      = IdentityVerification::coverageStats( $this->storage, $settings );
		$selected2fa = array_filter( array_map( 'trim', explode( ',', strtolower( (string) $settings['enforce_2fa_roles'] ) ) ) );
		$allRoles    = function_exists( 'wp_roles' ) ? wp_roles()->get_names() : array(
			'administrator' => 'Administrator',
			'editor'        => 'Editor',
		);
		echo '<div class="ag-setting-item" data-ag-setting-row><input type="hidden" name="enforce_2fa_roles_present" value="1"><strong>' . esc_html__( 'Enforce 2FA for roles', 'aegivorn-security' ) . '</strong><br>';
		foreach ( $allRoles as $rKey => $rLabel ) {
			echo '<label style="margin-inline-end:12px"><input type="checkbox" name="enforce_2fa_roles_arr[]" value="' . esc_attr( (string) $rKey ) . '" ' . checked( in_array( strtolower( (string) $rKey ), $selected2fa, true ), true, false ) . '> ' . esc_html( translate_user_role( (string) $rLabel ) ) . '</label>';
		}
		echo '<br><small>' . esc_html( sprintf( /* translators: 1: eligible count, 2: enrolled count, 3: grace days. */ __( 'Current eligible population: %1$s · Enrolled: %2$s · Grace period: %3$s day(s).', 'aegivorn-security' ), number_format_i18n( $cov2fa['eligible_total'] ), number_format_i18n( $cov2fa['eligible_with_totp'] ), number_format_i18n( (int) $settings['enforce_2fa_grace_days'] ) ) ) . ' <a href="' . esc_url( $this->url( 'users', array( 'tab' => 'auth' ) ) ) . '">' . esc_html__( 'Manage in Account security', 'aegivorn-security' ) . '</a></small></div>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-2fa-grace"><strong>' . esc_html__( '2FA enforcement grace period (days, 0–30)', 'aegivorn-security' ) . '</strong></label> <input id="ag-2fa-grace" name="enforce_2fa_grace_days" type="number" min="0" max="30" value="' . esc_attr( (string) $settings['enforce_2fa_grace_days'] ) . '"></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-blocked-user-kw"><strong>' . esc_html__( 'Blocked registration username keywords (comma-separated, e.g. PROMOCODE, BINGX)', 'aegivorn-security' ) . '</strong></label><br><textarea class="large-text code" id="ag-blocked-user-kw" name="blocked_username_keywords" rows="2" dir="ltr">' . esc_textarea( (string) $settings['blocked_username_keywords'] ) . '</textarea></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-auto-spam-cleanup"><strong>' . esc_html__( 'Scheduled automatic spam account cleanup (0 orders)', 'aegivorn-security' ) . '</strong></label> <select id="ag-auto-spam-cleanup" name="auto_spam_cleanup">';
		foreach ( array(
			'off'        => __( 'Off (Manual only)', 'aegivorn-security' ),
			'quarantine' => __( 'Auto-quarantine matching spam accounts', 'aegivorn-security' ),
			'delete'     => __( 'Auto-delete matching spam accounts', 'aegivorn-security' ),
		) as $val => $lbl ) {
			echo '<option value="' . esc_attr( $val ) . '" ' . selected( $settings['auto_spam_cleanup'], $val, false ) . '>' . esc_html( $lbl ) . '</option>';
		}
		echo '</select> <label for="ag-auto-spam-days">' . esc_html__( 'Minimum account age (days)', 'aegivorn-security' ) . '</label> <input id="ag-auto-spam-days" name="auto_spam_cleanup_days" type="number" min="1" max="90" value="' . esc_attr( (string) $settings['auto_spam_cleanup_days'] ) . '"></p>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-login-max-fail"><strong>' . esc_html__( 'Max login failures', 'aegivorn-security' ) . '</strong></label> <input id="ag-login-max-fail" name="login_max_failures" type="number" min="3" max="100" value="' . esc_attr( (string) $settings['login_max_failures'] ) . '"> ';
		echo '<label for="ag-login-max-forgot"><strong>' . esc_html__( 'Max password resets', 'aegivorn-security' ) . '</strong></label> <input id="ag-login-max-forgot" name="login_max_forgot" type="number" min="2" max="50" value="' . esc_attr( (string) $settings['login_max_forgot'] ) . '"> ';
		echo '<label for="ag-login-window"><strong>' . esc_html__( 'Window (min)', 'aegivorn-security' ) . '</strong></label> <input id="ag-login-window" name="login_fail_window_mins" type="number" min="1" max="60" value="' . esc_attr( (string) $settings['login_fail_window_mins'] ) . '"> ';
		echo '<label for="ag-login-lock"><strong>' . esc_html__( 'Lockout (min)', 'aegivorn-security' ) . '</strong></label> <input id="ag-login-lock" name="login_lockout_mins" type="number" min="5" max="1440" value="' . esc_attr( (string) $settings['login_lockout_mins'] ) . '"></p>';
		echo '<div class="ag-setting-item" data-ag-setting-row><label for="ag-login-blacklist"><strong>' . esc_html__( 'Immediately lock out logins with these usernames (one per line, e.g. admin, root)', 'aegivorn-security' ) . '</strong></label><br><textarea class="large-text code" id="ag-login-blacklist" name="login_user_blacklist" rows="2" dir="ltr">' . esc_textarea( (string) $settings['login_user_blacklist'] ) . '</textarea><br><small>' . esc_html__( 'Quick add:', 'aegivorn-security' ) . ' ';
		foreach ( array( 'admin', 'administrator', 'root', 'test', 'user', 'support' ) as $quickUser ) {
			echo '<button type="button" class="button button-small" data-ag-append-target="#ag-login-blacklist" data-ag-append-value="' . esc_attr( $quickUser ) . '">' . esc_html( '+ ' . $quickUser ) . '</button> ';
		}
		echo '</small></div>';
		echo '</section>';

		echo '<section class="aegivorn-panel ag-tab-panel" data-ag-tab-panel="commerce"><h3>' . esc_html( $tabs['commerce'] ) . '</h3>';
		if ( ! class_exists( 'WooCommerce' ) ) {
			echo '<p class="notice notice-info">' . esc_html__( 'WooCommerce is not active. Upload Guard and Comment Anti-Spam work independently; WooCommerce Checkout/Download controls remain inactive until WooCommerce is enabled.', 'aegivorn-security' ) . '</p>';
		}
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
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-scheduled-scan"><strong>' . esc_html__( 'Scheduled automatic file scan', 'aegivorn-security' ) . '</strong></label> <select name="scheduled_scan" id="ag-scheduled-scan">';
		foreach ( array(
			'off'    => __( 'Off (Manual only)', 'aegivorn-security' ),
			'daily'  => __( 'Daily', 'aegivorn-security' ),
			'weekly' => __( 'Weekly', 'aegivorn-security' ),
		) as $val => $lbl ) {
			echo '<option value="' . esc_attr( $val ) . '" ' . selected( $settings['scheduled_scan'], $val, false ) . '>' . esc_html( $lbl ) . '</option>';
		}
		echo '</select></p>';
		$renderChecks( 'scans' );
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-scan-sensitivity"><strong>' . esc_html__( 'Scan sensitivity preset', 'aegivorn-security' ) . '</strong></label> <select id="ag-scan-sensitivity" name="scan_sensitivity"><option value="low" ' . selected( $settings['scan_sensitivity'], 'low', false ) . '>' . esc_html__( 'Low', 'aegivorn-security' ) . '</option><option value="standard" ' . selected( $settings['scan_sensitivity'], 'standard', false ) . '>' . esc_html__( 'Standard', 'aegivorn-security' ) . '</option><option value="high" ' . selected( $settings['scan_sensitivity'], 'high', false ) . '>' . esc_html__( 'High', 'aegivorn-security' ) . '</option></select></p>';
		$selectedEvents = array_filter( array_map( 'strtolower', array_map( 'trim', explode( ',', (string) $settings['alert_events'] ) ) ) );
		$eventChoices   = array(
			'ip_auto_blocked'      => __( 'IP auto-blocked (repeated abuse)', 'aegivorn-security' ),
			'login_rate_limit'     => __( 'Login rate limit / brute-force burst', 'aegivorn-security' ),
			'firewall_block'       => __( 'Firewall request blocked', 'aegivorn-security' ),
			'privileged_login'     => __( 'Administrator login / new network', 'aegivorn-security' ),
			'account_quarantined'  => __( 'Account quarantined', 'aegivorn-security' ),
			'default_role_blocked' => __( 'Blocked default_role = administrator change', 'aegivorn-security' ),
			'registration_blocked' => __( 'Suspicious registration blocked', 'aegivorn-security' ),
			'malware_detected'     => __( 'Malware / file threat detected', 'aegivorn-security' ),
		);
		$extraEvents    = array_diff( $selectedEvents, array_keys( $eventChoices ) );
		echo '<div class="ag-setting-item" data-ag-setting-row><input type="hidden" name="alert_events_present" value="1"><strong>' . esc_html__( 'Instant alert events (notify admin immediately)', 'aegivorn-security' ) . '</strong><br>';
		foreach ( $eventChoices as $evCode => $evLabel ) {
			echo '<label style="margin-inline-end:12px;display:inline-block"><input type="checkbox" name="alert_events_arr[]" value="' . esc_attr( $evCode ) . '" ' . checked( in_array( $evCode, $selectedEvents, true ), true, false ) . '> ' . esc_html( $evLabel ) . ' (<code>' . esc_html( $evCode ) . '</code>)</label>';
		}
		echo '<br><label for="ag-alert-events-extra"><small>' . esc_html__( 'Additional event codes (optional, comma-separated)', 'aegivorn-security' ) . '</small></label> <input class="regular-text code" id="ag-alert-events-extra" name="alert_events_extra" type="text" dir="ltr" value="' . esc_attr( implode( ',', $extraEvents ) ) . '"></div>';
		echo '<p class="ag-setting-item" data-ag-setting-row><label for="ag-alert-emails"><strong>' . esc_html__( 'Alert recipient emails (comma-separated, blank = WordPress admin email)', 'aegivorn-security' ) . '</strong></label><br><input class="regular-text code" id="ag-alert-emails" name="alert_emails" type="text" dir="ltr" value="' . esc_attr( (string) $settings['alert_emails'] ) . '"> ';
		echo '<label for="ag-alert-hourly"><strong>' . esc_html__( 'Max alerts/hour', 'aegivorn-security' ) . '</strong></label> <input id="ag-alert-hourly" name="alert_max_hourly" type="number" min="1" max="100" value="' . esc_attr( (string) $settings['alert_max_hourly'] ) . '"></p>';
		echo '<div class="ag-setting-item" data-ag-setting-row><label for="ag-scan-exclude"><strong>' . esc_html__( 'Exclude path substrings from file scans (one per line, e.g. wp-content/cache/)', 'aegivorn-security' ) . '</strong></label><br><textarea class="large-text code" id="ag-scan-exclude" name="scan_exclude" rows="2" dir="ltr">' . esc_textarea( (string) $settings['scan_exclude'] ) . '</textarea><br><small>' . esc_html__( 'Quick add:', 'aegivorn-security' ) . ' ';
		foreach ( array( 'wp-content/cache/', 'wp-content/uploads/wc-logs/', 'wp-content/litespeed/', 'wp-content/wflogs/' ) as $quickExcl ) {
			echo '<button type="button" class="button button-small" data-ag-append-target="#ag-scan-exclude" data-ag-append-value="' . esc_attr( $quickExcl ) . '">' . esc_html( '+ ' . $quickExcl ) . '</button> ';
		}
		echo '</small></div>';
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
		$prevSettings = get_option( 'aegivorn_previous_settings' );
		if ( is_array( $prevSettings ) ) {
			$changedKeys = array();
			foreach ( $prevSettings as $pk => $pv ) {
				if ( ( $settings[ $pk ] ?? null ) !== $pv ) {
					$changedKeys[] = (string) $pk;
				}
			}
			if ( $changedKeys !== array() ) {
				echo '<p class="description">' . esc_html( sprintf( /* translators: %s: comma-separated setting keys. */ __( 'Rollback preview (keys that differ from previous saved settings): %s', 'aegivorn-security' ), implode( ', ', array_slice( $changedKeys, 0, 12 ) ) ) ) . '</p>';
			}
			$this->button( 'rollback', 'settings', __( 'Roll back settings', 'aegivorn-security' ), 0, __( 'Apply the previous saved settings.', 'aegivorn-security' ) );
		}
		echo '<p class="description">' . esc_html__( 'Personal workspace preferences are saved separately from site-wide security settings. Session revocation and registration pause are also accessible from Account security.', 'aegivorn-security' ) . ' <a href="' . esc_url( $this->url( 'users' ) ) . '">' . esc_html__( 'Open Account security', 'aegivorn-security' ) . '</a></p>';
		if ( (int) get_option( 'aegivorn_lockdown' ) > time() ) {
			$this->button( 'unlock', 'settings', __( 'Resume public registration', 'aegivorn-security' ) );
		} elseif ( $settings['registration'] && ! Settings::safeMode() ) {
			$this->button( 'lockdown', 'settings', __( 'Pause public registration for one hour', 'aegivorn-security' ), 0, __( 'Pause WordPress and WooCommerce My Account registration. Checkout keeps operating.', 'aegivorn-security' ) );
		}
		$this->button( 'revoke', 'settings', __( 'Revoke other sessions', 'aegivorn-security' ), 0, __( 'Sign out my other WordPress sessions.', 'aegivorn-security' ) );
		$this->button( 'test_email', 'settings', __( 'Send test email', 'aegivorn-security' ) );
		if ( (string) ( $settings['alert_webhook_url'] ?? '' ) !== '' ) {
			$this->button( 'test_webhook', 'settings', __( 'Send test webhook', 'aegivorn-security' ) );
		}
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
			'Last maintenance'                             => get_option( 'aegivorn_last_maintenance' ) ? Workspace::formatTime( (int) get_option( 'aegivorn_last_maintenance' ), true ) : __( 'No run recorded', 'aegivorn-security' ),
			'Firewall coverage'                            => __( 'WordPress init; selected URL inputs', 'aegivorn-security' ),
			'Core and WooCommerce My Account registration' => $registration ? __( 'Pre-creation validation hook', 'aegivorn-security' ) : __( 'Disabled', 'aegivorn-security' ),
			'Checkout Blocks, Classic Checkout and Store API registration' => $registration ? __( 'Account creation monitored after the fact', 'aegivorn-security' ) : __( 'Disabled', 'aegivorn-security' ),
			'Other registration providers'                 => __( 'Provider compatibility unknown', 'aegivorn-security' ),
			'Passkeys'                                     => ( Settings::get()['passkeys'] && Passkeys::available() ? __( 'Available', 'aegivorn-security' ) : __( 'Unavailable', 'aegivorn-security' ) ),
			'Default new user role'                        => get_option( 'default_role' ) === 'administrator' ? __( 'CRITICAL: administrator', 'aegivorn-security' ) : (string) get_option( 'default_role', 'subscriber' ),
			'WordPress Drop-ins'                           => implode( ', ', array_filter( array( 'advanced-cache.php', 'db.php', 'object-cache.php' ), static fn ( string $d ): bool => is_file( ( defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : ABSPATH . 'wp-content' ) . '/' . $d ) ) ) ?: __( 'None', 'aegivorn-security' ),
			'PHP Extensions'                               => implode( ', ', array_filter( array( 'opcache', 'curl', 'openssl', 'mbstring', 'sodium' ), 'extension_loaded' ) ),
		);
	}

	public function ajaxCleanupBatch(): void {
		if ( ! $this->allowed() ) {
			wp_send_json_error( array( 'message' => 'forbidden' ), 403 );
		}
		check_ajax_referer( 'aegivorn_cleanup_batch', 'nonce' );
		$mode   = Request::input( $_POST, 'mode', 16 ) === 'delete' ? 'delete' : 'quarantine';
		$cursor = absint( Request::input( $_POST, 'cursor', 20 ) );
		if ( $cursor === 0 ) {
			$cursor = PHP_INT_MAX;
		}
		$db    = $this->storage->db;
		$rows  = $db->get_results(
			$db->prepare(
				'SELECT ID, user_login, user_email FROM %i WHERE ID < %d ORDER BY ID DESC LIMIT 80',
				$db->users,
				$cursor
			)
		) ?: array();
		$next  = $cursor;
		$acted = 0;
		$skip  = 0;
		$aq    = new AccountQuarantine( $this->log );
		$kw    = (string) ( Settings::get()['blocked_username_keywords'] ?? '' );
		$doms  = Dataset::get()['domains'];
		$uFile = ABSPATH . 'wp-admin/includes/user.php';
		if ( $mode === 'delete' && ! function_exists( 'wp_delete_user' ) && is_file( $uFile ) ) {
			// @phpstan-ignore requireOnce.fileNotFound
			require_once $uFile;
		}
		foreach ( $rows as $r ) {
			$uid  = (int) $r->ID;
			$next = $uid;
			if ( $uid === get_current_user_id() || user_can( $uid, 'manage_options' ) ) {
				continue;
			}
			$uObj = get_userdata( $uid );
			if ( ! $uObj instanceof \WP_User || ! array_intersect( $uObj->roles, array( 'customer', 'subscriber' ) ) ) {
				continue;
			}
			if ( $mode === 'quarantine' && AccountQuarantine::isQuarantined( $uid ) ) {
				continue;
			}
			$risk   = IdentityRisk::evaluate( (string) $r->user_login, (string) $r->user_email, $doms, $kw );
			$orders = AccountQuarantine::orderCountOrNull( $uid );
			if ( ! AccountQuarantine::canCleanupUser( false, false, $risk['score'], $orders, $mode === 'delete' ) ) {
				continue;
			}
			if ( $mode === 'delete' ) {
				if ( wp_delete_user( $uid ) ) {
					++$acted;
				} else {
					++$skip;
				}
			} elseif ( $aq->quarantine( $uid, 'bulk_spam_cleanup', get_current_user_id() ) ) {
				++$acted;
			} else {
				++$skip;
			}
			if ( $acted + $skip >= 20 ) {
				break;
			}
		}
		wp_send_json_success(
			array(
				'done'   => count( $rows ) === 0 || ( count( $rows ) < 80 && $acted + $skip < 20 ),
				'cursor' => $next,
				'acted'  => $acted,
				'skip'   => $skip,
			)
		);
	}

	public function ajaxScanTick(): void {
		if ( ! $this->allowed() ) {
			wp_send_json_error( array( 'message' => 'forbidden' ), 403 );
		}
		check_ajax_referer( 'aegivorn_scan_tick', 'nonce' );
		$progressed  = $this->jobs->tick( true );
		$recent      = $this->jobs->recent();
		$latest      = $recent[0] ?? null;
		$active      = is_array( $latest ) && in_array( $latest['status'], array( 'queued', 'running' ), true );
		$jobId       = is_array( $latest ) ? (int) $latest['id'] : 0;
		$findings    = $jobId > 0 ? $this->jobs->threatCount( $jobId ) : 0;
		$topFindings = $jobId > 0 && $findings > 0 ? $this->jobs->topThreats( $jobId, 5 ) : array();
		$elapsed     = is_array( $latest ) ? max( 1, time() - (int) ( $latest['created'] ?? time() ) ) : 1;
		$estTotal    = is_array( $latest ) ? ( $this->jobs->estimateTotal( $latest ) ?? 0 ) : 0;
		$procCount   = is_array( $latest ) ? (int) $latest['processed'] : 0;
		$percent     = ! $active ? 100 : ( $estTotal > 0 ? min( 99, max( 1, (int) round( ( $procCount / $estTotal ) * 100 ) ) ) : 0 );
		$etaSeconds  = $active && $estTotal > $procCount && $procCount > 0 ? max( 1, (int) round( ( $estTotal - $procCount ) / ( $procCount / $elapsed ) ) ) : 0;
		wp_send_json_success(
			array(
				'progressed'   => $progressed,
				'active'       => $active,
				'processed'    => $procCount,
				'skipped'      => is_array( $latest ) ? (int) $latest['skipped'] : 0,
				'findings'     => $findings,
				'top_findings' => $topFindings,
				'elapsed'      => $elapsed,
				'est_total'    => $estTotal,
				'percent'      => $percent,
				'eta_seconds'  => $etaSeconds,
				'raw_status'   => is_array( $latest ) ? (string) $latest['status'] : '',
				'status'       => is_array( $latest ) ? ReasonLabels::jobStatus( (string) $latest['status'] ) : '',
			)
		);
	}

	private function renderDiagnostics(): void {
		$diag      = $this->diagnostics();
		$hardening = SiteHealthAudit::hardeningChecks( $this->storage );
		$autoload  = SiteHealthAudit::autoloadAudit( $this->storage );
		$checkedAt = Workspace::formatTime( time(), true );
		echo '<p class="description">' . esc_html( sprintf( /* translators: %s: UTC timestamp. */ __( 'Last checked: %s. Support exports exclude keys, tokens and private credentials.', 'aegivorn-security' ), $checkedAt ) ) . ' <a class="button button-small" href="' . esc_url( $this->url( 'diagnostics', array( 'recheck' => '1' ) ) ) . '">' . esc_html__( 'Re-check now', 'aegivorn-security' ) . '</a></p>';

		$actionItems = array();
		if ( get_option( 'default_role' ) === 'administrator' ) {
			$actionItems[] = array(
				'item'   => __( 'Default new user role is administrator', 'aegivorn-security' ),
				'cause'  => __( 'WordPress default_role option is set to administrator.', 'aegivorn-security' ),
				'impact' => __( 'Every new account receives full site control.', 'aegivorn-security' ),
				'url'    => $this->url( 'users' ),
				'cta'    => __( 'Fix in Account security', 'aegivorn-security' ),
			);
		}
		foreach ( $hardening as $hc ) {
			if ( ! $hc['ok'] ) {
				$actionItems[] = array(
					'item'   => $hc['label'],
					'cause'  => $hc['detail'],
					'impact' => __( 'Weakens WordPress hardening posture.', 'aegivorn-security' ),
					'url'    => $this->url( 'diagnostics', array( 'recheck' => '1' ) ),
					'cta'    => __( 'Re-check', 'aegivorn-security' ),
				);
			}
		}
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Action needed', 'aegivorn-security' ) . '</h2>';
		if ( $actionItems === array() ) {
			echo '<p>' . esc_html__( 'No urgent configuration actions detected in this check.', 'aegivorn-security' ) . '</p>';
		} else {
			$this->tableStart( array( __( 'Item', 'aegivorn-security' ), __( 'Cause', 'aegivorn-security' ), __( 'Impact', 'aegivorn-security' ), __( 'Action', 'aegivorn-security' ) ) );
			foreach ( $actionItems as $ai ) {
				echo '<tr><td>' . esc_html( $ai['item'] ) . '</td><td><code>' . esc_html( $ai['cause'] ) . '</code></td><td>' . esc_html( $ai['impact'] ) . '</td><td><a class="button button-small" href="' . esc_url( $ai['url'] ) . '">' . esc_html( $ai['cta'] ) . '</a></td></tr>';
			}
			echo '</tbody></table></div>';
		}
		echo '</section>';

		$envKeys  = array( 'WordPress', 'PHP', 'WooCommerce', 'PHP Extensions', 'WordPress Drop-ins', 'Available bytes on the WordPress volume' );
		$secKeys  = array( 'HTTPS', 'Sodium', 'Default new user role', 'Firewall coverage', 'Core and WooCommerce My Account registration', 'Checkout Blocks, Classic Checkout and Store API registration', 'Other registration providers', 'Passkeys' );
		$perfKeys = array( 'Object cache', 'Autoloaded option bytes', 'Schema', 'Last maintenance' );
		$groups   = array(
			__( 'Environment', 'aegivorn-security' ) => $envKeys,
			__( 'Configuration security', 'aegivorn-security' ) => $secKeys,
			__( 'Performance', 'aegivorn-security' ) => $perfKeys,
		);
		foreach ( $groups as $groupTitle => $keys ) {
			echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html( $groupTitle ) . '</h2>';
			$this->tableStart( array( __( 'Check', 'aegivorn-security' ), __( 'Observed state', 'aegivorn-security' ) ) );
			foreach ( $keys as $k ) {
				if ( array_key_exists( $k, $diag ) ) {
					echo '<tr><th scope="row">' . esc_html( $k ) . '</th><td>' . esc_html( (string) $diag[ $k ] ) . '</td></tr>';
				}
			}
			echo '</tbody></table></div></section>';
		}

		echo '<p class="ag-section-gap">';
		$this->button( 'export_diagnostics', 'diagnostics', __( 'Export diagnostics (redacted JSON)', 'aegivorn-security' ) );
		echo '</p>';
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'WordPress hardening & permissions check', 'aegivorn-security' ) . '</h2>';
		$this->tableStart( array( __( 'Check', 'aegivorn-security' ), __( 'Status', 'aegivorn-security' ), __( 'Detail', 'aegivorn-security' ) ) );
		foreach ( $hardening as $hc ) {
			echo '<tr><td>' . esc_html( $hc['label'] ) . '</td><td>' . esc_html( $hc['ok'] ? __( 'OK', 'aegivorn-security' ) : __( 'Review', 'aegivorn-security' ) ) . '</td><td><code>' . esc_html( $hc['detail'] ) . '</code></td></tr>';
		}
		echo '</tbody></table></div></section>';
		echo '<section class="ag-panel ag-section-gap"><h2>' . esc_html__( 'Autoload options auditor (Top 10)', 'aegivorn-security' ) . '</h2><p>' . esc_html( sprintf( /* translators: %s: formatted total autoload size. */ __( 'Total autoloaded options size: %s', 'aegivorn-security' ), size_format( $autoload['total_bytes'] ) ) ) . '</p>';
		if ( $autoload['top'] ) {
			$this->tableStart( array( __( 'Option name', 'aegivorn-security' ), __( 'Size', 'aegivorn-security' ) ) );
			foreach ( $autoload['top'] as $opt ) {
				echo '<tr><td><code>' . esc_html( $opt['name'] ) . '</code></td><td>' . esc_html( size_format( $opt['bytes'] ) ) . '</td></tr>';
			}
			echo '</tbody></table></div>';
		}
		echo '</section>';
	}
}
