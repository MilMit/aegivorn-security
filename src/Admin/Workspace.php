<?php

namespace Aegivorn\Security\Admin;

final class Workspace {
	public const LOCALES       = array(
		'site'  => 'Site default',
		'en_US' => 'English',
		'fa_IR' => 'فارسی',
		'ar'    => 'العربية',
		'tr_TR' => 'Türkçe',
	);
	private const SIMPLE_PAGES = array( 'overview', 'setup', 'scans', 'firewall', 'events', 'settings' );
	private const META         = '_aegivorn_workspace';

	public static function preferences(): array {
		$saved = get_user_meta( get_current_user_id(), self::META, true );
		$saved = is_array( $saved ) ? $saved : array();
		return self::normalize( $saved );
	}

	private static function normalize( array $values ): array {
		return array(
			'layout'  => ( $values['layout'] ?? '' ) === 'native' ? 'native' : 'workspace',
			'theme'   => in_array( $values['theme'] ?? null, array( 'light', 'dark', 'system', 'contrast' ), true ) ? $values['theme'] : 'light',
			'density' => ( $values['density'] ?? '' ) === 'compact' ? 'compact' : 'comfortable',
			'motion'  => ( $values['motion'] ?? '' ) === 'reduced' ? 'reduced' : 'system',
			'ui_mode' => ( $values['ui_mode'] ?? '' ) === 'advanced' ? 'advanced' : 'simple',
			'locale'  => array_key_exists( (string) ( $values['locale'] ?? '' ), self::LOCALES ) ? (string) $values['locale'] : 'site',
		);
	}

	public static function save( array $values ): bool {
		$user = get_current_user_id();
		if ( $user <= 0 ) {
			return false;
		}
		$next = self::normalize( $values );
		return self::preferences() === $next || update_user_meta( $user, self::META, $next ) !== false;
	}

	public static function pages(): array {
		return array(
			'overview'     => array( __( 'Overview', 'aegivorn-security' ), 'home', 'workspace', __( 'Protection status and recent security activity for this site.', 'aegivorn-security' ) ),
			'setup'        => array( __( 'Easy setup', 'aegivorn-security' ), 'shield', 'workspace', __( 'Guided 4-step configuration for site type, language, and protection preset.', 'aegivorn-security' ) ),
			'events'       => array( __( 'Activity log', 'aegivorn-security' ), 'pulse', 'workspace', __( 'Inspect recorded decisions and security events.', 'aegivorn-security' ) ),
			'incidents'    => array( __( 'Incidents', 'aegivorn-security' ), 'target', 'workspace', __( 'Review related events and track investigations.', 'aegivorn-security' ) ),
			'coverage'     => array( __( 'Coverage map', 'aegivorn-security' ), 'layers', 'workspace', __( 'See the scope and state of the controls on this site.', 'aegivorn-security' ) ),
			'firewall'     => array( __( 'Firewall', 'aegivorn-security' ), 'shield', 'protection', __( 'Review detection evidence and compare enforcement modes.', 'aegivorn-security' ) ),
			'traffic'      => array( __( 'Traffic', 'aegivorn-security' ), 'pulse', 'protection', __( 'Review sampled WordPress requests and their response status.', 'aegivorn-security' ) ),
			'scans'        => array( __( 'Scans', 'aegivorn-security' ), 'scan', 'protection', __( 'Queue file, database and advisory scans and review the results.', 'aegivorn-security' ) ),
			'antivirus'    => array( __( 'Antivirus', 'aegivorn-security' ), 'shield', 'protection', __( 'Review file scan evidence, sensitive files and recent runtime changes.', 'aegivorn-security' ) ),
			'components'   => array( __( 'Components', 'aegivorn-security' ), 'plugin', 'protection', __( 'Compare WordPress plugin records with files on this site.', 'aegivorn-security' ) ),
			'users'        => array( __( 'Suspicious accounts', 'aegivorn-security' ), 'users', 'protection', __( 'Review identity signals from the latest account scan.', 'aegivorn-security' ) ),
			'datasets'     => array( __( 'Datasets', 'aegivorn-security' ), 'database', 'protection', __( 'Inspect local intelligence sources and import signed records.', 'aegivorn-security' ) ),
			'updates'      => array( __( 'Updates', 'aegivorn-security' ), 'refresh', 'management', __( 'Review cached WordPress, plugin and theme updates for this site.', 'aegivorn-security' ) ),
			'quarantine'   => array( __( 'Quarantine', 'aegivorn-security' ), 'lock', 'management', __( 'Inspect encrypted file recovery records.', 'aegivorn-security' ) ),
			'sites'        => array( __( 'Sites', 'aegivorn-security' ), 'globe', 'management', __( 'View the current site and available WordPress network tools.', 'aegivorn-security' ) ),
			'reports'      => array( __( 'Reports', 'aegivorn-security' ), 'report', 'management', __( 'Review and export local security data.', 'aegivorn-security' ) ),
			'settings'     => array( __( 'Settings', 'aegivorn-security' ), 'settings', 'system', __( 'Manage protection, workspace appearance and recovery settings.', 'aegivorn-security' ) ),
			'diagnostics'  => array( __( 'Diagnostics', 'aegivorn-security' ), 'terminal', 'system', __( 'Inspect environment, module and storage health.', 'aegivorn-security' ) ),
			'admin-shield' => array( __( 'Admin Shield', 'aegivorn-security' ), 'shield', 'system', __( 'Review administrative access controls and server exposure guidance.', 'aegivorn-security' ) ),
			'network'      => array( __( 'Network resilience', 'aegivorn-security' ), 'globe', 'system', __( 'Check the checksum worker and manage Aegivorn network access.', 'aegivorn-security' ) ),
			'migration'    => array( __( 'Migration readiness', 'aegivorn-security' ), 'layers', 'system', __( 'Review existing Wordfence installation and loader indicators.', 'aegivorn-security' ) ),
		);
	}

	public static function groups(): array {
		return array(
			'workspace'  => __( 'Workspace', 'aegivorn-security' ),
			'protection' => __( 'Protection', 'aegivorn-security' ),
			'management' => __( 'Management', 'aegivorn-security' ),
			'system'     => __( 'System', 'aegivorn-security' ),
		);
	}

	public static function url( string $section = 'overview', array $params = array() ): string {
		return add_query_arg(
			array(
				'page'    => 'aegivorn-security',
				'section' => $section,
			) + $params,
			admin_url( 'admin.php' )
		);
	}

	public static function icon( string $name ): void {
		$path = match ( $name ) {
			'brand' => 'M12 2.7 20 6v5.3c0 4.7-3.1 8.3-8 10-4.9-1.7-8-5.3-8-10V6l8-3.3ZM8.1 14.8l3.9-7.3 3.9 7.3M9.8 12.2h4.4',
			'home' => 'M3 10.5 12 3l9 7.5M5 9.5V20h14V9.5M9 20v-6h6v6',
			'pulse' => 'M2.5 12h4.3l2.4-6.2 4.2 12.3 2.4-6.1h5.7',
			'target' => 'M12 2.7a9.3 9.3 0 1 0 9.3 9.3A9.3 9.3 0 0 0 12 2.7ZM12 7.2a4.8 4.8 0 1 0 4.8 4.8A4.8 4.8 0 0 0 12 7.2ZM12 12h.01',
			'layers' => 'm2.8 8 9.2-5 9.2 5-9.2 5-9.2-5Zm0 4.7 9.2 5 9.2-5m-18.4 4.6 9.2 5 9.2-5',
			'shield' => 'M12 2.7 20 6v5.3c0 4.7-3.1 8.3-8 10-4.9-1.7-8-5.3-8-10V6l8-3.3ZM8.7 11.6l2.2 2.4 4.5-4.8',
			'scan' => 'M8 3H4a1 1 0 0 0-1 1v4m13-5h4a1 1 0 0 1 1 1v4m0 8v4a1 1 0 0 1-1 1h-4M3 16v4a1 1 0 0 0 1 1h4m-5-9h18',
			'users' => 'M15.5 7.6a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0ZM4.3 20v-1.4a4.1 4.1 0 0 1 4.1-4.1h7.2a4.1 4.1 0 0 1 4.1 4.1V20',
			'database' => 'M4 6c0-2 3.6-3.3 8-3.3s8 1.3 8 3.3-3.6 3.3-8 3.3S4 8 4 6Zm0 0v12c0 2 3.6 3.3 8 3.3s8-1.3 8-3.3V6M4 12c0 2 3.6 3.3 8 3.3s8-1.3 8-3.3',
			'refresh' => 'M20.5 6v5h-5m4.5-.5a8 8 0 0 0-13.7-4.2L3.5 9m0 9v-5h5m-4.5.5a8 8 0 0 0 13.7 4.2l2.9-2.7',
			'lock' => 'M6 10V7a6 6 0 0 1 12 0v3M5 10h14v11H5zM12 14.5v2.8',
			'globe' => 'M21.3 12a9.3 9.3 0 1 1-18.6 0 9.3 9.3 0 0 1 18.6 0ZM3 12h18M12 2.7c2.5 3 3.8 6.1 3.8 9.3s-1.3 6.3-3.8 9.3c-2.5-3-3.8-6.1-3.8-9.3S9.5 5.7 12 2.7Z',
			'report' => 'M5 3h10l4 4v14H5zM14 3v5h5M8.5 12h7m-7 4h7',
			'settings' => 'M4 6h16M4 12h16M4 18h16M9 3.5v5M15 9.5v5M11 15.5v5',
			'terminal' => 'M3 4h18v16H3zM7 9l3 3-3 3m6 0h4',
			'search' => 'M16.5 10.5a6 6 0 1 1-12 0 6 6 0 0 1 12 0Zm-1.8 4.2 4.6 4.6',
			'bell' => 'M18 8.7a6 6 0 1 0-12 0c0 5-1.8 5-2.3 7.4h16.6C19.8 13.7 18 13.7 18 8.7ZM10 19.2a2 2 0 0 0 4 0',
			'arrow' => 'M5 12h14m-6-6 6 6-6 6',
			'menu' => 'M4 6h16M4 12h16M4 18h16',
			'chevron' => 'm6 9 6 6 6-6',
			'core' => 'M4 4h16v16H4zM4 9h16M8 6.5h.01M11 6.5h.01',
			'plugin' => 'M9 3v5m6-5v5m-9 0h12v3a6 6 0 0 1-12 0V8Zm6 9v4',
			'theme' => 'M11 5h8v8m0-8-7 7m7 4v3H5V5h3',
			'alert' => 'M12 3 2.8 20h18.4L12 3Zm0 6v4m0 3h.01',
			default => 'M4 4h16v16H4z',
		};
		echo '<svg class="ag-icon" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="' . esc_attr( $path ) . '"/></svg>';
	}

	public static function metric( string $title, string $value, string $caption, string $icon, string $tone, string $url = '' ): void {
		$class = 'ag-metric ag-tone-' . $tone;
		if ( $url ) {
			echo '<a class="' . esc_attr( $class ) . '" href="' . esc_url( $url ) . '">';
		} else {
			echo '<div class="' . esc_attr( $class ) . '">';
		}
		echo '<span class="ag-metric-icon">';
		self::icon( $icon );
		echo '</span><span class="ag-metric-copy"><span class="ag-metric-label">' . esc_html( $title ) . '</span><strong>' . esc_html( $value ) . '</strong><span class="ag-metric-caption">' . esc_html( $caption ) . '</span></span>';
		if ( $url ) {
			echo '</a>';
		} else {
			echo '</div>';
		}
	}

	public static function open( string $section, array $pages, array $settings, array $alerts ): void {
		$prefs   = self::preferences();
		$current = $pages[ $section ];
		$user    = wp_get_current_user();
		$site    = get_bloginfo( 'name' );
		$status  = $settings['firewall'] && $settings['mode'] !== 'disabled' ? __( 'Firewall enabled', 'aegivorn-security' ) : __( 'Firewall disabled', 'aegivorn-security' );
		if ( \Aegivorn\Security\Core\Settings::safeMode() ) {
			$status = __( 'Safe mode', 'aegivorn-security' );
		}
		$dirAttr = '';
		if ( $prefs['locale'] !== 'site' ) {
			$dirAttr = in_array( $prefs['locale'], array( 'fa_IR', 'ar' ), true ) ? ' dir="rtl"' : ' dir="ltr"';
		}
		?>
		<div class="aegivorn-center ag-workspace ag-<?php echo esc_attr( $prefs['layout'] ); ?> ag-density-<?php echo esc_attr( $prefs['density'] ); ?> ag-motion-<?php echo esc_attr( $prefs['motion'] ); ?>" data-ag-theme="<?php echo esc_attr( $prefs['theme'] ); ?>"<?php echo $dirAttr; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Static dir attribute. ?>>
			<a href="#ag-content" class="ag-skip"><?php esc_html_e( 'Skip to workspace content', 'aegivorn-security' ); ?></a>
			<aside class="ag-sidebar" id="ag-sidebar">
				<a class="ag-brand" href="<?php echo esc_url( self::url() ); ?>" aria-label="<?php echo esc_attr( 'Aegivorn ' . __( 'Security Center', 'aegivorn-security' ) ); ?>">
					<span class="ag-brand-mark"><?php self::icon( 'brand' ); ?></span>
					<span class="ag-brand-text"><strong>Aegivorn</strong> <small><?php esc_html_e( 'Security Center', 'aegivorn-security' ); ?></small></span>
				</a>
				<div class="ag-site-chip"><span class="ag-site-indicator" aria-hidden="true"></span><span><strong><?php echo esc_html( $site ); ?></strong><small><?php echo esc_html( $status ); ?></small></span></div>
				<nav class="ag-nav" aria-label="<?php esc_attr_e( 'Security Center sections', 'aegivorn-security' ); ?>">
					<?php foreach ( self::groups() as $key => $label ) : ?>
						<?php
						$groupPages = array_filter(
							$pages,
							static fn ( array $entry, string $id ): bool => $entry[2] === $key && ( $prefs['ui_mode'] !== 'simple' || in_array( $id, self::SIMPLE_PAGES, true ) ),
							ARRAY_FILTER_USE_BOTH
						);
						if ( ! $groupPages ) {
							continue;
						}
						?>
						<details class="ag-nav-group" open>
							<summary><?php echo esc_html( $label ); ?><?php self::icon( 'chevron' ); ?></summary>
							<?php foreach ( $groupPages as $id => $entry ) : ?>
								<a href="<?php echo esc_url( self::url( $id ) ); ?>" title="<?php echo esc_attr( $entry[0] ); ?>" 
								<?php
								if ( $section === $id ) {
									echo 'aria-current="page"'; }
								?>
								>
									<?php self::icon( $entry[1] ); ?><span><?php echo esc_html( $entry[0] ); ?></span>
								</a>
							<?php endforeach; ?>
						</details>
					<?php endforeach; ?>
				</nav>
				<a class="ag-back" href="<?php echo esc_url( admin_url() ); ?>" title="<?php esc_attr_e( 'WordPress admin', 'aegivorn-security' ); ?>"><?php self::icon( 'core' ); ?><span><?php esc_html_e( 'WordPress admin', 'aegivorn-security' ); ?></span></a>
			</aside>
			<div class="ag-main">
				<header class="ag-toolbar">
					<div class="ag-toolbar-start">
						<button class="ag-icon-button ag-sidebar-toggle" aria-controls="ag-sidebar" aria-expanded="true" aria-label="<?php esc_attr_e( 'Toggle navigation', 'aegivorn-security' ); ?>" type="button" data-ag-sidebar hidden><?php self::icon( 'menu' ); ?></button>
						<nav class="ag-breadcrumb" aria-label="<?php esc_attr_e( 'Breadcrumb', 'aegivorn-security' ); ?>"><a href="<?php echo esc_url( self::url() ); ?>">Aegivorn</a><span aria-hidden="true">/</span><strong><?php echo esc_html( $current[0] ); ?></strong></nav>
					</div>
					<div class="ag-toolbar-actions">
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-flex;gap:6px;align-items:center">
							<input type="hidden" name="action" value="aegivorn_action">
							<input type="hidden" name="operation" value="toggle_ui_mode">
							<input type="hidden" name="section" value="<?php echo esc_attr( $section ); ?>">
							<?php wp_nonce_field( 'aegivorn_action' ); ?>
							<button class="button" type="submit" name="ui_mode" value="<?php echo esc_attr( $prefs['ui_mode'] === 'simple' ? 'advanced' : 'simple' ); ?>">
								<?php echo esc_html( $prefs['ui_mode'] === 'simple' ? __( 'Advanced mode (All tools)', 'aegivorn-security' ) : __( 'Simple mode', 'aegivorn-security' ) ); ?>
							</button>
						</form>
						<button class="ag-search-button" type="button" data-ag-command hidden><?php self::icon( 'search' ); ?><span><?php esc_html_e( 'Search workspace', 'aegivorn-security' ); ?></span><kbd><?php esc_html_e( 'Ctrl K', 'aegivorn-security' ); ?></kbd></button>
						<details class="ag-alerts">
							<summary class="ag-icon-button" aria-label="<?php esc_attr_e( 'Recent alerts', 'aegivorn-security' ); ?>"><?php self::icon( 'bell' ); ?>
							<?php
							if ( $alerts ) {
								echo '<span class="ag-alert-dot" aria-hidden="true"></span>'; }
							?>
							</summary>
							<div class="ag-alert-pop"><h2><?php esc_html_e( 'Recent alerts', 'aegivorn-security' ); ?></h2>
								<?php
								if ( ! $alerts ) :
									?>
									<p><?php esc_html_e( 'No recent high-severity events.', 'aegivorn-security' ); ?></p><?php endif; ?>
								<?php foreach ( $alerts as $alert ) : ?>
									<p><a href="<?php echo esc_url( self::url( 'events', array( 'reason' => $alert['reason'] ) ) ); ?>"><?php echo esc_html( ReasonLabels::describe( $alert['reason'] ) ); ?></a></p>
								<?php endforeach; ?>
								<a href="<?php echo esc_url( self::url( 'events' ) ); ?>"><?php esc_html_e( 'Activity log', 'aegivorn-security' ); ?></a>
							</div>
						</details>
						<a class="ag-account" href="<?php echo esc_url( admin_url( 'profile.php' ) ); ?>" title="<?php echo esc_attr( $user->display_name ); ?>" aria-label="<?php esc_attr_e( 'Your WordPress profile', 'aegivorn-security' ); ?>"><?php self::icon( 'users' ); ?></a>
					</div>
				</header>
				<div class="ag-content" id="ag-content" tabindex="-1">
					<h1><?php echo esc_html( $current[0] ); ?></h1>
					<p class="ag-page-description"><?php echo esc_html( $current[3] ); ?></p>
					<hr class="wp-header-end">
		<?php
	}

	public static function close( array $pages ): void {
		?>
				</div>
			</div>
			<dialog class="ag-command" data-ag-dialog aria-labelledby="ag-command-title">
				<div class="ag-command-heading"><h2 id="ag-command-title"><?php esc_html_e( 'Search workspace', 'aegivorn-security' ); ?></h2><form method="dialog"><button class="ag-icon-button" aria-label="<?php esc_attr_e( 'Close search', 'aegivorn-security' ); ?>">×</button></form></div>
				<label class="screen-reader-text" for="ag-command-search"><?php esc_html_e( 'Filter workspace pages', 'aegivorn-security' ); ?></label>
				<input id="ag-command-search" type="search" data-ag-filter placeholder="<?php esc_attr_e( 'Find a page…', 'aegivorn-security' ); ?>" autocomplete="off">
				<ul>
				<?php
				foreach ( $pages as $id => $entry ) :
					?>
					<li data-ag-option data-ag-text="<?php echo esc_attr( $entry[0] . ' ' . $entry[3] ); ?>"><a href="<?php echo esc_url( self::url( $id ) ); ?>"><?php self::icon( $entry[1] ); ?><span><?php echo esc_html( $entry[0] ); ?></span></a></li><?php endforeach; ?></ul>
				<p data-ag-no-matches hidden><?php esc_html_e( 'No matching workspace pages.', 'aegivorn-security' ); ?></p>
			</dialog>
		</div>
		<?php
	}
}
