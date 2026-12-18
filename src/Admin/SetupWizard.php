<?php

namespace Aegivorn\Security\Admin;

use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Http\Request;

final class SetupWizard {
	public const PRESETS    = array( 'safe', 'balanced', 'strict' );
	public const SITE_TYPES = array( 'blog', 'commerce', 'cdn' );

	public static function presetSettings( string $preset, string $siteType, array $base = array() ): array {
		$current = Settings::normalize( $base === array() ? Settings::get() : $base );
		$isShop  = $siteType === 'commerce' || class_exists( 'WooCommerce' );

		$overrides = match ( $preset ) {
			'strict' => array(
				'mode'                  => 'strict',
				'firewall'              => true,
				'firewall_inspect_body' => true,
				'authentication'        => true,
				'trusted_devices'       => true,
				'registration'          => true,
				'registration_proof'    => true,
				'uploads'               => true,
				'download_guard'        => $isShop,
				'antispam'              => true,
				'commerce'              => $isShop,
				'checkout_guard'        => $isShop,
				'outbound'              => true,
				'monitor_404'           => true,
				'hardening'             => true,
			),
			'balanced' => array(
				'mode'                  => 'balanced',
				'firewall'              => true,
				'firewall_inspect_body' => false,
				'authentication'        => true,
				'trusted_devices'       => true,
				'registration'          => true,
				'registration_proof'    => true,
				'uploads'               => true,
				'download_guard'        => $isShop,
				'antispam'              => true,
				'commerce'              => $isShop,
				'checkout_guard'        => $isShop,
				'outbound'              => true,
				'monitor_404'           => false,
				'hardening'             => true,
			),
			default => array(
				'mode'                  => 'monitor',
				'firewall'              => true,
				'firewall_inspect_body' => false,
				'authentication'        => true,
				'trusted_devices'       => false,
				'registration'          => true,
				'registration_proof'    => false,
				'uploads'               => true,
				'download_guard'        => false,
				'antispam'              => true,
				'commerce'              => $isShop,
				'checkout_guard'        => false,
				'outbound'              => true,
				'monitor_404'           => false,
				'hardening'             => false,
			),
		};

		return Settings::normalize( array_replace( $current, $overrides ) );
	}

	public static function detectProxyEnvironment(): array {
		$cf   = Request::input( $_SERVER, 'HTTP_CF_CONNECTING_IP', 45 );
		$xff  = Request::input( $_SERVER, 'HTTP_X_FORWARDED_FOR', 256 );
		$real = Request::input( $_SERVER, 'HTTP_X_REAL_IP', 45 );
		$peer = Request::input( $_SERVER, 'REMOTE_ADDR', 45 );
		$hdr  = '';
		if ( $cf !== '' ) {
			$hdr = 'CF-Connecting-IP';
		} elseif ( $xff !== '' ) {
			$hdr = 'X-Forwarded-For';
		} elseif ( $real !== '' ) {
			$hdr = 'X-Real-IP';
		}
		return array(
			'detected'    => $hdr !== '',
			'header'      => $hdr !== '' ? $hdr : 'X-Forwarded-For',
			'remote_addr' => $peer,
		);
	}

	public static function render( array $settings, ?array $activeJob = null ): void {
		$proxy  = self::detectProxyEnvironment();
		$prefs  = Workspace::preferences();
		$isShop = class_exists( 'WooCommerce' );
		$step   = max( 1, min( 4, absint( Request::input( $_GET, 'step', 1 ) ?: 1 ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only wizard step navigation.
		$site   = Request::input( $_GET, 'site_type', 16 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only wizard state.
		$site   = in_array( $site, array( 'blog', 'commerce' ), true ) ? $site : ( $isShop ? 'commerce' : 'blog' );
		$lang   = Request::input( $_GET, 'panel_locale', 16 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only wizard state.
		$lang   = array_key_exists( $lang, Workspace::LOCALES ) ? $lang : $prefs['locale'];
		$useCdn = Request::input( $_GET, 'use_cdn', 1 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only wizard state.
		$useCdn = $useCdn !== '' ? $useCdn === '1' : $proxy['detected'];
		$preset = Request::input( $_GET, 'preset', 16 ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only wizard state.
		$preset = in_array( $preset, self::PRESETS, true ) ? $preset : 'safe';
		?>
		<section class="ag-panel">
			<h2><?php esc_html_e( 'Easy 4-Step Security Setup', 'aegivorn-security' ); ?></h2>
			<p><?php echo esc_html( sprintf( /* translators: %d: current step 1-4. */ __( 'Step %d of 4 — Configure Aegivorn Security with clear previews before applying.', 'aegivorn-security' ), $step ) ); ?></p>
			<div class="ag-tabs" role="navigation" aria-label="<?php esc_attr_e( 'Setup steps', 'aegivorn-security' ); ?>">
				<?php
				$stepNames = array(
					1 => __( '1. Site & Language', 'aegivorn-security' ),
					2 => __( '2. Connection', 'aegivorn-security' ),
					3 => __( '3. Protection & Review', 'aegivorn-security' ),
					4 => __( '4. Apply & Scan', 'aegivorn-security' ),
				);
				foreach ( $stepNames as $num => $lbl ) :
					?>
					<span class="ag-tab" aria-current="<?php echo $step === $num ? 'step' : 'false'; ?>" style="<?php echo $step === $num ? 'font-weight:700;border-bottom:2px solid var(--ag-accent,#7c3aed)' : 'opacity:.7'; ?>"><?php echo esc_html( $lbl ); ?></span>
				<?php endforeach; ?>
			</div>

			<?php if ( $step < 4 ) : ?>
			<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>">
				<input type="hidden" name="page" value="aegivorn-security">
				<input type="hidden" name="section" value="setup">
				<input type="hidden" name="step" value="<?php echo esc_attr( (string) ( $step + 1 ) ); ?>">
				<?php if ( $step !== 1 ) : ?>
					<input type="hidden" name="site_type" value="<?php echo esc_attr( $site ); ?>">
					<input type="hidden" name="panel_locale" value="<?php echo esc_attr( $lang ); ?>">
				<?php endif; ?>
				<?php if ( $step !== 2 ) : ?>
					<input type="hidden" name="use_cdn" value="<?php echo esc_attr( $useCdn ? '1' : '0' ); ?>">
				<?php endif; ?>
				<?php if ( $step !== 3 ) : ?>
					<input type="hidden" name="preset" value="<?php echo esc_attr( $preset ); ?>">
				<?php endif; ?>

				<?php if ( $step === 1 ) : ?>
				<div class="ag-panel ag-section-gap">
					<h3><?php esc_html_e( 'Step 1: Site Type & Panel Language', 'aegivorn-security' ); ?></h3>
					<p>
						<label for="ag-wiz-site"><strong><?php esc_html_e( 'What kind of site is this?', 'aegivorn-security' ); ?></strong></label><br>
						<select id="ag-wiz-site" name="site_type">
							<option value="blog" <?php selected( $site, 'blog' ); ?>><?php esc_html_e( 'Blog, portfolio, or business site', 'aegivorn-security' ); ?></option>
							<option value="commerce" <?php selected( $site, 'commerce' ); ?>><?php esc_html_e( 'WooCommerce online store', 'aegivorn-security' ); ?></option>
						</select>
					</p>
					<p>
						<label for="ag-wiz-lang"><strong><?php esc_html_e( 'Preferred Security Center language', 'aegivorn-security' ); ?></strong></label><br>
						<select id="ag-wiz-lang" name="panel_locale">
							<?php foreach ( Workspace::LOCALES as $code => $label ) : ?>
								<option value="<?php echo esc_attr( $code ); ?>" <?php selected( $lang, $code ); ?>><?php echo esc_html( $label ); ?></option>
							<?php endforeach; ?>
						</select>
					</p>
				</div>
				<?php elseif ( $step === 2 ) : ?>
				<div class="ag-panel ag-section-gap">
					<h3><?php esc_html_e( 'Step 2: Connection & Proxy Environment', 'aegivorn-security' ); ?></h3>
					<p>
						<label><input type="radio" name="use_cdn" value="0" <?php checked( ! $useCdn ); ?>> <strong><?php esc_html_e( 'Direct connection (no CDN / reverse proxy)', 'aegivorn-security' ); ?></strong></label><br>
						<label><input type="radio" name="use_cdn" value="1" <?php checked( $useCdn ); ?>> <strong><?php esc_html_e( 'Behind Cloudflare / Reverse Proxy / CDN', 'aegivorn-security' ); ?></strong></label>
					</p>
					<p>
						<?php
						if ( $proxy['detected'] ) {
							echo esc_html( sprintf( /* translators: %s: detected HTTP header name. */ __( 'Reverse proxy / CDN header detected (%s). Make sure your proxy CIDR is listed in Trusted Proxies so real visitor IPs are used.', 'aegivorn-security' ), $proxy['header'] ) );
						} else {
							esc_html_e( 'Direct server connection detected (no proxy headers present).', 'aegivorn-security' );
						}
						?>
					</p>
					<p><strong><?php esc_html_e( 'Environment check:', 'aegivorn-security' ); ?></strong> <?php echo esc_html( ( extension_loaded( 'sodium' ) ? __( 'Sodium: OK', 'aegivorn-security' ) : __( 'Sodium: Missing (TOTP/Quarantine limited)', 'aegivorn-security' ) ) . ' · ' . ( is_ssl() ? __( 'HTTPS: Active', 'aegivorn-security' ) : __( 'HTTPS: Inactive (Passkeys require HTTPS)', 'aegivorn-security' ) ) ); ?></p>
				</div>
				<?php else : ?>
				<div class="ag-panel ag-section-gap">
					<h3><?php esc_html_e( 'Step 3: Protection Level & Review Changes', 'aegivorn-security' ); ?></h3>
					<p><label><input type="radio" name="preset" value="safe" <?php checked( $preset, 'safe' ); ?>> <strong><?php esc_html_e( 'Safe Start (Recommended)', 'aegivorn-security' ); ?></strong> — <?php esc_html_e( 'Firewall monitors without blocking, while login rate limits and upload protection stay active. Zero lockout risk.', 'aegivorn-security' ); ?></label></p>
					<p><label><input type="radio" name="preset" value="balanced" <?php checked( $preset, 'balanced' ); ?>> <strong><?php esc_html_e( 'Balanced Protection', 'aegivorn-security' ); ?></strong> — <?php esc_html_e( 'Blocks high-confidence attacks, enables ALTCHA registration challenge, 2FA Trusted Devices, and WooCommerce checkout/download limits.', 'aegivorn-security' ); ?></label></p>
					<p><label><input type="radio" name="preset" value="strict" <?php checked( $preset, 'strict' ); ?>> <strong><?php esc_html_e( 'Maximum Security', 'aegivorn-security' ); ?></strong> — <?php esc_html_e( 'Enables strict WAF blocking, bounded POST body inspection, and 404 monitoring. Test login and checkout after enabling.', 'aegivorn-security' ); ?></label></p>
					<p><small><?php esc_html_e( 'Emergency recovery:', 'aegivorn-security' ); ?> <?php esc_html_e( 'If you ever get locked out, add define( \'AEGIVORN_SAFE_MODE\', true ); to wp-config.php.', 'aegivorn-security' ); ?></small></p>
				</div>
				<?php endif; ?>

				<p>
					<?php if ( $step > 1 ) : ?>
						<a class="button" href="
						<?php
						echo esc_url(
							Workspace::url(
								'setup',
								array(
									'step'         => $step - 1,
									'site_type'    => $site,
									'panel_locale' => $lang,
									'use_cdn'      => $useCdn ? '1' : '0',
									'preset'       => $preset,
								)
							)
						);
						?>
												"><?php esc_html_e( 'Previous', 'aegivorn-security' ); ?></a>
					<?php endif; ?>
					<button class="button button-primary"><?php esc_html_e( 'Next', 'aegivorn-security' ); ?></button>
					<a class="button" href="<?php echo esc_url( Workspace::url( 'overview' ) ); ?>"><?php esc_html_e( 'Skip for now', 'aegivorn-security' ); ?></a>
				</p>
			</form>
			<?php else : ?>
				<?php $preview = self::presetSettings( $preset, $site, $settings ); ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="aegivorn_action">
				<input type="hidden" name="operation" value="wizard_apply">
				<input type="hidden" name="section" value="overview">
				<input type="hidden" name="site_type" value="<?php echo esc_attr( $site ); ?>">
				<input type="hidden" name="panel_locale" value="<?php echo esc_attr( $lang ); ?>">
				<input type="hidden" name="use_cdn" value="<?php echo esc_attr( $useCdn ? '1' : '0' ); ?>">
				<input type="hidden" name="preset" value="<?php echo esc_attr( $preset ); ?>">
				<?php wp_nonce_field( 'aegivorn_action' ); ?>
				<div class="ag-panel ag-section-gap">
					<h3><?php esc_html_e( 'Step 4: Review & Apply Setup', 'aegivorn-security' ); ?></h3>
					<p><?php echo esc_html( sprintf( /* translators: 1: site type, 2: preset, 3: mode. */ __( 'Site: %1$s · Preset: %2$s · Resulting Firewall Mode: %3$s', 'aegivorn-security' ), $site, $preset, $preview['mode'] ) ); ?></p>
					<?php if ( $activeJob !== null ) : ?>
						<p class="notice notice-info"><?php esc_html_e( 'An initial or active scan is already running/queued.', 'aegivorn-security' ); ?> <a href="<?php echo esc_url( Workspace::url( 'scans' ) ); ?>"><?php esc_html_e( 'View active scan', 'aegivorn-security' ); ?></a></p>
					<?php else : ?>
						<p><label><input type="checkbox" name="queue_baseline" value="1" checked> <?php esc_html_e( 'Queue an initial file integrity baseline scan after saving', 'aegivorn-security' ); ?></label></p>
					<?php endif; ?>
					<p><label><input type="checkbox" name="ui_mode_simple" value="1" <?php checked( $prefs['ui_mode'], 'simple' ); ?>> <?php esc_html_e( 'Start in Simple Mode (recommended for non-technical users)', 'aegivorn-security' ); ?></label></p>
					<p>
						<a class="button" href="
						<?php
						echo esc_url(
							Workspace::url(
								'setup',
								array(
									'step'         => 3,
									'site_type'    => $site,
									'panel_locale' => $lang,
									'use_cdn'      => $useCdn ? '1' : '0',
									'preset'       => $preset,
								)
							)
						);
						?>
												"><?php esc_html_e( 'Previous', 'aegivorn-security' ); ?></a>
						<button class="button button-primary button-hero"><?php esc_html_e( 'Apply Setup & Open Dashboard', 'aegivorn-security' ); ?></button>
					</p>
				</div>
			</form>
			<?php endif; ?>
		</section>
		<?php
	}
}
