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

	public static function render( array $settings ): void {
		$proxy  = self::detectProxyEnvironment();
		$prefs  = Workspace::preferences();
		$isShop = class_exists( 'WooCommerce' );
		?>
		<section class="ag-panel">
			<h2><?php esc_html_e( 'Easy 4-Step Security Setup', 'aegivorn-security' ); ?></h2>
			<p><?php esc_html_e( 'Configure Aegivorn Security in under two minutes using a safe preset tailored to your site. You can switch to Advanced Mode at any time to adjust every setting individually.', 'aegivorn-security' ); ?></p>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="aegivorn_action">
				<input type="hidden" name="operation" value="wizard_apply">
				<input type="hidden" name="section" value="overview">
				<?php wp_nonce_field( 'aegivorn_action' ); ?>

				<div class="ag-panel ag-section-gap">
					<h3><?php esc_html_e( 'Step 1: Site Type & Panel Language', 'aegivorn-security' ); ?></h3>
					<p>
						<label for="ag-wiz-site"><strong><?php esc_html_e( 'What kind of site is this?', 'aegivorn-security' ); ?></strong></label><br>
						<select id="ag-wiz-site" name="site_type">
							<option value="blog" <?php selected( ! $isShop ); ?>><?php esc_html_e( 'Blog, portfolio, or business site', 'aegivorn-security' ); ?></option>
							<option value="commerce" <?php selected( $isShop ); ?>><?php esc_html_e( 'WooCommerce online store', 'aegivorn-security' ); ?></option>
							<option value="cdn" <?php selected( $proxy['detected'] ); ?>><?php esc_html_e( 'Site behind Cloudflare / Reverse Proxy / CDN', 'aegivorn-security' ); ?></option>
						</select>
					</p>
					<p>
						<label for="ag-wiz-lang"><strong><?php esc_html_e( 'Preferred Security Center language', 'aegivorn-security' ); ?></strong></label><br>
						<select id="ag-wiz-lang" name="panel_locale">
							<?php foreach ( Workspace::LOCALES as $code => $label ) : ?>
								<option value="<?php echo esc_attr( $code ); ?>" <?php selected( $prefs['locale'], $code ); ?>><?php echo esc_html( $label ); ?></option>
							<?php endforeach; ?>
						</select>
					</p>
				</div>

				<div class="ag-panel ag-section-gap">
					<h3><?php esc_html_e( 'Step 2: Choose Your Protection Level', 'aegivorn-security' ); ?></h3>
					<p>
						<label>
							<input type="radio" name="preset" value="safe" <?php checked( $settings['mode'], 'monitor' ); ?>>
							<strong><?php esc_html_e( 'Safe Start (Recommended)', 'aegivorn-security' ); ?></strong> —
							<?php esc_html_e( 'Firewall monitors without blocking, while login rate limits and upload protection stay active. Zero lockout risk.', 'aegivorn-security' ); ?>
						</label>
					</p>
					<p>
						<label>
							<input type="radio" name="preset" value="balanced" <?php checked( $settings['mode'], 'balanced' ); ?>>
							<strong><?php esc_html_e( 'Balanced Protection', 'aegivorn-security' ); ?></strong> —
							<?php esc_html_e( 'Blocks high-confidence attacks, enables ALTCHA registration challenge, 2FA Trusted Devices, and WooCommerce checkout/download limits.', 'aegivorn-security' ); ?>
						</label>
					</p>
					<p>
						<label>
							<input type="radio" name="preset" value="strict" <?php checked( $settings['mode'], 'strict' ); ?>>
							<strong><?php esc_html_e( 'Maximum Security', 'aegivorn-security' ); ?></strong> —
							<?php esc_html_e( 'Enables strict WAF blocking, bounded POST body inspection, and 404 monitoring. Test login and checkout after enabling.', 'aegivorn-security' ); ?>
						</label>
					</p>
				</div>

				<div class="ag-panel ag-section-gap">
					<h3><?php esc_html_e( 'Step 3: Network, Environment & Emergency Recovery', 'aegivorn-security' ); ?></h3>
					<p>
						<?php
						if ( $proxy['detected'] ) {
							echo esc_html( sprintf( /* translators: %s: detected HTTP header name. */ __( 'Reverse proxy / CDN header detected (%s). Make sure your proxy CIDR is listed in Trusted Proxies so real visitor IPs are used.', 'aegivorn-security' ), $proxy['header'] ) );
						} else {
							esc_html_e( 'Direct server connection detected (no proxy headers present).', 'aegivorn-security' );
						}
						?>
					</p>
					<p>
						<strong><?php esc_html_e( 'Environment check:', 'aegivorn-security' ); ?></strong>
						<?php echo esc_html( ( extension_loaded( 'sodium' ) ? __( 'Sodium: OK', 'aegivorn-security' ) : __( 'Sodium: Missing (TOTP/Quarantine limited)', 'aegivorn-security' ) ) . ' · ' . ( is_ssl() ? __( 'HTTPS: Active', 'aegivorn-security' ) : __( 'HTTPS: Inactive (Passkeys require HTTPS)', 'aegivorn-security' ) ) ); ?>
					</p>
					<p>
						<strong><?php esc_html_e( 'Emergency recovery:', 'aegivorn-security' ); ?></strong>
						<?php esc_html_e( 'If you ever get locked out, add define( \'AEGIVORN_SAFE_MODE\', true ); to wp-config.php.', 'aegivorn-security' ); ?>
					</p>
				</div>

				<div class="ag-panel ag-section-gap">
					<h3><?php esc_html_e( 'Step 4: Initial Scan & Finish', 'aegivorn-security' ); ?></h3>
					<p>
						<label>
							<input type="checkbox" name="queue_baseline" value="1" checked>
							<?php esc_html_e( 'Queue an initial file integrity baseline scan after saving', 'aegivorn-security' ); ?>
						</label>
					</p>
					<p>
						<label>
							<input type="checkbox" name="ui_mode_simple" value="1" <?php checked( $prefs['ui_mode'], 'simple' ); ?>>
							<?php esc_html_e( 'Start in Simple Mode (recommended for non-technical users)', 'aegivorn-security' ); ?>
						</label>
					</p>
					<p>
						<button class="button button-primary button-hero"><?php esc_html_e( 'Apply Setup & Open Dashboard', 'aegivorn-security' ); ?></button>
						<a class="button" href="<?php echo esc_url( Workspace::url( 'overview' ) ); ?>"><?php esc_html_e( 'Skip for now', 'aegivorn-security' ); ?></a>
					</p>
				</div>
			</form>
		</section>
		<?php
	}
}
