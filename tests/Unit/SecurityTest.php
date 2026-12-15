<?php

use Aegivorn\Security\Admin\ReasonLabels;
use Aegivorn\Security\Admin\SetupWizard;
use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Crypto\Totp;
use Aegivorn\Security\Firewall\CountryPolicy;
use Aegivorn\Security\Firewall\CrawlerVerifier;
use Aegivorn\Security\Firewall\EarlyBootstrap;
use Aegivorn\Security\Http\Request;
use Aegivorn\Security\Modules\Dataset;
use Aegivorn\Security\Modules\Firewall;
use Aegivorn\Security\Modules\IdentityRisk;
use Aegivorn\Security\Scan\CoreRepair;
use Aegivorn\Security\Scan\PluginChecksums;
use Aegivorn\Security\Scan\PluginHealth;
use Aegivorn\Security\Scan\PluginRepair;
use Aegivorn\Security\Scan\FileInspector;
use Aegivorn\Security\Scan\EncodedContent;
use Aegivorn\Security\Scan\MediaInspector;
use Aegivorn\Security\Scan\ResourceBudget;
use PHPUnit\Framework\TestCase;

final class SecurityTest extends TestCase {
	public function testTotpMatchesRfc6238TestVectors(): void {
		$secret = '12345678901234567890';
		foreach ( array( 59 => '94287082', 1111111109 => '07081804', 1111111111 => '14050471', 1234567890 => '89005924', 2000000000 => '69279037', 20000000000 => '65353130' ) as $time => $expected ) {
			self::assertSame( $expected, Totp::code( $secret, intdiv( $time, 30 ), 8 ) );
		}
		self::assertSame( 'MZXW6YTBOI', Totp::base32( 'foobar' ) );
	}

	public function testTotpRejectsReplaysAndOutOfWindowCodes(): void {
		$key = str_repeat( 'q', 20 );
		$code = Totp::code( $key, 1000 );
		self::assertSame( 1000, Totp::match( $key, $code, 30025, 999 ) );
		self::assertNull( Totp::match( $key, $code, 30025, 1000 ) );
		self::assertNull( Totp::match( $key, $code, 30100, 0 ) );
	}

	public function testRiskKeepsPersianAndPublicEmailSeparateFromSignals(): void {
		self::assertSame( 0, IdentityRisk::evaluate( 'کاربر', 'qa@hotmail.com' )['score'] );
		self::assertSame( 65, IdentityRisk::evaluate( 'vsevbzs.blogspot.ca', 'qa@example.test' )['score'] );
		self::assertSame( 100, IdentityRisk::evaluate( 'vsevbzs.blogspot.ca', 'qa@discard.example', array( 'discard.example' ) )['score'] );
	}

	public function testFirewallUsesBoundedPathAndSelectedParameters(): void {
		self::assertSame( array(), Firewall::signals( '/wp-json/wp/v2/posts', array( 'content' => '<article>Example</article>' ) ) );
		self::assertSame( array(), Firewall::signals( '/shop/', array( 'redirect_to' => '/account/' ) ) );
		self::assertArrayHasKey( 'waf_path_traversal', Firewall::signals( '/folder/../example.txt', array() ) );
		self::assertArrayHasKey( 'waf_sensitive_path', Firewall::signals( '/wp-config.php.bak', array() ) );
		self::assertSame( array( 'waf_path_budget' => 80 ), Firewall::signals( str_repeat( 'x', 4097 ), array() ) );
	}

	public function testFirewallFlagsGrammarOnlyInSelectedStructuredFields(): void {
		self::assertArrayHasKey( 'waf_database_grammar_in_id', Firewall::signals( '/catalog/', array( 'product_id' => 'UNION SELECT' ) ) );
		self::assertSame( array(), Firewall::signals( '/search/', array( 'q' => 'UNION SELECT' ) ) );
		self::assertArrayHasKey( 'waf_active_url_parameter', Firewall::signals( '/account/', array( 'return_url' => '<svg>' ) ) );
		self::assertArrayHasKey( 'waf_repeated_parameter', Firewall::signals( '/catalog/', array(), 'product_id=12&product_id=34' ) );
		self::assertSame( array(), Firewall::signals( '/catalog/', array(), 'choice=red&choice=blue' ) );
	}

	public function testPolicyRequiresExplicitEnforcementAndHighConfidence(): void {
		$default = new Policy( Settings::DEFAULTS );
		self::assertSame( 'log', $default->firewallDecision( 100 ) );
		$balanced = new Policy( array( 'mode' => 'balanced' ) + Settings::DEFAULTS );
		self::assertSame( 'log', $balanced->firewallDecision( 80 ) );
		self::assertSame( 'reject', $balanced->firewallDecision( 95 ) );
		$strict = new Policy( array( 'mode' => 'strict' ) + Settings::DEFAULTS );
		self::assertSame( 'reject', $strict->firewallDecision( 80 ) );
	}

	public function testShadowModeAffectsOnlyTheSelectedFirewallRule(): void {
		$settings = Settings::normalize( array( 'mode' => 'strict', 'firewall_shadow' => array( 'waf_path_traversal', 'unknown' ) ) );
		self::assertSame( array( 'waf_path_traversal' ), $settings['firewall_shadow'] );
		$policy = new Policy( $settings );
		self::assertSame( 'log', $policy->firewallDecision( 95, 'waf_path_traversal' ) );
		self::assertSame( 'reject', $policy->firewallDecision( 95, 'waf_sensitive_path' ) );
	}

	public function testAdminPolicyRejectsMalformedAndOversizedInput(): void {
		self::assertNull( Settings::parseAdminNetworks( "203.0.113.8\ninvalid" ) );
		self::assertNull( Settings::parseAdminNetworks( str_repeat( ' ', 2049 ) ) );
		self::assertSame( '2001:db8::4/128', Settings::parseAdminNetworks( '2001:db8::4' ) );
	}

	public function testAdaptiveScanBudgetVariesWithHeadroomAndPreviousWork(): void {
		$limit = new ResourceBudget( 'adaptive', 20 * 1024 * 1024 );
		$slow = new ResourceBudget( 'adaptive', 100 * 1024 * 1024, 1400 );
		$normal = new ResourceBudget( 'adaptive', 100 * 1024 * 1024, 300 );
		self::assertFalse( $limit->hasMemory() );
		self::assertSame( 18, $slow->size( 36 ) );
		self::assertSame( 15, $slow->delay() );
		self::assertSame( 36, $normal->size( 36 ) );
		self::assertSame( 5, $normal->delay() );
	}

	public function testAdminIpNetworksNormalizeAndMatchIpv4AndIpv6Cidrs(): void {
		$settings = Settings::normalize( array( 'admin_ip_allowlist' => "203.0.113.19\n198.51.100.0/24\n2001:db8:1234::/48\ninvalid" ) );
		self::assertSame( "203.0.113.19/32\n198.51.100.0/24\n2001:db8:1234::/48", $settings['admin_ip_allowlist'] );
		self::assertTrue( Settings::adminIpAllowed( '198.51.100.42', $settings['admin_ip_allowlist'] ) );
		self::assertFalse( Settings::adminIpAllowed( '198.51.101.42', $settings['admin_ip_allowlist'] ) );
		self::assertTrue( Settings::adminIpAllowed( '2001:db8:1234::beef', $settings['admin_ip_allowlist'] ) );
		self::assertFalse( Settings::adminIpAllowed( '2001:db8:5678::1', $settings['admin_ip_allowlist'] ) );
		self::assertTrue( Settings::adminIpAllowed( '192.0.2.1', '' ) );
	}

	public function testFilesystemRejectsTraversalAndSymlinks(): void {
		$dir = sys_get_temp_dir() . '/aegivorn-unit-' . bin2hex( random_bytes( 8 ) );
		mkdir( $dir, 0700 );
		try {
			file_put_contents( $dir . '/data.txt', 'harmless test data' );
			symlink( $dir . '/data.txt', $dir . '/link.txt' );
			self::assertNull( FileInspector::path( $dir, '../example.txt' ) );
			self::assertNull( FileInspector::path( $dir, 'link.txt' ) );
			self::assertSame( $dir . '/data.txt', FileInspector::path( $dir, 'data.txt' ) );
			$review = new FileInspector();
			$digest = hash( 'sha256', 'harmless test data' );
			self::assertSame( 'Matched Hash', $review->review( $dir, 'data.txt', array( $digest => 'unit-test' ) )[0] );
			self::assertSame( 'Unreadable', $review->review( $dir, 'link.txt', array() )[0] );
			$handle = fopen( $dir . '/large.bin', 'wb' );
			ftruncate( $handle, FileInspector::MAX_FILE + 1 );
			fclose( $handle );
			self::assertSame( 'Not Scanned', $review->review( $dir, 'large.bin', array() )[0] );
		} finally {
			foreach ( glob( $dir . '/*' ) as $file ) {
				unlink( $file );
			}
			rmdir( $dir );
		}
	}

	public function testHarmlessIndexRequiresAnExactPattern(): void {
		self::assertTrue( FileInspector::inertIndex( "<?php\n// Silence is golden.\n" ) );
		self::assertFalse( FileInspector::inertIndex( "<?php\n// Silence is golden.\nreturn 1;" ) );
		self::assertFalse( FileInspector::phpIndicators( '<?php base64_decode("b2s=");' ) );
	}

	public function testEncodedContentStopsAtTheLayerLimit(): void {
		$source = '<?php /* inert marker */';
		$sample = static fn ( string $bytes ): string => "<?php base64_decode('" . $bytes . "');";
		$encoded = base64_encode( base64_encode( $source ) );
		$evidence = EncodedContent::inspect( $sample( $encoded ) );
		self::assertSame( 2, $evidence['layers'] );
		self::assertStringNotContainsString( $source, json_encode( $evidence, JSON_THROW_ON_ERROR ) );
		self::assertNull( EncodedContent::inspect( $sample( base64_encode( base64_encode( $encoded ) ) ) ) );
		self::assertNull( EncodedContent::inspect( $sample( base64_encode( 'a harmless encoded asset' ) ) ) );
	}

	public function testMediaHeaderMismatchIsOnlyAReviewSignal(): void {
		$png = "\x89PNG\r\n\x1a\n";
		self::assertNull( MediaInspector::inspect( 'png', $png ) );
		self::assertSame( 'media_header_mismatch', MediaInspector::inspect( 'jpeg', $png )['reason'] );
		self::assertSame( 'active_svg_markup', MediaInspector::inspect( 'svg', '<svg><foreignObject/></svg>' )['reason'] );
		self::assertNull( MediaInspector::inspect( 'xml', '<document/>' ) );
	}

	public function testBundledDataUsesExactProductAndAffectedBranch(): void {
		$data = json_decode( file_get_contents( dirname( __DIR__, 2 ) . '/resources/advisories.json' ), true, 12, JSON_THROW_ON_ERROR );
		self::assertTrue( Dataset::valid( $data ) );
		$record = $data['advisories'][0];
		self::assertTrue( Dataset::applies( $record, 'core:wordpress', '6.9.9' ) );
		self::assertTrue( Dataset::applies( $record, 'core:wordpress', '6.9' ) );
		self::assertFalse( Dataset::applies( $record, 'core:wordpress', '6.9.11' ) );
		self::assertFalse( Dataset::applies( $record, 'plugin:wordpress/example.php', '6.9.9' ) );
	}

	public function testTrustedProxyResolvesClientIpOnlyFromConfiguredProxy(): void {
		$backup = $_SERVER;
		try {
			$_SERVER['REMOTE_ADDR']          = '198.51.100.5';
			$_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.9, 10.0.0.2';
			// Untrusted REMOTE_ADDR must ignore X-Forwarded-For.
			self::assertSame( '198.51.100.5', Request::clientIp( '10.0.0.0/8', 'X-Forwarded-For' ) );

			$_SERVER['REMOTE_ADDR'] = '10.0.0.2';
			self::assertSame( '203.0.113.9', Request::clientIp( '10.0.0.0/8', 'X-Forwarded-For' ) );
		} finally {
			$_SERVER = $backup;
		}
	}

	public function testFirewallBodySignalsAndExceptionsWorkAsConfigured(): void {
		$signals = Firewall::bodySignals(
			array(
				'payload' => '1 UNION ALL SELECT password FROM wp_users',
				'bio'     => 'Hello <script>alert(1)</script>',
			)
		);
		self::assertArrayHasKey( 'waf_body_sqli', $signals );
		self::assertArrayHasKey( 'waf_body_xss', $signals );
		self::assertSame( array(), Firewall::bodySignals( array( 'comment' => 'Normal Persian text سلام' ) ) );

		$policy = new Policy(
			Settings::normalize(
				array(
					'mode'                => 'strict',
					'firewall_exceptions' => "/wp-admin/post.php|waf_body_xss\n/webhook/stripe",
				)
			)
		);
		self::assertTrue( $policy->isFirewallException( '/wp-admin/post.php', 'waf_body_xss' ) );
		self::assertFalse( $policy->isFirewallException( '/wp-admin/post.php', 'waf_body_sqli' ) );
		self::assertTrue( $policy->isFirewallException( '/webhook/stripe', 'waf_body_sqli' ) );
	}

	public function testEarlyBootstrapBlocksHighConfidenceAndRespectsExceptions(): void {
		$strict = array( 'mode' => 'strict', 'firewall' => true, 'firewall_inspect_body' => true );
		$block  = EarlyBootstrap::evaluate( $strict, '/wp-content/uploads/../wp-config.php' );
		self::assertNotNull( $block );
		self::assertSame( 403, $block['status'] );

		$exempt = $strict + array( 'firewall_exceptions' => '/wp-content/uploads/../wp-config.php' );
		self::assertNull( EarlyBootstrap::evaluate( $exempt, '/wp-content/uploads/../wp-config.php' ) );
		self::assertNull( EarlyBootstrap::evaluate( array( 'mode' => 'monitor' ), '/wp-content/uploads/../wp-config.php' ) );
	}

	public function testCrawlerVerifierUsesForwardConfirmedReverseDns(): void {
		$ok = CrawlerVerifier::verify(
			'66.249.66.1',
			'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
			static fn ( string $ip ): string => 'crawl-66-249-66-1.googlebot.com',
			static fn ( string $host ): array => array( '66.249.66.1' )
		);
		self::assertTrue( $ok['verified'] );
		self::assertSame( 'googlebot', $ok['crawler'] );

		$spoofed = CrawlerVerifier::verify(
			'203.0.113.55',
			'Googlebot/2.1',
			static fn ( string $ip ): string => 'evil.example.com',
			static fn ( string $host ): array => array( '203.0.113.55' )
		);
		self::assertFalse( $spoofed['verified'] );
	}

	public function testCoreRepairValidatesPathsAndVerifiesDigests(): void {
		self::assertSame( 'wp-includes/version.php', CoreRepair::validateRelativePath( '/wp-includes/version.php' ) );
		self::assertSame( '', CoreRepair::validateRelativePath( '../wp-config.php' ) );
		self::assertSame( '', CoreRepair::validateRelativePath( 'wp-config.php' ) );
		self::assertSame( '', CoreRepair::validateRelativePath( 'wp-content/plugins/foo.php' ) );
		self::assertTrue( CoreRepair::verifyBytes( 'hello', md5( 'hello' ) ) );
		self::assertTrue( CoreRepair::verifyBytes( 'hello', hash( 'sha256', 'hello' ) ) );
		self::assertFalse( CoreRepair::verifyBytes( 'hello', str_repeat( '0', 32 ) ) );
	}

	public function testCountryPolicyRespectsTrustedProxyAndNormalizesSettings(): void {
		$settings = Settings::normalize(
			array(
				'trusted_devices'   => true,
				'blocked_countries' => 'ir, kp, invalid, KP',
				'country_header'    => 'CF-IPCountry',
				'traffic_mode'      => 'full',
			)
		);
		self::assertTrue( $settings['trusted_devices'] );
		self::assertSame( 'IR,KP', $settings['blocked_countries'] );
		self::assertSame( 'full', $settings['traffic_mode'] );

		$backup = $_SERVER;
		try {
			$_SERVER['REMOTE_ADDR']        = '198.51.100.5';
			$_SERVER['HTTP_CF_IPCOUNTRY']  = 'KP';
			self::assertSame( '', CountryPolicy::resolveCountry( '198.51.100.5', '10.0.0.0/8', 'CF-IPCountry' ) );

			$_SERVER['REMOTE_ADDR'] = '10.0.0.2';
			$resolved               = CountryPolicy::resolveCountry( '203.0.113.9', '10.0.0.0/8', 'CF-IPCountry' );
			self::assertSame( 'KP', $resolved );
			self::assertTrue( CountryPolicy::isBlocked( $resolved, $settings['blocked_countries'] ) );
			self::assertFalse( CountryPolicy::isBlocked( 'DE', $settings['blocked_countries'] ) );
		} finally {
			$_SERVER = $backup;
		}
	}

	public function testPluginChecksumsVerifiesModifiedMissingAndExtraFiles(): void {
		$root = sys_get_temp_dir() . '/aegivorn-plugin-' . bin2hex( random_bytes( 6 ) );
		$dir  = $root . '/sample-plugin';
		mkdir( $dir, 0755, true );
		file_put_contents( $dir . '/readme.txt', 'hello' );
		file_put_contents( $dir . '/plugin.php', 'tampered' );
		file_put_contents( $dir . '/extra.php', 'extra' );
		try {
			$manifest = array(
				'files' => array(
					'readme.txt'  => array( 'sha256' => hash( 'sha256', 'hello' ) ),
					'plugin.php'  => array( 'md5' => md5( 'original' ) ),
					'missing.php' => array( 'md5' => md5( 'missing' ) ),
				),
			);
			$result   = PluginChecksums::verify( 'sample-plugin', '1.2.3', $root, $manifest );
			self::assertFalse( $result['ok'] );
			self::assertSame( 'mismatch', $result['status'] );
			self::assertSame( 1, $result['verified'] );
			self::assertSame( array( 'plugin.php' ), $result['modified'] );
			self::assertSame( array( 'missing.php' ), $result['missing'] );
			self::assertSame( array( 'extra.php' ), $result['extra'] );
		} finally {
			@unlink( $dir . '/readme.txt' );
			@unlink( $dir . '/plugin.php' );
			@unlink( $dir . '/extra.php' );
			@rmdir( $dir );
			@rmdir( $root );
		}
	}

	public function testPluginRepairValidatesPathsAndVerifiesDigests(): void {
		self::assertSame( 'includes/helper.php', PluginRepair::validateRelativePath( '/includes/helper.php' ) );
		self::assertSame( '', PluginRepair::validateRelativePath( '../wp-config.php' ) );
		self::assertTrue( PluginRepair::verifyEntryDigests( 'abc', array( 'sha256' => hash( 'sha256', 'abc' ) ) ) );
		self::assertTrue( PluginRepair::verifyEntryDigests( 'abc', array( 'md5' => array( md5( 'other' ), md5( 'abc' ) ) ) ) );
		self::assertFalse( PluginRepair::verifyEntryDigests( 'abc', array( 'md5' => str_repeat( '0', 32 ) ) ) );
	}

	public function testSetupWizardPresetsConfigureExpectedProtectionModes(): void {
		$safe = SetupWizard::presetSettings( 'safe', 'blog', Settings::DEFAULTS );
		self::assertSame( 'monitor', $safe['mode'] );
		self::assertFalse( $safe['firewall_inspect_body'] );

		$balanced = SetupWizard::presetSettings( 'balanced', 'commerce', Settings::DEFAULTS );
		self::assertSame( 'balanced', $balanced['mode'] );
		self::assertTrue( $balanced['trusted_devices'] );
		self::assertTrue( $balanced['checkout_guard'] );
		self::assertTrue( $balanced['download_guard'] );

		$strict = SetupWizard::presetSettings( 'strict', 'blog', Settings::DEFAULTS );
		self::assertSame( 'strict', $strict['mode'] );
		self::assertTrue( $strict['firewall_inspect_body'] );
		self::assertTrue( $strict['monitor_404'] );
	}

	public function testTotpUriAndHardeningSettingsNormalizeSafely(): void {
		$uri = Totp::otpauthUri( 'MilMit Site', 'admin@milmit.net', '12345678901234567890' );
		self::assertStringStartsWith( 'otpauth://totp/MilMit%20Site:admin%40milmit.net?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', $uri );
		self::assertStringContainsString( 'auto_prepend_file', EarlyBootstrap::autoPrependSnippet() );

		$settings = Settings::normalize(
			array(
				'enforce_2fa_roles'         => 'Administrator, editor, invalid!role',
				'enforce_2fa_grace_days'    => 99,
				'lockout_invalid_usernames' => true,
				'verify_crawlers'           => true,
				'alert_webhook_url'         => 'http://insecure.example/hook',
			)
		);
		self::assertSame( 'administrator,editor', $settings['enforce_2fa_roles'] );
		self::assertSame( 30, $settings['enforce_2fa_grace_days'] );
		self::assertTrue( $settings['lockout_invalid_usernames'] );
		self::assertTrue( $settings['verify_crawlers'] );
		self::assertSame( '', $settings['alert_webhook_url'] );

		$httpsSettings = Settings::normalize( array( 'alert_webhook_url' => 'https://hooks.milmit.net/alert' ) );
		self::assertSame( 'https://hooks.milmit.net/alert', $httpsSettings['alert_webhook_url'] );
	}

	public function testPluginHealthAndExpandedMalwareIndicators(): void {
		$now       = 1797310000;
		$closed    = PluginHealth::checkWordPressOrg( 'old-plugin', array( 'error' => 'Plugin not found.' ), $now );
		$abandoned = PluginHealth::checkWordPressOrg( 'stale-plugin', array( 'last_updated' => '2020-01-01 00:00:00' ), $now );
		$active    = PluginHealth::checkWordPressOrg( 'fresh-plugin', array( 'last_updated' => gmdate( 'Y-m-d H:i:s', $now - 86400 ) ), $now );
		self::assertSame( 'closed_or_removed', $closed['status'] );
		self::assertSame( 'abandoned', $abandoned['status'] );
		self::assertSame( 'active', $active['status'] );

		self::assertTrue( FileInspector::phpIndicators( '<?php eval($_POST["x"]);' ) );
		self::assertTrue( FileInspector::phpIndicators( '<?php $_GET["fn"]($_POST["arg"]);' ) );
		self::assertTrue( FileInspector::htmlIndicators( '<div style="display:none"><a href="https://spam.example">buy</a></div>' ) );
		self::assertFalse( FileInspector::htmlIndicators( '<div class="card"><a href="https://example.com">link</a></div>' ) );
	}

	public function testReasonLabelsProvideHumanDescriptionsAndJobStatuses(): void {
		self::assertStringContainsString( 'SQL', ReasonLabels::describe( 'waf_body_sqli' ) );
		self::assertStringContainsString( 'network block rule', ReasonLabels::describe( 'waf_network_abc' ) );
		self::assertSame( 'Queued', ReasonLabels::jobStatus( 'queued' ) );
		self::assertSame( 'Completed', ReasonLabels::jobStatus( 'completed' ) );
	}
}
