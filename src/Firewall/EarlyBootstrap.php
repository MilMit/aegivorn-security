<?php

namespace Aegivorn\Security\Firewall;

use Aegivorn\Security\Core\Policy;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Http\Request;
use Aegivorn\Security\Modules\Firewall;

final class EarlyBootstrap {
	public const MU_PLUGIN_FILENAME = 'aegivorn-early-waf.php';

	/**
	 * Evaluate firewall signals before WordPress core loads.
	 * Returns null when allowed, or an array with rule/reference/status when blocked.
	 */
	public static function evaluate( array $settings, string $rawUri, string $query = '', string $method = 'GET', array $get = array(), array $post = array() ): ?array {
		if ( defined( 'AEGIVORN_SAFE_MODE' ) && AEGIVORN_SAFE_MODE ) {
			return null;
		}
		$policy = new Policy( Settings::normalize( $settings ) );
		if ( $policy->firewallDecision( 0 ) === 'allow' ) {
			return null;
		}
		$path   = explode( '?', substr( $rawUri, 0, 4097 ), 2 )[0];
		$params = array();
		foreach ( array( 'redirect_to', 'return_url', 'file', 'path', 'p', 'page_id', 'attachment_id', 'post', 'product_id' ) as $key ) {
			$params[ $key ] = isset( $get[ $key ] ) && is_string( $get[ $key ] ) && strlen( $get[ $key ] ) <= 2048 ? $get[ $key ] : '';
		}
		$signals = Firewall::signals( $path, $params, $query );
		if ( $policy->enabled( 'firewall_inspect_body' ) && in_array( strtoupper( $method ), array( 'POST', 'PUT', 'PATCH' ), true ) ) {
			$signals += Firewall::bodySignals( array_filter( $post, 'is_string' ) );
		}
		foreach ( array_keys( $signals ) as $reason ) {
			if ( $policy->isFirewallException( $path, $reason ) ) {
				unset( $signals[ $reason ] );
			}
		}
		if ( $signals === array() ) {
			return null;
		}
		arsort( $signals, SORT_NUMERIC );
		foreach ( $signals as $reason => $confidence ) {
			if ( $policy->firewallDecision( $confidence, $reason ) === 'reject' ) {
				return array(
					'status'    => 403,
					'rule'      => $reason,
					'reference' => bin2hex( random_bytes( 8 ) ),
				);
			}
		}
		return null;
	}

	/** Run early pre-WP protection when invoked from MU-plugin or auto_prepend_file. */
	public static function run(): void {
		if ( PHP_SAPI === 'cli' || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		$policyFile = self::policyFilePath();
		if ( $policyFile === '' || ! is_file( $policyFile ) || ! is_readable( $policyFile ) ) {
			return;
		}
		$raw = file_get_contents( $policyFile, false, null, 0, 65536 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Pre-WP bounded local policy read.
		if ( ! is_string( $raw ) ) {
			return;
		}
		$decoded = json_decode( $raw, true );
		if ( ! is_array( $decoded ) ) {
			return;
		}
		$rawUri = Request::input( $_SERVER, 'REQUEST_URI', 4097 );
		$query  = Request::input( $_SERVER, 'QUERY_STRING', 8192 );
		$method = Request::input( $_SERVER, 'REQUEST_METHOD', 8 );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing -- Pre-WP read-only WAF inspection.
		$block = self::evaluate( $decoded, $rawUri, $query, $method, $_GET, $_POST );
		if ( $block === null ) {
			return;
		}
		if ( ! headers_sent() ) {
			header( 'HTTP/1.1 403 Forbidden' );
			header( 'Content-Type: text/plain; charset=UTF-8' );
			header( 'X-Aegivorn-Block: ' . $block['reference'] );
		}
		echo 'Forbidden (' . $block['reference'] . ')'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Hex reference only.
		exit;
	}

	public static function syncPolicy( array $settings ): bool {
		$path = self::policyFilePath();
		if ( $path === '' ) {
			return false;
		}
		$dir = dirname( $path );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Pre-WP direct local directory writability check.
		if ( ! is_dir( $dir ) || ! is_writable( $dir ) ) {
			return false;
		}
		$json = wp_json_encode( Settings::normalize( $settings ) );
		return is_string( $json ) && file_put_contents( $path, $json, LOCK_EX ) !== false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Atomic local policy snapshot.
	}

	public static function installMuPlugin(): bool {
		if ( ! defined( 'WPMU_PLUGIN_DIR' ) ) {
			return false;
		}
		if ( ! is_dir( WPMU_PLUGIN_DIR ) && ! wp_mkdir_p( WPMU_PLUGIN_DIR ) ) {
			return false;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Pre-WP direct local directory writability check.
		if ( ! is_writable( WPMU_PLUGIN_DIR ) ) {
			return false;
		}
		self::syncPolicy( Settings::get() );
		$pluginRoot = dirname( __DIR__, 2 );
		$target     = rtrim( WPMU_PLUGIN_DIR, '/\\' ) . '/' . self::MU_PLUGIN_FILENAME;
		$autoload   = '\'' . addcslashes( $pluginRoot . '/src/autoload.php', "\\'" ) . '\'';
		$code       = "<?php\n"
			. "/**\n * Plugin Name: Aegivorn Early WAF Loader\n * Description: Pre-bootstrap firewall loader for Aegivorn Security.\n * Text Domain: aegivorn-security\n */\n"
			. "defined( 'ABSPATH' ) || exit;\n"
			. 'if ( file_exists( ' . $autoload . " ) ) {\n"
			. "\trequire_once " . $autoload . ";\n"
			. "\t\\Aegivorn\\Security\\Firewall\\EarlyBootstrap::run();\n"
			. "}\n";
		return file_put_contents( $target, $code, LOCK_EX ) !== false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Explicit administrator MU-plugin installation.
	}

	public static function uninstallMuPlugin(): bool {
		if ( ! defined( 'WPMU_PLUGIN_DIR' ) ) {
			return false;
		}
		$target = rtrim( WPMU_PLUGIN_DIR, '/\\' ) . '/' . self::MU_PLUGIN_FILENAME;
		if ( is_file( $target ) && ! is_link( $target ) ) {
			return wp_delete_file( $target ) || ! is_file( $target );
		}
		return true;
	}

	public static function status(): array {
		$muPath = defined( 'WPMU_PLUGIN_DIR' ) ? rtrim( WPMU_PLUGIN_DIR, '/\\' ) . '/' . self::MU_PLUGIN_FILENAME : '';
		$policy = self::policyFilePath();
		return array(
			'mu_plugin_installed' => $muPath !== '' && is_file( $muPath ),
			'policy_synced'       => $policy !== '' && is_file( $policy ),
			'auto_prepend_file'   => (string) ini_get( 'auto_prepend_file' ),
		);
	}

	public static function autoPrependSnippet(): string {
		$prepend = defined( 'WP_CONTENT_DIR' ) ? rtrim( WP_CONTENT_DIR, '/\\' ) . '/aegivorn-prepend.php' : '/path/to/wp-content/aegivorn-prepend.php';
		return "auto_prepend_file = '" . $prepend . "'";
	}

	private static function policyFilePath(): string {
		if ( defined( 'AEGIVORN_EARLY_POLICY_FILE' ) && is_string( AEGIVORN_EARLY_POLICY_FILE ) ) {
			return AEGIVORN_EARLY_POLICY_FILE;
		}
		if ( defined( 'WP_CONTENT_DIR' ) ) {
			return rtrim( WP_CONTENT_DIR, '/\\' ) . '/aegivorn-early-policy.json';
		}
		return '';
	}
}
