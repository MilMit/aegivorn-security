<?php

namespace Aegivorn\Security\AdminShield;

use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Http\Request;

final class LoginRoute {
	public const OPTION = 'aegivorn_admin_login';

	private bool $on_alias = false;

	public function __construct( private readonly string $slug, private readonly bool $hide_default ) {}

	public static function config(): array {
		$saved = get_option( self::OPTION );
		$slug  = is_array( $saved ) && is_string( $saved['slug'] ?? null ) ? $saved['slug'] : '';
		return array(
			'slug' => self::valid( $slug ) ? $slug : '',
			'hide' => is_array( $saved ) && true === ( $saved['hide'] ?? false ),
		);
	}

	public static function supported(): bool {
		$home = untrailingslashit( (string) get_option( 'home' ) );
		$site = untrailingslashit( (string) get_option( 'siteurl' ) );
		return ! is_multisite() && ! ( defined( 'RELOCATE' ) && RELOCATE ) && $home === $site &&
			( str_starts_with( $home, 'https://' ) || str_starts_with( $home, 'http://' ) ) &&
			get_option( 'permalink_structure' ) && ! str_contains( (string) get_option( 'permalink_structure' ), 'index.php' );
	}

	public static function valid( string $slug ): bool {
		return (bool) preg_match( '/\A[a-z][a-z0-9-]{3,47}\z/D', $slug ) && ! str_starts_with( $slug, 'wp-' ) &&
			! in_array( $slug, array( 'admin', 'login', 'feed', 'embed', 'robots', 'sitemap', 'checkout', 'my-account' ), true );
	}

	public static function save( string $slug, bool $hide ): bool {
		if ( $slug === '' ) {
			return self::reset();
		}
		if ( Settings::safeMode() || ! self::supported() || ! self::valid( $slug ) ||
			( $hide && self::config()['slug'] !== $slug ) ||
			$slug === rest_get_url_prefix() || file_exists( ABSPATH . $slug ) ||
			url_to_postid( self::url( $slug ) ) !== 0 ) {
			return false;
		}
		$next = array(
			'slug' => $slug,
			'hide' => $hide,
		);
		return update_option( self::OPTION, $next, false ) || self::config() === $next;
	}

	public static function reset(): bool {
		return delete_option( self::OPTION ) || self::config()['slug'] === '';
	}

	public static function url( string $slug ): string {
		return home_url( '/' . $slug . '/' );
	}

	public static function shortcode(): string {
		if ( is_user_logged_in() ) {
			return '';
		}
		return function_exists( 'wp_login_form' ) ? wp_login_form( array( 'echo' => false ) ) : '';
	}

	public function register(): void {
		if ( $this->slug === '' || Settings::safeMode() || ! self::supported() ) {
			return;
		}
		$path           = wp_parse_url( self::url( $this->slug ), PHP_URL_PATH );
		$requested      = explode( '?', Request::input( $_SERVER, 'REQUEST_URI', 8192 ), 2 )[0];
		$this->on_alias = is_string( $path ) && ( $requested === $path || $requested === rtrim( $path, '/' ) ) &&
			! is_admin() && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI );
		add_filter( 'site_url', array( $this, 'replaceLoginUrl' ), 10, 2 );
		if ( $this->hide_default && ! $this->on_alias ) {
			add_action( 'login_init', array( $this, 'restrictCoreLogin' ), 0 );
		}
		if ( $this->on_alias ) {
			if ( ! defined( 'DONOTCACHEPAGE' ) ) {
				define( 'DONOTCACHEPAGE', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- Cache plugins recognize this shared constant.
			}
			$GLOBALS['pagenow']     = 'wp-login.php'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Preserve core login hooks for the virtual entry point.
			$_SERVER['SCRIPT_NAME'] = $requested;
			add_filter( 'wp_redirect', array( $this, 'replaceRelativeRedirect' ) );
			add_action( 'wp_loaded', array( $this, 'serveCoreLogin' ), PHP_INT_MAX );
		}
	}

	public function replaceLoginUrl( string $url, string $path ): string {
		global $action, $pagenow;
		if ( ! preg_match( '~\A/?wp-login\.php(?:[?#]|\z)~D', $path ) ) {
			return $url;
		}
		// An existing reset session on the default route has a cookie scoped to that path.
		if ( ! $this->on_alias && $pagenow === 'wp-login.php' && in_array( $action, array( 'rp', 'resetpass' ), true ) ) {
			return $url;
		}
		return preg_replace( '~\A([^?#]*/)wp-login\.php(?=[?#]|\z)~D', '$1' . $this->slug . '/', $url, 1 ) ?? $url;
	}

	public function replaceRelativeRedirect( string $url ): string {
		if ( preg_match( '~\Awp-login\.php(?=[?#]|\z)~D', $url ) !== 1 ) {
			return $url;
		}
		$login = site_url( 'wp-login.php', 'login' );
		return $login . substr( $url, strlen( 'wp-login.php' ) );
	}

	public function restrictCoreLogin(): void {
		global $action;
		if ( $action === 'login' ) {
			nocache_headers();
			wp_die( esc_html__( 'Page not found.', 'aegivorn-security' ), '', array( 'response' => 404 ) );
		}
	}

	public function serveCoreLogin(): never {
		global $action, $error, $interim_login;
		$user_login = '';
		nocache_headers();
		require_once ABSPATH . 'wp-login.php';
		exit;
	}
}
