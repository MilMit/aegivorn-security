<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Crypto\Cipher;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;
use Aegivorn\Security\ThirdParty\WebAuthn\Binary\ByteBuffer;
use Aegivorn\Security\ThirdParty\WebAuthn\WebAuthn;
use WP_User;

final class Passkeys {
	private const COOKIE   = '__Host-aegivorn_webauthn';
	private const ACTION   = 'aegivorn_passkeys';
	private const LIFETIME = 120;

	public function __construct( private readonly Store $storage, private readonly RateLimiter $rates, private readonly EventLog $log, private readonly IdentityVerification $identity ) {}

	public static function available(): bool {
		return ! is_multisite() && is_ssl() && extension_loaded( 'openssl' ) && self::origin() !== null;
	}

	private static function origin(): ?string {
		$url  = wp_parse_url( site_url( '/', 'https' ) );
		$host = strtolower( $url['host'] ?? '' );
		if ( ! preg_match( '/\A[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\z/D', $host ) ) {
			return null;
		}
		return 'https://' . $host . ( isset( $url['port'] ) && $url['port'] !== 443 ? ':' . $url['port'] : '' );
	}

	public function register(): void {
		if ( ! self::available() ) {
			return;
		}
		add_action( 'show_user_profile', array( $this, 'profile' ) );
		add_action(
			'admin_enqueue_scripts',
			function ( string $page ): void {
				if ( $page === 'profile.php' ) {
					$this->enqueue();
				}
			}
		);
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue' ) );
		add_action( 'login_form', array( $this, 'login' ) );
		add_action( 'wp_ajax_' . self::ACTION, array( $this, 'ajax' ) );
		add_action( 'wp_ajax_nopriv_' . self::ACTION, array( $this, 'ajax' ) );
	}

	public function enqueue(): void {
		wp_enqueue_script( 'aegivorn-passkeys', plugins_url( 'assets/js/passkeys.js', AEGIVORN_FILE ), array(), AEGIVORN_VERSION, true );
	}

	public function login(): void {
		echo '<div data-aegivorn-passkeys data-endpoint="' . esc_url( admin_url( 'admin-ajax.php' ) ) . '" data-error="' . esc_attr__( 'Passkey sign-in failed. Check your authenticator and any required code.', 'aegivorn-security' ) . '"><p><button class="button" type="button" data-passkey-action="login" hidden>' . esc_html__( 'Sign in with a passkey', 'aegivorn-security' ) . '</button></p><p role="status"></p></div>';
	}

	public function profile( WP_User $user ): void {
		$rows = $this->keys( $user->ID );
		?>
		<div class="ag-profile-card">
			<div class="ag-profile-head">
				<h2 class="ag-profile-title">🔑 <?php echo esc_html__( 'Aegivorn passkeys', 'aegivorn-security' ); ?></h2>
				<span class="ag-profile-badge <?php echo ! empty( $rows ) ? 'is-on' : 'is-off'; ?>">
					<?php /* translators: %d: number of registered passkeys. */ ?>
					<?php echo esc_html( sprintf( __( '%d کلید ثبت‌شده', 'aegivorn-security' ), count( $rows ) ) ); ?>
				</span>
			</div>
			<p class="ag-profile-desc">
				<?php echo esc_html__( 'ورود سریع و ضد‌فیشینگ با اثر انگشت، Face ID یا کلید امنیتی دستگاه (WebAuthn Passkeys). برای افزودن کلید جدید، رمز عبور فعلی خود را وارد کنید.', 'aegivorn-security' ); ?>
			</p>
			<section data-aegivorn-passkeys data-endpoint="<?php echo esc_url( admin_url( 'admin-ajax.php' ) ); ?>" data-nonce="<?php echo esc_attr( wp_create_nonce( self::ACTION ) ); ?>" data-error="<?php echo esc_attr__( 'Passkey change rejected. Check your current password and authenticator code.', 'aegivorn-security' ); ?>">
				<div class="ag-profile-grid">
					<div class="ag-profile-field">
						<label for="ag-pk-pass"><?php echo esc_html__( 'Current password', 'aegivorn-security' ); ?></label>
						<input id="ag-pk-pass" type="password" autocomplete="current-password" placeholder="••••••••" data-passkey-password>
					</div>
					<div class="ag-profile-field">
						<label for="ag-pk-factor"><?php echo esc_html__( 'Authenticator or recovery code (if enrolled)', 'aegivorn-security' ); ?></label>
						<input id="ag-pk-factor" type="text" autocomplete="one-time-code" maxlength="24" dir="ltr" placeholder="123456" data-passkey-factor>
					</div>
				</div>
				<p style="margin:0;"><button class="button button-primary" type="button" data-passkey-action="enroll" hidden><?php echo esc_html__( 'Add a passkey', 'aegivorn-security' ); ?></button></p>
				<?php if ( ! empty( $rows ) ) : ?>
					<ul class="ag-profile-list">
						<?php foreach ( $rows as $item ) : ?>
							<li>
								<span dir="ltr">🔐 <?php echo esc_html( gmdate( 'Y-m-d H:i', (int) $item['created'] ) ); ?> UTC</span>
								<button class="button button-small" type="button" data-passkey-action="revoke" data-key="<?php echo esc_attr( $item['credential_hash'] ); ?>" hidden><?php echo esc_html__( 'Revoke passkey', 'aegivorn-security' ); ?></button>
							</li>
						<?php endforeach; ?>
					</ul>
				<?php endif; ?>
				<p role="status" style="margin:10px 0 0;font-size:12.5px;color:#475569;"></p>
			</section>
		</div>
		<?php
	}

	public function ajax(): void {
		nocache_headers();
		if ( Request::input( $_SERVER, 'REQUEST_METHOD', 10 ) !== 'POST' || Request::input( $_SERVER, 'HTTP_ORIGIN', 300 ) !== self::origin() ) {
			wp_send_json_error( null, 403 );
		}
		$operation  = Request::input( $_POST, 'operation', 20 ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Protected by origin and a single-use ceremony; account management also checks the session nonce.
		$user       = wp_get_current_user();
		$management = in_array( $operation, array( 'enroll_begin', 'enroll_finish', 'revoke' ), true );
		if ( $management && ( ! $user->exists() || ! check_ajax_referer( self::ACTION, 'nonce', false ) || wp_get_session_token() === '' ) ) {
			wp_send_json_error( null, 403 );
		}
		if ( ! $management && $user->exists() ) {
			wp_send_json_error( null, 403 );
		}
		$ip = Request::ip();
		if ( $ip === '' || $this->rates->consume( 'passkey-endpoint', $management ? 'user:' . $user->ID : 'ip:' . $ip, $management ? 24 : 36, 300 ) !== 0 ) {
			wp_send_json_error( null, 429 );
		}
		try {
			$input  = $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Origin, session nonce and ceremony checks above.
			$result = match ( $operation ) {
				'enroll_begin' => $this->beginEnrollment( $user, $input ),
				'enroll_finish' => $this->finishEnrollment( $user, $input ),
				'revoke' => $this->revoke( $user, $input ),
				'login_begin' => $this->begin( 'login', $this->server()->getGetArgs( array(), 90, true, true, true, true, true, true ) ),
				'login_finish' => $this->finishLogin( $input ),
				default => null,
			};
		} catch ( \Throwable ) {
			$result = null;
		}
		if ( ! is_array( $result ) ) {
			wp_send_json_error( null, 403 );
		}
		wp_send_json_success( $result );
	}

	private function server(): WebAuthn {
		return new WebAuthn( __( 'Aegivorn Security', 'aegivorn-security' ), (string) wp_parse_url( self::origin(), PHP_URL_HOST ), array( 'none' ), true );
	}

	private function keys( int $user ): array {
		$db = $this->storage->db;
		return $db->get_results(
			$db->prepare(
				'SELECT credential_hash,credential_id,created FROM %i WHERE user_id=%d ORDER BY created DESC LIMIT 10',
				$this->storage->table( 'passkeys' ),
				$user
			),
			ARRAY_A
		) ?: array();
	}

	private function handle( int $user ): string {
		return hash_hmac( 'sha256', (string) $user, Cipher::key( 'passkey-user:' . self::origin() ), true );
	}

	private function reauthenticate( WP_User $user, array $input ): bool {
		return $this->rates->consume( 'passkey-management', (string) $user->ID, 8, 300 ) === 0 &&
			wp_check_password( Request::input( $input, 'password', 4096 ), $user->user_pass, $user->ID ) &&
			$this->identity->verifySensitiveAction( $user, Request::input( $input, 'aegivorn_factor', 24 ) );
	}

	private function beginEnrollment( WP_User $user, array $input ): ?array {
		$keys = $this->keys( $user->ID );
		if ( count( $keys ) >= 10 || ! $this->reauthenticate( $user, $input ) ) {
			return null;
		}
		$excluded = array_map( array( ByteBuffer::class, 'fromBase64Url' ), array_column( $keys, 'credential_id' ) );
		$args     = $this->server()->getCreateArgs( $this->handle( $user->ID ), $user->user_login, $user->display_name ?: $user->user_login, 90, true, true, null, $excluded );
		return $this->begin( 'enroll', $args, $user->ID );
	}

	private function begin( string $operation, \stdClass $options, int $user = 0 ): ?array {
		$cookie = $user > 0 ? wp_get_session_token() : Request::input( $_COOKIE, self::COOKIE, 64 );
		if ( $user === 0 && ! preg_match( '/\A[a-f0-9]{64}\z/D', $cookie ) ) {
			$cookie = bin2hex( random_bytes( 32 ) );
			if ( ! setcookie(
				self::COOKIE,
				$cookie,
				array(
					'expires'  => time() + 900,
					'path'     => '/',
					'secure'   => true,
					'httponly' => true,
					'samesite' => 'Strict',
				)
			) ) {
				return null;
			}
		}
		$ticket    = bin2hex( random_bytes( 24 ) );
		$challenge = $options->publicKey->challenge->getBinaryString(); // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Property names follow the WebAuthn protocol and library.
		$data      = array(
			'operation' => $operation,
			'user'      => $user,
			'binding'   => hash( 'sha256', $cookie ),
			'challenge' => bin2hex( $challenge ),
		);
		if ( ! $this->storage->changeState( 'passkey-ceremony:' . $ticket, null, wp_json_encode( $data ), time() + self::LIFETIME ) ) {
			return null;
		}
		return array(
			'ticket'    => $ticket,
			'publicKey' => $options->publicKey, // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Property names follow the WebAuthn protocol and library.
		);
	}

	private function consume( string $operation, array $input, int $user ): ?string {
		$ticket = Request::input( $input, 'ticket', 48 );
		$cookie = $user > 0 ? wp_get_session_token() : Request::input( $_COOKIE, self::COOKIE, 64 );
		if ( ! preg_match( '/\A[a-f0-9]{48}\z/D', $ticket ) || $cookie === '' ) {
			return null;
		}
		$key  = 'passkey-ceremony:' . $ticket;
		$row  = $this->storage->state( $key );
		$data = $row ? json_decode( $row['value'], true ) : null;
		if ( ! $row || (int) $row['expires'] <= time() || ! is_array( $data ) || $data['operation'] !== $operation ||
			$data['user'] !== $user || ! hash_equals( $data['binding'], hash( 'sha256', $cookie ) ) ||
			! $this->storage->changeState( $key, $row, 'used', (int) $row['expires'] ) ) {
			return null;
		}
		return hex2bin( $data['challenge'] ) ?: null;
	}

	private function binary( array $input, string $key, int $max ): string {
		$value = Request::input( $input, $key, $max );
		if ( ! preg_match( '/\A[A-Za-z0-9_-]+\z/D', $value ) ) {
			throw new \RuntimeException( 'Invalid WebAuthn binary field' );
		}
		return ByteBuffer::fromBase64Url( $value )->getBinaryString();
	}

	private function client( array $input ): string {
		$json   = $this->binary( $input, 'client', 4096 );
		$client = json_decode( $json, true, 6, JSON_THROW_ON_ERROR );
		if ( ( $client['origin'] ?? null ) !== self::origin() || ( $client['crossOrigin'] ?? false ) !== false || isset( $client['topOrigin'] ) ) {
			throw new \RuntimeException( 'Cross-origin WebAuthn response' );
		}
		return $json;
	}

	private function finishEnrollment( WP_User $user, array $input ): ?array {
		$challenge = $this->consume( 'enroll', $input, $user->ID );
		if ( ! $challenge ) {
			return null;
		}
		$client      = $this->client( $input );
		$attestation = $this->binary( $input, 'attestation', 22000 );
		$raw         = $this->binary( $input, 'credential', 2048 );
		$data        = $this->server()->processCreate( $client, $attestation, $challenge, true );
		if ( ! hash_equals( $data->credentialId, $raw ) ) { // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Property names follow the WebAuthn protocol and library.
			return null;
		}
		$inserted = $this->storage->synchronized(
			'passkeys:' . $user->ID,
			function () use ( $user, $data, $raw ): bool {
				if ( count( $this->keys( $user->ID ) ) >= 10 ) {
					return false;
				}
				return $this->storage->db->insert(
					$this->storage->table( 'passkeys' ),
					array(
						'credential_hash' => hash( 'sha256', $raw ),
						'user_id'         => $user->ID,
						'credential_id'   => rtrim( strtr( base64_encode( $raw ), '+/', '-_' ), '=' ), // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Store binary credential IDs as URL-safe text.
					'public_key'          => $data->credentialPublicKey, // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Property names follow the WebAuthn protocol and library.
					'counter'             => (int) $data->signatureCounter, // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Property names follow the WebAuthn protocol and library.
					'created'             => time(),
					),
					array( '%s', '%d', '%s', '%s', '%d', '%d' )
				) === 1;
			}
		);
		if ( ! $inserted ) {
			return null;
		}
		$this->log->write( 'authentication', 'passkey_enrolled', 'info', 'change', $user->ID );
		return array( 'reload' => true );
	}

	private function revoke( WP_User $user, array $input ): ?array {
		$key = Request::input( $input, 'key', 64 );
		if ( ! preg_match( '/\A[a-f0-9]{64}\z/D', $key ) || ! $this->reauthenticate( $user, $input ) ) {
			return null;
		}
		$deleted = $this->storage->synchronized(
			'passkeys:' . $user->ID,
			fn () => $this->storage->db->delete(
				$this->storage->table( 'passkeys' ),
				array(
					'credential_hash' => $key,
					'user_id'         => $user->ID,
				),
				array( '%s', '%d' )
			)
		);
		if ( $deleted !== 1 ) {
			return null;
		}
		$this->log->write( 'authentication', 'passkey_revoked', 'info', 'change', $user->ID );
		return array( 'reload' => true );
	}

	private function credential( string $hash ): ?array {
		$db = $this->storage->db;
		return $db->get_row( $db->prepare( 'SELECT user_id,public_key,counter FROM %i WHERE credential_hash=%s', $this->storage->table( 'passkeys' ), $hash ), ARRAY_A ) ?: null;
	}

	private function finishLogin( array $input ): ?array {
		$challenge = $this->consume( 'login', $input, 0 );
		if ( ! $challenge ) {
			return null;
		}
		$hash = hash( 'sha256', $this->binary( $input, 'credential', 2048 ) );
		$row  = $this->credential( $hash );
		if ( ! $row ) {
			return null;
		}
		$user = get_user_by( 'id', (int) $row['user_id'] );
		if ( ! $user || ! hash_equals( $this->handle( $user->ID ), $this->binary( $input, 'user_handle', 128 ) ) ) {
			return null;
		}
		$result = $this->storage->synchronized(
			'passkeys:' . $user->ID,
			function () use ( $hash, $user, $input, $challenge ): ?array {
				$current = $this->credential( $hash );
				if ( ! $current || (int) $current['user_id'] !== $user->ID ) {
					return null;
				}
				$server  = $this->server();
				$counter = (int) $current['counter'];
				if ( ! $server->processGet(
					$this->client( $input ),
					$this->binary( $input, 'authenticator', 4096 ),
					$this->binary( $input, 'signature', 2048 ),
					$current['public_key'],
					$challenge,
					$counter > 0 ? $counter : null,
					true
				) ) {
					return null;
				}
				$changed = $this->storage->db->update(
					$this->storage->table( 'passkeys' ),
					array(
						'counter'   => max( $counter, (int) $server->getSignatureCounter() ),
						'last_used' => time(),
					),
					array( 'credential_hash' => $hash ),
					array( '%d', '%d' ),
					array( '%s' )
				);
				if ( $changed === false || is_wp_error( apply_filters( 'wp_authenticate_user', $user, '' ) ) || ! $this->signOn( $user ) ) { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Run the native WordPress policy hook for the verified account.
					return null;
				}
				$this->log->write( 'authentication', 'passkey_login', 'info', 'allow', $user->ID );
				return array( 'redirect' => admin_url() );
			}
		);
		return is_array( $result ) ? $result : null;
	}

	private function signOn( WP_User $user ): bool {
		$proof        = bin2hex( random_bytes( 32 ) );
		$authenticate = static function ( mixed $previous, string $login, #[\SensitiveParameter] string $password ) use ( $user, $proof ): mixed {
			return $previous === null && $login === $user->user_login && hash_equals( $proof, $password ) ? $user : $previous;
		};
		$guard        = static function ( mixed $result ) use ( $user ): mixed {
			if ( $result instanceof WP_User && $result->ID !== $user->ID ) {
				return new \WP_Error( 'aegivorn_passkey_account', __( 'Passkey authentication was rejected.', 'aegivorn-security' ) );
			}
			return $result;
		};
		add_filter( 'authenticate', $authenticate, 1, 3 );
		add_filter( 'authenticate', $guard, PHP_INT_MAX );
		try {
			$result = wp_signon(
				array(
					'user_login'    => $user->user_login,
					'user_password' => $proof,
					'remember'      => false,
				),
				true
			);
			return $result instanceof WP_User && $result->ID === $user->ID;
		} finally {
			remove_filter( 'authenticate', $guard, PHP_INT_MAX );
			remove_filter( 'authenticate', $authenticate, 1 );
		}
	}
}
