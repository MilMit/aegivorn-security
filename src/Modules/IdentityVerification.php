<?php

namespace Aegivorn\Security\Modules;

use Aegivorn\Security\Core\EventLog;
use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Crypto\Cipher;
use Aegivorn\Security\Crypto\Totp;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Http\RateLimiter;
use Aegivorn\Security\Http\Request;
use WP_Error;
use WP_User;

final class IdentityVerification {
	public function __construct( private readonly Store $storage, private readonly RateLimiter $rates, private readonly EventLog $log ) {}

	public function register(): void {
		add_action( 'show_user_profile', array( $this, 'profile' ) );
		add_action( 'admin_post_aegivorn_identity', array( $this, 'submit' ) );
		add_action( 'admin_notices', array( $this, 'graceNotice' ) );
		if ( ! is_multisite() ) {
			add_action( 'login_form', array( $this, 'field' ) );
			add_action( 'woocommerce_login_form', array( $this, 'field' ) );
			add_filter( 'authenticate', array( $this, 'checkLogin' ), 999 );
			add_filter( 'wp_is_application_passwords_available_for_user', array( $this, 'applicationPasswords' ), 20, 2 );
		}
	}

	public function graceNotice(): void {
		$user = wp_get_current_user();
		if ( ! $user instanceof WP_User || $user->ID <= 0 || ! $this->roleRequires2fa( $user ) || $this->factor( $user->ID ) !== null ) {
			return;
		}
		$graceDays = (int) ( Settings::get()['enforce_2fa_grace_days'] ?? 7 );
		$start     = (int) get_user_meta( $user->ID, '_aegivorn_2fa_grace_start', true );
		$remaining = $start > 0 ? max( 0, (int) ceil( ( $start + ( $graceDays * DAY_IN_SECONDS ) - time() ) / DAY_IN_SECONDS ) ) : $graceDays;
		echo '<div class="notice notice-warning"><p>' . esc_html( sprintf( /* translators: %s: days remaining to enroll 2FA. */ __( 'Two-factor authentication is required for your role. Please enroll in Profile within %s day(s).', 'aegivorn-security' ), (string) $remaining ) ) . '</p></div>';
	}

	public function field(): void {
		echo '<p><label for="aegivorn_factor">' . esc_html__( 'Authenticator or recovery code (if enrolled)', 'aegivorn-security' ) . '</label><br><input name="aegivorn_factor" id="aegivorn_factor" type="text" autocomplete="one-time-code" maxlength="24"></p>';
		if ( ! empty( Settings::get()['trusted_devices'] ) ) {
			echo '<p><label><input name="aegivorn_trust_device" type="checkbox" value="1"> ' . esc_html__( 'Trust this device for 30 days', 'aegivorn-security' ) . '</label></p>';
		}
	}

	public function applicationPasswords( bool $available, WP_User $user ): bool {
		try {
			return $available && $this->factor( $user->ID ) === null;
		} catch ( \RuntimeException ) {
			return false;
		}
	}

	public function checkLogin( mixed $user ): mixed {
		if ( ! $user instanceof WP_User ) {
			return $user;
		}
		try {
			$row = $this->factor( $user->ID );
			if ( $row === null ) {
				if ( $this->roleRequires2fa( $user ) ) {
					$graceDays = (int) ( Settings::get()['enforce_2fa_grace_days'] ?? 7 );
					$start     = (int) get_user_meta( $user->ID, '_aegivorn_2fa_grace_start', true );
					if ( $start <= 0 ) {
						$start = time();
						update_user_meta( $user->ID, '_aegivorn_2fa_grace_start', $start );
					}
					if ( $graceDays === 0 || time() >= $start + ( $graceDays * DAY_IN_SECONDS ) ) {
						return new WP_Error( 'aegivorn_2fa_required', __( 'Two-factor authentication is required for your account role. Contact an administrator to reset your grace period.', 'aegivorn-security' ) );
					}
				}
				return $user;
			}
			$trustEnabled = ! empty( Settings::get()['trusted_devices'] );
			if ( $trustEnabled && TrustedDevices::isTrusted( $user->ID ) ) {
				return $user;
			}
			$code = Request::input( $_POST, 'aegivorn_factor', 24 ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The credential is checked only after primary authentication.
			if ( $code !== '' && $this->rates->consume( 'factor', (string) $user->ID, 8, 300 ) === 0 && $this->consumeFactor( $user->ID, $row, $code ) ) {
				if ( $trustEnabled && Request::input( $_POST, 'aegivorn_trust_device', 4 ) === '1' ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only sets a signed device token after successful MFA.
					TrustedDevices::remember( $user->ID );
				}
				return $user;
			}
		} catch ( \RuntimeException | \JsonException ) {
			return new WP_Error( 'aegivorn_factor_state', __( 'Security verification is unavailable.', 'aegivorn-security' ) );
		}
		return new WP_Error( 'aegivorn_factor', __( 'Sign-in requires a valid authenticator or recovery code.', 'aegivorn-security' ) );
	}

	public function verifySensitiveAction( WP_User $user, string $code ): bool {
		$row = $this->factor( $user->ID );
		return $row === null || ( $code !== '' && $this->rates->consume( 'factor', (string) $user->ID, 8, 300 ) === 0 && $this->consumeFactor( $user->ID, $row, $code ) );
	}

	private function roleRequires2fa( WP_User $user ): bool {
		$raw = (string) ( Settings::get()['enforce_2fa_roles'] ?? '' );
		if ( trim( $raw ) === '' ) {
			return false;
		}
		$required = preg_split( '/[\r\n,\s]+/', strtolower( $raw ), -1, PREG_SPLIT_NO_EMPTY ) ?: array();
		foreach ( $user->roles as $role ) {
			if ( in_array( strtolower( $role ), $required, true ) ) {
				return true;
			}
		}
		return false;
	}

	private function factor( int $id ): ?array {
		$row = $this->storage->state( 'factor:' . $id );
		return $row && $row['value'] !== '' ? $row : null;
	}

	private function consumeFactor( int $id, array $row, string $code ): bool {
		$value = json_decode( $row['value'], true, 6, JSON_THROW_ON_ERROR );
		if ( ! is_array( $value ) || ! is_string( $value['secret'] ?? null ) || ! is_int( $value['last'] ?? null ) || ! is_array( $value['recovery'] ?? null ) ) {
			throw new \RuntimeException( 'Authenticator data is invalid' );
		}
		$secret = Cipher::decrypt( $value['secret'], 'totp:' . $id );
		$step   = Totp::match( $secret, $code, time(), (int) $value['last'] );
		if ( $step !== null ) {
			$value['last'] = $step;
		} else {
			$digest = hash_hmac( 'sha256', strtolower( $code ), Cipher::key( 'recovery' ) );
			$match  = false;
			foreach ( $value['recovery'] as $index => $candidate ) {
				if ( is_string( $candidate ) && hash_equals( $candidate, $digest ) ) {
					unset( $value['recovery'][ $index ] );
					$match = true;
				}
			}
			if ( ! $match ) {
				return false;
			}
		}
		return $this->storage->changeState( 'factor:' . $id, $row, wp_json_encode( $value ) );
	}

	public function profile(): void {
		$href = wp_nonce_url( admin_url( 'admin-post.php?action=aegivorn_identity' ), 'aegivorn_identity_view' );
		echo '<h2>' . esc_html__( 'Aegivorn account security', 'aegivorn-security' ) . '</h2><p><a href="' . esc_url( $href ) . '">' . esc_html__( 'Manage verification and authenticator', 'aegivorn-security' ) . '</a></p>';
	}

	public function submit(): void {
		$user = wp_get_current_user();
		if ( ! $user->exists() ) {
			wp_die( esc_html__( 'Access denied.', 'aegivorn-security' ), '', array( 'response' => 403 ) );
		}
		nocache_headers();
		header( 'Referrer-Policy: no-referrer' );
		$message  = '';
		$recovery = array();
		try {
			if ( Request::input( $_SERVER, 'REQUEST_METHOD', 12 ) === 'POST' ) {
				check_admin_referer( 'aegivorn_identity' );
				$operation = Request::input( $_POST, 'operation', 24 );
				$code      = Request::input( $_POST, 'code', 24 );
				if ( $operation === 'send_email' || $operation === 'verify_email' ) {
					$ok      = $operation === 'send_email' ? $this->sendOtp( $user ) : $this->verifyOtp( $user, $code );
					$message = $ok ? __( 'Request completed.', 'aegivorn-security' ) : __( 'Verification could not be completed. Check the code or try again later.', 'aegivorn-security' );
				} elseif ( $operation === 'revoke_trusted_devices' ) {
					TrustedDevices::revokeAll( $user->ID );
					$this->log->write( 'authentication', 'trusted_devices_revoked', 'info', 'revoke', $user->ID );
					$message = __( 'All trusted devices for this account have been revoked.', 'aegivorn-security' );
				} elseif ( ! is_multisite() && is_ssl() && function_exists( 'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt' ) &&
					$this->rates->consume( 'factor-profile', (string) $user->ID, 10, 300 ) === 0 &&
					wp_check_password( Request::input( $_POST, 'password', 4096 ), $user->user_pass, $user->ID ) ) {
					$result = $this->storage->synchronized( 'factor-profile:' . $user->ID, fn () => $this->updateFactor( $user, $operation, $code ) );
					if ( ! is_array( $result ) ) {
						throw new \RuntimeException( 'Authenticator operation in progress' );
					}
					$recovery = $result;
					$message  = __( 'Account security setting updated.', 'aegivorn-security' );
				} else {
					$message = __( 'Request denied. Check your password, connection and retry limit.', 'aegivorn-security' );
				}
			} else {
				check_admin_referer( 'aegivorn_identity_view' );
			}
			$this->render( $user, $message, $recovery );
		} catch ( \RuntimeException | \JsonException ) {
			wp_die( esc_html__( 'Account security state is unavailable or the submitted code was rejected.', 'aegivorn-security' ), '', array( 'response' => 503 ) );
		}
	}

	private function emailKey( WP_User $user ): string {
		return hash_hmac( 'sha256', $user->ID . ':' . $user->user_email, Cipher::key( 'email' ) );
	}

	private function sendOtp( WP_User $user ): bool {
		$id  = $user->ID;
		$key = 'otp:' . $id;
		$row = $this->storage->state( $key );
		$old = $row ? json_decode( $row['value'], true ) : array();
		if ( (int) ( $old['sent'] ?? 0 ) + 60 > time() || $this->rates->consume( 'otp-email', strtolower( $user->user_email ), 3, 900 ) !== 0 ||
			$this->rates->consume( 'otp-ip', Request::ip(), 10, 900 ) !== 0 || $this->rates->consume( 'otp-site', 'site', 30, 900 ) !== 0 ) {
			return false;
		}
		$code  = str_pad( (string) random_int( 0, 999999 ), 6, '0', STR_PAD_LEFT );
		$value = array(
			'sent'   => time(),
			'tries'  => 0,
			'digest' => hash_hmac( 'sha256', $this->emailKey( $user ) . $code, Cipher::key( 'otp' ) ),
		);
		if ( ! $this->storage->changeState( $key, $row, wp_json_encode( $value ), time() + 600 ) ) {
			return false;
		}
		return wp_mail(
			$user->user_email,
			__( 'Aegivorn email verification', 'aegivorn-security' ),
			sprintf( /* translators: %s: six-digit verification code. */ __( 'Your verification code is %s. It expires in 10 minutes.', 'aegivorn-security' ), $code )
		);
	}

	private function verifyOtp( WP_User $user, string $code ): bool {
		$key = 'otp:' . $user->ID;
		$row = $this->storage->state( $key );
		if ( ! $row || (int) $row['expires'] <= time() || ! preg_match( '/\A[0-9]{6}\z/D', $code ) ) {
			return false;
		}
		$value = json_decode( $row['value'], true );
		if ( ! isset( $value['digest'], $value['tries'] ) || $value['tries'] >= 5 ) {
			return false;
		}
		$match = hash_equals( $value['digest'], hash_hmac( 'sha256', $this->emailKey( $user ) . $code, Cipher::key( 'otp' ) ) );
		++$value['tries'];
		if ( $match ) {
			unset( $value['digest'] );
		}
		if ( ! $this->storage->changeState( $key, $row, wp_json_encode( $value ), (int) $row['expires'] ) || ! $match ) {
			return false;
		}
		return (bool) update_user_meta( $user->ID, '_aegivorn_email_verified', $this->emailKey( $user ) ) ||
			hash_equals( $this->emailKey( $user ), (string) get_user_meta( $user->ID, '_aegivorn_email_verified', true ) );
	}

	private function updateFactor( WP_User $user, string $operation, string $code ): array {
		$id      = $user->ID;
		$key     = 'factor:' . $id;
		$row     = $this->storage->state( $key );
		$pending = $this->storage->state( 'enrollment:' . $id );
		if ( $operation === 'begin' && empty( $row['value'] ) ) {
			if ( $this->storage->changeState( 'enrollment:' . $id, $pending, Cipher::encrypt( random_bytes( 20 ), 'enrollment:' . $id ), time() + 600 ) ) {
				return array();
			}
		}
		if ( $operation === 'enroll' && empty( $row['value'] ) && $pending && (int) $pending['expires'] > time() ) {
			$secret = Cipher::decrypt( $pending['value'], 'enrollment:' . $id );
			$step   = Totp::match( $secret, $code, time(), -1 );
			if ( $step !== null ) {
				$recovery = array();
				for ( $i = 0; $i < 10; ++$i ) {
					$recovery[] = bin2hex( random_bytes( 10 ) );
				}
				$value = array(
					'secret'   => Cipher::encrypt( $secret, 'totp:' . $id ),
					'last'     => $step,
					'recovery' => array_map( fn ( string $token ): string => hash_hmac( 'sha256', $token, Cipher::key( 'recovery' ) ), $recovery ),
				);
				if ( $this->storage->changeState( $key, $row, wp_json_encode( $value ) ) ) {
					$this->storage->changeState( 'enrollment:' . $id, $pending, '', time() + 1 );
					\WP_Session_Tokens::get_instance( $id )->destroy_others( wp_get_session_token() );
					$this->log->write( 'authentication', 'totp_enrolled', 'info', 'change', $id );
					return $recovery;
				}
			}
		}
		if ( $operation === 'disable' && ! empty( $row['value'] ) && $this->consumeFactor( $id, $row, $code ) ) {
			$fresh = $this->factor( $id );
			if ( $fresh && $this->storage->changeState( $key, $fresh, '' ) ) {
				$this->log->write( 'authentication', 'totp_removed', 'high', 'change', $id );
				return array();
			}
		}
		throw new \RuntimeException( 'Authenticator operation rejected' );
	}

	private function render( WP_User $user, string $message, array $recovery ): void {
		$id        = $user->ID;
		$verified  = hash_equals( $this->emailKey( $user ), (string) get_user_meta( $id, '_aegivorn_email_verified', true ) );
		$supported = ! is_multisite() && is_ssl() && function_exists( 'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt' );
		$factor    = $supported ? $this->factor( $id ) : null;
		$pending   = $supported && ! $factor ? $this->storage->state( 'enrollment:' . $id ) : null;
		?><!doctype html><html <?php language_attributes(); ?>><head><meta charset="<?php echo esc_attr( get_bloginfo( 'charset' ) ); ?>"><meta name="viewport" content="width=device-width, initial-scale=1"><title><?php esc_html_e( 'Aegivorn account security', 'aegivorn-security' ); ?></title></head><body><main>
		<h1><?php esc_html_e( 'Aegivorn account security', 'aegivorn-security' ); ?></h1>
		<a href="<?php echo esc_url( admin_url( 'profile.php' ) ); ?>"><?php esc_html_e( 'Return to profile', 'aegivorn-security' ); ?></a>
		<?php
		if ( $message !== '' ) :
			?>
			<p role="status"><?php echo esc_html( $message ); ?></p><?php endif; ?>
		<h2><?php esc_html_e( 'Email verification', 'aegivorn-security' ); ?></h2>
		<p><?php echo $verified ? esc_html__( 'Current email verified', 'aegivorn-security' ) : esc_html__( 'Current email awaits verification', 'aegivorn-security' ); ?></p>
		<?php if ( ! $verified ) : ?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
			<input type="hidden" name="action" value="aegivorn_identity"><?php wp_nonce_field( 'aegivorn_identity' ); ?>
			<button name="operation" value="send_email"><?php esc_html_e( 'Send email code', 'aegivorn-security' ); ?></button>
			<p><label><?php esc_html_e( 'Email code', 'aegivorn-security' ); ?> <input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label> <button name="operation" value="verify_email"><?php esc_html_e( 'Verify email', 'aegivorn-security' ); ?></button></p>
		</form>
		<?php endif; ?>
		<h2><?php esc_html_e( 'Authenticator', 'aegivorn-security' ); ?></h2>
		<?php if ( $recovery ) : ?>
			<p><?php esc_html_e( 'Keep these one-use recovery codes somewhere private before leaving this page.', 'aegivorn-security' ); ?></p>
			<pre><?php echo esc_html( implode( "\n", $recovery ) ); ?></pre>
		<?php endif; ?>
		<?php
		if ( $supported ) :
			$setup = $pending && (int) $pending['expires'] > time() && $pending['value'] !== '';
			if ( $setup ) :
				$rawSecret = Cipher::decrypt( $pending['value'], 'enrollment:' . $id );
				$otpUri    = Totp::otpauthUri( get_bloginfo( 'name' ), $user->user_email, $rawSecret );
				?>
				<p><?php esc_html_e( 'Add this setup key to your authenticator as a time-based account.', 'aegivorn-security' ); ?>
				<code><?php echo esc_html( Totp::base32( $rawSecret ) ); ?></code></p>
				<p><a class="button" href="<?php echo esc_url( $otpUri ); ?>"><?php esc_html_e( 'Open in authenticator app', 'aegivorn-security' ); ?></a></p>
			<?php endif; ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="aegivorn_identity"><?php wp_nonce_field( 'aegivorn_identity' ); ?>
				<p><label><?php esc_html_e( 'Current password', 'aegivorn-security' ); ?> <input name="password" type="password" autocomplete="current-password" required></label></p>
				<?php if ( $setup || $factor ) : ?>
					<p><label><?php esc_html_e( 'Authenticator or recovery code', 'aegivorn-security' ); ?> <input name="code" autocomplete="one-time-code" maxlength="24" required></label></p>
				<?php endif; ?>
				<?php if ( $factor ) : ?>
					<button name="operation" value="disable"><?php esc_html_e( 'Disable authenticator', 'aegivorn-security' ); ?></button>
				<?php elseif ( $setup ) : ?>
					<button name="operation" value="enroll"><?php esc_html_e( 'Verify and enable authenticator', 'aegivorn-security' ); ?></button>
				<?php else : ?>
					<p><?php esc_html_e( 'Enrollment requires a code at password sign-in and disables WordPress application passwords for this account.', 'aegivorn-security' ); ?></p>
					<button name="operation" value="begin"><?php esc_html_e( 'Create setup key', 'aegivorn-security' ); ?></button>
				<?php endif; ?>
			</form>
		<?php else : ?>
			<p><?php esc_html_e( 'Authenticator enrollment requires a single-site HTTPS installation with Sodium.', 'aegivorn-security' ); ?></p>
		<?php endif; ?>
		<?php $devices = TrustedDevices::listDevices( $id ); ?>
		<h2><?php esc_html_e( 'Trusted devices', 'aegivorn-security' ); ?></h2>
		<?php if ( $devices ) : ?>
			<ul>
				<?php foreach ( $devices as $device ) : ?>
					<li><?php echo esc_html( gmdate( 'Y-m-d H:i', $device['created_at'] ) . ' → ' . gmdate( 'Y-m-d H:i', $device['expires_at'] ) ); ?></li>
				<?php endforeach; ?>
			</ul>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="aegivorn_identity"><?php wp_nonce_field( 'aegivorn_identity' ); ?>
				<button name="operation" value="revoke_trusted_devices"><?php esc_html_e( 'Revoke all trusted devices', 'aegivorn-security' ); ?></button>
			</form>
		<?php else : ?>
			<p><?php esc_html_e( 'No trusted devices are currently saved for this account.', 'aegivorn-security' ); ?></p>
		<?php endif; ?>
		</main></body></html>
		<?php
		exit;
	}
}
