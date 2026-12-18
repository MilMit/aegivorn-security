<?php

namespace Aegivorn\Security\Network;

use Aegivorn\Security\Database\Store;

final class AlertDelivery {
	public const OPTION = 'aegivorn_alert_delivery';

	public function __construct( private readonly Store $storage ) {}

	public static function sendWebhook( string $url, array $payload ): bool {
		if ( ! str_starts_with( $url, 'https://' ) || filter_var( $url, FILTER_VALIDATE_URL ) === false || ! function_exists( 'wp_safe_remote_post' ) ) {
			return false;
		}
		$body = wp_json_encode( $payload );
		if ( ! is_string( $body ) ) {
			return false;
		}
		$response = wp_safe_remote_post(
			$url,
			array(
				'timeout'     => 5,
				'redirection' => 0,
				'headers'     => array( 'Content-Type' => 'application/json; charset=utf-8' ),
				'body'        => $body,
			)
		);
		$status   = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
		return $status >= 200 && $status < 300;
	}

	/**
	 * Dispatches structured security alerts to Slack, Discord, Telegram, Bale, or custom SIEM webhooks.
	 */
	public static function dispatchChannels( string $title, string $message, string $severity = 'high', array $settings = array() ): void {
		if ( empty( $settings ) ) {
			$settings = \Aegivorn\Security\Core\Settings::get();
		}
		$panelUrl = function_exists( 'admin_url' ) ? admin_url( 'admin.php?page=aegivorn-security' ) : '';
		$text     = sprintf( "[Aegivorn %s] %s\n%s\n%s", strtoupper( $severity ), $title, $message, $panelUrl );

		$slackUrl = trim( (string) ( $settings['webhook_slack_url'] ?? '' ) );
		if ( $slackUrl !== '' ) {
			self::sendWebhook( $slackUrl, array( 'text' => $text ) );
		}

		$discordUrl = trim( (string) ( $settings['webhook_discord_url'] ?? '' ) );
		if ( $discordUrl !== '' ) {
			self::sendWebhook( $discordUrl, array( 'content' => $text ) );
		}

		$tgToken = trim( (string) ( $settings['webhook_telegram_token'] ?? '' ) );
		$tgChat  = trim( (string) ( $settings['webhook_telegram_chat_id'] ?? '' ) );
		if ( $tgToken !== '' && $tgChat !== '' && function_exists( 'wp_remote_post' ) ) {
			wp_remote_post(
				'https://api.telegram.org/bot' . rawurlencode( $tgToken ) . '/sendMessage',
				array(
					'timeout'  => 4,
					'blocking' => false,
					'body'     => array(
						'chat_id'      => $tgChat,
						'text'         => $text,
						'reply_markup' => wp_json_encode(
							array(
								'inline_keyboard' => array(
									array(
										array(
											'text' => 'Open Aegivorn Security',
											'url'  => $panelUrl,
										),
									),
								),
							)
						),
					),
				)
			);
		}

		$baleToken = trim( (string) ( $settings['webhook_bale_token'] ?? '' ) );
		$baleChat  = trim( (string) ( $settings['webhook_bale_chat_id'] ?? '' ) );
		if ( $baleToken !== '' && $baleChat !== '' && function_exists( 'wp_remote_post' ) ) {
			wp_remote_post(
				'https://tapi.bale.ai/bot' . rawurlencode( $baleToken ) . '/sendMessage',
				array(
					'timeout'  => 4,
					'blocking' => false,
					'body'     => array(
						'chat_id'      => $baleChat,
						'text'         => $text,
						'reply_markup' => wp_json_encode(
							array(
								'inline_keyboard' => array(
									array(
										array(
											'text' => 'Open Aegivorn Security',
											'url'  => $panelUrl,
										),
									),
								),
							)
						),
					),
				)
			);
		}
	}

	public static function recipients( array $settings ): array {
		$extra = array_filter( explode( ',', (string) ( $settings['alert_emails'] ?? '' ) ), static fn ( string $e ): bool => filter_var( $e, FILTER_VALIDATE_EMAIL ) !== false );
		if ( $extra ) {
			return array_values( $extra );
		}
		$admin = (string) get_option( 'admin_email' );
		return $admin !== '' ? array( $admin ) : array();
	}

	public static function canSendHourly( array $settings ): bool {
		if ( ! function_exists( 'get_transient' ) ) {
			return true;
		}
		$max   = max( 1, min( 100, (int) ( $settings['alert_max_hourly'] ?? 10 ) ) );
		$count = (int) get_transient( 'aegivorn_hourly_alerts' );
		if ( $count >= $max ) {
			return false;
		}
		set_transient( 'aegivorn_hourly_alerts', $count + 1, HOUR_IN_SECONDS );
		return true;
	}

	public static function state(): array {
		$saved = get_option( self::OPTION, array() );
		return is_array( $saved ) ? $saved : array();
	}

	public function run( int $now ): void {
		$this->storage->synchronized(
			'alert-delivery',
			function () use ( $now ): void {
				$state = self::state();
				if ( ( $state['status'] ?? '' ) !== 'pending' ) {
					$state = $this->queue( $now, (int) ( $state['end'] ?? 0 ) );
				}
				if ( ! $state ) {
					return;
				}
				if ( $state['end'] <= $now - DAY_IN_SECONDS || $state['tries'] >= 3 ) {
					$state['status'] = $state['tries'] >= 3 ? 'failed' : 'expired';
					update_option( self::OPTION, $state, false );
					return;
				}
				if ( ChecksumRefresh::mode() !== 'wordpress' || $state['next'] > $now ) {
					return;
				}

				++$state['tries'];
				$state['next'] = $now + HOUR_IN_SECONDS * ( 2 ** ( $state['tries'] - 1 ) );
				if ( ! update_option( self::OPTION, $state, false ) ) {
					return;
				}
				$settings = \Aegivorn\Security\Core\Settings::get();
				$sent     = self::canSendHourly( $settings ) && SecurityMail::send(
					self::recipients( $settings ),
					__( 'Aegivorn critical security activity', 'aegivorn-security' ),
					sprintf(
						/* translators: %1$s: number of security events, %2$s and %3$s: UTC period boundaries. */
						__( '%1$s critical events from %2$s to %3$s. Sign in to Aegivorn Security Center to review them.', 'aegivorn-security' ),
						number_format_i18n( $state['count'] ),
						gmdate( DATE_ATOM, $state['start'] ),
						gmdate( DATE_ATOM, $state['end'] )
					)
				);
				if ( $sent || $state['tries'] >= 3 ) {
					$state['status'] = $sent ? 'accepted' : 'failed';
					update_option( self::OPTION, $state, false );
				}
				if ( $sent ) {
					update_option( 'aegivorn_last_alert', $state['end'], false );
				}
			}
		);
	}

	public function sendWeeklyDigest( int $now, array $settings ): void {
		if ( empty( $settings['weekly_digest'] ) || ChecksumRefresh::mode() !== 'wordpress' ) {
			return;
		}
		$last = (int) get_option( 'aegivorn_last_weekly_digest', 0 );
		if ( $now - $last < 7 * DAY_IN_SECONDS ) {
			return;
		}
		$since   = $now - 7 * DAY_IN_SECONDS;
		$db      = $this->storage->db;
		$events  = $this->storage->table( 'events' );
		$total   = (int) $db->get_var( $db->prepare( 'SELECT COUNT(*) FROM %i WHERE created >= %d', $events, $since ) );
		$blocked = (int) $db->get_var( $db->prepare( "SELECT COUNT(*) FROM %i WHERE created >= %d AND outcome IN ('block','reject','quarantine','spam')", $events, $since ) );
		$failed  = (int) $db->get_var( $db->prepare( "SELECT COUNT(*) FROM %i WHERE created >= %d AND reason='login_failed'", $events, $since ) );
		$subject = sprintf(
			/* translators: %s: site name. */
			__( '[%s] Aegivorn weekly security digest', 'aegivorn-security' ),
			get_bloginfo( 'name' )
		);
		$summary = sprintf(
			/* translators: 1: total events, 2: blocked actions, 3: failed logins. */
			__( 'Weekly summary (last 7 days): %1$s total events, %2$s blocked/quarantined actions, %3$s failed login attempts.', 'aegivorn-security' ),
			number_format_i18n( $total ),
			number_format_i18n( $blocked ),
			number_format_i18n( $failed )
		);
		SecurityMail::send( self::recipients( $settings ), $subject, $summary );
		$webhook = is_string( $settings['alert_webhook_url'] ?? null ) ? $settings['alert_webhook_url'] : '';
		if ( $webhook !== '' ) {
			self::sendWebhook(
				$webhook,
				array(
					'type'    => 'weekly_digest',
					'site'    => home_url(),
					'total'   => $total,
					'blocked' => $blocked,
					'failed'  => $failed,
					'text'    => $summary,
				)
			);
		}
		update_option( 'aegivorn_last_weekly_digest', $now, false );
	}

	private function queue( int $now, int $previousEnd ): array {
		$start = max( $now - DAY_IN_SECONDS, $previousEnd, (int) get_option( 'aegivorn_last_alert' ) );
		$db    = $this->storage->db;
		$count = (int) $db->get_var(
			$db->prepare(
				"SELECT COUNT(*) FROM %i WHERE severity='critical' AND created >= %d AND created < %d",
				$this->storage->table( 'events' ),
				$start,
				$now
			)
		);
		if ( $count === 0 ) {
			return array();
		}
		$state = array(
			'status' => 'pending',
			'start'  => $start,
			'end'    => $now,
			'count'  => $count,
			'tries'  => 0,
			'next'   => $now,
		);
		return update_option( self::OPTION, $state, false ) ? $state : array();
	}
}
