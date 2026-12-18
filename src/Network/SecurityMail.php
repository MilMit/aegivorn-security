<?php

namespace Aegivorn\Security\Network;

final class SecurityMail {
	public static function send( string|array $to, string $subject, string $message, string $code = '', string $actionUrl = '' ): bool {
		$brand    = __( 'Aegivorn Security', 'aegivorn-security' );
		$site     = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$language = str_replace( '_', '-', get_locale() );
		$dir      = is_rtl() ? 'rtl' : 'ltr';
		$align    = is_rtl() ? 'right' : 'left';
		$logo     = dirname( AEGIVORN_FILE ) . '/assets/icon-256x256.png';
		$plain    = implode( "\n\n", array_filter( array( $subject, $message, $code, $actionUrl, $brand . ' · ' . $site . ' · https://milmit.net' ), 'strlen' ) );

		ob_start();
		?>
		<!doctype html>
		<html lang="<?php echo esc_attr( $language ); ?>" dir="<?php echo esc_attr( $dir ); ?>">
		<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title><?php echo esc_html( $subject ); ?></title></head>
		<body style="margin:0;padding:0;background:#f5f2fa;color:#211832;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Tahoma,Arial,sans-serif">
		<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5f2fa">
			<tr><td align="center" style="padding:28px 12px">
				<table role="presentation" dir="<?php echo esc_attr( $dir ); ?>" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#fff;border:1px solid #e1d8ee;border-radius:16px;overflow:hidden;box-shadow:0 8px 24px rgba(48,24,72,.08);text-align:<?php echo esc_attr( $align ); ?>">
					<tr><td bgcolor="#301848" style="padding:20px 24px;color:#fff;background:linear-gradient(135deg,#2e1065 0%,#5b21b6 100%);border-radius:15px 15px 0 0">
						<table role="presentation" cellpadding="0" cellspacing="0"><tr>
							<td width="52"><img src="cid:aegivorn-icon" width="40" height="40" alt="" style="display:block;border:0;border-radius:10px"></td>
							<td style="color:#fff;font-size:17px;font-weight:bold"><?php echo esc_html( $brand ); ?></td>
						</tr></table>
					</td></tr>
					<tr><td style="padding:24px;text-align:<?php echo esc_attr( $align ); ?>;overflow-wrap:anywhere">
						<h1 style="margin:0 0 14px;font-size:21px;line-height:1.55;color:#281a3b"><?php echo esc_html( $subject ); ?></h1>
						<p style="margin:0;font-size:15px;line-height:1.85;color:#493e56"><?php echo nl2br( esc_html( $message ) ); ?></p>
						<?php if ( $code !== '' ) : ?>
							<p dir="ltr" style="margin:20px 0 0;padding:12px;text-align:center;background:#f2ecfa;border:1px solid #dfd1ef;border-radius:10px;color:#482173;font:bold 28px/1.5 monospace;letter-spacing:5px"><?php echo esc_html( $code ); ?></p>
						<?php endif; ?>
						<?php if ( $actionUrl !== '' ) : ?>
							<p style="margin:20px 0 0"><a href="<?php echo esc_url( $actionUrl ); ?>" style="display:inline-block;padding:11px 24px;background:#6125aa;border-radius:10px;color:#fff;font-weight:bold;text-decoration:none"><?php esc_html_e( 'Restore access', 'aegivorn-security' ); ?></a></p>
						<?php endif; ?>
					</td></tr>
					<tr><td style="padding:14px 24px;border-top:1px solid #ece6f3;background:#faf8fd;font-size:12px;color:#60546e">
						<?php echo esc_html( $site ); ?> · <a href="https://milmit.net" target="_blank" rel="noopener noreferrer" style="color:#6125aa;text-decoration:none;font-weight:600">milmit.net</a>
					</td></tr>
				</table>
			</td></tr>
		</table>
		</body></html>
		<?php
		$html = trim( (string) ob_get_clean() );

		// Limit the alternative body and embedded logo to this message, including during nested WordPress mail calls.
		$setAlternative = static function ( $mailer ) use ( $html, $plain, $logo ): void {
			if ( $mailer->Body === $html ) { // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- PHPMailer property.
				$mailer->AltBody = $plain; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- PHPMailer property.
				if ( is_file( $logo ) && method_exists( $mailer, 'addEmbeddedImage' ) ) {
					$mailer->addEmbeddedImage( $logo, 'aegivorn-icon', 'aegivorn-icon.png' );
				}
			}
		};
		add_action( 'phpmailer_init', $setAlternative );
		try {
			return wp_mail( $to, $subject, $html, array( 'Content-Type: text/html; charset=UTF-8' ) );
		} finally {
			remove_action( 'phpmailer_init', $setAlternative );
		}
	}
}
