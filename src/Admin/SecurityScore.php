<?php

namespace Aegivorn\Security\Admin;

use Aegivorn\Security\Core\Settings;
use Aegivorn\Security\Database\Store;
use Aegivorn\Security\Firewall\EarlyBootstrap;
use Aegivorn\Security\Scan\SiteHealthAudit;

final class SecurityScore {
	/**
	 * Compute an objective 0-100 site security posture score and top 3 actionable recommendations.
	 *
	 * @return array{score:int,grade:string,actions:array<int,array{label:string,section:string}>}
	 */
	public static function evaluate( array $settings, Store $storage ): array {
		$score   = 0;
		$actions = array();

		if ( ! empty( $settings['firewall'] ) && in_array( $settings['mode'] ?? '', array( 'balanced', 'strict' ), true ) ) {
			$score += 25;
		} else {
			$score    += 10;
			$actions[] = array(
				'label'   => __( 'Switch Firewall mode from Monitor to Balanced or Strict', 'aegivorn-security' ),
				'section' => 'firewall',
			);
		}

		if ( ! empty( $settings['authentication'] ) && ! empty( $settings['registration'] ) ) {
			$score += 15;
		} else {
			$actions[] = array(
				'label'   => __( 'Enable login rate limiting and registration protection', 'aegivorn-security' ),
				'section' => 'settings',
			);
		}

		if ( (string) ( $settings['enforce_2fa_roles'] ?? '' ) !== '' || ! empty( $settings['passkeys'] ) ) {
			$score += 15;
		} else {
			$actions[] = array(
				'label'   => __( 'Enforce 2FA for administrator accounts or enable Passkeys', 'aegivorn-security' ),
				'section' => 'settings',
			);
		}

		if ( (int) get_option( 'aegivorn_baseline', 0 ) > 0 ) {
			$score += 15;
		} else {
			$actions[] = array(
				'label'   => __( 'Run and pin an Integrity Baseline scan', 'aegivorn-security' ),
				'section' => 'scans',
			);
		}

		if ( EarlyBootstrap::status()['mu_plugin_installed'] ) {
			$score += 10;
		} else {
			$actions[] = array(
				'label'   => __( 'Install the Early Pre-Bootstrap WAF MU-Plugin', 'aegivorn-security' ),
				'section' => 'firewall',
			);
		}

		if ( function_exists( 'is_ssl' ) && is_ssl() ) {
			$score += 10;
		} else {
			$actions[] = array(
				'label'   => __( 'Enable HTTPS on your WordPress site', 'aegivorn-security' ),
				'section' => 'diagnostics',
			);
		}

		$hardening = SiteHealthAudit::hardeningChecks( $storage );
		$passed    = count( array_filter( $hardening, static fn ( array $c ): bool => $c['ok'] ) );
		$score    += (int) round( ( $passed / max( 1, count( $hardening ) ) ) * 10 );
		if ( $passed < count( $hardening ) ) {
			$actions[] = array(
				'label'   => __( 'Review WordPress hardening & file permissions in Diagnostics', 'aegivorn-security' ),
				'section' => 'diagnostics',
			);
		}

		$score = max( 0, min( 100, $score ) );
		$grade = match ( true ) {
			$score >= 90 => 'A',
			$score >= 75 => 'B',
			$score >= 55 => 'C',
			default => 'D',
		};
		return array(
			'score'   => $score,
			'grade'   => $grade,
			'actions' => array_slice( $actions, 0, 3 ),
		);
	}
}
