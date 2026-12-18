<?php

namespace Aegivorn\Security\Admin;

use Aegivorn\Security\Core\Settings;

final class MigrationAudit {
	public static function inspect(): array {
		$installed = false;
		$active    = false;
		foreach ( get_plugins() as $file => $metadata ) {
			if ( $file !== 'wordfence/wordfence.php' && ( $metadata['TextDomain'] ?? '' ) !== 'wordfence' ) {
				continue;
			}
			$installed = true;
			$active    = $active || is_plugin_active( $file );
		}
		$prepend = trim( (string) ini_get( 'auto_prepend_file' ) );
		return array(
			'installed'        => $installed,
			'active'           => $active,
			'loader_file'      => is_file( ABSPATH . 'wordfence-waf.php' ),
			'prepend'          => match ( true ) {
				$prepend === '' || strtolower( $prepend ) === 'none' => 'none',
				strtolower( wp_basename( $prepend ) ) === 'wordfence-waf.php' => 'wordfence_name',
				default => 'other',
			},
			'aegivorn_monitor' => in_array( Settings::get()['mode'], array( 'monitor', 'learning' ), true ),
		);
	}

	public static function render(): void {
		$state   = self::inspect();
		$signals = array(
			array(
				'label'    => __( 'Installed plugin metadata', 'aegivorn-security' ),
				'detected' => $state['installed'],
				'basis'    => __( 'Verified via WordPress plugin registry', 'aegivorn-security' ),
			),
			array(
				'label'    => __( 'Active on this site or network', 'aegivorn-security' ),
				'detected' => $state['active'],
				'basis'    => __( 'Verified via WordPress active plugins', 'aegivorn-security' ),
			),
			array(
				'label'    => __( 'Standard Wordfence loader filename in the WordPress root', 'aegivorn-security' ),
				'detected' => $state['loader_file'],
				'basis'    => __( 'Inferred from file presence (wordfence-waf.php)', 'aegivorn-security' ),
			),
			array(
				'label'    => __( 'Aegivorn Monitor or Learning mode', 'aegivorn-security' ),
				'detected' => $state['aegivorn_monitor'],
				'basis'    => __( 'Verified from Aegivorn settings', 'aegivorn-security' ),
			),
		);
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Wordfence migration readiness', 'aegivorn-security' ) . '</h2><dl class="ag-site-data">';
		foreach ( $signals as $signal ) {
			$status = ( $signal['detected'] ? __( 'Detected', 'aegivorn-security' ) : __( 'Not detected', 'aegivorn-security' ) ) . ' — ' . $signal['basis'];
			echo '<dt>' . esc_html( $signal['label'] ) . '</dt><dd>' . esc_html( $status ) . '</dd>';
		}
		$prepend = match ( $state['prepend'] ) {
			'wordfence_name' => __( 'Wordfence loader filename configured (inferred from PHP ini)', 'aegivorn-security' ),
			'other' => __( 'Another prepend filename configured (inferred from PHP ini)', 'aegivorn-security' ),
			default => __( 'None configured', 'aegivorn-security' ),
		};
		echo '<dt>' . esc_html__( 'PHP auto_prepend_file', 'aegivorn-security' ) . '</dt><dd>' . esc_html( $prepend ) . '</dd></dl>';
		echo '<h3>' . esc_html__( 'Recommended 3-step migration path', 'aegivorn-security' ) . '</h3><ol>';
		echo '<li>' . esc_html__( 'Step 1 — Review current state: confirm whether Wordfence or wordfence-waf.php is still active on this host.', 'aegivorn-security' ) . '</li>';
		echo '<li>' . esc_html__( 'Step 2 — Test login, checkout and critical API routes in Monitor mode before enabling strict blocking.', 'aegivorn-security' ) . ' <a href="' . esc_url( admin_url( 'admin.php?page=aegivorn-security&section=firewall' ) ) . '">' . esc_html__( 'Open Firewall', 'aegivorn-security' ) . '</a></li>';
		echo '<li>' . esc_html__( 'Step 3 — Review recorded signals in the Event log, then switch Aegivorn to Balanced or Strict enforcement.', 'aegivorn-security' ) . ' <a href="' . esc_url( admin_url( 'admin.php?page=aegivorn-security&section=events' ) ) . '">' . esc_html__( 'Open Event log', 'aegivorn-security' ) . '</a></li>';
		echo '</ol>';
		if ( $state['active'] || $state['loader_file'] || $state['prepend'] === 'wordfence_name' ) {
			echo '<p class="aegivorn-warning">' . esc_html__( 'Review the existing firewall and PHP loader with your host. Validate login, checkout and API traffic with Aegivorn in Monitor mode before changing enforcement.', 'aegivorn-security' ) . '</p>';
		}
		echo '<p>' . esc_html__( 'A plugin or loader filename is an inventory signal. Effective firewall enforcement must be verified in the host environment.', 'aegivorn-security' ) . '</p></section>';
	}
}
