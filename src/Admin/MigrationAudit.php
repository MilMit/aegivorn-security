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
		$state  = self::inspect();
		$labels = array(
			__( 'Installed plugin metadata', 'aegivorn-security' ) => $state['installed'],
			__( 'Active on this site or network', 'aegivorn-security' ) => $state['active'],
			__( 'Standard Wordfence loader filename in the WordPress root', 'aegivorn-security' ) => $state['loader_file'],
			__( 'Aegivorn Monitor or Learning mode', 'aegivorn-security' ) => $state['aegivorn_monitor'],
		);
		echo '<section class="ag-panel"><h2>' . esc_html__( 'Wordfence migration readiness', 'aegivorn-security' ) . '</h2><dl class="ag-site-data">';
		foreach ( $labels as $label => $detected ) {
			echo '<dt>' . esc_html( $label ) . '</dt><dd>' . esc_html( $detected ? __( 'Detected', 'aegivorn-security' ) : __( 'Not detected', 'aegivorn-security' ) ) . '</dd>';
		}
		$prepend = match ( $state['prepend'] ) {
			'wordfence_name' => __( 'Wordfence loader filename configured', 'aegivorn-security' ),
			'other' => __( 'Another prepend filename configured', 'aegivorn-security' ),
			default => __( 'None configured', 'aegivorn-security' ),
		};
		echo '<dt>' . esc_html__( 'PHP auto_prepend_file', 'aegivorn-security' ) . '</dt><dd>' . esc_html( $prepend ) . '</dd></dl>';
		if ( $state['active'] || $state['loader_file'] || $state['prepend'] === 'wordfence_name' ) {
			echo '<p>' . esc_html__( 'Review the existing firewall and PHP loader with your host. Validate login, checkout and API traffic with Aegivorn in Monitor mode before changing enforcement.', 'aegivorn-security' ) . '</p>';
		}
		echo '<p>' . esc_html__( 'A plugin or loader filename is an inventory signal. Effective firewall enforcement must be verified in the host environment.', 'aegivorn-security' ) . '</p></section>';
	}
}
