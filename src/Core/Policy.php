<?php

namespace Aegivorn\Security\Core;

final class Policy {
	public function __construct( public readonly array $settings ) {}

	public function enabled( string $feature ): bool {
		return (bool) ( $this->settings[ $feature ] ?? false );
	}

	public function firewallDecision( int $confidence, string $rule = '' ): string {
		$mode = $this->settings['mode'];
		if ( $mode === 'disabled' || ! $this->enabled( 'firewall' ) ) {
			return 'allow';
		}
		if ( in_array( $rule, $this->settings['firewall_shadow'] ?? array(), true ) ) {
			return 'log';
		}
		if ( ! Settings::safeMode() && ( ( $mode === 'balanced' && $confidence >= 95 ) || ( $mode === 'strict' && $confidence >= 80 ) ) ) {
			return 'reject';
		}
		return 'log';
	}

	public function isFirewallException( string $path, string $rule ): bool {
		$raw = $this->settings['firewall_exceptions'] ?? '';
		if ( ! is_string( $raw ) || trim( $raw ) === '' ) {
			return false;
		}
		foreach ( preg_split( '/\R+/', $raw, -1, PREG_SPLIT_NO_EMPTY ) ?: array() as $entry ) {
			[$entryPath, $entryRule] = array_pad( explode( '|', trim( $entry ), 2 ), 2, '' );
			if ( $entryPath === $path && ( $entryRule === '' || $entryRule === $rule ) ) {
				return true;
			}
		}
		return false;
	}

	public function enforceControls(): bool {
		return ! Settings::safeMode() && in_array( $this->settings['mode'], array( 'balanced', 'strict', 'custom' ), true );
	}
}
