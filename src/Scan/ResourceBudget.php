<?php

namespace Aegivorn\Security\Scan;

final class ResourceBudget {
	public const PROFILES = array( 'adaptive', 'low', 'balanced', 'high' );

	public function __construct( private readonly string $profile, private readonly ?int $headroom, private readonly int $previous_ms = 0, private readonly bool $interactive = false ) {}

	public static function runtime( string $profile, int $previousMs = 0, bool $interactive = false ): self {
		$limit    = ini_parse_quantity( (string) ini_get( 'memory_limit' ) );
		$headroom = $limit > 0 ? max( 0, $limit - memory_get_usage() ) : null;
		return new self( $profile, $headroom, $previousMs, $interactive );
	}

	public function hasMemory(): bool {
		return $this->headroom === null || $this->headroom >= 24 * 1024 * 1024;
	}

	private function constrained(): bool {
		return ( $this->headroom !== null && $this->headroom < 64 * 1024 * 1024 ) ||
			( $this->profile === 'adaptive' && $this->previous_ms >= 1100 );
	}

	public function size( int $base ): int {
		if ( $this->profile === 'low' || $this->constrained() ) {
			return max( 4, intdiv( $base, 2 ) );
		}
		return $this->profile === 'high' ? (int) ( 1.5 * $base ) : $base;
	}

	public function seconds(): float {
		if ( $this->interactive ) {
			return $this->profile === 'low' || $this->constrained() ? 0.8 : 1.2;
		}
		return $this->profile === 'low' || $this->constrained() ? 0.6 : 1.0;
	}

	public function delay(): int {
		return $this->profile === 'low' || $this->constrained() ? 15 : 5;
	}
}
