<?php

namespace Aegivorn\Security\Crypto;

/**
 * Offline pure-PHP QR Code (Byte mode, ECC Level L, Versions 1-6) SVG renderer for TOTP URIs.
 */
final class QrSvg {
	private const DATA_CODEWORDS = array(
		1 => 19,
		2 => 34,
		3 => 55,
		4 => 80,
		5 => 108,
		6 => 136,
	);
	private const EC_CODEWORDS   = array(
		1 => 7,
		2 => 10,
		3 => 15,
		4 => 20,
		5 => 26,
		6 => 36,
	);
	private const ALIGN_POS      = array(
		1 => array(),
		2 => array( 6, 18 ),
		3 => array( 6, 22 ),
		4 => array( 6, 26 ),
		5 => array( 6, 30 ),
		6 => array( 6, 34 ),
	);

	public static function render( string $text, int $scale = 4 ): string {
		$bytes = strlen( $text );
		$ver   = 0;
		foreach ( self::DATA_CODEWORDS as $v => $cap ) {
			if ( $bytes + 2 <= $cap ) {
				$ver = $v;
				break;
			}
		}
		if ( $ver === 0 ) {
			return '';
		}
		$size     = 17 + ( 4 * $ver );
		$grid     = array_fill( 0, $size, array_fill( 0, $size, -1 ) );
		$reserved = array_fill( 0, $size, array_fill( 0, $size, false ) );

		self::placeFinder( $grid, $reserved, 0, 0 );
		self::placeFinder( $grid, $reserved, $size - 7, 0 );
		self::placeFinder( $grid, $reserved, 0, $size - 7 );
		self::placeAlignments( $grid, $reserved, $ver );
		self::placeTiming( $grid, $reserved, $size );
		$grid[ ( 4 * $ver ) + 9 ][8]     = 1;
		$reserved[ ( 4 * $ver ) + 9 ][8] = true;
		self::reserveFormat( $reserved, $size );

		$codewords = self::encodeData( $text, self::DATA_CODEWORDS[ $ver ], self::EC_CODEWORDS[ $ver ] );
		self::placeBits( $grid, $reserved, $codewords, $size );
		self::applyMask0( $grid, $reserved, $size );
		self::placeFormat( $grid, $size );

		$dim   = ( $size + 4 ) * $scale;
		$paths = array();
		for ( $y = 0; $y < $size; ++$y ) {
			for ( $x = 0; $x < $size; ++$x ) {
				if ( $grid[ $y ][ $x ] === 1 ) {
					$px      = ( $x + 2 ) * $scale;
					$py      = ( $y + 2 ) * $scale;
					$paths[] = 'M' . $px . ',' . $py . 'h' . $scale . 'v' . $scale . 'h-' . $scale . 'z';
				}
			}
		}
		return '<svg xmlns="http://www.w3.org/2000/svg" width="' . $dim . '" height="' . $dim . '" viewBox="0 0 ' . $dim . ' ' . $dim . '" role="img" aria-label="TOTP QR Code"><rect width="100%" height="100%" fill="#fff"/><path fill="#111" d="' . implode( '', $paths ) . '"/></svg>';
	}

	private static function placeFinder( array &$grid, array &$reserved, int $ox, int $oy ): void {
		$size = count( $grid );
		for ( $dy = -1; $dy <= 7; ++$dy ) {
			for ( $dx = -1; $dx <= 7; ++$dx ) {
				$x = $ox + $dx;
				$y = $oy + $dy;
				if ( $x < 0 || $y < 0 || $x >= $size || $y >= $size ) {
					continue;
				}
				$on                   = $dx >= 0 && $dx <= 6 && $dy >= 0 && $dy <= 6 && ( $dx === 0 || $dx === 6 || $dy === 0 || $dy === 6 || ( $dx >= 2 && $dx <= 4 && $dy >= 2 && $dy <= 4 ) );
				$grid[ $y ][ $x ]     = $on ? 1 : 0;
				$reserved[ $y ][ $x ] = true;
			}
		}
	}

	private static function placeAlignments( array &$grid, array &$reserved, int $ver ): void {
		$pos = self::ALIGN_POS[ $ver ];
		foreach ( $pos as $cy ) {
			foreach ( $pos as $cx ) {
				if ( $reserved[ $cy ][ $cx ] ) {
					continue;
				}
				for ( $dy = -2; $dy <= 2; ++$dy ) {
					for ( $dx = -2; $dx <= 2; ++$dx ) {
						$on                                 = abs( $dx ) === 2 || abs( $dy ) === 2 || ( $dx === 0 && $dy === 0 );
						$grid[ $cy + $dy ][ $cx + $dx ]     = $on ? 1 : 0;
						$reserved[ $cy + $dy ][ $cx + $dx ] = true;
					}
				}
			}
		}
	}

	private static function placeTiming( array &$grid, array &$reserved, int $size ): void {
		for ( $i = 8; $i < $size - 8; ++$i ) {
			$bit = ( $i % 2 === 0 ) ? 1 : 0;
			if ( ! $reserved[6][ $i ] ) {
				$grid[6][ $i ]     = $bit;
				$reserved[6][ $i ] = true;
			}
			if ( ! $reserved[ $i ][6] ) {
				$grid[ $i ][6]     = $bit;
				$reserved[ $i ][6] = true;
			}
		}
	}

	private static function reserveFormat( array &$reserved, int $size ): void {
		for ( $i = 0; $i < 9; ++$i ) {
			$reserved[8][ $i ] = true;
			$reserved[ $i ][8] = true;
		}
		for ( $i = 0; $i < 8; ++$i ) {
			$reserved[8][ $size - 1 - $i ] = true;
			$reserved[ $size - 1 - $i ][8] = true;
		}
	}

	private static function encodeData( string $text, int $dataCap, int $ecCount ): array {
		$bits = '0100' . str_pad( decbin( strlen( $text ) ), 8, '0', STR_PAD_LEFT );
		for ( $i = 0, $n = strlen( $text ); $i < $n; ++$i ) {
			$bits .= str_pad( decbin( ord( $text[ $i ] ) ), 8, '0', STR_PAD_LEFT );
		}
		$maxBits = $dataCap * 8;
		$bits   .= str_repeat( '0', min( 4, $maxBits - strlen( $bits ) ) );
		$padMod  = strlen( $bits ) % 8;
		if ( $padMod !== 0 ) {
			$bits .= str_repeat( '0', 8 - $padMod );
		}
		$pad = array( '11101100', '00010001' );
		$idx = 0;
		$cur = strlen( $bits );
		while ( $cur < $maxBits ) {
			$bits .= $pad[ $idx % 2 ];
			$cur  += 8;
			++$idx;
		}
		$data = array();
		foreach ( str_split( $bits, 8 ) as $byte ) {
			$data[] = (int) bindec( $byte );
		}
		$ec = self::reedSolomon( $data, $ecCount );
		return array_merge( $data, $ec );
	}

	private static function reedSolomon( array $data, int $ecCount ): array {
		$exp = array_fill( 0, 512, 0 );
		$log = array_fill( 0, 256, 0 );
		$x   = 1;
		for ( $i = 0; $i < 255; ++$i ) {
			$exp[ $i ] = $x;
			$log[ $x ] = $i;
			$x       <<= 1;
			if ( $x & 256 ) {
				$x ^= 0x11d;
			}
		}
		for ( $i = 255; $i < 512; ++$i ) {
			$exp[ $i ] = $exp[ $i - 255 ];
		}
		$gen = array( 1 );
		for ( $i = 0; $i < $ecCount; ++$i ) {
			$next = array_fill( 0, count( $gen ) + 1, 0 );
			for ( $j = 0, $gn = count( $gen ); $j < $gn; ++$j ) {
				$next[ $j ]     ^= $gen[ $j ];
				$next[ $j + 1 ] ^= $gen[ $j ] === 0 ? 0 : $exp[ ( $log[ $gen[ $j ] ] + $i ) % 255 ];
			}
			$gen = $next;
		}
		$rem = array_merge( $data, array_fill( 0, $ecCount, 0 ) );
		for ( $i = 0, $dn = count( $data ); $i < $dn; ++$i ) {
			$coef = $rem[ $i ];
			if ( $coef === 0 ) {
				continue;
			}
			$l = $log[ $coef ];
			for ( $j = 0, $gn = count( $gen ); $j < $gn; ++$j ) {
				if ( $gen[ $j ] !== 0 ) {
					$rem[ $i + $j ] ^= $exp[ ( $l + $log[ $gen[ $j ] ] ) % 255 ];
				}
			}
		}
		return array_slice( $rem, count( $data ) );
	}

	private static function placeBits( array &$grid, array $reserved, array $codewords, int $size ): void {
		$bits = '';
		foreach ( $codewords as $cw ) {
			$bits .= str_pad( decbin( $cw ), 8, '0', STR_PAD_LEFT );
		}
		$idx = 0;
		$len = strlen( $bits );
		$up  = true;
		for ( $col = $size - 1; $col > 0; $col -= 2 ) {
			if ( $col === 6 ) {
				--$col;
			}
			for ( $r = 0; $r < $size; ++$r ) {
				$y = $up ? ( $size - 1 - $r ) : $r;
				foreach ( array( $col, $col - 1 ) as $x ) {
					if ( ! $reserved[ $y ][ $x ] ) {
						$grid[ $y ][ $x ] = $idx < $len ? (int) $bits[ $idx ] : 0;
						++$idx;
					}
				}
			}
			$up = ! $up;
		}
	}

	private static function applyMask0( array &$grid, array $reserved, int $size ): void {
		for ( $y = 0; $y < $size; ++$y ) {
			for ( $x = 0; $x < $size; ++$x ) {
				if ( ! $reserved[ $y ][ $x ] && ( ( $y + $x ) % 2 === 0 ) ) {
					$grid[ $y ][ $x ] ^= 1;
				}
			}
		}
	}

	private static function placeFormat( array &$grid, int $size ): void {
		// Format string for ECC Level L (01) + Mask 0 (000) = 111011111000100.
		$fmt = '111011111000100';
		for ( $i = 0; $i < 6; ++$i ) {
			$grid[8][ $i ]             = (int) $fmt[ $i ];
			$grid[ $size - 1 - $i ][8] = (int) $fmt[ $i ];
		}
		$grid[8][7]           = (int) $fmt[6];
		$grid[ $size - 7 ][8] = (int) $fmt[6];
		$grid[8][8]           = (int) $fmt[7];
		$grid[8][ $size - 8 ] = (int) $fmt[7];
		$grid[7][8]           = (int) $fmt[8];
		$grid[8][ $size - 7 ] = (int) $fmt[8];
		for ( $i = 9; $i < 15; ++$i ) {
			$grid[ 14 - $i ][8]         = (int) $fmt[ $i ];
			$grid[8][ $size - 15 + $i ] = (int) $fmt[ $i ];
		}
	}
}
