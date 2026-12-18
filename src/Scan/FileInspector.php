<?php

namespace Aegivorn\Security\Scan;

use Aegivorn\Security\Modules\UploadGuard;

final class FileInspector {
	public const MAX_FILE          = 8388608;
	private const PREFIX           = 262144;
	private const PHP_PREFIX       = 32768;
	private const MEDIA_EXTENSIONS = array( 'jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'ico', 'bmp', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'mp4', 'webm', 'mp3', 'wav', 'ogg', 'pdf' );

	public static function path( string $root, string $relative ): ?string {
		if ( $relative === '' || strlen( $relative ) > 1024 || preg_match( '~(?:^|/)(?:\.{1,2}|)(?:/|$)|[\x00-\x1f\x7f\\\\:]~D', $relative ) ) {
			return null;
		}
		$current = $root;
		foreach ( explode( '/', $relative ) as $segment ) {
			$current .= '/' . $segment;
			clearstatcache( true, $current );
			if ( is_link( $current ) ) {
				return null;
			}
		}
		return $current;
	}

	public static function looksLikeUploadExecutable( string $relative ): bool {
		if ( ! preg_match( UploadGuard::EXECUTABLE, basename( $relative ) ) ) {
			return false;
		}
		if ( ! function_exists( 'wp_get_upload_dir' ) ) {
			return str_starts_with( $relative, 'wp-content/uploads/' );
		}
		$upload = wp_get_upload_dir();
		$base   = realpath( $upload['basedir'] );
		$root   = realpath( ABSPATH );
		return is_string( $base ) && is_string( $root )
			&& str_starts_with( $root . '/' . $relative, wp_normalize_path( $base ) . '/' );
	}

	public static function open( string $root, string $relative ) {
		$path = self::path( $root, $relative );
		if ( $path === null || ! is_file( $path ) || ! is_readable( $path ) ) {
			return false;
		}
		$before = lstat( $path );
		$handle = fopen( $path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- A local stream permits inode verification and bounded reads.
		if ( ! is_resource( $handle ) ) {
			return false;
		}
		$after = fstat( $handle );
		if ( ! $before || ! $after || $before['ino'] !== $after['ino'] || $before['dev'] !== $after['dev'] || ( $after['mode'] & 0170000 ) !== 0100000 ||
			realpath( $path ) !== $path ) {
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the verified read-only stream.
			return false;
		}
		return $handle;
	}

	public function review( string $root, string $relative, array $signatures, bool $scanMedia = false ): array {
		$handle = self::open( $root, $relative );
		if ( $handle === false ) {
			return array( 'Unreadable', '', array( 'reason' => 'path_unavailable' ) );
		}
		try {
			$info = fstat( $handle );
			if ( ! $info ) {
				return array( 'Unreadable', '', array( 'reason' => 'file_metadata_unavailable' ) );
			}
			$details = array(
				'bytes' => $info['size'],
				'mtime' => $info['mtime'],
				'owner' => $info['uid'],
				'mode'  => decoct( $info['mode'] & 0777 ),
			);
			$ext     = strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) );
			if ( ! $scanMedia && in_array( $ext, self::MEDIA_EXTENSIONS, true ) && ! self::looksLikeUploadExecutable( $relative ) ) {
				$head      = fread( $handle, 2048 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Inspect only the media file header for embedded PHP tags.
				$isFont    = in_array( $ext, array( 'woff', 'woff2', 'ttf', 'otf', 'eot' ), true );
				$hasPhpTag = is_string( $head ) && ( stripos( $head, '<?php' ) !== false || ( ! $isFont && str_contains( $head, '<?=' ) ) );
				if ( $hasPhpTag ) {
					return array( 'Suspicious', hash( 'sha256', $head ), $details + array( 'reason' => 'polyglot_media_header' ) );
				}
				return array( 'Recorded', '', $details + array( 'media_fast_skip' => true ) );
			}
			if ( ! $scanMedia && in_array( $ext, array( 'map', 'po', 'mo', 'pot', 'txt', 'md', 'csv', 'xml', 'json', 'css', 'scss', 'less' ), true ) && ! self::looksLikeUploadExecutable( $relative ) ) {
				return array( 'Recorded', '', $details + array( 'static_fast_skip' => true ) );
			}
			if ( $info['size'] > self::MAX_FILE ) {
				return array( 'Not Scanned', '', $details + array( 'reason' => 'file_budget' ) );
			}
			$context = hash_init( 'sha256' );
			$sample  = '';
			$read    = 0;
			while ( ! feof( $handle ) && $read <= self::MAX_FILE ) {
				$chunk = fread( $handle, 65536 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Bound local file reads to a fixed chunk.
				if ( $chunk === false || ( $chunk === '' && ! feof( $handle ) ) ) {
					return array( 'Unreadable', '', $details + array( 'reason' => 'read_failed' ) );
				}
				$read += strlen( $chunk );
				hash_update( $context, $chunk );
				if ( strlen( $sample ) < self::PREFIX ) {
					$sample .= substr( $chunk, 0, self::PREFIX - strlen( $sample ) );
				}
			}
			$after = fstat( $handle );
			if ( ! $after || $read > self::MAX_FILE || $read !== $info['size'] || $after['mtime'] !== $info['mtime'] || $after['ctime'] !== $info['ctime'] ) {
				return array( 'Not Scanned', '', $details + array( 'reason' => 'changed_during_scan' ) );
			}
			$hash      = hash_final( $context );
			$extension = strtolower( pathinfo( $relative, PATHINFO_EXTENSION ) );
			$isPhpExt  = in_array( $extension, array( 'php', 'phtml', 'inc', 'pht', 'php5', 'php7', 'php8', 'phar' ), true ) || str_ends_with( $relative, '.htaccess' );
			$php       = $isPhpExt && str_contains( $sample, '<?' );
			$inspect   = $php ||
				in_array( $extension, array( 'php', 'phtml', 'inc', 'pht', 'js', 'html', 'htm', 'svg', 'xml', 'json' ), true );

			$evidence = array();
			$class    = 'Review Content';
			if ( isset( $signatures[ $hash ] ) ) {
				$evidence['signature'] = array(
					'reason'     => $signatures[ $hash ],
					'confidence' => 'exact hash',
				);
				$class                 = 'Matched Hash';
			}
			if ( self::looksLikeUploadExecutable( $relative ) && ! ( basename( $relative ) === 'index.php' && self::inertIndex( $sample ) ) ) {
				$evidence['uploads'] = array(
					'reason'     => 'executable_in_uploads',
					'confidence' => 'medium',
				);
			}
			if ( $php && self::phpIndicators( $sample ) ) {
				$evidence['php_tokens'] = array(
					'reason'     => 'php_behavior_combination',
					'confidence' => 'medium',
					'snippet'    => self::excerpt( $sample, '/(?:eval|assert|create_function|system|shell_exec|passthru|proc_open|exec|base64_decode|gzinflate|str_rot13)\s*\(/i' ),
				);
			}
			if ( $inspect && self::htmlIndicators( $sample ) ) {
				$evidence['markup'] = array(
					'reason'     => 'hidden_remote_frame',
					'confidence' => 'low',
					'snippet'    => self::excerpt( $sample, '/<iframe[^>]+src\s*=|display\s*:\s*none|visibility\s*:\s*hidden/i' ),
				);
			}
			if ( $class !== 'Matched Hash' && $evidence ) {
				$class = 'Suspicious';
			}
			$decoded = $php ? EncodedContent::inspect( $sample ) : null;
			if ( $decoded !== null ) {
				$evidence['encoded_content'] = $decoded;
			}
			$media = MediaInspector::inspect( $extension, $sample );
			if ( $media !== null ) {
				$evidence['media'] = $media;
			}
			if ( $extension === 'zip' ) {
				$zipIssue = self::zipIndicators( $root . '/' . $relative );
				if ( $zipIssue !== null ) {
					$evidence['archive'] = $zipIssue;
					if ( $class !== 'Matched Hash' ) {
						$class = 'Suspicious';
					}
				}
			}
			if ( $evidence ) {
				return array( $class, $hash, $details + reset( $evidence ) + array( 'indicators' => $evidence ) );
			}
			if ( $php && $read > self::PHP_PREFIX ) {
				return array( 'Hash Only', $hash, $details + array( 'reason' => 'partial_php_analysis' ) );
			}
			return array( $inspect && $read <= self::PREFIX ? 'No Match' : 'Hash Only', $hash, $details );
		} finally {
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the verified read-only stream.
		}
	}

	private static function excerpt( string $sample, string $pattern ): string {
		if ( preg_match( $pattern, $sample, $m, PREG_OFFSET_CAPTURE ) !== 1 ) {
			return '';
		}
		$pos = max( 0, (int) $m[0][1] - 30 );
		$raw = substr( $sample, $pos, 160 );
		return trim( preg_replace( '/\s+/', ' ', $raw ) ?? $raw );
	}

	public static function inertIndex( string $content ): bool {
		return in_array( trim( $content ), array( '', '<?php', "<?php\n// Silence is golden.", "<?php\r\n// Silence is golden." ), true );
	}

	public static function phpIndicators( string $content ): bool {
		$content = substr( $content, 0, self::PHP_PREFIX );
		if ( ! str_contains( $content, '<?' ) ) {
			return false;
		}
		// Classic webshell / dynamic superglobal execution patterns.
		if ( preg_match( '/\b(?:assert|eval)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)\b|\$_(?:POST|GET|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(/i', $content ) ) {
			return true;
		}
		if ( preg_match( '/\bpreg_replace\s*\(\s*["\x27][^"\x27]*\/e["\x27]/i', $content ) ) {
			return true;
		}
		if ( ! preg_match( '/\b(?:base64_decode|gzinflate|gzuncompress|str_rot13)\b/i', $content ) ) {
			return false;
		}
		$execution = false;
		$encoded   = false;
		foreach ( token_get_all( $content ) as $token ) {
			if ( ! is_array( $token ) ) {
				continue;
			}
			$execution = $execution || $token[0] === T_EVAL || ( $token[0] === T_STRING && in_array( strtolower( $token[1] ), array( 'system', 'shell_exec', 'passthru', 'exec', 'assert' ), true ) );
			$encoded   = $encoded || ( $token[0] === T_STRING && in_array( strtolower( $token[1] ), array( 'base64_decode', 'gzinflate', 'gzuncompress', 'str_rot13' ), true ) );
			if ( $execution && $encoded ) {
				return true;
			}
		}
		return false;
	}

	public static function htmlIndicators( string $content ): bool {
		if ( preg_match( '~<iframe\b(?=[^>]{0,800}\bsrc\s*=\s*["\x27]https?://)(?=[^>]{0,800}(?:display\s*:\s*none|visibility\s*:\s*hidden|\bhidden\b))[^>]{0,800}>~i', $content ) ) {
			return true;
		}
		// Classic hidden SEO spam block with external links.
		$prefix = substr( $content, 0, 16384 );
		if ( preg_match( '~<(?:div|p|span)\b[^>]{0,300}(?:display\s*:\s*none|left\s*:\s*-\d{4,}px|visibility\s*:\s*hidden)[^>]{0,300}>.*?<a\b[^>]{0,200}\bhref\s*=\s*["\x27]https?://~is', $prefix ) ) {
			return true;
		}
		return false;
	}

	public static function zipIndicators( string $filePath ): ?array {
		if ( ! class_exists( '\ZipArchive' ) || ! is_file( $filePath ) || is_link( $filePath ) ) {
			return null;
		}
		$zip = new \ZipArchive();
		if ( $zip->open( $filePath ) !== true ) {
			return null;
		}
		try {
			$limit = min( 200, $zip->count() );
			for ( $i = 0; $i < $limit; ++$i ) {
				$name = $zip->getNameIndex( $i );
				if ( ! is_string( $name ) ) {
					continue;
				}
				if ( str_contains( $name, '..' ) || str_starts_with( $name, '/' ) ) {
					return array(
						'reason'     => 'zip_path_traversal',
						'confidence' => 'high',
					);
				}
				if ( preg_match( '/\.(?:php[0-9]?|phtml|phar|pht)$/i', $name ) && preg_match( '/(?:^|\/)(?:wso|c99|r57|b374k|shell|backdoor)[^\/]*\.php/i', $name ) ) {
					return array(
						'reason'     => 'zip_suspicious_php',
						'confidence' => 'medium',
					);
				}
			}
			return null;
		} finally {
			$zip->close();
		}
	}
}
