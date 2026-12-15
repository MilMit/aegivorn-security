<?php

namespace Aegivorn\Security\Scan;

final class SecretInspector {
	private const SAMPLE = 65536;

	public static function review( string $root, string $relative ): array {
		$name      = strtolower( basename( $relative ) );
		$extension = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
		$types     = array();
		if ( $name === '.git' || $name === '.svn' ) {
			return self::finding( array( 'version_control_metadata' ), false );
		}
		if ( preg_match( '~\A(?:\.env(?:\.[a-z0-9_-]+)*|wp-config\.php(?:[.\x7e].*)?|debug\.log|error_log|\.htpasswd)\z~D', $name ) ) {
			$types[] = 'sensitive_filename';
		}
		if ( preg_match( '~\.(?:sql(?:\.gz)?|dump|key|pem|pfx|p12)\z~D', $name ) ) {
			$types[] = 'credential_or_database_artifact';
		}
		$inspect = in_array( $extension, array( 'php', 'inc', 'phtml', 'ini', 'env', 'conf', 'json', 'yml', 'yaml', 'txt', 'pem', 'key' ), true ) || str_starts_with( $name, '.env.' );
		if ( ! $inspect ) {
			return $types ? self::finding( $types, false ) : array( 'Outside Scope', '', array( 'reason' => 'outside_secret_scan_content_scope' ) );
		}
		$handle = FileInspector::open( $root, $relative );
		if ( ! is_resource( $handle ) ) {
			return array( 'Unreadable', '', array( 'reason' => 'path_unavailable' ) );
		}
		try {
			$before = fstat( $handle );
			$sample = stream_get_contents( $handle, self::SAMPLE + 1 );
			$after  = fstat( $handle );
			if ( $sample === false || $before === false || $after === false || $before['size'] !== $after['size'] ||
				$before['mtime'] !== $after['mtime'] || $before['ctime'] !== $after['ctime'] || strlen( $sample ) !== min( self::SAMPLE + 1, $before['size'] ) ) {
				return array( 'Not Scanned', '', array( 'reason' => 'secret_sample_unavailable' ) );
			}
			$partial = strlen( $sample ) > self::SAMPLE;
			$types   = array_merge( $types, self::signals( substr( $sample, 0, self::SAMPLE ) ) );
			if ( $types ) {
				return self::finding( $types, $partial );
			}
			return $partial
				? array( 'Not Scanned', '', array( 'reason' => 'secret_sample_limit' ) )
				: array( 'No Match', '', array() );
		} finally {
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the verified read-only stream.
		}
	}

	private static function finding( array $types, bool $partial ): array {
		return array(
			'Sensitive Data Review',
			'',
			array(
				'reason'             => 'sensitive_data_indicator',
				'indicator_types'    => $types,
				'confidence'         => in_array( 'private_key_block', $types, true ) ? 'medium' : 'low',
				'exposure'           => 'public_access_unverified',
				'partial_sample'     => $partial,
				'recommended_action' => 'verify_file_access_and_review_credential_rotation',
			),
		);
	}

	private static function signals( string $sample ): array {
		$types = array();
		if ( preg_match( '~(?:\A|\n)-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/]{16}~D', $sample ) ) {
			$types[] = 'private_key_block';
		}
		if ( preg_match( '~(?:\A|\n)\h*(?:export\h+)?(?:[A-Z0-9]+_)*(?:API_KEY|ACCESS_TOKEN|BOT_TOKEN|SECRET_KEY|DB_PASSWORD|SMTP_PASSWORD)\h*=\h*["\x27]?(?!example|placeholder|change_me|your_|\$)[^\s"\x27\r\n#]{8,}~iD', $sample ) ||
			preg_match( '~\bdefine\h*\(\h*["\x27](?:DB_PASSWORD|SMTP_PASSWORD|[A-Z0-9_]*(?:API_KEY|ACCESS_TOKEN|BOT_TOKEN))["\x27]\h*,\h*["\x27](?!example|placeholder|change_me|your_|password_here)[^"\x27\r\n]{8,}["\x27]~iD', $sample ) ) {
			$types[] = 'literal_credential_assignment';
		}
		return $types;
	}
}
