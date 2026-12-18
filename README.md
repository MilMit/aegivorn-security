# Aegivorn Security

**Independent protection. Complete control.**

Aegivorn Security is a self-hosted security plugin for WordPress and WooCommerce. Its firewall, monitoring, scanning, and account protection features run on your site, with no required cloud account, remote scanner, or third-party tracking.

[![Build](https://github.com/MilMit/aegivorn-security/actions/workflows/plugin-build.yml/badge.svg?branch=main)](https://github.com/MilMit/aegivorn-security/actions/workflows/plugin-build.yml)
[![Integration tests](https://github.com/MilMit/aegivorn-security/actions/workflows/plugin-tests.yml/badge.svg?branch=main)](https://github.com/MilMit/aegivorn-security/actions/workflows/plugin-tests.yml)
[![CodeQL](https://github.com/MilMit/aegivorn-security/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/MilMit/aegivorn-security/actions/workflows/codeql.yml)
[![Latest release](https://img.shields.io/github/v/release/MilMit/aegivorn-security?display_name=tag)](https://github.com/MilMit/aegivorn-security/releases)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/License-GPL--2.0--or--later-blue.svg)](LICENSE)

## At a glance

- **Firewall:** request inspection, configurable enforcement modes, network rules, trusted proxy handling, XML-RPC controls, and optional early loading.
- **Account security:** login rate limits, TOTP and email codes, recovery codes, trusted devices, passkeys, and account quarantine.
- **Registration and WooCommerce:** self-hosted bot challenges, registration checks, checkout rate limits, and download protection.
- **Monitoring and response:** event and traffic logs, scheduled scans, integrity checks, verified repair, and encrypted quarantine.
- **Recovery and automation:** WP-CLI commands, an optional early firewall loader, safe mode, and an offline rescue utility.
- **Local threat data:** signed AGIP datasets with signature verification and rollback controls.
- **English and Persian:** translated admin screens, including Persian right-to-left layouts.

See the [feature status matrix](docs/feature-status.md) and [coverage notes](docs/coverage.md) for implementation details and known limits.

## Requirements

| Component | Requirement |
| --- | --- |
| WordPress | 6.9 or later |
| PHP | 8.3 or later |
| Database | MySQL or MariaDB with InnoDB |
| PHP extension | `sodium` recommended for cryptographic features |
| HTTPS | Required for passkeys; recommended for all sites |

## Install

1. Back up the site and database. Install and configure the plugin on a staging site first.
2. Download the ZIP from [GitHub Releases](https://github.com/MilMit/aegivorn-security/releases).
3. In WordPress, open **Plugins → Add Plugin → Upload Plugin**, select the ZIP, then activate **Aegivorn Security**.
4. Open **Aegivorn Security → Diagnostics** and review the storage and PHP extension checks.
5. Review the firewall mode before enabling enforcement. The default mode is **Monitor**.

For production sites, configure a dedicated secret in `wp-config.php` to keep encrypted plugin data independent of WordPress salt changes:

```php
define( 'AEGIVORN_SECRET_KEY', 'replace-with-a-unique-random-secret' );
```

Use a randomly generated secret of at least 32 bytes. Keep it private and back it up securely; changing it can make existing encrypted data unavailable.

## Build from source

Requires Composer, Node.js, and npm. From the repository root:

```bash
composer install
npm ci --ignore-scripts
npm run build
```

The distributable ZIP and its checksum are written to `dist/`. Verify the archive with:

```bash
cd dist
sha256sum -c aegivorn-security-1.0.0.zip.sha256
```

## WP-CLI

```bash
wp aegivorn status
wp aegivorn doctor
wp aegivorn scan start files
wp aegivorn scan status
wp aegivorn checksums status
wp aegivorn quarantine list
```

Run `wp aegivorn --help` for the full command list. Commands that change settings or repair files may require confirmation; review the [installation and recovery guide](docs/installation.md) before using them on a production site.

### Emergency recovery

If an admin setting blocks access, use WP-CLI where available:

```bash
wp aegivorn firewall disable --yes
wp aegivorn admin-shield unlock --yes
```

Alternatively, temporarily add this to `wp-config.php` and remove it after recovery:

```php
define( 'AEGIVORN_SAFE_MODE', true );
```

## Documentation

- [Install, configure, and recover (English)](docs/installation.md)
- [راهنمای نصب، پیکربندی و بازیابی (فارسی)](docs/fa.md)
- [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Feature status](docs/feature-status.md)
- [Compatibility and coverage](docs/coverage.md) · [Validation notes](docs/validation.md) · [Security verification](docs/security-verification.md)
- [Threat intelligence](docs/threat-intelligence.md) · [AGIP dataset format](docs/datasets.md)
- [Security policy](SECURITY.md) · [Third-party notices](THIRD-PARTY-NOTICES.md)

## Security reports

Please do not publish exploitable vulnerability details in a public issue. Follow the private reporting instructions in [SECURITY.md](SECURITY.md).

## License

Aegivorn Security is licensed under [GPL-2.0-or-later](LICENSE). Third-party runtime components and their licenses are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Maintained by [MilMit](https://milmit.net).
