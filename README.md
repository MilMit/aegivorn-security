# Aegivorn Security

**Independent Protection. Complete Control.**  
*Self-hosted WordPress & WooCommerce security suite by [MilMit](https://milmit.net).*

[![Version](https://img.shields.io/badge/version-1.0.0--beta.7-blue.svg)](https://github.com/MilMit/aegivorn-security/releases/tag/v1.0.0-beta.7)
[![WordPress](https://img.shields.io/badge/WordPress-6.9%2B-21759b.svg)](https://wordpress.org/)
[![PHP](https://img.shields.io/badge/PHP-8.3%2B-777bb4.svg)](https://www.php.net/)
[![License](https://img.shields.io/badge/license-GPL--2.0--or--later-green.svg)](LICENSE)

Aegivorn Security is an offline-capable, privacy-preserving WordPress security plugin engineered to operate without mandatory cloud accounts, external scanning APIs, or third-party tracking. It ships with a 19-view Security Center (with full **English** and **Persian RTL** localization), signed local threat intelligence (`AGIP`), WP-CLI automation, and an independent offline rescue kit.

---

## Core Capabilities

| Domain | Implemented Features |
| :--- | :--- |
| **Web Application Firewall (WAF)** | • **Early Pre-Bootstrap Loader:** Optional MU-Plugin (`aegivorn-early-waf.php`) evaluating rules before WordPress core loads.<br>• **Request & Body Inspection:** Bounded path, query parameter, and opt-in `POST`/`PUT`/`PATCH` body inspection (SQLi, XSS, PHP & object injection).<br>• **Granular Modes & Shadowing:** `Monitor`, `Learning`, `Balanced`, `Strict`, `Custom`, and `Disabled` modes with per-rule shadow mode and path/rule exceptions.<br>• **Network & Country Policy:** Expiring IPv4/IPv6 CIDR + method + exact path rules, `CountryPolicy` blocking via trusted proxy headers or extensible filter, and FCrDNS search crawler verification (`CrawlerVerifier`).<br>• **Trusted Proxy Resolution:** Fail-closed client IP extraction (`X-Forwarded-For`, `CF-Connecting-IP`, `X-Real-IP`, `True-Client-IP`) restricted strictly to configured proxy CIDRs.<br>• **XML-RPC & Traffic:** Default, monitor, restricted method allowlist, and disabled XML-RPC modes; configurable traffic recording (`off`, `sampled` 25%, `full` 100%) without storing cookies or raw credentials. |
| **Authentication & Identity** | • **Brute-Force Protection:** Atomic fixed-window rate limits for login and password reset.<br>• **Multi-Factor Authentication:** Manual TOTP (RFC 6238), one-use recovery codes, email OTP, and opt-in **Trusted Devices** (30-day signed `HttpOnly` browser binding).<br>• **WebAuthn Passkeys:** Locally bundled, namespace-scoped Passkey enrollment, sign-in, and revocation on single-site HTTPS.<br>• **Account Quarantine:** Temporarily lock suspicious accounts, revoke all active `WP_Session_Tokens`, and block application passwords without deleting user content. |
| **Registration & Commerce Shield** | • **Anti-Bot Challenge:** Self-hosted **ALTCHA** v1 proof-of-work widget with a JS-free one-use email OTP fallback.<br>• **Identity Risk Scoring:** Username and email intelligence (including Persian identity samples and disposable domain checks) + signed registration honeypots.<br>• **WooCommerce Protection:** Classic Checkout and Store API submission rate limits, My Account registration guards, and **Download Protection** (`download_guard`) with rate limiting and `nosniff`/`noindex` headers. |
| **Scanning, Integrity & Repair** | • **Resource-Budgeted Scanner:** Cursor-based, lease-locked background scans (`adaptive`, `low`, `balanced`, `high` profiles) for files, database content, user accounts, secrets, and advisories.<br>• **Core & Plugin Checksums:** Official WordPress core checksums, unexpected core file detection, local SHA-256 integrity baselines, and official WordPress.org **Plugin Checksums** verification.<br>• **Safe File Repair:** Atomic **Core Repair** and **Plugin Repair** using `WP_Filesystem` after mandatory digest verification against official checksum manifests.<br>• **Encrypted Quarantine:** Authenticated-encrypted rest storage for flagged upload executables with safe atomic restore. |
| **Admin Shield & Recovery** | • **Hardening Controls:** Optional custom single-site login URL, temporary administrator lockdown, session age enforcement, password re-authentication for sensitive actions, and REST user enumeration controls.<br>• **Server Rule Previews:** Scoped Apache and Nginx rule previews for sensitive files and uploads.<br>• **Emergency Recovery:** `AEGIVORN_SAFE_MODE` constant, WP-CLI recovery commands, and standalone offline rescue CLI (`tools/rescue.php`). |
| **Threat Intelligence (AGIP)** | • **Signed Local Datasets:** Ed25519-verified `.agip` advisory/signature packs with anti-replay version floor, key rotation, and one-step rollback.<br>• **Optional Feed & Tooling:** Independent Python intelligence pipeline (`intelligence/`) and opt-in GitHub Release feed checking (`GitHubFeed`). |

---

## Requirements

* **WordPress:** `6.9` or higher
* **PHP:** `8.3` or higher (`sodium` extension recommended for TOTP, Ed25519 verification, and encrypted quarantine)
* **Database:** MySQL / MariaDB (InnoDB)
* **HTTPS:** Required for WebAuthn Passkeys and recommended for TOTP

---

## Installation

### From Release Package
1. Back up your WordPress database and files, and test on a staging environment first.
2. Download `aegivorn-security-1.0.0-beta.7.zip` from [Releases](https://github.com/MilMit/aegivorn-security/releases) (or build locally with `npm run build`).
3. In WordPress admin, go to **Plugins → Add Plugin → Upload Plugin**, upload the ZIP, and activate **Aegivorn Security**.
4. *(Recommended)* Define a dedicated 32+ byte secret key in `wp-config.php` so encrypted quarantine and TOTP records remain independent of WordPress salt rotation:
   ```php
   define( 'AEGIVORN_SECRET_KEY', 'replace-with-a-strong-32-byte-random-secret-key' );
   ```
5. Open **Aegivorn Security → Diagnostics** to verify storage and `sodium` availability. The firewall starts in **Monitor only** mode by default.

### Building from Source
```bash
composer install
npm ci --ignore-scripts
npm run build
cd dist && sha256sum -c aegivorn-security-1.0.0-beta.7.zip.sha256
```

---

## WP-CLI Reference

```bash
# Status & Diagnostics
wp aegivorn status
wp aegivorn doctor

# Scanning & Integrity
wp aegivorn scan start [files|baseline|integrity|database|users|advisories|core|core_extra|secrets]
wp aegivorn scan status
wp aegivorn scan tick
wp aegivorn scan <pause|resume|cancel> <id>
wp aegivorn scan plugin <slug>
wp aegivorn checksums refresh [--yes]
wp aegivorn checksums status

# Safe File Repair & Quarantine
wp aegivorn core repair <relative_path> [--yes]
wp aegivorn quarantine list
wp aegivorn quarantine restore <id> [--yes]

# Firewall, Early Loader & Admin Shield
wp aegivorn firewall disable [--yes]
wp aegivorn firewall early-status
wp aegivorn firewall early-install [--yes]
wp aegivorn firewall early-remove [--yes]
wp aegivorn admin-shield clear-ip-policy [--yes]
wp aegivorn admin-shield reset-login [--yes]
wp aegivorn admin-shield unlock [--yes]

# Account Quarantine & Devices
wp aegivorn account quarantined
wp aegivorn account quarantine <user_id> [--reason=<reason>] [--yes]
wp aegivorn account release <user_id> [--yes]
wp aegivorn account revoke-devices <user_id> [--yes]

# Signed Datasets & Settings
wp aegivorn signatures status
wp aegivorn signatures import <file>
wp aegivorn signatures rollback [--yes]
wp aegivorn settings export
wp aegivorn settings import <file> [--yes]
```

### Emergency Recovery
If you are locked out, either run `wp aegivorn firewall disable --yes` / `wp aegivorn admin-shield unlock --yes`, or add the following to `wp-config.php`:
```php
define( 'AEGIVORN_SAFE_MODE', true );
```

---

## Documentation

* [Installation and Recovery (English)](docs/installation.md) · [راهنمای نصب، استفاده و بازیابی (فارسی)](docs/fa.md)
* [Architecture](docs/architecture.md) · [Threat Model](docs/threat-model.md) · [Coverage & Compatibility](docs/coverage.md)
* [Feature Status Matrix](docs/feature-status.md) · [Validation & Benchmarks](docs/validation.md) · [Security Verification (ASVS)](docs/security-verification.md)
* [Admin Shield Guide (FA)](docs/admin-shield-fa.md) · [Network Resilience (FA)](docs/network-resilience-fa.md) · [Antivirus Guide (FA)](docs/antivirus-fa.md)
* [Threat Intelligence & Datasets](docs/threat-intelligence.md) · [Datasets Format](docs/datasets.md) · [GitHub Infrastructure](docs/github-infrastructure.md)
* [Developer Handoff (FA)](docs/handoff.md) · [Security Policy](SECURITY.md)

---

## License & Attribution

Licensed under the **GPL-2.0-or-later** ([LICENSE](LICENSE)).  
Bundled runtime components (scoped `lbuchs/webauthn`, local `ALTCHA` widget, Inter & Vazirmatn fonts) and their licenses are documented in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Developed and maintained by **[MilMit](https://milmit.net)**.
