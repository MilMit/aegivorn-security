# Third-party notices

## WebAuthn

Aegivorn includes Lukas Buchs's MIT-licensed WebAuthn library 2.2.0. The scoped runtime copy is under `src/ThirdParty/WebAuthn`. The adaptation isolates its PHP namespace, uses the plugin's autoloader and retains the none-attestation flow. It omits the optional FIDO metadata fetcher and other attestation format implementations. The upstream copyright and license are in that directory. [WebAuthn 2.2.0 source](https://github.com/lbuchs/WebAuthn/tree/v2.2.0).

After `composer install`, the scoped files can be regenerated with `python3 tools/scope-webauthn.py vendor/lbuchs/webauthn /path/to/empty/output`. Compare that output with the shipped directory before replacing it.

## ALTCHA

The self-hosted ALTCHA 3.9.0 widget and its Persian language bundle are MIT-licensed. The distribution includes the applicable MIT notice for the bundled hash-wasm dependency. The widget uses the ALTCHA v1 SHA-256 wire protocol and is configured without interaction telemetry or a remote verification service. [ALTCHA 3.9.0 source](https://github.com/altcha-org/altcha/tree/v3.9.0) · [hash-wasm source](https://github.com/Daninet/hash-wasm).

Run `npm ci --ignore-scripts` to restore the pinned packages. The shipped scripts in `assets/altcha` correspond to `node_modules/altcha/dist/main/altcha.umd.cjs` and `node_modules/altcha/dist/i18n/fa.umd.cjs`. They load from the plugin directory at runtime.

## Advisory data and development tools

The workspace includes Latin Inter 5.3.2 and Arabic-script Vazirmatn 5.3.1 WOFF2 assets from the pinned Fontsource packages. Both fonts are licensed under the SIL Open Font License 1.1. Their copyright and license files are in `assets/fonts`. [Inter source](https://github.com/rsms/inter) · [Vazirmatn source](https://github.com/rastikerdar/vazirmatn).

WordPress and WooCommerce are installed separately under their own licenses. PHP Sodium provides authenticated encryption and Ed25519 verification. PHP OpenSSL verifies WebAuthn signatures.

The bundled advisory ranges are an independently compiled subset of factual metadata. The plugin redistributes no third-party malware signatures. [WordPress security advisory](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-4w3m-c66w-69mg).

The lockfiles record development tools and their licenses, including PHPUnit, PHPStan, WordPress Coding Standards, WordPress stubs, Playwright and axe-core. The installation ZIP omits their code.
