# Installation and recovery

## Install and configure

1. Back up the database, WordPress files and configuration. Use a staging site to verify your login and commerce flows. The build targets PHP 8.3+ and WordPress 6.9+. Sodium enables TOTP, Ed25519 data import and encrypted file quarantine.
2. Download the current stable ZIP from [GitHub Releases](https://github.com/MilMit/aegivorn-security/releases) and upload it using **Plugins → Add Plugin → Upload Plugin**. Activate and open **Aegivorn Security** in WordPress admin. Use the same ZIP upload workflow to install future updates.
3. Review **Diagnostics** and the **Activity log**. Leave the firewall in Monitor only while checking normal requests. Password rate limiting and the upload guard have independent settings and begin enforcing when enabled.
4. Queue account, advisory, database and file scans in **Scans**. Allow cron to run, or invoke `wp aegivorn scan tick` repeatedly on a staging site without scheduled cron. The reports show processed and skipped counts and use a separate status for file-budget limits.
5. Review the completed **Integrity baseline** and click **Use baseline** to enable subsequent comparisons. A baseline can include files already compromised. Baseline provenance and scan errors should guide investigation.
6. In **Settings**, opt in to email summaries only if you want the WordPress administration email to receive critical event counts. Enable Balanced or Strict only after checking your workflows. Dynamic registration honeypots appear on standard core and WooCommerce registration forms. Test Strict on live-equivalent caches before enabling replay enforcement.
7. Users manage their current email OTP and TOTP from **Profile → Aegivorn account security**. TOTP requires HTTPS and Sodium, and uses a manual app setup key. Store the recovery codes offline on enrollment. The authenticator code applies to WordPress password flows and WooCommerce's standard form. Enrolled accounts cannot use WordPress application passwords.

8. To enable passkeys, check **Enable passkeys** on a single-site HTTPS installation. Enroll and revoke from **Profile** with your current password and any enrolled TOTP factor. Use the same HTTPS origin for WordPress and administrative sign-in. Password sign-in remains available. Users with an enrolled TOTP factor still need a valid authenticator or recovery code when signing in with a passkey.
9. To require a local registration challenge, enable **Require local proof of work or an email code** and choose Balanced, Strict or Custom. The widget runs in a local browser worker. The separate email-code page provides a server-rendered fallback. Verify site mail delivery and exclude registration forms and the challenge endpoint from caching before enforcement.
10. To rate-limit order placement, enable **WooCommerce activity monitoring** and **Limit repeated checkout submissions**. Monitor mode records threshold crossings. Balanced, Strict and Custom enforce the limit. The current thresholds are 10 attempts per minute per signed-in user and 24 per minute per guest IP, separately for Classic Checkout and Store API placement.
11. **Network resilience → Queue checksum download** schedules a background request for the installed WordPress version and package locale after confirmation. **Official WordPress core checksums** verifies expected files with a cached manifest, while **Unexpected WordPress core files** inventories files absent from that manifest in the supported locations. The reports distinguish provenance, content indicators and skipped files.
12. Use **Settings** to export or import configuration and restore protection defaults. Import validates known keys and leaves the target site's uninstall-data choice in place.
13. Configure the optional login URL, administrator IP restriction and session policy in **Admin Shield**. The [Admin Shield guide](admin-shield-fa.md) lists the supported WordPress setup and host recovery.
14. See the [workspace guide](workspace.md) for appearance preferences, the update inventory, policy comparison and offline rescue.

## Recovery

- Use `wp aegivorn firewall disable --yes` with legitimate server access to disable the firewall. The constant `define( 'AEGIVORN_SAFE_MODE', true );` suspends WAF enforcement, registration lockdown, file quarantine mutations, and Admin Shield enforcement. Safe Mode restores the default login form while active. Verify your usual WordPress login and capabilities.
- Use the **Quarantine** page to review a file's target and hash. An administrator may quarantine selected flagged executable files under the configured upload directory. Aegivorn preserves encrypted bytes before removing the source. Restore to the original path requires the saved key, a destination with no existing file, and a private staging directory on the same filesystem that supports hard links.
- Configure `AEGIVORN_PRIVATE_DIRECTORY` as an existing, writable path outside the site and document roots when the system temporary directory is on a different filesystem. Preserve a strong `AEGIVORN_SECRET_KEY` of at least 32 bytes separately from database backups. If absent, the plugin derives keys from WordPress salts. Changing those salts can make encrypted records and authenticator enrollment unreadable.
- **Roll back settings** applies the previous saved configuration. **Pause public registration for one hour** affects core public registration and WooCommerce My Account only. Administrators can end the pause from Settings.
- Deactivation clears plugin cron events and pauses workers. It preserves configuration and recovery data. Re-activate and resume manually when appropriate. Uninstall keeps data by default. Opt into deletion only after securing any needed encrypted recovery content.

## WP-CLI reference

```text
wp aegivorn status
wp aegivorn doctor
wp aegivorn scan start [files|baseline|integrity|database|users|advisories|core|core_extra|secrets]
wp aegivorn scan status
wp aegivorn scan tick
wp aegivorn scan pause <id>
wp aegivorn scan resume <id>
wp aegivorn scan cancel <id>
wp aegivorn firewall disable [--yes]
wp aegivorn quarantine list
wp aegivorn quarantine restore <id> [--yes]
wp aegivorn settings export
wp aegivorn settings import <file> [--yes]
wp aegivorn checksums refresh [--yes]
wp aegivorn checksums status
wp aegivorn admin-shield clear-ip-policy [--yes]
wp aegivorn admin-shield reset-login [--yes]
wp aegivorn admin-shield unlock [--yes]
wp aegivorn signatures status
wp aegivorn signatures import <file>
wp aegivorn signatures rollback [--yes]
```

On multisite, use `--url` for the intended site. Scan admission on multisite requires an authenticated network administrator context, supplied with `--user` on WP-CLI when needed.
