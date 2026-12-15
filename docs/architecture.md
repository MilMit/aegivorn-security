# Architecture

The plugin uses a modular monolith under the `Aegivorn\Security` namespace. The bootstrap assembles dependencies, registers feature hooks, and isolates module registration failures. The PSR-4 runtime loader is included in the ZIP and is independent of development tooling. WordPress hooks dispatch application events. Administrator routes share capability checks and nonce-validated POST handling.

`Policy` controls firewall and registration decisions. `Store` owns the table allowlist, serialized compare-and-swap state, and database advisory locks. The request limiter uses atomic MySQL/MariaDB increments in fixed windows. Requests from behind a reverse proxy use the address presented as `REMOTE_ADDR`. Configure the web server to populate it safely before applying per-client limits.

Each site has tables under its own `$wpdb->prefix`.

| Suffix | Stored data |
| --- | --- |
| `aegivorn_events` | Structured, bounded security telemetry |
| `aegivorn_rate_limits` | Expiring keyed counters |
| `aegivorn_scan_jobs` | Job leases, state and cursors |
| `aegivorn_scan_results` | Findings and SHA-256 snapshots |
| `aegivorn_state` | Expiring challenges and encrypted authenticator state |
| `aegivorn_file_quarantine` | Authenticated-encrypted bytes and recovery metadata |
| `aegivorn_incidents` | Correlation records and event IDs |
| `aegivorn_passkeys` | WebAuthn public keys, account ownership and counters |

Schema 2 added incidents. Schema 3 adds passkeys. Schema initialization acquires a per-site lock and is safe to retry. Network activation initializes existing sites on their first plugin load and provisions the schema for newly created sites. Access to the Security Center on multisite requires network-level administration. TOTP enrollment, passkeys and file quarantine are restricted to single-site installations. Test multisite deployment independently before relying on it.

A scan job uses a database advisory lock plus a short lease and stores its cursor after completing a batch. Writes to findings are idempotent by job and target. Interrupted batches can be retried. Reported skipped and hash-only files retain their classifications. Cursor traversal is intended for ordinary shared hosting directories. Take a stable snapshot before assessing a rapidly changing tree.

The scanner hashes files up to 8 MiB and examines up to 256 KiB for selected text indicators and up to 32 KiB for PHP token analysis. A run processes up to 150,000 file entries and supports depth and per-directory limits. Database content reads use keyset pagination and sample up to 32,768 characters per value. Default log and scan retention is 30 days. Maintenance prunes incrementally and keeps the selected baseline. Jobs are capped at twelve retained rows. Quarantine accepts up to 1 MiB per file, 25 MB of encrypted content and 200 records.

The official core check uses a separately bounded 32 MiB hash-only stream. It pins the manifest digest for a job and reports changed or unavailable manifests as incomplete scans. Registration verification and WebAuthn ceremonies use the expiring state store. Passkeys store public keys only, require authenticator user verification and exact HTTPS origin, and route successful assertions through WordPress sign-in hooks.
