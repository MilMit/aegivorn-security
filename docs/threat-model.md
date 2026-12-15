# Threat model

Aegivorn runs in WordPress PHP with the site's privileges. The assets are administrator access, customer and order integrity, site files, credentials, security evidence and application availability. Public site traffic, untrusted uploads, third-party WordPress code, external advisories and administrative actions cross separate trust boundaries. Authenticated requests and allowlisted addresses still need authorization.

| Threat | Control boundary | Residual exposure |
| --- | --- | --- |
| Credential stuffing, spam and bot bursts | Bound attempts at WordPress authentication and registration hooks. Log coarse events and avoid permanently locking an account. | Distributed sources, trusted integrations and upstream saturation need separate controls. |
| Unauthorized API use and privilege changes | WordPress capability checks and CSRF controls for Aegivorn actions. Observe REST decisions and role changes. | Other plugins own their endpoints and permissions. |
| Malware, supply-chain compromise, persistence and defacement | Read bounded data without executing files or deserializing evidence. Compare locally trusted baselines and signed data. | Heuristics can miss novel threats. An existing compromise can contaminate a baseline. |
| Abuse of customer accounts, payments, downloads and subscriptions | Observe WooCommerce lifecycle signals and preserve commerce workflows. | Gateways own their callbacks, signatures and payment decisions. |
| SSRF, unsafe imports and administrative misuse | Keep data local by default. Import data with a pinned trust key and bounded schema. Require scoped admin POSTs and confirmations. | A fully compromised administrator or server can disable the plugin and rewrite its evidence. |
| Secrets, active media and encoded input | Review bounded local samples through read-only file handles. Treat media, Base64 and credentials as data. Store fixed rule evidence with no decoded source or credential value. | A short sample can miss findings. Direct public reachability and parser behavior on other hosts remain outside the scanner. |
| Resource exhaustion and filesystem races | Bound scans, queries, storage and request inspection. Lease workers and reject symlinks. | PHP cannot provide descriptor-relative atomic filesystem containment across platforms. |

WordPress request hooks run after PHP starts and cover only requests that reach those hooks. Static downloads, web server routes, pre-bootstrap behavior and volumetric traffic require upstream protection. Keep independent offsite backups and host isolation. Treat reports from a compromised OS, PHP runtime or administrator as untrusted. External data sources and notifications require an explicit site decision.

## Failure behavior

Public request telemetry is best-effort. Configured registration and core login rate checks return a temporary error if their persistent counter cannot be updated. Administrative writes and recovery actions require capability and CSRF checks. Verification and dataset ingestion reject unavailable keys or persistent state. Scanner and privacy failures are surfaced separately from findings. Retention and cron are best-effort and need a real scheduler on low-traffic sites.
