# Security coverage and compatibility

See the [feature status matrix](feature-status.md) for the extended specification and the [workspace guide](workspace.md) for the current interfaces.

## Local controls

| Area | Implemented coverage | Limits |
| --- | --- | --- |
| Firewall | WordPress `init` hook. Bounded URL path inspection and selected query parameters, dangerous schemes, path traversal, sensitive path names, control characters, selected database grammar and active markup indicators, and repeated scalar URL parameters. Stored rule metadata can be used for bounded, read-only policy comparison. Monitor, learning, balanced, strict and disabled modes. Custom retains monitoring for WAF rules while enabling configurable registration and hardening controls. | Pre-bootstrap/MU, raw request-body inspection, comprehensive SQLi/XSS coverage, virtual patching, custom rule authoring and upstream WAF coverage are outside this build. |
| Core registration | `registration_errors` evaluates risk and IP window before creation. Standard form renders a signed honeypot token. Optional ALTCHA or email OTP verifies the request before creation. `user_register` records account creation. | Core owns built-in requirements, including supported username characters. Multisite signup, REST, custom forms and programmatic calls that bypass this filter have different pre-creation coverage. |
| WooCommerce My Account | `woocommerce_process_registration_errors` evaluates risk before creation. The standard registration form renders the local honeypot and supports optional ALTCHA or email OTP. | Alternate form templates may omit the widget. Confirm form compatibility and mail delivery before enabling verification. |
| WooCommerce checkout | `woocommerce_checkout_order_processed`, `woocommerce_store_api_checkout_order_processed` and `woocommerce_order_refunded` emit events. Optional submission limits use classic validation and the matched Store API POST dispatch. `user_register` observes new accounts. | Existing-order payment and gateway callbacks are outside the limiter. Full payment flows, coupon abuse, subscriptions and download limits require additional protection or validation. |
| REST and XML-RPC | Capability-gated own status route, bounded sampling of REST authorization denials and optional pingback method restrictions. | Other plugins and gateways own route authorization, replay protection, request signatures and payment callback security. |
| Authentication | Core password login and reset windows, manual TOTP setup, one-use recovery codes and profile email OTP. Native session revocation for the current administrator's other sessions. Opt-in WebAuthn passkeys with reauthentication on enrollment and revocation. | Fixed windows and immediate peer IP only. Passkeys require single-site HTTPS with virtual-device tests. Trusted devices, network-wide MFA and SSO enforcement require additional coverage. |
| Anti-spam and bots | Local comment burst detection, signed registration token, dynamic trap, account naming signals, self-hosted ALTCHA v1 proofs and a rate-limited email fallback. | PoW/email enforcement is opt-in. Campaign clustering, contact forms, forums and membership-specific protections are outside this build. |
| Malware | Read-only SHA-256, optional signed hash indicators, bounded PHP token, markup and literal Base64 checks. Media reviews check selected headers and active markers. Evidence identifies the signal source. | No third-party signature bundle, archive expansion, ClamAV/YARA, external directories or external malware-signature service. Large, symbolic and inaccessible files are reported separately. |
| Integrity | Administrator-selected local baseline. Hash, permission, new path and missing path comparison. On-demand official WordPress MD5 manifest and offline verification with SHA-256 findings. | Official checksum scope is WordPress core. Plugin and vendor checksum connectors and automatic repair are outside this build. Concurrent writes can change enumeration results. |
| Sensitive files | Local names and bounded text prefixes reviewed for selected key or credential indicators. Findings contain only location, fixed types and scope markers. | Public URL reachability is unverified. Full database dump, archive, or credential inventories are outside the current checks. |
| Component inventory | WordPress metadata, active lists, MU plugin and drop-in counts, and bounded differences in the plugin directory. | Directory and header differences require review. The inventory cannot verify a loader’s behavior or a server outside WordPress. |
| Database | Bounded read-only samples of options, post content, post meta, comments, comment meta and single-site user meta. Diagnostic autoload byte total. | No direct WooCommerce financial data scan, custom table scan, serialized object execution or database optimization writes. |
| Vulnerabilities | Offline advisory matching with exact product identity and version ranges. Core, PHP, plugin, MU and theme inventory. Signed offline data and freshness warning. | The seeded advisory metadata is intentionally narrow. No installed dependency discovery, external feed, exploitation feed or automatic patching. |
| Recovery | Single-site manual quarantine and restore for selected flagged upload executables, encrypted at rest. Incident correlation with event links and mutable status. Hour-long registration pause. | No bulk or permanent remediation actions, account quarantine, official repair, full-site backups or privileged filesystem containment. |
| Audit and privacy | Filtered activity log, admin CSV/JSON exports, printable report, retention, actor anonymization, WordPress privacy handlers, outbound private IP literal monitoring and opt-in event-count email. | Tamper-evident audit storage, DNS resolution monitoring, messaging providers and connector control outside WordPress HTTP API are outstanding. |
| Admin | Responsive 19-view Security Center, dashboard widget, validated settings import, export, defaults and one saved rollback, diagnostics and WP-CLI commands. | First-run wizard, signed dataset rollback and complete diagnostic translation are outstanding. |
| Updates | Read-only inventory and minimum requirement review from the native WordPress cache. The user opens the authorized native updater. | Cache contents and local advisory data bound what Aegivorn knows. Full-site backup, verified rollback and staging automation are outstanding. |
| Offline rescue | Read-only source kit CLI for local file scanning and SHA-256 comparison on a trusted host. | Scan visibility depends on access, file size, directory depth and platform. Results are triage evidence. |

## Administrative access boundaries

Aegivorn's Security Center and mutation handler require `manage_options`. The multisite interface requires a super administrator. Authenticated dashboard requests and Aegivorn's own REST status can be restricted by immediate-peer CIDR, session age and temporary lockdown. Changes to Admin Shield and selected sensitive Aegivorn operations support password confirmation. Public AJAX, third-party admin POST, commerce callbacks and unrelated REST endpoints keep their endpoint permissions. The targeted enumeration setting can restrict public core REST user reads.

The optional native login alias is available for single-site WordPress with matching URLs and pretty permalinks. The host-rule previews cover selected sensitive file paths and PHP in uploads. The host controls deployment and enforcement. See [Admin Shield validation](validation.md) and [feature status](feature-status.md).

### Local firewall, XML-RPC and request samples

Temporary IPv4 and IPv6 rules require a peer network, one HTTP method, one literal request path and an expiry. The rules use the server-supplied `REMOTE_ADDR`. Reverse proxies and modules such as Apache mod_remoteip can change this value before PHP. Verify the trusted proxy configuration at the host. Balanced, Strict and Custom enforce these rules, and Monitor or Learning record their matches. Safe Mode suspends enforcement. The Firewall page links rules to their recorded decisions. A logged denial can also be found by the reference displayed to the visitor.

XML-RPC settings operate at the WordPress endpoint. Restricted mode limits the WordPress method table and applies 30 requests per minute per immediate peer and a 2 MiB limit on available declared request length. WordPress has loaded before this policy runs. HTTP servers still control body buffering, and the native XML-RPC system methods keep their internal dispatch rules. Validate XML-RPC-based third-party clients individually. [WordPress XML-RPC method filter](https://developer.wordpress.org/reference/hooks/xmlrpc_methods/).

Traffic sampling is off by default. When enabled, the application considers one quarter of eligible WordPress requests and stores at most one sample from every ten-second slot over 24 hours. The dashboard can filter, export, and clear the samples. URL paths, parameters, user names, cookies, credentials, full IP addresses and browser strings are excluded from this store. Scheduled maintenance deletes expired samples. Requests completed outside PHP are outside the measurement scope.

Decisions on reviewable file findings are attached to a SHA-256, path, classification and detector context. A review leaves scanner evidence and files intact. Changes to Aegivorn, WordPress or the local signature dataset invalidate the detector context for resumed file jobs.

## Compatibility

Use the [WordPress requirements](https://wordpress.org/about/requirements/), [active PHP branches](https://www.php.net/supported-versions.php) and [WooCommerce metadata](https://wordpress.org/plugins/woocommerce/) to plan your environment. The plugin's compatibility expectations are narrower than a tested combination. See [validation](validation.md) for precise versions and exercised paths.

| Combination | Status or scope |
| --- | --- |
| WordPress core without WooCommerce | Local installation, admin, authentication and scans are independently available. |
| WooCommerce and HPOS | Uses WooCommerce lifecycle hooks and leaves order storage to WooCommerce. |
| Classic Checkout, Checkout Blocks and Store API | Rate guard checked on the actual WooCommerce Store API route and the Classic Checkout validation hook. Full cart-to-payment flow Not Tested. |
| Guest checkout, webhooks, payment, subscriptions and downloadable products | Not Tested end to end. |
| WordPress Multisite | Site-scoped data and restricted admin access implemented. See validation for test scope. |
| WPML, Polylang, Elementor and Gutenberg workflows | Not Tested as a full compatibility matrix. |
| LiteSpeed Cache, WP Rocket, Redis and external object caching | Not Tested. Persistent counters use the database. |
| SMTP plugins and external mail delivery | Not Tested. The email check uses isolated WordPress mail capture. |
| Contact Form 7, Fluent Forms, Gravity Forms, WPForms, BuddyPress, bbPress and membership or social login plugins | Not Tested. |
| WooCommerce Subscriptions, payment gateways and integration plugins from MilMit | Not Tested. |
| Application Passwords, WP-CLI and WP-Cron | See local validation. Application passwords remain available through WordPress for unenrolled accounts. |
| Action Scheduler, Nginx, LiteSpeed and PHP-FPM | Not Tested. WP-Cron is the implemented scheduler. |
| Shared hosting and VPS | Validate request time, cron frequency and file recovery privileges on the intended host. |

## New offline and comparison coverage

| Control | Scope | Limit |
| --- | --- | --- |
| Rule shadow settings | Stable local WAF rule IDs can be set to record-only while other rules enforce normally. The simulator applies the current shadow selections to stored decisions. | Rule authoring, import packs with versioned rules and route-specific exceptions are open. |
| Checksum worker | One administrator-requested service, WordPress HTTP transport, bounded retries, no TLS bypass, local status and cache retention. | Service status is evidence from the last checksum attempt. Mail, mirrors and WordPress native update policy remain independent. |
| Unexpected core files | Cached release manifest, two core directories and root executables, SHA-256 where readable, independent skipped classifications. | The scan cannot attribute an extra file or determine public reachability. |
| Repeated 404 observation | Optional frontend GET and HEAD telemetry where WordPress resolves a 404, with a database budget and pseudonymized source. | Asset exclusions apply. Upstream and cached responses are outside scope. |
| Migration readiness | Static WordPress plugin metadata and PHP loader indicators for the current site. | Reported indicators do not establish active packet inspection. |
| Isolated install | WordPress 6.9.12 and MariaDB sandboxes ran on a Docker internal network. | Iranian hosts, shared panels and live provider integrations remain untested. |

The full specification exceeds this build's release scope. A production decision requires independent review and validation of the controls a site will use.
