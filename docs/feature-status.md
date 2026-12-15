# Aegivorn feature status

**1.0.0-beta.7**

The tables track all 223 numbered requirements. A mixed section is marked partial when some listed requirements or acceptance scenarios remain open. See [security coverage and compatibility](coverage.md), [validation](validation.md), and the [Wordfence static audit](wordfence-feature-parity.md) for evidence and environment limits.

## Sections 1–64

| Section | Status | Available behavior and remaining work |
| --- | --- | --- |
| 1. Product Identity | Implemented and Tested | Aegivorn branding and packaged plugin are local to the project. |
| 2. Fundamental Requirements | Implemented but Not Fully Tested | Local runtime and privacy defaults are available. Several product modules and production checks remain open. |
| 3. Threat Model & Security Boundaries | Implemented but Not Fully Tested | The threat model documents application boundaries, data and recovery. Independent validation remains open. |
| 4. Software Architecture | Implemented but Not Fully Tested | Policy, storage, scanner, authentication and admin layers are separated. Several requested adapters are absent. |
| 5. Compatibility Matrix | Implemented but Not Fully Tested | The local compatibility matrix records tested WordPress/PHP/WooCommerce paths and outstanding host integrations. |
| 6. Database & Storage Engine | Implemented but Not Fully Tested | Site-scoped schema, MySQL leases and retention work in the lab. Redis and event-stream storage are open. |
| 7. Central Security Policy Engine | Implemented and Tested | One policy engine manages mode, WAF decisions and selected registration controls. |
| 8. Local Web Application Firewall — Aegivorn WAF | Implemented but Not Fully Tested | Bounded path and selected query inspection works on WordPress init. Body parsing and upstream controls are open. |
| 9. Early Request Protection | Not Implemented | WordPress init is the earliest installed WAF hook. MU and pre-bootstrap runtimes are open. |
| 10. Malware Scanner — Aegivorn Antivirus | Implemented but Not Fully Tested | Local SHA-256, token/markup heuristics and hash indicators work. Wider formats and malware corpus checks are open. |
| 11. Optional Antivirus Engines | Not Implemented | ClamAV and YARA adapters are open. |
| 12. File Integrity Monitoring | Implemented but Not Fully Tested | Local baselines, verified core manifest and unexpected core file inventory exist. Vendor manifests are open. |
| 13. Ransomware-like Activity Detection | Not Implemented | Ransomware-specific detection and automated local containment are open. |
| 14. Secure File Quarantine | Implemented but Not Fully Tested | Confirmed single-site quarantine encrypts eligible uploaded executables and can restore them with the saved key. |
| 15. Malware Cleanup & Repair | Implemented but Not Fully Tested | The offline rescue scanner and quarantine provide triage. Official repair and bulk cleanup are open. |
| 16. Database Malware Scanner | Implemented but Not Fully Tested | Read-only bounded database checks sample selected WordPress tables. Serialized execution and custom tables are outside scope. |
| 17. Database Optimization & Autoload Auditor | Implemented but Not Fully Tested | Diagnostics report autoload byte totals. A fuller autoload audit and database optimization are open. |
| 18. Vulnerability Scanner | Implemented but Not Fully Tested | Offline exact identity and version advisory matching work with narrow signed datasets. |
| 19. Virtual Patching | Not Implemented | Version-specific virtual patch rules and their validation pipeline are open. |
| 20. Threat Intelligence & Signature Management | Implemented but Not Fully Tested | Signed local data import verifies trusted keys and freshness. A feed pipeline and archive lifecycle are open. |
| 21. Anti-Bot Engine | Implemented but Not Fully Tested | Local registration honeypots and opt-in ALTCHA or email proof exist. Crawler verification is open. |
| 22. Registration Protection | Implemented but Not Fully Tested | Core registration and WooCommerce My Account guards exist. Broader provider coverage is open. |
| 23. Username & Email Intelligence | Implemented but Not Fully Tested | Username and email signals support Persian identity samples and local disposable domains. Additional intelligence sources are open. |
| 24. Risk Scoring Engine | Implemented but Not Fully Tested | Registration combines normalized signals in the central policy. Wider endpoint scoring is open. |
| 25. Existing User Scanner | Implemented but Not Fully Tested | Persistent jobs scan existing accounts and show review results. Campaign analysis is open. |
| 26. Account Quarantine & Safe Cleanup | Not Implemented | Account quarantine and bulk account recovery are open. |
| 27. Email Verification | Implemented but Not Fully Tested | One-use local email codes are lab-tested with mail capture. Delivery on deployed SMTP hosts remains open. |
| 28. Authentication & Brute Force Protection | Implemented and Tested | Core password and reset limits operate locally. General credential stuffing and endpoint policies are open. |
| 29. Two-Factor Authentication | Implemented and Tested | Opt-in TOTP, recovery codes and persistent single-use checks are tested on single-site. |
| 30. Passkeys & WebAuthn | Implemented but Not Fully Tested | Opt-in HTTPS WebAuthn is tested with a virtual authenticator. Multisite and physical-device coverage are open. |
| 31. Trusted Devices & Session Management | Implemented but Not Fully Tested | Revocation of the current user's other sessions works. Trusted-device controls are open. |
| 32. Privilege Escalation Monitoring | Implemented but Not Fully Tested | WordPress role and super-admin hooks generate events. Direct database changes are outside hook coverage. |
| 33. Advanced Rate Limiting | Implemented but Not Fully Tested | Bounded fixed-window counters support authentication, registration and checkout. General route-specific policy is open. |
| 34. IP Intelligence | Implemented but Not Fully Tested | Request peer IP and pseudonymous network fingerprints support local monitoring. Reputation, WHOIS and crawler intelligence are open. |
| 35. API Security | Implemented but Not Fully Tested | Aegivorn REST status is capability-gated. Other routes own their authorization. |
| 36. WooCommerce Shield | Implemented but Not Fully Tested | Classic and Store API submission guards and My Account checks are lab-tested. Full payment and gateway flows are open. |
| 37. Upload Protection | Implemented but Not Fully Tested | WordPress upload/sideload checks and scanner heuristics cover selected executable files. Host-level controls are open. |
| 38. Download Protection | Not Implemented | Download-specific access policy is open. |
| 39. Anti-Spam | Implemented but Not Fully Tested | Includes comment bursts and local registration signals. Additional form and community integrations are open. |
| 40. Outbound Request Monitoring | Implemented but Not Fully Tested | WordPress HTTP API observes literal private destinations. DNS and host-level egress visibility are open. |
| 41. Security Hardening | Implemented but Not Fully Tested | Optional response headers and pingback restrictions exist. Server hardening automation is open. |
| 42. Intrusion Detection & Incident Response | Implemented but Not Fully Tested | Local events, selected incident correlation and encrypted quarantine work. Full forensic automation is open. |
| 43. Emergency Lockdown | Implemented but Not Fully Tested | Expiring registration pause and Safe Mode exist. A dedicated emergency admin lockdown is open. |
| 44. Security Logs | Implemented and Tested | Local bounded event capture and filtering/export exist. Tamper-evident storage is open. |
| 45. Notifications & Alerts | Implemented but Not Fully Tested | Local recent alerts and optional email summaries exist. Provider failover and durable delivery queue are open. |
| 46. Security Dashboard | Implemented and Tested | Workspace shows data-backed panels, activity charts and incident/scan counts. |
| 47. Administration UI/UX | Implemented but Not Fully Tested | Local assets, LTR/RTL, theme and responsive workspace are exercised in Chromium. Manual accessibility coverage is open. |
| 48. Scan Job Engine | Implemented and Tested | Scan admission, cursor leases, retry and pause/resume are exercised on local WordPress. |
| 49. Security & Privacy Center | Implemented but Not Fully Tested | Privacy handlers and restricted reports are present. An expanded privacy dashboard is open. |
| 50. Backup & Configuration Rollback | Implemented but Not Fully Tested | Settings export/import and one saved rollback exist. Verified full-site backup and restore are open. |
| 51. Emergency Recovery & SAFE_MODE | Implemented but Not Fully Tested | Safe Mode and authorized WP-CLI recovery exist. Full incident recovery workflow is open. |
| 52. Security Diagnostics | Implemented but Not Fully Tested | Local diagnostic views and exports display selected environment and worker data. Provider-level diagnostics are open. |
| 53. First Run Wizard | Not Implemented | A dedicated first-run wizard is open. |
| 54. Security Modes & Defaults | Implemented but Not Fully Tested | Monitor default, enforceable modes and role/capability boundaries exist. Site-specific validation remains necessary. |
| 55. Performance Engineering | Implemented but Not Fully Tested | Scan resource profiles and loopback benchmarks exist. Full load and compatibility experiments are open. |
| 56. Automated Security Testing | Implemented but Not Fully Tested | Unit, WordPress integration, HTTP and browser suites exist. Comprehensive independent verification is open. |
| 57. Continuous Integration & Supply Chain Security | Implemented but Not Fully Tested | Lockfiles, CI configuration, audit and SBOM tooling exist. Hosted pipeline execution remains unverified. |
| 58. Mandatory Final Security Review | Implemented but Not Fully Tested | Local reviews and quality checks are documented. Independent assessment remains open. |
| 59. Documentation | Implemented but Not Fully Tested | Source kit includes offline English and Persian documentation. Unsupported and untested environments are listed. |
| 60. WordPress.org Compliance | Implemented but Not Fully Tested | Plugin Check ran in local WordPress. Production and directory acceptance remain open. |
| 61. Uninstall & Deactivation | Implemented and Tested | Default retention and explicit uninstall data removal were locally exercised. |
| 62. Build & Release | Implemented and Tested | Reproducible beta ZIP, source archive, SHA-256 and SBOM are built locally. |
| 63. Final Acceptance Criteria | Implemented but Not Fully Tested | Stable acceptance remains open across the project. |
| 64. Final Execution Instructions | Implemented but Not Fully Tested | The requested product is tracked across the source, coverage and validation matrices. The current build is beta. |

## Sections 65–109

| Section | Status | Available behavior and remaining work |
| --- | --- | --- |
| 65. Visual identity | Implemented and Tested | Original Aegivorn WordPress workspace with locally bundled Inter and Vazirmatn, a violet sidebar and pastel metric cards. |
| 66. Application shell | Implemented and Tested | Four collapsible groups, 19 live routes, a responsive drawer, WordPress navigation and configurable native layout. |
| 67. Top navigation | Implemented but Not Fully Tested | Breadcrumb, profile, recent alerts and keyboard navigation. Search covers pages and actions exposed through page links. Record-wide search, alert acknowledgments and site switching are outstanding. |
| 68. Dashboard overview | Implemented but Not Fully Tested | Live local event counts, time ranges, chart, latest scan summaries, incident counts and event history. Broad storefront telemetry and fleet metrics are outstanding. |
| 69. Component library | Implemented but Not Fully Tested | Shared tokens, cards, buttons, tables, dialogs, badges and empty states. Visual regression coverage is limited to the captured views and scenarios. |
| 70. Themes | Implemented and Tested | Per-user light, dark, system and high-contrast color preferences, density and reduced-motion setting. |
| 71. Adaptive scan resources | Implemented but Not Fully Tested | Existing job engine sizes batches using PHP memory headroom and the last batch duration. Profiles cover adaptive, low resource, balanced and high performance. Host CPU, DB pressure, Redis capacity and checkout telemetry are outside the current model. |
| 72. Policy simulator | Implemented but Not Fully Tested | Read-only comparison of up to 1,000 recent WAF signals against another policy mode. Comparisons use decision metadata and count unmapped signals separately. Broader simulation and staging integration are outstanding. |
| 73. Rule shadow mode | Implemented but Not Fully Tested | Known rules can be placed in monitoring individually. Other matching rules can still block. Automated promotion and scoped exceptions are open. |
| 74. Explainable decisions | Implemented but Not Fully Tested | Firewall records rule identifiers and outcomes, and the simulator shows rule confidence and changed decisions. Context-rich per-event explanations and analyst annotations are outstanding. |
| 75. False-positive intelligence | Not Implemented | The existing activity log supports manual review. Review queues, scoped exceptions, expiration and feedback metrics are outstanding. |
| 76. Registration forensics | Not Implemented | Existing registration decisions and account creation events remain available. Campaign clustering and dedicated registration attribution are outstanding. |
| 77. Commerce Guardian | Implemented but Not Fully Tested | Classic Checkout and Store API submission guards and observed order/refund hooks. Gateway, payment, coupon, subscription and wider business-impact monitoring are outstanding. |
| 78. Administrator Safety Guard | Implemented but Not Fully Tested | Existing authentication, session revocation and role observations plus confirmed quarantine and settings resets. Comprehensive sensitive-action authorization and review are outstanding. |
| 79. Flight recorder | Implemented but Not Fully Tested | Bounded local events, retention and incident links. Immutable evidence and expanded change coverage are outstanding. |
| 80. Attack path explorer | Not Implemented | Incident records expose related event identifiers. Full evidence graph and causal analysis are outstanding. |
| 81. Reinfection guardian | Not Implemented | File baselines and quarantine checks remain available. Recurrence correlation and follow-up scan automation are outstanding. |
| 82. Persistence auditor | Implemented but Not Fully Tested | File and account scans plus selected database tables and inventory. Cron, server configuration, hidden access inventory and broader persistent change detection are outstanding. |
| 83. Plugin trust analyzer | Implemented but Not Fully Tested | Local version inventory and exact advisory matches. Provenance, maintainer and behavioral analysis are outstanding. |
| 84. Safe update center | Implemented but Not Fully Tested | Live WordPress cache, component filters, pagination, multi-selection review, published requirements, native updater links and observed update activity. Automated backup, staging, health checks and rollback are outstanding. |
| 85. Update risk intelligence | Implemented but Not Fully Tested | Local advisory matches, major release changes and published PHP/WordPress requirements. Compatibility matrices from vendors, changelog analysis and observed release failure rates are outstanding. |
| 86. Backup and recovery center | Not Implemented | Existing encrypted file quarantine remains available. Full-site backup, verified restore and independent database recovery are outstanding. |
| 87. Staging and security lab | Not Implemented | Repository tests use separate, disposable infrastructure. In-product provisioning, redaction and egress isolation are outstanding. |
| 88. Visual regression | Implemented but Not Fully Tested | Browser tests capture real pages and assert overflow, navigation and accessibility in selected views. Baseline image comparison and storefront regression runs are outstanding. |
| 89. Conflict detector | Not Implemented | Diagnostics show environment and worker state. Cross-plugin discovery and troubleshooting sessions are outstanding. |
| 90. Coverage map | Implemented and Tested | Control state and hook scope for the current site. Unknown and uncovered areas have explicit labels. |
| 91. Security canaries | Not Implemented | Existing registration honeypots address registration spam. A canary/deception monitor is outstanding. |
| 92. Threat replay lab and self-test | Disabled Due to Safety | The product evaluates stored decision metadata. HTTP threat replay and autonomous offensive testing are excluded. Harmless regression checks run in the disposable test environment. |
| 93. Permission drift | Implemented but Not Fully Tested | File mode comparison in integrity scans and role change events. Scheduled policy, ownership drift alarms and change approval are outstanding. |
| 94. Security time machine | Implemented but Not Fully Tested | Point-in-time file baseline and one saved configuration rollback. A unified historical configuration and component timeline is outstanding. |
| 95. Self-protection | Implemented but Not Fully Tested | Restricted administration, signed dataset verification and integrity comparison. External watchdog and tamper-evident audit storage are outstanding. |
| 96. Privacy and trackers | Implemented but Not Fully Tested | Observes literal private destinations in WordPress HTTP traffic. Browser trackers, DNS correlation and egress inventory are outstanding. |
| 97. Local advisor | Not Implemented | Coverage and diagnostics are informational. A local recommendation and evidence workflow is outstanding. |
| 98. Fleet management | Not Implemented | Sites identifies the current site and links to the authorized WordPress network screen. Enrolled remote sites, command signing and delegation are outstanding. |
| 99. Cross-site intelligence | Not Implemented | Events remain in site-scoped storage. Cross-site correlation and approved intelligence sharing are outstanding. |
| 100. Offline rescue | Implemented but Not Fully Tested | Source kit read-only PHP CLI scans a local directory, supports SHA-256 indicators and JSONL baseline comparison, and runs without WordPress. Wider filesystem and operating-system combinations are outstanding. |
| 101. Health and uptime | Implemented but Not Fully Tested | Local schema, module, scan and maintenance checks. Independent uptime, TLS expiry and storefront health probes are outstanding. |
| 102. Reports and white label | Implemented but Not Fully Tested | Printable HTML summary, JSON and formula-safe CSV exports. Branded templates, automated delivery and native PDF are outstanding. |
| 103. Notification inbox | Implemented but Not Fully Tested | Top bar reads recent high and critical records and links to activity. Persistent inbox state, escalation and routing are outstanding. |
| 104. Integrations | Implemented but Not Fully Tested | Native WordPress, WooCommerce and WP-CLI integration. A public adapter API and provider connectors are outstanding. |
| 105. Feedback | Not Implemented | The source kit includes changelog and private security disclosure instructions. Public issue workflow, feedback UI and published roadmap are outstanding. |
| 106. UI acceptance | Implemented but Not Fully Tested | Seven responsive Updates widths, nine functional pages, English and Persian cases, sample axe checks, keyboard and selection. See validation for scenarios and exclusions. |
| 107. Benchmarks | Implemented but Not Fully Tested | Reproducible warmed loopback latency runner and scan integration timings. Redis, checkout, high volume and concurrency matrix is outstanding. |
| 108. Release gate | Implemented but Not Fully Tested | Beta build, local verification and documented capability limits. Independent audit and stable-release acceptance are outstanding. |
| 109. Consolidated delivery | Implemented but Not Fully Tested | Shared policy, jobs, logging, quarantine and UI. See the dependency plan and its open acceptance criteria. |

## Sections 110–134: network resilience and restricted hosting

| Section | Status | Available behavior and remaining work |
| --- | --- | --- |
| 110. Network resilience engine | Implemented but Not Fully Tested | WordPress-controlled, offline and air-gapped modes govern checksum downloads and opt-in critical email summaries. Per-provider state beyond this service is open. |
| 111. Offline-first architecture | Implemented but Not Fully Tested | Core enforcement, local scans, TOTP, rate limits and stored events are local. Local backup, account quarantine and complete fail-closed behavior for every extension are outstanding. |
| 112. Iran hosting compatibility | Not Tested | Shared-host limits and Cron examples are documented. Direct tests on Iranian hosts, panels, DNS and domestic networks are outstanding. |
| 113. External asset independence | Implemented but Not Fully Tested | Admin fonts and ALTCHA ship locally. A default avatar renderer and external-domain browser request audit across every plugin path are outstanding. |
| 114. Connection manager | Implemented but Not Fully Tested | Checksum download uses a shared worker with bounded attempts, jitter, cooldown, and a queue. Other email and provider operations are outside the worker. |
| 115. DNS and restricted network failure | Implemented but Not Fully Tested | The checksum worker classifies DNS, TLS, timeout and selected HTTP failures. Local controls stay independent of these outcomes. |
| 116. Intelligence packs | Implemented but Not Fully Tested | Signed AGIP v1 and legacy JSON have compatible version checks, integrity verification, preview and controlled activation. AGIP carries a single JSON dataset as data. Export signing, merge and rollback are open. |
| 117. Offline updates | Implemented but Not Fully Tested | WordPress owns its authorized updater; Aegivorn offers a review and import of signed advisory data. No separate offline package upload/install workflow exists. |
| 118. Intelligence freshness | Implemented but Not Fully Tested | Cached dataset metadata records verification and freshness. A consolidated freshness dashboard across all data sources is outstanding. |
| 119. Self-hosted mirrors | Not Implemented | Administrators may transfer a signed dataset manually. Mirror configuration, discovery and failover are outstanding. |
| 120. Store-and-forward notifications | Implemented but Not Fully Tested | One persistent critical email summary uses WordPress mail, with cooldown, expiry and resumed delivery. Provider adapters, inbox state and failover are open. |
| 121. Local authentication | Implemented but Not Fully Tested | Password auth, TOTP, recovery codes and local WebAuthn passkeys have offline behavior. Email delivery requires the configured site mail transport. |
| 122. Clock drift | Implemented but Not Fully Tested | Network diagnostics show server UTC, WordPress time zone and a warning when the maintenance timestamp is ahead of the clock. Independent clock verification and Jalali display are open. |
| 123. Offline WooCommerce | Implemented but Not Fully Tested | Local account and checkout controls are available. Iranian gateway integrations have not been tested end to end. |
| 124. Domestic network allowlist | Not Implemented | Local WordPress network settings remain authoritative. Destination, port and private service management are outstanding. |
| 125. WordPress external connection compatibility | Implemented but Not Fully Tested | Optional official checks use WordPress HTTP API. The plugin respects WordPress networking restrictions. Restricted-network provider diagnostics are outstanding. |
| 126. Cron resilience | Implemented but Not Fully Tested | Persistent scan jobs resume through WP-Cron or WP-CLI and are protected by a worker lease. The admin page and WP-CLI can execute a bounded batch when loopback is unavailable. Direct hosting panel tests, Action Scheduler and worker health alerts are open. |
| 127. Network recovery sync | Implemented but Not Fully Tested | Checksum retry and one critical email summary resume with limits. Fleet and data synchronization are open. |
| 128. Network dashboard | Implemented but Not Fully Tested | Shows the checksum connection state, current cached manifest, critical email queue state, schedule, clock and WordPress restrictions. No general DNS, mirror or external outage probe is included. |
| 129. Offline installation | Implemented and Tested | ZIP contains runtime code, fonts, translations and UI assets. Installation and local operations were exercised inside a Docker internal network. Managed air-gapped hosting is untested. |
| 130. Offline test suite | Implemented but Not Fully Tested | Egress was blocked in browser automation and WordPress lab HTTP was restricted. A dedicated Docker internal-network deployment and selected local operations passed. The full provider failure matrix remains open. |
| 131. Offline performance | Implemented but Not Fully Tested | Warmed loopback request timings were measured. A paired run with enforced complete egress blocking and latency instrumentation is outstanding. |
| 132. Iranian hosting documentation | Implemented but Not Fully Tested | Persian guide covers offline ZIP installation, panels' Cron use, SMTP, restricted networking and limitations. Direct host validation and provider-specific setup remain outstanding. |
| 133. Network release gate | Implemented but Not Fully Tested | Beta acceptance records open offline tests and provider integrations. Stable release criteria remain open. |
| 134. Consolidated network delivery | Implemented but Not Fully Tested | Offline dependency boundaries and tested capabilities are documented with explicit gaps. Full network resilience remains future work. |

Read the [Persian restricted-network guide](network-resilience-fa.md) before installing on a limited host.

## Sections 135–169: antivirus, intrusion detection and recovery

| Section | Status | Available behavior and remaining work |
| --- | --- | --- |
| 135. Multi-engine antivirus | Implemented but Not Fully Tested | File findings combine independent local hash, upload, PHP token, markup, encoded-source and media indicators. AST, broader archive and native antivirus engines are open. |
| 136. Safe deobfuscation | Implemented but Not Fully Tested | Bounded analysis recognizes PHP markers through up to three literal Base64 layers. Only encoding, layer count and finding type are reported. Compression, JavaScript and dynamic string reconstruction are open. |
| 137. Hidden plugin indicators | Implemented but Not Fully Tested | The Components view compares active plugin files and installed metadata, lists counts for MU plugins and drop-ins, and reports headerless PHP entries. Loader behavior and administrative UI tampering are open. |
| 138. Media and embedded content | Implemented but Not Fully Tested | Bounded file samples flag selected media header mismatches, PHP markers and active SVG. Extended document, image and archive structure checks are open. |
| 139. Browser integrity | Not Implemented | WordPress runtime inspection cannot observe client browsers. CSP reporting, frontend baselines and script source auditing are outstanding. |
| 140. Checkout anti-skimming | Not Implemented | Checkout request guard and event hooks exist. Payment script, form destination and gateway configuration baselines are outstanding. |
| 141. Session and account takeover | Implemented but Not Fully Tested | Local password limits, TOTP, recovery codes, passkeys, session revocation and account review are available. Device behavior analysis and comprehensive sensitive-action step-up are outstanding. |
| 142. Authorization guard | Implemented but Not Fully Tested | Aegivorn administrative routes check capabilities and CSRF tokens. Whole-site REST/AJAX authorization analysis and integration coverage are outstanding. |
| 143. Zero-day exposure reduction | Implemented but Not Fully Tested | Local WAF, upload filtering, rate limits and permission-scoped administration reduce selected risks. This does not assure zero-day prevention or cover all plugin endpoints. |
| 144. Runtime integrity monitor | Implemented but Not Fully Tested | Selected plugin activation/deactivation, theme changes and sensitive option updates are logged without option values. Request-wide correlation and scheduled-task monitoring are open. |
| 145. Static code analysis | Not Implemented | This repository uses PHPStan and WordPress Coding Standards during development. A user-facing analyzer for arbitrary installed source code is outstanding. |
| 146. Secrets exposure scan | Implemented but Not Fully Tested | The sensitive file inventory checks names and bounded samples for selected credentials or private keys. Reports contain location and fixed indicators. Public reachability and broader credential formats are open. |
| 147. Credential rotation center | Not Implemented | WordPress offers separate controls for passwords, salts and external credentials. There is no consolidated rotation inventory or workflow. |
| 148. Password auditor | Not Implemented | WordPress password verification and enrolled account protections remain available. No bulk strength or reused-password auditor is included. |
| 149. Sensitive export monitoring | Implemented but Not Fully Tested | Aegivorn logs authorized report download types and actors with a fixed reason code. Third-party exports and database extraction are outside its scope. |
| 150. REST, AJAX and API audit | Implemented but Not Fully Tested | Own status routes enforce capabilities. Selected REST denials and supported request outcomes are recorded. Full endpoint discovery and schema auditing are outstanding. |
| 151. Webhook and payment integrity | Not Implemented | WooCommerce observes selected order events and bounds checkout placement. Gateway signatures, callback integrity and payment secret changes are outside the current checks. |
| 152. Cache and privacy audit | Not Implemented | No cache poisoning or personalized response cache audit is included. |
| 153. SEO spam and defacement | Implemented but Not Fully Tested | File baselines and selected markup heuristics exist. Search metadata crawling and page rendering baselines are outstanding. |
| 154. DNS, domain and TLS auditor | Not Implemented | HTTPS is required for selected account features. Certificate, DNS, registry and renewal monitoring are outstanding. |
| 155. Server log analyzer | Not Implemented | Local WordPress event and scan histories exist. Apache/Nginx raw access and error logs are not parsed. |
| 156. Cross-site infection | Not Implemented | Multisite installation and storage are tested. Cross-site finding correlation and shared-host infection analysis are outstanding. |
| 157. Local SIEM | Implemented but Not Fully Tested | A bounded event log, incident grouping, local dashboard and exports are available. Broad source adapters and cross-product correlation are outstanding. |
| 158. Forensics and evidence | Implemented but Not Fully Tested | Scan hashes, recorded events, incident relations and encrypted file quarantine preserve selected evidence. Tamper-evident vaulting, artifact acquisition and full chain of custody are outstanding. |
| 159. Independent watchdog | Not Implemented | Aegivorn runs in WordPress PHP and cannot reliably monitor itself after hosting compromise or process termination. External agent support is outstanding. |
| 160. Server defense adapters | Not Implemented | No ClamAV, YARA, host firewall or operating-system agent adapter is bundled. |
| 161. Safe repair planner | Not Implemented | Aegivorn does not automatically rewrite or replace files from scan results. A signed repair plan and trusted source provenance are outstanding. |
| 162. Post-hack recovery | Implemented but Not Fully Tested | Selected quarantined files can be reviewed and restored. Full-site recovery, credential rotation and verified cleanup orchestration are outstanding. |
| 163. Emergency rescue kit | Implemented but Not Fully Tested | Source kit includes a bounded, read-only offline CLI scanner. Bootable rescue media and isolated repair tools are outstanding. |
| 164. Failure isolation | Implemented but Not Fully Tested | Safe mode suspends selected enforcing and mutation controls, and administrator recovery paths remain available. Per-module health supervision and safe feature isolation are outstanding. |
| 165. Antivirus quality benchmark | Implemented but Not Fully Tested | The reproducible ten-file synthetic indicator corpus reports confusion counts, precision, recall, throughput and process memory. Independent representative malware and WordPress plugin corpora are open. |
| 166. OWASP security verification | Implemented but Not Fully Tested | Selected ASVS 5.0.0 requirement IDs map to runtime boundaries and test evidence in [the verification report](security-verification.md). Full Level 2 verification and external audit are open. |
| 167. Antivirus, anti-hack and recovery dashboards | Implemented but Not Fully Tested | The dedicated Antivirus and Components routes show actual scan and runtime data. The expanded standalone Anti-Hack and Recovery dashboards are open. |
| 168. Security release acceptance | Implemented but Not Fully Tested | Beta build, integration tests, official Plugin Check and status tracking are recorded. Independent audit and complete acceptance scenarios remain open. |
| 169. Master traceability | Implemented but Not Fully Tested | The table now enumerates all numbered requirements through section 254. See [coverage](coverage.md) and [validation](validation.md) for technical scope and evidence. |

## Sections 170–180: administrative access protection

| Section | Status | Available behavior and remaining work |
| --- | --- | --- |
| 170. Administrative access | Implemented but Not Fully Tested | WordPress capabilities, existing enrolled-account MFA, administrator IPv4/IPv6 policy, audit events, password confirmation, timed lockdown and optional maximum dashboard session age cover the implemented scope. Trusted devices remain open. |
| 171. Custom login URL | Implemented but Not Fully Tested | Opt-in alias and default form hiding for single-site WordPress with matching URLs and pretty permalinks. Native login, password reset and logout, WooCommerce customer login and recovery were exercised. Multisite aliases, WPML and other membership integrations remain open. |
| 172. Admin access modes | Implemented but Not Fully Tested | Default WordPress, hidden form, CIDR restrictions and 15/30/60-minute dashboard lockdown are available. Trusted-device and integrated server authentication modes remain open. |
| 173. Sensitive endpoints | Implemented but Not Fully Tested | Dashboard documents endpoint scope. The access policy protects authenticated admin pages and Aegivorn operations. Browser tests covered public AJAX, third-party admin POST, public REST and a simulated WooCommerce callback. Full endpoint policy matrix and individual host controls are open. |
| 174. Sensitive file exposure | Implemented but Not Fully Tested | Server previews deny selected sensitive paths and were tested with harmless fixtures on Apache and Nginx. Live-host exposure verification, private archive policy and LiteSpeed/OpenLiteSpeed execution tests remain open. |
| 175. User enumeration | Implemented but Not Fully Tested | Optional restrictions cover numeric author queries, public core REST user reads and common native login errors while preserving named author pages. Password reset, registration, XML-RPC and extension metadata coverage remains open. |
| 176. Direct PHP execution | Implemented but Not Fully Tested | Administrative preview restricts PHP under the detected local upload path. Apache and Nginx fixture tests checked denial, ordinary file access and rule removal. Other storage paths need host-specific rules. |
| 177. Administrative step-up | Implemented but Not Fully Tested | Password reauthentication applies to selected Aegivorn mutations and exports. The test rejected a valid-nonce request without its password. Site-wide operations and TOTP or passkey step-up remain open. |
| 178. Server-level admin protection | Not Implemented | Server rule previews cover file paths. Integrated Basic Auth, client certificates, HTTPS enforcement and private-network access remain open. |
| 179. Admin Shield dashboard | Implemented but Not Fully Tested | Local IP, sessions, recent denials, rules, login, recovery, access controls and endpoint policy are shown. Public file exposure retains the unverified state. |
| 180. Admin Shield test gate | Implemented but Not Fully Tested | Local browser, server rules, recovery and offline results are recorded in [validation](validation.md). WPML, multisite alias support, live gateway callbacks and changing production IPs remain open. |

## Sections 181–223: Wordfence feature audit and parity gaps

The supplied Wordfence 9.0.1 archive was reviewed statically. The report records its SHA-256, GPLv3 metadata, source paths inspected, readme-stated Free/Premium distinctions, Aegivorn equivalents and gaps. No Wordfence code, feed, signature, key or service was incorporated.

| Section | Status | Available behavior and remaining work |
| --- | --- | --- |
| 181. Feature parity audit | Implemented and Tested | Static ZIP inventory and metadata review are documented in [the parity report](wordfence-feature-parity.md). No archive code was executed. |
| 182. Independent early firewall | Not Implemented | Standard WordPress request WAF exists. MU-plugin and pre-bootstrap loaders are not present. |
| 183. Structured request parser | Not Implemented | Selected normalized URL/query indicators exist. Body, JSON, multipart, cookie and protocol parser are outstanding. |
| 184. Firewall storage | Implemented but Not Fully Tested | MySQL event and settings storage exists. File snapshots, Redis provider and DB outage fallback are outstanding. |
| 185. Rule management | Implemented but Not Fully Tested | Stable rule IDs, individual shadow settings, confidence, and targeted expiring network rules are available. Route-specific signature exceptions and versioned rule packages are open. |
| 186. Live traffic | Implemented but Not Fully Tested | The opt-in sampler records WordPress request category, method, status, duration and a pseudonymous network identifier in a bounded 24-hour view. Browser tests verified category/status filters, export and purge. Full traffic counts, streaming refresh and visitor identification remain open. |
| 187. Verified crawlers | Not Implemented | No remote DNS lookups or trusted crawler ranges. |
| 188. Human and bot rate policy | Implemented but Not Fully Tested | Local fixed-window authentication and optional checkout limiters exist. General endpoint and crawler profiles are outstanding. |
| 189. 404 protection | Implemented but Not Fully Tested | Optional passive observation detects repeated frontend 404 requests, with a site budget, static asset exclusions and no automatic block. Broader risk correlation is open. |
| 190. Block rule builder | Implemented but Not Fully Tested | The Firewall page creates and removes expiring IPv4/IPv6 rules with exact path and method. Local tests verified observed versus enforced matches and proxy header isolation. OR logic, range/hostname conditions and rule import remain open. |
| 191. Block page and recovery | Implemented but Not Fully Tested | A logged WAF denial presents a public opaque reference that an authorized administrator can search. The native page keeps rule details in the log. A public review form remains open. |
| 192. URL threat intelligence | Implemented but Not Fully Tested | Bounded local content indicators and exact local advisory matching exist. Licensed URL reputation feeds are outstanding. |
| 193. Website reputation | Not Implemented | No external reputation or spamvertising checks. |
| 194. Scan profiles | Implemented but Not Fully Tested | Resource profiles adapt batch size and limits. Threat-specific quick/deep/high-sensitivity profiles are outstanding. |
| 195. Scan scope and exclusions | Implemented but Not Fully Tested | Scanner uses bounded paths and reports skipped results. Administrator-managed per-path scopes/exclusions are outstanding. |
| 196. Unexpected core files | Implemented and Tested | A separate bounded scan compares core directories and root executables against the matching cached manifest. Unknown provenance is reported if the manifest changes; identified files are left in place. |
| 197. Abandoned plugins | Not Implemented | Local inventory and a narrow signed advisory match exist. Closed/abandoned source feed is outstanding. |
| 198. Malware finding lifecycle | Implemented but Not Fully Tested | File findings can be marked under review, confirmed, false positive, ignored for 24 hours or reopened. Decisions follow the exact path, SHA-256, classification and detector context. Automatic repair and expanded lifecycle states remain open. |
| 199. Scan recovery | Implemented but Not Fully Tested | Database cursor, lease and resumable jobs are tested. Resumed file scans return limited when their recorded detector context changes. Per-file byte checkpointing and the worker crash matrix remain open. |
| 200. Scan diagnostics | Implemented but Not Fully Tested | Skipped classifications and environment diagnostics exist. Per-stage counters and scanner troubleshooting UI are outstanding. |
| 201. Hash lookup | Implemented but Not Fully Tested | Bounded SHA-256 file and baseline hashes and local signature matching exist. Large shared hash index/cache is outstanding. |
| 202. IP detection diagnostics | Implemented but Not Fully Tested | Admin Shield shows the effective peer and names of forwarding headers visible to PHP. A direct Apache test verified headers did not affect Aegivorn matching. On a host using mod_remoteip, upstream rewriting can change the address sent to PHP. Proxy-chain validation and external verification remain open. |
| 203. IP investigation and WHOIS | Not Implemented | External WHOIS, DNS and reputation lookups are open. |
| 204. Password and login policy | Implemented but Not Fully Tested | Local login/reset limits and application-password restrictions for enrolled accounts. Expanded password policy is open. |
| 205. MFA grace period | Not Implemented | Enrollment and recovery exist. Grace-period administration and role-based enforcement are open. |
| 206. WooCommerce MFA account center | Implemented but Not Fully Tested | Shared sign-in hooks apply where eligible. A dedicated WooCommerce MFA and passkey center is open. |
| 207. Passkey domain management | Implemented but Not Fully Tested | Single configured HTTPS origin is supported. Multiple configurable relying-party domains are open. |
| 208. XML-RPC policy | Implemented but Not Fully Tested | Independent default, monitor, restricted and disabled modes are available. Browser HTTP tests exercised selected native methods, request-size response, complete disable and default recovery. Third-party XML-RPC client compatibility remains open. |
| 209. Database administrator monitoring | Implemented but Not Fully Tested | WordPress role and super-admin hooks are observed. Direct database changes are not visible to PHP. |
| 210. Full path and config exposure | Implemented but Not Fully Tested | Local checks exist. Public path and configuration exposure auditing is open. |
| 211. Security diagnostics | Implemented but Not Fully Tested | Local PHP, storage and worker diagnostics exist. Complete subsystem checks are open. |
| 212. Disk and resource monitor | Implemented but Not Fully Tested | Diagnostics report available bytes on the WordPress volume. Scheduled alerts and automatic disk thresholds are open. |
| 213. Security activity reports | Implemented but Not Fully Tested | Printable and bounded JSON/CSV reports use local events. Advanced identity and category metrics are open. |
| 214. Attack surge detection | Implemented but Not Fully Tested | Activity charts and optional repeated 404 telemetry provide observations. Baseline surge classification is open. |
| 215. Configuration templates | Implemented but Not Fully Tested | Validated configuration export/import and rollback are available. A template library is open. |
| 216. Central settings | Implemented but Not Fully Tested | Management settings, privacy and defaults are available. An advanced options index is open. |
| 217. Multisite security | Implemented but Not Fully Tested | Network activation, storage provisioning and admin scope are exercised. Network-wide correlation is open. |
| 218. Administration toolbar | Implemented but Not Fully Tested | Capability-gated toolbar link opens the Security Center. An expanded toolbar menu is open. |
| 219. Local threat feeds | Implemented but Not Fully Tested | Signed local advisories and freshness metadata are supported. Standard signed archive packs and broad feed pipeline are outstanding. |
| 220. Migration assistant | Implemented but Not Fully Tested | Local read-only audit checks installed and active Wordfence metadata, standard loader filename and PHP prepend configuration. It does not import Wordfence rules. |
| 221. Parity verification | Implemented but Not Fully Tested | Local fixtures exercise CIDR, XML-RPC, privacy-preserving traffic and detector changes alongside checksum handling, 404 signals and migration detection. The full scenario list remains open. |
| 222. UI parity integration | Implemented but Not Fully Tested | The workspace includes Traffic, targeted network rules, XML-RPC and finding review alongside network and migration views. Several requested parity views remain open. |
| 223. Competitive security review | Implemented but Not Fully Tested | Static feature comparison and residual gaps are documented. No parity, superiority or equivalent detection claim is made. |

## Sections 224–240: independent threat intelligence

| Section | Status | Available behavior and remaining work |
| --- | --- | --- |
| 224. Research infrastructure | Implemented but Not Fully Tested | Independent Python modules for contracts, research lab and publishing share AGIP with the PHP plugin. Source admission and local report intake use SQLite. Separate repository releases and larger datasets remain open. |
| 225. Source registry | Implemented but Not Fully Tested | One independently authored advisory compilation is admitted for release. External sources are reference-only pending license and quality review. |
| 226. Intelligence pipeline | Implemented but Not Fully Tested | A scheduled CI workflow can validate data, normalize and deduplicate, run gates, and produce an unsigned draft. Offline signing requires the operator's approved digest. Automated collection and service deployment remain open. |
| 227. Dataset families | Implemented but Not Fully Tested | The existing PHP contract supports exact file hashes, disposable domains and advisory ranges. The initial publisher releases advisory ranges. Other requested dataset families remain open. |
| 228. Engine compatibility | Implemented but Not Fully Tested | Publisher gates the native advisory interval engine. Optional YARA, ClamAV and ModSecurity imports and semantic evaluation remain open. |
| 229. Research lab | Implemented but Not Fully Tested | Static, data-only archive inventory, synthetic fixtures, bounded advisory evaluation and timing run locally. Broader rule compilation and sample handling remain open. |
| 230. Known-good corpus | Implemented but Not Fully Tested | The corpus utility verifies locally pinned archives and indexes regular file hashes without extraction. WordPress 6.9.12 and WooCommerce 11.3.2 have hash inventories. Additional plugin, theme and cache coverage remains open. |
| 231. Regression gates | Implemented but Not Fully Tested | Source rights, exact range regression, compatibility bounds, duplicate detection, timing and memory gates operate on a small labelled evaluation set. Broader signatures and corpora remain open. |
| 232. Community reports | Implemented but Not Fully Tested | Approved administrators can download a report with a type and SHA-256. A local SQLite inbox previews, deduplicates and tracks reports. A public submission service and shared researcher authentication remain open. |
| 233. Local AI assistant | Not Implemented | The pipeline uses deterministic validation and operator review. |
| 234. Threat feed publisher | Implemented but Not Fully Tested | The initial advisory-only release uses the existing data-only AGIP v1 format and detached Ed25519 verification. Preview, research, emergency channels and richer pack families remain open. |
| 235. Signing infrastructure | Implemented but Not Fully Tested | Local signer, administrator-pinned public key set, key rotation by configuration, current signature verification, version floor and a one-step recovery are available. Root-signed scoped keys and managed revocation distribution remain open. |
| 236. Distribution | Implemented but Not Fully Tested | Local-browser and WP-CLI AGIP imports work offline. The separate operator CLI verifies and resumes explicit HTTPS mirror downloads. Automatic mirror rotation, synchronized updates and delta packs remain open. |
| 237. Intelligence dashboard | Implemented but Not Fully Tested | Datasets view separates advisory IDs, ranges, exact hashes and disposable domains, with freshness, signer and import floor. Workspace view of central research reports remains open. |
| 238. Emergency response | Implemented but Not Fully Tested | Operators can approve an offline release by digest and recover to a verified predecessor. Emergency notification, coordinated rollout and virtual patches remain open. |
| 239. Transparency | Implemented but Not Fully Tested | Source registry, license admission, approval process, release tests and limits are documented in [the intelligence guide](threat-intelligence.md). A public feed history and disclosure service remain open. |
| 240. Release gate | Implemented but Not Fully Tested | Local tests cover signing, tamper and incompatible pack rejection, licensed input validation, offline WordPress import and rollback. This release gate covers the initial advisory pack. Broader dataset families and independent review remain open. |

## Sections 241–254: GitHub-only infrastructure

| Section | Status | Available behavior and remaining work |
| --- | --- | --- |
| 241. Public repositories | Implemented but Not Fully Tested | Two independently buildable repository archives are available. The destination GitHub owner can be used to generate CODEOWNERS. Public repositories and settings still need a configured destination. |
| 242. Standard GitHub infrastructure | Implemented but Not Fully Tested | Workflows, Releases, Pages, Issues and CodeQL configuration use standard public-repository features. Discussions, private reports and repository rules require administrator setup. |
| 243. Automated workflows | Implemented but Not Fully Tested | Named build, test, source, benchmark, publication and health entry points share reusable jobs. The vulnerability collector has a schedule. Hosted job execution and schedules remain unverified. |
| 244. Static threat feed | Implemented but Not Fully Tested | The publisher generates the signed manifest, advisory AGIP, licenses, checksums and changelog. Additional dataset families and signed delta assets remain open. |
| 245. Collection | Implemented but Not Fully Tested | Conditional collection of the admitted first-party advisory file at a pinned GitHub commit is available. External malware, URL, email and firewall source adapters are blocked pending approval. |
| 246. Local processing | Implemented and Tested | The compiler deduplicates with a temporary SQLite index and publishes data-only AGIP. WordPress uses its existing database. |
| 247. Release signing | Implemented but Not Fully Tested | Offline signing and signed-tag verification precede publication. Scoped root delegations and hosted rollout of revocations are open. |
| 248. Update client | Implemented but Not Fully Tested | Opt-in full-pack releases use background discovery, allowlisted redirects, signed metadata, independent pack verification and retry backoff. Delta updates remain open. |
| 249. Offline operation | Implemented but Not Fully Tested | Offline mode suppresses feed requests and retains the dataset. Manual AGIP import works on an isolated network. Actual Iranian hosting remains untested. |
| 250. Community | Implemented but Not Fully Tested | Report templates, private disclosure guidance and the existing hash-only export are available. Hosted settings remain open. |
| 251. Public dashboard | Implemented but Not Fully Tested | Pages rendering uses verified release data and has a local preview. Hosted publishing and multi-category metrics remain open. |
| 252. Resilience | Implemented but Not Fully Tested | Tested limits and failures preserve previous data. A health workflow records GitHub release and collection run status when the repositories are deployed. |
| 253. Supply chain | Implemented but Not Fully Tested | Includes pinned actions, read-only validation, checked egress, dependency review, CodeQL, generated SBOM and signed tag gates. Hosted rule enforcement and independent provenance attestations remain open. |
| 254. Acceptance | Implemented but Not Fully Tested | Local release and WordPress integration tests pass. Public repository onboarding, an actual hosted release and verification on the deployment remain outstanding. |

## Development dependencies and acceptance

```mermaid
flowchart TD
    A["WordPress hooks, capabilities and site storage"] --> B["Shared policy, event log and job runner"]
    B --> C["Workspace, reports and policy comparison"]
    B --> D["Integrity, quarantine and offline rescue"]
    B --> E["WordPress update inventory and impact review"]
    D --> F["Verified backup and independent restore"]
    F --> G["Isolated staging and transactional updates"]
    C --> H["Forensics, detection review and compatibility tests"]
    G --> I["Stable release acceptance"]
    H --> I
```

- [x] Reuse core policy, job, logging and quarantine services through the workspace.
- [x] Route update review through the installed cache and native WordPress permissions.
- [x] Produce install/source archives, checksums, screenshots and recorded local test results.
- [ ] Verify file and database backups and prove byte-for-byte recovery in an isolated restore drill.
- [ ] Provision isolated staging with explicit network and credential boundaries before introducing transactional updates.
- [ ] Complete the open detection, commerce, integrations and compatibility scenarios above.
- [ ] Complete the supported high-volume/low-resource benchmark matrix and obtain an independent security audit before a stable release.
