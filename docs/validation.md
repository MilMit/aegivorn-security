# Release validation

**Aegivorn Security 1.0.0-beta.7 · 13 December 2026**

| Infrastructure gate | Observed evidence |
| --- | --- |
| Release and collector | Eight offline Python tests validated the signed Release layout, staged SHA-256 files, tag matching, verification failures, conditional HTTP collection and static dashboard rendering. |
| WordPress network resilience | An isolated network completed 115 local checks. HTTP fixtures verified offline silence, rate-limit cooldown, manifest tamper rejection, off-origin redirect rejection, pack checksum rejection, verified import and preserved rollback floor. |
| Public configuration | Both repository archives were unpacked and their workflow YAML validated with actionlint. No repository policies, hosted jobs, GitHub Release or Pages deployment were applied to a live account. |
| Local preview | The preview contains one advisory in three affected-version ranges. Its six Release assets and the detached Ed25519 signature verify with the adjacent disposable public key. |

See the [GitHub operations guide](github-infrastructure.md) for admission, repository settings and deployment.

## Beta.6 validation

**Aegivorn Security 1.0.0-beta.6 · 13 December 2026**

| Threat intelligence gate | Observed evidence |
| --- | --- |
| Publisher and provenance | Six standard-library test cases exercised license admission, deduplication, overlapping or unreviewed intervals, approval digest, wrong compatibility, tampering, signed extra members, archive path rejection and local inbox review. |
| Advisory regression | One independently authored advisory in three ranges. Eight independently written cases yielded three true positives and five true negatives for those cases. Two thousand repeated checks took 17.018 ms with 127,918 Python bytes at peak in the sample review run. |
| HTTPS transfer | The loopback HTTPS fixture interrupted a transfer, served the requested continuation, and supplied a corrupt pack. The intended pack was published only after both SHA-256 and Ed25519 verification. |
| Offline WordPress | WordPress 6.9.12 with PHP 8.3 on an internal Docker network passed 103 checks. The integration suite activated a Python-produced AGIP, rejected untrusted keys and malformed signed data, rotated to a second key, and recovered without lowering the anti-replay floor. |
| Live WordPress review | Chromium exercised local file upload, verified preview, activation and rollback, and exported a hash-only report from a file scan finding. WP-CLI verified that removing the configured public key triggered bundled fallback while preserving the version floor. |
| Corpus | WordPress 6.9.12 archive bytes matched its published SHA-1 over HTTPS. The local SHA-256 inventory covers 3,349 files. The WooCommerce 11.3.2 inventory matched the complete 5,454-file official SHA-256 manifest. |
| Package quality | PHP lint, JavaScript syntax, PHPStan, WordPress Coding Standards, PHPUnit and Plugin Check completed successfully. WordPress 7.2 rendered all 20 management pages in the authenticated HTTP suite. |

Only the tested advisory ranges are represented by these metrics. The corpus tooling records file hash evidence and does not execute archives. The local review pack is signed with a disposable key. See the [threat intelligence guide](threat-intelligence.md), [vendor advisory](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-4w3m-c66w-69mg), [WordPress archive checksum](https://wordpress.org/wordpress-6.9.12.tar.gz.sha1) and [WooCommerce checksum manifest](https://downloads.wordpress.org/plugin-checksums/woocommerce/11.3.2.json).

## Beta.5 validation

**Aegivorn Security 1.0.0-beta.5 · 13 December 2026**

| Check | Evidence |
| --- | --- |
| Wordfence reference | The supplied archive has the same SHA-256 and 737 members as the [static review](wordfence-feature-parity.md). Work used Aegivorn code and local test fixtures. |
| Firewall decisions | On local WordPress 7.2 and PHP 8.4.28, a rule matched a real loopback IPv4 request on its exact path and method. Monitor logged the match, Balanced returned 403, and HEAD stayed accessible. The displayed reference resolved to the denial record. Local database checks covered IPv6, invalid paths, the operator peer check, rule removal and expiry. |
| Peer address | With `mod_remoteip` forwarding disabled on the disposable Apache server, an incoming forwarding header left the PHP peer unchanged. A separate check with the fixture's upstream forwarding configuration enabled showed that Apache could rewrite the peer before PHP. Trusted proxies are therefore part of host configuration. |
| XML-RPC and traffic | Chromium exercised policy form changes, successful authentication on a selected native XML-RPC method, method rejection, 413 response, 429 with Retry-After, complete disable and restoration. Real WordPress requests produced sampled rows. The runner verified response filters, omission of request data from export and purge. |
| File finding review | Local database checks exercised ignoring and reopening, and verified that another scan with the same evidence kept its state while either a changed hash or detector opened a fresh review. A resumed file scan returned limited on changed detector context. |
| Dependency audit | Composer Audit on locked dependencies and npm Audit on production dependencies reported zero vulnerabilities in their advisory inventories. The ZIP also carries third-party notices and an SBOM. |
| Synthetic performance | 400,000 benign parser inputs gave a median 1.540 µs/request across round means and a p95 round mean of 1.677 µs/request. The file test classified 900 reads of three harmless fixtures in 11.63 ms. The regression corpus classified its five positive and five negative fixtures as expected. These tests describe fixture behavior. |
| Release regression | WordPress 6.9.12 and PHP 8.3 on an internal Docker network passed 92 local checks. WordPress 7.2 rendered all 20 management routes. English and Persian Chromium checks exercised the workspace, including Traffic, and scoped axe checks. HTTPS browser tests covered passkey enrollment, login and revocation as well as local ALTCHA registration. Official Plugin Check and PHPStan, WordPress Coding Standards and PHPUnit (15 tests and 66 assertions) passed. |
| Sampled page loads | Forty warmed loopback requests to the WordPress/WooCommerce homepage gave p50/p95 of 57.46/60.23 ms with sampling off and 58.35/61.28 ms with sampling on. These were sequential local runs with the same site and are sensitive to host and database load. |

The focused [WordPress integration runner](../tests/firewall-traffic.php) and [browser runner](../tests/firewall-traffic.cjs) use a disposable installation on loopback. The [requirements matrix](feature-status.md) records incomplete sections, including advanced loading, broader parser coverage, verified crawlers and MFA administration.

## Previous beta validation

**Aegivorn Security 1.0.0-beta.4 · 13 December 2026**

| Admin Shield check | Evidence |
| --- | --- |
| Real WordPress and WooCommerce | Chromium on loopback WordPress 7.2, PHP 8.4.28 and WooCommerce 11.3.2 exercised the custom login route, default form hiding, native password reset and logout, WooCommerce customer login and capability denial. Browser traffic to other origins was blocked. |
| Access controls | Two independent administrator sessions demonstrated timed lockdown. A valid-nonce mutation without its password was rejected. Numeric author and public core REST user checks were denied while public posts and named author archives continued to work. |
| Public endpoint exceptions | Public AJAX, a third-party administrative POST handler, and a simulated WooCommerce callback remained available during the lockdown. The callback was a local fixture. No live payment gateway was used. |
| Recovery | Verified Safe Mode, WP-CLI unlock and login reset, plugin deactivation, and automatic release after an expired lockdown deadline. A separate HTTPS check aged a disposable admin session, verified the sign-in redirect and rejected write, and confirmed a new sign-in restored access. |
| Host rule previews | Apache 2.4 and Nginx 1.28 passed syntax and scoped HTTP tests for harmless files. Requests to matching fixtures returned 403, a public image returned 200, and removing the rules restored access in both servers. Apache also executed PHP outside uploads. LiteSpeed and OpenLiteSpeed were left at preview status. |
| Admin dashboard | Chromium rendered Admin Shield in English and Persian. The scoped WCAG axe checks passed, and the Persian page had no horizontal overflow at 390 px and 1440 px. |
| Regression checks | The offline ZIP ran on WordPress 6.9.12 and PHP 8.3 on an internal Docker network. The WordPress 7.2 HTTP suite exercised all 19 admin routes and Plugin Check completed successfully. HTTPS regression testing covered passkey enrollment, login and revocation and local ALTCHA registration. |

The focused [browser runner](../tests/admin-shield.cjs) uses a disposable loopback installation with pretty links, an administrator, a WooCommerce customer, and a fresh WordPress reset key for that customer. Install the [fixture handlers](../tests/admin-shield-fixtures.php) as an MU plugin on the test site with `AEGIVORN_TEST_ENVIRONMENT` enabled. Run the independent Apache and Nginx checks with [the server fixture runner](../tests/server-rules.sh). Use [the coverage matrix](feature-status.md) for untested or unfinished paths.

### Beta.3 validation

**Aegivorn Security 1.0.0-beta.3 · 13 December 2026**

| Check | Evidence |
| --- | --- |
| Syntax and static analysis | PHP lint, JavaScript syntax, translation catalog validation, PHPStan and WordPress Coding Standards. PHPUnit passed 15 tests and 66 assertions on PHP 8.4.28. |
| Isolated WordPress install | Installed the ZIP on WordPress 6.9.12 with PHP 8.3, MariaDB and Docker internal networking. The egress probe could not connect. Ran 76 assertions or checks through the local integration, scan, network and antivirus runners. |
| File evidence | Read-only jobs on the isolated installation saved media and decoded PHP indicators, with the original fixture bytes intact. A harmless Base64 fixture tested multiple layers. A credential fixture verified that the type and unverified exposure status are stored without the credential value or digest. |
| Runtime and inventory | The isolated suite exercised two plugin inventory differences and a real update to the WordPress registration option. The HTTP suite exercised authorized downloads and all 19 admin routes on WordPress 7.2 with WooCommerce. |
| Browser | Chromium exercised seven responsive widths, English/Persian layout, Admin Shield, network policy and rule shadow settings. Antivirus and Components pages were included in screenshot and scoped axe checks. |
| Supply chain | WordPress Plugin Check 2.2.0, Composer Audit and npm Audit completed for the test package. The ZIP, reproducible source handoff, SHA-256 and SBOM are available. |

## Synthetic detection measurements

The source [corpus runner](../tests/antivirus-corpus.php) generates ten harmless fixtures in a temporary directory. Five carry intended detection or review indicators and five are controls. The files are generated for this project, including a one-pixel PNG. No third-party malware signatures or executable malware samples are included.

| Metric | Observed |
| --- | ---: |
| Expected review indicators found | 5 of 5 |
| Expected controls with no review indicator | 5 of 5 |
| False positives / false negatives | 0 / 0 |
| Precision and recall for the ten fixtures | 1.00 each |
| Throughput on 2,000 repeated local reads | 56,609.5 reads/s |
| PHP peak allocated memory in the corpus runner | 2 MiB |

Timing used PHP 8.4.28 CLI in the local container and small, warm fixture files. This is a regression benchmark for intended indicators. Malware detection rates, real production throughput and large-format analysis require separate corpora and measurements.

A separate offline rescue run used fresh extractions of the local WordPress 6.9.12 and WooCommerce 11.3.2 distribution archives.

| Archive | Files reported | No match | Hash only | Review | Unavailable |
| --- | ---: | ---: | ---: | ---: | ---: |
| WordPress | 3,349 | 1,978 | 1,370 | 1 | 0 |
| WooCommerce | 5,454 | 4,564 | 890 | 0 | 0 |

The single review flag came from a stock theme image distributed with a WebP suffix and a JPEG header. The host file-type utility also reported JPEG. It was a genuine extension discrepancy in the test archive and no malware conclusion or quarantine action was made. These archive checks give concrete examples of expected and review outcomes from outside the synthetic corpus.

The HTTPS browser suite also passed passkey enrollment, login, revocation and origin enforcement, local ALTCHA registration and consumed-proof rejection.

## Security review and open verification

- Readers reuse the bounded scan engine and open validated local files without following symlinks. Decoded source and secret values are kept out of the scan record.
- Content and media review signals have their own classification. They do not qualify for quarantine on their own.
- Runtime events record rule codes and authorized export types. Direct database writes, browser skimming and third-party export paths remain outside the hook coverage.
- [Selected ASVS 5.0.0 verification](security-verification.md) records requirement IDs and related test evidence. A full Level 2 review, representative antivirus evaluation and independent audit remain open.

## Previous beta.2 validation

**Aegivorn Security 1.0.0-beta.2 · 13 December 2026**

| Check | Evidence |
| --- | --- |
| Local unit and static checks | PHP lint, JavaScript syntax, translation catalog validation, PHPStan and WordPress Coding Standards. PHPUnit passed 13 tests and 58 assertions on PHP 8.4.28. |
| Air-gapped lab | Installed and activated the ZIP on a fresh WordPress 6.9.12 site on Docker's internal network, with PHP 8.3, MariaDB 11.4, WordPress external HTTP blocked and visitor-triggered WP-Cron disabled. A direct egress probe could not connect. Runtime integration, manual scan batches, quarantine/restore and signed AGIP preview, verification and activation were exercised inside the network. |
| Checksum resilience | A scoped WordPress HTTP fixture injected a DNS failure and HTTP 429. Checked queue deduplication, delayed retry, retry limit, cache retention and the Air-gapped mode guard. A local mail capture verified holding a summary offline, a failed delivery attempt, cooldown and acceptance on retry. The two failure types were simulated rather than elicited from a live provider. |
| Defensive features | Read-only extra core inventory saved the expected SHA-256 for an inert file. The scanner used a manifest made from the lab's own core files. Repeated frontend 404 records were deduplicated and excluded common missing assets. Migration detected inert installed metadata without activation. |
| WordPress 7.2 and WooCommerce | Ran authenticated HTTP checks across 17 admin routes on the local WooCommerce installation. Chromium tested seven viewport sizes, English/Persian layout, update review, shadow settings, the network form and Admin Shield policy persistence. Update offers in the UI fixture are synthetic. |
| Supply chain | Local WordPress Plugin Check 2.2.0, Composer Audit and npm Audit. Runtime SBOM, source package and SHA-256 manifests are supplied with the beta. |

## Measured performance

Forty warmed sequential frontend requests per case ran on the same loopback WordPress 7.2, WooCommerce 11.3.2 and PHP 8.4.28 installation. The measurements include Apache and client overhead. The plugin active run used Monitor mode and its opt-in 404 observations were off.

| Configuration | Median | 95th percentile |
| --- | ---: | ---: |
| Inactive | 52.95 ms | 56.07 ms |
| Active, Monitor | 52.85 ms | 57.21 ms |

The synthetic [detection timing runner](../tests/detection-performance.php) measured 400,000 requests across four legitimate input fixtures. The median round mean was 1.544 µs per parser call and the 95th percentile round mean was 1.697 µs. A file inspector run completed 900 repeated reads of three inert fixtures in 17.70 ms. It recorded 300 exact SHA-256 matches and 600 no-match results. These samples cover local timing and expected fixture classifications. Detection-rate claims require a representative corpus, and production overhead requires full request and database measurements.

The isolated test can be reproduced with `tests/offline.sh <wordpress.tar.gz> <wp-cli.phar> <aegivorn.zip>` and the local Docker images `mariadb:11.4` and `wordpress:php8.3-apache`. It includes a real egress isolation condition. It does not replace testing actual Iranian hosting, proxies, payment gateways or domestic messaging services.

The [feature status matrix](feature-status.md) lists the outstanding numbered requirements. The [coverage and compatibility matrices](coverage.md) describe scope. A full third-party assessment, browser integrity, provider failover, representative malware corpus scoring, deep WAF benchmarking and production acceptance remain open.

## Previous beta.1 validation

**Aegivorn Security 1.0.0-beta.1 · 13 December 2026**

This beta is packaged for staging evaluation. The [coverage and compatibility matrices](coverage.md) describe the supported boundaries. The [feature status matrix](feature-status.md) records work remaining before stable release.

## Beta tests executed

| Check | Result and scope |
| --- | --- |
| Syntax and static analysis | PHP lint passed for 58 PHP files. JavaScript syntax, translation catalog validation, PHPStan level 2 and the repository's WordPress PHPCS ruleset passed. |
| PHPUnit 11.5.58 | 10 tests and 46 assertions passed on PHP 8.3.37 and 8.4.28. Coverage includes scanner resource profiles and low-memory adaptation. |
| WordPress 6.9.12, PHP 8.3.37 | Installed the beta ZIP. Passed 31 core integration checks, 10 extended checks and 3 lifecycle checks. Deactivation paused work and cleared cron. Default uninstall kept settings and appearance. Explicit deletion removed plugin data and preserved the WordPress administrator account. |
| WordPress 7.2, PHP 8.4.28, WooCommerce 11.3.2 and MariaDB 11.4 | Installed the beta ZIP. Passed 35 integration and 15 extended checks, including My Account, HPOS, Store API and Classic Checkout protection. |
| WordPress Multisite | Upgraded a network-active installation, provisioned storage on a new subsite and verified the authorized status route and network upgrader link. |
| WordPress HTTP | Seven loopback checks passed. They cover normal login, all 14 Security Center routes, unauthenticated REST rejection, nonce enforcement and authorized settings, JSON report and CSV downloads. |
| HTTPS authentication | Six browser checks passed with a virtual authenticator, including enrollment, sign-in, revocation, exact origin, local ALTCHA registration and consumed-proof rejection. |
| Browser workspace | Chromium verified 7 Updates viewport widths (1920, 1440, 1366, 1280, 1024, 768 and 390 px), 9 functional screens and Persian RTL at desktop and mobile widths. Covered light, dark/compact/collapsed and native high contrast, keyboard palette and Escape, selection, stale selection and published PHP requirements. The scoped axe checks reported no violations on the tested views. |
| Update inventory | Tested against WordPress transients seeded with synthetic release offers for the locally installed components. This verified data handling and native handoff. No offered update was applied. |
| Scan jobs | Completed baseline and integrity runs across 12,812 entries each, confirmed new SHA-256 on a modified fixture, and distinguished partial database sampling. Official cached WordPress 7.2 checksums verified all 3,538 supported paths with zero skips. |
| Offline rescue CLI | A separate file fixture demonstrated baseline, change and deletion detection, upload executable review, symlink rejection and an explicitly incomplete limited run. |
| Dependency and plugin checks | Composer and npm reported zero known advisories for the checked lockfiles. WordPress Plugin Check 2.2.0 reported zero errors and zero other findings. |

The screenshots are actual Chromium captures of the isolated WordPress site. The visual reference informed the sidebar proportions, four pastel metrics, table and adjacent updates panel. Aegivorn uses its own logo, typography, navigation, text and workflow. The captured data includes explicit QA fixtures for the update list and activity. Automated accessibility results cover the selected pages and states. They do not establish full WCAG compliance.

Visual baseline pixel comparison, storefront screenshot comparison, maximum-size tables, every translated string, third-party notices and extensive manual assistive-technology tests are outside the verified browser cases. Live email, physical authenticators, complete checkout-to-payment, external gateway callbacks, production TLS proxy configurations, MySQL and Redis are untested. The workflow is included without a hosted CI run.

## Antivirus and anti-hack validation limits

File detections are bounded static signals and local hash comparisons. Integration checks use harmless synthetic files and local WordPress data. No live malware, exploit payload, obfuscated sample corpus, external antivirus engine, client browser agent, payment gateway, or independent penetration test was run. The system does not execute scanned content or automatically repair code. See the [antivirus feature status](feature-status.md) for per-module coverage.

## Beta benchmark

The [runner](../tests/performance.py) discarded eight warm-up requests, then timed 40 sequential unauthenticated home-page requests per configuration on the same loopback WordPress 7.2 and WooCommerce 11.3.2 site. The stack was PHP 8.4.28 on Apache, MariaDB 11.4 and no external object cache. The plugin active run used Monitor mode and disabled checkout enforcement, Passkeys and proof of work. The sample includes client and server overhead.

| Configuration | Median | 95th percentile |
| --- | ---: | ---: |
| Inactive | 54.36 ms | 58.66 ms |
| Active, Monitor | 56.54 ms | 60.31 ms |

Under WP-CLI the baseline traversed 12,812 entries in 11.978 s and the corresponding integrity scan traversed 12,812 in 12.987 s, with one recorded skip apiece. Each took 589 batches. A bounded database scan processed 442 entries in 0.037 s with two skipped. The WP-CLI runner drives consecutive batches directly. Wall time with WP-Cron depends on scheduling and traffic.

These runs do not establish production overhead. Dedicated PHP execution, query deltas, peak memory, storage growth, checkout/registration overhead, high log volume, large user tables and Redis comparisons remain unmeasured.

## Beta security review

- Update review validates component IDs against the current WordPress inventory. Native updater links enforce WordPress capabilities and route network updates through network admin. No update package is executed from the review view.
- The policy comparison evaluates bounded, stored rule metadata using the same policy engine as the online detector. It keeps existing protection unchanged and makes no network requests.
- Administrative actions require capabilities and a nonce. Preferences are per user. CSV export neutralizes formula-like fields, excludes source and actor data, and returns at most 500 entries.
- Adaptive scanning retains the memory floor and the existing file size, path and job limits. Offline rescue uses the same verified read-only file inspector and reports omissions.
- Backup and rollback readiness remains a manual prerequisite for evaluating updates. Independent audit and the release acceptance criteria in the feature matrix remain open.

## Previous 1.0.0 staging validation

**Aegivorn Security 1.0.0 · 13 December 2026**

The updated installation ZIP operates in the local test environments below and is suitable for staging evaluation. The [coverage matrix](coverage.md) records the remaining product requirements and untested integrations.

## Tests executed

| Check | Result and scope |
| --- | --- |
| Syntax and PHPUnit | Syntax validation passed for 50 project PHP files and the runtime and browser-test JavaScript entry points. PHPUnit 11.5.58 passed 9 tests and 41 assertions on PHP 8.3.37 and 8.4.28. |
| Static analysis | PHPStan level 2 and the repository's WordPress PHPCS ruleset passed. It documents PSR-4 exceptions and excludes scoped third-party source from formatting checks. The official Plugin Check also examined the installation ZIP. |
| WordPress 6.9.12 without WooCommerce | ZIP installed and activated. 31 baseline checks plus 10 extended integration checks passed on PHP 8.3.37 and MariaDB 11.4. |
| WordPress 7.2 and WooCommerce 11.3.2 | ZIP installed and activated with WooCommerce and HPOS available. 35 baseline and 15 extended integration checks passed on PHP 8.4.28 and MariaDB 11.4. They included My Account validation, HPOS order CRUD, the product Store API, a real 429 with Retry-After on the Store API checkout route and the Classic Checkout validation hook. |
| HTTPS browser workflows | Six checks passed in Chromium with the DevTools virtual authenticator. They covered Passkey enrollment, WordPress sign-in, revocation, exact origin enforcement, completing registration using the local ALTCHA widget, and rejection of a consumed proof. The test blocked external browser requests. |
| HTTP workflows | Six loopback checks passed, covering core login, all eight Security Center views, anonymous REST denial, CSRF rejection and authorized export. A separate earlier request verified RTL dashboard rendering in the Persian locale. |
| Email verification | Profile email OTP and the registration fallback were verified with local mail capture. Registration proofs bind the address, preserve its local-part case, and can be used once. |
| Official core integrity | Fetched the WordPress 7.2 en_US manifest from the official API. With the external host allowance removed, the scanner checked 3,538 supported core paths, with no skipped paths or findings in that clean installation. |
| Local file and database scans | A baseline and integrity comparison identified a modified fixture with its new SHA-256. A sampled database value was classified separately from fully inspected content. |
| Installation and lifecycle | Reapplied the schema, updated an installed ZIP from schema 2 to schema 3, paused jobs on deactivation, retained data by default on uninstall, and removed only plugin data with explicit opt-in. |
| Multisite | Verified network activation, schema provisioning for a new subsite and the authorized status route. Passkeys remain restricted to eligible single-site requests. |
| Official Plugin Check and dependency audit | Plugin Check 2.2.0 reported zero errors and zero warnings. Composer Audit and npm Audit found no advisories for the checked lockfiles. |

Live mail transport, physical authenticator models, the complete cart-to-payment flow, gateway callbacks, production TLS proxy configurations, MySQL/Redis, and third-party integrations in the compatibility matrix remain untested. The GitHub Actions workflow is included. This workspace has no configured GitHub repository or recorded hosted CI run.

## Security review and corrections

- Updated the ALTCHA widget to 3.9.0 after the first candidate triggered an npm security advisory. The widget interoperates with the v1 SHA-256 protocol. Proofs and email codes have persistent single-use checks.
- Scoped WebAuthn 2.2.0 to the plugin namespace, removed the unused FIDO metadata fetcher, and restricted attestation to the selected none-attestation flow. The application rejects cross-origin responses before signature verification and routes verified sign-in through WordPress authentication hooks.
- Moved Store API enforcement to the dispatch filter after route permission checks. Tests verify a 429 through the real endpoint and confirm that update and existing-order routes are outside this guard.
- Validated the installed WordPress version, package locale, HTTPS source and permitted paths for official checksums. The 32 MiB hash-only file budget covers the large worker in the tested core release. The general malware scanner retains its 8 MiB limit.
- Validated configuration keys and data types and preserved the local uninstall-data choice on import.
- Legacy checks remain in place for log sanitization, path containment, CSRF, capability enforcement, scan leases, recovery encryption, TOTP replay, and unsafe dataset rejection. See the [threat model](threat-model.md) for the residual risks of running security controls inside WordPress PHP.

## Measured performance

Forty warmed, sequential loopback home-page requests per configuration ran on WordPress 7.2, WooCommerce 11.3.2, PHP 8.4.28, Apache and MariaDB 11.4. Checkout throttling, Passkeys and proof of work were disabled for this default-mode measurement.

| Configuration | Median | 95th percentile |
| --- | ---: | ---: |
| Plugin inactive | 59.66 ms | 62.87 ms |
| Plugin active in default Monitor mode | 60.95 ms | 65.26 ms |

The offline official core check handled 3,538 paths in 3.456 seconds through WP-CLI. These are local samples. Production latency, worker concurrency, payment checkout overhead and long-term storage growth were not measured.

## Deliverables and open requirements

This update adds the CheckoutProtection, RegistrationProof, Passkeys and CoreChecksums modules, local WebAuthn and ALTCHA assets, and the extension and browser test scripts. The bootstrap, database schema, registration policy, settings and diagnostics, job engine, WP-CLI commands, packaging tools, lockfiles, translations and release documentation were updated. The [architecture](architecture.md) lists the eight database tables. The [coverage matrix](coverage.md) lists WordPress and WooCommerce hooks, registration and scanner paths, and exclusions.

The ZIP, source handoff ZIP, their SHA-256 manifests and the runtime SBOM are in `dist/`. Remaining requirements include official file repair, broader checkout and gateway protection, early WAF and virtual patches, expanded malware and vulnerability datasets, account quarantine, and wider production compatibility verification.
