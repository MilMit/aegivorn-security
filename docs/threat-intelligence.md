# Aegivorn threat intelligence

The WordPress plugin, `aegivorn_intelligence` source contracts and inbox, `aegivorn_threat_feed` publisher and `aegivorn_lab` evaluation modules live in a single source tree. Run the research tooling with Python 3.10+ and PHP with Sodium. Plugin installations have no requirement for those tools, an external API, or internet access.

## Sources and license admission

The initial release contains one WordPress advisory in three affected-version intervals, independently compiled and distributed under GPL-2.0-or-later. The license covers this compilation. Each record links to the vendor source. The vulnerability identifier in this package is a GHSA, and the dashboard counts it once even though it has three ranges. [WordPress vendor advisory](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-4w3m-c66w-69mg).

The source registry at `intelligence/source-registry.json` in the source handoff records the release admission decision separately from the source URL. Only the authored WordPress metadata is admitted by the current publisher. External references stay excluded while redistribution, commercial use, attribution and ingestion requirements are under review. Existing SHA-256 and disposable-domain runtime readers accept trusted AGIP v1 data. This first publisher builds advisory-only stable candidates.

## Prepare and sign offline

Run the tests and prepare a review candidate from the source checkout. The output directory must be new.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 intelligence/test_pipeline.py -v
PYTHONDONTWRITEBYTECODE=1 python3 intelligence/aegivorn_intel.py prepare resources/advisories.json /path/to/unsigned-draft --version 2
```

Preparation checks source admission, bounded record syntax, conflicting intervals and duplicates. It evaluates a separately written set of labelled version cases and reports processing cost. Review `review.json`, vendor links and the exact `body_sha256` before signing. CI produces only the unsigned review candidate. Keep private keys in an owner-only directory outside the source checkout and deployment directory. [PHP Sodium detached signature documentation](https://www.php.net/manual/en/function.sodium-crypto-sign-detached.php).

```bash
python3 intelligence/aegivorn_intel.py keygen /path/to/private/release.key > /path/to/public/release.pub
python3 intelligence/aegivorn_intel.py sign /path/to/unsigned-draft/body.json /path/to/private/release.key /path/to/release.agip --approved-sha256 COPY_REVIEWED_BODY_SHA256
python3 intelligence/aegivorn_intel.py verify /path/to/release.agip /path/to/public/release.pub --plugin-version 1.0.0-beta.6
```

A reviewed pack may be transferred on local media or served by a mirror. Pin its public key separately. Verify bytes on the destination and import from the Datasets screen or WP-CLI. The operator manages rotation and revocation by replacing the configured set of public keys. The plugin verifies stored envelopes with the current keys. If necessary, explicitly restore the previous verified release. The highest accepted version survives recovery and key removal. [AGIP format and configuration](datasets.md).

The generation named `aegivorn-advisories-v2.agip` in the local handoff uses a single-use demonstration signing key. Its public key and checksums are adjacent to the package. Replace that trust anchor with an operator-controlled release key for recurring operational releases. No private key ships in the handoff.

For an explicit HTTPS mirror, install the trusted release key separately and pin the full AGIP file digest. The operator CLI resumes an interrupted transfer when the mirror serves the requested byte range. It verifies the complete bytes and Ed25519 signature before creating the destination file. Use `--ca-file` for a privately administered CA on a local network.

```bash
python3 intelligence/aegivorn_intel.py mirror-fetch https://mirror.example/release.agip /path/to/selected.agip /path/to/release.pub --sha256 TRUSTED_AGIP_SHA256 --plugin-version 1.0.0-beta.6
```

## Corpus and local reports

The corpus helper hashes regular files in a pinned local ZIP or TAR archive. It checks paths and resource bounds without extracting or running any sample and produces a file-hash inventory. Compare the input archive's checksum with an independently obtained vendor value before treating it as a reference. A matching archive establishes byte identity with the pinned artifact, while the advisory evaluation measures matching on the listed version cases. [WordPress checksum documentation](https://developer.wordpress.org/cli/commands/core/verify-checksums/).

```bash
python3 intelligence/aegivorn_intel.py corpus /path/to/vendor.tar.gz /path/to/inventory.json --sha256 TRUSTED_ARCHIVE_SHA256 --source https://vendor.example/archive.tar.gz --version 1.2.3
```

The file scan result can export a reviewed report with just its type and SHA-256. Preview it locally, then confirm intake into the research SQLite inbox. Human review changes report status. Reports never enter the publishing validator as release records.

```bash
python3 intelligence/aegivorn_intel.py intake /private/inbox.sqlite3 /path/to/report.json
python3 intelligence/aegivorn_intel.py intake /private/inbox.sqlite3 /path/to/report.json --confirm
python3 intelligence/aegivorn_intel.py inbox /private/inbox.sqlite3
python3 intelligence/aegivorn_intel.py inbox /private/inbox.sqlite3 --id 1 --status reviewed
```

Share security defects through the project disclosure channel. Review false positives against original evidence and corroborating sources before creating a release candidate. [Responsible disclosure](../SECURITY.md).

## Current scope

The initial release carries no malware hash rules, no WAF rules, no externally harvested signatures and no executable package members. The publisher limits advisory coverage to the independently reviewed WordPress ranges. Research and emergency channels, external source sync, automatic mirror distribution, root-signed scoped key sets, community hosting and AI-assisted review remain open. See [the requirements matrix](feature-status.md) for section-level status.
