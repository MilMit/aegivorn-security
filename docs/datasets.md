# Offline datasets

The bundled metadata contains three WordPress branch intervals for one public advisory. It has no bundled third-party malware hashes. Heuristics remain available with an empty hash list. Advisory matches are limited to the exact product/version intervals published in a local dataset.

Administrators can import a JSON envelope with base64-encoded `payload` and `signature` properties. The signature is a detached Ed25519 signature over the exact decoded payload bytes. Set `AEGIVORN_DATASET_PUBLIC_KEY` in the site's configuration to the administrator-approved base64-encoded 32-byte public key. Keep the corresponding secret on a separate system with restricted access. Aegivorn verifies it using PHP Sodium before reading the decoded payload as data.

The payload fields are `version` (strictly increasing positive integer), `date` (UTC date in YYYY-MM-DD format), `source`, `license`, `domains`, `hashes`, and `advisories`. Hash keys are lowercase SHA-256 file digests, mapped to bounded rule identifiers. Advisory records define `id`, `product`, `from` (inclusive), `fixed` (exclusive), `severity`, and `url`. Use `core:wordpress`, `php:php`, `plugin:basename/file.php`, `mu:file.php`, or `theme:stylesheet` as the product identifier. Create separate intervals for branches that receive separate backports. Installed versions and reported metadata must be checked against the vendor source.

Choose **Download verified preview** on the Datasets screen to verify a pasted envelope and download its metadata, record counts, and import eligibility without changing the active dataset. Import with the **Datasets** tab or `wp aegivorn signatures import <file>`. The envelope size is limited to 700,000 bytes and the payload to 500,000 bytes. A signed dataset has the authority of the configured key. Review its provenance, coverage and redistribution rights before import. Imports never download or execute code or follow URLs in the payload. The workspace accepts a local file or pasted text. A new signed import saves the preceding verified release for one explicit rollback. Recovery preserves the highest accepted version. Publish a new, higher version to restore content after a rollback.

An optional `AEGIVORN_DATASET_PUBLIC_KEYS` constant maps up to eight named identifiers to Base64 Ed25519 public keys. When the map is set, it replaces legacy single-key trust. Add a replacement public key before distributing a newly signed release, then remove the retired public key when appropriate. For releases imported with this version, the active envelope is verified against the current trust set and plugin compatibility before use. If it fails, the bundled dataset remains active and the import floor stays in force. A legacy cache lacks its signed envelope and must be replaced with a higher signed version when switching to the new key map.

WP-CLI can explicitly restore the previous eligible release with `wp aegivorn signatures rollback --yes`. The plugin also offers that action under **Datasets**. The [intelligence guide](threat-intelligence.md) describes the separate publisher, approval gate and sample artifacts.

## AGIP format version 1

An `.agip` file is a text JSON envelope with the same base64 `payload` and `signature` fields as legacy imports. Sign the decoded payload bytes with Ed25519 using the operator's trusted key. The decoded payload contains exactly two properties, `manifest` and `dataset_payload`. The latter is base64 for the exact UTF-8 bytes of the seven-field dataset described above.

The manifest contains these nine fields.

| Field | Value |
| --- | --- |
| `format` | `aegivorn-intelligence-pack` |
| `schema` | Integer `1` |
| `dataset_version` | Same integer as the dataset's `version` |
| `created` | Same UTC date as the dataset's `date` |
| `source`, `license` | Exactly the dataset's source and license |
| `aegivorn_min`, `aegivorn_max_exclusive` | Lower inclusive and upper exclusive compatible Aegivorn versions |
| `dataset_sha256` | Lowercase SHA-256 of the decoded dataset bytes |

Preview verifies the signature, version compatibility and hash before showing metadata. Activation also checks that the dataset version exceeds the installed version. The 700 KB envelope and 500 KB signed payload limits include the manifest and inner base64. The format has one fixed data payload, with zero archive extraction, filenames or executable resources. Import it from local media with `wp aegivorn signatures import /path/to/pack.agip` or paste its text in the Datasets screen. Existing signed dataset envelopes remain supported.
