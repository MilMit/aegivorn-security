# GitHub infrastructure

Use two public repositories, `aegivorn-security` and `aegivorn-intelligence`. Standard GitHub-hosted runners and GitHub Pages are available for public repositories under GitHub Free. Repository storage and usage limits still apply. The customer uses the WordPress plugin and its own existing database. Central processing uses SQLite in runners and static release assets. [GitHub Actions billing](https://docs.github.com/en/actions/concepts/billing-and-usage) · [GitHub Pages configuration](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site).

## Repository admission

Build separate repository roots with `AEGIVORN_GITHUB_OWNER=OWNER bash tools/github-handoff.sh` from the consolidated source. Extract each archive into its corresponding public repository. Set the default branch and require passing build, integration and advisory checks before merging. Review the generated CODEOWNERS and give its owners repository write access. Set tag rules for `feed-v*`, protect the default branch, and restrict the `feed-release` environment to that branch with a required reviewer. The publication workflow independently requires an annotated tag whose signature GitHub reports verified and whose commit is reachable from the default branch. The signing key for the tag and the Ed25519 feed key can be managed separately. [GitHub environments](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).

Enable private vulnerability reporting in both repositories. Enable Discussions for public research questions and use the provided templates for compatibility and false positives. CodeQL covers JavaScript/TypeScript in Security and Python in Intelligence. PHP continues through WPCS, PHPStan, PHPUnit and WordPress integration checks. Configure secret scanning and required status checks in the repository settings. [Private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository).

## Collection and promotion

The scheduled admitted collector reads the first-party authored advisory compilation at the workflow's exact GitHub commit. It uses bounded conditional requests, normalizes into a temporary SQLite index and emits an unsigned candidate. Only the reviewed source is admitted. Separate entry points for malware, malicious URLs, disposable domains and firewall rules expose their license block and make zero requests while their adapters remain unapproved. Add an adapter with reviewed source permissions and regression coverage before scheduling that category. Keep research samples and private reports out of GitHub.

Set the public GitHub repository variable `FEED_PUBLIC_KEY` to the operator-approved Base64 Ed25519 public key. Configure `FEED_NEXT_VERSION` when preparing a subsequent candidate. Workflows use pinned actions. Pull request workflows just evaluate data, and the repository service never needs the offline private key.

Prepare and approve the AGIP with the [local signer](threat-intelligence.md). Assemble the release directory offline with the same key as the AGIP. Use the complete directory and tag together.

```bash
python3 intelligence/github_ops.py bundle /private/reviewed.agip /public/feed.pub /private/feed.key 1.0.0-beta.7 /public/release-directory
python3 intelligence/github_ops.py verify /public/release-directory /public/feed.pub 1.0.0-beta.7 feed-v2
```

Upload the directory's files to a **draft** release for the signed tag. The two manual publication workflows verify the tag, source ancestry, signature, asset checksums, and monotonic feed version before promoting the draft. The emergency procedure applies the same checks to an explicitly staged release. The success path publishes `manifest.json`, `manifest.sig`, `vulnerabilities.agip`, `SHA256SUMS`, `LICENSES.json` and `CHANGELOG.md`. A failed check leaves the previous public release in place. Configure GitHub Pages to use GitHub Actions. Its workflow verifies the published assets before rendering a static dashboard. A daily workflow run refreshes Pages after a release promoted with the workflow token. [GitHub release assets](https://docs.github.com/en/rest/releases/assets).

## WordPress client

In a site that opts in, pin the public key as documented in [AGIP format and key configuration](datasets.md) and set `AEGIVORN_FEED_REPOSITORY` to `OWNER/aegivorn-intelligence`. The client uses public release information, a detached signed manifest, and an independently signed full AGIP. Pack and manifest must agree about the signer, version and byte digest. It requires WordPress network mode and a trusted key. Release listings and signed URLs are bounded, and asset redirects are limited to GitHub's release asset host.

The periodic check is scheduled from maintenance with jitter. Failures back off to a maximum retry window of about six hours and HTTP rate limits delay the next attempt by at least an hour. Use `wp aegivorn feed status` to inspect the last check or `wp aegivorn feed check --yes` for an explicit attempt within the same cooldown. Offline, air-gapped and safe mode suppress requests. Import an AGIP manually to maintain a disconnected site. Restore a verified predecessor with the Datasets panel or WP-CLI. The version floor survives the restore.

The publication procedure needs actual public repositories, repository policies and release key enrollment. Managed key revocation, source extensions, delta packs and hosted health evidence require subsequent deployment or development.
