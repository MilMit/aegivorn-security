# Aegivorn Security

**Independent Protection. Complete Control.**

Aegivorn Security is a self-hosted WordPress security plugin by [MilMit](https://github.com/MilMit). The 1.0.0-beta.7 build is available for staging evaluation at [MilMit/aegivorn-security](https://github.com/MilMit/aegivorn-security).

- [Installation and recovery in English](docs/installation.md)
- [راهنمای نصب، استفاده و بازیابی](docs/fa.md)
- [Security workspace, Updates and offline rescue](docs/workspace.md) · [Feature status 1–254](docs/feature-status.md)
- [راهنمای میزبانی محدود و نصب آفلاین](docs/network-resilience-fa.md) · [راهنمای سپر مدیریت](docs/admin-shield-fa.md)
- [Wordfence 9.0.1 static feature audit](docs/wordfence-feature-parity.md)
- [Architecture and threat model](docs/architecture.md) · [Threat model](docs/threat-model.md)
- [Coverage and compatibility](docs/coverage.md) · [Validation and performance](docs/validation.md)
- [راهنمای آنتی‌ویروس و فایل‌های حساس](docs/antivirus-fa.md) · [Selected ASVS verification](docs/security-verification.md)
- [GitHub infrastructure and release workflow](docs/github-infrastructure.md)
- [Independent intelligence tooling and data provenance](docs/threat-intelligence.md)
- [Offline data](docs/datasets.md) · [Vulnerability reporting](SECURITY.md)
- [انتقال سورس و ادامهٔ توسعه](docs/handoff.md)

Build the installable ZIP locally with `npm run build`. Development dependencies are installed separately using the committed Composer lockfile. The runtime includes the scoped WebAuthn library and the local ALTCHA widget. The third-party notices included with both packages document attribution and reproducible dependency sources.
