# Aegivorn Intelligence

Independent data-only release tools for Aegivorn Security. All local workflows use Python 3.10+ and PHP with Sodium. Contract validation, the hash inbox, corpus inventory, repository collection, and the offline signing helper also run without WordPress.

- [GitHub configuration and release workflow](docs/github-infrastructure.md)
- [Data provenance and offline signer](docs/threat-intelligence.md)
- [AGIP wire format](docs/datasets.md)

Run local tests with `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s intelligence -p 'test_*.py'`.
