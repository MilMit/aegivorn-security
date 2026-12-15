"""Reject errors in the file-by-file JSON emitted by the Plugin Check WP-CLI command."""

import json
import pathlib
import sys

found = []
for line in pathlib.Path(sys.argv[1]).read_text().splitlines():
    if line.startswith("["):
        found.extend(json.loads(line))
errors = [finding for finding in found if finding.get("type") == "ERROR"]
print(f"Plugin Check reported {len(errors)} errors and {len(found) - len(errors)} other findings.")
sys.exit(bool(errors))
