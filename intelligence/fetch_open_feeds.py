#!/usr/bin/env python3
"""Aggregate public open threat IP feeds (Spamhaus DROP & Blocklist.de) for MilMit intelligence."""

import json
import sys
import urllib.request
from pathlib import Path

FEEDS = [
    'https://www.spamhaus.org/drop/drop.txt',
    'https://lists.blocklist.de/lists/all.txt',
]


def fetch_feeds(max_entries: int = 2500) -> list[str]:
    entries: list[str] = []
    seen: set[str] = set()
    for url in FEEDS:
        req = urllib.request.Request(url, headers={'User-Agent': 'Aegivorn-MilMit-Intel/1.0'})
        with urllib.request.urlopen(req, timeout=15) as resp:
            for raw in resp.read().decode('utf-8', errors='ignore').splitlines():
                line = raw.split('#', 1)[0].split(';', 1)[0].strip()
                if line and line not in seen:
                    seen.add(line)
                    entries.append(line)
                    if len(entries) >= max_entries:
                        return entries
    return entries


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('threat-ips.json')
    ips = fetch_feeds()
    out.write_text(json.dumps({'source': 'milmit-open-feeds', 'count': len(ips), 'entries': ips}, indent=2), encoding='utf-8')
    print(f'Wrote {len(ips)} threat IP/CIDR entries to {out}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
