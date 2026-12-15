"""Aegivorn offline research and release CLI."""
from argparse import ArgumentParser
import binascii
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import zipfile

from aegivorn_intelligence.contracts import canonical
from aegivorn_intelligence.inbox import receive, triage, STATES
from aegivorn_lab.corpus import inventory
from aegivorn_threat_feed import publisher
from aegivorn_threat_feed.mirror import fetch


def main():
    parser = ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    command = commands.add_parser('prepare', help='Build and evaluate an unsigned stable candidate')
    command.add_argument('dataset', type=Path)
    command.add_argument('output', type=Path)
    command.add_argument('--version', type=int, required=True)
    command.add_argument('--minimum', default='1.0.0-beta.2')
    command.add_argument('--maximum', default='2.0.0')
    command = commands.add_parser('keygen', help='Create a local Ed25519 key outside the source checkout')
    command.add_argument('private_key', type=Path)
    command = commands.add_parser('sign', help='Sign a selected candidate with an explicitly approved SHA-256')
    command.add_argument('body', type=Path)
    command.add_argument('private_key', type=Path)
    command.add_argument('output', type=Path)
    command.add_argument('--approved-sha256', required=True)
    command = commands.add_parser('verify', help='Verify an AGIP against a pinned public key')
    command.add_argument('pack', type=Path)
    command.add_argument('public_key', type=Path)
    command.add_argument('--plugin-version', required=True)
    command = commands.add_parser('mirror-fetch', help='Fetch an AGIP manually from an HTTPS mirror')
    command.add_argument('url')
    command.add_argument('output', type=Path)
    command.add_argument('public_key', type=Path)
    command.add_argument('--sha256', required=True)
    command.add_argument('--plugin-version', required=True)
    command.add_argument('--ca-file', type=Path)
    command = commands.add_parser('corpus', help='Inventory a pinned local archive without extracting it')
    command.add_argument('archive', type=Path)
    command.add_argument('output', type=Path)
    command.add_argument('--sha256', required=True)
    command.add_argument('--source', required=True)
    command.add_argument('--version', required=True)
    command = commands.add_parser('intake', help='Preview or queue a local hash-only report')
    command.add_argument('database', type=Path)
    command.add_argument('report', type=Path)
    command.add_argument('--confirm', action='store_true')
    command = commands.add_parser('inbox', help='List or update local research reports')
    command.add_argument('database', type=Path)
    command.add_argument('--id', type=int)
    command.add_argument('--status', choices=STATES)
    args = parser.parse_args()
    try:
        if args.command == 'prepare':
            report = publisher.prepare(args.dataset, args.version, args.minimum, args.maximum, args.output)
        elif args.command == 'keygen':
            print(publisher.crypto('keygen', args.private_key).decode('ascii'))
            return
        elif args.command == 'sign':
            report = publisher.sign(args.body, args.approved_sha256, args.private_key, args.output)
        elif args.command == 'verify':
            report = publisher.verify(args.pack, args.public_key, args.plugin_version)
        elif args.command == 'mirror-fetch':
            report = fetch(args.url, args.output, args.public_key, args.plugin_version, args.sha256, args.ca_file)
        elif args.command == 'corpus':
            report = inventory(args.archive, args.sha256, args.source, args.version)
            publisher.write_new(args.output, canonical(report) + b'\n')
            report = {'files': len(report['files']), 'archive_sha256': report['archive_sha256']}
        elif args.command == 'intake':
            report = receive(args.database, args.report, args.confirm)
        else:
            report = triage(args.database, args.id, args.status)
        print(json.dumps(report, indent=2, ensure_ascii=False))
    except (ValueError, KeyError, TypeError, OSError, RecursionError, binascii.Error, sqlite3.Error, subprocess.TimeoutExpired, tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f'Error: {error}')


if __name__ == '__main__':
    main()
