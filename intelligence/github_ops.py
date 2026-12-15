"""Operator tools for static GitHub Releases and source collection."""

from argparse import ArgumentParser
import json
from pathlib import Path
import sys
import subprocess

from aegivorn_intelligence.contracts import read
from aegivorn_intelligence.github_source import collect
from aegivorn_threat_feed.publisher import write_new
from aegivorn_threat_feed.release import FILES, admit, assemble
from aegivorn_threat_feed.dashboard import render


def main():
    parser = ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    command = commands.add_parser('collect')
    command.add_argument('category', choices=('vulnerabilities', 'malware', 'malicious-urls', 'disposable-emails', 'firewall'))
    command.add_argument('repository')
    command.add_argument('ref')
    command.add_argument('output', type=Path)
    command.add_argument('--previous', type=Path)
    command = commands.add_parser('bundle')
    command.add_argument('pack', type=Path)
    command.add_argument('public', type=Path)
    command.add_argument('private', type=Path)
    command.add_argument('version')
    command.add_argument('output', type=Path)
    for action in ('verify', 'dashboard'):
        command = commands.add_parser(action)
        command.add_argument('directory', type=Path)
        command.add_argument('public', type=Path)
        command.add_argument('version')
        command.add_argument('tag')
        if action == 'dashboard':
            command.add_argument('repository')
            command.add_argument('output', type=Path)
            command.add_argument('--local-assets', action='store_true')
    args = parser.parse_args()
    try:
        if args.command == 'collect':
            report = collect(args.category, args.repository, args.ref, args.output, args.previous)
        elif args.command == 'bundle':
            report = assemble(args.pack, args.public, args.private, args.version, args.output)
        else:
            report = admit(args.directory, args.public, args.version, args.tag)
            if args.command == 'dashboard':
                render(report, args.repository, args.output, args.local_assets)
                if args.local_assets:
                    for name in (*FILES, 'SHA256SUMS'):
                        write_new(args.output / name, read(args.directory / name))
        print(json.dumps(report, indent=2))
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f'Error: {error}')


if __name__ == '__main__':
    main()
