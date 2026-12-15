"""Strict, deterministic data-only contracts for the stable AGIP publisher."""

from datetime import date
import base64
import hashlib
import json
import re
import sqlite3

BODY_LIMIT = 500_000
ENVELOPE_LIMIT = 700_000
SCHEMA = 'aegivorn-intelligence-pack'
FIRST_PARTY_SOURCE = 'aegivorn-wordpress-advisories'
SOURCE_NAME = 'WordPress Security Team advisory metadata'
LICENSE = 'GPL-2.0-or-later'
ADVISORY_PREFIX = 'https://github.com/WordPress/wordpress-develop/security/advisories/'
DATA_FIELDS = {'version', 'date', 'source', 'license', 'advisories', 'domains', 'hashes'}
RECORD_FIELDS = {'id', 'product', 'from', 'fixed', 'severity', 'url'}
VERSION_PATTERN = re.compile(r'[0-9]{1,5}(?:\.[0-9]{1,5}){2}(?:-(?:alpha|beta|rc)\.[0-9]{1,5})?')


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_keys)


def read(path, limit=ENVELOPE_LIMIT):
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('Input exceeds its size limit')
    return raw


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def b64(raw):
    return base64.b64encode(raw).decode('ascii')


def release_tuple(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}', value):
        raise ValueError('Expected a bounded numeric vendor version')
    parts = tuple(map(int, value.split('.')))
    return parts + (0,) * (4 - len(parts))


def compatible_tuple(value):
    if not isinstance(value, str) or not VERSION_PATTERN.fullmatch(value):
        raise ValueError('Invalid Aegivorn compatibility version')
    version, _, prerelease = value.partition('-')
    order = {'alpha': 0, 'beta': 1, 'rc': 2, '': 3}
    phase, _, number = prerelease.partition('.')
    return (*map(int, version.split('.')), order[phase], int(number or 0))


def compile_dataset(candidate, registry, release_version):
    source = registry.get(FIRST_PARTY_SOURCE, {})
    if not all(source.get(key) is True for key in ('redistribution_approved', 'commercial_use_approved')) or source.get('license') != LICENSE:
        raise ValueError('Source lacks stable release admission')
    if not isinstance(candidate, dict) or set(candidate) != DATA_FIELDS:
        raise ValueError('Dataset must contain the seven AGIP v1 fields')
    if type(release_version) is not int or not 1 <= release_version <= 2_147_483_647:
        raise ValueError('Invalid dataset version')
    if candidate['source'] != SOURCE_NAME or candidate['license'] not in {LICENSE, LICENSE + ' for this independently compiled metadata'}:
        raise ValueError('Source or license is outside the approved compilation')
    if type(candidate['date']) is not str or date.fromisoformat(candidate['date']).isoformat() != candidate['date']:
        raise ValueError('Expected a calendar date in YYYY-MM-DD format')
    if candidate['domains'] != [] or candidate['hashes'] != {}:
        raise ValueError('Stable publisher accepts advisory records only')
    records = candidate['advisories']
    if not isinstance(records, list) or not records or len(records) > 5000:
        raise ValueError('Advisory list is missing or out of bounds')
    intervals = {}
    with sqlite3.connect(':memory:') as index:
        index.execute('CREATE TABLE records (canonical BLOB PRIMARY KEY)')
        for record in records:
            if not isinstance(record, dict) or set(record) != RECORD_FIELDS or not all(isinstance(value, str) for value in record.values()):
                raise ValueError('Invalid or additional advisory fields')
            item = record['id']
            if (not re.fullmatch(r'GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}', item)
                    or record['product'] != 'core:wordpress' or record['url'] != ADVISORY_PREFIX + item
                    or record['severity'] not in {'low', 'medium', 'high', 'critical'}):
                raise ValueError('Advisory does not match approved record provenance')
            start, end = release_tuple(record['from']), release_tuple(record['fixed'])
            if start >= end:
                raise ValueError('Empty or reversed advisory interval')
            if index.execute('INSERT OR IGNORE INTO records VALUES (?)', (canonical(record),)).rowcount == 0:
                continue
            ranges = intervals.setdefault(item, [])
            if any(start < old_end and old_start < end for old_start, old_end in ranges):
                raise ValueError('Overlapping intervals for the same advisory')
            ranges.append((start, end))
        normalized = [decode(row[0]) for row in index.execute('SELECT canonical FROM records ORDER BY canonical')]
    return dict(candidate, version=release_version, license=LICENSE, advisories=normalized), len(records) - len(normalized)


def build_body(dataset, minimum, maximum):
    if compatible_tuple(minimum) >= compatible_tuple(maximum):
        raise ValueError('Empty Aegivorn compatibility interval')
    body = canonical({
        'manifest': {
            'format': SCHEMA, 'schema': 1, 'dataset_version': dataset['version'],
            'created': dataset['date'], 'source': dataset['source'], 'license': dataset['license'],
            'aegivorn_min': minimum, 'aegivorn_max_exclusive': maximum,
            'dataset_sha256': digest(canonical(dataset)),
        },
        'dataset_payload': b64(canonical(dataset)),
    })
    if len(body) > BODY_LIMIT:
        raise ValueError('AGIP body exceeds its size limit')
    return body


def validate_body(raw, registry):
    if len(raw) > BODY_LIMIT:
        raise ValueError('AGIP body exceeds its size limit')
    pack = decode(raw)
    if not isinstance(pack, dict) or set(pack) != {'manifest', 'dataset_payload'} or not isinstance(pack['manifest'], dict):
        raise ValueError('Invalid AGIP body')
    manifest = pack['manifest']
    dataset_bytes = base64.b64decode(pack['dataset_payload'], validate=True)
    data = decode(dataset_bytes)
    normalized, duplicates = compile_dataset(data, registry, data['version'])
    if duplicates or raw != build_body(normalized, manifest['aegivorn_min'], manifest['aegivorn_max_exclusive']):
        raise ValueError('AGIP manifest or normalized dataset does not match')
    return manifest, normalized
