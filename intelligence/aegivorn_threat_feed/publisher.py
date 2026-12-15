"""Prepare, review, sign and verify data-only AGIP releases."""

import base64
from pathlib import Path
import subprocess

from aegivorn_intelligence.contracts import (
    BODY_LIMIT, ENVELOPE_LIMIT, b64, build_body, canonical, compile_dataset,
    compatible_tuple, decode, digest, read, validate_body,
)
from aegivorn_lab.evaluation import evaluate

ROOT = Path(__file__).resolve().parents[1]
SIGNER = ROOT / 'aegivorn_threat_feed' / 'ed25519.php'


def registry():
    return decode(read(ROOT / 'source-registry.json'))


def crypto(action, *params, body=b''):
    result = subprocess.run(
        ['php', str(SIGNER), action, *map(str, params)],
        input=body, capture_output=True, timeout=15, check=False,
    )
    if result.returncode:
        raise ValueError(result.stderr.decode(errors='replace').strip() or 'Ed25519 helper failed')
    return result.stdout.strip()


def write_new(path, value):
    with path.open('xb') as stream:
        stream.write(value)


def prepare(candidate, version, minimum, maximum, output):
    dataset, repeats = compile_dataset(decode(read(candidate)), registry(), version)
    body = build_body(dataset, minimum, maximum)
    report = {
        'channel': 'stable-candidate', 'dataset_version': version,
        'body_sha256': digest(body), 'duplicates_removed': repeats,
        'record_count': len(dataset['advisories']),
        'distinct_advisories': len({row['id'] for row in dataset['advisories']}),
        'engines': ['exact-advisory-version-interval'], 'source_license': dataset['license'],
        'regression': evaluate(dataset),
    }
    output.mkdir()
    write_new(output / 'body.json', body)
    write_new(output / 'review.json', canonical(report) + b'\n')
    return report


def sign(draft, approved_sha256, keyfile, output):
    body = read(draft, BODY_LIMIT)
    if digest(body) != approved_sha256:
        raise ValueError('The approval fingerprint does not match the release body')
    manifest, dataset = validate_body(body, registry())
    evaluate(dataset)
    signature = crypto('sign', keyfile, body=body).decode('ascii')
    envelope = canonical({'payload': b64(body), 'signature': signature}) + b'\n'
    if len(envelope) > ENVELOPE_LIMIT:
        raise ValueError('AGIP envelope exceeds its limit')
    write_new(output, envelope)
    return {'dataset_version': manifest['dataset_version'], 'body_sha256': digest(body), 'agip_sha256': digest(envelope)}


def verify(path, public, plugin_version):
    return verify_envelope(read(path), public, plugin_version)


def verify_envelope(envelope, public, plugin_version):
    if len(envelope) > ENVELOPE_LIMIT:
        raise ValueError('AGIP envelope exceeds its limit')
    block = decode(envelope)
    if not isinstance(block, dict) or set(block) != {'payload', 'signature'}:
        raise ValueError('Invalid AGIP envelope fields')
    raw = base64.b64decode(block['payload'], validate=True)
    key = read(public, 128).decode('ascii').strip()
    if len(base64.b64decode(key, validate=True)) != 32 or len(base64.b64decode(block['signature'], validate=True)) != 64:
        raise ValueError('Invalid Ed25519 field length')
    crypto('verify', key, block['signature'], body=raw)
    manifest, dataset = validate_body(raw, registry())
    if not compatible_tuple(manifest['aegivorn_min']) <= compatible_tuple(plugin_version) < compatible_tuple(manifest['aegivorn_max_exclusive']):
        raise ValueError('AGIP is incompatible with the selected plugin version')
    return {'signature': 'verified', 'manifest': manifest, 'advisory_count': len(dataset['advisories']),
            'advisory_identifiers': len({row['id'] for row in dataset['advisories']}),
            'agip_sha256': digest(envelope)}
