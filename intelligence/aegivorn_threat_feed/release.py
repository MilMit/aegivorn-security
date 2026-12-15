"""Produce and admit the complete signed GitHub Release layout offline."""

from aegivorn_intelligence.contracts import canonical, decode, digest, read
from aegivorn_threat_feed.publisher import crypto, verify_envelope, write_new

ASSET = 'vulnerabilities.agip'
FILES = ('manifest.json', 'manifest.sig', ASSET, 'LICENSES.json', 'CHANGELOG.md')


def assets(pack, info):
    manifest = info['manifest']
    release = {
        'schema': 1, 'tag': f"feed-v{manifest['dataset_version']}", 'version': manifest['dataset_version'],
        'asset': ASSET, 'sha256': digest(pack), 'size': len(pack),
        'advisory_ranges': info['advisory_count'], 'created': manifest['created'],
        'advisory_identifiers': info['advisory_identifiers'],
        'source': manifest['source'], 'license': manifest['license'],
    }
    licenses = {'source': release['source'], 'license': release['license']}
    changelog = f"# {release['tag']}\n\nAdvisory ranges: {release['advisory_ranges']}\n"
    return {'manifest.json': canonical(release) + b'\n', ASSET: pack,
            'LICENSES.json': canonical(licenses) + b'\n', 'CHANGELOG.md': changelog.encode()}


def assemble(pack, public, private, version, output):
    payload = read(pack)
    values = assets(payload, verify_envelope(payload, public, version))
    signature = crypto('sign', private, body=values['manifest.json'])
    crypto('verify', read(public, 128).decode().strip(), signature.decode(), body=values['manifest.json'])
    values['manifest.sig'] = signature + b'\n'
    values['SHA256SUMS'] = sums(values)
    output.mkdir()
    for name, value in values.items():
        write_new(output / name, value)
    return decode(values['manifest.json'])


def sums(values):
    return ''.join(f'{digest(values[name])}  {name}\n' for name in sorted(FILES)).encode()


def admit(directory, public, version, tag):
    values = {name: read(directory / name, 700000 if name == ASSET else 8192) for name in FILES}
    crypto('verify', read(public, 128).decode().strip(), values['manifest.sig'].decode().strip(), body=values['manifest.json'])
    info = verify_envelope(values[ASSET], public, version)
    for name, expected in assets(values[ASSET], info).items():
        if values[name] != expected:
            raise ValueError(f'Release asset disagrees with the verified AGIP: {name}')
    if read(directory / 'SHA256SUMS', 8192) != sums(values):
        raise ValueError('Release file checksums do not match')
    manifest = decode(values['manifest.json'])
    if manifest['tag'] != tag:
        raise ValueError('Git tag and signed release version differ')
    return manifest
