"""Fetch the one admitted, first-party advisory file from a pinned GitHub commit."""

import re
from urllib.error import HTTPError
from urllib.request import build_opener, Request

from aegivorn_intelligence.contracts import canonical, compile_dataset, decode, read
from aegivorn_threat_feed.mirror import ExplicitMirror
from aegivorn_threat_feed.publisher import registry, write_new

SOURCE_LIMIT = 500000


def collect(category, repository, ref, output, previous=None):
    if category != 'vulnerabilities':
        return {'category': category, 'status': 'blocked', 'reason': 'no licensed collection adapter is approved'}
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}/aegivorn-intelligence', repository) or not re.fullmatch(r'[a-f0-9]{40}', ref):
        raise ValueError('Collection requires the configured intelligence repository and an exact GitHub commit')
    url = f'https://raw.githubusercontent.com/{repository}/{ref}/resources/advisories.json'
    cached = {}
    if previous and (previous / 'collection.json').is_file():
        candidate = decode(read(previous / 'collection.json', 8192))
        if candidate.get('url') == url and (previous / 'candidate.json').is_file():
            cached = candidate
    headers = {'User-Agent': 'Aegivorn-Intel', 'Accept-Encoding': 'identity'}
    for metadata, header in [('etag', 'If-None-Match'), ('last_modified', 'If-Modified-Since')]:
        value = cached.get(metadata)
        if isinstance(value, str) and len(value) <= 256 and not any(ord(ch) < 32 or ord(ch) > 126 for ch in value):
            headers[header] = value
    try:
        with build_opener(ExplicitMirror()).open(Request(url, headers=headers), timeout=12) as result:
            raw = result.read(SOURCE_LIMIT + 1)
            if len(raw) > SOURCE_LIMIT:
                raise ValueError('Source exceeds the bounded advisory size')
            cache = {'etag': result.headers.get('ETag'), 'last_modified': result.headers.get('Last-Modified')}
            status = 'collected'
    except HTTPError as error:
        if error.code != 304 or not cached:
            raise
        raw = read(previous / 'candidate.json', SOURCE_LIMIT)
        cache = {key: cached.get(key) for key in ('etag', 'last_modified')}
        status = 'not-modified'
    data = decode(raw)
    compile_dataset(data, registry(), data['version'])
    output.mkdir()
    report = dict(cache, category=category, status=status, url=url, version=data['version'])
    write_new(output / 'candidate.json', canonical(data) + b'\n')
    write_new(output / 'collection.json', canonical(report) + b'\n')
    return report
