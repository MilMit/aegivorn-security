"""Opt-in HTTPS transfer with resumable staging and independent AGIP verification."""

import http.client
import re
import ssl
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, Request

from aegivorn_intelligence.contracts import ENVELOPE_LIMIT, digest, read
from aegivorn_threat_feed.publisher import verify_envelope, write_new


class ExplicitMirror(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, output, public_key, plugin_version, expected, ca_file=None):
    target = urlsplit(url)
    if target.scheme != 'https' or not target.hostname or target.username is not None or target.fragment:
        raise ValueError('Use an explicit HTTPS mirror URL without credentials or a fragment')
    if not re.fullmatch(r'[a-f0-9]{64}', expected):
        raise ValueError('A pinned AGIP SHA-256 is required')
    if output.exists() or output.is_symlink():
        raise ValueError('Use a new output file')
    stage = output.with_name(output.name + '.' + expected[:16] + '.part')
    if stage.is_symlink() or (stage.exists() and not stage.is_file()):
        raise ValueError('Mirror staging path must be a regular file')
    offset = stage.stat().st_size if stage.exists() else 0
    if offset > ENVELOPE_LIMIT:
        raise ValueError('Existing partial file exceeds the transfer limit')
    if offset:
        current = read(stage)
    else:
        current = b''
    if not offset or digest(current) != expected:
        opener = build_opener(ExplicitMirror(), HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))
        headers = {'Accept-Encoding': 'identity'}
        if offset:
            headers['Range'] = f'bytes={offset}-'
        request = Request(url, headers=headers)
        with opener.open(request, timeout=15) as response:
            if response.headers.get('Content-Encoding', 'identity').lower() != 'identity':
                raise ValueError('The mirror must serve the original AGIP bytes')
            total = None
            if response.status == 206 and offset:
                match = re.fullmatch(r'bytes (\d{1,7})-(\d{1,7})/(\d{1,7})', response.headers.get('Content-Range', ''))
                if not match or int(match[1]) != offset or int(match[2]) + 1 != int(match[3]):
                    raise ValueError('Mirror returned an unexpected partial range')
                total = int(match[3])
            elif response.status == 200:
                offset = 0
                declared = response.headers.get('Content-Length')
                if declared is not None:
                    if not re.fullmatch(r'\d{1,7}', declared):
                        raise ValueError('Invalid mirror content length')
                    total = int(declared)
            else:
                raise ValueError('Mirror did not return the requested bytes')
            if total is not None and not offset < total <= ENVELOPE_LIMIT:
                raise ValueError('Mirror response exceeds the transfer limit')
            size = offset
            try:
                with stage.open('ab' if offset else 'wb') as stream:
                    for part in iter(lambda: response.read1(65536), b''):
                        size += len(part)
                        if size > ENVELOPE_LIMIT or (total is not None and size > total):
                            raise ValueError('Mirror exceeded its declared transfer length')
                        stream.write(part)
            except http.client.HTTPException as error:
                raise ValueError('Mirror transfer interrupted. Retry to resume.') from error
            if total is not None and size != total:
                raise ValueError('Mirror transfer interrupted. Retry to resume.')
        current = read(stage)
    if digest(current) != expected:
        stage.unlink()
        raise ValueError('Mirror bytes did not match the pinned AGIP digest')
    report = verify_envelope(current, public_key, plugin_version)
    write_new(output, current)
    stage.unlink()
    return report
