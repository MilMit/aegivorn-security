"""Standard-library tests. All keys and corpus members are temporary fixtures."""
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
import ssl
import subprocess
import tempfile
from threading import Thread
import unittest
import zipfile

from aegivorn_intelligence.contracts import b64, canonical, compile_dataset, decode, digest, read
from aegivorn_intelligence.inbox import receive, triage
from aegivorn_lab.corpus import inventory
from aegivorn_threat_feed import publisher
from aegivorn_threat_feed.mirror import fetch


class PipelineTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.original = Path(__file__).resolve().parents[1] / 'resources/advisories.json'
        self.candidate = decode(read(self.original))

    def test_duplicates_and_provenance(self):
        self.candidate['advisories'].append(self.candidate['advisories'][0])
        compiled, duplicates = compile_dataset(self.candidate, publisher.registry(), 2)
        self.assertEqual((len(compiled['advisories']), duplicates), (3, 1))
        registry = deepcopy(publisher.registry())
        registry['aegivorn-wordpress-advisories']['redistribution_approved'] = False
        with self.assertRaisesRegex(ValueError, 'admission'):
            compile_dataset(self.candidate, registry, 2)
        self.candidate['advisories'][0]['url'] = 'https://example.test/unreviewed-advisory'
        with self.assertRaisesRegex(ValueError, 'provenance'):
            compile_dataset(self.candidate, publisher.registry(), 2)

    def test_conflicts_and_unreviewed_ranges(self):
        overlap = dict(self.candidate['advisories'][0], fixed='6.9.10')
        self.candidate['advisories'].append(overlap)
        with self.assertRaisesRegex(ValueError, 'Overlapping'):
            compile_dataset(self.candidate, publisher.registry(), 2)
        self.candidate['advisories'].pop()
        self.candidate['advisories'][0]['fixed'] = '6.9.12'
        path = self.directory / 'changed.json'
        path.write_bytes(canonical(self.candidate))
        with self.assertRaisesRegex(ValueError, 'reviewed vendor intervals'):
            publisher.prepare(path, 2, '1.0.0-beta.2', '2.0.0', self.directory / 'draft')

    def test_signed_package_and_rejection(self):
        directory = self.directory
        report = publisher.prepare(self.original, 2, '1.0.0-beta.2', '2.0.0', directory / 'draft')
        private = directory / 'key'
        public = directory / 'key.pub'
        public.write_bytes(publisher.crypto('keygen', private))
        pack = directory / 'release.agip'
        body = directory / 'draft' / 'body.json'
        with self.assertRaisesRegex(ValueError, 'fingerprint'):
            publisher.sign(body, '0' * 64, private, pack)
        publisher.sign(body, report['body_sha256'], private, pack)
        self.assertEqual(publisher.verify(pack, public, '1.0.0-beta.6')['advisory_count'], 3)
        with self.assertRaisesRegex(ValueError, 'incompatible'):
            publisher.verify(pack, public, '2.0.0')
        altered = decode(read(pack))
        altered['payload'] = b64(b'{}')
        corrupt = directory / 'corrupt.agip'
        corrupt.write_bytes(canonical(altered))
        with self.assertRaisesRegex(ValueError, 'verification failed'):
            publisher.verify(corrupt, public, '1.0.0-beta.6')
        # A trusted signature cannot turn an extra executable-named member into data.
        malformed_body = decode(read(body))
        malformed_body['extra.php'] = 'ordinary inert fixture text'
        raw = canonical(malformed_body)
        corrupt.write_bytes(canonical({'payload': b64(raw), 'signature': publisher.crypto('sign', private, body=raw).decode()}))
        with self.assertRaisesRegex(ValueError, 'Invalid AGIP body'):
            publisher.verify(corrupt, public, '1.0.0-beta.6')

    def test_corpus_fails_closed(self):
        archive = self.directory / 'fixture.zip'
        output = BytesIO()
        with zipfile.ZipFile(output, 'w') as stream:
            stream.writestr('folder/plain.txt', 'Harmless corpus text.')
        archive.write_bytes(output.getvalue())
        with self.assertRaisesRegex(ValueError, 'operator pin'):
            inventory(archive, '0' * 64, 'test', '1')
        self.assertEqual(len(inventory(archive, digest(archive.read_bytes()), 'test', '1')['files']), 1)
        with zipfile.ZipFile(archive, 'w') as stream:
            stream.writestr('../outside.txt', 'Harmless corpus text.')
        with self.assertRaisesRegex(ValueError, 'Unsafe archive member path'):
            inventory(archive, digest(archive.read_bytes()), 'test', '1')

    def test_hash_only_inbox(self):
        source = self.directory / 'report.json'
        database = self.directory / 'inbox.sqlite3'
        record = {'schema': 1, 'kind': 'false-positive', 'sha256': 'a' * 64}
        source.write_bytes(canonical(record))
        self.assertEqual(receive(database, source, False), {'preview': record})
        self.assertFalse(database.exists())
        first = receive(database, source, True)
        self.assertEqual((first['status'], first['duplicate']), ('pending', False))
        self.assertEqual(triage(database, first['id'], 'reviewed')['status'], 'reviewed')
        self.assertTrue(receive(database, source, True)['duplicate'])
        source.write_bytes(canonical(dict(record, file='private-path')))
        with self.assertRaisesRegex(ValueError, 'typed hash report'):
            receive(database, source, True)

    def test_https_mirror_resume_and_digest(self):
        private = self.directory / 'release.key'
        public = self.directory / 'release.pub'
        public.write_bytes(publisher.crypto('keygen', private))
        draft = self.directory / 'draft'
        report = publisher.prepare(self.original, 2, '1.0.0-beta.2', '2.0.0', draft)
        pack = self.directory / 'fixture.agip'
        publisher.sign(draft / 'body.json', report['body_sha256'], private, pack)
        payload = pack.read_bytes()
        cert = self.directory / 'mirror.pem'
        tls_key = self.directory / 'mirror-key.pem'
        subprocess.run(
            ['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
             '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
             '-out', str(cert), '-keyout', str(tls_key)],
            capture_output=True, check=True, timeout=15,
        )
        ranges = []

        class Fixture(BaseHTTPRequestHandler):
            def do_GET(handler):
                requested = handler.headers.get('Range', '')
                ranges.append(requested)
                handler.send_response(206 if requested else 200)
                handler.send_header('Connection', 'close')
                if requested == 'bytes=120-':
                    handler.send_header('Content-Range', f'bytes 120-{len(payload) - 1}/{len(payload)}')
                    chunk = payload[120:]
                elif handler.path == '/corrupt':
                    chunk = b'0' + payload[1:]
                else:
                    chunk = payload[:120]
                handler.send_header('Content-Length', str(len(payload) - (120 if requested else 0)))
                handler.end_headers()
                handler.wfile.write(chunk)

            def log_message(handler, *_args):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, tls_key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            url = f'https://localhost:{server.server_port}'
            output = self.directory / 'received.agip'
            with self.assertRaisesRegex(ValueError, 'interrupted'):
                fetch(url, output, public, '1.0.0-beta.6', digest(payload), cert)
            self.assertFalse(output.exists())
            self.assertEqual(fetch(url, output, public, '1.0.0-beta.6', digest(payload), cert)['signature'], 'verified')
            self.assertEqual((ranges[:2], output.read_bytes()), (['', 'bytes=120-'], payload))
            corrupt = self.directory / 'untrusted.agip'
            with self.assertRaisesRegex(ValueError, 'pinned AGIP digest'):
                fetch(url + '/corrupt', corrupt, public, '1.0.0-beta.6', digest(payload), cert)
            self.assertFalse(corrupt.exists())
        finally:
            server.shutdown()
            server.server_close()
            worker.join()


if __name__ == '__main__':
    unittest.main()
