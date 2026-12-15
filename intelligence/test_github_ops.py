"""Hermetic fixtures for GitHub collector, release integrity and Pages rendering."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from aegivorn_intelligence.github_source import collect
from aegivorn_threat_feed import publisher
from aegivorn_threat_feed.dashboard import render
from aegivorn_threat_feed.release import admit, assemble

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = ROOT / 'resources/advisories.json'
VERSION = '1.0.0-beta.7'


class GitHubOperations(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.stage = Path(temporary.name)

    def test_collection_only_approved_data_and_conditional_cache(self):
        repo, ref = 'fixture/aegivorn-intelligence', 'a' * 40
        previous = self.stage / 'previous'
        with patch('aegivorn_intelligence.github_source.build_opener') as opener:
            self.assertEqual(collect('malware', repo, ref, previous)['status'], 'blocked')
            opener.assert_not_called()
            response = opener.return_value.open.return_value.__enter__.return_value
            response.headers = {'ETag': '"test-version"'}
            response.read.return_value = CANDIDATE.read_bytes()
            self.assertEqual(collect('vulnerabilities', repo, ref, previous)['status'], 'collected')
            opener.return_value.open.side_effect = HTTPError('', 304, '', {}, None)
            self.assertEqual(collect('vulnerabilities', repo, ref, self.stage / 'next', previous)['status'], 'not-modified')
            request = opener.return_value.open.call_args.args[0]
            self.assertEqual(request.get_header('If-none-match'), '"test-version"')

    def test_signed_bundle_and_pages(self):
        private = self.stage / 'release.key'
        public = self.stage / 'release.pub'
        public.write_bytes(publisher.crypto('keygen', private))
        draft = self.stage / 'draft'
        review = publisher.prepare(CANDIDATE, 2, '1.0.0-beta.2', '2.0.0', draft)
        pack = self.stage / 'preview.agip'
        publisher.sign(draft / 'body.json', review['body_sha256'], private, pack)
        release = self.stage / 'release'
        bundle = assemble(pack, public, private, VERSION, release)
        self.assertEqual(bundle, admit(release, public, VERSION, 'feed-v2'))
        render(bundle, 'fixture/aegivorn-intelligence', self.stage / 'site')
        self.assertIn('releases/download/feed-v2/vulnerabilities.agip', (self.stage / 'site' / 'index.html').read_text())
        with self.assertRaisesRegex(ValueError, 'Git tag'):
            admit(release, public, VERSION, 'feed-v3')
        (release / 'LICENSES.json').write_text('{}')
        with self.assertRaisesRegex(ValueError, 'disagrees'):
            admit(release, public, VERSION, 'feed-v2')


if __name__ == '__main__':
    unittest.main()
