"""Release assets must remain encrypted manifests after object-store migration."""
import functools
import hashlib
import http.client
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.error

SPEC = importlib.util.spec_from_file_location('materialize_feed', Path(__file__).with_name('materialize-feed.py'))
MODULE = importlib.util.module_from_spec(SPEC)
if SPEC.loader:
    SPEC.loader.exec_module(MODULE)


class MaterializeFeedTests(unittest.TestCase):
    def setUp(self):
        self.payload = b'{"version":"v1","content":"c2VhbGVk","checksum":"encrypted"}'
        digest = hashlib.sha256(self.payload).hexdigest()
        self.ref = dict(type='craftedsignal.feed-object', version=1, sha256=digest, size=len(self.payload),
                        url=f'https://storage.googleapis.com/craftedsignal-prod-threat-feed-bundles/objects/sha256/{digest}.json')

    def test_reference_materializes_exact_original_encrypted_bytes(self):
        self.assertEqual(MODULE.resolve_bytes(json.dumps(self.ref).encode(), lambda url, limit: self.payload), self.payload)

    def test_existing_encrypted_manifests_remain_byte_identical(self):
        self.assertEqual(MODULE.resolve_bytes(self.payload), self.payload)

    def test_rejects_integrity_mismatch(self):
        with self.assertRaisesRegex(ValueError, 'checksum'):
            MODULE.resolve_bytes(json.dumps(self.ref).encode(), lambda url, limit: b'x' * len(self.payload))

    def test_rejects_untrusted_urls_and_invalid_metadata_before_fetch(self):
        cases = [dict(url='https://example.test/secret'), dict(url=self.ref['url'] + '?alt=media'),
                 dict(size=MODULE.MAX_OBJECT_BYTES + 1), dict(size=0), dict(version=2), dict(sha256='0'*64)]
        for change in cases:
            with self.subTest(change=change), self.assertRaises(ValueError):
                MODULE.resolve_bytes(json.dumps(self.ref | change).encode(), lambda *_: self.fail('unexpected fetch'))

    def test_release_contains_only_manifest_selected_assets_and_checks_manifest_checksum(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'briefs').mkdir()
            (root/'briefs/2026-12.json').write_bytes(json.dumps(self.ref).encode())
            manifest = dict(version='v1', segments=[dict(path='briefs/2026-12.json', checksum=self.ref['sha256'])])
            (root/'manifest.json').write_text(json.dumps(manifest))
            assets = MODULE.materialize_release(root, root/'release', lambda url, limit: self.payload)
            self.assertEqual(sorted(p.name for p in assets), ['2026-12.json', 'manifest.json'])
            self.assertEqual((root/'release/2026-12.json').read_bytes(), self.payload)
            manifest['segments'][0]['checksum'] = '0'*64
            (root/'manifest.json').write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, 'manifest checksum'):
                MODULE.materialize_release(root, root/'bad-release', lambda url, limit: self.payload)

    def release(self, released):
        """Run the script as the workflow does; return the files read from the paid bucket."""
        billed = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'2026-11.json').write_text(json.dumps(self.ref))
            (root/'manifest.json').write_text(json.dumps(dict(segments=[dict(path='2026-11.json', checksum=self.ref['sha256'])])))
            arguments = ['materialize-feed.py', '--output', str(root), '--destination', str(root/'release')]
            with mock.patch('sys.argv', arguments), mock.patch.object(MODULE, 'fetch_public', released), \
                    mock.patch.object(MODULE, 'fetch_object', lambda url, limit: billed.append(url) or self.payload):
                MODULE.main()
            self.assertEqual((root/'release/2026-11.json').read_bytes(), self.payload)
        return billed

    def test_unchanged_asset_comes_from_the_latest_public_release(self):
        asked = []
        self.assertEqual(self.release(lambda url, limit, seconds: asked.append(url) or self.payload), [])
        self.assertEqual(asked, ['https://github.com/CraftedSignal/threat-feed/releases/latest/download/2026-11.json'])

    def test_new_or_unavailable_asset_comes_from_the_private_bucket(self):
        def failing(error):
            def fetch(url, limit, seconds):
                raise error
            return fetch
        cases = {
            'other bytes': lambda url, limit, seconds: b'x' * len(self.payload),
            'larger file': failing(ValueError('public file exceeds declared size')),
            'not published': failing(urllib.error.HTTPError('https://github.com', 404, 'Not Found', {}, None)),
            'interrupted': failing(http.client.IncompleteRead(b'')),
            'slow': failing(TimeoutError()),
        }
        for name, released in cases.items():
            with self.subTest(name):
                self.assertEqual(self.release(released), [self.ref['url']])

    def test_outage_of_the_public_files_is_waited_for_once(self):
        missing = urllib.error.HTTPError('https://github.com', 404, 'Not Found', {}, None)
        broken = urllib.error.HTTPError('https://github.com', 504, 'Gateway Timeout', {}, None)
        cases = [('slow', TimeoutError(), 1), ('broken', broken, 1), ('interrupted', http.client.IncompleteRead(b''), 1),
                 ('not published', missing, 3), ('older version', ValueError('public release file exceeds declared size'), 3)]
        for name, error, asked in cases:
            with self.subTest(name):
                published, private = mock.Mock(side_effect=error), mock.Mock(return_value=self.payload)
                fetch = MODULE.published_first(published, private)
                for _ in range(3):
                    self.assertEqual(fetch(self.ref['url'], len(self.payload)), self.payload)
                self.assertEqual((published.call_count, private.call_count), (asked, 3))

    def test_slow_public_files_cost_a_run_about_a_minute(self):
        """The release job has ten minutes, and a socket timeout counts for each read, not for the file."""
        now = 0

        class Trickle(io.RawIOBase):
            def __init__(self, data):
                self.data = data

            def readable(self):
                return True

            def readinto(self, buffer):
                nonlocal now
                now += 5
                part, self.data = self.data[:1], self.data[1:]
                buffer[:len(part)] = part
                return len(part)

        def trickle(request, timeout):
            return io.BufferedReader(Trickle(self.payload))

        def late(request, timeout):
            nonlocal now
            now += 25
            raise urllib.error.HTTPError(request.full_url, 404, 'Not Found', {}, None)

        for name, opener, asked in [('one byte at a time', trickle, 1), ('late answers', late, 3)]:
            with self.subTest(name), mock.patch('time.monotonic', lambda: now):
                now = 0
                opened, private = mock.Mock(side_effect=opener), mock.Mock(return_value=self.payload)
                fetch = MODULE.published_first(functools.partial(MODULE.fetch_public, opener=opened), private)
                for _ in range(40):
                    self.assertEqual(fetch(self.ref['url'], len(self.payload)), self.payload)
                self.assertLess(now, 90)
                self.assertEqual((opened.call_count, private.call_count), (asked, 40))

    def test_manifest_path_cannot_escape_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'manifest.json').write_text(json.dumps(dict(segments=[dict(path='../secret.json', checksum='0'*64)])))
            with self.assertRaisesRegex(ValueError, 'path'):
                MODULE.materialize_release(root, root/'release')

    def test_plaintext_guard_accepts_only_ciphertext_or_valid_object_references(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'segment.json').write_bytes(json.dumps(self.ref).encode())
            (root/'bundle.json').write_bytes(self.payload)
            MODULE.check_output(root)
            (root/'leaked.json').write_text('{"title":"secret","content":"c2VhbGVk"}')
            with self.assertRaisesRegex(ValueError, 'plaintext'):
                MODULE.check_output(root)


if __name__ == '__main__':
    unittest.main()
