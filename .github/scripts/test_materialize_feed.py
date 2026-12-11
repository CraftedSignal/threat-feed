"""Release assets must remain encrypted manifests after object-store migration."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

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
