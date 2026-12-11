import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('materialize_stix', Path(__file__).with_name('materialize-stix.py'))
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
PUBLISH_SPEC = importlib.util.spec_from_file_location('publish_stix', Path(__file__).with_name('publish-stix-archive.py'))
PUBLISH = importlib.util.module_from_spec(PUBLISH_SPEC)
PUBLISH_SPEC.loader.exec_module(PUBLISH)


class MaterializeSTIXTests(unittest.TestCase):
    def test_resolves_public_stix_bytes_preserves_routes_index_and_deduplicates_archive(self):
        raw = b'{"type":"bundle","id":"bundle--fixture","objects":[]}'
        digest = hashlib.sha256(raw).hexdigest()
        ref = dict(type='craftedsignal.feed-object', version=1, sha256=digest, size=len(raw),
                   url=f'https://storage.googleapis.com/craftedsignal-prod-threat-feed-bundles/objects/sha256/{digest}.json')
        with tempfile.TemporaryDirectory() as directory:
            site = Path(directory)/'site'
            (site/'static/stix/releases').mkdir(parents=True)
            for name in ['static/stix.json', 'static/stix/2026-12.json', f'static/stix/releases/sha256-{digest}.json']:
                (site/name).write_text(json.dumps(ref))
            (site/'static/stix/index.json').write_text('{"version":"2.0"}')
            archive = Path(directory)/'archive'
            result = MODULE.materialize_stix(site, archive, lambda url, limit: raw)
            self.assertEqual(result, dict(paths=3, objects=1))
            for name in ['static/stix.json', 'static/stix/2026-12.json', f'static/stix/releases/sha256-{digest}.json']:
                self.assertEqual((site/name).read_bytes(), raw)
            self.assertEqual((site/'static/stix/index.json').read_text(), '{"version":"2.0"}')
            self.assertEqual((archive/f'stix-objects-{digest[:3]}'/f'stix-sha256-{digest}.json').read_bytes(), raw)

    def test_public_loader_derives_archive_url_without_sending_gcs_credentials(self):
        urls = []
        class Response:
            def __enter__(self): return self
            def __exit__(self, *_): pass
            def read(self, limit): return b'{}'
        def opener(request, timeout):
            urls.append(request.full_url)
            self.assertNotIn('Authorization', request.headers)
            return Response()
        digest = 'a'*64
        data = MODULE.fetch_public_stix('https://storage.googleapis.com/ignored/'+digest+'.json', 2, opener=opener)
        self.assertEqual(data, b'{}')
        self.assertEqual(urls, [f'https://github.com/CraftedSignal/threat-feed-live/releases/download/stix-objects-aaa/stix-sha256-{digest}.json'])

    def test_rejects_non_bundle_public_object(self):
        with self.assertRaisesRegex(ValueError, 'STIX'):
            MODULE.validate_stix(b'{"content":"ciphertext"}')

    def test_archive_plan_checks_exact_bytes_and_deterministic_digest_shard(self):
        raw = b'{"type":"bundle","objects":[]}'
        digest = hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            shard = Path(directory)/('stix-objects-' + digest[:3])
            shard.mkdir()
            path = shard/f'stix-sha256-{digest}.json'
            path.write_bytes(raw)
            self.assertEqual(PUBLISH.archive_plan(directory), {shard.name: [path]})
            path.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'checksum'):
                PUBLISH.archive_plan(directory)

    def test_existing_assets_are_never_overwritten_and_shards_are_bounded(self):
        digest = 'a'*64
        path = Path(f'stix-sha256-{digest}.json')
        self.assertEqual(PUBLISH.missing_assets([path], {path.name: 'sha256:'+digest}), [])
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            PUBLISH.missing_assets([path], {path.name: 'sha256:'+'b'*64})
        with self.assertRaisesRegex(ValueError, 'asset limit'):
            PUBLISH.missing_assets([path], {f'existing-{n}.json': '' for n in range(1000)})


if __name__ == '__main__':
    unittest.main()
