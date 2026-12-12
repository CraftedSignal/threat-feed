"""Canonical publication is retryable without changing existing release bytes."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('publish_feed', Path(__file__).with_name('publish-feed-release.py'))
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class PublishFeedReleaseTests(unittest.TestCase):
    def setUp(self):
        self.target = 'a'*40
        self.tag = 'v2026.12.12-'+self.target[:7]
        self.repository = 'CraftedSignal/threat-feed-live'

    def run_publish(self, callback, files=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, content in (files or {'manifest.json':b'{"segments":[]}', '2026-12.json':b'{"content":"encrypted"}'}).items():
                (root/name).write_bytes(content)
            with patch.object(MODULE, 'gh', side_effect=callback):
                return MODULE.publish(root, self.repository, self.target, self.tag)

    def result(self, value=None, returncode=0, stderr=''):
        return subprocess.CompletedProcess(['gh'], returncode, json.dumps(value) if value is not None else '', stderr)

    def test_new_release_targets_exact_commit_and_is_latest(self):
        calls = []
        def gh(*args, **kwargs):
            calls.append(args)
            if args[:2] == ('api', 'repos/'+self.repository+'/releases/tags/'+self.tag):
                return self.result(returncode=1, stderr='HTTP 404')
            return self.result()
        self.run_publish(gh)
        create = next(args for args in calls if args[:2] == ('release', 'create'))
        self.assertIn('--latest', create)
        self.assertEqual(create[create.index('--target')+1], self.target)
        self.assertEqual(sorted(Path(a).name for a in create if a.endswith('.json')), ['2026-12.json','manifest.json'])
        self.assertFalse(any('--clobber' in args for args in calls))

    def existing(self, mutation=None):
        manifest = b'{"segments":[]}'
        assets = [dict(name='manifest.json',size=len(manifest),digest='sha256:'+hashlib.sha256(manifest).hexdigest())]
        if mutation:
            assets[0].update(mutation)
        return assets

    def test_retry_appends_only_missing_verified_assets(self):
        calls = []
        def gh(*args, **kwargs):
            calls.append(args)
            if '/releases/tags/' in args[1]:
                return self.result(dict(id=123))
            if '/git/ref/' in args[1]:
                return self.result(dict(object=dict(type='commit',sha=self.target)))
            if '/assets?' in args[-1]:
                return self.result([self.existing()])
            return self.result()
        self.run_publish(gh)
        upload = next(args for args in calls if args[:2] == ('release','upload'))
        self.assertEqual(sorted(Path(a).name for a in upload if a.endswith('.json')), ['2026-12.json'])
        self.assertFalse(any(args[:2] == ('release','create') for args in calls))
        self.assertFalse(any('--clobber' in args for args in calls))
        self.assertTrue(any(args[:2] == ('release','edit') and '--latest' in args for args in calls))

    def test_complete_retry_verifies_every_asset_and_uploads_nothing(self):
        calls = []
        def gh(*args, **kwargs):
            calls.append(args)
            if '/releases/tags/' in args[1]:return self.result(dict(id=123))
            if '/git/ref/' in args[1]:return self.result(dict(object=dict(type='commit',sha=self.target)))
            if '/assets?' in args[-1]:
                content = b'{"content":"encrypted"}'
                return self.result([self.existing(), [dict(name='2026-12.json',size=len(content),
                    digest='sha256:'+hashlib.sha256(content).hexdigest())]])
            return self.result()
        self.run_publish(gh)
        self.assertFalse(any(args[:2] in [('release','create'),('release','upload')] for args in calls))

    def test_existing_asset_size_digest_or_name_mismatch_never_mutates(self):
        for change in [dict(size=1),dict(digest='sha256:'+'b'*64),dict(digest=None),dict(name='unexpected.json')]:
            calls = []
            def gh(*args, **kwargs):
                calls.append(args)
                if '/releases/tags/' in args[1]:return self.result(dict(id=123))
                if '/git/ref/' in args[1]:return self.result(dict(object=dict(type='commit',sha=self.target)))
                return self.result([self.existing(change)])
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'asset'):
                self.run_publish(gh)
            self.assertFalse(any(args[0] == 'release' for args in calls))

    def test_existing_tag_mismatch_fails_before_asset_writes(self):
        calls = []
        def gh(*args, **kwargs):
            calls.append(args)
            if '/releases/tags/' in args[1]:return self.result(dict(id=123))
            return self.result(dict(object=dict(type='commit',sha='b'*40)))
        with self.assertRaisesRegex(ValueError, 'target commit'):
            self.run_publish(gh)
        self.assertFalse(any(args[0] == 'release' for args in calls))

    def test_non_404_lookup_error_does_not_create_release(self):
        calls = []
        def gh(*args, **kwargs):
            calls.append(args)
            return self.result(returncode=1,stderr='HTTP 403')
        with self.assertRaisesRegex(RuntimeError,'HTTP 403'):
            self.run_publish(gh)
        self.assertEqual(len(calls),1)


if __name__ == '__main__':
    unittest.main()
