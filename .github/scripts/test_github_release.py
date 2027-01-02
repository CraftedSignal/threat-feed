"""A passing GitHub failure must not leave a release or an archive shard unpublished."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

REPOSITORY = 'CraftedSignal/threat-feed'
TARGET = 'a' * 40


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FEED = load('publish-feed-release')
ARCHIVE = load('publish-stix-archive')


class GitHub:
    """Answers the gh commands of the two publishers and fails the first ones on request."""

    def __init__(self, failures):
        self.failures = failures  # command, such as 'release create': how often it fails
        self.releases = {}        # tag: {asset name: digest}
        self.waits = []

    def run(self, command, check=False, **_):
        args = command[1:]
        name = ' '.join(args[:2]) if args[0] == 'release' else 'api'
        if self.failures.get(name, 0):
            self.failures[name] -= 1
            code, out, err = 1, '', 'HTTP 502: Server Error'
        else:
            code, out, err = self.answer(name, args)
        if check and code:
            raise subprocess.CalledProcessError(code, command, out, err)
        return subprocess.CompletedProcess(command, code, out, err)

    def answer(self, name, args):
        files = {Path(a).name: 'sha256:' + hashlib.sha256(Path(a).read_bytes()).hexdigest() for a in args if a.endswith('.json')}
        if name == 'release create':
            self.releases[args[2]] = files
        elif name == 'release upload':
            self.releases[args[2]].update(files)
        elif name == 'api' and '/releases/tags/' in args[1]:
            tag = args[1].rsplit('/', 1)[1]
            return (0, json.dumps({'id': tag}), '') if tag in self.releases else (1, '', 'gh: Not Found (HTTP 404)')
        elif name == 'api':
            tag = args[2].split('/releases/')[1].split('/')[0]
            return 0, ''.join(f'{asset}\t{digest}\n' for asset, digest in self.releases[tag].items()), ''
        return 0, '', ''


class GitHubFailureTests(unittest.TestCase):
    def publish(self, github, publish):
        log = io.StringIO()
        with tempfile.TemporaryDirectory() as directory, patch('subprocess.run', github.run), \
                patch('time.sleep', github.waits.append), redirect_stderr(log), redirect_stdout(io.StringIO()):
            publish(Path(directory))
        return log.getvalue()

    def feed(self, root):
        (root / 'manifest.json').write_text('{"segments":[]}')
        with patch('sys.argv', ['publish', str(root), '--target', TARGET]):
            FEED.main()

    def archive(self, root):
        for content in [b'{"type":"bundle","objects":[]}', b'{"type":"bundle","objects":[1]}']:
            digest = hashlib.sha256(content).hexdigest()
            shard = root / ('stix-objects-' + digest[:3])
            shard.mkdir()
            (shard / f'stix-sha256-{digest}.json').write_bytes(content)
        ARCHIVE.publish(root, REPOSITORY, TARGET)

    def test_a_failed_step_is_tried_again_and_its_reason_is_logged(self):
        for publish, releases, step in [(self.feed, 1, 'release create'), (self.feed, 1, 'api'),
                                        (self.archive, 2, 'release create'), (self.archive, 2, 'release upload'), (self.archive, 2, 'api')]:
            with self.subTest(publish=publish.__name__, step=step):
                github = GitHub({step: 2})
                log = self.publish(github, publish)
                self.assertEqual(len(github.releases), releases)
                self.assertTrue(all(github.releases.values()), 'a release lacks its assets')
                self.assertEqual(log.count('HTTP 502'), 2)
                self.assertEqual(len(github.waits), 2)

    def test_a_lasting_failure_ends_the_run_with_its_reason(self):
        for publish in [self.feed, self.archive]:
            with self.subTest(publish=publish.__name__):
                github = GitHub({'release create': 1000})
                with self.assertRaisesRegex(RuntimeError, 'HTTP 502'):
                    self.publish(github, publish)
                self.assertFalse(github.releases)
                self.assertLessEqual(sum(github.waits), 120)


if __name__ == '__main__':
    unittest.main()
