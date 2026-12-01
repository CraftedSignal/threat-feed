import os
import re
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / '.github/scripts/install-hugo.sh'
IMAGE = ROOT / 'site/tools/hugo/Dockerfile'
VERSION = re.search(r'^FROM ghcr\.io/gohugoio/hugo:v(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64} AS upstream$', IMAGE.read_text(), re.MULTILINE).group(1)

class HugoInstallTest(unittest.TestCase):
    def run_installer(self, fake_version, fail_copy=False):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name)
        log = path / 'docker.log'
        docker = path / 'docker'
        docker.write_text('''#!/usr/bin/env python3
import os, sys
with open(os.environ['FAKE_DOCKER_LOG'], 'a') as f: f.write(' '.join(sys.argv[1:]) + '\\n')
cmd = sys.argv[1]
if cmd == 'build': print('sha256:fake-image')
elif cmd == 'create': print('fake-container')
elif cmd == 'cp':
 if os.environ.get('FAKE_COPY_FAIL') == '1': sys.exit(1)
 with open(sys.argv[3], 'w') as f: f.write('#!/bin/sh\\necho hugo v' + os.environ['FAKE_HUGO_VERSION'] + ' linux/amd64\\n')
 os.chmod(sys.argv[3], 0o755)
elif cmd != 'rm': sys.exit(1)
''')
        docker.chmod(0o755)
        env = dict(os.environ, PATH=str(path) + os.pathsep + os.environ['PATH'], FAKE_DOCKER_LOG=str(log), FAKE_HUGO_VERSION=fake_version, FAKE_COPY_FAIL='1' if fail_copy else '0')
        result = subprocess.run([str(SCRIPT), str(path / 'hugo')], cwd=ROOT, env=env, text=True, capture_output=True)
        return result, log.read_text().splitlines(), path / 'hugo'

    def test_extracts_pinned_image_and_checks_version(self):
        result, calls, output = self.run_installer(VERSION)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(output.exists())
        self.assertTrue(calls[0].startswith('build '))
        self.assertTrue(any(x.startswith('create ') for x in calls))
        self.assertTrue(any(x.startswith('cp fake-container:/hugo ' + str(output) + '.tmp.') for x in calls))
        self.assertIn('rm -f fake-container', calls)

    def test_mismatch_and_copy_failure_are_rejected_and_cleaned(self):
        for version, fail in [('0.0.0', False), (VERSION, True)]:
            with self.subTest(version=version, fail=fail):
                result, calls, _ = self.run_installer(version, fail)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('rm -f fake-container', calls)

if __name__ == '__main__':
    unittest.main()
