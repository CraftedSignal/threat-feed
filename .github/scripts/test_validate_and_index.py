"""Both publication gates must run, complete and fail closed."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('validate-and-index.sh')


class ValidateAndIndexTest(unittest.TestCase):
    def run_case(self, failing=''):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'site').mkdir()
            binary = root / 'bin'
            binary.mkdir()
            common = '''#!/bin/bash
set -eu
name="$(basename "$0")"
case "$name" in
  feedcheck|npx)
    touch "$TEST_ROOT/$name.started"
    other=feedcheck; [ "$name" = feedcheck ] && other=npx
    for i in {1..100}; do [ -e "$TEST_ROOT/$other.started" ] && break; sleep 0.02; done
    [ -e "$TEST_ROOT/$other.started" ] || exit 80
    ;;
esac
sleep 0.05
touch "$TEST_ROOT/$name.finished"
[ "$FAIL_COMMAND" != "$name" ] || exit 19
'''
            for name in ('feedcheck', 'python3', 'npx'):
                path = binary / name
                path.write_text(common)
                path.chmod(0o755)
            env = dict(os.environ, PATH=f'{binary}:/usr/bin:/bin', TEST_ROOT=str(root), FAIL_COMMAND=failing)
            result = subprocess.run(['bash', str(SCRIPT)], cwd=root, env=env, capture_output=True, timeout=10)
            for name in ('feedcheck', 'npx'):
                self.assertTrue((root / f'{name}.started').exists(), name)
                self.assertTrue((root / f'{name}.finished').exists(), name)
            if failing != 'feedcheck':
                self.assertTrue((root / 'python3.finished').exists())
            self.assertEqual(result.returncode == 0, not failing, result.stderr.decode())

    def test_runs_both_gates_in_parallel_and_fails_closed(self):
        for failing in ('', 'feedcheck', 'python3', 'npx'):
            with self.subTest(failing=failing):
                self.run_case(failing)


if __name__ == '__main__':
    unittest.main()
