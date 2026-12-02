import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name('resolve-feed-base.sh')


def run_git(repo, *args):
    return subprocess.check_output(['git', *args], cwd=repo, stderr=subprocess.PIPE).decode().strip()


class FeedHistoryResolution(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.origin = self.root / 'origin.git'
        self.work = self.root / 'work'
        subprocess.run(['git', 'init', '--bare', '-q', str(self.origin)], check=True)
        subprocess.run(['git', 'init', '-q', '-b', 'master', str(self.work)], check=True)
        run_git(self.work, 'config', 'user.name', 'test')
        run_git(self.work, 'config', 'user.email', 'test@example.test')
        run_git(self.work, 'config', 'commit.gpgsign', 'false')
        self.write('site/content/briefs/old.md', 'a sufficiently long original brief\n')
        self.commit('base')
        self.base = run_git(self.work, 'rev-parse', 'HEAD')
        for i in range(40):
            self.write('other', str(i))
            self.commit(str(i))
        run_git(self.work, 'checkout', '-qb', 'side')
        self.write('site/content/briefs/side.md', 'side\n')
        self.commit('side')
        run_git(self.work, 'checkout', '-q', 'master')
        (self.work / 'site/content/briefs/old.md').rename(self.work / 'site/content/briefs/new.md')
        self.write('site/static/stix/deleted.json', '{}\n')
        self.commit('rename')
        (self.work / 'site/static/stix/deleted.json').unlink()
        self.commit('delete')
        run_git(self.work, 'merge', '--no-ff', '-qm', 'merge', 'side')
        self.head = run_git(self.work, 'rev-parse', 'HEAD')
        run_git(self.work, 'remote', 'add', 'origin', self.origin.as_uri())
        run_git(self.work, 'push', '-q', 'origin', 'master', 'side')
        run_git(self.origin, 'symbolic-ref', 'HEAD', 'refs/heads/master')
        self.full = self.root / 'full'
        self.shallow = self.root / 'shallow'
        subprocess.run(['git', 'clone', '-q', '--filter=blob:none', self.origin.as_uri(), str(self.full)], check=True, stderr=subprocess.PIPE)
        subprocess.run(['git', 'clone', '-q', '--filter=blob:none', '--depth=2', self.origin.as_uri(), str(self.shallow)], check=True, stderr=subprocess.PIPE)

    def write(self, name, content):
        p = self.work / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)

    def commit(self, msg):
        run_git(self.work, 'add', '-A')
        run_git(self.work, 'commit', '-qm', msg)

    def resolve(self, clone, base, check=True, env=None):
        return subprocess.run(['bash', str(SCRIPT), base, self.head], cwd=clone, text=True, capture_output=True, check=check, env=env)

    def test_old_ancestor_rename_deletion_and_merge_match_full_history(self):
        full = self.resolve(self.full, self.base).stdout.strip()
        shallow = self.resolve(self.shallow, self.base).stdout.strip()
        self.assertEqual(full, self.base)
        self.assertEqual(shallow, full)
        args = ['diff', '--find-renames', '--name-status', '-z', '--diff-filter=AMRD', full, self.head, '--', 'site/']
        self.assertEqual(subprocess.check_output(['git', *args], cwd=self.full), subprocess.check_output(['git', *args], cwd=self.shallow))
        self.assertEqual(run_git(self.shallow, 'rev-parse', 'HEAD'), self.head)

    def test_absent_and_nonancestor_fall_back_only_after_unshallow(self):
        run_git(self.work, 'checkout', '-q', '--orphan', 'unrelated')
        run_git(self.work, 'rm', '-qrf', '.')
        self.write('unrelated', 'different')
        self.commit('unrelated')
        other = run_git(self.work, 'rev-parse', 'HEAD')
        run_git(self.work, 'push', '-q', 'origin', 'unrelated')
        for base in ['', other, 'f' * 40]:
            clone = self.root / ('clone' + str(len(list(self.root.glob('clone*')))))
            subprocess.run(['git', 'clone', '-q', '--depth=2', self.origin.as_uri(), str(clone)], check=True)
            result = self.resolve(clone, base)
            self.assertEqual(result.stdout.strip(), run_git(self.full, 'rev-parse', self.head + '^'))
            self.assertEqual(run_git(clone, 'rev-parse', '--is-shallow-repository'), 'false')

    def test_fetch_failure_is_not_treated_as_fallback(self):
        run_git(self.shallow, 'remote', 'set-url', 'origin', (self.root / 'missing').as_uri())
        result = self.resolve(self.shallow, self.base, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout.strip())
        self.assertEqual(run_git(self.shallow, 'rev-parse', 'HEAD'), self.head)

    def test_git_operational_errors_are_not_treated_as_nonancestors(self):
        bin_dir = self.root / 'bin'
        bin_dir.mkdir()
        proxy = bin_dir / 'git'
        real_git = shutil.which('git')
        env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ['PATH'])
        for condition, expected in [
            ('[[ "$1" == merge-base ]] && exit 42', 42),
            ('[[ "$1" == cat-file ]] && exit 128', 2),
            ('[[ "$1" == cat-file ]] && exit 128\n[[ "$1" == rev-list ]] && exit 43', 43),
        ]:
            proxy.write_text('#!/bin/bash\n' + condition + '\nexec "' + real_git + '" "$@"\n')
            proxy.chmod(0o755)
            result = self.resolve(self.full, self.base, check=False, env=env)
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertFalse(result.stdout.strip())


if __name__ == '__main__':
    unittest.main()
