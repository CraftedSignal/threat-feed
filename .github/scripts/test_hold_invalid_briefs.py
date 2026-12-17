"""Failure modes of the brief hold gate, driven through the real CLI.

Each test builds a throwaway git repository and a fake validator that follows
the feedcheck contract (exit 0 valid, exit 1 with `PATH: CODE: MESSAGE` lines,
exit 2 usage). A brief is invalid when its text contains INVALID, and invalid
without an issue line when it contains SILENT. FAKE_ALLOW=1 makes the validator
accept everything (a validator that changed); FAKE_EXIT=N makes it exit N.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name('hold-invalid-briefs.py')
BRIEFS = 'site/content/briefs/'
FAKE = r'''#!/usr/bin/env python3
import os, sys
log = os.environ.get('FAKE_LOG')
if log:
    open(log, 'a').write(' '.join(sys.argv[1:]) + '\n')
if os.environ.get('FAKE_EXIT'):
    sys.exit(int(os.environ['FAKE_EXIT']))
paths = []
args = sys.argv[1:]
i = 0
while i < len(args):
    if args[i] in ('--base-ref', '--previous-path'):
        i += 2
        continue
    paths.append(args[i])
    i += 1
bad = False
for path in paths:
    text = open(path).read() if os.path.exists(path) else ''
    if os.environ.get('FAKE_ALLOW') == '1':
        continue
    if 'SILENT' in text:
        bad = True
    elif 'INVALID' in text:
        bad = True
        print(path + ':title: BRIEF_INVALID: rejected by fake validator', file=sys.stderr)
if bad:
    sys.exit(1)
print('feedcheck: validated %d artifact(s)' % len(paths))
'''


class Repo:
    def __init__(self, root):
        self.root = Path(root)
        self.git('init', '-q', '-b', 'main')
        self.git('config', 'user.email', 'test@example.test')
        self.git('config', 'user.name', 'Gate Test')
        self.fake = self.root.parent / 'fake-feedcheck'
        self.fake.write_text(FAKE)
        self.fake.chmod(0o755)
        self.log = self.root.parent / 'fake.log'
        self.view = self.root
        self.runs = 0

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.root, text=True).strip()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self, message='c'):
        self.git('add', '-A')
        self.git('commit', '-qm', message, '--allow-empty')
        return self.git('rev-parse', 'HEAD')

    def brief(self, name, text='valid\n'):
        self.write(BRIEFS + name + '.md', text)

    def gate(self, base, head, held_in=None, had_gate=False, assume=False, env=None, apply=True):
        # The gate edits the working tree: run it on a copy of the repository.
        self.runs += 1
        self.view = self.root.parent / ('run%d' % self.runs)
        shutil.copytree(self.root, self.view)
        subprocess.run(['git', 'checkout', '-q', head], cwd=self.view, capture_output=True)
        state, summary = self.root.parent / 'state.json', self.root.parent / 'summary.md'
        for f in (state, summary):
            f.unlink(missing_ok=True)
        cmd = [sys.executable, str(SCRIPT), 'gate', '--base', base, '--head', head,
               '--previous-had-gate', 'true' if had_gate else 'false',
               '--feedcheck', str(self.fake), '--state-out', str(state), '--summary-out', str(summary)]
        if held_in is not None:
            held = self.root.parent / 'held-in.json'
            held.write_text(json.dumps(held_in))
            cmd += ['--held-in', str(held)]
        if assume:
            cmd.append('--assume-no-held')
        if apply:
            cmd.append('--apply')
        result = subprocess.run(cmd, cwd=self.view, text=True, capture_output=True,
                                env=dict(os.environ, FAKE_LOG=str(self.log), **(env or {})))
        out = json.loads(state.read_text()) if state.exists() else None
        return result, out

    def exists(self, name):
        return (self.view / (BRIEFS + name + '.md')).exists()

    def read(self, name):
        return (self.view / (BRIEFS + name + '.md')).read_text()


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        (Path(self.tmp.name) / 'repo').mkdir()
        self.repo = Repo(Path(self.tmp.name) / 'repo')
        self.repo.brief('old', 'deployed\n')
        self.repo.brief('_index', 'index\n')
        self.base = self.repo.commit('base')

    def ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def fatal(self, result):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def entry(self, name, base, since='s', previous=None):
        entry = {'path': BRIEFS + name + '.md', 'base': base, 'since': since, 'issues': ['x']}
        if previous:
            entry['previous_path'] = BRIEFS + previous + '.md'
        return entry

    def held_in(self, *entries, head=None):
        # A list written by the run that deployed `head` (the base commit by default).
        return {'schema_version': 1, 'base': 'a', 'head': head or self.base, 'held': list(entries),
                'newly_held': [], 'released': []}


class HoldGate(Case):
    def test_f1_invalid_new_brief_is_held_others_untouched(self):
        r = self.repo
        r.brief('good1')
        r.brief('bad', 'INVALID\n')
        r.brief('good2')
        head = r.commit()
        result, state = r.gate(self.base, head)
        self.ok(result)
        self.assertFalse(r.exists('bad'))
        self.assertEqual((r.read('good1'), r.read('good2'), r.read('old')), ('valid\n', 'valid\n', 'deployed\n'))
        self.assertEqual([h['path'] for h in state['held']], [BRIEFS + 'bad.md'])
        self.assertEqual(state['held'][0]['base'], self.base)
        self.assertEqual(state['held'][0]['since'], head)
        self.assertIn('BRIEF_INVALID', state['held'][0]['issues'][0])
        self.assertEqual(state['newly_held'], [BRIEFS + 'bad.md'])
        self.assertEqual(state['schema_version'], 1)
        self.assertIn('bad.md', (Path(r.root.parent) / 'summary.md').read_text())

    def test_f2_invalid_modification_keeps_deployed_version(self):
        r = self.repo
        r.brief('old', 'INVALID edit\n')
        head = r.commit()
        result, state = r.gate(self.base, head)
        self.ok(result)
        self.assertEqual(r.read('old'), 'deployed\n')
        self.assertEqual(state['held'][0]['base'], self.base)

    def test_f3_unchanged_held_brief_stays_held_when_base_advances(self):
        r = self.repo
        r.brief('bad', 'INVALID\n')
        head1 = r.commit()
        result, state1 = r.gate(self.base, head1)
        self.ok(result)
        r.brief('other')
        head2 = r.commit()
        # The deployed base advanced to head1; the held file is not in the diff.
        result, state2 = r.gate(head1, head2, held_in=state1, had_gate=True)
        self.ok(result)
        self.assertFalse(r.exists('bad'))
        self.assertTrue(r.exists('other'))
        held = state2['held'][0]
        self.assertEqual((held['path'], held['base'], held['since']), (BRIEFS + 'bad.md', self.base, head1))
        self.assertEqual(state2['newly_held'], [])
        self.assertFalse(state2['changed'])
        self.assertTrue(state1['changed'])
        self.assertIn(self.base, self.repo.log.read_text())  # validated against its own stored base

    def test_f4_fixed_brief_is_released_with_new_flag(self):
        r = self.repo
        r.brief('badnew', 'INVALID\n')
        r.brief('old', 'INVALID edit\n')
        head1 = r.commit()
        _, state1 = r.gate(self.base, head1)
        r.brief('badnew', 'fixed\n')
        r.brief('old', 'fixed edit\n')
        head2 = r.commit()
        result, state2 = r.gate(head1, head2, held_in=state1, had_gate=True)
        self.ok(result)
        self.assertEqual(state2['held'], [])
        self.assertEqual(r.read('badnew'), 'fixed\n')
        self.assertEqual(r.read('old'), 'fixed edit\n')
        released = {x['path']: x['new'] for x in state2['released']}
        self.assertEqual(released, {BRIEFS + 'badnew.md': True, BRIEFS + 'old.md': False})

    def test_f5_held_brief_deleted_upstream_is_dropped(self):
        r = self.repo
        r.brief('bad', 'INVALID\n')
        head1 = r.commit()
        _, state1 = r.gate(self.base, head1)
        (r.root / (BRIEFS + 'bad.md')).unlink()
        head2 = r.commit()
        result, state2 = r.gate(head1, head2, held_in=state1, had_gate=True)
        self.ok(result)
        self.assertEqual((state2['held'], state2['released']), ([], []))
        # The tracking issue lists the brief: the list changed although nothing
        # was newly held or released.
        self.assertEqual(state2['dropped'], [BRIEFS + 'bad.md'])
        self.assertTrue(state2['changed'])

    def test_f6_invalid_stix_is_fatal_and_leaves_tree_alone(self):
        r = self.repo
        r.write('site/static/stix/index.json', 'INVALID\n')
        r.brief('bad', 'INVALID\n')
        head = r.commit()
        result, state = r.gate(self.base, head)
        self.fatal(result)
        self.assertTrue(r.exists('bad'))
        self.assertEqual(subprocess.check_output(['git', 'status', '--short'], cwd=r.view, text=True), '')

    def test_f7_validator_failures_are_fatal(self):
        r = self.repo
        r.brief('new')
        head = r.commit()
        for env in ({'FAKE_EXIT': '2'}, {'FAKE_EXIT': '139'}):
            with self.subTest(env=env):
                result, _ = r.gate(self.base, head, env=env)
                self.fatal(result)
                self.assertTrue(r.exists('new'))
        r.brief('mute', 'SILENT\n')
        head = r.commit()
        result, _ = r.gate(self.base, head)
        self.fatal(result)
        self.assertTrue(r.exists('mute'))
        result, _ = r.gate(self.base, head, env={'FAKE_EXIT': '2'}, held_in=self.held_in(), had_gate=True)
        self.fatal(result)

    def test_f8_guards(self):
        r = self.repo
        for i in range(4):
            r.brief('bad%d' % i, 'INVALID\n')
        head = r.commit()
        result, _ = r.gate(self.base, head)
        self.fatal(result)
        self.assertTrue(r.exists('bad0'))
        # Eleven in total: ten carried over plus one new failure.
        r.git('reset', '-q', '--hard', self.base)
        for i in range(10):
            r.brief('held%d' % i, 'INVALID\n')
        r.brief('extra', 'INVALID\n')
        head = r.commit()
        carried = self.held_in(*[self.entry('held%d' % i, self.base) for i in range(10)])
        result, _ = r.gate(self.base, head, held_in=carried, had_gate=True)
        self.fatal(result)
        # Exactly ten held in total is allowed.
        r.git('rm', '-q', BRIEFS + 'extra.md')
        head = r.commit()
        result, state = r.gate(self.base, head, held_in=carried, had_gate=True)
        self.ok(result)
        self.assertEqual(len(state['held']), 10)

    def test_f9_missing_previous_state(self):
        r = self.repo
        r.brief('bad', 'INVALID\n')
        head = r.commit()
        result, _ = r.gate(self.base, head, had_gate=True)
        self.fatal(result)
        self.assertIn('--assume-no-held', result.stderr)
        result, state = r.gate(self.base, head, had_gate=True, assume=True)
        self.ok(result)
        self.assertEqual(len(state['held']), 1)
        result, state = r.gate(self.base, head, had_gate=False)
        self.ok(result)
        self.assertEqual(len(state['held']), 1)

    def test_f10_failing_rename_restores_old_path(self):
        r = self.repo
        r.git('mv', BRIEFS + 'old.md', BRIEFS + 'renamed.md')
        r.brief('renamed', 'deployed\nINVALID\n')
        head = r.commit()
        result, state = r.gate(self.base, head)
        self.ok(result)
        self.assertFalse(r.exists('renamed'))
        self.assertEqual(r.read('old'), 'deployed\n')
        self.assertEqual(state['held'][0]['previous_path'], BRIEFS + 'old.md')
        # The rename is still pending next run and is validated with its old path.
        r.brief('other')
        head2 = r.commit()
        result, state2 = r.gate(head, head2, held_in=state, had_gate=True)
        self.ok(result)
        self.assertEqual(len(state2['held']), 1)
        self.assertFalse(r.exists('renamed'))
        self.assertEqual(r.read('old'), 'deployed\n')

    def test_f16_released_rename_is_not_announced_as_new(self):
        # The brief was deployed under its old name, so it is not a new brief.
        r = self.repo
        r.git('mv', BRIEFS + 'old.md', BRIEFS + 'renamed.md')
        r.brief('renamed', 'deployed\nINVALID\n')
        head1 = r.commit()
        _, state1 = r.gate(self.base, head1)
        r.brief('renamed', 'deployed\nfixed\n')
        head2 = r.commit()
        result, state2 = r.gate(head1, head2, held_in=state1, had_gate=True)
        self.ok(result)
        self.assertEqual(state2['held'], [])
        self.assertEqual(state2['released'], [{'path': BRIEFS + 'renamed.md', 'new': False}])
        self.assertTrue(r.exists('renamed'))
        self.assertFalse(r.exists('old'))

    def test_f17_rename_of_a_held_brief_is_fatal(self):
        # The base of this run holds the failing version of the renamed-from
        # path, not its deployed version: restoring from it would deploy it.
        r = self.repo
        r.brief('old', 'INVALID edit\n')
        head1 = r.commit()
        _, state1 = r.gate(self.base, head1)
        r.git('mv', BRIEFS + 'old.md', BRIEFS + 'moved.md')
        r.brief('moved', 'INVALID edit\nmore\n')
        head2 = r.commit()
        result, state2 = r.gate(head1, head2, held_in=state1, had_gate=True)
        self.fatal(result)
        self.assertIsNone(state2)
        self.assertIn('rename of the held brief', result.stderr)
        self.assertEqual(r.read('moved'), 'INVALID edit\nmore\n')

    def test_f18_held_base_missing_from_the_checkout_is_fatal(self):
        # Without the base commit the gate cannot tell "never deployed" from
        # "deployed": it must not delete a deployed brief from the tree.
        r = self.repo
        r.brief('old', 'INVALID edit\n')
        head = r.commit()
        result, state = r.gate(self.base, head, had_gate=True,
                               held_in=self.held_in(self.entry('old', 'a' * 40)))
        self.fatal(result)
        self.assertIsNone(state)
        self.assertIn('not in this checkout', result.stderr)
        self.assertEqual(r.read('old'), 'INVALID edit\n')

    def test_f19_state_of_another_deployment_is_fatal(self):
        # A brief held by a later run is in neither an older list nor this
        # diff: with a stale list its failing version would be deployed.
        r = self.repo
        r.brief('bad', 'INVALID\n')
        head1 = r.commit()
        r.brief('other')
        head2 = r.commit()
        r.git('checkout', '-q', '-b', 'side', self.base)
        r.brief('elsewhere')
        side = r.commit()
        r.git('checkout', '-q', 'main')
        for label, state_head in [('older run', self.base), ('unrelated commit', side)]:
            with self.subTest(state=label):
                result, state = r.gate(head1, head2, held_in=self.held_in(head=state_head), had_gate=True)
                self.fatal(result)
                self.assertIsNone(state)
                self.assertIn('--assume-no-held', result.stderr)
                self.assertEqual(r.read('bad'), 'INVALID\n')
        result, _ = r.gate(head1, head2, held_in=self.held_in(head='not-a-commit'), had_gate=True)
        self.fatal(result)

    def test_f20_override_ignores_an_unusable_state(self):
        r = self.repo
        r.brief('other')
        head = r.commit()
        unusable = self.held_in(self.entry('old', 'a' * 40), head='b' * 40)
        result, _ = r.gate(self.base, head, held_in=unusable, had_gate=True)
        self.fatal(result)
        result, state = r.gate(self.base, head, held_in=unusable, had_gate=True, assume=True)
        self.ok(result)
        self.assertEqual(state['held'], [])
        self.assertEqual(r.read('old'), 'deployed\n')

    def test_f21_failing_brief_the_state_cannot_carry_fails_this_run(self):
        # Held now, it would be refused when the next run reads the list, and
        # every later run would fail until someone intervened.
        r = self.repo
        for name in ['with space', 'sub/nested', 'caf\u00e9']:
            with self.subTest(name=name):
                r.git('reset', '-q', '--hard', self.base)
                r.brief(name, 'INVALID\n')
                head = r.commit()
                result, state = r.gate(self.base, head)
                self.fatal(result)
                self.assertIsNone(state)
                self.assertTrue(r.exists(name))

    def test_f22_old_path_of_a_held_rename_in_use_again_is_fatal(self):
        # Restoring the deployed version there would overwrite the new brief.
        r = self.repo
        r.git('mv', BRIEFS + 'old.md', BRIEFS + 'renamed.md')
        r.brief('renamed', 'deployed\nINVALID\n')
        head1 = r.commit()
        _, state1 = r.gate(self.base, head1)
        r.brief('old', 'a different brief\n')
        head2 = r.commit()
        result, state2 = r.gate(head1, head2, held_in=state1, had_gate=True)
        self.fatal(result)
        self.assertIsNone(state2)
        self.assertEqual(r.read('old'), 'a different brief\n')

    def test_f11_hostile_state_paths_are_fatal(self):
        r = self.repo
        head = r.commit()
        for bad in ['site/content/briefs/../../../etc/passwd', '.github/workflows/site.yml',
                    BRIEFS + '_index.md', BRIEFS + 'sub/x.md', '/abs.md', BRIEFS + 'a b.md']:
            with self.subTest(path=bad):
                entry = self.entry('x', self.base)
                entry['path'] = bad
                result, _ = r.gate(self.base, head, held_in=self.held_in(entry), had_gate=True)
                self.fatal(result)
        entry = self.entry('x', self.base)
        entry['previous_path'] = '../evil.md'
        result, _ = r.gate(self.base, head, held_in=self.held_in(entry), had_gate=True)
        self.fatal(result)
        entry = self.entry('x', 'not-a-sha; rm -rf')
        result, _ = r.gate(self.base, head, held_in=self.held_in(entry), had_gate=True)
        self.fatal(result)

    def test_f13_empty_or_foreign_base_falls_back_to_parent(self):
        r = self.repo
        r.brief('bad', 'INVALID\n')
        head = r.commit()
        for base in ['', '0123456789abcdef0123456789abcdef01234567']:
            with self.subTest(base=base):
                result, state = r.gate(base, head)
                self.ok(result)
                self.assertFalse(r.exists('bad'))
                self.assertEqual(state['held'][0]['base'], self.base)

    def test_f14_validator_change_releases_unchanged_bytes(self):
        r = self.repo
        r.brief('bad', 'INVALID\n')
        head1 = r.commit()
        _, state1 = r.gate(self.base, head1)
        r.brief('other')
        head2 = r.commit()
        result, state2 = r.gate(head1, head2, held_in=state1, had_gate=True, env={'FAKE_ALLOW': '1'})
        self.ok(result)
        self.assertEqual(r.read('bad'), 'INVALID\n')
        self.assertEqual(state2['held'], [])
        self.assertEqual([x['new'] for x in state2['released']], [True])

    def test_f15_git_diff_failure_is_fatal(self):
        # A head that git cannot diff must never look like "no changes".
        result, _ = self.repo.gate(self.base, '0123456789abcdef0123456789abcdef01234567', held_in=None)
        self.fatal(result)


class NotifySet(Case):
    def run_notify(self, added, state):
        path = Path(self.tmp.name) / 'state.json'
        path.write_text(json.dumps(state))
        return subprocess.run([sys.executable, str(SCRIPT), 'notify-set', '--state', str(path)],
                              input='\n'.join(added) + '\n', text=True, capture_output=True)

    def test_f12_notify_set(self):
        state = {'schema_version': 1, 'held': [{'path': BRIEFS + 'held.md'}],
                 'released': [{'path': BRIEFS + 'rel-new.md', 'new': True},
                              {'path': BRIEFS + 'rel-old.md', 'new': False},
                              {'path': BRIEFS + 'added.md', 'new': True}]}
        result = self.run_notify([BRIEFS + 'added.md', BRIEFS + 'held.md', BRIEFS + 'plain.md'], state)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(),
                         [BRIEFS + 'added.md', BRIEFS + 'plain.md', BRIEFS + 'rel-new.md'])

    def test_notify_set_with_empty_input_and_state(self):
        result = self.run_notify([], {'schema_version': 1, 'held': [], 'released': []})
        self.assertEqual((result.returncode, result.stdout.strip()), (0, ''))


if __name__ == '__main__':
    unittest.main()
