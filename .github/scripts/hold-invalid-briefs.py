#!/usr/bin/env python3
"""Hold a brief that fails validation back instead of stopping the deploy.

`gate` validates the briefs and STIX files changed since the last deployed
commit with the pinned feedcheck binary. A failing brief is held: with --apply
the working tree keeps its deployed version (or has no file when it was never
deployed), so the site is built without the failing version. Every run writes a
state file listing the held briefs; the next run reads the one that the newest
fully successful production run published and revalidates every held brief on
its own against the base it was first held at, so a held brief that is no
longer in the diff is still kept out of the tree and is released as soon as it
validates. A state that does not describe the commit being built on is refused.

`notify-set` turns the briefs added in a deployment batch into the briefs to
announce: added minus held, plus briefs released that were never deployed.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SCHEMA_VERSION = 1
BRIEF_PREFIX = 'site/content/briefs/'
BRIEF_PATH = re.compile(r'^site/content/briefs/[A-Za-z0-9._-]+\.md$')
INDEX_PATH = BRIEF_PREFIX + '_index.md'
STIX_ALIAS = 'site/static/stix.json'
STIX_DIR = 'site/static/stix/'
STIX_INDEX = STIX_DIR + 'index.json'
COMMIT = re.compile(r'^[0-9a-f]{40}$')
BRIEF_PATHSPEC = ['site/content/briefs/*.md', ':(exclude)' + INDEX_PATH]
DIFF_PATHSPEC = BRIEF_PATHSPEC + [STIX_ALIAS, 'site/static/stix/**']
MAX_NEWLY_HELD = 3
MAX_HELD = 10
MAX_ISSUE_LINES = 10
MAX_ISSUE_CHARS = 300
OVERRIDE_HINT = ('run the workflow by hand with the input assume_no_held_briefs set, or pass '
                 '--assume-no-held, only after confirming no brief is currently held back')


class Fatal(Exception):
    pass


def git(*args: str, check: bool = True, text: bool = False) -> subprocess.CompletedProcess:
    result = subprocess.run(['git', *args], capture_output=True, text=text)
    if check and result.returncode != 0:
        err = result.stderr if text else result.stderr.decode(errors='replace')
        raise Fatal('git %s failed (exit %d): %s' % (' '.join(args[:2]), result.returncode, err.strip()))
    return result


def git_ok(*args: str) -> bool:
    return git(*args, check=False).returncode == 0


def is_brief(path: str) -> bool:
    return path.startswith(BRIEF_PREFIX) and path.endswith('.md')


def is_stix(path: str) -> bool:
    return path == STIX_ALIAS or path.startswith(STIX_DIR)


def effective_base(base: str, head: str) -> str:
    """The workflow's rule: the given base when it is an ancestor, else HEAD^."""
    resolved = git('rev-parse', '--verify', '--quiet', base + '^{commit}', check=False, text=True) if base else None
    if resolved is not None and resolved.returncode == 0 and git_ok('merge-base', '--is-ancestor', resolved.stdout.strip(), head):
        return resolved.stdout.strip()
    parent = git('rev-parse', '--verify', head + '^', check=False, text=True)
    if parent.returncode == 0:
        return parent.stdout.strip()
    return git('hash-object', '-t', 'tree', '/dev/null', text=True).stdout.strip()


def changed_files(base: str, head: str) -> tuple[list[str], dict[str, str]]:
    """Changed (added/modified/renamed) paths and new->old rename map."""
    raw = git('diff', '--find-renames', '--name-status', '-z', '--diff-filter=AMRD', base, head,
              '--', *DIFF_PATHSPEC).stdout
    parts = raw.split(b'\0')
    if parts and parts[-1] == b'':
        parts.pop()
    changed: list[str] = []
    renames: dict[str, str] = {}
    stix_changed = index_present = False
    i = 0
    while i < len(parts):
        status, path = parts[i].decode(), parts[i + 1].decode()
        i += 2
        if status.startswith('D'):
            stix_changed = stix_changed or is_stix(path)
            continue
        if status.startswith('R'):
            previous, path = path, parts[i].decode()
            i += 1
            renames[path] = previous
        changed.append(path)
        stix_changed = stix_changed or is_stix(path)
        index_present = index_present or path == STIX_INDEX
    if stix_changed and not index_present:
        changed.append(STIX_INDEX)
    return changed, renames


def feedcheck(binary: str, base: str, renames: dict[str, str], paths: list[str]) -> tuple[int, list[str]]:
    cmd = [binary]
    if git_ok('cat-file', '-e', base + '^{commit}'):
        cmd += ['--base-ref', base]
        for path in paths:
            if path in renames:
                cmd += ['--previous-path', '%s=%s' % (path, renames[path])]
    result = subprocess.run(cmd + paths, capture_output=True, text=True)
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    return result.returncode, result.stderr.splitlines()


def issue_lines(path: str, lines: list[str]) -> list[str]:
    own = [line[:MAX_ISSUE_CHARS] for line in lines if line.startswith(path + ':')]
    return own[:MAX_ISSUE_LINES]


def validate_alone(binary: str, base: str, renames: dict[str, str], path: str) -> list[str] | None:
    """None when valid, the issue lines when invalid; anything else is fatal."""
    code, lines = feedcheck(binary, base, renames, [path])
    if code == 0:
        return None
    if code != 1:
        raise Fatal('validator exited %d for %s' % (code, path))
    issues = issue_lines(path, lines)
    if not issues:
        raise Fatal('validator rejected %s without an issue line for it' % path)
    return issues


def check_held_path(value: object, what: str) -> str:
    if not isinstance(value, str) or not BRIEF_PATH.match(value) or value == INDEX_PATH:
        raise Fatal('held-brief state has an unacceptable %s: %r' % (what, value))
    return value


def load_state(path: str | None, had_gate: bool, assume_none: bool) -> tuple[list[dict], str]:
    """The briefs the previous deployment held and the commit it deployed."""
    if assume_none:
        return [], ''
    if not path or not Path(path).is_file():
        if had_gate:
            raise Fatal('previous held-brief state is missing although the previous deployment ran the gate; '
                        'a held brief could be deployed by mistake. To continue, ' + OVERRIDE_HINT)
        return [], ''
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, ValueError) as err:
        raise Fatal('previous held-brief state is unreadable: %s' % err)
    if not isinstance(data, dict) or data.get('schema_version') != SCHEMA_VERSION or not isinstance(data.get('held'), list):
        raise Fatal('previous held-brief state has an unknown shape')
    if not isinstance(data.get('head'), str) or not COMMIT.match(data['head']):
        raise Fatal('held-brief state has an unacceptable head: %r' % data.get('head'))
    entries = []
    for raw in data['held']:
        if not isinstance(raw, dict):
            raise Fatal('held-brief state entry is not an object')
        entry = {'path': check_held_path(raw.get('path'), 'path'), 'base': raw.get('base'),
                 'since': str(raw.get('since', '')), 'issues': [str(x) for x in raw.get('issues', [])][:MAX_ISSUE_LINES]}
        if not isinstance(entry['base'], str) or not COMMIT.match(entry['base']):
            raise Fatal('held-brief state has an unacceptable base: %r' % entry['base'])
        if raw.get('previous_path') is not None:
            entry['previous_path'] = check_held_path(raw['previous_path'], 'previous_path')
        entries.append(entry)
    if len({e['path'] for e in entries}) != len(entries):
        raise Fatal('held-brief state lists a path twice')
    return entries, data['head']


def check_state_is_current(state_head: str, base: str) -> None:
    """Refuse a list that does not describe the briefs the base commit deployed.

    A stale list would leave a brief held since then out of both the list and
    the diff, and its failing version would be deployed.
    """
    if not git_ok('merge-base', '--is-ancestor', state_head, base):
        raise Fatal('held-brief state was written for %s, which is not an ancestor of the deployed commit %s. '
                    'To continue, %s' % (state_head, base, OVERRIDE_HINT))
    changed = git('diff', '--quiet', state_head, base, '--', *BRIEF_PATHSPEC, check=False).returncode
    if changed != 0:
        raise Fatal('briefs changed between the held-brief state (%s) and the deployed commit %s, so the state '
                    'is stale. To continue, %s' % (state_head, base, OVERRIDE_HINT))


def existed_at(base: str, path: str) -> bool:
    return git_ok('cat-file', '-e', '%s:%s' % (base, path))


def restore(base: str, path: str, remove_if_absent: bool) -> None:
    target = Path(path)
    if existed_at(base, path):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(git('cat-file', 'blob', '%s:%s' % (base, path)).stdout)
    elif remove_if_absent and target.exists():
        target.unlink()


def apply_holds(held: list[dict]) -> None:
    for entry in held:
        restore(entry['base'], entry['path'], True)
        if entry.get('previous_path'):
            restore(entry['base'], entry['previous_path'], False)


def summary_markdown(state: dict) -> str:
    lines = ['## Held briefs', '']
    if state['held']:
        lines += ['| Brief | First issue |', '| --- | --- |']
        for entry in state['held']:
            # The text comes from brief content: keep it inert inside a code span.
            issue = ' '.join((entry['issues'] or [''])[0].replace('`', "'").replace('|', '/').split())
            lines.append('| `%s` | `%s` |' % (entry['path'], issue))
    else:
        lines.append('No brief is held back.')
    if state['released']:
        lines += ['', '### Released this run', '']
        lines += ['- `%s`%s' % (x['path'], ' (first deployment)' if x['new'] else '') for x in state['released']]
    if state['dropped']:
        lines += ['', '### Removed from the repository while held', '']
        lines += ['- `%s`' % path for path in state['dropped']]
    return '\n'.join(lines) + '\n'


def gate(args: argparse.Namespace) -> None:
    held_before, state_head = load_state(args.held_in, args.previous_had_gate == 'true', args.assume_no_held)
    head = git('rev-parse', '--verify', args.head + '^{commit}', text=True).stdout.strip()
    base = effective_base(args.base, head)
    if state_head:
        check_state_is_current(state_head, base)
    changed, renames = changed_files(base, head)
    held_paths = {e['path'] for e in held_before}
    for path, source in renames.items():
        if source in held_paths:
            # This run's base holds the failing version of the source path,
            # not its deployed version, so nothing safe can be restored.
            raise Fatal('%s is a rename of the held brief %s; correct or remove the brief before deploying'
                        % (path, source))

    stix = [p for p in changed if not is_brief(p)]
    if stix:
        code, _ = feedcheck(args.feedcheck, base, renames, stix)
        if code != 0:
            raise Fatal('public STIX artifacts failed validation (exit %d); STIX files are never held back' % code)

    held: list[dict] = []
    released: list[dict] = []
    dropped: list[str] = []
    for entry in held_before:
        if not git_ok('cat-file', '-e', entry['base'] + '^{tree}'):
            # Without it a deployed brief cannot be told from one never deployed.
            raise Fatal('held brief %s was held at %s, which is not in this checkout'
                        % (entry['path'], entry['base']))
        if entry.get('previous_path') and Path(entry['previous_path']).exists():
            # The hold restores the deployed version there and would overwrite it.
            raise Fatal('%s is held as a rename of %s, and that path is in use again; correct or remove '
                        'one of the two briefs before deploying' % (entry['path'], entry['previous_path']))
        if not Path(entry['path']).exists():
            dropped.append(entry['path'])  # deleted upstream
            continue
        prev = {entry['path']: entry['previous_path']} if entry.get('previous_path') else {}
        issues = validate_alone(args.feedcheck, entry['base'], prev, entry['path'])
        if issues is None:
            # A renamed brief was deployed under its previous path: not new.
            first = not entry.get('previous_path') and not existed_at(entry['base'], entry['path'])
            released.append({'path': entry['path'], 'new': first})
        else:
            held.append(dict(entry, issues=issues))

    newly: list[dict] = []
    briefs = [p for p in changed if is_brief(p) and p not in held_paths]
    if briefs:
        code, _ = feedcheck(args.feedcheck, base, renames, briefs)
        if code not in (0, 1):
            raise Fatal('validator exited %d' % code)
        if code == 1:
            for path in briefs:
                issues = validate_alone(args.feedcheck, base, renames, path)
                if issues is not None:
                    if not BRIEF_PATH.match(path):
                        # The next run would refuse the list; fail the run that causes it.
                        raise Fatal('%s fails validation and its name cannot be held (%s)' % (path, issues[0]))
                    entry = {'path': path, 'base': base, 'since': head, 'issues': issues}
                    if path in renames:
                        entry['previous_path'] = check_held_path(renames[path], 'previous_path')
                    newly.append(entry)
            if not newly:
                raise Fatal('validator rejected the batch but no single brief fails; refusing to continue')
    held += newly
    if len(newly) > MAX_NEWLY_HELD:
        raise Fatal('%d briefs newly fail validation (limit %d); that is a systemic problem, not a held brief'
                    % (len(newly), MAX_NEWLY_HELD))
    if len(held) > MAX_HELD:
        raise Fatal('%d briefs would be held in total (limit %d)' % (len(held), MAX_HELD))

    held.sort(key=lambda e: e['path'])
    state = {'schema_version': SCHEMA_VERSION, 'base': base, 'head': head, 'held': held,
             'newly_held': sorted(e['path'] for e in newly), 'released': sorted(released, key=lambda x: x['path']),
             'dropped': sorted(dropped), 'changed': bool(newly or released or dropped)}
    if args.apply:
        apply_holds(held)
    Path(args.state_out).write_text(json.dumps(state, indent=2) + '\n')
    text = summary_markdown(state)
    if args.summary_out:
        Path(args.summary_out).write_text(text)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as handle:
            handle.write(text)
    for entry in newly:
        print('::warning::brief held back: %s (%s)' % (entry['path'], entry['issues'][0]))
    print('held=%d newly_held=%d released=%d dropped=%d' % (len(held), len(newly), len(released), len(dropped)))


def notify_set(args: argparse.Namespace) -> None:
    state = json.loads(Path(args.state).read_text())
    held = {e['path'] for e in state.get('held', [])}
    out: list[str] = []
    for line in sys.stdin.read().splitlines():
        path = line.strip()
        if path and path not in held and path not in out:
            out.append(path)
    for entry in state.get('released', []):
        if entry.get('new') and entry['path'] not in out:
            out.append(entry['path'])
    sys.stdout.write(''.join(path + '\n' for path in out))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    g = sub.add_parser('gate')
    g.add_argument('--base', default='')
    g.add_argument('--head', required=True)
    g.add_argument('--held-in')
    g.add_argument('--previous-had-gate', choices=['true', 'false'], default='false')
    g.add_argument('--assume-no-held', action='store_true')
    g.add_argument('--feedcheck', default='feedcheck')
    g.add_argument('--state-out', required=True)
    g.add_argument('--summary-out')
    g.add_argument('--apply', action='store_true')
    g.set_defaults(func=gate)
    n = sub.add_parser('notify-set')
    n.add_argument('--state', required=True)
    n.set_defaults(func=notify_set)
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except Fatal as err:
        print('::error::%s' % err, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
