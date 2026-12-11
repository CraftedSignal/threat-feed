#!/usr/bin/env python3
"""Append exact prepared STIX bytes to bounded, non-latest public release shards."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

MAX_ASSETS = 1000  # https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases
NAME = re.compile(r'^stix-sha256-([0-9a-f]{64})\.json$')


def archive_plan(root):
    result = {}
    for path in sorted(Path(root).glob('stix-objects-*/*.json')):
        match = NAME.fullmatch(path.name)
        if not match or path.parent.name != 'stix-objects-' + match[1][:3] or path.is_symlink():
            raise ValueError('invalid immutable STIX archive path')
        if hashlib.sha256(path.read_bytes()).hexdigest() != match[1]:
            raise ValueError('STIX archive bytes do not match filename checksum')
        result.setdefault(path.parent.name, []).append(path)
    return result


def missing_assets(paths, existing):
    missing = []
    for path in paths:
        expected = 'sha256:' + NAME.fullmatch(path.name)[1]
        if path.name in existing:
            if existing[path.name] and existing[path.name] != expected:
                raise ValueError('existing immutable STIX asset digest mismatch')
        else:
            missing.append(path)
    if len(existing) + len(missing) > MAX_ASSETS:
        raise ValueError('STIX archive shard would exceed GitHub release asset limit')
    return missing


def gh(*args, check=True):
    return subprocess.run(['gh', *args], check=check, capture_output=True, text=True)


def publish(root, repository, target):
    if not re.fullmatch(r'CraftedSignal/threat-feed-live', repository):
        raise ValueError('STIX archive publication is restricted to the live public feed')
    for tag, paths in archive_plan(root).items():
        release = gh('api', f'repos/{repository}/releases/tags/{tag}', check=False)
        if release.returncode:
            if 'HTTP 404' not in release.stderr:
                raise RuntimeError(release.stderr)
            gh('release', 'create', tag, '--repo', repository, '--target', target,
               '--latest=false', '--title', 'Immutable public STIX objects ' + tag[-3:],
               '--notes', 'Content-addressed public STIX archive. Assets are append-only and SHA256 verified.')
            release = gh('api', f'repos/{repository}/releases/tags/{tag}')
        release_id = json.loads(release.stdout)['id']
        listed = gh('api', '--paginate', f'repos/{repository}/releases/{release_id}/assets?per_page=100',
                    '--jq', '.[] | [.name, (.digest // "")] | @tsv')
        existing = {}
        for line in listed.stdout.splitlines():
            name, _, digest = line.partition('\t')
            existing[name] = digest
        missing = missing_assets(paths, existing)
        if missing:
            # Never pass --clobber: existing immutable names must survive intact.
            gh('release', 'upload', tag, '--repo', repository, *(str(path) for path in missing))
        print(f'{tag}: retained {len(existing)} assets, uploaded {len(missing)} exact objects')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--repo', default='CraftedSignal/threat-feed-live')
    parser.add_argument('--target', required=True)
    args = parser.parse_args()
    publish(args.archive, args.repo, args.target)
