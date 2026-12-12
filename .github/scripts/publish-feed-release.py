#!/usr/bin/env python3
"""Publish a canonical feed release, retaining exact existing tags and assets."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess

REPOSITORY = 'CraftedSignal/threat-feed-live'


def gh(*args, check=True):
    return subprocess.run(['gh', *args], check=check, capture_output=True, text=True)


def publish(assets, repository, target, tag):
    if repository != REPOSITORY or not re.fullmatch(r'[0-9a-f]{40}', target):
        raise ValueError('invalid canonical feed repository or target commit')
    if not re.fullmatch(r'v[0-9]{4}\.[0-9]{2}\.[0-9]{2}-' + target[:7], tag):
        raise ValueError('canonical feed tag must identify the target commit')
    paths = sorted(Path(assets).glob('*.json'))
    if not paths or not any(p.name == 'manifest.json' for p in paths) or any(p.is_symlink() or not p.is_file() for p in paths):
        raise ValueError('canonical feed assets must be regular files including manifest.json')
    expected = {p.name: (p.stat().st_size, 'sha256:' + hashlib.sha256(p.read_bytes()).hexdigest()) for p in paths}
    release = gh('api', f'repos/{repository}/releases/tags/{tag}', check=False)
    if release.returncode:
        if 'HTTP 404' not in release.stderr:
            raise RuntimeError(release.stderr)
        gh('release', 'create', tag, *(str(p) for p in paths), '--repo', repository,
           '--target', target, '--title', 'Feed ' + tag,
           '--notes', 'Bundle updated from commit ' + target, '--latest')
        print(f'{tag}: created with {len(paths)} exact assets at {target}')
        return
    # A tag-name match alone is insufficient if a previous/manual publication
    # bound the tag to another revision. Never edit or move such a tag.
    ref = json.loads(gh('api', f'repos/{repository}/git/ref/tags/{tag}').stdout)['object']
    if ref.get('type') != 'commit' or ref.get('sha') != target:
        raise ValueError('existing canonical tag target commit mismatch')
    release_id = json.loads(release.stdout)['id']
    pages = json.loads(gh('api', '--paginate', '--slurp',
                         f'repos/{repository}/releases/{release_id}/assets?per_page=100').stdout)
    existing = {}
    for page in pages:
        for asset in page:
            name = asset['name']
            if name in existing or name not in expected or (asset.get('size'), asset.get('digest')) != expected[name]:
                raise ValueError('existing immutable canonical asset mismatch: ' + name)
            existing[name] = asset
    missing = [p for p in paths if p.name not in existing]
    if missing:
        # Never pass --clobber: a retry can append missing bytes only.
        gh('release', 'upload', tag, *(str(p) for p in missing), '--repo', repository)
    gh('release', 'edit', tag, '--repo', repository, '--draft=false', '--latest')
    print(f'{tag}: retained {len(existing)} verified assets, uploaded {len(missing)} exact assets')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('assets', type=Path)
    parser.add_argument('--repo', default=REPOSITORY)
    parser.add_argument('--target', required=True)
    args = parser.parse_args()
    tag = datetime.now(timezone.utc).strftime('v%Y.%m.%d-') + args.target[:7]
    publish(args.assets, args.repo, args.target, tag)


if __name__ == '__main__':
    main()
