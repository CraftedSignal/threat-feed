#!/usr/bin/env python3
"""Restore public STIX URLs from private objects or an anonymous immutable archive."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re

SPEC = importlib.util.spec_from_file_location('feed_objects', Path(__file__).with_name('materialize-feed.py'))
FEED = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FEED)
ARCHIVE = 'https://github.com/CraftedSignal/threat-feed/releases/download/'


def fetch_public_stix(url, limit, opener=None, seconds=None):
    # Called only after the private reference passed strict URL/digest checks.
    digest = url.rsplit('/', 1)[-1].removesuffix('.json')
    if not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise ValueError('invalid public STIX digest')
    tag = 'stix-objects-' + digest[:3]
    return FEED.fetch_public(ARCHIVE + tag + '/stix-sha256-' + digest + '.json', limit, opener, seconds)


def validate_stix(raw):
    value = json.loads(raw)
    if not isinstance(value, dict) or value.get('type') != 'bundle' or not isinstance(value.get('objects'), list):
        raise ValueError('public object is not a STIX bundle')


def materialize_stix(site, archive=None, fetch=FEED.fetch_object):
    static = Path(site)/'static'
    paths = [static/'stix.json', *sorted((static/'stix').rglob('*.json'))]
    cache = {}
    count = 0
    if archive:
        Path(archive).mkdir(parents=True, exist_ok=True)
    for path in paths:
        if path == static/'stix/index.json' or not path.exists():
            continue
        if path.is_symlink():
            raise ValueError('STIX paths must be regular files')
        raw = path.read_bytes()
        value = json.loads(raw)
        if value.get('type') == 'craftedsignal.feed-object':
            digest, size = FEED.validate_reference(value)
            if digest not in cache:
                cache[digest] = FEED.resolve_bytes(raw, fetch, require_encrypted=False)
            raw = cache[digest]
            if len(raw) != size:
                raise ValueError('cached STIX object size mismatch')
        else:
            digest = hashlib.sha256(raw).hexdigest()
            cache[digest] = raw
        validate_stix(raw)
        path.write_bytes(raw)
        count += 1
        if archive:
            shard = Path(archive)/('stix-objects-' + digest[:3])
            shard.mkdir(parents=True, exist_ok=True)
            (shard/('stix-sha256-' + digest + '.json')).write_bytes(raw)
    return dict(paths=count, objects=len(cache))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--site', type=Path, default=Path('site'))
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--public-only', action='store_true')
    args = parser.parse_args()
    fetch = fetch_public_stix if args.public_only else FEED.published_first(fetch_public_stix, FEED.fetch_object)
    result = materialize_stix(args.site, args.archive, fetch)
    print(f"Materialized {result['paths']} public STIX paths from {result['objects']} immutable objects")


if __name__ == '__main__':
    main()
