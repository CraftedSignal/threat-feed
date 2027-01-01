#!/usr/bin/env python3
"""Resolve private immutable feed objects into the existing public release format."""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import time
import urllib.error
import urllib.request

MAX_OBJECT_BYTES = 100 * 1024 * 1024
OBJECT_PREFIX = 'https://storage.googleapis.com/craftedsignal-prod-threat-feed-bundles/objects/sha256/'
LATEST_RELEASE = 'https://github.com/CraftedSignal/threat-feed/releases/latest/download/'
PUBLIC_SECONDS = 60  # For all public files of a run; the release job has ten minutes.
DIGEST = re.compile(r'^[0-9a-f]{64}$')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('feed object redirects are forbidden')


class HTTPSOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith('https://'):
            raise ValueError('public release redirect must remain HTTPS')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_public(url, limit, opener=None, seconds=None):
    """Read a file of a public release. WIF, GCS and GitHub credentials are never attached.

    A socket timeout counts for each address and each read; seconds limits the whole file.
    """
    request = urllib.request.Request(url, headers={'Accept-Encoding': 'identity'})
    if opener is None:
        opener = urllib.request.build_opener(HTTPSOnlyRedirect()).open
    start, data = time.monotonic(), bytearray()
    with opener(request, timeout=min(10, seconds) if seconds else 60) as response:
        while len(data) <= limit and (part := response.read1(65536)):
            data += part
            if seconds and time.monotonic() - start > seconds:
                raise TimeoutError('public release file takes too long')
    if len(data) > limit:
        raise ValueError('public release file exceeds declared size')
    return bytes(data)


def published_first(published, private):
    """Every read from the private bucket is billed; most objects are public already.

    The checksum of the reference decides whether the public bytes are the same.
    """
    left = PUBLIC_SECONDS

    def fetch(url, size, address=None):
        nonlocal left
        if left > 0:
            start = time.monotonic()
            try:
                data = published(address or url, size, seconds=left)
                if url == OBJECT_PREFIX + hashlib.sha256(data).hexdigest() + '.json':
                    return data
            except urllib.error.HTTPError as error:
                if error.code != 404:  # New since the last release.
                    left = 0
            except ValueError:
                pass  # The published version is larger.
            except (OSError, http.client.HTTPException):
                left = 0  # Wait for an outage once, not for every file.
            finally:
                left -= time.monotonic() - start
        return private(url, size)
    return fetch


def fetch_object(url, limit):
    token = os.environ.get('FEED_OBJECT_ACCESS_TOKEN', '')
    if not token:
        raise ValueError('FEED_OBJECT_ACCESS_TOKEN required for private feed objects')
    request = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + token, 'Accept-Encoding': 'identity'})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=60) as response:
        if response.status != 200:
            raise ValueError('unexpected feed object HTTP status')
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError('feed object exceeds declared size')
    return data


def validate_reference(value):
    digest, size = value.get('sha256'), value.get('size')
    if value.get('version') != 1 or not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise ValueError('invalid feed object reference version/checksum')
    if type(size) is not int or not 0 < size <= MAX_OBJECT_BYTES:
        raise ValueError('invalid feed object reference size')
    if value.get('url') != OBJECT_PREFIX + digest + '.json':
        raise ValueError('invalid feed object reference URL/checksum')
    return digest, size


def resolve_bytes(data, fetch=fetch_object, require_encrypted=True):
    value = json.loads(data)
    if value.get('type') != 'craftedsignal.feed-object':
        if require_encrypted and not isinstance(value.get('content'), str):
            raise ValueError('feed asset is not an encrypted manifest')
        return data
    digest, size = validate_reference(value)
    resolved = fetch(value['url'], size)
    if len(resolved) != size:
        raise ValueError('feed object size mismatch')
    if hashlib.sha256(resolved).hexdigest() != digest:
        raise ValueError('feed object checksum mismatch')
    if require_encrypted and not isinstance(json.loads(resolved).get('content'), str):
        raise ValueError('feed object is not an encrypted manifest')
    return resolved


def check_output(root):
    fields = {'iocs', 'cve_refs', 'mitre_techniques', 'tlp_level', 'briefs', 'title', 'summary', 'period'}
    for path in sorted(Path(root).rglob('*.json')):
        if path.name in ('manifest.json', 'changelog.json'):
            continue
        value = json.loads(path.read_bytes())
        if not isinstance(value, dict) or fields.intersection(value):
            raise ValueError('plaintext feed asset: ' + str(path))
        if value.get('type') == 'craftedsignal.feed-object':
            validate_reference(value)
        elif isinstance(value.get('content'), str):
            base64.b64decode(value['content'], validate=True)
        else:
            raise ValueError('feed asset missing encrypted content: ' + str(path))


def asset_path(output, value):
    path = PurePosixPath(value)
    if path.parts and path.parts[0] == 'output':
        path = PurePosixPath(*path.parts[1:])
    if path.is_absolute() or '..' in path.parts or path.suffix != '.json' or not path.parts:
        raise ValueError('invalid feed asset path')
    source = output.joinpath(*path.parts)
    if output.resolve() not in source.resolve().parents:
        raise ValueError('feed asset path escapes output')
    return source


def materialize_release(output, destination, fetch=fetch_object, released=None):
    output, destination = Path(output), Path(destination)
    manifest_path = output / 'manifest.json'
    manifest = json.loads(manifest_path.read_bytes())
    entries = list(manifest.get('segments', []))
    if manifest.get('cve_meta'):
        entries.append(manifest['cve_meta'])
    if manifest.get('changelog'):
        entries.append(manifest['changelog'])
    reuse = published_first(released, fetch) if released else None
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(manifest_path, destination / 'manifest.json')
    assets = [destination / 'manifest.json']
    names = {'manifest.json'}
    for entry in entries:
        source = asset_path(output, entry['path'])
        if source.name in names:
            raise ValueError('duplicate release asset filename')
        names.add(source.name)
        raw = source.read_bytes()
        read = fetch
        if reuse:
            read = lambda url, size, address=LATEST_RELEASE + source.name: reuse(url, size, address)
        data = raw if source.name == 'changelog.json' else resolve_bytes(raw, read)
        checksum = entry.get('checksum')
        if checksum and hashlib.sha256(data).hexdigest() != checksum.removeprefix('sha256:'):
            raise ValueError('manifest checksum mismatch: ' + str(source))
        target = destination / source.name
        target.write_bytes(data)
        assets.append(target)
    return assets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('output'))
    parser.add_argument('--destination', type=Path)
    parser.add_argument('--check-output', action='store_true')
    args = parser.parse_args()
    if args.check_output:
        check_output(args.output)
        print('Output contains only encrypted manifests and validated immutable references')
        return
    if not args.destination:
        parser.error('--destination is required unless --check-output is set')
    assets = materialize_release(args.output, args.destination, fetch_object, fetch_public)
    print(f'Materialized {len(assets)} verified release assets ({sum(p.stat().st_size for p in assets)} bytes)')


if __name__ == '__main__':
    main()
