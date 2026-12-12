#!/usr/bin/env python3
"""Create exact immutable snapshot objects using only objects.create/get.

The gcloud storage cp command also probes objects.list, which the publisher
intentionally lacks. The JSON media API needs no bucket listing:
https://cloud.google.com/storage/docs/json_api/v1/objects/insert
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

BUCKET = 'craftedsignal-prod-threat-feed-bundles'
NAME = re.compile(r'^site-snapshots/[0-9a-f]{40}/[0-9a-f]{64}/(?:site\.tar\.gz|site-inventory\.json)$')
CHUNK = 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('snapshot upload redirects are forbidden')


def digest_file(path):
    sha, md5, size = hashlib.sha256(), hashlib.md5(), 0
    with Path(path).open('rb') as source:
        while data := source.read(CHUNK):
            size += len(data)
            sha.update(data)
            md5.update(data)
    return size, sha.hexdigest(), base64.b64encode(md5.digest()).decode()


def verify_existing(name, token, size, expected_sha, opener):
    url = 'https://storage.googleapis.com/storage/v1/b/' + BUCKET + '/o/' + urllib.parse.quote(name, safe='') + '?alt=media'
    request = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + token, 'Accept-Encoding': 'identity'})
    sha, count = hashlib.sha256(), 0
    with opener(request, timeout=180) as response:
        while data := response.read(min(CHUNK, size + 1 - count)):
            count += len(data)
            sha.update(data)
            if count > size:
                break
    if count != size or sha.hexdigest() != expected_sha:
        raise ValueError('existing snapshot object integrity mismatch')


def upload_file(path, name, token, opener=None):
    if not NAME.fullmatch(name):
        raise ValueError('invalid snapshot object name')
    if not token:
        raise ValueError('snapshot access token is required')
    if opener is None:
        opener = urllib.request.build_opener(NoRedirect()).open
    size, sha, md5 = digest_file(path)
    query = urllib.parse.urlencode(dict(uploadType='media', name=name, ifGenerationMatch=0))
    url = 'https://storage.googleapis.com/upload/storage/v1/b/' + BUCKET + '/o?' + query
    try:
        # urllib streams the open file through http.client; an explicit length
        # avoids chunked transfer and keeps memory bounded for large sites.
        with Path(path).open('rb') as source:
            request = urllib.request.Request(url, data=source, method='POST', headers={
                'Authorization': 'Bearer ' + token, 'Content-Type': 'application/octet-stream',
                'Content-Length': str(size), 'Accept-Encoding': 'identity'})
            with opener(request, timeout=180) as response:
                metadata = json.loads(response.read(65537))
    except urllib.error.HTTPError as error:
        if error.code != 412:
            raise
        verify_existing(name, token, size, sha, opener)
        return {'existing': True}
    if (metadata.get('bucket') != BUCKET or metadata.get('name') != name
            or metadata.get('size') != str(size) or metadata.get('md5Hash') != md5
            or not re.fullmatch(r'[1-9][0-9]*', str(metadata.get('generation', '')))):
        raise ValueError('uploaded snapshot metadata integrity mismatch')
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--context', type=Path, required=True)
    parser.add_argument('--inventory', type=Path, required=True)
    parser.add_argument('--commit', required=True)
    args = parser.parse_args()
    if not re.fullmatch(r'[0-9a-f]{40}', args.commit):
        parser.error('commit must be a full lowercase Git SHA')
    _, sha, _ = digest_file(args.context)
    prefix = 'site-snapshots/' + args.commit + '/' + sha + '/'
    # Capture the short-lived token; never include it in argv or output.
    token = subprocess.check_output(['gcloud', 'auth', 'print-access-token'], text=True).strip()
    for path, suffix in [(args.context, 'site.tar.gz'), (args.inventory, 'site-inventory.json')]:
        result = upload_file(path, prefix + suffix, token)
        state = 'verified existing' if result.get('existing') else 'created'
        print(f'{state}: gs://{BUCKET}/{prefix}{suffix}')


if __name__ == '__main__':
    main()
