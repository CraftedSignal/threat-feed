#!/usr/bin/env python3
"""Wait for the exact image and a reconciled Cloud Run service generation.

Uses services.get only; revision naming and operation polling remain owned by
Cloud Run. See the ServiceStatus observedGeneration contract:
https://cloud.google.com/run/docs/reference/rest/v1/namespaces.services
"""
import argparse
import json
import re
import subprocess
import time


def generation(value):
    if type(value) is int and value > 0:
        return value
    if isinstance(value,str) and re.fullmatch(r'[1-9][0-9]*',value):
        return int(value)
    raise ValueError('invalid service generation')


def readiness(service,expected_image,captured_generation):
    containers = service.get('spec',{}).get('template',{}).get('spec',{}).get('containers',[])
    image = containers[0].get('image') if containers else None
    if image != expected_image:
        if captured_generation is not None:
            raise ValueError('desired service image changed after generation capture')
        return None,False,''
    current = generation(service.get('metadata',{}).get('generation'))
    if captured_generation is not None and current != captured_generation:
        raise ValueError('service generation changed during deployment readiness')
    status = service.get('status',{})
    revision = status.get('latestCreatedRevisionName','')
    ready = (str(status.get('observedGeneration')) == str(current)
             and bool(revision) and revision == status.get('latestReadyRevisionName')
             and any(c.get('type')=='Ready' and c.get('status')=='True' for c in status.get('conditions',[])))
    return current,ready,revision


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',required=True)
    args = parser.parse_args()
    prefix='europe-west1-docker.pkg.dev/craftedsignal-prod/feed-site/feed-site:'
    if not re.fullmatch(re.escape(prefix)+r'[0-9a-f]{40}@sha256:[0-9a-f]{64}',args.image):
        parser.error('expected image must contain the exact main commit tag and SHA256 digest')
    deadline=time.monotonic()+450
    captured=None
    while time.monotonic()<deadline:
        remaining=deadline-time.monotonic()
        result=subprocess.run(['gcloud','run','services','describe','feed-site-prod',
            '--project','craftedsignal-prod','--region','europe-west1','--format=json'],
            text=True,capture_output=True,timeout=min(30,remaining))
        if result.returncode:
            raise SystemExit(result.stderr.strip() or 'Cloud Run service describe failed')
        captured,ready,revision=readiness(json.loads(result.stdout),args.image,captured)
        if ready:
            print(f'Verified ready revision: {revision}; reconciled generation {captured}; exact image {args.image}')
            return
        print(f'Waiting for exact image/reconciled generation {captured} and matching ready revision',flush=True)
        remaining=deadline-time.monotonic()
        if remaining>0:time.sleep(min(5,remaining))
    raise SystemExit('Cloud Run did not reconcile the exact image within the bounded wait')


if __name__=='__main__':main()
