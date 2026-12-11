#!/usr/bin/env python3
"""Write a deterministic integrity inventory for a finished static site."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path


def inventory(root):
    root = Path(root)
    files = []
    totals = Counter()
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise ValueError('site snapshots must not contain symlinks')
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        data = path.read_bytes()
        files.append(dict(path=relative, size=len(data), sha256=hashlib.sha256(data).hexdigest()))
        totals[relative.split('/')[0]] += len(data)
    return dict(version=1, files=files, file_count=len(files), size_bytes=sum(f['size'] for f in files), bytes_by_root=dict(totals))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = inventory(args.root)
    args.output.write_text(json.dumps(result, sort_keys=True, separators=(',', ':')) + '\n')
    print(json.dumps({k: v for k, v in result.items() if k != 'files'}, sort_keys=True))


if __name__ == '__main__':
    main()
