#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || -z "$1" ]]; then
  echo "Usage: $0 OUTPUT_PATH" >&2
  exit 2
fi
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
dockerfile="$repo_root/site/tools/hugo/Dockerfile"
# Reject malformed/ambiguous declarations instead of interpreting them as shell.
version=$(python3 - "$dockerfile" <<'PY'
import re, sys
from pathlib import Path
text = Path(sys.argv[1]).read_text()
matches = re.findall(r'^FROM ghcr\.io/gohugoio/hugo:v(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64} AS upstream$', text, re.MULTILINE)
if len(matches) != 1:
    raise SystemExit('Expected one digest-pinned official Hugo image')
print(matches[0])
PY
)
output=$1
if [[ -e "$output" || -L "$output" ]]; then
  echo "Hugo output already exists" >&2
  exit 1
fi
tmp=$(mktemp "${output}.tmp.XXXXXXXX")
container=''
cleanup() {
  if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null || true; fi
  rm -f -- "$tmp"
}
trap cleanup EXIT
image=$(docker build --quiet --file "$dockerfile" "$(dirname "$dockerfile")")
container=$(docker create --entrypoint /hugo "$image" version)
docker cp "$container:/hugo" "$tmp"
chmod +x "$tmp"
actual=$("$tmp" version)
case "$actual" in
  "hugo v${version} "*|"hugo v${version}+"*) ;;
  *) echo "Extracted Hugo version does not match the pinned image tag" >&2; exit 1 ;;
esac
mv -- "$tmp" "$output"
printf '%s\n' "$actual"
