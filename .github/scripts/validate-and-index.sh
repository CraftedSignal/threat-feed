#!/usr/bin/env bash
# Both commands read the finished site; only Pagefind writes its own index.
# Wait for both, and never upload an artifact if either gate fails.
set -euo pipefail

(
  feedcheck --generated-site site/public
  python3 .github/scripts/check_taxonomy_links.py site/public
) &
validation_pid=$!

(
  cd site
  npx pagefind --site public --exclude-selectors '[data-pagefind-ignore], .pagefind-ignore'
) &
pagefind_pid=$!

validation_status=0
pagefind_status=0
wait "$validation_pid" || validation_status=$?
wait "$pagefind_pid" || pagefind_status=$?
if (( validation_status != 0 || pagefind_status != 0 )); then
  echo "Site validation exit: $validation_status; Pagefind exit: $pagefind_status" >&2
  exit 1
fi
