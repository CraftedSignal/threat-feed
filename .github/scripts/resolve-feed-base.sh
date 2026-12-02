#!/usr/bin/env bash
set -euo pipefail

base="$1"
head="$2"

is_ancestor() {
  [[ -n "$base" ]] || return 1
  if ! git cat-file -e "${base}^{commit}" 2>/dev/null; then
    # Missing bases are expected for shallow checkouts, but an unreadable
    # checked-out history is not a valid reason to narrow validation.
    local history
    history="$(git rev-list "$head")" || return $?
    if [[ $'\n'"$history"$'\n' == *$'\n'"$base"$'\n'* ]]; then
      echo 'Cannot read a known ancestor for feed validation' >&2
      return 2
    fi
    return 1
  fi
  local status
  if git merge-base --is-ancestor "$base" "$head"; then
    return 0
  else
    status=$?
    return "$status"
  fi
}

check_base() {
  local status
  if is_ancestor; then
    return 0
  else
    status=$?
    [[ "$status" == 1 ]] || exit "$status"
    return 1
  fi
}
# A shallow history cannot prove that a missing or non-ancestor base is
# invalid. Complete the checked-out history before falling back. Fetch
# failures or an incomplete history stop validation rather than skipping it.
if check_base; then
  printf '%s\n' "$base"
  exit 0
fi
if [[ "$(git rev-parse --is-shallow-repository)" == true ]]; then
  git fetch --no-tags --unshallow origin "$head" >&2
  if [[ "$(git rev-parse --is-shallow-repository)" != false ]]; then
    echo 'Unable to establish complete history for feed validation' >&2
    exit 1
  fi
fi
if check_base; then
  printf '%s\n' "$base"
else
  git rev-parse "${head}^"
fi
