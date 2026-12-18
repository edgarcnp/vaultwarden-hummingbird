#!/usr/bin/env bash
# Generate GitHub Release notes for a tag:
#   - `## Highlights` from docs/releases/<tag>.md when that file is non-empty;
#   - `## What Changed` listing commits between the previous reachable tag and
#     this tag (or every commit reachable from the tag when it is the first);
#   - a Full Changelog compare link when GITHUB_REPOSITORY is set.
# Usage: scripts/generate-release-notes.sh TAG OUTPUT
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 TAG OUTPUT" >&2
  exit 2
fi

tag=$1
output=$2
root=$(git rev-parse --show-toplevel)

if ! target=$(git rev-parse --verify --quiet "refs/tags/${tag}^{commit}"); then
  echo "release notes: tag not found: ${tag}" >&2
  exit 1
fi

previous=$(git describe --tags --abbrev=0 --match 'v[0-9]*' "${target}^" 2>/dev/null || true)
if [[ -n ${previous} ]]; then
  range="${previous}..${target}"
else
  range=${target}
fi

highlights="${root}/docs/releases/${tag}.md"

{
  if [[ -s "${highlights}" ]]; then
    printf '## Highlights\n\n'
    while IFS= read -r line || [[ -n ${line} ]]; do
      printf '%s\n' "${line}"
    done <"${highlights}"
    printf '\n'
  fi

  printf '## What Changed\n\n'
  git log --reverse --format='- %s (%h)' "${range}"

  if [[ -n ${previous} && -n ${GITHUB_REPOSITORY:-} ]]; then
    server=${GITHUB_SERVER_URL:-https://github.com}
    printf '\n**Full Changelog**: %s/%s/compare/%s...%s\n' \
      "${server}" "${GITHUB_REPOSITORY}" "${previous}" "${tag}"
  fi
} >"${output}"
