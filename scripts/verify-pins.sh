#!/usr/bin/env bash
# Verify every supply-chain pin the repository depends on:
#   - every Containerfile base image ARG carries a sha256 digest;
#   - every FROM references an image ARG (or a digest literal);
#   - every artifact checksum ARG is a 64-hex sha256;
#   - every GitHub Action is pinned to a 40-hex commit;
#   - every tool download in scripts/lint-extra.sh is version-tagged in its
#     URL and paired with a 64-hex sha256;
#   - cargo-audit (lint-extra workflow) and syft (publish workflow) are
#     version-pinned, with a 64-hex checksum for syft.
# Run by the Pins workflow and the lint-extra suite. Version bumps are
# Renovate's job; this script only proves the pins exist and are shaped
# right.
set -euo pipefail

fail=0

while IFS= read -r line; do
  if [[ $line =~ ^ARG\ ([A-Z0-9_]+_IMAGE)=([^[:space:]]+)$ ]]; then
    name=${BASH_REMATCH[1]}
    value=${BASH_REMATCH[2]}
    if [[ ! $value =~ @sha256:[0-9a-f]{64}$ ]]; then
      echo "unpinned base image: $name=$value" >&2
      fail=1
    fi
  fi
done <Containerfile

while IFS= read -r line; do
  case $line in
    "FROM \${"*) : ;;
    "FROM "*"@sha256:"*) : ;;
    *)
      echo "FROM must reference a pinned image ARG or a digest: $line" >&2
      fail=1
      ;;
  esac
done < <(grep -E '^FROM ' Containerfile)

while IFS= read -r line; do
  value=${line#*=}
  if [[ ! $value =~ ^[0-9a-f]{64}$ ]]; then
    echo "bad artifact checksum: $line" >&2
    fail=1
  fi
done < <(grep -E '^ARG [A-Z0-9_]+_SHA256(_[A-Z0-9]+)?=' Containerfile)

while IFS= read -r line; do
  ref=${line##*@}
  if [[ ! $ref =~ ^[0-9a-f]{40}$ ]]; then
    echo "unpinned GitHub Action: $line" >&2
    fail=1
  fi
done < <(grep -RhoE 'uses: [^[:space:]]+' .github/workflows | sed 's/^uses: //')

lint_tools=0
while IFS= read -r line; do
  if [[ $line == 'fetch "'* ]]; then
    lint_tools=$((lint_tools + 1))
    if [[ ! $line =~ ^fetch\ \"https://github\.com/[^/]+/[^/]+/releases/download/v[0-9][^/]+/[^\"]+\" ]]; then
      echo "unpinned script tool URL: $line" >&2
      fail=1
    fi
    if ! IFS= read -r sha_line; then
      sha_line=""
    fi
    if [[ ! $sha_line =~ ^[[:space:]]*\"[0-9a-f]{64}\" ]]; then
      echo "script tool URL lacks a 64-hex sha256: $line" >&2
      fail=1
    fi
  fi
done < scripts/lint-extra.sh
if [[ $lint_tools -eq 0 ]]; then
  echo "no lint-extra tool downloads found" >&2
  fail=1
fi

if ! grep -Eq 'cargo install cargo-audit --version [0-9]+\.[0-9]+\.[0-9]+ --locked' .github/workflows/lint-extra.yml; then
  echo "cargo-audit is not version- and lock-pinned" >&2
  fail=1
fi

syft_url=$(grep -oE 'https://github\.com/anchore/syft/releases/download/v[0-9.]+/syft_[0-9.]+_linux_amd64\.tar\.gz' .github/workflows/publish.yml | head -n 1 || true)
syft_sha=$(grep -oE '[0-9a-f]{64}  /tmp/syft\.tgz' .github/workflows/publish.yml | head -n 1 | awk '{print $1}' || true)
if [[ -z $syft_url || -z $syft_sha ]]; then
  echo "syft download is not version- and checksum-pinned" >&2
  fail=1
elif [[ $syft_url =~ /download/v([0-9.]+)/syft_([0-9.]+)_linux_amd64\.tar\.gz$ ]] \
  && [[ ${BASH_REMATCH[1]} != "${BASH_REMATCH[2]}" ]]; then
  echo "syft URL tag and artifact version differ: $syft_url" >&2
  fail=1
fi

if [[ $fail -ne 0 ]]; then
  exit 1
fi
echo "pins: base images, checksums, tool downloads, and actions are pinned"
