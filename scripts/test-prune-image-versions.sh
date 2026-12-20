#!/usr/bin/env bash
# Regression test for prune-image-versions.sh: a pruned release's per-arch
# SBOM attestation indexes (tagged sha256-<platform digest>) and their
# untagged bundle children must be deleted, while a kept release's stay.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

digest() { printf '%s' "$1" | sha256sum | awk '{print $1}'; }

old_index=$(digest old-index)
old_amd=$(digest old-amd64)
old_arm=$(digest old-arm64)
old_idx_bundle=$(digest old-index-bundle)
old_amd_bundle=$(digest old-amd64-bundle)
old_arm_bundle=$(digest old-arm64-bundle)

new_index=$(digest new-index)
new_amd=$(digest new-amd64)
new_arm=$(digest new-arm64)
new_idx_bundle1=$(digest new-index-bundle-1)
new_idx_bundle2=$(digest new-index-bundle-2)
new_idx_bundle3=$(digest new-index-bundle-3)
new_amd_bundle=$(digest new-amd64-bundle)
new_arm_bundle=$(digest new-arm64-bundle)

legacy_amd=$(digest legacy-amd64)
legacy_bundle=$(digest legacy-amd64-bundle)

jq -n \
  --arg old_index "$old_index" \
  --arg old_amd "$old_amd" \
  --arg old_arm "$old_arm" \
  --arg old_idx_bundle "$old_idx_bundle" \
  --arg old_amd_bundle "$old_amd_bundle" \
  --arg old_arm_bundle "$old_arm_bundle" \
  --arg new_index "$new_index" \
  --arg new_amd "$new_amd" \
  --arg new_arm "$new_arm" \
  --arg new_idx_bundle1 "$new_idx_bundle1" \
  --arg new_idx_bundle2 "$new_idx_bundle2" \
  --arg new_idx_bundle3 "$new_idx_bundle3" \
  --arg new_amd_bundle "$new_amd_bundle" \
  --arg new_arm_bundle "$new_arm_bundle" \
  --arg legacy_amd "$legacy_amd" \
  --arg legacy_bundle "$legacy_bundle" '
  [
    {id: 10, name: ("sha256:" + $old_index), metadata: {container: {tags: ["2.0.0", "sha-000000000010"]}}},
    {id: 11, name: ("sha256:" + $old_amd), metadata: {container: {tags: ["2.0.0-amd64"]}}},
    {id: 12, name: ("sha256:" + $old_arm), metadata: {container: {tags: ["2.0.0-arm64"]}}},
    {id: 13, name: "sha256:att-old-index", metadata: {container: {tags: ["sha256-" + $old_index]}}},
    {id: 14, name: "sha256:att-old-amd", metadata: {container: {tags: ["sha256-" + $old_amd]}}},
    {id: 15, name: "sha256:att-old-arm", metadata: {container: {tags: ["sha256-" + $old_arm]}}},
    {id: 16, name: ("sha256:" + $old_idx_bundle), metadata: {container: {tags: []}}},
    {id: 17, name: ("sha256:" + $old_amd_bundle), metadata: {container: {tags: []}}},
    {id: 18, name: ("sha256:" + $old_arm_bundle), metadata: {container: {tags: []}}},
    {id: 20, name: "sha256:rel-2.0.1", metadata: {container: {tags: ["2.0.1"]}}},
    {id: 21, name: "sha256:rel-2.0.2", metadata: {container: {tags: ["2.0.2"]}}},
    {id: 30, name: ("sha256:" + $new_index), metadata: {container: {tags: ["2.0.3", "sha-000000000030", "latest"]}}},
    {id: 31, name: ("sha256:" + $new_amd), metadata: {container: {tags: ["2.0.3-amd64"]}}},
    {id: 32, name: ("sha256:" + $new_arm), metadata: {container: {tags: ["2.0.3-arm64"]}}},
    {id: 33, name: "sha256:att-new-index", metadata: {container: {tags: ["sha256-" + $new_index]}}},
    {id: 34, name: "sha256:att-new-amd", metadata: {container: {tags: ["sha256-" + $new_amd]}}},
    {id: 35, name: "sha256:att-new-arm", metadata: {container: {tags: ["sha256-" + $new_arm]}}},
    {id: 36, name: ("sha256:" + $new_idx_bundle1), metadata: {container: {tags: []}}},
    {id: 37, name: ("sha256:" + $new_idx_bundle2), metadata: {container: {tags: []}}},
    {id: 38, name: ("sha256:" + $new_idx_bundle3), metadata: {container: {tags: []}}},
    {id: 39, name: ("sha256:" + $new_amd_bundle), metadata: {container: {tags: []}}},
    {id: 40, name: ("sha256:" + $new_arm_bundle), metadata: {container: {tags: []}}},
    {id: 50, name: "sha256:att-legacy-amd", metadata: {container: {tags: ["sha256-" + $legacy_amd]}}},
    {id: 51, name: ("sha256:" + $legacy_bundle), metadata: {container: {tags: []}}}
  ]' >"$work/versions.json"

{
  printf '2.0.0\tdigest\tsha256:%s\n' "$old_index"
  printf '2.0.0\tchildren\t%s %s\n' "$old_amd" "$old_arm"
  printf 'sha256:%s\tchildren\t%s %s\n' "$old_index" "$old_amd" "$old_arm"
  printf 'sha256-%s\tchildren\t%s\n' "$old_index" "$old_idx_bundle"
  printf 'sha256-%s\tchildren\t%s\n' "$old_amd" "$old_amd_bundle"
  printf 'sha256-%s\tchildren\t%s\n' "$old_arm" "$old_arm_bundle"
  printf 'sha256-%s\tchildren\t%s %s %s\n' "$new_index" "$new_idx_bundle1" "$new_idx_bundle2" "$new_idx_bundle3"
  printf 'sha256-%s\tchildren\t%s\n' "$new_amd" "$new_amd_bundle"
  printf 'sha256-%s\tchildren\t%s\n' "$new_arm" "$new_arm_bundle"
  printf 'sha256-%s\tchildren\t%s\n' "$legacy_amd" "$legacy_bundle"
} >"$work/map.tsv"

mkdir -p "$work/bin"
cat >"$work/bin/curl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
url="${@: -1}"
if [[ $url == */token\?* ]]; then
  printf '{"token":"test"}\n'
  exit 0
fi
ref="${url##*/manifests/}"
head_only=false
for arg in "$@"; do
  case $arg in
    -fsSI | --head) head_only=true ;;
  esac
done
if [ "$head_only" = true ]; then
  digest=$(awk -F '\t' -v r="$ref" '$1 == r && $2 == "digest" { print $3; exit }' "$STUB_MAP")
  [ -n "$digest" ] || exit 1
  printf 'Docker-Content-Digest: %s\n' "$digest"
  exit 0
fi
kids=$(awk -F '\t' -v r="$ref" '$1 == r && $2 == "children" { print $3; exit }' "$STUB_MAP")
if [ -z "$kids" ] && [[ $ref == sha256:* ]]; then
  accept=
  prev=
  for arg in "$@"; do
    if [ "$prev" = "-H" ]; then
      case $arg in
        Accept:*) accept=$arg ;;
      esac
    fi
    prev=$arg
  done
  if [[ $accept != *application/vnd.oci.image.manifest.v1+json* ]]; then
    echo 'curl: (22) The requested URL returned error: 404' >&2
    exit 22
  fi
fi
if [ -n "$kids" ]; then
  printf '%s' "$kids" | tr ' ' '\n' |
    jq -R -s 'split("\n") | map(select(length > 0) | {digest: ("sha256:" + .)}) | {manifests: .}'
else
  printf '{"manifests":[]}\n'
fi
STUB
chmod +x "$work/bin/curl"

export STUB_MAP="$work/map.tsv"
export PATH="$work/bin:$PATH"
export GH_TOKEN=test
export GITHUB_REPOSITORY=edgarcnp/vaultwarden-hummingbird
export PRUNE_API_URL=http://stub.invalid
export PRUNE_REGISTRY_URL=http://stub.invalid

set +e
output=$("$root/scripts/prune-image-versions.sh" --keep 3 --dry-run --versions-file "$work/versions.json" 2>&1)
status=$?
set -e

fail() {
  echo "test-prune-image-versions: $1" >&2
  printf '%s\n' "$output" >&2
  exit 1
}

[ "$status" -eq 0 ] || fail "script exited $status"

grep -qF "prune: would delete tagged 14 (sha256-$old_amd)" <<<"$output" ||
  fail "old amd64 SBOM attestation index was not pruned"
grep -qF "prune: would delete tagged 15 (sha256-$old_arm)" <<<"$output" ||
  fail "old arm64 SBOM attestation index was not pruned"
grep -qF "prune: would delete untagged 17 (sha256:$old_amd_bundle)" <<<"$output" ||
  fail "old amd64 SBOM bundle was not pruned"
grep -qF "prune: would delete untagged 18 (sha256:$old_arm_bundle)" <<<"$output" ||
  fail "old arm64 SBOM bundle was not pruned"
grep -qF "prune: would delete tagged 50 (sha256-$legacy_amd)" <<<"$output" ||
  fail "orphaned per-arch SBOM attestation index was not pruned"
grep -qF "prune: would delete untagged 51 (sha256:$legacy_bundle)" <<<"$output" ||
  fail "orphaned per-arch SBOM bundle was not pruned"

grep -qF "prune: keeping version 34" <<<"$output" ||
  fail "kept amd64 SBOM attestation index was selected for deletion"
grep -qF "prune: keeping version 35" <<<"$output" ||
  fail "kept arm64 SBOM attestation index was selected for deletion"
grep -qF "prune: would delete tagged 34 " <<<"$output" &&
  fail "kept amd64 SBOM attestation index was selected for deletion"
grep -qF "prune: would delete tagged 35 " <<<"$output" &&
  fail "kept arm64 SBOM attestation index was selected for deletion"
grep -qF "prune: would delete untagged 39 " <<<"$output" &&
  fail "kept amd64 SBOM bundle was selected for deletion"
grep -qF "prune: would delete untagged 40 " <<<"$output" &&
  fail "kept arm64 SBOM bundle was selected for deletion"

if grep -qF "curl:" <<<"$output"; then
  fail "index_children probe emitted a curl error"
fi

echo "test-prune-image-versions: ok"
