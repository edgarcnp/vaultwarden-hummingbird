#!/usr/bin/env bash
# Smoke tests for a locally built image: the entrypoint actually runs in
# the runtime image, and every fail-closed config path refuses with the
# message that names the problem. No credentials, no network.
#
# Usage: scripts/smoke-image.sh [image]   (default: vaultwarden-hummingbird:local)
#
# This is what the Image workflow runs on every build-context change; run
# it locally after `podman build --format docker -t vaultwarden-hummingbird:local .`
set -u
IMAGE=${1:-vaultwarden-hummingbird:local}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
PASS=0
FAIL=0

# run NAME EXPECTED_EXIT PATTERN -- podman-run-args...
# Runs the image networkless with a tmpfs /tmp and no capabilities (the
# compose posture), checks the exit code, and greps the log for PATTERN.
run() {
  local name=$1 expected=$2 pattern=$3
  shift 3
  [ "$1" = "--" ] && shift
  local log="$WORK/$name.log"
  timeout 180 podman run --rm --network none --cap-drop=ALL \
    --security-opt no-new-privileges --read-only --tmpfs /tmp:size=64m \
    "$@" >"$log" 2>&1
  local code=$?
  if [ "$code" = "$expected" ] && grep -qF "$pattern" "$log"; then
    echo "PASS  $name (exit $code, found: $pattern)"
    PASS=$((PASS + 1))
  else
    echo "FAIL  $name (exit $code, wanted $expected; pattern: $pattern)"
    sed -n '1,12p' "$log" | sed 's/^/      | /'
    FAIL=$((FAIL + 1))
  fi
}

echo "== image =="
podman image inspect "$IMAGE" --format 'id={{.Id}}
user={{.User}}
healthcheck={{.HealthCheck.Test}}' | sed 's/^/      /'
USER_ID=$(podman image inspect "$IMAGE" --format '{{.User}}')
CHECK=$(podman image inspect "$IMAGE" --format '{{json .HealthCheck.Test}}')
if [ "$USER_ID" = "65532:65532" ] && [ "$CHECK" = '["CMD","/entrypoint","--healthcheck"]' ]; then
  echo "PASS  image-shape (non-root single uid, exec healthcheck present)"
  PASS=$((PASS + 1))
else
  echo "FAIL  image-shape (user=$USER_ID healthcheck=$CHECK)"
  FAIL=$((FAIL + 1))
fi

# The base runtime ships a shell and CLI tools; the Containerfile removes
# that post-exploitation set. Create (do not start) a container and inspect
# the exported root filesystem without executing anything in the image.
if cid=$(podman create "$IMAGE" 2>/dev/null); then
  listing=$(podman export "$cid" 2>/dev/null | tar -tv 2>/dev/null)
  podman rm -f "$cid" >/dev/null 2>&1 || true
  if printf '%s\n' "$listing" | awk '{print $NF}' | grep -Eq '^(usr/)?bin/(bash|sh|openssl)$'; then
    echo "FAIL  no-shell (a removed shell or openssl binary is present)"
    FAIL=$((FAIL + 1))
  elif printf '%s\n' "$listing" | awk '{print $NF}' | grep -Eq '^usr/local/bin/supervisor-probe$'; then
    echo "FAIL  no-shell (legacy supervisor-probe binary is present)"
    FAIL=$((FAIL + 1))
  elif printf '%s\n' "$listing" | awk '{print $NF}' | grep -Eq '^entrypoint$'; then
    echo "PASS  no-shell (no shell/openssl/probe; /entrypoint present)"
    PASS=$((PASS + 1))
  else
    echo "FAIL  no-shell (/entrypoint is missing from the runtime image)"
    FAIL=$((FAIL + 1))
  fi
  # Fixed layout: /state 0710, /state/control and /state/node 0700, /data 0770.
  state_mode=$(printf '%s\n' "$listing" |
    awk '{ p=$NF; sub("^\\./", "", p); if (p == "state/") { print $1; exit } }')
  control_mode=$(printf '%s\n' "$listing" |
    awk '{ p=$NF; sub("^\\./", "", p); if (p == "state/control/") { print $1; exit } }')
  node_mode=$(printf '%s\n' "$listing" |
    awk '{ p=$NF; sub("^\\./", "", p); if (p == "state/node/") { print $1; exit } }')
  data_mode=$(printf '%s\n' "$listing" |
    awk '{ p=$NF; sub("^\\./", "", p); if (p == "data/") { print $1; exit } }')
  if [ "$state_mode" = "drwx--x---" ] && [ "$control_mode" = "drwx------" ] \
    && [ "$node_mode" = "drwx------" ] && [ "$data_mode" = "drwxrwx---" ]; then
    echo "PASS  volume-modes (/state 0710, control/node 0700, /data 0770)"
    PASS=$((PASS + 1))
  else
    echo "FAIL  volume-modes (state='$state_mode' control='$control_mode' node='$node_mode' data='$data_mode')"
    FAIL=$((FAIL + 1))
  fi
else
  echo "FAIL  no-shell (podman create failed)"
  FAIL=$((FAIL + 1))
fi

# Fixtures: each file isolates one refusal path at the fixed env path
# /state/control/env.
printf 'SUPERVISOR_ENV_FILE=/state/.env\n' >"$WORK/legacy.env"
printf 'VH_GATE_PORT="8080"\n' >"$WORK/quoted.env"
printf 'VH_TAILSCALE_AUTHKEY=tskey-invalid-smoke\nVAULTWARDEN_DOMAIN=https://smoke.example\n' >"$WORK/fake-auth.env"

# 1. A one-shot healthcheck with no config fails at config resolution.
run healthcheck-no-config 1 "configuration could not be resolved" -- \
  --entrypoint /entrypoint "$IMAGE" --healthcheck

# 2. Legacy/probe arguments are not entrypoint modes.
run probe-not-in-entrypoint 2 "unknown argument" -- \
  "$IMAGE" --security-probe

# 3. Legacy VH keys are unknown and refuse boot by name.
run unknown-supervisor-key 1 "VH_SINGLE_UID: unknown supervisor key" -- \
  -e VH_SINGLE_UID=true -e VH_TAILSCALE_AUTHKEY=tskey-smoke "$IMAGE"

# 4. No identity source refuses boot naming the required key.
run no-identity-source 1 "VH_TAILSCALE_AUTHKEY" -- "$IMAGE"

# 5. Old namespaces in the env file refuse boot.
run legacy-env-namespace 1 "unknown key namespace" -- \
  -v "$WORK/legacy.env:/state/control/env:ro,z" "$IMAGE"

# 6. Strict env syntax rejects quoting/expansion forms.
run strict-env-syntax 1 "VH_GATE_PORT: expected a TCP port" -- \
  -v "$WORK/quoted.env:/state/control/env:ro,z" "$IMAGE"

# 7. A partial S3 configuration names the required key.
run s3-missing-endpoint 1 "VH_S3_ENDPOINT: required" -- \
  -e VH_S3_BUCKET=vaultwarden -e VH_TAILSCALE_AUTHKEY=tskey-smoke "$IMAGE"

# 8. Healthcheck with valid config but no gate exits 1 after the probe budget.
run healthcheck-no-gate 1 "gate did not answer healthy" -- \
  -e VH_TAILSCALE_AUTHKEY=tskey-smoke -e VH_GATE_PORT=18081 \
  --entrypoint /entrypoint "$IMAGE" --healthcheck

# 9. With a bogus auth key and no network, tailscaled and the CLI actually
#    run under Landlock and boot fails closed rather than keeping a vault
#    nobody can reach.
run tailscale-fails-closed 1 "tailscale up failed" -- \
  -v "$WORK/fake-auth.env:/state/control/env:ro,z" "$IMAGE"

echo
echo "== summary: $PASS passed, $FAIL failed =="
[ "$FAIL" = 0 ]
