# Vaultwarden + Tailscale on Red Hat Hummingbird. Checksum-pinned official
# sources, Rust supervisor as PID 1. Build with --format docker (or
# BUILDAH_FORMAT=docker): podman's default OCI format drops HEALTHCHECK
# (verified on podman 5.8.4).

# UPSTREAM VERSIONS — Renovate-managed: its regexes match these exact ARG
# lines, never reformat them.

ARG VW_VERSION=1.37.5
ARG WEB_VAULT_VERSION=v2026.10.1
ARG TAILSCALE_VERSION=1.106.4

# UPSTREAM CHECKSUMS — sha256 digests of the release artifacts. No datasource
# tracks these ARGs; scripts/update-pins.sh owns them (Renovate runs it after
# each version bump, CI recomputes them), so never hand-edit a digest.

# vaultwarden source tarball; bump with VW_VERSION.
ARG VW_SHA256=6be37dcc95b91a058ecbe614f1a7acff68ca8d23dc2c016cec18517c7173e4cc
# web-vault tarball; bump with WEB_VAULT_VERSION.
ARG WEB_VAULT_SHA256=354de9056c871e48db84975985e7d57c111ac6537bd4e4720488019e8638060f
# per-arch tarballs; bump with TAILSCALE_VERSION.
ARG TAILSCALE_SHA256_AMD64=b2ed0c7b6109669d690ceef57e9112a0fc24f45c5cafacdc2ae999a91d1050f1
ARG TAILSCALE_SHA256_ARM64=60f9338104b1fef6cb1a9bfc2343ada46af245f31ec725851df267b8fa4d987d

# BASE IMAGES — digest-pinned: a rebuild uses the exact same base, and the
# floating tag's CVE patches arrive through Renovate's digest-update PRs
# (the Dockerfile manager tracks these tags). Never hand-edit a digest:
# Renovate owns them, like the artifact checksums above. The runtime uses
# the -openssl variant (ships libssl/libcrypto, so the runtime needs no
# hand-copied OpenSSL from the builder).

ARG BUILDER_IMAGE=registry.access.redhat.com/hi/rust:latest-builder@sha256:c08724a573663e86a016d0132abe8034e0eeac53fd0ce595f449f54017ca1646
ARG RUNTIME_IMAGE=registry.access.redhat.com/hi/core-runtime:latest-openssl@sha256:f8877806f731e63245f63f259259ff8e9743eaf784562651f83ae78103463e9f

# BUILD KNOB — the authoritative doc for the build arg; override with
# --build-arg (compose passes VAULTWARDEN_WEB_VAULT through from the env).
# Changing it requires a rebuild.
#   VAULTWARDEN_WEB_VAULT: web vault UI baked into the image; false = API-only.
# The database is SQLite (see below) — there is no DB backend knob.

ARG VAULTWARDEN_WEB_VAULT=true

# STAGE 1 — FETCH: download + verify the release tarballs against pinned
# sha256 digests (same-origin checksum files are NOT trusted; a compromised
# release origin can no longer swap artifact + checksum together).

FROM ${BUILDER_IMAGE} AS fetch
# hadolint DL4006: the RUN chains below use pipes; fail the chain when any
# side of a pipe fails.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# TARGETARCH is BuildKit-predefined; uname fallback for non-BuildKit builders
ARG TARGETARCH
ARG VW_VERSION
ARG VW_SHA256
ARG WEB_VAULT_VERSION
ARG WEB_VAULT_SHA256
ARG VAULTWARDEN_WEB_VAULT
ARG TAILSCALE_VERSION
ARG TAILSCALE_SHA256_AMD64
ARG TAILSCALE_SHA256_ARM64
# Build-stage tools only: base images above are digest-pinned, but these
# packages come from the image's live repositories and are not individually
# version-pinned (dnf verifies their signatures). Nothing installed in this
# stage reaches the runtime image.
# hadolint ignore=DL3041
RUN dnf -y install tar gzip && dnf clean all
WORKDIR /fetch
RUN mkdir -p /out /out/web-vault /data
RUN ARCH="${TARGETARCH:-$(uname -m)}" \
 && case "${ARCH}" in \
        amd64|x86_64) TAILSCALE_ARCH=amd64; TS_SHA="${TAILSCALE_SHA256_AMD64}" ;; \
        arm64|aarch64) TAILSCALE_ARCH=arm64; TS_SHA="${TAILSCALE_SHA256_ARM64}" ;; \
        *) echo "unsupported arch: ${ARCH}" && exit 1 ;; \
    esac \
 && curl -fsSL --max-time 300 --retry 3 --retry-delay 2 -o vw.tar.gz \
        "https://github.com/dani-garcia/vaultwarden/archive/refs/tags/${VW_VERSION}.tar.gz" \
 && echo "${VW_SHA256}  vw.tar.gz" | sha256sum -c - \
 && if [ "${VAULTWARDEN_WEB_VAULT}" = "true" ]; then \
        curl -fsSL --max-time 300 --retry 3 --retry-delay 2 -o "bw_web_${WEB_VAULT_VERSION}.tar.gz" \
            "https://github.com/dani-garcia/bw_web_builds/releases/download/${WEB_VAULT_VERSION}/bw_web_${WEB_VAULT_VERSION}.tar.gz" \
     && echo "${WEB_VAULT_SHA256}  bw_web_${WEB_VAULT_VERSION}.tar.gz" | sha256sum -c - \
     && tar -xzf "bw_web_${WEB_VAULT_VERSION}.tar.gz" -C /out/web-vault --strip-components=1 \
     && test -f /out/web-vault/index.html ; \
    fi \
 && curl -fsSL --max-time 300 --retry 3 --retry-delay 2 -o ts.tgz \
        "https://pkgs.tailscale.com/stable/tailscale_${TAILSCALE_VERSION}_${TAILSCALE_ARCH}.tgz" \
 && echo "${TS_SHA}  ts.tgz" | sha256sum -c - \
 && tar -xzf ts.tgz -C /out --strip-components=1 \
 && test -x /out/tailscale && test -x /out/tailscaled

# STAGE 2 — SUPERVISOR: Rust PID 1 (glibc lockstep with the runtime)

FROM ${BUILDER_IMAGE} AS supervisor
# TARGETARCH is BuildKit-predefined; uname fallback for non-BuildKit builders
ARG TARGETARCH
# ureq 3.6 defaults its rustls provider to aws-lc-rs, whose C sources build
# with CMake. The builder image ships gcc/make but not cmake; this stays in
# the build stage and never reaches the runtime image.
# hadolint ignore=DL3041
RUN dnf -y install cmake && dnf clean all
WORKDIR /src
COPY supervisor/Cargo.toml supervisor/Cargo.lock ./
COPY supervisor/src ./src
# x86-64-v2 = RHEL 9 baseline (same tuning as the vaultwarden stage).
# --locked: fail closed on lockfile drift
RUN case "${TARGETARCH:-$(uname -m)}" in \
        amd64|x86_64) export RUSTFLAGS="-Ctarget-cpu=x86-64-v2" ;; \
    esac \
 && cargo build --release --locked \
 && cp target/release/supervisor /out-supervisor \
 && cp target/release/supervisor-probe /out-supervisor-probe

# STAGE 3 — VAULTWARDEN: built from source, SQLite-only
# Maintenance note: keep comments outside RUN chains — a '#' after '\'
# truncates the chain.

FROM ${BUILDER_IMAGE} AS vw-build
# hadolint DL4006: pipeline failures must fail the build step.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG TARGETARCH
ARG VW_VERSION
# tar/gzip extract the release tarball; tzdata feeds the runtime zoneinfo
# copy; openssl-devel compiles vaultwarden. Build-stage only, as above.
# hadolint ignore=DL3041
RUN dnf -y install tar gzip tzdata openssl-devel && dnf clean all
WORKDIR /build
COPY --from=fetch /fetch/vw.tar.gz .
# x86-64-v2 = RHEL 9 baseline; mimalloc = hardened allocator. Only sqlite
# is compiled in: the DB lives on the data volume, and the supervisor's
# backup/restore speaks the file format natively.
RUN tar -xzf vw.tar.gz --strip-components=1 && rm vw.tar.gz \
 && case "${TARGETARCH:-$(uname -m)}" in \
        amd64|x86_64) export RUSTFLAGS="-Ctarget-cpu=x86-64-v2" ;; \
    esac \
 && VW_VERSION=${VW_VERSION} cargo build --locked \
        --features "sqlite,enable_mimalloc" --profile release \
 && cp target/release/vaultwarden /out-vaultwarden

# STAGE 4 — RUNTIME: minimal shell-less image (uid 65532)

FROM ${RUNTIME_IMAGE} AS runtime
ARG VW_VERSION
ARG TAILSCALE_VERSION
ARG VAULTWARDEN_WEB_VAULT

# IMAGE METADATA — override the base image's labels, which otherwise keep
# describing the Hummingbird base (its version, commit, and build date).
# CI passes the real values; local builds get the sentinels.
ARG GIT_SHA=unknown
ARG BUILD_DATE=1970-01-01T00:00:00Z
ARG IMAGE_VERSION=dev

LABEL org.opencontainers.image.title="vaultwarden-hummingbird" \
      org.opencontainers.image.description="Vaultwarden ${VW_VERSION} + Tailscale ${TAILSCALE_VERSION} on Hummingbird core-runtime" \
      org.opencontainers.image.source="https://github.com/edgarcnp/vaultwarden-hummingbird" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      vcs-ref="${GIT_SHA}" \
      version="${IMAGE_VERSION}"

# RUNTIME CONTENTS — the -openssl runtime image provides libssl/libcrypto;
# the sqlite-only vaultwarden build needs no other shared libs copied in.
# Zoneinfo keeps TZ useful.
COPY --from=vw-build /usr/share/zoneinfo /usr/share/zoneinfo

COPY --from=supervisor /out-supervisor /entrypoint
COPY --from=supervisor /out-supervisor-probe /usr/local/bin/supervisor-probe
COPY --from=fetch /out/tailscale /usr/local/bin/tailscale
COPY --from=fetch /out/tailscaled /usr/local/bin/tailscaled
COPY --from=vw-build /out-vaultwarden /vaultwarden
# web-vault dir always exists (may be empty) so COPY succeeds
COPY --from=fetch /out/web-vault /web-vault
COPY --from=fetch --chown=65532:65532 /data /data

# RUNTIME DEFAULTS — plain upstream names: the image-default layer, not
# user config (that flows via the dotenv file). The child environment is
# default-deny, so the supervisor re-applies these to vaultwarden at spawn
# (IMAGE_DEFAULTS in supervisor/src/runtime/services/vaultwarden.rs); keep
# the two lists in sync. ROCKET_ADDRESS is also hard-pinned to 127.0.0.1 by
# the supervisor at spawn (defense in depth: the image default must not
# reintroduce a 0.0.0.0 API listener if run without the supervisor).
# WEB_VAULT_ENABLED is likewise re-derived by the supervisor from the baked
# folder, so an API-only build stays API-only under the supervisor too.
# Volatile storage: pointing /data at tmpfs (or running without a volume)
# loses everything on exit. vaultwarden's upstream
# I_REALLY_WANT_VOLATILE_STORAGE gate only flags Docker/Podman's 64-character
# anonymous volume (verified against the 1.37.5 source: a manual tmpfs /data
# boots clean, no refusal, no warning) — the safety net here
# is the supervisor's state sync + DB backup, not the vault's own check.

ENV DATA_FOLDER=/data \
    ENABLE_DB_WAL=true \
    ORG_ATTACHMENT_LIMIT=0 \
    ORG_CREATION_USERS=all \
    ROCKET_ADDRESS=127.0.0.1 \
    SIGNUPS_ALLOWED=true \
    TZ=UTC \
    USER_ATTACHMENT_LIMIT=0 \
    WEB_VAULT_ENABLED=${VAULTWARDEN_WEB_VAULT} \
    WEB_VAULT_FOLDER=/web-vault

# HARDENING — the base runtime ships a shell, the openssl CLI, and a
# coreutils set, but the supervisor and both children only ever exec their
# own binaries. Remove the post-exploitation tools so the documented
# "no shell" posture is true; this is the last RUN (the next RUN would need
# the shell itself). The base image runs as 65532, so escalate only for
# this build step; USER 65532:65532 below restores the runtime identity.
#
# VOLUME LAYOUT — /data is the vault's writable volume (0770, group 65532):
# the vault runs as 65533:65532 and reaches it through the shared group.
# /state is supervisor-only (2710, owner 65532, group tailscale 65531):
# group traverse, no list, so the tailscaled uid can reach only its own
# subtree. /state/tailscale (2770) holds the identity, cert cache, and
# LocalAPI socket; /state/tailscale-state is a supervisor-created link used
# only for `tailscaled --state` so Tailscale does not chmod the real tree.
# The supervisor joins group 65531 for access. The vault is not in that
# group and cannot traverse /state.
USER 0
RUN mkdir -p /state/tailscale \
 && chown 65532:65532 /data \
 && chown 65532:65531 /state /state/tailscale \
 && chmod 0770 /data \
 && chmod 2710 /state \
 && chmod 2770 /state/tailscale \
 && rm -f \
        /usr/bin/bash /usr/bin/sh /usr/bin/openssl \
        /usr/bin/base64 /usr/bin/cat /usr/bin/chmod /usr/bin/chown \
        /usr/bin/cp /usr/bin/dd /usr/bin/ls /usr/bin/mkdir /usr/bin/mv \
        /usr/bin/rm

# CONTAINER SHAPE — two volumes (vault data + supervisor state), the gate
# port, non-root entrypoint (the supervisor).

VOLUME /data /state
EXPOSE 8080

USER 65532:65532
ENTRYPOINT ["/entrypoint"]

# HEALTHCHECK — the supervisor dials its own gate in one-shot mode
# (`/entrypoint --healthcheck`), which reports 200 only when vaultwarden's
# own /alive answers 2xx — the full chain, probed without a shell (exec
# form; the runtime image has no curl/wget).

HEALTHCHECK --interval=60s --timeout=10s --start-period=30s --retries=3 \
    CMD ["/entrypoint", "--healthcheck"]
