# Universal multi-stage Dockerfile for amnezia-rs (Linux Docker & MikroTik RouterOS).
#
# Usage:
#   docker build -t amnezia-rs:local .              # builds static binary from source
#   docker/build-image.sh                           # fast prebuilt musl -> RouterOS .tar
#
# Keeps CMD ["/entrypoint.sh"] (no ENTRYPOINT) for RouterOS container compatibility
# while placing the static binary on PATH at /usr/local/bin/amnezia-rs (plus /amnezia-rs
# symlink) so `docker run --rm <image> amnezia-rs --version` works directly.

ARG BASE_IMAGE=alpine:3.24@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b
ARG RUST_IMAGE=rust:1.100.1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915
ARG VERSION=0.1.2
ARG REVISION=unknown
ARG IMAGE_SOURCE=https://github.com/br0adcast/amnezia-rs

FROM ${BASE_IMAGE} AS runtime-base
# Base image is digest-pinned; apk packages are left unpinned within alpine:3.24
# so security rebuilds do not break builds, and exact installed package versions
# are recorded below in /usr/share/doc/amnezia-rs/THIRD-PARTY-NOTICES.
RUN apk add --no-cache iptables iptables-legacy
COPY --chmod=0755 docker/entrypoint.sh /entrypoint.sh
COPY --chmod=0644 docker/config-README.txt /config/README.txt
COPY --chmod=0644 LICENSE THIRD-PARTY-NOTICES /usr/share/doc/amnezia-rs/
RUN { echo; echo "Alpine packages in this image (package-version, architecture, origin, licence;"; \
      echo "sources: https://gitlab.alpinelinux.org/alpine/aports/-/tree/3.24-stable):"; \
      apk list --installed; } >> /usr/share/doc/amnezia-rs/THIRD-PARTY-NOTICES

FROM runtime-base AS prebuilt
ARG PREBUILT_BIN=amnezia-rs
ARG VERSION
ARG REVISION
ARG IMAGE_SOURCE
COPY --chmod=0755 ${PREBUILT_BIN} /usr/local/bin/amnezia-rs
RUN ln -s /usr/local/bin/amnezia-rs /amnezia-rs
LABEL org.opencontainers.image.title="amnezia-rs" \
      org.opencontainers.image.description="Userspace AmneziaWG client and server container (Linux Docker & MikroTik RouterOS)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="${IMAGE_SOURCE}"
CMD ["/entrypoint.sh"]

FROM ${RUST_IMAGE} AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY .cargo/config.toml .cargo/config.toml
COPY src ./src
COPY benches ./benches
RUN set -eu; \
    host_target="$(rustc -vV | sed -n 's/^host: //p')"; \
    cargo build --release --locked --target "$host_target" --bin amnezia-rs; \
    cp "target/$host_target/release/amnezia-rs" /amnezia-rs

FROM runtime-base AS release
ARG VERSION
ARG REVISION
ARG IMAGE_SOURCE
COPY --from=builder --chmod=0755 /amnezia-rs /usr/local/bin/amnezia-rs
RUN ln -s /usr/local/bin/amnezia-rs /amnezia-rs
LABEL org.opencontainers.image.title="amnezia-rs" \
      org.opencontainers.image.description="Userspace AmneziaWG client and server container (Linux Docker & MikroTik RouterOS)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="${IMAGE_SOURCE}"
CMD ["/entrypoint.sh"]
