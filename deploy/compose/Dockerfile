# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Hardened image for Bearwarden's server component. Builds the pinned upstream
# Vaultwarden commit (server/upstream.lock) from source with SQLite support and
# runs it as a non-root user on a read-only root filesystem.
#
#   docker build -t bearwarden/server:0.1.0 deploy/compose
#   docker compose -f deploy/compose/docker-compose.yml up -d --build

# syntax=docker/dockerfile:1

FROM rust:1.100.0-slim-trixie AS build

ARG VAULTWARDEN_REPO=https://github.com/dani-garcia/vaultwarden.git
ARG VAULTWARDEN_COMMIT=37b3da1b2c76fc2ff3dbe6b56cc776b51e408f77

ENV DEBIAN_FRONTEND=noninteractive \
    CARGO_TERM_COLOR=always

# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        git \
        libssl-dev \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Fetch exactly the pinned commit into a fresh repository.
RUN git init -q \
    && git remote add origin "${VAULTWARDEN_REPO}" \
    && git fetch --depth 1 origin "${VAULTWARDEN_COMMIT}" \
    && git checkout -q FETCH_HEAD \
    && git submodule update --init --recursive

RUN cargo build --release --locked --features sqlite \
    && strip target/release/vaultwarden

FROM debian:trixie-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    ROCKET_PROFILE=release \
    ROCKET_ADDRESS=0.0.0.0 \
    ROCKET_PORT=8080 \
    DATA_FOLDER=/data \
    DATABASE_URL=/data/db.sqlite3 \
    WEB_VAULT_ENABLED=false \
    TMPDIR=/tmp

# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        sqlite3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 1000 --home-dir /data --shell /usr/sbin/nologin vaultwarden \
    && mkdir -p /data \
    && chown -R 1000:1000 /data \
    && chmod 700 /data

COPY --from=build /src/target/release/vaultwarden /usr/local/bin/vaultwarden

USER 1000:1000
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=5 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8080/alive"]

ENTRYPOINT ["/usr/local/bin/vaultwarden"]
