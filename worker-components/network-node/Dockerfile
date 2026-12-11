# Copyright (c) Aptos Labs
# SPDX-License-Identifier: Apache-2.0

# Build context must be the repo root (Cargo workspace spans all members).
# docker build -f worker-components/network-node/Dockerfile -t network-node .

FROM rust:1.100-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . .
# Optional cargo features, e.g. --build-arg NETWORK_NODE_FEATURES=state-store-all
# to compile in every `--state-store` backend (file:// is always available).
ARG NETWORK_NODE_FEATURES=""
RUN cargo build --release -p network-node ${NETWORK_NODE_FEATURES:+--features "$NETWORK_NODE_FEATURES"}

FROM debian:bookworm-slim
ARG ACE_VERSION=unknown
ARG ACE_IMAGE_TAG=unknown
ARG ACE_GIT_SHA=unknown
ENV ACE_VERSION=$ACE_VERSION
ENV ACE_IMAGE_TAG=$ACE_IMAGE_TAG
ENV ACE_GIT_SHA=$ACE_GIT_SHA
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/network-node /usr/local/bin/network-node
ENTRYPOINT ["network-node"]
