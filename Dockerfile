# syntax=docker/dockerfile:1
# fips-signer: a FIPS-only NIP-46 signer with a web GUI.
#   docker build -t fips-signer .
# Runs as a normal user with no extra capabilities: the FIPS node is
# userspace (no TUN, no NET_ADMIN).

FROM rust:1.94.1-bookworm AS build
# The fips crate on glibc Linux links nftables (through bindgen: libclang)
# and BlueZ over D-Bus, as in Nostr Vault's linux/mesh image. Neither is
# used at run time here: there is no TUN and no Bluetooth.
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang libclang-dev libnftnl-dev libmnl-dev libdbus-1-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src src
COPY web web
ARG TARGETPLATFORM
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/src/target,id=fips-signer-target-${TARGETPLATFORM} \
    cargo build --release --locked --bin fips-signer \
 && cp target/release/fips-signer /fips-signer

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libnftnl11 libmnl0 libdbus-1-3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10046 --home-dir /data --shell /usr/sbin/nologin signer \
 && mkdir -p /data && chown signer:signer /data && chmod 700 /data
COPY --from=build /fips-signer /usr/local/bin/fips-signer
USER signer
ENV SIGNER_DATA=/data \
    SIGNER_GUI=0.0.0.0:8046 \
    SIGNER_UDP_PORT=4846 \
    RUST_LOG=info,nostr_relay_pool=warn
VOLUME /data
# 8046/tcp: the GUI (publish on 127.0.0.1 only). 4846/udp: the FIPS node.
EXPOSE 8046/tcp 4846/udp
ENTRYPOINT ["/usr/local/bin/fips-signer"]
