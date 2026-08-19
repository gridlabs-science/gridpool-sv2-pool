###
# ---- Builder Stage ----
###
FROM rust:1.88-slim-bookworm@sha256:38bc5a86d998772d4aec2348656ed21438d20fcdce2795b56ca434cf21430d89 AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    capnproto libcapnp-dev curl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# to define what app will be built
ARG APP
ARG TARGETARCH

### caching dependencies

COPY bitcoin-core-sv2/Cargo.toml bitcoin-core-sv2/Cargo.toml
COPY bitcoin-core-sv2/src/lib.rs bitcoin-core-sv2/src/lib.rs

COPY stratum-apps/Cargo.toml stratum-apps/Cargo.toml
COPY stratum-apps/src/lib.rs stratum-apps/src/lib.rs

COPY pool-apps/pool/Cargo.toml pool-apps/pool/Cargo.toml

COPY pool-apps/jd-server/Cargo.toml pool-apps/jd-server/Cargo.toml

COPY miner-apps/jd-client/Cargo.toml miner-apps/jd-client/Cargo.toml
COPY miner-apps/translator/Cargo.toml miner-apps/translator/Cargo.toml

RUN --mount=type=cache,id=gridpool-sv2-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=gridpool-sv2-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    echo "Fetching deps for ${APP}" && \
    case "$APP" in \
        pool_sv2) cargo fetch --manifest-path=pool-apps/pool/Cargo.toml ;; \
        jd_client_sv2) cargo fetch --manifest-path=miner-apps/jd-client/Cargo.toml ;; \
        translator_sv2) cargo fetch --manifest-path=miner-apps/translator/Cargo.toml ;; \
        *) echo "Unknown APP: $APP" && exit 1 ;; \
    esac


### copying source code

COPY pool-apps/ pool-apps/
COPY miner-apps/ miner-apps/
COPY bitcoin-core-sv2/ bitcoin-core-sv2/
COPY stratum-apps/ stratum-apps/

# build target app
RUN --mount=type=cache,id=gridpool-sv2-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=gridpool-sv2-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=gridpool-sv2-target-${TARGETARCH},target=/app/target,sharing=locked \
    echo "Building ${APP}" && \
    case "$APP" in \
        pool_sv2) cargo build --release --locked --manifest-path pool-apps/pool/Cargo.toml --target-dir /app/target ;; \
        jd_client_sv2) cargo build --release --manifest-path miner-apps/jd-client/Cargo.toml --target-dir /app/target ;; \
        translator_sv2) cargo build --release --manifest-path miner-apps/translator/Cargo.toml --target-dir /app/target ;; \
        *) echo "Unknown APP: $APP" && exit 1 ;; \
    esac && \
    install -D "/app/target/release/${APP}" "/out/${APP}"

###
# ---- Runtime Stage ----
###
FROM debian:bookworm-slim@sha256:abd67ffcfa541b485a3dff59865ab629aa048a6c613e639d36e7456b0b229241 AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates gettext-base && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
ARG APP
ENV APP=${APP}

COPY --from=builder /out/${APP} /app/${APP}

ENTRYPOINT ["/bin/sh", "-c", "/app/${APP}"]
