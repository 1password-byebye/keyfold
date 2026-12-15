# Multi-stage zero-unsafe Rust build for Keyfold Syncd (Protocol v0 + DSM Console)
FROM rust:1.88-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY server/syncd ./server/syncd
WORKDIR /src/server/syncd
RUN cargo build --release --locked || cargo build --release

FROM alpine:3.21
RUN addgroup -S keyfold && adduser -S -G keyfold keyfold \
    && mkdir -p /data && chown keyfold:keyfold /data && chmod 700 /data
COPY --from=builder /src/server/syncd/target/release/keyfold-syncd /usr/local/bin/keyfold-syncd
USER keyfold
VOLUME ["/data"]
ENV KEYFOLD_BIND=0.0.0.0:8443
ENV KEYFOLD_ADMIN_BIND=0.0.0.0:18443
ENV KEYFOLD_DATA_DIR=/data
EXPOSE 8443 18443
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/keyfold-syncd", "--healthcheck"]
ENTRYPOINT ["/usr/local/bin/keyfold-syncd"]
