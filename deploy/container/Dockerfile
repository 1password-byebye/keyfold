# Multi-stage zero-unsafe Rust build for Keyfold Syncd (Protocol v0 + DSM Console)
FROM rust:1.88-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY server/syncd ./server/syncd
WORKDIR /src/server/syncd
# Shown in the console. Without it the crate version is used.
ARG KEYFOLD_VERSION=
RUN if [ -n "${KEYFOLD_VERSION}" ]; then export KEYFOLD_SPK_VERSION="${KEYFOLD_VERSION}"; fi; \
    cargo build --release --locked

FROM alpine:3.21
RUN apk add --no-cache su-exec tini \
    && addgroup -S keyfold && adduser -S -G keyfold keyfold \
    && mkdir -p /data && chown keyfold:keyfold /data && chmod 700 /data
COPY --from=builder /src/server/syncd/target/release/keyfold-syncd /usr/local/bin/keyfold-syncd
COPY deploy/container/entrypoint.sh /usr/local/bin/keyfold-entrypoint
COPY deploy/container/notify.sh /usr/local/bin/keyfold-notify
# The entrypoint starts as root only to fix folder owners, then runs the service as `keyfold`.
VOLUME ["/data"]
ENV KEYFOLD_BIND=0.0.0.0:8443
ENV KEYFOLD_ADMIN_BIND=0.0.0.0:18443
ENV KEYFOLD_DATA_DIR=/data
# Changes made in the console. They take precedence over the environment.
ENV KEYFOLD_SETTINGS_FILE=/data/settings.env
EXPOSE 8443 18443
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/keyfold-syncd", "--healthcheck"]
ENTRYPOINT ["/usr/local/bin/keyfold-entrypoint"]
