# ForgeSoT — multi-stage: Rust build -> slim runtime, non-root, /data volume.
# NOTE: not build-verified in the authoring environment (no Docker there);
# see README "Docker" section. Verify on a Docker host before production use.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY assets ./assets
RUN cargo build --release && strip target/release/forgesot

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /data --shell /usr/sbin/nologin forgesot \
    && mkdir -p /data && chown forgesot:forgesot /data
COPY --from=build /src/target/release/forgesot /usr/local/bin/forgesot
USER forgesot
VOLUME ["/data"]
EXPOSE 8080
# FORGESOT_GUI=1 -> GUI mode, else API-only. Admin bootstrap (first init only):
#   FORGESOT_ADMIN_USER / FORGESOT_ADMIN_PASSWORD (never a default password).
# Plain HTTP on 0.0.0.0 requires --insecure-http acknowledgement: terminate
# TLS in a reverse proxy in front for anything beyond a trusted LAN.
ENV FORGESOT_GUI=1
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD curl -fs http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/bin/sh", "-c", "\
  forgesot init --db /data/forgesot.db && \
  if [ \"$FORGESOT_GUI\" = \"1\" ]; then MODE=--with-gui; else MODE=--api-only; fi && \
  exec forgesot serve $MODE --bind 0.0.0.0:8080 --db /data/forgesot.db --insecure-http"]
