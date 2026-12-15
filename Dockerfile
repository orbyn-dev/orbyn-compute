# Multi-stage container build for Orbyn Compute Hub + Web Dashboard (`orbyn-compute hub serve`).

FROM node:22-alpine AS web-builder
WORKDIR /app
COPY desktop/package.json desktop/package-lock.json ./desktop/
RUN npm --prefix desktop ci
COPY crates/compute-contracts/bindings ./crates/compute-contracts/bindings
COPY desktop/index.html desktop/vite.config.ts desktop/tsconfig.json ./desktop/
COPY desktop/public ./desktop/public
COPY desktop/src ./desktop/src
RUN npm --prefix desktop run build:web

# The locked SQLx 0.9.1 packages require Rust 1.94 or later.
FROM rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55 AS rust-builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# The GitHub adapter embeds the reviewed workflow in the CLI binary.
COPY .github/workflows/compute.yml ./.github/workflows/compute.yml
COPY migrations ./migrations
RUN cargo build --release --locked --bin orbyn-compute

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 10001 --system orbyn \
    && useradd --uid 10001 --gid 10001 --system --home-dir /var/lib/orbyn-compute --shell /usr/sbin/nologin orbyn \
    && mkdir -p /var/lib/orbyn-compute/cas /srv/orbyn-compute/web \
    && chown -R orbyn:orbyn /var/lib/orbyn-compute /srv/orbyn-compute

COPY --from=rust-builder /app/target/release/orbyn-compute /usr/local/bin/orbyn-compute
COPY --from=web-builder --chown=orbyn:orbyn /app/desktop/dist /srv/orbyn-compute/web

USER 10001:10001
ENV COMPUTE_BIND=0.0.0.0:19090 \
    COMPUTE_CAS_DIR=/var/lib/orbyn-compute/cas \
    COMPUTE_WEB_DIST_DIR=/srv/orbyn-compute/web \
    RUST_LOG=info

EXPOSE 19090

HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=6 \
    CMD curl -fsS http://127.0.0.1:19090/health || exit 1

ENTRYPOINT ["/usr/local/bin/orbyn-compute"]
CMD ["hub", "serve"]
