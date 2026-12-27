FROM rust:1.95-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release -p coomi-relay

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 coomi
WORKDIR /app
COPY --from=builder /src/target/release/coomi-relay /usr/local/bin/coomi-relay
RUN mkdir -p /data && chown -R coomi:coomi /data /app
USER coomi
ENV PORT=3000 DATABASE_PATH=/data/coomi-relay.sqlite
EXPOSE 3000
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/coomi-relay"]

