FROM rust:1.96-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists \
    && mkdir -p /var/lib/kube-hec && chown 65532:65532 /var/lib/kube-hec
COPY --from=build /src/target/release/kube-hec /usr/local/bin/kube-hec
USER 65532:65532
EXPOSE 2020
ENTRYPOINT ["/usr/local/bin/kube-hec"]

