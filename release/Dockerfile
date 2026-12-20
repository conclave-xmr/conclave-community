FROM node:22.16.0-bookworm-slim@sha256:048ed02c5fd52e86fda6fbd2f6a76cf0d4492fd6c6fee9e2c463ed5108da0e34 AS web
WORKDIR /src/web
ENV SOURCE_DATE_EPOCH=1704067200
COPY web/ .
RUN npm ci --no-audit --no-fund && npm run build

FROM rust:1.85-alpine3.21@sha256:4333721398de61f53ccbe53b0b855bcc4bb49e55828e8f652d7a8ac33dd0c118 AS builder
WORKDIR /src
ENV SOURCE_DATE_EPOCH=1704067200 CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/src=/conclave --remap-path-prefix=/usr/local/cargo=/cargo -C target-feature=+crt-static"
RUN apk add --no-cache musl-dev=1.2.5-r12
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY bins bins
COPY --from=web /src/web/dist web/dist
RUN set -eu; \
    find . -exec touch -d @1704067200 {} +; \
    cargo build --target x86_64-unknown-linux-musl --release --locked -p conclave -p conclave-relay --features conclave/web; \
    mkdir /out; \
    for bin in conclave cv conclave-relay; do \
        cp "target/x86_64-unknown-linux-musl/release/$bin" /out/; \
        readelf -ld "/out/$bin" >/tmp/elf; \
        if grep -E 'INTERP|NEEDED' /tmp/elf; then exit 1; fi; \
        "/out/$bin" --help >/dev/null; \
    done; \
    rm -rf target

FROM scratch AS artifacts
COPY --from=builder /out/ /
FROM rust:1.85-bookworm@sha256:e51d0265072d2d9d5d320f6a44dde6b9ef13653b035098febd68cce8fa7c0bc4 AS monero
WORKDIR /download
# monero.lock is the unmodified https://www.getmonero.org/downloads/hashes.txt
# signed by binaryFate. Import only the pinned primary key for verification.
COPY tests/regtest/monero.lock .
RUN set -eu; \
    version=v0.18.5.5; \
    key=81AC591FE9C4B65C5806AFC3F0AF4D462A0BDF92; \
    curl -fsSL --retry 4 --connect-timeout 12 "https://raw.githubusercontent.com/monero-project/monero/$version/utils/gpg_keys/binaryfate.asc" -o signer.asc; \
    gpg --batch --import signer.asc; \
    gpg --export "$key" > signer.gpg; \
    gpgv --keyring ./signer.gpg --output hashes monero.lock; \
    case "$(uname -m)" in aarch64) arch=armv8 ;; x86_64) arch=x64 ;; *) exit 1 ;; esac; \
    file="monero-linux-$arch-$version.tar.bz2"; \
    curl -fsSL --retry 4 --connect-timeout 12 --max-time 300 "https://downloads.getmonero.org/cli/$file" -o "$file"; \
    awk -v file="$file" '$2 == file' hashes | sha256sum --check --strict; \
    tar -xjf "$file" --strip-components=1 --wildcards '*/monero-wallet-rpc'

FROM alpine:3.22.1@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1 AS runtime
RUN adduser -D -H -u 10001 app && mkdir -m 700 /data && chown app:app /data
ENV HOME=/data TMPDIR=/data
USER 10001:10001
WORKDIR /data

FROM runtime AS tor
USER root
RUN apk add --no-cache tor=0.4.9.18-r0
COPY release/torrc /etc/tor/torrc
USER 10001:10001
ENTRYPOINT ["tor","-f","/etc/tor/torrc"]

FROM runtime AS relay
COPY --from=builder /out/conclave-relay /usr/local/bin/
ENTRYPOINT ["conclave-relay"]
CMD ["--data-dir","/data","--listen","127.0.0.1:7448"]

# Upstream wallet RPC needs the glibc loader.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS client
RUN useradd -u 10001 -U -d /data app && install -d -m 700 -o app -g app /data
ENV HOME=/data TMPDIR=/data
USER 10001:10001
WORKDIR /data
COPY --from=monero /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/conclave /out/cv /usr/local/bin/
COPY --from=monero /download/monero-wallet-rpc /usr/local/bin/
ENTRYPOINT ["conclave"]
CMD ["--help"]
