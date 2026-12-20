FROM rust:1.85-bookworm@sha256:e51d0265072d2d9d5d320f6a44dde6b9ef13653b035098febd68cce8fa7c0bc4 AS base

FROM base AS monero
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
    mkdir /verified; echo "$version" > /verified/MONERO_VERSION; \
    tar -xjf "$file" -C /verified --strip-components=1 --wildcards '*/monerod' '*/monero-wallet-rpc' '*/monero-wallet-cli'; \
    cd /verified; sha256sum monerod monero-wallet-rpc monero-wallet-cli > SHA256SUMS

FROM base AS builder
WORKDIR /workspace
ENV CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY bins bins
COPY config config
# Reopening the offline vault for each CLI command uses the full Argon2id cost.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --config 'profile.dev.package.argon2.opt-level=2' --locked -p conclave -p conclave-relay && \
    cargo test --locked -p conclave --test airgap_qr --no-run && \
    cargo test --locked -p conclave-wallet --test setup --test spend --test offline --no-run
# Export only runnable fixtures, leaving Cargo's dependency graph in the build cache.
RUN mkdir -p /out/deps && cp target/debug/conclave target/debug/cv target/debug/conclave-relay /out/ && \
    find target/debug/deps -type f -executable \( -name 'setup-*' -o -name 'spend-*' -o -name 'offline-*' -o -name 'airgap_qr-*' \) -exec cp {} /out/deps/ \;

FROM base
RUN apt-get update && apt-get install -y --no-install-recommends strace && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
COPY --from=builder /out/ target/debug/
COPY --from=monero /verified/ /usr/local/bin/
COPY tests/regtest/fixture.py tests/regtest/run.sh tests/regtest/test_fixture.py \
     tests/regtest/wallet.py tests/regtest/two_spends.py tests/regtest/offline_probe.py \
     tests/regtest/test_isolated.py tests/regtest/hybrid.py tests/regtest/
ENV HOME=/run/conclave TMPDIR=/run/conclave PYTHONDONTWRITEBYTECODE=1
USER 1000:1000
ENTRYPOINT ["bash", "tests/regtest/run.sh", "--inside"]
