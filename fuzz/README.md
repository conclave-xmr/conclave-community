# Offline format checks

This independent workspace uses stable Rust for deterministic checks. The frame
target accepts signed CBOR for synthetic vault [1; 32], either plain or with
the standard zstd magic. Its format-tests feature shares the bounded decoder
and signature checks with the production path. Encrypted envelopes and bucket
padding remain covered by the crypto crate tests. Invite round trips preserve
the input representation because the compact format omits the display name.
Bundle checks exercise both encodings. The JSON check sums in u128.

Tested with rustc 1.95.0, nightly 1.103.0 (1e69bab43) and cargo-fuzz 0.13.2.
From the repository root with those tools installed, cache dependencies once
with `cargo fetch --locked --manifest-path fuzz/Cargo.toml` and
`cargo fetch --locked`. Then run offline in a shell with a fresh corpus directory.

```sh
export CARGO_NET_OFFLINE=true CARGO_PROFILE_DEV_DEBUG=0
cargo test --locked --manifest-path fuzz/Cargo.toml
cargo test --locked -p conclave-crypto
cargo run --locked --manifest-path fuzz/Cargo.toml --example seeds
cargo +nightly fuzz build --dev -s none
host=$(rustc +nightly -vV | awk '/^host:/ {print $2}')
for target in frame invite cvmsg describe_transfer; do
    "fuzz/target/$host/debug/$target" -runs=1 fuzz/corpus/"$target"/*
done
```

The example generates valid, truncated and invalid inputs under fuzz/corpus.
Use only synthetic data. The smoke commands pass individual files for fixed
replay, without mutations. Deterministic tests also assert each acceptance
decision. No wallet, relay or Node installation is needed.
