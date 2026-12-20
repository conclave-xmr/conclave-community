# 08 — Multi-Participant Chaos Simulation & TDD Milestone Roadmap

- **Status:** Draft v0.1.0
- **Crate:** `conclave-sim`
- **Depends on:** `00-overview.md` through `07-cli-web-and-airgap.md`

---

## 1. Deterministic Simulation Philosophy

Distributed cryptographic state machines fail in the cracks between network reorderings, partial crashes, clock skew, and Byzantine peers. Following TigerBeetle / FoundationDB simulation principles, **every protocol transition in Conclave is proven in `conclave-sim` with seeded deterministic chaos before wiring real network sockets or C++ RPC daemons.**

### 1.1 `conclave-sim` Components

1. **Seeded Virtual Universe (`SimRunner`):**
   - Driven by a single `u64` seed (`CONCLAVE_SIM_SEED=...`) feeding `ChaCha8Rng` and a monotonic virtual clock (`virtual_now_ms: u64`) with configurable per-node clock skew (`±8,000 ms` within the `10,000 ms` `clock_skew_guard_secs`).
   - Any failing property-test seed reproduces the exact multi-node interleaving in `< 50 ms`.

2. **Chaos Relay Bus (`ChaosNetwork` implementing `Transport`):**
   Configurable fault profile per test scenario:
   - `drop_rate: f64` (e.g., `0.25` — 25% of relay publishes/deliveries dropped, exercising outbox retry & catchup subscriptions);
   - `duplicate_rate: f64` (e.g., `0.30` — delivers identical NIP-59 Gift Wraps 2–4 times);
   - `latency_range_ms: Range<u64>` (e.g., `50..180_000` — scrambles delivery order across rounds and epochs);
   - `partition_schedule` (simulates a co-signer going offline for 36 simulated hours mid-baton lease, verifying lease expiration & slotted fallback handoff!).

3. **Stateful Mock Monero Wallet (`MockMoneroWallet` implementing `WalletBackend`):**
   Faithfully enforces real `monero-wallet-rpc` multisig constraints in pure Rust memory:
   - Requires exact $(N - M + 1)$ `exchange_multisig_keys` rounds for supported multisig wallets, including one when $M = N$ and rejects out-of-round or mismatched peer blobs;
   - Tracks simulated UTXOs and partial key-image sync sets—`sign_multisig_tx` **fails** if the signing node was not included in the proposer's imported `SyncInfo` (`eligible_signers`), catching sync-set bugs immediately!
   - Enforces strict sequential wrapping on `multisig_txset` (cannot merge branched parallel signatures) and panics the test immediately if any honest node ever violates **`INV-SIGN-ONCE`** by calling `sign_multisig_tx` twice in the same epoch!

4. **Byzantine Peer Fault Injectors (`conclave-sim::byzantine`):**
   - **`TrojanProposer`:** Broadcasts `ProposalCreated` claiming `1.0 XMR -> Alice`, while embedding a `multisig_txset` that actually sends `9.5 XMR -> Mallory` (or redirects `change_address` to Mallory, or sets `unlock_time = 500_000`). Asserts all honest nodes quarantine the proposal and never sign.
   - **`BatonSwapper`:** Honest `ProposalCreated` at `step = 1`, followed by a malicious intermediate signer at `step = 2` swapping `txset_hex` for a different transaction before handing the baton to `step = 3` (who already recorded `LocalApprovalIntent`!). Asserts `step = 3`'s automatic `describe_transfer` check catches the swap, aborts before `sign_multisig`, and preserves `INV-SIGN-ONCE`.
   - **`EquivocatingJoiner`:** Sends different `prepare_multisig` / `exchange_multisig_keys` strings to different peers so derived addresses diverge. Asserts `VaultReadyAttestation` halts all honest nodes in `Faulted::AddressDivergence`.
   - **`RacingProposers`:** Two honest nodes propose different spends simultaneously while partitioned; heals partition and asserts deterministic tie-breaking converges all $N$ nodes to the winning `proposal_id` and stashes the losing draft cleanly.

---

## 2. Staged Test-Driven Development (TDD) Roadmap

Each milestone has strict entry/exit gates: **tests are written first**, `cargo test --workspace` and `cargo clippy --workspace -- -D warnings` must pass with zero warnings before advancing.

---

### Milestone 0 — Pure Core, Crypto Envelopes, Store & Chaos Simulator (Zero External Daemons)
**Scope:** `conclave-core`, `conclave-crypto`, `conclave-store`, `conclave-sim` (with `MockMoneroWallet` & `ChaosNetwork`).

- **Deliverables:**
  1. `ConclaveFrame` canonical CBOR serialization, `Ed25519` signing, size-bucketed `XChaCha20-Poly1305` sealing, `conclave://join` URI + `cv1...` Bech32m invite codec, and 6-word SAS generator.
  2. Complete `conclave-core` deterministic FSM: Roster lock, dynamic $M$-of-$N$ DKG (`2-of-2`, `2-of-3`, `3-of-5`), unanimous address attestation, proactive `SyncInfo`, concurrent proposal tie-breaker, `LocalApprovalIntent`, sequential signing baton (lease + slotted fallback), and post-spend epoch advancement.
  3. `conclave-store` encrypted `redb` persistence, `0700`/`0600` permission checks, and two-phase `sign_once_guard` WAL.
  4. `conclave-sim` multi-node harness running 3-node (`2-of-3`) and 5-node (`3-of-5`) lifecycles under 25% packet loss, 30% duplication, out-of-order delays, mid-baton node dropouts, and all four Byzantine injectors (`TrojanProposer`, `BatonSwapper`, `EquivocatingJoiner`, `RacingProposers`).
- **Exit Gate:** 1,000 seeded `proptest` simulation runs complete with zero invariant violations (`INV-SIGN-ONCE`, `INV-ZERO-TRUST-VERIFY`, `INV-UNANIMOUS-ADDRESS`, `INV-EPOCH-LOCK`, `INV-IDEMPOTENT-FSM`).

---

### Milestone 1 — Live Monero RPC, Nostr/Tor Transport, Core `cv` CLI & `conclave-relay`
**Scope:** `conclave-wallet`, `conclave-transport`, `bins/conclave` (CLI + daemon), `bins/conclave-relay`.

- **Deliverables:**
  1. `conclave-wallet` process supervisor spawning isolated `monero-wallet-rpc` instances on `127.0.0.1` with ephemeral digest auth (`0600`) and full `TransferVerifier` over `describe_transfer`.
  2. `conclave-transport` NIP-59 Gift Wrap multi-relay client (±48h randomized timestamps, 50h lookback catchup, chunked large-frame reassembly) routed over `socks5h://` Tor with per-vault SOCKS5 stream isolation and fail-closed enforcement.
  3. `conclave-relay` standalone NIP-01/NIP-59/NIP-40 WebSocket mailbox binary (`allowed_kinds = [1059]`, 8 MiB max frame).
  4. `conclave` / `cv` CLI & daemon over local Unix socket (`init`, `join`, `list`, `status`, `sync`, `propose`, `inspect`, `approve`, `reject`, `cancel`, `daemon`, `audit`).
- **Exit Gate:** End-to-end integration suite against local `monerod --regtest` + 3 real `monero-wallet-rpc` processes + local `conclave-relay`: creates a real `2-of-3` XMR multisig vault, mines regtest XMR to the shared address, executes **two consecutive asynchronous spends** back-to-back (proving automatic post-spend partial key-image resynchronization unlocks change outputs without manual intervention!).

---

### Milestone 2 — Air-Gapped `.cvmsg` / Animated QR & Embedded Loopback Web UI
**Scope:** `conclave-airgap`, `bins/conclave::web`.

- **Deliverables:**
  1. `conclave-airgap` binary + ASCII-armored `.cvmsg` (`CVMSG\x01`) codec and rateless fountain-coded animated QR encoder/decoder (`cv export` / `cv import`).
  2. Hybrid vault test: 2 online nodes over `conclave-relay` + 1 strictly offline air-gapped node exchanging `.cvmsg` bundles to initialize a `2-of-3` vault and co-sign a spend.
  3. Single-binary loopback Web UI (`127.0.0.1:7447`) with strict `Host`/CSRF/bearer-token protection, guided DKG wizard, DocuSign-style locally verified approval cards, visual baton tracker, browser QR air-gap scanner, and audit log viewer.
- **Exit Gate:** Full Playwright/HTTP integration + CSRF/DNS-rebinding rejection tests + air-gapped round-trip property tests.

---

### Milestone 3 — Security Hardening, Fuzzing, Packaging & FCMP++ Stub
**Scope:** Workspace-wide hardening & release engineering (`conclave-xmr`).

- **Deliverables:**
  1. `cargo-fuzz` targets exercising `ConclaveFrame` CBOR/zstd parser, `conclave://` / `cv1...` invite parser, `.cvmsg` parser, and `describe_transfer` JSON deserializer.
  2. Reproducible static release binaries (`conclave`, `cv`, `conclave-relay`) + hardened rootless Docker images (`ghcr.io/conclave-xmr/conclave` and `ghcr.io/conclave-xmr/conclave-relay` with bundled Tor HiddenService compose example).
  3. Experimental `ParallelAggregation` mock adapter inside `conclave-wallet` validating the FCMP++ threshold signing path in `conclave-sim`.
