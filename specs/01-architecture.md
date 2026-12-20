# 01 — System Architecture, Workspace DAG & Filesystem Layout

- **Status:** Draft v0.1.0
- **Depends on:** `00-overview.md`

---

## 1. High-Level System Topology

Each co-signer runs an independent local `conclave` (`cv`) instance. There is no central server; co-signers communicate strictly via end-to-end encrypted envelopes over Nostr relays (via Tor SOCKS5h), a private `.onion` `conclave-relay`, or offline `.cvmsg` / animated QR transfers.

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ Co-Signer Local Machine (Trust Boundary)                                     │
│                                                                              │
│  ┌─────────────┐    ┌───────────────────────────────────┐                    │
│  │  CLI (`cv`) │───▶│         `conclave` Daemon         │◀── Loopback HTTP   │
│  └─────────────┘    │                                   │    127.0.0.1:7447  │
│                     │  ┌─────────────────────────────┐  │   (Web UI + CSRF)  │
│  ┌─────────────┐    │  │      `conclave-core`        │  │                    │
│  │ `.cvmsg`/QR │◀──▶│  │ Deterministic Vault & Baton │  │                    │
│  │  Air-Gap    │    │  │       State Machine         │  │                    │
│  └─────────────┘    │  └──────┬──────────────┬───────┘  │                    │
│                     │         │              │          │                    │
│                     │         ▼              ▼          │                    │
│                     │  ┌─────────────┐ ┌─────────────┐  │                    │
│                     │  │conclave-store│ │conclave-    │  │                    │
│                     │  │ (redb+AEAD) │ │wallet       │  │                    │
│                     │  └──────┬──────┘ └──────┬──────┘  │                    │
│                     └─────────┼───────────────┼─────────┘                    │
│                               │               │ Loopback JSON-RPC            │
│                               ▼               ▼ 127.0.0.1:<ephemeral>        │
│                     ┌─────────────────┐ ┌──────────────────────────┐         │
│                     │ ~/.local/share/ │ │   `monero-wallet-rpc`    │         │
│                     │ conclave/ (0700)│ │ (Isolated per Vault,0600)│         │
│                     └─────────────────┘ └────────────┬─────────────┘         │
│                                                      │                       │
│  ┌───────────────────────────────────────────────────┼────────────────────┐  │
│  │ Local Tor Client (`socks5h://127.0.0.1:9050`)     │                    │  │
│  └─────────────────────────▲─────────────────────────▼────────────────────┘  │
└────────────────────────────┼─────────────────────────┼───────────────────────┘
                             │ WSS / WS (.onion)       │ Monero Daemon RPC
                             │ NIP-59 Gift Wraps       ▼
              ┌──────────────┴──────────────┐   ┌──────────────┐
              │ Public Nostr Relays +       │   │  `monerod`   │
              │ Optional `conclave-relay`   │   │ (Local/Onion)│
              └─────────────────────────────┘   └──────────────┘
```

---

## 2. Technology Stack & Key Libraries

Conclave is written in **100% safe Rust** (`edition = "2024"`, `rust-version = "1.85"`, `unsafe_code = "forbid"` at workspace root).

| Layer | Planned Crates | Rationale |
| --- | --- | --- |
| **Async Runtime** | `tokio` | De-facto standard for process supervision, timers, WebSockets, and local HTTP |
| **Serialization** | `serde`, `ciborium` (CBOR), `toml`, `serde_json` | Deterministic canonical CBOR for signed wire frames; TOML for config; JSON for RPC/UI |
| **Cryptography** | `ed25519-dalek`, `blake3`, `chacha20poly1305` (`XChaCha20Poly1305`), `argon2`, `rand`, `zeroize`, `bech32` | Audited pure-Rust primitives with automatic secret memory scrubbing |
| **Nostr & Gift Wrap** | `nostr`, `nostr-sdk` (features: `nip44`, `nip59`) | Native NIP-44 v2 versioned encryption, NIP-59 Gift Wrap, and `.onion` / SOCKS5 proxy support |
| **Tor Connectivity** | `tokio-socks` / `reqwest` (`socks` feature), optional `arti-client` | Enforces `socks5h://` remote DNS resolution over Tor |
| **Local Storage** | `redb`, `fd-lock` | Pure-Rust ACID copy-on-write B-tree store (zero C FFI, crash-safe MVCC transactions) |
| **Wallet RPC** | `reqwest` (Digest Auth / custom challenge), `monero-address` | Drives `monero-wallet-rpc` over `127.0.0.1` and validates XMR address checksums/networks |
| **CLI & TUI/QR** | `clap` (derive), `qrcode`, `rqrr` | Ergonomic scriptable `cv` CLI and terminal/image QR generation & decoding |
| **Loopback Web UI** | `axum`, `tower-http`, `askama` (or static embedded assets via `rust-embed`) | Zero-NodeJS-runtime single-binary local Web UI bound strictly to `127.0.0.1` |
| **Testing & Fuzzing** | `proptest`, `insta`, `cargo-fuzz` | Deterministic state-machine property testing and parser fuzzing |

---

## 3. Cargo Workspace Layout & Crate Dependency DAG

```text
conclave/
├── Cargo.toml                  # Workspace root & strict lint policy
├── config/config.example.toml  # Annotated reference configuration
├── specs/                      # Modular engineering specifications (00–08)
├── crates/
│   ├── conclave-core/          # Layer 0: Pure FSM, types, baton rules (NO I/O)
│   ├── conclave-crypto/        # Layer 1: Keys, invites, SAS, signed ConclaveFrame
│   ├── conclave-store/         # Layer 2: Encrypted redb persistence & sign-once WAL
│   ├── conclave-wallet/        # Layer 2: WalletBackend trait, RPC supervisor, verifier
│   ├── conclave-transport/     # Layer 2: Transport trait, Nostr NIP-59 + Tor SOCKS5h
│   ├── conclave-airgap/        # Layer 2: .cvmsg file codec & animated QR frames
│   └── conclave-sim/           # Layer 3: Multi-node chaos & Byzantine simulator
└── bins/
    ├── conclave/               # Layer 4: Daemon, loopback Web UI, `conclave` + `cv` bins
    └── conclave-relay/         # Standalone: Minimal Tor/WS NIP-59 mailbox relay
```

### Strict Acyclic Dependency Rules
1. **`conclave-core` depends on ZERO workspace crates and ZERO I/O crates.** It accepts plain Rust structs/enums and emits declarative `Effect` values.
2. **`conclave-crypto`** depends only on `conclave-core`.
3. **`conclave-store`, `conclave-wallet`, `conclave-transport`, and `conclave-airgap`** never depend on one another; they depend only on `conclave-core` (and `conclave-crypto` where envelope verification is needed).
4. **`conclave-sim`** wires `conclave-core`, `conclave-crypto`, `conclave-store`, `conclave-wallet` (mock implementation), and `conclave-transport` (in-memory chaos bus) together for Milestone 0/1 verification.
5. **`bins/conclave`** is the thin imperative shell (Functional Core, Imperative Shell) that executes `Effect`s emitted by `conclave-core` against real `conclave-store`, `conclave-wallet`, `conclave-transport`, and `conclave-airgap`.
6. **`bins/conclave-relay`** shares zero vault state dependencies; it is a standalone, minimal Nostr NIP-01/NIP-59 relay binary.

---

## 4. Local Filesystem Hierarchy & Permissions

Conclave follows the XDG Base Directory Specification on Linux/BSD and falls back to `~/.config/conclave` and `~/.local/share/conclave` consistently across Unix platforms (configurable via `--config` and `--data-dir` or `CONCLAVE_CONFIG` / `CONCLAVE_DATA_DIR`).

```text
~/.config/conclave/                     # Mode 0700
└── config.toml                         # Mode 0600 — User preferences, relays, Tor & monerod settings

~/.local/share/conclave/                # Mode 0700 (verified at startup; refuses to boot if group/world-readable)
├── daemon.lock                         # Mode 0600 — Advisory flock preventing duplicate daemons
├── daemon.sock                         # Mode 0600 — Local Unix domain socket for `cv` CLI <-> daemon IPC
├── ui_session.token                    # Mode 0600 — Ephemeral bearer token for loopback Web UI
├── master.salt                         # Mode 0600 — Argon2id salt & key-check tag for at-rest AEAD key
└── vaults/                             # Mode 0700
    └── <vault_id_hex>/                 # Mode 0700 — Strict per-vault isolation
        ├── vault.lock                  # Mode 0600 — Per-vault exclusive advisory lock
        ├── state.redb                  # Mode 0600 — ACID database (AEAD-encrypted records, outbox, audit log)
        └── wallet/                     # Mode 0700 — Managed exclusively by isolated `monero-wallet-rpc`
            ├── vault_wallet            # Mode 0600 — Monero wallet cache encrypted with per-vault random key
            ├── vault_wallet.keys       # Mode 0600 — Monero spend/view keys (never read directly by conclave!)
            └── rpc.login               # Mode 0600 — Ephemeral per-run RPC credentials deleted on shutdown
```

### Permission Enforcement at Startup
On Unix (`cfg(unix)`), `conclave-store` inspects `std::os::unix::fs::PermissionsExt::mode()` on `~/.local/share/conclave` before opening any database:
- If `(mode & 0o077) != 0`, `conclave` refuses to start with a clear actionable error (`chmod 700 ~/.local/share/conclave`), unless explicitly overridden in ephemeral test harnesses.
- All newly created directories use `DirBuilderExt::mode(0o700)` and files use `OpenOptionsExt::mode(0o600)`.

---

## 5. Configuration Precedence

Settings resolve in the following strict order (highest priority first):
1. Explicit CLI flags (`--tor-proxy`, `--data-dir`, `--network`, `--relay`)
2. Environment variables (`CONCLAVE_CONFIG`, `CONCLAVE_DATA_DIR`, `CONCLAVE_TOR_PROXY`, `CONCLAVE_LOG`)
3. Configuration file (`~/.config/conclave/config.toml`)
4. Safe compiled defaults (`network = "mainnet"`, `tor.mode = "required"`, `tor.socks5_proxy = "socks5h://127.0.0.1:9050"`, `ui.listen_addr = "127.0.0.1:7447"`).
