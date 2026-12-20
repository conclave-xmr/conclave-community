# 00 — Conclave Overview, Threat Model & Invariants

- **Status:** Draft v0.1.0
- **Organization / Namespace:** `conclave-xmr`
- **License:** MIT OR Apache-2.0

---

## 1. Vision & Problem Statement

**Conclave** is an asynchronous, zero-knowledge, strictly non-custodial multisig coordinator for **Monero (XMR)** designed to make $M$-of-$N$ shared wallets as reliable and ergonomic as Safe on Ethereum or Nunchuk on Bitcoin—without introducing a trusted central coordinator.

### Why Monero Multisig Hurts Today
1. **Obsolete tooling:** Monero's original Multisig Messaging System (`MMS`) relies on PyBitmessage, which is unmaintained and practically unusable.
2. **Manual round-trip friction:** Setting up an $M$-of-$N$ Monero wallet requires multiple interactive cryptographic key-exchange rounds (`prepare_multisig` → `make_multisig` → $K$ rounds of `exchange_multisig_keys`), forcing users to copy-paste huge hex blobs over Signal/Matrix/email where a single ordering or paste mistake silently produces a broken wallet.
3. **Post-spend wallet lockups:** Unlike stateless UTXO multisig on Bitcoin, Monero's RingCT/CLSAG multisig requires co-signers to re-exchange partial key images (`export_multisig_info` / `import_multisig_info`) after **every** spend before remaining change outputs can be spent again.
4. **Sequential signing topology:** Current `monero-wallet-rpc` (`sign_multisig`) cannot merge parallel independent partial signatures—each signer must sequentially wrap the `multisig_txset` produced by the prior signer.

### How Conclave Solves It
Conclave combines two decoupled layers:
1. **Local Deterministic Coordinator (`conclave` / `cv`):** A lightweight local daemon, scriptable CLI, and loopback Web UI (`127.0.0.1`) that drives isolated `monero-wallet-rpc` processes, automates all DKG and post-spend key-image sync rounds, independently verifies every proposed transfer locally, and hides sequential `sign_multisig` mechanics behind an **Asynchronous Approval Intent + Automatic Signing Baton**.
2. **Zero-Knowledge Decentralized Transport:** End-to-end encrypted, metadata-shielded asynchronous mailboxes built on standard **Nostr relays** (NIP-59 Gift Wrap with size-bucketed padding and randomized timestamps) routed over **Tor SOCKS5** by default, plus optional self-hosted `.onion` relays (`conclave-relay`) and offline **`.cvmsg` / animated QR** air-gap transport.

---

## 2. Ecosystem Naming Conventions

| Element | Identifier | Role |
| --- | --- | --- |
| **GitHub Org & Container Namespace** | `conclave-xmr` | `github.com/conclave-xmr/conclave-community`, `ghcr.io/conclave-xmr/conclave`, `ghcr.io/conclave-xmr/conclave-relay` |
| **Primary Binary & Short CLI Alias** | `conclave` / `cv` | Local coordinator daemon, loopback Web UI server, and CLI (`cv init`, `cv join`, `cv propose`, `cv approve`, `cv sync`, `cv export`, `cv import`) |
| **Self-Hosted Optional Relay** | `conclave-relay` | Minimal ephemeral NIP-01/NIP-59 WebSocket mailbox designed for private `.onion` Tor Hidden Services |
| **Invite URI & String Prefix** | `conclave://join?...` / `cv1...` | Vault invitation link / QR payload carrying room bootstrap parameters |
| **Air-Gapped File Extension** | `.cvmsg` | Signed binary or ASCII-armored offline round/baton message (`CVMSG\x01`) |
| **User Configuration** | `~/.config/conclave/config.toml` | Relay list, Tor SOCKS5 policy, `monerod` / `monero-wallet-rpc` settings (`0600`) |
| **Encrypted Local State** | `~/.local/share/conclave/` | Encrypted `redb` vault state stores, audit logs, and isolated per-vault wallet files (`0700`) |

---

## 3. Target Use Cases

1. **High-Security Sovereign Savings (2-of-3):** Distribute keys across a primary workstation, a mobile/secondary laptop, and an air-gapped offline backup machine (`cv export` / `cv import` via `.cvmsg` or QR) to eliminate single-seed compromise or loss.
2. **Shared Treasuries & Collectives ($M$-of-$N$, e.g., 2-of-3, 3-of-5):** Run organizational treasuries with a clear "DocuSign-like" asynchronous approval workflow where co-signers inspect locally verified outputs and click **Approve** hours or days apart.
3. **Trustless P2P Escrow (2-of-3):** Spin up a disposable 2-of-3 vault among Buyer, Seller, and Mediator via a QR code or invite link in seconds.
4. **Inheritance & Continuity Planning:** Enable an executor or family member holding a backup key to recover or co-sign funds without granting unilateral spend capability beforehand.

---

## 4. Threat Model

### 4.1 Adversaries Considered
- **A1 — Untrusted / Colluding Relays:** Public Nostr relays may log, drop, delay, duplicate, replay, or reorder events and attempt social-graph/timing correlation across pubkeys.
- **A2 — Network / ISP Passive Observer:** Observes clearnet IP connections, DNS lookups, packet sizes, and connection timing unless masked by Tor and payload padding.
- **A3 — Compromised or Malicious Co-Signer (Byzantine Peer < $M$):** A participant inside the vault room attempts to:
  - Substitute a malicious recipient address, inflate fees, set a non-zero `unlock_time`, or hijack the `change_address` inside `multisig_txset` while advertising benign metadata in the proposal label;
  - Equivocate during DKG so different co-signers derive different vault addresses;
  - Trigger concurrent conflicting spend proposals or trick an honest signer into calling `sign_multisig` twice on the same inputs (nonce-reuse / key-extraction hazard);
  - Replay stale epoch messages.
- **A4 — Local Disk Snapshot / Stolen Unmounted Drive:** An attacker obtains a cold copy of `~/.local/share/conclave/`.
- **A5 — Malicious Browser Tab on User's Workstation:** Attempts CSRF, CORS abuse, or DNS rebinding against the loopback Web UI (`127.0.0.1`).

### 4.2 Out-of-Scope / Residual Risks
- **Collusion of $\ge M$ spend keys:** By definition of $M$-of-$N$ multisig, $M$ compromised spend keys can spend funds, and in Monero multisig **any $1$ participant** holds the shared private view key (learned during `prepare_multisig` / `make_multisig`) and can therefore observe incoming transfers to the vault.
- **Full live compromise of $M$ host OS kernels simultaneously:** An attacker with live root/ptrace access while wallets are unlocked on $M$ machines can extract secrets. Air-gapped `.cvmsg` / QR mode mitigates this by keeping cold co-signers physically offline.

---

## 5. Non-Negotiable System Invariants

Every crate, pull request, and test suite MUST uphold these invariants:

| ID | Invariant | Enforcement Mechanism |
| --- | --- | --- |
| **`INV-NON-CUSTODIAL`** | `conclave` never generates, parses, or holds raw Monero private spend keys in process memory. | All cryptographic Monero operations are delegated to an isolated per-vault `monero-wallet-rpc` process bound to `127.0.0.1` with `0600` ephemeral digest/login credentials. |
| **`INV-ZERO-TRUST-VERIFY`** | No `multisig_txset` is ever displayed as valid or passed to `sign_multisig` without independent local decoding. | Every node calls `describe_transfer` on its **own** `monero-wallet-rpc` and strictly matches recipients, amounts, fee, `change_address == vault_address`, and `unlock_time == 0` against the user-approved `CanonicalSpendIntent` hash. |
| **`INV-SIGN-ONCE`** | An honest node calls `transfer` (as proposer) or `sign_multisig` **at most once** per `(vault_id, epoch)`. | Durable ACID write-ahead guard (`sign_once_guard`) committed in `redb` *before* invoking `sign_multisig`, protecting Monero CLSAG multisig nonces against double-signing / key-extraction attacks. |
| **`INV-UNANIMOUS-ADDRESS`** | A vault never enters `Active` state until all $N$ members derive and attest to the exact same Monero primary address. | Mandatory `VaultReadyAttestation` phase after DKG completion; any mismatch transitions the vault permanently to `Faulted::AddressDivergence`. |
| **`INV-EPOCH-LOCK`** | At most one spend transaction can be finalized per `epoch: u64`. | Monotonic epoch counter; deterministic tie-breaking on concurrent proposals; post-spend epoch increment forces key-image resync before `epoch + 1` spends. |
| **`INV-IDEMPOTENT-FSM`** | Duplicate, delayed, or out-of-order network frames never corrupt state or emit duplicate wallet signatures. | Pure deterministic state machine keyed by `(vault_id, epoch, msg_id)` with Ed25519 sender authentication and bounded future-message buffering. |
| **`INV-METADATA-SHIELD`** | Relays learn neither vault membership graphs, message types, payload sizes, nor real send timestamps. | Per-vault unlinkable Nostr mailbox keys + NIP-59 Gift Wrap (`kind: 1059`) + ±48h randomized outer timestamps + power-of-two/bucketed payload padding + mandatory `socks5h://` Tor routing by default. |
| **`INV-FCMP-READY`** | Core state coordination does not hardcode legacy CryptoNote/CLSAG RPC wire structures. | All wallet calls cross the `WalletBackend` trait (`conclave-wallet`), abstracting KEX round termination and sequential-baton vs. parallel-aggregation signing topologies. |

---

## 6. Goals, Non-Goals & Anti-Goals

### Goals
- Zero-copy-paste $M$-of-$N$ vault creation ($1 \le M \le N \le 16$, optimized for $2 \le M \le N \le 7$) over Nostr+Tor or `.cvmsg`/QR air-gap.
- Single-click asynchronous spending approvals with automatic background baton handoff and automatic post-spend partial key-image resynchronization.
- 100% deterministic, reproducible simulation of multi-node faults before touching live network sockets.

### Non-Goals (v0.1 – v1.0)
- Replacing full-featured single-sig Monero desktop wallets (Feather, Cake, Monero GUI) for non-multisig daily spending.
- Implementing a custom C++/Rust Monero RingCT/CLSAG wallet engine from scratch (we orchestrate battle-tested `monero-wallet-rpc` first, keeping `WalletBackend` open for native Rust/FCMP++ backends later).
- Native iOS/Android UI apps in v0.1 (mobile air-gap or remote control is planned only after the core CLI/daemon/loopback UI stabilizes).

### Anti-Goals (Failure Modes Even If "Working")
- **Centralized coordination servers:** Conclave must never require an account, API key, or `conclave-xmr`-operated server to function.
- **Silent clearnet fallback:** When `network.tor.mode = "required"`, failing to reach Tor MUST halt network traffic rather than silently leaking the user's real IP to Nostr relays.
- **Blind signing:** Auto-signing a baton step without re-verifying `describe_transfer` against the exact pinned `verified_intent_hash` is strictly forbidden.
