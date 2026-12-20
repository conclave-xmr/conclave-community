# 04 — Non-Custodial Wallet Backend, Verification & FCMP++ Readiness

- **Status:** Draft v0.1.0
- **Crate:** `conclave-wallet`
- **Depends on:** `00-overview.md`, `01-architecture.md`, `02-state-machine.md`

---

## 1. Strict Non-Custodial Isolation (`INV-NON-CUSTODIAL`)

`conclave` never links Monero spend-key cryptography into its own memory space and never reads `.keys` files directly. Instead, `conclave-wallet` supervises dedicated loopback `monero-wallet-rpc` child processes:

1. **Per-Vault Wallet Directory:** `~/.local/share/conclave/vaults/<vault_id>/wallet/` (`0700`).
2. **Loopback-Only Binding:** Spawned with `--rpc-bind-ip 127.0.0.1 --rpc-bind-port <ephemeral_port> --disable-rpc-ban`.
3. **Authenticated Loopback RPC (`0600`):** Before spawning, `conclave` generates a 32-byte random username/password pair (`conclave:<64_hex_secret>`), passes `--rpc-login` (via restricted environment/fd or `0600` ephemeral config file), and authenticates every HTTP JSON-RPC call using HTTP Digest Authentication.
4. **Encrypted Wallet Files:** The Monero wallet file (`vault_wallet` + `vault_wallet.keys`) is encrypted by `monero-wallet-rpc` using a 32-byte random per-vault `wallet_password` stored encrypted inside `conclave-store` (`XChaCha20-Poly1305` under the user's Argon2id master key).
5. **Multisig opt-in.** Pass `enable_multisig_experimental: true` in the JSON parameters of `prepare_multisig` for a fresh wallet. Monero v0.18.5.5 exposes this through the [RPC request](https://github.com/monero-project/monero/blob/v0.18.5.5/src/wallet/wallet_rpc_server_commands_defs.h#L2382-L2392).

---

## 2. The `WalletBackend` Trait (`INV-FCMP-READY`)

To decouple `conclave-core` from legacy CryptoNote/CLSAG RPC idiosyncrasies and prepare cleanly for **FCMP++ (Full-Chain Membership Proofs)** and **Seraphis/Jamtis** multisig upgrades, all wallet operations go through `WalletBackend`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningTopology {
    /// Current Monero CLSAG multisig: each signer wraps the prior signer's txset sequentially,
    /// and only co-signers whose sync info was imported (`eligible_signers`) may sign.
    SequentialBaton,
    /// Future FCMP++ / MuSig2-style multisig: co-signers can produce partial signatures/shares
    /// concurrently and aggregate them in any order.
    ParallelAggregation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigStatus {
    pub is_multisig: bool,
    pub kex_is_done: bool,
    pub ready: bool,
    pub threshold: u16,
    pub total: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KexStepOutput {
    pub address: Option<String>,
    /// Non-empty when another round of peer key exchange is required.
    pub next_multisig_info: Option<String>,
    pub status: MultisigStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTransferSummary {
    pub recipients: Vec<(String, u64)>, // (Monero base58 address, atomic piconero)
    pub change_address: String,
    pub change_amount: u64,
    pub fee: u64,
    pub unlock_time: u64,
    pub dummy_outputs: u32,
    pub payment_id: String,
}

pub trait WalletBackend: Send + Sync {
    fn signing_topology(&self) -> SigningTopology;

    // --- Lifecycle & Status ---
    async fn create_or_open_vault_wallet(&self, vault_id: &[u8; 32]) -> Result<(), WalletError>;
    async fn multisig_status(&self) -> Result<MultisigStatus, WalletError>;
    async fn primary_address(&self) -> Result<String, WalletError>;
    async fn balance(&self) -> Result<(u64, u64), WalletError>; // (balance, unlocked_balance) in piconero
    async fn refresh(&self) -> Result<u64, WalletError>;        // returns blockchain_height

    // --- Distributed Key Generation (DKG) ---
    async fn prepare_multisig(&self) -> Result<String, WalletError>;
    async fn make_multisig(&self, threshold: u16, peer_infos: &[String]) -> Result<KexStepOutput, WalletError>;
    async fn exchange_multisig_keys(&self, peer_infos: &[String]) -> Result<KexStepOutput, WalletError>;

    // --- Output / Key-Image Synchronization ---
    async fn export_sync_info(&self) -> Result<String, WalletError>;
    async fn import_sync_info(&self, peer_infos: &[String]) -> Result<u64, WalletError>; // returns n_outputs

    // --- Spending, Zero-Trust Verification & Signing ---
    async fn construct_multisig_tx(
        &self,
        destinations: &[(String, u64)],
        subtract_fee_from: &[u32],
    ) -> Result<String, WalletError>; // returns initial multisig_txset hex

    async fn describe_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<VerifiedTransferSummary, WalletError>;

    async fn sign_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<(String, Vec<String>), WalletError>; // (updated_tx_data_hex, tx_hash_list)

    async fn submit_multisig_tx(
        &self,
        signed_tx_data_hex: &str,
    ) -> Result<Vec<String>, WalletError>; // returns broadcast tx_hash_list
}
```

---

## 3. Monero wallet RPC v0.18.5.5

The [pinned release](https://github.com/monero-project/monero/releases/tag/v0.18.5.5) is the compatibility baseline. Its [server](https://github.com/monero-project/monero/blob/v0.18.5.5/src/wallet/wallet_rpc_server.cpp#L4276-L4301) and [functional tests](https://github.com/monero-project/monero/blob/v0.18.5.5/tests/functional_tests/multisig.py#L133-L190) define the exchange contract. With peer-only messages, the native ARM64 release returned a nonempty `multisig_info` even on the final exchange in both 2-of-2 and 2-of-3. Once status confirms readiness and the expected threshold and total, suppress further exchange data and independently query the primary address. Before readiness require nonempty next-round data.

| `WalletBackend` Method | `monero-wallet-rpc` JSON-RPC Method | Critical Parameters & Handling |
| --- | --- | --- |
| `multisig_status` | `is_multisig` | Read `multisig`, `ready`, `threshold` and `total`. Derive the internal `kex_is_done` from validated multisig readiness. |
| `prepare_multisig` | `prepare_multisig` | Send `{"enable_multisig_experimental":true}` on a fresh unused wallet. Return `multisig_info`. |
| `make_multisig` | `make_multisig` | Passes `{ threshold, multisig_info: peer_infos, password }`, then immediately calls `is_multisig` to populate `KexStepOutput.status`. |
| `exchange_multisig_keys` | `exchange_multisig_keys` | Passes `{ multisig_info: peer_infos, password, force_update_use_with_caution: false }`, followed by `is_multisig`. |
| `export_sync_info` | `export_multisig_info` | Returns hex string `info` of partial key images. |
| `import_sync_info` | `import_multisig_info` | Passes `{ info: peer_infos }` (`refresh_after_import: true`); returns `n_outputs`. |
| `construct_multisig_tx` | `transfer` (or `sweep_all`) | Passes `{ destinations, do_not_relay: true, get_tx_hex: false }`; extracts `multisig_txset`. |
| `describe_multisig_tx` | `describe_transfer` | Passes `{ multisig_txset }`; parses `result.desc` array (see Section 4). |
| `sign_multisig_tx` | `sign_multisig` | Passes `{ tx_data_hex }`; returns `{ tx_data_hex, tx_hash_list }`. **Must only be called after `TransferVerifier` & `sign_once_guard` succeed!** |
| `submit_multisig_tx` | `submit_multisig` | Passes `{ tx_data_hex }`; returns `{ tx_hash_list }`. |

---

## 4. Zero-Trust `TransferVerifier` Specification (`INV-ZERO-TRUST-VERIFY`)

As warned in official Monero RPC documentation, `sign_multisig` signs `tx_data_hex` blindly without prompting. Therefore, `conclave-wallet::verifier` enforces the following mandatory checks on the local `describe_transfer` response **both** before displaying a proposal AND immediately before `sign_multisig`:

1. **Single Transaction Set Constraint:** `desc.len()` MUST equal `1` in v0.1 (multi-tx split sets `transfer_split` are rejected unless explicitly opted into in a future protocol version, preventing hidden secondary transactions in a batch).
2. **Zero Timelock Enforcement:** `desc[0].unlock_time == 0`. A malicious proposer could otherwise set `unlock_time = 999_999_999` to permanently freeze funds or violate Monero v0.18.3.4+ relay rules.
3. **Change Address Ownership Check:**
   - If `desc[0].change_amount > 0`, `desc[0].change_address` MUST equal the vault's verified `primary_address` byte-for-byte. (Prevents a compromised proposer from redirecting "change" to their personal wallet!)
4. **Recipient Multiset Exact Match:**
   - Canonicalize `desc[0].recipients` (excluding zero-amount `dummy_outputs` already separated by `describe_transfer`) and compare against `CanonicalSpendIntent.recipients`. Every `(address, amount_piconero)` pair MUST match exactly.
5. **Exact Fee & Conservation Check:**
   - `desc[0].fee == CanonicalSpendIntent.fee` and `desc[0].fee <= max_sane_fee_piconero` (configurable sanity ceiling, e.g., `0.05 XMR` default warning / hard cap unless user overrides `--allow-high-fee`, preventing fee-siphoning griefing).
   - Verify conservation: `amount_in == amount_out + fee`.
6. **Intent Hash Pinning:**
   - Recompute `BLAKE3("conclave.intent.v1" || vault_id || epoch || canonical_cbor(summary))` and assert equality with `LocalApprovalIntent.verified_intent_hash`.

If **any** check fails, `TransferVerifier` returns `Err(VerificationFailure)` and `sign_multisig` is **never** invoked.

---

## 5. Forward Compatibility with Monero FCMP++

Monero's upcoming **FCMP++ (Full-Chain Membership Proofs)** upgrade replaces CryptoNote/CLSAG ring signatures and two-party/M-of-N key-image mechanics with curve-tree membership proofs and cleaner MuSig2/FROST-style threshold signing (`Seraphis` / `FCMP++` multisig):

How Conclave adapts without breaking vault UX or outer protocols:
1. **DKG Abstraction:** `conclave-core` already treats `KexPayload.multisig_info` as an opaque wallet blob driven until `WalletBackend::multisig_status().ready == true`. FROST/FCMP++ 2-round DKG slots directly into `KexRound(1..=2)` with zero FSM redesign.
2. **Key-Image Sync Elimination / Simplification:** When a future `FcmpWalletBackend` does not require post-spend partial key-image exports (or uses stateless view/output tags), `export_sync_info` becomes a lightweight readiness ack and `eligible_signers` automatically includes all $N$ members.
3. **`SigningTopology::ParallelAggregation`:** When `WalletBackend::signing_topology()` returns `ParallelAggregation`, `conclave-core` skips sequential baton leases—each co-signer who records `LocalApprovalIntent` immediately emits a partial signature share in parallel, and the $M$-th node aggregates and broadcasts!
