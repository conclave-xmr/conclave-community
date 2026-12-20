# 06 — Local Encrypted Storage, Crash Safety & Epoch Locks

- **Status:** Draft v0.1.0
- **Crate:** `conclave-store`
- **Depends on:** `01-architecture.md`, `02-state-machine.md`

---

## 1. Storage Engine Choice: `redb`

Conclave uses **`redb`**—an embedded, ACID-compliant, copy-on-write B-tree key-value store written in 100% safe Rust—one database per vault (`~/.local/share/conclave/vaults/<vault_id>/state.redb`).

Why per-vault `redb`:
- **Zero C FFI surface:** Eliminates bundled C SQLite supply-chain/memory bugs while preserving full MVCC ACID serializable transactions.
- **Strict Blast-Radius Isolation:** Backing up, exporting, or deleting one vault touches a single self-contained directory without risking unrelated vaults.
- **Crash-Safe Copy-on-Write:** Power loss mid-signing never leaves half-written state files or torn JSON journals.

---

## 2. Encryption at Rest

An attacker who steals a cold disk snapshot (`A4` in `00-overview.md`) must learn **neither** vault metadata (names, co-signer aliases, Monero addresses, proposal memos, relay URLs) **nor** local secrets (`member_master_secret`, `room_seed`, `wallet_password`).

### 2.1 Master Key Derivation
1. On first initialization (`cv init` or `cv join`), `conclave` generates a 32-byte random `argon2_salt` stored in `~/.local/share/conclave/master.salt` (`0600`).
2. User passphrase (prompted interactively, via OS Keychain integration when opted in, or via `--passphrase-fd` for automated headless servers) is stretched via **Argon2id** (`m = 64 MiB`, `t = 3`, `p = 4`) into `master_key: [u8; 32]`.
3. Per-vault storage AEAD key is derived via `k_store = blake3::derive_key("conclave.local-store.v1", &(master_key || vault_id))`.
4. Every value written into `redb` tables (except random opaque `msg_id` / `outer_event_id` lookup keys) is encrypted with **`XChaCha20-Poly1305`** (`nonce_24B || ciphertext || tag_16B`) binding `(table_name || record_key)` as Associated Data (AAD) so records cannot be swapped across tables or keys by an offline attacker!

---

## 3. `redb` Table Schema (`state.redb`)

| Table Name | Key Type | Encrypted Value Payload | Purpose |
| --- | --- | --- | --- |
| `vault_secrets` | `&str` (`"identity"`, `"wallet_pw"`) | `AEAD(VaultSecrets)` | `room_seed`, `member_master_secret`, per-vault `monero-wallet-rpc` password |
| `fsm_snapshot` | `u8` (`0`) | `AEAD(cbor(VaultState))` | Authoritative latest `conclave-core` `VaultState` |
| `sign_once_guard` | `u64` (`epoch`) | `AEAD(SignOnceRecord)` | **Hard cryptographic guard (`INV-SIGN-ONCE`)**: records `(proposal_id, role, timestamp)` *before* wallet signing RPC |
| `approval_intents` | `(u64, [u8; 32])` (`epoch, proposal_id`) | `AEAD(LocalApprovalIntent)` | User's explicit approval pinned to `verified_intent_hash` |
| `applied_frames` | `[u8; 32]` (`msg_id`) | `u64` (`applied_at_ms`) | Idempotency filter preventing duplicate frame processing |
| `seen_outer_events` | `[u8; 32]` (`nostr_event_id`) | `u64` (`seen_at_secs`) | Fast pre-decryption deduplication across 50h NIP-59 lookback windows |
| `future_frames` | `(u64, [u8; 32])` (`epoch_or_round, msg_id`) | `AEAD(ConclaveFrame)` | Bounded out-of-order buffer replayed upon advancing round/epoch |
| `outbox` | `u64` (`outbox_seq`) | `AEAD(OutboxEntry)` | Write-ahead queue of outbound `SealedConclaveFrame`s awaiting relay quorum or `.cvmsg` export |
| `draft_proposals` | `u64` (`draft_id`) | `AEAD(CanonicalSpendIntent)` | Stashed proposals that lost a concurrent epoch tie-break, ready for `epoch + 1` |
| `audit_log` | `u64` (`log_seq`) | `AEAD(AuditEntry)` | Tamper-evident hash-chained local audit trail (`prev_entry_blake3`) |

---

## 4. Two-Phase Crash-Safe Signing Protocol (`INV-SIGN-ONCE`)

The most delicate crash window in any distributed coordinator occurs around an external side-effecting RPC (`transfer` or `sign_multisig`). Consider what happens if `conclave` calls `sign_multisig`, crashes before saving the returned `tx_data_hex`, restarts, and tries to run the transition again!

To guarantee **both** `INV-SIGN-ONCE` (never double-sign an epoch) **and** liveness (never lose a signed baton step on crash):

```text
Phase 1 (Before RPC — Single ACID Write Tx):
  1. Verify `sign_once_guard.get(epoch)` is `None`.
  2. Insert `sign_once_guard[epoch] = PendingRpc { proposal_id, input_txset_hash }`.
  3. Commit & fsync `redb`.

Phase 2 (Invoke Loopback `monero-wallet-rpc`):
  4. Call `describe_transfer` -> verify exact match with `verified_intent_hash`.
  5. Call `sign_multisig` -> obtain `(signed_txset_hex, tx_hashes)`.

Phase 3 (After RPC — Single ACID Write Tx):
  6. Update `sign_once_guard[epoch] = Completed { proposal_id, signed_txset_hex, tx_hashes }`.
  7. Advance `fsm_snapshot` and enqueue `BatonCheckpoint` (or `TxSubmitted`) in `outbox`.
  8. Append `AuditEntry::SignedBatonStep` to `audit_log`.
  9. Commit & fsync `redb`.
```

### Recovery on Unexpected Crash Between Phase 1 and Phase 3
If `conclave` restarts and finds `sign_once_guard[epoch] == PendingRpc`:
- It **NEVER** automatically re-invokes `sign_multisig` on that epoch!
- Instead, it marks local participation in `epoch` as `HaltedPendingRecovery`:
  - In an $M < N$ vault (e.g., 2-of-3), the remaining healthy co-signers can still complete `epoch` once the baton lease expires (`120s`), or abort to `epoch + 1`!
  - Thus `INV-SIGN-ONCE` holds unconditionally even across `SIGKILL` or power loss mid-RPC.

---

## 5. Multi-Process File Locking

To prevent accidental state corruption from running two `conclave` daemons or concurrent CLI offline mutations on the same directory:
1. Daemon acquires a non-blocking exclusive `fd_lock::RwLock` on `~/.local/share/conclave/daemon.lock`.
2. When `conclave` daemon is running, CLI commands (`cv status`, `cv propose`, `cv approve`, etc.) communicate with the live daemon over `~/.local/share/conclave/daemon.sock` (`0600` Unix Domain Socket).
3. In serverless/air-gapped single-shot mode (when no daemon is running, e.g., `cv import round1.cvmsg --offline`), the CLI acquires the per-vault `vault.lock` directly for the duration of the command.
