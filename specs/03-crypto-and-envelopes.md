# 03 — Cryptography, Key Hierarchy & Wire Envelopes

- **Status:** Draft v0.1.0
- **Crates:** `conclave-crypto`, `conclave-transport`, `conclave-airgap`
- **Depends on:** `00-overview.md`, `02-state-machine.md`

---

## 1. Cryptographic Design Principles

1. **Defense-in-Depth Layering:** Even if an outer Nostr NIP-59 Gift Wrap key were mishandled or transported via an offline `.cvmsg` USB stick, every protocol payload is **independently** encrypted with the vault's symmetric AEAD key (`K_vault`) and signed by the sender's pinned per-vault `Ed25519` identity key (`member_sig_sk`).
2. **Zero Key Reuse Across Vaults:** Every vault generates fresh, independent `Ed25519` protocol signing keys and fresh, independent `secp256k1` Nostr mailbox keys. Participating in two vaults leaks zero cross-vault correlation on relays.
3. **Domain Separation:** All `BLAKE3` derivations use `blake3::derive_key("<domain-string-v1>", material)` so keys/hashes from one context can never collide with another.
4. **Memory Hygiene:** All secret key types implement `Zeroize` and `ZeroizeOnDrop`.

---

## 2. Per-Vault Key Hierarchy

### 2.1 Bootstrap Invitation Material (Pre-Roster Lock)
When Initiator runs `cv init --threshold 2 --total 3 --name "Treasury"`:
1. Generates `room_seed: [u8; 32]` from OS CSPRNG (`OsRng`).
2. Derives via `blake3::derive_key`:
   - `vault_id: [u8; 32]` = `derive_key("conclave.vault-id.v1", &room_seed)` (displayed in short hex as first 8 bytes, e.g., `c7f4a91e8b2041d3`)
   - `k_bootstrap: [u8; 32]` = `derive_key("conclave.bootstrap-aead.v1", &room_seed)` (`XChaCha20-Poly1305` key protecting `JoinRequest` & `RosterCommit` frames)
   - `rendezvous_nostr_sk: [u8; 32]` = `derive_key("conclave.rendezvous-nostr.v1", &room_seed)` (secp256k1 secret key whose public key acts as the temporary Nostr NIP-59 recipient mailbox **only** until `RosterCommit` completes!)
   - `invite_auth_key: [u8; 32]` = `derive_key("conclave.invite-auth.v1", &room_seed)` (keyed BLAKE3 MAC proving knowledge of `room_seed`).

### 2.2 Per-Member Vault Identity (Generated on `init` or `join`)
Each participant $i$ generates 32 random bytes `member_master_secret_i` (encrypted at rest in `conclave-store`) and derives:
- **`member_sig_keypair` (`Ed25519`)**: Signs every `ConclaveFrame` emitted by member $i$ in this vault.
- **`member_x25519_keypair` (`X25519`)**: Used to derive the post-roster `K_vault` group key without relying solely on `room_seed`.
- **`member_nostr_keys` (`secp256k1` / `nostr::Keys`)**: Dedicated, unlinkable Nostr inbox keypair where co-signers deliver NIP-59 Gift Wraps once the roster is locked.

### 2.3 Post-Roster Group AEAD Key (`K_vault`)
Once all $N$ members sign `RosterCommit`:
- `k_vault = blake3::derive_key("conclave.vault-aead.v1", &(room_seed || roster_hash))`
- In addition, `RosterCommit` retires `rendezvous_nostr_sk`—nodes stop polling the shared rendezvous pubkey and subscribe exclusively to their own private `member_nostr_pk`, eliminating any residual risk from a leaked invite link after setup!

---

## 3. Vault Invitation URI & Bech32m Compact Token

Invitations can be shared as a clickable/scannable URI or compact single-token string:

### 3.1 URI Format
```text
conclave://join?v=1&net=mainnet&m=2&n=3&seed=<base64url-no-pad-32B>&r=wss%3A%2F%2Fnos.lol&r=ws%3A%2F%2F...onion&name=Treasury
```

| Field | Required | Description |
| --- | --- | --- |
| `v` | Yes | Protocol invite version (`1`) |
| `net` | Yes | `mainnet` \| `stagenet` \| `testnet` |
| `m` | Yes | Signing threshold ($1 \le M \le N \le 16$) |
| `n` | Yes | Total co-signers ($1 \le N \le 16$) |
| `seed` | Yes | 32-byte `room_seed` encoded as URL-safe Base64 (no padding, 43 chars) |
| `r` | At least 1 (unless `--airgap-only`) | URL-encoded WebSocket relay hint (`wss://...` or `ws://...onion`) |
| `name` | Optional | Local display hint (UTF-8, max 48 bytes; untrusted label) |

### 3.2 Compact Bech32m String (`cv1...`)
For CLI copy-paste without URL escaping issues, the binary CBOR tuple `(v, net_u8, m, n, room_seed, relay_urls)` is encoded using Bech32m with human-readable part `cv` (`cv1...`). Both `cv join <uri>` and `cv join <cv1...>` are accepted interchangeably.

### 3.3 6-Word SAS Roster Fingerprint
After all $N$ members join, `roster_hash` (`[u8; 32]`) is mapped via the first 66 bits (6 × 11-bit indices into a standard 2048-word EFF/BIP-39-distinct wordlist) to a 6-word verification phrase, e.g.:
`amber-falcon-granite-velvet-harbor-quartz`
Co-signers in high-stakes vaults can verify these 6 words over voice/in-person (`cv status --verify-roster`) to detect an active invite-interception MITM before funding the vault.

---

## 4. Inner Protocol Frame (`ConclaveFrame` v1)

Regardless of whether a message travels over Nostr NIP-59, a private `.onion` relay, or an air-gapped `.cvmsg` file, the inner protocol unit is `ConclaveFrame`.

### 4.1 Authenticated Plaintext Structure (Canonical CBOR)
```rust
pub struct ConclaveFrame {
    pub version: u8,                  // = 1
    pub vault_id: [u8; 32],
    pub epoch: u64,                   // 0 during DKG setup; >= 1 when Active
    pub seq_hint: u64,                // Monotonic per-sender counter for ordering diagnostics
    pub created_at_ms: u64,           // Real sender timestamp (protected inside AEAD!)
    pub sender_sig_pk: [u8; 32],      // Ed25519 public key of sender
    pub payload: FramePayload,        // Strongly-typed enum (Join, RosterCommit, KexPayload, SyncInfo, ProposalCreated, ApprovalSignal, BatonCheckpoint, TxSubmitted, ...)
    pub signature: [u8; 64],          // Ed25519 signature over BLAKE3("conclave.frame-sig.v1" || canonical_cbor_of_fields_above)
}
```
- **`msg_id`**: `BLAKE3("conclave.msg-id.v1" || canonical_cbor(ConclaveFrame))`.

### 4.2 Inner AEAD Ciphertext + Traffic-Analysis Padding (`SealedConclaveFrame`)
Monero `multisig_txset` and `export_multisig_info` payloads are tens of kilobytes, whereas `ApprovalSignal` is ~200 bytes. Without padding, an observer watching Nostr relay events could distinguish an approval signal from a partial transaction signature by ciphertext size alone!

Before handing a serialized `ConclaveFrame` to NIP-59 (or `.cvmsg`):
1. Optionally compress `canonical_cbor(ConclaveFrame)` with `zstd` (bounded decompression limit `MAX_FRAME_DECOMPRESSED_BYTES = 4 MiB` against zip-bombs!).
2. Pad plaintext `[u32_be(content_len) || compressed_bytes || zero_padding]` up to the next **Size Bucket**:
   - Bucket tiers: **`4 KiB`, `16 KiB`, `64 KiB`, `256 KiB`, `1 MiB`, `4 MiB`**.
   - As a result, `JoinRequest`, `RosterCommit`, `ApprovalSignal`, and `RejectionSignal` all pad identically into the `4 KiB` bucket; DKG rounds and typical 2-input `multisig_txset` frames land in uniform `16 KiB` or `64 KiB` buckets.
3. Encrypt with `XChaCha20-Poly1305` using 24-byte random nonce and key `k_bootstrap` (when `epoch == 0` pre-roster) or `k_vault` (post-roster), binding `aad = "conclave.sealed.v1" || vault_id`.

---

## 5. Outer Nostr NIP-59 Gift Wrap Layer (`INV-METADATA-SHIELD`)

When transported over Nostr relays (`conclave-transport`), each `SealedConclaveFrame` is wrapped individually per recipient co-signer $R \in \text{Peers}$ using **NIP-59 Gift Wrap** (`nostr` crate `nip44` + `nip59`):

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ Outer Nostr Event (`kind: 1059` — Gift Wrap)                            │
│  - `pubkey`: Fresh one-time random secp256k1 keypair per message!       │
│  - `created_at`: Randomized uniform offset in [now - 48h, now]          │
│  - `tags`: [["p", "<recipient_member_nostr_pk_hex>"]]                   │
│  - `content`: NIP-44 v2 ciphertext encrypting the Seal (`kind: 13`)     │
│    ┌─────────────────────────────────────────────────────────────────┐  │
│    │ Seal (`kind: 13`, unsigned / signed by sender vault nostr key)  │  │
│    │  - `created_at`: Randomized uniform offset in [now - 48h, now]  │  │
│    │  - `content`: NIP-44 v2 ciphertext encrypting the Rumor         │  │
│    │    ┌─────────────────────────────────────────────────────────┐  │  │
│    │    │ Unsigned Rumor (`kind: 21059` custom app rumor)         │  │  │
│    │    │  - `content`: Base64(SealedConclaveFrame [AEAD+Padded]) │  │  │
│    │    └─────────────────────────────────────────────────────────┘  │  │
│    └─────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
```

### What a Public Nostr Relay Sees
- **Sender pubkey:** Never seen before and never reused again (one-time random keypair).
- **Recipient pubkey (`#p`):** Per-vault unlinkable `member_nostr_pk` (never tied to a user's social Nostr `npub`, Monero address, or other Conclave vaults).
- **Timestamp:** Perturbed up to 48 hours into the past (real timestamp lives strictly inside the inner `XChaCha20-Poly1305` `ConclaveFrame`).
- **Payload length:** Quantized into coarse power-of-four buckets (`4 KiB` / `16 KiB` / `64 KiB` / ...).
- **Sender IP:** Tor exit / `.onion` circuit (never the co-signer's residential/office IP).
