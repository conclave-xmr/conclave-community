# 05 — Decentralized Transport: Nostr Mailboxes, Tor & `conclave-relay`

- **Status:** Draft v0.1.0
- **Crates:** `conclave-transport`, `bins/conclave-relay`
- **Depends on:** `00-overview.md`, `03-crypto-and-envelopes.md`

---

## 1. The `Transport` Trait

`conclave-transport` exposes an asynchronous, relay-agnostic mailbox interface so `conclave` treats public Nostr relays, private `.onion` relays, and `conclave-sim`'s in-memory chaos bus identically:

```rust
#[derive(Debug, Clone)]
pub struct OutboundEnvelope {
    pub recipient_nostr_pk: [u8; 32],
    pub sealed_frame: Vec<u8>, // AEAD + bucket-padded SealedConclaveFrame
}

#[derive(Debug, Clone)]
pub struct InboundEnvelope {
    pub outer_event_id: [u8; 32],
    pub received_via_relay: String,
    pub recipient_nostr_pk: [u8; 32],
    pub sealed_frame: Vec<u8>,
}

pub trait Transport: Send + Sync {
    /// Publish a gift-wrapped envelope to all configured write relays, succeeding once
    /// `min_write_quorum` relays acknowledge (`OK` message).
    async fn publish(&self, env: OutboundEnvelope) -> Result<PublishReceipt, TransportError>;

    /// Subscribe to gift-wrapped events (`kind: 1059`) addressed to local vault mailbox pubkeys.
    async fn subscribe_mailboxes(
        &self,
        mailbox_keys: Vec<MailboxSubscription>,
    ) -> Result< InboundStream, TransportError>;
}
```

---

## 2. Multi-Relay Nostr Mailbox Mechanics

### 2.1 Publishing & Write Quorum
For a given `ConclaveFrame` destined for the vault room:
1. If pre-roster (`Joining` / `RosterLocking`), `conclave` creates **1** NIP-59 Gift Wrap addressed to `rendezvous_nostr_pk`.
2. Once roster-locked ($N$ members), `conclave` creates **$N - 1$ independent NIP-59 Gift Wraps** (each with its own fresh ephemeral `secp256k1` outer keypair and independent ±48h randomized timestamp) addressed to each peer's `member_nostr_pk`.
3. Every Gift Wrap (`kind: 1059`) is fanned out concurrently across all configured relays (`config.transport.nostr.relays`).
4. An outbox item in `conclave-store` is marked `Published` only once at least `min_write_quorum` relays (default `min(2, relays.len())`) return Nostr `["OK", "<event_id>", true, ""]`. Unacknowledged items stay in the durable outbox and retry with jittered exponential backoff.

### 2.2 Subscription & Timestamp-Window Catchup
Because NIP-59 randomizes outer `created_at` timestamps up to `48 hours` into the past:
- When subscribing (`["REQ", "<sub_id>", {"kinds": [1059], "#p": ["<mailbox_pk>"], "since": <watermark>}]`), `conclave-transport` ALWAYS subtracts a **`50-hour` safety lookback margin** from its last durable disconnection timestamp (`since = last_eose_real_unix_secs - 50 * 3600`)!
- Duplicate events returned inside the 50-hour overlap window are cheaply discarded at two levels:
  1. Fast outer `event_id` LRU/redb filter before NIP-44 decryption;
  2. Inner `ConclaveFrame.msg_id` idempotency set in `conclave-store`.

### 2.3 Ephemeral Retention Hygiene (NIP-40)
Conclave attaches an optional NIP-40 expiration tag (`["expiration", "<now + 30d>"]`, quantized to day boundaries to leak zero sub-day timing!) when supported by relays, allowing relays to garbage-collect stale encrypted round data once vaults have moved epochs ahead.

---

## 3. Anonymous Tor Routing (`INV-METADATA-SHIELD`)

### 3.1 Fail-Closed Default (`network.tor.mode = "required"`)
- By default, **every** outbound WebSocket connection (`wss://` clearnet relays AND `ws://*.onion` hidden-service relays) MUST tunnel through `socks5h://127.0.0.1:9050` (or Tor Browser's `9150` if configured).
- **Mandatory `socks5h` Remote DNS:** Hostname resolution for clearnet `wss://` relays MUST occur on the Tor exit node (`socks5h`), never via the host OS's local DNS resolver.
- **Stream Isolation per Vault:** When connecting via Tor SOCKS5 authentication, `conclave-transport` passes distinct SOCKS5 credentials `(username = "conclave", password = "<vault_short_tag>")` (`IsolateSOCKSAuth`, enabled by default in Tor!), forcing Tor to build **separate Tor circuits per vault** so even an exit node or relay cannot correlate two vaults hosted on the same machine!
- **Fail-Closed Guarantee:** If `tor.mode = "required"` and the SOCKS5 proxy refuses connection, `conclave` enters `TransportStatus::OfflineTorUnreachable`, surfaces a clear indicator in `cv status` / Web UI, and **never** opens a direct TCP socket.

---

## 4. `conclave-relay` — Self-Hosted Private `.onion` Relay

Organizations, collectives, or high-OPSEC users who want zero reliance on public Nostr relays (or guaranteed long-term retention for infrequent signers who connect once a month) can run `conclave-relay`.

### 4.1 Scope & Deliberate Minimalism
`conclave-relay` (`bins/conclave-relay`) is a tiny, single-binary Rust WebSocket server (~1,000 LoC target) implementing strictly the subset of Nostr needed for Conclave:
- **Supported NIPs:**
  - **NIP-01:** `EVENT`, `REQ` (filtering on `kinds: [1059]` and `#p`), `CLOSE`, `EOSE`, `OK`, `NOTICE`.
  - **NIP-11:** Minimal Relay Information Document (`application/nostr+json`).
  - **NIP-40:** Automatic background pruning of expired events.
  - **NIP-42 (Optional Access Control):** Challenge-response client authentication (`AUTH`) or simple shared bearer/allowlist mode for private team relays.
- **Kind Policy:** Rejects all public social notes (`kind: 1`, `kind: 0`, etc.) by default (`allowed_kinds = [1059]`), preventing spam abuse even if its `.onion` address is shared among multiple escrow peers!
- **Storage Quotas:** Embedded `redb` store with configurable max total disk usage (default `512 MiB` FIFO eviction of oldest events) and max frame size (`8 MiB` to comfortably fit large multi-input Monero `multisig_txset` envelopes that some public relays cap at 64 KiB–512 KiB!).

### 4.2 Why `conclave-relay` Solves Large `multisig_txset` Limits
Note an important practical constraint of public Nostr relays: many public social relays enforce NIP-11 `max_message_length` between `65536` (64 KiB) and `262144` (256 KiB). While `zstd`-compressed 2-input Monero `multisig_txset` blobs typically fit under `32–64 KiB`, a vault consolidating 20+ small UTXOs can produce a `multisig_txset` exceeding `256 KiB`!
Conclave handles this smoothly at two levels:
1. **Chunked Inner Envelope Assembly (`ConclaveChunkSet`):** When a compressed `SealedConclaveFrame` exceeds a relay's advertised NIP-11 `max_message_length` (or safe default `48 KiB`), `conclave-transport` transparently splits it into `16 KiB` / `48 KiB` authenticated chunks (`chunk_index / total_chunks`, keyed by `bundle_id` + `BLAKE3` Merkle/root hash) wrapped as individual `kind: 1059` events and reassembled before feeding `conclave-core`!
2. **Native Large-Event Support in `conclave-relay`:** `conclave-relay` supports up to `8 MiB` WebSocket frames out of the box and pairs directly with a 4-line `torrc` HiddenService configuration (`HiddenServiceDir` + `HiddenServicePort 80 127.0.0.1:7448`) documented and packaged in `ghcr.io/conclave-xmr/conclave-relay`.
