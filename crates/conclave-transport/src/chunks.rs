use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Cursor;

use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::giftwrap::{Gift, MailboxKeys, WrapOptions};
use crate::traits::TransportError;

/// Current private chunk record schema version.
pub const CHUNK_RECORD_VERSION: u8 = 1;

/// Maximum sealed frame length: largest 4 MiB bucket plus 24-byte nonce and 16-byte AEAD tag.
pub const MAX_SEALED_FRAME_BYTES: usize = 4_194_344;

/// Maximum aggregate buffered chunk bytes held per vault mailbox in [`Assembler`] (32 MiB).
pub const MAX_PENDING_BYTES_PER_VAULT: usize = 32 * 1024 * 1024;

/// Incomplete chunk bundle lifetime in seconds before eviction (1 hour).
pub const BUNDLE_EXPIRY_SECS: u64 = 3_600;

/// Primary multi-part chunk payload size (48 KiB).
pub const CHUNK_SIZE_LARGE_BYTES: usize = 48 * 1024;

/// Secondary multi-part chunk payload size (16 KiB).
pub const CHUNK_SIZE_MEDIUM_BYTES: usize = 16 * 1024;

/// Default relay `max_message_length` fallback when NIP-11 does not advertise a limit (48 KiB).
pub const DEFAULT_RELAY_MAX_MESSAGE_BYTES: usize = 48 * 1024;

/// Bounded upper bound on serialized CBOR chunk record bytes.
const MAX_CHUNK_RECORD_BYTES: usize = MAX_SEALED_FRAME_BYTES + 512;

/// Maximum number of completed bundle dedup entries retained in memory by [`Assembler`].
const MAX_COMPLETED_BUNDLES: usize = 4_096;

/// Maximum number of concurrent incomplete bundles tracked per vault mailbox.
const MAX_PENDING_BUNDLES_PER_VAULT: usize = 8_192;

/// Fallback step-down chunk payload sizes when even 16 KiB exceeds a strict relay limit (e.g. 48 KiB).
const FALLBACK_CHUNK_SIZES: [usize; 10] = [
    12 * 1024,
    8 * 1024,
    4 * 1024,
    2 * 1024,
    1024,
    512,
    256,
    128,
    64,
    1,
];

/// Private chunk record carried inside a NIP-59 Gift Wrap rumor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chunk {
    pub version: u8,
    #[serde(with = "serde_bytes_32")]
    pub bundle_id: [u8; 32],
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub total_len: u32,
    #[serde(with = "serde_bytes_32")]
    pub root_blake3: [u8; 32],
    #[serde(with = "serde_bytes_vec")]
    pub payload: Vec<u8>,
}

impl Chunk {
    /// Serializes this chunk record to CBOR bytes after validating its bounds.
    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        validate_chunk_fields(self)?;
        let mut out = Vec::new();
        ciborium::ser::into_writer(self, &mut out)
            .map_err(|e| TransportError::InvalidEnvelope(format!("failed to encode chunk: {e}")))?;
        Ok(out)
    }

    /// Decodes a CBOR chunk record, rejecting trailing bytes and out-of-bounds metadata.
    pub fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        if bytes.is_empty() || bytes.len() > MAX_CHUNK_RECORD_BYTES {
            return Err(TransportError::InvalidEnvelope(
                "chunk CBOR length out of bounds".into(),
            ));
        }

        let mut cursor = Cursor::new(bytes);
        let chunk: Self = ciborium::from_reader(&mut cursor).map_err(|e| {
            TransportError::InvalidEnvelope(format!("invalid chunk CBOR encoding: {e}"))
        })?;
        let consumed = usize::try_from(cursor.position()).map_err(|_| {
            TransportError::InvalidEnvelope("chunk CBOR cursor position overflow".into())
        })?;
        if consumed != bytes.len() {
            return Err(TransportError::InvalidEnvelope(
                "trailing bytes after chunk CBOR record".into(),
            ));
        }

        validate_chunk_fields(&chunk)?;
        Ok(chunk)
    }
}

/// Authenticated chunk recovered from a verified NIP-59 [`Gift`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedChunk {
    pub sender_pubkey: [u8; 32],
    pub recipient_pubkey: [u8; 32],
    pub chunk: Chunk,
}

/// Computes the BLAKE3 root digest over an ordered sealed frame byte slice.
pub fn compute_bundle_root(frame: &[u8]) -> [u8; 32] {
    *blake3::hash(frame).as_bytes()
}

/// Splits `frame` into bounded, versioned [`Chunk`] records of at most `chunk_bytes` payload each.
pub fn split(frame: &[u8], chunk_bytes: usize) -> Result<Vec<Chunk>, TransportError> {
    if frame.is_empty() {
        return Err(TransportError::InvalidEnvelope(
            "sealed frame must not be empty".into(),
        ));
    }
    if frame.len() > MAX_SEALED_FRAME_BYTES {
        return Err(TransportError::InvalidEnvelope(format!(
            "sealed frame exceeds max length ({} > {MAX_SEALED_FRAME_BYTES})",
            frame.len()
        )));
    }
    if chunk_bytes == 0 {
        return Err(TransportError::InvalidEnvelope(
            "chunk_bytes must be greater than zero".into(),
        ));
    }

    let total_len = u32::try_from(frame.len()).map_err(|_| {
        TransportError::InvalidEnvelope("sealed frame length not representable as u32".into())
    })?;
    let total_chunks_usize = frame.len().div_ceil(chunk_bytes);
    let total_chunks = u32::try_from(total_chunks_usize).map_err(|_| {
        TransportError::InvalidEnvelope("chunk count not representable as u32".into())
    })?;

    let mut bundle_id = [0u8; 32];
    OsRng.fill_bytes(&mut bundle_id);
    let root_blake3 = compute_bundle_root(frame);

    let mut out = Vec::with_capacity(total_chunks_usize);
    for (idx, part) in frame.chunks(chunk_bytes).enumerate() {
        let chunk_index = u32::try_from(idx).map_err(|_| {
            TransportError::InvalidEnvelope("chunk index not representable as u32".into())
        })?;
        let chunk = Chunk {
            version: CHUNK_RECORD_VERSION,
            bundle_id,
            chunk_index,
            total_chunks,
            total_len,
            root_blake3,
            payload: part.to_vec(),
        };
        validate_chunk_fields(&chunk)?;
        out.push(chunk);
    }

    Ok(out)
}

/// Returns the serialized Nostr WebSocket `["EVENT",<event_json>]` byte length for `gift`.
pub fn relay_event_message_bytes(gift: &Gift) -> usize {
    // Frame format: ["EVENT",<event_json>] -> 9-byte prefix + JSON + 1-byte suffix.
    gift.to_json().len().saturating_add(10)
}

/// Selects a chunk payload size for `frame_len` such that each NIP-59 wrapped `["EVENT", ...]`
/// message fits within `max_message_bytes`, trying whole payload, then 48 KiB, then 16 KiB,
/// then smaller bounded parts, and rejecting unrepresentable limits.
pub fn choose_chunk_bytes_for_limit(
    frame_len: usize,
    max_message_bytes: usize,
    now: u64,
    options: WrapOptions,
) -> Result<usize, TransportError> {
    if frame_len == 0 || frame_len > MAX_SEALED_FRAME_BYTES {
        return Err(TransportError::InvalidEnvelope(format!(
            "frame length {frame_len} outside valid range 1..={MAX_SEALED_FRAME_BYTES}"
        )));
    }
    if max_message_bytes == 0 {
        return Err(TransportError::InvalidEnvelope(
            "relay max_message_length of zero is unrepresentable".into(),
        ));
    }

    let mut candidates = Vec::with_capacity(3 + FALLBACK_CHUNK_SIZES.len());
    candidates.push(frame_len);
    if CHUNK_SIZE_LARGE_BYTES < frame_len {
        candidates.push(CHUNK_SIZE_LARGE_BYTES);
    }
    if CHUNK_SIZE_MEDIUM_BYTES < frame_len {
        candidates.push(CHUNK_SIZE_MEDIUM_BYTES);
    }
    for &size in &FALLBACK_CHUNK_SIZES {
        if size < frame_len && size < CHUNK_SIZE_MEDIUM_BYTES {
            candidates.push(size);
        }
    }

    let probe_sender = MailboxKeys::from_secret_bytes([0x11; 32])?;
    let probe_recipient = MailboxKeys::from_secret_bytes([0x22; 32])?.pubkey();

    for chunk_bytes in candidates {
        let encoded_len = probe_relay_event_bytes(
            &probe_sender,
            probe_recipient,
            frame_len,
            chunk_bytes,
            now,
            options,
        )?;
        if encoded_len <= max_message_bytes {
            return Ok(chunk_bytes);
        }
    }

    Err(TransportError::InvalidEnvelope(format!(
        "relay max_message_length ({max_message_bytes} bytes) cannot represent an authenticated chunk"
    )))
}

/// Splits `frame` into chunks sized so their encoded Nostr `EVENT` envelopes fit within `max_message_bytes`.
pub fn split_for_limit(
    frame: &[u8],
    max_message_bytes: usize,
    now: u64,
    options: WrapOptions,
) -> Result<Vec<Chunk>, TransportError> {
    let chunk_bytes = choose_chunk_bytes_for_limit(frame.len(), max_message_bytes, now, options)?;
    split(frame, chunk_bytes)
}

/// Encodes and authenticates a single [`Chunk`] into a NIP-59 [`Gift`] with default [`WrapOptions`].
pub fn wrap_chunk(
    sender_keys: &MailboxKeys,
    recipient: [u8; 32],
    chunk: &Chunk,
    now: u64,
) -> Result<Gift, TransportError> {
    wrap_chunk_with_options(sender_keys, recipient, chunk, now, WrapOptions::default())
}

/// Encodes and authenticates a single [`Chunk`] into a NIP-59 [`Gift`] with explicit [`WrapOptions`].
pub fn wrap_chunk_with_options(
    sender_keys: &MailboxKeys,
    recipient: [u8; 32],
    chunk: &Chunk,
    now: u64,
    options: WrapOptions,
) -> Result<Gift, TransportError> {
    let encoded = chunk.encode()?;
    sender_keys.wrap_with_options(recipient, &encoded, now, options)
}

/// Splits `frame` for `max_message_bytes`, wraps every chunk via NIP-59, and verifies each actual
/// encoded `EVENT` frame fits within `max_message_bytes`.
pub fn wrap_frame_for_limit(
    sender_keys: &MailboxKeys,
    recipient: [u8; 32],
    frame: &[u8],
    max_message_bytes: usize,
    now: u64,
    options: WrapOptions,
) -> Result<Vec<Gift>, TransportError> {
    let chunks = split_for_limit(frame, max_message_bytes, now, options)?;
    let mut gifts = Vec::with_capacity(chunks.len());
    for chunk in &chunks {
        let gift = wrap_chunk_with_options(sender_keys, recipient, chunk, now, options)?;
        let actual_len = relay_event_message_bytes(&gift);
        if actual_len > max_message_bytes {
            return Err(TransportError::InvalidEnvelope(format!(
                "encoded chunk gift ({actual_len} bytes) exceeded relay limit ({max_message_bytes} bytes)"
            )));
        }
        gifts.push(gift);
    }
    Ok(gifts)
}

/// Verifies and decrypts a NIP-59 [`Gift`] via `recipient_keys`, returning the authenticated [`OpenedChunk`].
pub fn open_chunk(
    recipient_keys: &MailboxKeys,
    gift: &Gift,
    now: u64,
) -> Result<OpenedChunk, TransportError> {
    let opened = recipient_keys.open_at(gift, now)?;
    let chunk = Chunk::decode(&opened.payload)?;
    Ok(OpenedChunk {
        sender_pubkey: opened.sender_pubkey,
        recipient_pubkey: recipient_keys.pubkey(),
        chunk,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct BundleKey {
    recipient: [u8; 32],
    bundle_id: [u8; 32],
}

#[derive(Debug)]
struct PendingBundle {
    sender: [u8; 32],
    total_chunks: u32,
    total_len: u32,
    root_blake3: [u8; 32],
    created_at: u64,
    received_bytes: usize,
    parts: BTreeMap<u32, Vec<u8>>,
}

#[derive(Debug, Clone, Copy)]
struct CompletedBundle {
    sender: [u8; 32],
    total_chunks: u32,
    total_len: u32,
    root_blake3: [u8; 32],
}

/// Bounded, in-memory chunk bundle assembler enforcing per-vault memory limits, bundle expiry,
/// sender/root consistency, and single-emission BLAKE3 verification.
#[derive(Debug, Default)]
pub struct Assembler {
    pending: HashMap<BundleKey, PendingBundle>,
    vault_pending_bytes: HashMap<[u8; 32], usize>,
    completed: HashMap<BundleKey, CompletedBundle>,
    completed_order: VecDeque<BundleKey>,
}

impl Assembler {
    /// Creates an empty [`Assembler`] with default bounds (32 MiB per vault, 1 h expiry).
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the total buffered payload bytes currently pending for `recipient`.
    pub fn pending_bytes(&self, recipient: &[u8; 32]) -> usize {
        self.vault_pending_bytes.get(recipient).copied().unwrap_or(0)
    }

    /// Returns the number of currently incomplete bundles across all vaults.
    pub fn pending_bundles(&self) -> usize {
        self.pending.len()
    }

    /// Evicts any incomplete bundle whose age at `now` has reached [`BUNDLE_EXPIRY_SECS`],
    /// returning the number of evicted bundles.
    pub fn prune_expired(&mut self, now: u64) -> usize {
        let expired_keys: Vec<BundleKey> = self
            .pending
            .iter()
            .filter(|(_, bundle)| now.saturating_sub(bundle.created_at) >= BUNDLE_EXPIRY_SECS)
            .map(|(&key, _)| key)
            .collect();

        let count = expired_keys.len();
        for key in expired_keys {
            if let Some(bundle) = self.pending.remove(&key) {
                self.release_vault_bytes(&key.recipient, bundle.received_bytes);
            }
        }
        count
    }

    /// Inserts an authenticated `chunk` from `sender` addressed to `recipient` at timestamp `now`.
    ///
    /// Returns `Ok(Some(sealed_frame))` once all parts arrive and verify against `root_blake3`,
    /// emitting each bundle at most once.
    pub fn push(
        &mut self,
        sender: [u8; 32],
        recipient: [u8; 32],
        chunk: Chunk,
        now: u64,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        validate_chunk_fields(&chunk)?;
        self.prune_expired(now);

        let key = BundleKey {
            recipient,
            bundle_id: chunk.bundle_id,
        };

        if let Some(done) = self.completed.get(&key) {
            return handle_completed_duplicate(done, sender, &chunk);
        }

        let part_len = chunk.payload.len();
        let total_len_usize = usize::try_from(chunk.total_len).map_err(|_| {
            TransportError::InvalidEnvelope("bundle total_len overflows platform usize".into())
        })?;
        let total_chunks_usize = usize::try_from(chunk.total_chunks).map_err(|_| {
            TransportError::InvalidEnvelope("bundle total_chunks overflows platform usize".into())
        })?;

        if let Some(existing) = self.pending.get(&key) {
            if existing.sender != sender {
                return Err(TransportError::InvalidEnvelope(
                    "mixed senders for chunk bundle".into(),
                ));
            }
            if existing.root_blake3 != chunk.root_blake3 {
                return Err(TransportError::InvalidEnvelope(
                    "mixed BLAKE3 roots for chunk bundle".into(),
                ));
            }
            if existing.total_chunks != chunk.total_chunks || existing.total_len != chunk.total_len {
                return Err(TransportError::InvalidEnvelope(
                    "conflicting bundle dimensions for chunk".into(),
                ));
            }
            if let Some(existing_part) = existing.parts.get(&chunk.chunk_index) {
                if *existing_part == chunk.payload {
                    return Ok(None);
                }
                return Err(TransportError::InvalidEnvelope(
                    "conflicting duplicate chunk payload".into(),
                ));
            }

            let new_received_bytes = existing
                .received_bytes
                .checked_add(part_len)
                .ok_or_else(|| {
                    TransportError::InvalidEnvelope("bundle received byte count overflow".into())
                })?;
            let new_part_count = existing.parts.len().checked_add(1).ok_or_else(|| {
                TransportError::InvalidEnvelope("bundle part count overflow".into())
            })?;
            let remaining_parts = total_chunks_usize.saturating_sub(new_part_count);
            let min_total = new_received_bytes
                .checked_add(remaining_parts)
                .ok_or_else(|| {
                    TransportError::InvalidEnvelope("bundle minimum byte bound overflow".into())
                })?;
            if min_total > total_len_usize {
                return Err(TransportError::InvalidEnvelope(
                    "chunk payload exceeds declared bundle total_len".into(),
                ));
            }
        } else {
            let vault_bundle_count = self
                .pending
                .keys()
                .filter(|k| k.recipient == recipient)
                .count();
            if vault_bundle_count >= MAX_PENDING_BUNDLES_PER_VAULT {
                return Err(TransportError::InvalidEnvelope(format!(
                    "vault pending bundle count exceeded {MAX_PENDING_BUNDLES_PER_VAULT}"
                )));
            }
            let remaining_parts = total_chunks_usize.saturating_sub(1);
            let min_total = part_len.checked_add(remaining_parts).ok_or_else(|| {
                TransportError::InvalidEnvelope("bundle minimum byte bound overflow".into())
            })?;
            if min_total > total_len_usize {
                return Err(TransportError::InvalidEnvelope(
                    "initial chunk payload exceeds declared bundle total_len".into(),
                ));
            }
        }

        let current_vault_bytes = self.pending_bytes(&recipient);
        let new_vault_bytes = current_vault_bytes.checked_add(part_len).ok_or_else(|| {
            TransportError::InvalidEnvelope("vault pending byte counter overflow".into())
        })?;
        if new_vault_bytes > MAX_PENDING_BYTES_PER_VAULT {
            return Err(TransportError::InvalidEnvelope(format!(
                "vault pending chunk buffer exceeded {MAX_PENDING_BYTES_PER_VAULT} bytes"
            )));
        }

        self.vault_pending_bytes.insert(recipient, new_vault_bytes);

        let is_complete = match self.pending.get_mut(&key) {
            Some(bundle) => {
                bundle.received_bytes = bundle.received_bytes.saturating_add(part_len);
                bundle.parts.insert(chunk.chunk_index, chunk.payload);
                bundle.parts.len() == total_chunks_usize
            }
            None => {
                let mut parts = BTreeMap::new();
                parts.insert(chunk.chunk_index, chunk.payload);
                let complete = parts.len() == total_chunks_usize;
                self.pending.insert(
                    key,
                    PendingBundle {
                        sender,
                        total_chunks: chunk.total_chunks,
                        total_len: chunk.total_len,
                        root_blake3: chunk.root_blake3,
                        created_at: now,
                        received_bytes: part_len,
                        parts,
                    },
                );
                complete
            }
        };

        if !is_complete {
            return Ok(None);
        }

        let Some(bundle) = self.pending.remove(&key) else {
            return Err(TransportError::Other(
                "pending bundle missing during assembly".into(),
            ));
        };
        self.release_vault_bytes(&recipient, bundle.received_bytes);

        if bundle.received_bytes != total_len_usize {
            return Err(TransportError::InvalidEnvelope(
                "assembled chunk bytes do not match declared total_len".into(),
            ));
        }

        let mut assembled = Vec::with_capacity(total_len_usize);
        for idx in 0..bundle.total_chunks {
            let Some(part) = bundle.parts.get(&idx) else {
                return Err(TransportError::InvalidEnvelope(format!(
                    "missing chunk index {idx} during reassembly"
                )));
            };
            assembled.extend_from_slice(part);
        }

        if assembled.len() != total_len_usize {
            return Err(TransportError::InvalidEnvelope(
                "assembled byte length mismatch".into(),
            ));
        }

        let actual_root = compute_bundle_root(&assembled);
        if actual_root != bundle.root_blake3 {
            return Err(TransportError::InvalidEnvelope(
                "assembled bundle BLAKE3 root mismatch".into(),
            ));
        }

        self.record_completed(
            key,
            CompletedBundle {
                sender: bundle.sender,
                total_chunks: bundle.total_chunks,
                total_len: bundle.total_len,
                root_blake3: bundle.root_blake3,
            },
        );

        Ok(Some(assembled))
    }

    fn release_vault_bytes(&mut self, recipient: &[u8; 32], bytes: usize) {
        if let Some(entry) = self.vault_pending_bytes.get_mut(recipient) {
            *entry = entry.saturating_sub(bytes);
            if *entry == 0 {
                self.vault_pending_bytes.remove(recipient);
            }
        }
    }

    fn record_completed(&mut self, key: BundleKey, meta: CompletedBundle) {
        if self.completed.insert(key, meta).is_none() {
            self.completed_order.push_back(key);
            while self.completed_order.len() > MAX_COMPLETED_BUNDLES {
                if let Some(evicted) = self.completed_order.pop_front() {
                    self.completed.remove(&evicted);
                }
            }
        }
    }
}

fn handle_completed_duplicate(
    done: &CompletedBundle,
    sender: [u8; 32],
    chunk: &Chunk,
) -> Result<Option<Vec<u8>>, TransportError> {
    if done.sender != sender {
        return Err(TransportError::InvalidEnvelope(
            "mixed senders for completed chunk bundle".into(),
        ));
    }
    if done.root_blake3 != chunk.root_blake3 {
        return Err(TransportError::InvalidEnvelope(
            "mixed BLAKE3 roots for completed chunk bundle".into(),
        ));
    }
    if done.total_chunks != chunk.total_chunks || done.total_len != chunk.total_len {
        return Err(TransportError::InvalidEnvelope(
            "conflicting metadata for completed chunk bundle".into(),
        ));
    }
    Ok(None)
}

fn validate_chunk_fields(chunk: &Chunk) -> Result<(), TransportError> {
    if chunk.version != CHUNK_RECORD_VERSION {
        return Err(TransportError::InvalidEnvelope(format!(
            "unsupported chunk version: {}",
            chunk.version
        )));
    }
    if chunk.total_chunks == 0 {
        return Err(TransportError::InvalidEnvelope(
            "chunk total_chunks must be greater than zero".into(),
        ));
    }
    if chunk.total_len == 0 {
        return Err(TransportError::InvalidEnvelope(
            "chunk total_len must be greater than zero".into(),
        ));
    }
    let total_len_usize = usize::try_from(chunk.total_len).map_err(|_| {
        TransportError::InvalidEnvelope("chunk total_len overflows platform usize".into())
    })?;
    if total_len_usize > MAX_SEALED_FRAME_BYTES {
        return Err(TransportError::InvalidEnvelope(format!(
            "chunk total_len ({total_len_usize}) exceeds {MAX_SEALED_FRAME_BYTES}"
        )));
    }
    let total_chunks_usize = usize::try_from(chunk.total_chunks).map_err(|_| {
        TransportError::InvalidEnvelope("chunk total_chunks overflows platform usize".into())
    })?;
    if chunk.chunk_index >= chunk.total_chunks {
        return Err(TransportError::InvalidEnvelope(format!(
            "chunk_index {} out of bounds for total_chunks {}",
            chunk.chunk_index, chunk.total_chunks
        )));
    }
    if chunk.payload.is_empty() {
        return Err(TransportError::InvalidEnvelope(
            "chunk payload must not be empty".into(),
        ));
    }
    if chunk.payload.len() > total_len_usize {
        return Err(TransportError::InvalidEnvelope(
            "chunk payload length exceeds declared total_len".into(),
        ));
    }
    if total_chunks_usize > total_len_usize {
        return Err(TransportError::InvalidEnvelope(
            "chunk total_chunks exceeds declared total_len".into(),
        ));
    }
    if chunk.total_chunks == 1 && chunk.payload.len() != total_len_usize {
        return Err(TransportError::InvalidEnvelope(
            "single-chunk bundle payload length does not equal total_len".into(),
        ));
    }
    Ok(())
}

fn probe_relay_event_bytes(
    probe_sender: &MailboxKeys,
    probe_recipient: [u8; 32],
    frame_len: usize,
    chunk_bytes: usize,
    now: u64,
    options: WrapOptions,
) -> Result<usize, TransportError> {
    if chunk_bytes == 0 {
        return Err(TransportError::InvalidEnvelope(
            "chunk_bytes must be greater than zero".into(),
        ));
    }
    let total_len = u32::try_from(frame_len).map_err(|_| {
        TransportError::InvalidEnvelope("frame_len not representable as u32".into())
    })?;
    let total_chunks_usize = frame_len.div_ceil(chunk_bytes);
    let total_chunks = u32::try_from(total_chunks_usize).map_err(|_| {
        TransportError::InvalidEnvelope("chunk count not representable as u32".into())
    })?;
    let max_index = total_chunks.saturating_sub(1);
    let sample_len = chunk_bytes.min(frame_len);

    // Use the largest chunk_index so CBOR integer encoding is worst-case for this layout.
    let probe_chunk = Chunk {
        version: CHUNK_RECORD_VERSION,
        bundle_id: [0xAA; 32],
        chunk_index: max_index,
        total_chunks,
        total_len,
        root_blake3: [0xBB; 32],
        payload: vec![0x55; sample_len],
    };
    let gift = wrap_chunk_with_options(probe_sender, probe_recipient, &probe_chunk, now, options)?;
    Ok(relay_event_message_bytes(&gift))
}

mod serde_bytes_32 {
    use std::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    pub(super) fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FixedBytesVisitor;

        impl Visitor<'_> for FixedBytesVisitor {
            type Value = [u8; 32];

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 32-byte CBOR byte string")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"32 bytes"))
            }
        }

        deserializer.deserialize_bytes(FixedBytesVisitor)
    }
}

mod serde_bytes_vec {
    use std::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    use super::MAX_SEALED_FRAME_BYTES;

    pub(super) fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct VecBytesVisitor;

        impl Visitor<'_> for VecBytesVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded CBOR byte string")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v.len() > MAX_SEALED_FRAME_BYTES {
                    return Err(E::invalid_length(v.len(), &"<= MAX_SEALED_FRAME_BYTES"));
                }
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                if v.len() > MAX_SEALED_FRAME_BYTES {
                    return Err(E::invalid_length(v.len(), &"<= MAX_SEALED_FRAME_BYTES"));
                }
                Ok(v)
            }
        }

        deserializer.deserialize_byte_buf(VecBytesVisitor)
    }
}
