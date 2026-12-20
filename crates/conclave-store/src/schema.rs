use std::fmt;

use conclave_core::types::{AuditEventKind, ProposalId, View, canonical_cbor};
use redb::TableDefinition;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::StoreError;

/// Encrypted per-vault secret material (`room_seed`, `member_master_secret`, `wallet_password`).
pub const VAULT_SECRETS: TableDefinition<'static, &'static str, &'static [u8]> =
    TableDefinition::new("vault_secrets");

/// Authoritative latest serialized `conclave-core` `VaultState` snapshot (key `0u8`).
pub const FSM_SNAPSHOT: TableDefinition<'static, u8, &'static [u8]> =
    TableDefinition::new("fsm_snapshot");

/// Two-phase `INV-SIGN-ONCE` epoch guard mapping `epoch -> AEAD(SignOnceRecord)`.
pub const SIGN_ONCE_GUARD: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("sign_once_guard");

/// Durable local approval commitments mapping `(epoch, proposal_id) -> AEAD(LocalApprovalIntent)`.
pub const APPROVAL_INTENTS: TableDefinition<'static, (u64, &'static [u8; 32]), &'static [u8]> =
    TableDefinition::new("approval_intents");

/// Idempotency set mapping `msg_id -> applied_at_ms`.
pub const APPLIED_FRAMES: TableDefinition<'static, &'static [u8; 32], u64> =
    TableDefinition::new("applied_frames");

/// Outer Nostr event deduplication set mapping `nostr_event_id -> seen_at_secs`.
pub const SEEN_OUTER_EVENTS: TableDefinition<'static, &'static [u8; 32], u64> =
    TableDefinition::new("seen_outer_events");

/// Out-of-order frame buffer mapping `(epoch_or_round, msg_id) -> AEAD(ConclaveFrame)`.
pub const FUTURE_FRAMES: TableDefinition<'static, (u64, &'static [u8; 32]), &'static [u8]> =
    TableDefinition::new("future_frames");

/// Write-ahead outbound sealed-frame queue mapping `outbox_seq -> AEAD(OutboxEntry)`.
pub const OUTBOX: TableDefinition<'static, u64, &'static [u8]> = TableDefinition::new("outbox");

/// Blind hash of (direction, peer, identity) to encrypted delivery metadata.
pub const DELIVERY_INDEX: TableDefinition<'static, &'static [u8; 32], &'static [u8]> =
    TableDefinition::new("delivery_index");

/// Original sealed bytes, encrypted with the blind index and sequence as associated data.
pub const DELIVERY_FRAMES: TableDefinition<'static, &'static [u8; 32], &'static [u8]> =
    TableDefinition::new("delivery_frames");

/// Encrypted per-vault sequence and shared delivery byte counter, key 0.
pub const DELIVERY_USAGE: TableDefinition<'static, u8, &'static [u8]> =
    TableDefinition::new("delivery_usage");

/// Stashed proposals from lost concurrent tie-breaks mapping `draft_id -> AEAD(CanonicalSpendIntent)`.
pub const DRAFT_PROPOSALS: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("draft_proposals");

/// Tamper-evident hash-chained audit trail mapping `log_seq -> AEAD(AuditEntry)`.
pub const AUDIT_LOG: TableDefinition<'static, u64, &'static [u8]> =
    TableDefinition::new("audit_log");

/// Journaled coordinator effects awaiting reconciliation or completion mapping `effect_id -> AEAD(PendingEffectRecord)`.
pub const PENDING_EFFECTS: TableDefinition<'static, &'static [u8; 32], &'static [u8]> =
    TableDefinition::new("pending_effects");

/// Monotonic EOSE delivery watermarks mapping `blind_index(relay, mailbox) -> AEAD(RelayWatermarkRecord)`.
pub const RELAY_WATERMARKS: TableDefinition<'static, &'static [u8; 32], &'static [u8]> =
    TableDefinition::new("relay_watermarks");

/// Current schema version for encrypted [`PendingEffectRecord`] values.
pub const PENDING_EFFECT_RECORD_VERSION: u16 = 1;

/// Current schema version for encrypted [`RelayWatermarkRecord`] values.
pub const RELAY_WATERMARK_RECORD_VERSION: u16 = 1;

const AUDIT_ENTRY_DOMAIN: &str = "conclave.audit-entry.v1";
const PENDING_EFFECT_ID_DOMAIN: &str = "conclave.pending-effect.v1";

/// Encrypted-at-rest local vault secret material (`room_seed`, `member_master_secret`, `wallet_password`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultSecrets {
    pub room_seed: [u8; 32],
    pub member_master_secret: [u8; 32],
    pub wallet_password: String,
}

impl fmt::Debug for VaultSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSecrets")
            .field("room_seed", &"[REDACTED]")
            .field("member_master_secret", &"[REDACTED]")
            .field("wallet_password", &"[REDACTED]")
            .finish()
    }
}

/// Persistent two-phase WAL record upholding `INV-SIGN-ONCE` across wallet signing RPCs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignOnceRecord {
    PendingRpc {
        proposal_id: ProposalId,
        input_txset_hash: [u8; 32],
        started_at_ms: u64,
    },
    Completed {
        proposal_id: ProposalId,
        signed_txset_hex: String,
        tx_hashes: Vec<String>,
        completed_at_ms: u64,
    },
}

/// Write-ahead outbound queue record for sealed `ConclaveFrame`s awaiting transport delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub seq: u64,
    pub epoch: u64,
    pub recipient_nostr_pks: Vec<[u8; 32]>,
    pub sealed_frame: Vec<u8>,
    pub created_at_ms: u64,
}

/// Hash-chained local audit log record stored encrypted in [`AUDIT_LOG`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: AuditEventKind,
    pub prev_entry_blake3: [u8; 32],
    pub entry_blake3: [u8; 32],
}

/// Computes the domain-separated BLAKE3 digest linking an [`AuditEntry`] to `prev_entry_blake3`.
pub fn compute_audit_entry_hash(
    seq: u64,
    timestamp_ms: u64,
    kind: &AuditEventKind,
    prev_entry_blake3: &[u8; 32],
) -> Result<[u8; 32], StoreError> {
    let kind_cbor = canonical_cbor(kind).map_err(|e| StoreError::Serialization(e.to_string()))?;
    let kind_len =
        u64::try_from(kind_cbor.len()).map_err(|e| StoreError::Serialization(e.to_string()))?;
    let mut hasher = blake3::Hasher::new_derive_key(AUDIT_ENTRY_DOMAIN);
    hasher.update(&seq.to_be_bytes());
    hasher.update(&timestamp_ms.to_be_bytes());
    hasher.update(&kind_len.to_be_bytes());
    hasher.update(&kind_cbor);
    hasher.update(prev_entry_blake3);
    Ok(hasher.finalize().into())
}

/// Classification of an in-flight or uncertain coordinator effect journaled for crash reconciliation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PendingEffectKind {
    /// Wallet KEX RPC (`prepare_multisig`, `make_multisig`, or `exchange_multisig_keys`)
    /// whose outcome is uncertain across a crash or RPC timeout.
    Kex {
        round: u8,
        operation: String,
        payload: Vec<u8>,
    },
    /// Wallet `submit_multisig` RPC whose outcome is uncertain across a crash or RPC timeout.
    Submission {
        epoch: u64,
        proposal_id: ProposalId,
        signed_txset_hash: [u8; 32],
        payload: Vec<u8>,
    },
    /// Reconcile by reading the local fingerprint. Never issue the import again.
    OutputImport {
        prior: Option<View>,
        candidate: View,
    },
    /// Generic coordinator effect tracked for crash reconciliation.
    Custom {
        tag: String,
        epoch: Option<u64>,
        payload: Vec<u8>,
    },
}

/// Stable-ID pending effect journaled in [`PENDING_EFFECTS`] for crash recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingEffect {
    pub id: [u8; 32],
    pub kind: PendingEffectKind,
    pub created_at_ms: u64,
}

impl PendingEffect {
    /// Computes a deterministic domain-separated `[u8; 32]` ID from `kind`.
    pub fn compute_id(kind: &PendingEffectKind) -> Result<[u8; 32], StoreError> {
        let encoded = canonical_cbor(kind).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let mut hasher = blake3::Hasher::new_derive_key(PENDING_EFFECT_ID_DOMAIN);
        hasher.update(&encoded);
        Ok(hasher.finalize().into())
    }

    /// Constructs a [`PendingEffect`] with a deterministic stable ID derived from `kind`.
    pub fn new(kind: PendingEffectKind, created_at_ms: u64) -> Result<Self, StoreError> {
        let id = Self::compute_id(&kind)?;
        Ok(Self {
            id,
            kind,
            created_at_ms,
        })
    }
}

/// Versioned encrypted record stored in [`PENDING_EFFECTS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingEffectRecord {
    pub version: u16,
    pub effect: PendingEffect,
}

/// Versioned encrypted record stored in [`RELAY_WATERMARKS`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayWatermarkRecord {
    pub version: u16,
    pub relay: String,
    pub mailbox: [u8; 32],
    pub watermark_unix_secs: u64,
    pub updated_at_ms: u64,
}
