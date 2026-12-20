use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::error::TransitionError;
pub use crate::hybrid::{
    DeliveryMode, HybridAgreement, HybridSelection, HybridState, OutputSnapshot, TerminalHandoff,
    View,
};

/// 32-byte unique vault identifier derived from `room_seed`.
pub type VaultId = [u8; 32];
/// 32-byte deterministic proposal identifier.
pub type ProposalId = [u8; 32];
/// 32-byte canonical frame digest used for deduplication (`INV-IDEMPOTENT-FSM`).
pub type MsgId = [u8; 32];

/// Canonical zero-based member seat index assigned when the roster locks (`0..N`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct MemberIndex(pub u16);

impl fmt::Display for MemberIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Member({})", self.0)
    }
}

/// Target Monero network for the vault.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum Network {
    Mainnet,
    Stagenet,
    Testnet,
}

impl Network {
    /// Returns the lowercase canonical network name used in invite URIs.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Stagenet => "stagenet",
            Self::Testnet => "testnet",
        }
    }

    /// Returns the compact numeric network tag used in Bech32m invites.
    pub fn as_u8(&self) -> u8 {
        match self {
            Self::Mainnet => 0,
            Self::Stagenet => 1,
            Self::Testnet => 2,
        }
    }

    /// Parses a compact numeric network tag.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Mainnet),
            1 => Some(Self::Stagenet),
            2 => Some(Self::Testnet),
            _ => None,
        }
    }

    /// Parses a lowercase network name (`mainnet`, `stagenet`, `testnet`).
    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "mainnet" => Some(Self::Mainnet),
            "stagenet" => Some(Self::Stagenet),
            "testnet" => Some(Self::Testnet),
            _ => None,
        }
    }
}

/// 64-byte Ed25519 signature serialized strictly as a CBOR byte string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureBytes(pub [u8; 64]);

impl Serialize for SignatureBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for SignatureBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SigVisitor;

        impl<'de> de::Visitor<'de> for SigVisitor {
            type Value = SignatureBytes;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a 64-byte CBOR byte string")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let arr: [u8; 64] = v
                    .try_into()
                    .map_err(|_| E::invalid_length(v.len(), &self))?;
                Ok(SignatureBytes(arr))
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                self.visit_bytes(&v)
            }
        }

        deserializer.deserialize_bytes(SigVisitor)
    }
}

/// Public identity keys for one vault participant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MemberPublicKeys {
    pub sig_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub nostr_pk: [u8; 32],
}

/// Pinned member entry in the locked vault roster.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RosterMember {
    pub index: MemberIndex,
    pub sig_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub nostr_pk: [u8; 32],
    pub alias: String,
}

/// Unindexed join candidate recorded during Phase I `Joining` before canonical sorting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinCandidate {
    pub sig_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub nostr_pk: [u8; 32],
    pub alias: String,
}

/// Canonical spend intent embedded in `ProposalCreated` and pinned by `verified_intent_hash`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalSpendIntent {
    pub recipients: Vec<(String, u64)>,
    pub fee: u64,
    pub change_address: String,
    pub change_amount: u64,
    pub unlock_time: u64,
    #[serde(deserialize_with = "crate::hybrid::distinct_signers")]
    pub eligible_signers: BTreeSet<MemberIndex>,
    pub encrypted_memo: Vec<u8>,
}

impl CanonicalSpendIntent {
    /// Returns a copy with `recipients` sorted lexicographically by `(address, amount)`.
    pub fn canonicalized(mut self) -> Self {
        self.recipients.sort();
        self
    }
}

/// Ground-truth summary extracted by a local `WalletBackend::describe_multisig_tx` call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTransferSummary {
    pub recipients: Vec<(String, u64)>,
    pub change_address: String,
    pub change_amount: u64,
    pub fee: u64,
    pub unlock_time: u64,
    pub amount_in: u64,
    pub dummy_outputs: u32,
    pub payment_id: String,
}

/// Durable local approval commitment pinned to `verified_intent_hash`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalApprovalIntent {
    pub vault_id: VaultId,
    pub epoch: u64,
    pub proposal_id: ProposalId,
    pub verified_intent_hash: [u8; 32],
    pub approved_at_ms: u64,
}

/// Sequential signing baton checkpoint carrying the wrapped `multisig_txset`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatonCheckpoint {
    pub step: u16,
    pub signers: Vec<MemberIndex>,
    pub txset_hex: String,
    pub assigned_next: Option<(MemberIndex, u64)>,
    pub emitted_at_ms: u64,
}

/// Inner protocol frame before Ed25519 signing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedConclaveFrame {
    pub version: u8,
    pub vault_id: VaultId,
    pub epoch: u64,
    pub seq_hint: u64,
    pub created_at_ms: u64,
    pub sender_sig_pk: [u8; 32],
    pub payload: FramePayload,
}

/// Signed inner protocol frame transported over Nostr NIP-59 or air-gapped `.cvmsg`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConclaveFrame {
    pub version: u8,
    pub vault_id: VaultId,
    pub epoch: u64,
    pub seq_hint: u64,
    pub created_at_ms: u64,
    pub sender_sig_pk: [u8; 32],
    pub payload: FramePayload,
    pub signature: SignatureBytes,
}

impl ConclaveFrame {
    /// Extracts the unsigned portion of this frame for signature digest verification.
    pub fn to_unsigned(&self) -> UnsignedConclaveFrame {
        UnsignedConclaveFrame {
            version: self.version,
            vault_id: self.vault_id,
            epoch: self.epoch,
            seq_hint: self.seq_hint,
            created_at_ms: self.created_at_ms,
            sender_sig_pk: self.sender_sig_pk,
            payload: self.payload.clone(),
        }
    }
}

/// Strongly-typed protocol message variants carried inside `ConclaveFrame`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FramePayload {
    JoinRequest {
        member_sig_pk: [u8; 32],
        member_x25519_pk: [u8; 32],
        member_nostr_pk: [u8; 32],
        alias: String,
        join_auth_mac: [u8; 32],
    },
    OfflineJoin {
        revision: u16,
        member_sig_pk: [u8; 32],
        member_x25519_pk: [u8; 32],
        member_nostr_pk: [u8; 32],
        alias: String,
        join_auth_mac: [u8; 32],
    },
    HybridAgreement(HybridAgreement),
    Receipt {
        recipient: [u8; 32],
        accepted: Vec<MsgId>,
    },
    RosterCommit {
        roster_hash: [u8; 32],
        members: Vec<RosterMember>,
    },
    KexPayload {
        round: u8,
        multisig_info: String,
    },
    VaultReadyAttestation {
        kex_rounds_completed: u8,
        address_blake3: [u8; 32],
    },
    OutputSnapshot(OutputSnapshot),
    OutputAttestation(View),
    ViewSync {
        view: View,
        info_hex: String,
    },
    SyncInfo {
        wallet_height: u64,
        info_hash: [u8; 32],
        info_hex: String,
    },
    ProposalCreated {
        proposal_id: ProposalId,
        proposer: MemberIndex,
        intent: CanonicalSpendIntent,
        verified_intent_hash: [u8; 32],
        initial_baton: BatonCheckpoint,
    },
    HybridProposalCreated {
        proposal_id: ProposalId,
        proposer: MemberIndex,
        intent: CanonicalSpendIntent,
        verified_intent_hash: [u8; 32],
        initial_baton: BatonCheckpoint,
        selection: HybridSelection,
    },
    ApprovalSignal {
        proposal_id: ProposalId,
        approver: MemberIndex,
        verified_intent_hash: [u8; 32],
    },
    RejectionSignal {
        proposal_id: ProposalId,
        rejector: MemberIndex,
        reason: String,
    },
    ProposalCancelled {
        proposal_id: ProposalId,
    },
    BatonCheckpointMsg {
        proposal_id: ProposalId,
        checkpoint: BatonCheckpoint,
    },
    TxSubmitted {
        proposal_id: ProposalId,
        signers: Vec<MemberIndex>,
        tx_hashes: Vec<String>,
    },
    TerminalHandoff(TerminalHandoff),
}

/// Timing and grace-window parameters governing baton scheduling and sync collection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultConfig {
    pub baton_lease_secs: u64,
    pub baton_fallback_slot_secs: u64,
    pub clock_skew_guard_secs: u64,
    pub sync_collect_grace_ms: u64,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            baton_lease_secs: 120,
            baton_fallback_slot_secs: 60,
            clock_skew_guard_secs: 10,
            sync_collect_grace_ms: 3_000,
        }
    }
}

/// Terminal fault reason halting a vault permanently.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultReason {
    AddressDivergence {
        expected: [u8; 32],
        observed: [u8; 32],
        from: MemberIndex,
    },
    ProtocolViolation(String),
}

/// Record of a proposal rejected by local `describe_transfer` verification (`INV-ZERO-TRUST-VERIFY`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedProposal {
    pub proposal_id: ProposalId,
    pub proposer: MemberIndex,
    pub reason: String,
}

/// Proposal awaiting local `WalletBackend::describe_multisig_tx` verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingProposal {
    pub proposal_id: ProposalId,
    pub proposer: MemberIndex,
    pub intent: CanonicalSpendIntent,
    pub verified_intent_hash: [u8; 32],
    pub initial_baton: BatonCheckpoint,
}

/// Verified spend proposal active within an epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveProposal {
    pub proposal_id: ProposalId,
    pub proposer: MemberIndex,
    pub intent: CanonicalSpendIntent,
    pub verified_intent_hash: [u8; 32],
    pub baton: BatonCheckpoint,
    pub approvals: BTreeSet<MemberIndex>,
    pub rejections: BTreeMap<MemberIndex, String>,
}

/// Sub-state within an `Active` spend epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EpochSubState {
    Syncing,
    Ready,
    Proposed {
        active: ActiveProposal,
        competing: Vec<ActiveProposal>,
    },
    Signing {
        active: ActiveProposal,
    },
}

/// Top-level lifecycle phase of a Conclave vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum VaultPhase {
    Joining,
    RosterLocking,
    KexRound { round: u8 },
    VerifyingAddress,
    Active { epoch: u64, substate: EpochSubState },
    Faulted(FaultReason),
}

/// Buffered out-of-order frame waiting for a future KEX round or spend epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingFutureFrame {
    pub frame: ConclaveFrame,
    pub raw_len: usize,
}

/// Outcome of a wallet KEX call (`prepare_multisig`, `make_multisig`, `exchange_multisig_keys`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletKexOutput {
    pub ready: bool,
    pub next_multisig_info: Option<String>,
}

/// Complete serializable snapshot of a local Conclave vault state machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultState {
    #[serde(default)]
    pub hybrid: HybridState,
    pub vault_id: VaultId,
    pub network: Network,
    pub threshold_m: u16,
    pub total_n: u16,
    pub created_at_ms: u64,
    pub config: VaultConfig,
    pub local_keys: MemberPublicKeys,
    pub local_alias: String,
    pub local_index: Option<MemberIndex>,
    pub phase: VaultPhase,
    pub pinned_roster: bool,
    pub roster_hash: Option<[u8; 32]>,
    pub members: Vec<RosterMember>,
    pub join_candidates: BTreeMap<[u8; 32], JoinCandidate>,
    pub roster_commits: BTreeMap<MemberIndex, [u8; 32]>,
    pub kex_payloads: BTreeMap<u8, BTreeMap<MemberIndex, String>>,
    pub kex_local_sent_round: u8,
    /// Terminal KEX address commitment until the independent wallet query succeeds.
    #[serde(default)]
    pub expected_address_hash: Option<[u8; 32]>,
    pub local_address_blake3: Option<[u8; 32]>,
    pub vault_primary_address: Option<String>,
    pub address_attestations: BTreeMap<MemberIndex, [u8; 32]>,
    /// Latest per-peer exports in this sync round, kept in the encrypted snapshot.
    #[serde(default)]
    pub sync_exports: BTreeMap<MemberIndex, String>,
    pub synced_peers: BTreeMap<MemberIndex, [u8; 32]>,
    #[serde(default)]
    pub pending_sync_imports: BTreeMap<MemberIndex, [u8; 32]>,
    pub sync_grace_started_ms: Option<u64>,
    pub wallet_height: u64,
    pub pending_proposals: BTreeMap<ProposalId, PendingProposal>,
    pub quarantined_proposals: Vec<QuarantinedProposal>,
    pub exhausted_signers: BTreeSet<MemberIndex>,
    pub local_approval: Option<LocalApprovalIntent>,
    pub pending_propose_memo: Option<Vec<u8>>,
    #[serde(default)]
    pub pending_propose_eligible: Option<BTreeSet<MemberIndex>>,
    #[serde(default)]
    pub pending_baton_verify: Option<(ProposalId, u16)>,
    #[serde(default)]
    pub superseded_verifications: BTreeSet<(ProposalId, u16)>,
    #[serde(default)]
    pub tampered_baton_checkpoints: BTreeSet<(ProposalId, u16)>,
    pub signed_epochs: BTreeSet<u64>,
    pub applied_frames: BTreeSet<MsgId>,
    pub pending_future_frames: BTreeMap<[u8; 32], Vec<PendingFutureFrame>>,
}

/// Explicit inputs fed into the deterministic `step()` transition function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum VaultInput {
    InboundFrame {
        frame: ConclaveFrame,
        raw_len: usize,
        join_auth_verified: bool,
    },
    Wallet(WalletEvent),
    Command(UserCommand),
    Tick,
}

/// Local operator commands issued via CLI or Web UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserCommand {
    Propose {
        destinations: Vec<(String, u64)>,
        memo: Vec<u8>,
    },
    /// The M−1 peers, kept raw until duplicate and self checks.
    ProposeHybrid {
        destinations: Vec<(String, u64)>,
        memo: Vec<u8>,
        signers: Vec<MemberIndex>,
    },
    Sweep {
        address: String,
    },
    Approve {
        proposal_id: ProposalId,
    },
    Reject {
        proposal_id: ProposalId,
        reason: String,
    },
    CancelProposal {
        proposal_id: ProposalId,
    },
}

/// Wallet RPC callback events delivered back into the FSM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalletEvent {
    KexStepCompleted {
        round: u8,
        output: WalletKexOutput,
    },
    AddressQueried {
        primary_address: String,
        address_blake3: [u8; 32],
    },
    OutputObserved {
        fingerprint: [u8; 32],
        outputs: Option<Vec<u8>>,
    },
    OutputConfirmed {
        view: View,
        fingerprint: [u8; 32],
    },
    SyncInfoExported {
        wallet_height: u64,
        info_hash: [u8; 32],
        info_hex: String,
    },
    ViewSyncImported {
        view: View,
        n_outputs: u64,
        owned_outputs: u64,
    },
    SyncInfoImported {
        sender: MemberIndex,
        info_hash: [u8; 32],
        n_outputs: u64,
    },
    NewOutputsDetected {
        wallet_height: u64,
    },
    TxConstructed {
        txset_hex: String,
        summary: VerifiedTransferSummary,
        verified_intent_hash: [u8; 32],
    },
    TransferVerified {
        proposal_id: ProposalId,
        step: u16,
        txset_hex: String,
        summary: VerifiedTransferSummary,
    },
    TransferVerificationFailed {
        proposal_id: ProposalId,
        step: u16,
        reason: String,
    },
    MultisigSigned {
        proposal_id: ProposalId,
        step: u16,
        new_txset_hex: String,
        tx_hashes: Vec<String>,
    },
    MultisigSubmitted {
        proposal_id: ProposalId,
        tx_hashes: Vec<String>,
    },
}

/// Declarative side-effects requested by the pure FSM for execution by the imperative shell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    PersistState,
    PublishFrame {
        epoch: u64,
        payload: FramePayload,
    },
    CallWalletPrepareMultisig,
    CallWalletMakeMultisig {
        threshold: u16,
        peer_infos: Vec<String>,
    },
    CallWalletExchangeMultisigKeys {
        peer_infos: Vec<String>,
    },
    CallWalletQueryAddress,
    ConfirmOutputs(View),
    CallWalletExportSyncInfo,
    ImportViewSync(View),
    CallWalletImportSyncInfo {
        sender: MemberIndex,
        info_hash: [u8; 32],
        info_hex: String,
    },
    RecordSignOnceAndConstructTx {
        epoch: u64,
        destinations: Vec<(String, u64)>,
    },
    RecordSignOnceAndSweep {
        epoch: u64,
        address: String,
    },
    CallWalletDescribeTransfer {
        proposal_id: ProposalId,
        step: u16,
        txset_hex: String,
        expected_intent: CanonicalSpendIntent,
        expected_intent_hash: [u8; 32],
    },
    PersistLocalApproval(LocalApprovalIntent),
    RecordSignOnceAndSignMultisig {
        epoch: u64,
        proposal_id: ProposalId,
        step: u16,
        txset_hex: String,
        verified_intent_hash: [u8; 32],
    },
    CallWalletSubmitMultisig {
        epoch: u64,
        proposal_id: ProposalId,
        signed_txset_hex: String,
    },
    StashDraftProposal(CanonicalSpendIntent),
    EmitAuditEvent {
        kind: AuditEventKind,
    },
    NotifyUser(String),
}

/// Structured audit events appended to the local hash-chained audit log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditEventKind {
    VaultCreated,
    RosterLocked {
        roster_hash: [u8; 32],
    },
    VaultActivated {
        address_blake3: [u8; 32],
    },
    AddressDivergenceDetected {
        expected: [u8; 32],
        observed: [u8; 32],
        from: MemberIndex,
    },
    ProposalCreated {
        epoch: u64,
        proposal_id: ProposalId,
        proposer: MemberIndex,
    },
    ProposalQuarantined {
        epoch: u64,
        proposal_id: ProposalId,
        proposer: MemberIndex,
        reason: String,
    },
    ApprovalRecorded {
        epoch: u64,
        proposal_id: ProposalId,
        approver: MemberIndex,
    },
    BatonTamperingDetected {
        epoch: u64,
        proposal_id: ProposalId,
        step: u16,
        reason: String,
    },
    SignedBatonStep {
        epoch: u64,
        proposal_id: ProposalId,
        step: u16,
    },
    TxSubmitted {
        epoch: u64,
        proposal_id: ProposalId,
        tx_hashes: Vec<String>,
    },
    EpochAborted {
        epoch: u64,
        reason: String,
    },
    DkgRoundCompleted {
        round: u8,
    },
    KeyImagesImported {
        epoch: u64,
        sender: MemberIndex,
        info_hash: [u8; 32],
        n_outputs: u64,
    },
    ViewKeyImagesImported {
        view: View,
        n_outputs: u64,
    },
    IntentVerified {
        epoch: u64,
        proposal_id: ProposalId,
        step: u16,
        verified_intent_hash: [u8; 32],
    },
}

fn canonicalize_value(value: ciborium::Value) -> Result<ciborium::Value, TransitionError> {
    use ciborium::Value;
    match value {
        Value::Array(items) => {
            let canonical_items = items
                .into_iter()
                .map(canonicalize_value)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Value::Array(canonical_items))
        }
        Value::Tag(tag, inner) => {
            let canonical_inner = canonicalize_value(*inner)?;
            Ok(Value::Tag(tag, Box::new(canonical_inner)))
        }
        Value::Map(entries) => {
            let mut encoded_entries = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let ck = canonicalize_value(k)?;
                let cv = canonicalize_value(v)?;
                let mut key_bytes = Vec::new();
                ciborium::ser::into_writer(&ck, &mut key_bytes)
                    .map_err(|e| TransitionError::Serialization(e.to_string()))?;
                encoded_entries.push((key_bytes, ck, cv));
            }
            // RFC 8949 Section 4.2.3 / RFC 7049 Section 3.9 deterministic map key order:
            // shorter encoded key first, then bytewise lexicographical comparison.
            encoded_entries
                .sort_by(|(ka, _, _), (kb, _, _)| ka.len().cmp(&kb.len()).then_with(|| ka.cmp(kb)));
            let sorted = encoded_entries
                .into_iter()
                .map(|(_, ck, cv)| (ck, cv))
                .collect();
            Ok(Value::Map(sorted))
        }
        other => Ok(other),
    }
}

/// Serializes any `Serialize` value into deterministic RFC 8949 canonical CBOR bytes.
pub fn canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, TransitionError> {
    let val = ciborium::Value::serialized(value)
        .map_err(|e| TransitionError::Serialization(e.to_string()))?;
    let canonical = canonicalize_value(val)?;
    let mut out = Vec::new();
    ciborium::ser::into_writer(&canonical, &mut out)
        .map_err(|e| TransitionError::Serialization(e.to_string()))?;
    Ok(out)
}

/// Computes the domain-separated `conclave.roster.v1` hash over vault parameters and sorted members.
pub fn compute_roster_hash(
    vault_id: &VaultId,
    network: Network,
    threshold_m: u16,
    total_n: u16,
    sorted_members: &[RosterMember],
) -> Result<[u8; 32], TransitionError> {
    let members_cbor = canonical_cbor(&sorted_members)?;
    let mut hasher = blake3::Hasher::new_derive_key("conclave.roster.v1");
    hasher.update(vault_id);
    hasher.update(&[network.as_u8()]);
    hasher.update(&threshold_m.to_be_bytes());
    hasher.update(&total_n.to_be_bytes());
    hasher.update(&members_cbor);
    Ok(hasher.finalize().into())
}

/// Computes the order-independent `conclave.intent.v1` hash over verified transfer fields.
pub fn compute_verified_intent_hash(
    vault_id: &VaultId,
    epoch: u64,
    summary: &VerifiedTransferSummary,
) -> Result<[u8; 32], TransitionError> {
    let mut recipients = summary.recipients.clone();
    recipients.sort();
    let tuple = (
        recipients,
        summary.fee,
        &summary.change_address,
        summary.change_amount,
        summary.unlock_time,
    );
    let encoded = canonical_cbor(&tuple)?;
    let mut hasher = blake3::Hasher::new_derive_key("conclave.intent.v1");
    hasher.update(vault_id);
    hasher.update(&epoch.to_be_bytes());
    hasher.update(&encoded);
    Ok(hasher.finalize().into())
}

/// Computes the deterministic `conclave.proposal.v1` proposal identifier.
pub fn compute_proposal_id(
    vault_id: &VaultId,
    epoch: u64,
    proposer: MemberIndex,
    verified_intent_hash: &[u8; 32],
    created_at_ms: u64,
) -> ProposalId {
    let mut hasher = blake3::Hasher::new_derive_key("conclave.proposal.v1");
    hasher.update(vault_id);
    hasher.update(&epoch.to_be_bytes());
    hasher.update(&proposer.0.to_be_bytes());
    hasher.update(verified_intent_hash);
    hasher.update(&created_at_ms.to_be_bytes());
    hasher.finalize().into()
}

/// Computes the `conclave.frame-sig.v1` digest signed by the sender's Ed25519 key.
pub fn compute_frame_sig_digest(
    unsigned: &UnsignedConclaveFrame,
) -> Result<[u8; 32], TransitionError> {
    let encoded = canonical_cbor(unsigned)?;
    let mut hasher = blake3::Hasher::new_derive_key("conclave.frame-sig.v1");
    hasher.update(&encoded);
    Ok(hasher.finalize().into())
}

/// Computes the canonical `conclave.msg-id.v1` deduplication ID over the signed `ConclaveFrame`.
pub fn compute_msg_id(frame: &ConclaveFrame) -> Result<MsgId, TransitionError> {
    let encoded = canonical_cbor(frame)?;
    let mut hasher = blake3::Hasher::new_derive_key("conclave.msg-id.v1");
    hasher.update(&encoded);
    Ok(hasher.finalize().into())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn canonical_cbor_and_intent_hash_are_order_independent_for_recipients() {
        let vault_id = [0x11u8; 32];
        let s1 = VerifiedTransferSummary {
            recipients: vec![("4AddrB".into(), 200), ("4AddrA".into(), 100)],
            change_address: "4Vault".into(),
            change_amount: 50,
            fee: 10,
            unlock_time: 0,
            amount_in: 360,
            dummy_outputs: 0,
            payment_id: String::new(),
        };
        let s2 = VerifiedTransferSummary {
            recipients: vec![("4AddrA".into(), 100), ("4AddrB".into(), 200)],
            ..s1.clone()
        };
        let h1 = compute_verified_intent_hash(&vault_id, 1, &s1).unwrap();
        let h2 = compute_verified_intent_hash(&vault_id, 1, &s2).unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn signature_bytes_cbor_roundtrip_and_domain_separation() {
        let sig = SignatureBytes([0xAB; 64]);
        let bytes = canonical_cbor(&sig).unwrap();
        let decoded: SignatureBytes = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(sig, decoded);
        // 64-byte CBOR byte string: major type 2 + additional info 24 + len 64 = 2 + 64 = 66 bytes.
        assert_eq!(bytes.len(), 66);

        let vault_id = [0x22u8; 32];
        let mut eligible = BTreeSet::new();
        eligible.insert(MemberIndex(0));
        let pid1 = compute_proposal_id(&vault_id, 1, MemberIndex(0), &[0x33; 32], 1_000);
        let pid2 = compute_proposal_id(&vault_id, 2, MemberIndex(0), &[0x33; 32], 1_000);
        assert_ne!(pid1, pid2);
        assert_ne!(pid1, [0x33; 32]);
    }

    #[test]
    fn canonical_cbor_sorts_nested_map_keys_deterministically() {
        use ciborium::Value;
        let m1 = Value::Map(vec![
            (Value::Text("bb".into()), Value::Integer(2.into())),
            (Value::Text("a".into()), Value::Integer(1.into())),
            (
                Value::Text("c".into()),
                Value::Map(vec![
                    (Value::Text("z".into()), Value::Integer(9.into())),
                    (Value::Text("aa".into()), Value::Integer(8.into())),
                ]),
            ),
        ]);
        let m2 = Value::Map(vec![
            (
                Value::Text("c".into()),
                Value::Map(vec![
                    (Value::Text("aa".into()), Value::Integer(8.into())),
                    (Value::Text("z".into()), Value::Integer(9.into())),
                ]),
            ),
            (Value::Text("a".into()), Value::Integer(1.into())),
            (Value::Text("bb".into()), Value::Integer(2.into())),
        ]);
        assert_eq!(canonical_cbor(&m1).unwrap(), canonical_cbor(&m2).unwrap());
    }

    #[test]
    fn network_and_canonical_spend_intent_and_frame_hashes() {
        assert_eq!(Network::Mainnet.as_str(), "mainnet");
        assert_eq!(Network::Stagenet.as_str(), "stagenet");
        assert_eq!(Network::Testnet.as_str(), "testnet");
        assert_eq!(Network::from_str_name("mainnet"), Some(Network::Mainnet));
        assert_eq!(Network::from_str_name("stagenet"), Some(Network::Stagenet));
        assert_eq!(Network::from_str_name("testnet"), Some(Network::Testnet));
        assert_eq!(Network::from_str_name("regtest"), None);
        assert_eq!(
            Network::from_u8(Network::Mainnet.as_u8()),
            Some(Network::Mainnet)
        );
        assert_eq!(
            Network::from_u8(Network::Stagenet.as_u8()),
            Some(Network::Stagenet)
        );
        assert_eq!(
            Network::from_u8(Network::Testnet.as_u8()),
            Some(Network::Testnet)
        );

        let mut eligible = BTreeSet::new();
        eligible.insert(MemberIndex(0));
        let intent = CanonicalSpendIntent {
            recipients: vec![("4B".into(), 2), ("4A".into(), 1)],
            fee: 10,
            change_address: "4Change".into(),
            change_amount: 0,
            unlock_time: 0,
            eligible_signers: eligible,
            encrypted_memo: vec![],
        }
        .canonicalized();
        assert_eq!(intent.recipients, vec![("4A".into(), 1), ("4B".into(), 2)]);

        let unsigned = UnsignedConclaveFrame {
            version: 1,
            vault_id: [0x11; 32],
            epoch: 0,
            seq_hint: 1,
            created_at_ms: 42,
            sender_sig_pk: [0x22; 32],
            payload: FramePayload::ProposalCancelled {
                proposal_id: [0x33; 32],
            },
        };
        let sig_digest = compute_frame_sig_digest(&unsigned).unwrap();
        let frame = ConclaveFrame {
            version: unsigned.version,
            vault_id: unsigned.vault_id,
            epoch: unsigned.epoch,
            seq_hint: unsigned.seq_hint,
            created_at_ms: unsigned.created_at_ms,
            sender_sig_pk: unsigned.sender_sig_pk,
            payload: unsigned.payload,
            signature: SignatureBytes([0x44; 64]),
        };
        let msg_id = compute_msg_id(&frame).unwrap();
        assert_ne!(sig_digest, msg_id);

        let members = vec![RosterMember {
            index: MemberIndex(0),
            sig_pk: [0x01; 32],
            x25519_pk: [0x02; 32],
            nostr_pk: [0x03; 32],
            alias: "alice".into(),
        }];
        let rh1 = compute_roster_hash(&[0x11; 32], Network::Mainnet, 2, 3, &members).unwrap();
        let rh2 = compute_roster_hash(&[0x11; 32], Network::Testnet, 2, 3, &members).unwrap();
        assert_ne!(rh1, rh2);
    }

    #[test]
    fn signature_bytes_rejects_wrong_length() {
        let short = ciborium::Value::Bytes(vec![0u8; 63]);
        let bytes = canonical_cbor(&short).unwrap();
        let res: Result<SignatureBytes, _> = ciborium::from_reader(bytes.as_slice());
        assert!(res.is_err());
    }
}
