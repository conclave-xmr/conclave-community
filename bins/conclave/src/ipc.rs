use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use conclave_core::error::TransitionError;
use conclave_core::types::{FaultReason, Network, ProposalId, VaultId};
use conclave_store::error::StoreError;
use conclave_transport::tor::{TorMode, TransportStatus};
use conclave_transport::traits::TransportError;
use conclave_wallet::backend::WalletError;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::effects::AppError;

/// Current wire protocol version for local `daemon.sock` JSON IPC envelopes.
pub const IPC_PROTOCOL_VERSION: u16 = 1;

/// Maximum permitted IPC request payload size in bytes (`1 MiB`).
pub const MAX_IPC_FRAME_BYTES: usize = 1_048_576;

/// Unix domain socket filename inside the private data directory.
pub const DAEMON_SOCK_FILENAME: &str = "daemon.sock";

/// Typed IPC error categories aligned with CLI exit codes 1–4 (`specs/07-cli-web-and-airgap.md` §1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    /// General operational, I/O, or internal error (exit code 1).
    Operational,
    /// Invalid CLI arguments, malformed input, or unknown/ambiguous identifier (exit code 1).
    InvalidInput,
    /// Security or verification failure (`TransferVerifier`, `AddressDivergence`, crypto, audit) (exit code 2).
    SecurityVerification,
    /// Network or Tor unreachable (`tor.mode = "required"` fail-closed or relay failure) (exit code 3).
    NetworkTorUnreachable,
    /// Precondition not ready (sync peers, wrong FSM phase/substate, recovery halt, busy lock) (exit code 4).
    PreconditionNotReady,
}

impl ErrorCategory {
    /// Maps this error category to the standard CLI exit code (1–4).
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Operational | Self::InvalidInput => 1,
            Self::SecurityVerification => 2,
            Self::NetworkTorUnreachable => 3,
            Self::PreconditionNotReady => 4,
        }
    }
}

/// Structured error payload returned by the daemon over IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcError {
    pub category: ErrorCategory,
    pub message: String,
}

impl IpcError {
    /// Builds an [`IpcError`] with explicit category and sanitized message.
    pub fn new(category: ErrorCategory, message: impl Into<String>) -> Self {
        Self {
            category,
            message: message.into(),
        }
    }

    /// Classifies an [`AppError`] into a typed [`IpcError`].
    pub fn from_app_error(err: &AppError) -> Self {
        Self {
            category: classify_error(err),
            message: err.to_string(),
        }
    }
}

/// Classifies an [`AppError`] into its [`ErrorCategory`].
pub fn classify_error(err: &AppError) -> ErrorCategory {
    match err {
        AppError::Verification(_) | AppError::Crypto(_) | AppError::Protocol(_) => {
            ErrorCategory::SecurityVerification
        }
        AppError::Wallet(WalletError::Verification(_)) => ErrorCategory::SecurityVerification,
        AppError::Wallet(WalletError::InsufficientUnlockedBalance { .. }) => {
            ErrorCategory::PreconditionNotReady
        }
        AppError::Wallet(WalletError::Unsupported(_)) => ErrorCategory::InvalidInput,
        AppError::Wallet(_) => ErrorCategory::Operational,
        AppError::Transport(TransportError::Crypto(_) | TransportError::InvalidEnvelope(_)) => {
            ErrorCategory::SecurityVerification
        }
        AppError::Transport(_) => ErrorCategory::NetworkTorUnreachable,
        AppError::Store(
            StoreError::InvalidAuditChain { .. } | StoreError::InvalidKeyOrCorrupt,
        ) => ErrorCategory::SecurityVerification,
        AppError::Store(
            StoreError::HaltedPendingRecovery { .. }
            | StoreError::AlreadySignedInEpoch { .. }
            | StoreError::LockBusy { .. },
        ) => ErrorCategory::PreconditionNotReady,
        AppError::Store(_) => ErrorCategory::Operational,
        AppError::Transition(
            TransitionError::VaultFaulted(FaultReason::AddressDivergence { .. })
            | TransitionError::JoinAuthInvalid
            | TransitionError::ProtocolViolation(_)
            | TransitionError::ProposalQuarantined(_)
            | TransitionError::UnknownSender(_),
        ) => ErrorCategory::SecurityVerification,
        AppError::Transition(
            TransitionError::InvalidTransition { .. }
            | TransitionError::NotActiveBatonOwner
            | TransitionError::NotEligibleSigner(_)
            | TransitionError::AlreadySignedInEpoch { .. }
            | TransitionError::EpochMismatch { .. }
            | TransitionError::FutureBufferFull { .. },
        ) => ErrorCategory::PreconditionNotReady,
        AppError::Transition(
            TransitionError::InvalidConfig(_)
            | TransitionError::ProposalNotFound(_)
            | TransitionError::UnknownMember(_)
            | TransitionError::DuplicateJoiner(_)
            | TransitionError::InvalidVersion(_),
        ) => ErrorCategory::InvalidInput,
        AppError::Transition(_) => ErrorCategory::Operational,
        AppError::HaltedPendingRecovery { .. } | AppError::InvalidState(_) => {
            ErrorCategory::PreconditionNotReady
        }
        AppError::InvalidInput(_) => ErrorCategory::InvalidInput,
        AppError::Io(_) => ErrorCategory::Operational,
    }
}

/// Versioned request envelope sent by CLI/UI clients to `daemon.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcRequestEnvelope {
    pub version: u16,
    pub command: Request,
}

/// Versioned response envelope returned by the daemon over `daemon.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcResponseEnvelope {
    pub version: u16,
    pub response: Response,
}

/// Versioned IPC request variants covering all daemon and CLI operations.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    BeginExport {
        vault_id: VaultId,
        peer: [u8; 32],
    },
    BeginImport {
        vault_id: VaultId,
        total: usize,
    },
    Ping,
    Init {
        name: Option<String>,
        threshold_m: u16,
        total_n: u16,
        network: Option<Network>,
        alias: String,
        relays: Option<Vec<String>>,
        airgap_only: bool,
    },
    JoinAirgap {
        invite: String,
        alias: String,
    },
    Join {
        invite: String,
        alias: String,
    },
    List,
    Status {
        vault_id: VaultId,
        verify_roster: bool,
    },
    Sync {
        vault_id: VaultId,
        wait: bool,
    },
    Propose {
        vault_id: VaultId,
        destinations: Vec<(String, u64)>,
        memo: Vec<u8>,
    },
    ProposeHybrid {
        vault_id: VaultId,
        destinations: Vec<(String, u64)>,
        memo: Vec<u8>,
        signers: Vec<u16>,
    },
    Sweep {
        vault_id: VaultId,
        address: String,
        memo: Vec<u8>,
    },
    Inspect {
        vault_id: VaultId,
        proposal_id: Option<ProposalId>,
    },
    ApproveReviewed {
        vault_id: VaultId,
        proposal_id: ProposalId,
        epoch: u64,
        verified_intent_hash: [u8; 32],
    },
    Approve {
        vault_id: VaultId,
        proposal_id: Option<ProposalId>,
    },
    Reject {
        vault_id: VaultId,
        proposal_id: Option<ProposalId>,
        reason: String,
    },
    Cancel {
        vault_id: VaultId,
        proposal_id: Option<ProposalId>,
    },
    AuditPage {
        vault_id: VaultId,
        after: Option<AuditCursor>,
    },
    Audit {
        vault_id: VaultId,
    },
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeginExport { .. } => f.write_str("BeginExport"),
            Self::BeginImport { .. } => f.write_str("BeginImport"),
            Self::Ping => f.write_str("Ping"),
            Self::Init {
                name,
                threshold_m,
                total_n,
                network,
                alias,
                relays,
                airgap_only,
            } => f
                .debug_struct("Init")
                .field("name", name)
                .field("threshold_m", threshold_m)
                .field("total_n", total_n)
                .field("network", network)
                .field("alias", alias)
                .field("relays_len", &relays.as_ref().map(Vec::len))
                .field("airgap_only", airgap_only)
                .finish(),
            Self::Join { alias, .. } | Self::JoinAirgap { alias, .. } => f
                .debug_struct("Join")
                .field("invite", &"[REDACTED]")
                .field("alias", alias)
                .finish(),
            Self::List => f.write_str("List"),
            Self::Status {
                vault_id,
                verify_roster,
            } => f
                .debug_struct("Status")
                .field("vault_id", &hex::encode(vault_id))
                .field("verify_roster", verify_roster)
                .finish(),
            Self::Sync { vault_id, wait } => f
                .debug_struct("Sync")
                .field("vault_id", &hex::encode(vault_id))
                .field("wait", wait)
                .finish(),
            Self::Propose {
                vault_id,
                destinations,
                memo,
            } => f
                .debug_struct("Propose")
                .field("vault_id", &hex::encode(vault_id))
                .field("destinations_len", &destinations.len())
                .field("memo_len", &memo.len())
                .finish(),
            Self::ProposeHybrid {
                vault_id,
                destinations,
                memo,
                signers,
            } => f
                .debug_struct("ProposeHybrid")
                .field("vault_id", &hex::encode(vault_id))
                .field("destinations_len", &destinations.len())
                .field("memo_len", &memo.len())
                .field("signers_len", &signers.len())
                .finish(),
            Self::Sweep {
                vault_id,
                address,
                memo,
            } => f
                .debug_struct("Sweep")
                .field("vault_id", &hex::encode(vault_id))
                .field("address", address)
                .field("memo_len", &memo.len())
                .finish(),
            Self::Inspect {
                vault_id,
                proposal_id,
            } => f
                .debug_struct("Inspect")
                .field("vault_id", &hex::encode(vault_id))
                .field("proposal_id", &proposal_id.map(hex::encode))
                .finish(),
            Self::ApproveReviewed { vault_id, proposal_id, epoch, .. } => f
                .debug_struct("ApproveReviewed")
                .field("vault_id", vault_id)
                .field("proposal_id", proposal_id)
                .field("epoch", epoch)
                .finish_non_exhaustive(),
            Self::Approve {
                vault_id,
                proposal_id,
            } => f
                .debug_struct("Approve")
                .field("vault_id", &hex::encode(vault_id))
                .field("proposal_id", &proposal_id.map(hex::encode))
                .finish(),
            Self::Reject {
                vault_id,
                proposal_id,
                reason,
            } => f
                .debug_struct("Reject")
                .field("vault_id", &hex::encode(vault_id))
                .field("proposal_id", &proposal_id.map(hex::encode))
                .field("reason", reason)
                .finish(),
            Self::Cancel {
                vault_id,
                proposal_id,
            } => f
                .debug_struct("Cancel")
                .field("vault_id", &hex::encode(vault_id))
                .field("proposal_id", &proposal_id.map(hex::encode))
                .finish(),
            Self::AuditPage { .. } => f.write_str("AuditPage"),
            Self::Audit { vault_id } => f
                .debug_struct("Audit")
                .field("vault_id", &hex::encode(vault_id))
                .finish(),
        }
    }
}

/// Daemon health snapshot returned by [`Request::Ping`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonHealth {
    pub protocol_version: u16,
    pub daemon_version: String,
    pub network: Network,
    pub tor_mode: TorMode,
    pub tor_proxy: String,
    pub vault_count: usize,
}

/// Newly created vault invitation payload (invite fields redacted in `Debug`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitializedVault {
    pub vault_id: VaultId,
    pub name: Option<String>,
    pub network: Network,
    pub threshold_m: u16,
    pub total_n: u16,
    pub invite_uri: String,
    pub invite_token: String,
}

impl fmt::Debug for InitializedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitializedVault")
            .field("vault_id", &hex::encode(self.vault_id))
            .field("name", &self.name)
            .field("network", &self.network)
            .field("threshold_m", &self.threshold_m)
            .field("total_n", &self.total_n)
            .field("invite_uri", &"[REDACTED]")
            .field("invite_token", &"[REDACTED]")
            .finish()
    }
}

/// Serializable Tor transport status mirrored from [`TransportStatus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportStatusSummary {
    Offline,
    Ready,
    Online,
    OfflineTorUnreachable,
}

impl From<TransportStatus> for TransportStatusSummary {
    fn from(status: TransportStatus) -> Self {
        match status {
            TransportStatus::Ready => Self::Ready,
            TransportStatus::Online => Self::Online,
            TransportStatus::OfflineTorUnreachable => Self::OfflineTorUnreachable,
        }
    }
}

/// Serializable summary of the active epoch sub-state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "substate", rename_all = "snake_case")]
pub enum EpochSubStateSummary {
    Syncing,
    Ready,
    Proposed {
        active_proposal_id: ProposalId,
        competing_count: usize,
    },
    Signing {
        active_proposal_id: ProposalId,
    },
}

/// Serializable summary of the vault lifecycle phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum VaultPhaseSummary {
    Joining,
    RosterLocking,
    KexRound {
        round: u8,
    },
    VerifyingAddress,
    Active {
        epoch: u64,
        substate: EpochSubStateSummary,
    },
    Faulted {
        reason: String,
    },
}

/// Compact per-vault summary returned by [`Request::List`] and [`Request::Join`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSummary {
    pub vault_id: VaultId,
    pub name: Option<String>,
    pub network: Network,
    pub threshold_m: u16,
    pub total_n: u16,
    pub phase: VaultPhaseSummary,
    pub current_epoch: u64,
    pub balance_piconero: Option<u64>,
    pub unlocked_balance_piconero: Option<u64>,
    pub pending_actions: usize,
    pub transport_status: TransportStatusSummary,
    pub halted_pending_recovery: bool,
}

/// Roster participant status included in [`VaultStatusReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterMemberSummary {
    pub index: u16,
    pub alias: String,
    pub sig_pk: [u8; 32],
    pub nostr_pk: [u8; 32],
    pub synced: bool,
}

/// Pending unverified proposal summary included in [`VaultStatusReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingProposalSummary {
    pub proposal_id: ProposalId,
    pub proposer: u16,
    pub destinations: Vec<(String, u64)>,
    pub fee: u64,
}

/// Active verified proposal summary included in [`VaultStatusReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveProposalSummary {
    pub proposal_id: ProposalId,
    pub proposer: u16,
    pub destinations: Vec<(String, u64)>,
    pub fee: u64,
    pub change_amount: u64,
    pub verified_intent_hash: [u8; 32],
    pub baton_step: u16,
    pub baton_signers: Vec<u16>,
    pub assigned_next: Option<(u16, u64)>,
    #[serde(default)]
    pub baton_owner: Option<u16>,
    pub approvals: Vec<u16>,
    pub rejections: Vec<(u16, String)>,
    pub local_approved: bool,
}

/// Quarantined proposal record included in [`VaultStatusReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedProposalSummary {
    pub proposal_id: ProposalId,
    pub proposer: u16,
    pub reason: String,
}

/// Current durable recovery marker, separate from historical audit entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySummary {
    pub epoch: u64,
    pub operation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePeer {
    /// None denotes the shared bootstrap queue, before roster pinning.
    pub seat: Option<u16>,
    pub pending: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastImport {
    pub at_ms: u64,
    #[serde(flatten)]
    pub report: crate::transfer::ImportReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedSigner {
    pub seat: u16,
    pub alias: String,
    pub sig_pk: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningWindow {
    pub start_ms: u64,
    pub end_exclusive_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AirgapStatus {
    pub peers: Vec<FilePeer>,
    pub last_import: Option<LastImport>,
    pub view_source: Option<u16>,
    pub view_epoch: Option<u64>,
    pub view_sequence: Option<u64>,
    pub view_digest: Option<String>,
    pub view_usable: bool,
    pub single_source_warning: Option<String>,
    pub output_sync_halt: Option<String>,
    pub selected_signers: Vec<SelectedSigner>,
    pub next_signing_window: Option<SigningWindow>,
    pub pending_handoff: bool,
    pub relay_free: bool,
}

impl AirgapStatus {
    /// The signing schedule and frozen selection belong only to the active proposal.
    pub fn for_inspection(mut self, active: bool) -> Self {
        if !active {
            self.selected_signers.clear();
            self.next_signing_window = None;
            self.pending_handoff = false;
        }
        self
    }
}

/// Detailed live vault status returned by `Status`, `Sync`, `Propose`, `Approve`, `Reject`, and `Cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatusReport {
    #[serde(default)]
    pub airgap: AirgapStatus,
    pub vault_id: VaultId,
    pub name: Option<String>,
    pub network: Network,
    pub threshold_m: u16,
    pub total_n: u16,
    pub local_index: Option<u16>,
    pub local_alias: String,
    pub phase: VaultPhaseSummary,
    pub primary_address: Option<String>,
    pub sas_words: Option<String>,
    pub roster_hash: Option<[u8; 32]>,
    pub roster_members: Vec<RosterMemberSummary>,
    pub balance_piconero: Option<u64>,
    pub unlocked_balance_piconero: Option<u64>,
    pub wallet_height: u64,
    pub synced_peers_count: usize,
    pub required_sync_peers: usize,
    pub transport_status: TransportStatusSummary,
    pub last_transport_error: Option<String>,
    pub last_wallet_error: Option<String>,
    pub halted_pending_recovery: bool,
    pub halted_recovery_epochs: Vec<u64>,
    #[serde(default)]
    pub recovery: Option<RecoverySummary>,
    pub pending_outbox_len: usize,
    pub pending_proposals: Vec<PendingProposalSummary>,
    pub active_proposal: Option<ActiveProposalSummary>,
    pub quarantined_proposals: Vec<QuarantinedProposalSummary>,
    pub relay_urls: Vec<String>,
    pub rendezvous_retired: bool,
    pub auto_sync_post_spend: bool,
}

/// Locally verified transfer inspection report returned by [`Request::Inspect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectedProposal {
    #[serde(default)]
    pub airgap: AirgapStatus,
    pub proposal_id: ProposalId,
    pub epoch: u64,
    pub proposer: u16,
    pub recipients: Vec<(String, u64)>,
    pub change_address: String,
    pub change_amount: u64,
    pub fee: u64,
    pub unlock_time: u64,
    pub amount_in: u64,
    pub eligible_signers: Vec<u16>,
    pub baton_step: u16,
    pub baton_signers: Vec<u16>,
    pub assigned_next: Option<(u16, u64)>,
    pub verified_intent_hash: [u8; 32],
    pub encrypted_memo: Vec<u8>,
    pub verified_locally: bool,
}

/// One hash-chained audit entry summary returned by [`Request::Audit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntrySummary {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: String,
    pub summary: String,
    pub prev_entry_blake3: [u8; 32],
    pub entry_blake3: [u8; 32],
}

/// Full local audit verification report returned by [`Request::Audit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub vault_id: VaultId,
    pub chain_valid: bool,
    #[serde(default)]
    pub recovery: Option<RecoverySummary>,
    pub entries: Vec<AuditEntrySummary>,
}

pub(crate) mod audit;

/// A position within a particular verified history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCursor {
    pub seq: u64,
    pub head: [u8; 32],
    /// Nonzero means continue inside seq at this UTF-8 byte offset.
    #[serde(default)]
    pub offset: usize,
}

/// One slice of a single redacted JSON row, never raw audit text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFragment {
    pub seq: u64,
    pub offset: usize,
    pub text: String,
    pub last: bool,
}

/// A missing head indicates an unreadable or broken chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPage {
    pub vault_id: VaultId,
    pub head: Option<[u8; 32]>,
    pub entries: Vec<conclave_store::schema::AuditEntry>,
    pub next: Option<AuditCursor>,
    pub fragment: Option<AuditFragment>,
}

/// Versioned IPC response variants returned by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    Pong(DaemonHealth),
    Initialized(InitializedVault),
    Joined(VaultSummary),
    VaultList { vaults: Vec<VaultSummary> },
    Status(VaultStatusReport),
    Synced(VaultStatusReport),
    ProposalCreated(VaultStatusReport),
    Inspected(InspectedProposal),
    Approved(VaultStatusReport),
    Rejected(VaultStatusReport),
    Cancelled(VaultStatusReport),
    AuditLog(AuditReport),
    AuditPage(AuditPage),
    Error(IpcError),
}

/// Returns the canonical path to `daemon.sock` inside `root`.
pub fn socket_path(root: &Path) -> PathBuf {
    root.join(DAEMON_SOCK_FILENAME)
}

/// Sends a single length-prefixed JSON [`Request`] to `root/daemon.sock` and returns the [`Response`].
pub async fn request(root: &Path, command: Request) -> Result<Response, AppError> {
    let sock_path = socket_path(root);
    validate_client_socket_path(&sock_path)?;

    let mut stream = UnixStream::connect(&sock_path).await?;
    let envelope = IpcRequestEnvelope {
        version: IPC_PROTOCOL_VERSION,
        command,
    };
    let payload =
        serde_json::to_vec(&envelope).map_err(|e| AppError::InvalidInput(e.to_string()))?;
    write_frame(&mut stream, &payload).await?;
    stream.flush().await?;

    let response_bytes = read_frame(&mut stream)
        .await
        .map_err(FrameReadError::into_app_error)?;
    let resp_envelope: IpcResponseEnvelope = serde_json::from_slice(&response_bytes)
        .map_err(|e| AppError::Protocol(format!("invalid daemon IPC response JSON: {e}")))?;
    if resp_envelope.version != IPC_PROTOCOL_VERSION {
        return Err(AppError::Protocol(format!(
            "unsupported daemon IPC response version {}",
            resp_envelope.version
        )));
    }
    Ok(resp_envelope.response)
}

pub(crate) fn validate_client_socket_path(sock_path: &Path) -> Result<(), AppError> {
    let meta = fs::symlink_metadata(sock_path)?;
    if meta.file_type().is_symlink() {
        return Err(AppError::InvalidState(
            "refusing symlink at daemon.sock".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        if !meta.file_type().is_socket() {
            return Err(AppError::InvalidState(
                "daemon.sock is not a Unix domain socket".into(),
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(AppError::Store(StoreError::InsecurePermissions {
                path: sock_path.to_path_buf(),
                mode,
            }));
        }
    }
    Ok(())
}

pub(crate) enum FrameReadError {
    Eof,
    Empty,
    Oversized(u32),
    Io(io::Error),
}

impl FrameReadError {
    pub(crate) fn into_app_error(self) -> AppError {
        match self {
            Self::Eof => AppError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "IPC peer closed stream before completing frame",
            )),
            Self::Empty => AppError::Protocol("empty IPC frame".into()),
            Self::Oversized(len) => AppError::InvalidInput(format!(
                "IPC frame size {len} exceeds maximum {MAX_IPC_FRAME_BYTES} bytes"
            )),
            Self::Io(err) => AppError::Io(err),
        }
    }
}

pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, FrameReadError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Err(FrameReadError::Eof),
        Err(err) => return Err(FrameReadError::Io(err)),
    }
    let len = u32::from_be_bytes(len_buf);
    if len == 0 {
        return Err(FrameReadError::Empty);
    }
    if usize::try_from(len).unwrap_or(usize::MAX) > MAX_IPC_FRAME_BYTES {
        return Err(FrameReadError::Oversized(len));
    }
    let len_usize = usize::try_from(len).map_err(|_| FrameReadError::Oversized(len))?;
    let mut body = vec![0u8; len_usize];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|err| match err.kind() {
            io::ErrorKind::UnexpectedEof => FrameReadError::Eof,
            _ => FrameReadError::Io(err),
        })?;
    Ok(body)
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> Result<(), AppError> {
    if bytes.is_empty() || bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(AppError::InvalidInput(format!(
            "IPC frame size {} out of bounds (1..={MAX_IPC_FRAME_BYTES})",
            bytes.len()
        )));
    }
    let len_u32 = u32::try_from(bytes.len())
        .map_err(|_| AppError::InvalidInput("IPC frame exceeds u32 length".into()))?;
    writer.write_all(&len_u32.to_be_bytes()).await?;
    writer.write_all(bytes).await?;
    Ok(())
}
