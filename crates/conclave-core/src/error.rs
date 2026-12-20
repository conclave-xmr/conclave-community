use crate::types::{FaultReason, MemberIndex, ProposalId};

/// Errors returned by deterministic state-machine transitions and canonical encoding.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransitionError {
    #[error("canonical CBOR serialization error: {0}")]
    Serialization(String),
    #[error("invalid vault configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid state transition in phase {phase}: {reason}")]
    InvalidTransition { phase: String, reason: String },
    #[error("unsupported frame version: {0}")]
    InvalidVersion(u8),
    #[error("epoch mismatch: expected {expected}, got {actual}")]
    EpochMismatch { expected: u64, actual: u64 },
    #[error("unknown sender public key")]
    UnknownSender([u8; 32]),
    #[error("unknown member index: {0}")]
    UnknownMember(MemberIndex),
    #[error("invalid join authentication MAC")]
    JoinAuthInvalid,
    #[error("duplicate joiner public key")]
    DuplicateJoiner([u8; 32]),
    #[error("protocol violation: {0}")]
    ProtocolViolation(String),
    #[error("vault is faulted: {0:?}")]
    VaultFaulted(FaultReason),
    #[error("future frame buffer full for peer")]
    FutureBufferFull { peer: [u8; 32] },
    #[error("already signed in epoch {epoch}")]
    AlreadySignedInEpoch { epoch: u64 },
    #[error("proposal not found")]
    ProposalNotFound(ProposalId),
    #[error("proposal is quarantined")]
    ProposalQuarantined(ProposalId),
    #[error("member {0} is not an eligible signer")]
    NotEligibleSigner(MemberIndex),
    #[error("local node is not the active baton owner")]
    NotActiveBatonOwner,
}
