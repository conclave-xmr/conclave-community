use std::path::PathBuf;

use thiserror::Error;

/// Errors returned by `conclave-store` at-rest cryptography, permissions, locking, and persistence.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("database error: {0}")]
    Database(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("insecure permissions on {path}: {mode:#o}")]
    InsecurePermissions { path: PathBuf, mode: u32 },
    #[error("lock is busy: {path}")]
    LockBusy { path: PathBuf },
    #[error("already signed in epoch {epoch}")]
    AlreadySignedInEpoch { epoch: u64 },
    #[error("vault halted pending recovery for epoch {epoch}")]
    HaltedPendingRecovery { epoch: u64 },
    #[error("invalid audit chain at sequence {seq}")]
    InvalidAuditChain { seq: u64 },
    #[error("offline delivery quota of 64 MiB exhausted")]
    DeliveryQuota,
    #[error("sealed frame exceeds the 8 MiB CVMSG bundle limit")]
    DeliveryFrameTooLarge,
    #[error("invalid key or corrupted ciphertext")]
    InvalidKeyOrCorrupt,
}
