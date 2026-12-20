use conclave_core::error::TransitionError;
use thiserror::Error;

/// Errors returned by `conclave-crypto` key derivation, invite parsing, and envelope operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid invite: {0}")]
    InvalidInvite(String),
    #[error("bech32m codec error: {0}")]
    Bech32(String),
    #[error("URL parse error: {0}")]
    UrlParse(#[from] url::ParseError),
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("invalid frame: {0}")]
    InvalidFrame(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("frame exceeds maximum size")]
    FrameTooLarge,
    #[error("AEAD error: {0}")]
    Aead(String),
    #[error("invalid bucket padding: {0}")]
    InvalidPadding(String),
    #[error("compression error: {0}")]
    Compression(String),
    #[error("decompression error: {0}")]
    Decompression(String),
    #[error("core error: {0}")]
    Core(#[from] TransitionError),
}
