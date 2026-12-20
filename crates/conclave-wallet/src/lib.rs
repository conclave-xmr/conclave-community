//! # `conclave-wallet`
//!
//! Non-custodial wallet abstraction (`WalletBackend`), isolated loopback `monero-wallet-rpc`
//! process supervisor, and independent `describe_transfer` verification (`TransferVerifier`).
//! Isolates protocol-specific multisig mechanics to prepare for Monero FCMP++ / Seraphis upgrades.
//!
//! See `specs/04-wallet-backend.md`.

pub mod backend;
pub mod offline;
pub mod rpc_driver;
pub mod setup;
pub mod spend;
pub mod supervisor;
pub mod verifier;

#[cfg(feature = "simulation")]
pub mod parallel;
