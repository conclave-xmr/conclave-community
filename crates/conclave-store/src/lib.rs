//! # `conclave-store`
//!
//! Crash-safe, encrypted-at-rest local storage (`~/.local/share/conclave/`) backed by `redb`.
//! Enforces `0700`/`0600` POSIX permissions, OS file locks, write-ahead outbox persistence,
//! and durable `INV-SIGN-ONCE` epoch guards prior to wallet RPC signing calls.
//!
//! See `specs/06-storage-and-locking.md`.

pub mod at_rest;
pub mod error;
pub mod lock;
pub mod schema;
pub mod store;

pub use schema::{PendingEffect, PendingEffectKind};
pub use store::{
    DeliveryOp, OutboxBatchItem, SignOnceCompletion, TransitionBatch, VaultStore, WatermarkCursor,
};
