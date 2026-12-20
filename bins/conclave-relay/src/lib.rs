//! Durable Nostr NIP-59 (`kind: 1059`) mailbox storage and WebSocket relay server for `conclave-relay`.
//!
//! `conclave-relay` is intentionally standalone with zero workspace crate
//! dependencies and never decrypts gift-wrapped event contents.

pub mod server;
pub mod store;

pub use server::{
    DEFAULT_MAX_MESSAGE_BYTES, DEFAULT_OUTBOUND_QUEUE_CAP, DEFAULT_PRUNE_INTERVAL,
    RelayServerConfig, local_addr, serve, serve_with_config,
};
pub use store::{DEFAULT_MAX_BYTES, MAX_EVENT_BYTES, Mailbox, RelayError};
