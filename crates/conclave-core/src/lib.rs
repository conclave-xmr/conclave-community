//! # `conclave-core`
//!
//! Pure, deterministic, I/O-free state machine driving Conclave M-of-N Monero multisig vaults.
//!
//! ## Architectural Boundary
//! - **Zero network, filesystem, or wall-clock I/O**: transitions follow `(VaultState, Input) -> (VaultState, Vec<Effect>)`.
//! - Orchestrates multi-round DKG (`prepare_multisig` -> `make_multisig` -> `exchange_multisig_keys`),
//!   proactive key-image synchronization, spend-epoch locking, local approval intents, and the
//!   sequential signing baton (`INV-SIGN-ONCE`).
//! - See `specs/02-state-machine.md` for formal transition rules and invariants.

/// Automatic signing baton lease and slotted fallback scheduler.
pub mod baton;
/// State-machine transition errors.
pub mod error;
/// Deterministic Phase I–IV vault and spend-epoch finite state machine.
pub mod fsm;
pub mod hybrid;
/// Core domain types, canonical CBOR encoding, and domain-separated BLAKE3 hashes.
pub mod types;

#[cfg(feature = "simulation")]
pub mod parallel;
