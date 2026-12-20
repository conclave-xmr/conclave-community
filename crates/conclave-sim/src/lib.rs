//! # `conclave-sim`
//!
//! Deterministic multi-node simulation harness with virtual clock, seeded PRNG, configurable
//! packet loss/duplication/reordering/partitions, mock sequential `WalletBackend`, and Byzantine
//! fault injectors.
//!
//! See `specs/08-simulation-and-roadmap.md`.

pub mod byzantine;
pub mod mock_wallet;
pub mod network;
pub mod parallel;
pub mod runner;
