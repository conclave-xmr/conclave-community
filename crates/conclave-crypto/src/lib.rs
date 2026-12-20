//! # `conclave-crypto`
//!
//! Cryptographic primitives, key hierarchy, room invitation URIs (`conclave://join?...` / `cv1...`),
//! 6-word SAS roster fingerprints, and authenticated inner envelopes (`ConclaveFrame`).
//!
//! See `specs/03-crypto-and-envelopes.md`.

pub mod error;
pub mod frame;
pub mod identity;
pub mod invite;
pub mod sas;
pub mod wordlist;
