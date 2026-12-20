//! # `conclave-transport`
//!
//! Asynchronous, metadata-shielded message transport over redundant Nostr relays (NIP-59 Gift Wrap
//! with size-bucketed padding and ±48h timestamp randomization) and anonymous SOCKS5h Tor routing.
//!
//! See `specs/05-transport-nostr-tor.md`.

pub mod chunks;
pub mod discovery;
pub mod giftwrap;
pub mod nostr_mailbox;
pub mod subscription;
pub mod tor;
pub mod traits;
