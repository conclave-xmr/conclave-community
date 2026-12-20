//! # `conclave-airgap`
//!
//! Signed `.cvmsg` binary/ASCII-armored file codec and fountain-coded animated QR streams
//! enabling air-gapped co-signers to participate in DKG, key-image sync, and spending rounds.
//!
//! See `specs/07-cli-web-and-airgap.md`.

pub mod cvmsg;
pub use cvmsg::AirgapError;
pub mod qr_stream;
