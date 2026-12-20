//! Shared entrypoint library for both the `conclave` binary and its short CLI alias `cv`.
//!
//! See `specs/01-architecture.md` and `specs/07-cli-web-and-airgap.md`.

pub mod amount;
pub mod cli;
pub mod config;
pub mod coordinator;
pub mod daemon;
pub mod delivery;
pub mod effects;
pub mod handoff;
pub mod ipc;
pub mod mailbox;
pub mod offline;
pub mod qr;
pub mod transfer;
pub mod vault;
#[cfg(feature = "web")]
pub mod web;

pub use amount::{format_xmr, parse_xmr, validate_monero_address};
pub use cli::{Cli, Commands, resolve_vault, run};
pub use config::{Config, Overrides, UnlockSource};
pub use coordinator::Coordinator;
pub use effects::{AppError, CoordinatorConfig};
pub use ipc::{ErrorCategory, IpcError, Request, Response};
pub use mailbox::{NostrTransportFactory, TransportFactory, VaultTransport};
pub use vault::{
    Clock, RpcWalletFactory, Services, SystemClock, UnlockedRoot, VaultRuntime, VaultWalletBackend,
    WalletCapabilities, WalletFactory,
};
