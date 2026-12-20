//! # `conclave-relay`
//!
//! Optional self-hosted ephemeral NIP-01 / NIP-59 (`kind: 1059`) WebSocket mailbox relay
//! designed to run behind a Tor v3 `.onion` Hidden Service for private Conclave groups.
//!
//! See `specs/05-transport-nostr-tor.md` and `docs/relay.md`.

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use conclave_relay::{
    DEFAULT_MAX_BYTES, DEFAULT_MAX_MESSAGE_BYTES, Mailbox, RelayError, RelayServerConfig,
    local_addr, serve_with_config,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Debug, Parser)]
#[command(
    name = "conclave-relay",
    version,
    about = "Minimal NIP-01 / NIP-59 gift-wrap WebSocket mailbox relay for Conclave"
)]
struct Cli {
    /// TCP socket address to bind (loopback by default).
    #[arg(long, default_value = "127.0.0.1:7448")]
    listen: SocketAddr,

    /// Directory where private mailbox state (`state.redb`) is persisted.
    #[arg(long)]
    data_dir: PathBuf,

    /// Maximum storage budget in bytes for `state.redb` before FIFO eviction (default: 512 MiB).
    #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
    max_bytes: u64,

    /// Maximum WebSocket message / frame size in bytes (default: 8 MiB).
    #[arg(long, default_value_t = DEFAULT_MAX_MESSAGE_BYTES)]
    max_message_bytes: usize,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("conclave-relay error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), RelayError> {
    let cli = Cli::parse();
    let config = RelayServerConfig::default().with_max_message_bytes(cli.max_message_bytes);
    let mailbox = Arc::new(Mailbox::open(&cli.data_dir, cli.max_bytes)?);
    let listener = TcpListener::bind(cli.listen).await?;
    let bound_addr = local_addr(&listener)?;

    println!("listening on {bound_addr}");
    let _ = std::io::stdout().flush();

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(());
    });

    serve_with_config(listener, mailbox, config, shutdown_rx).await
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        if let Some(ref mut term) = sigterm {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
