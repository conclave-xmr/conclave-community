use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use conclave_airgap::cvmsg;
use conclave_core::types::{ProposalId, VaultId};
use conclave_crypto::invite::InviteParams;
use conclave_crypto::sas::sas_from_roster_hash;
use conclave_store::at_rest::ensure_private_dir;
use qrcode::QrCode;
use qrcode::render::unicode;
use serde::Serialize;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::amount::{format_xmr, parse_xmr, validate_monero_address};
use crate::config::{Config, Overrides, UnlockSource};
use crate::daemon;
use crate::effects::AppError;
use crate::ipc::{
    self, ActiveProposalSummary, AuditReport, EpochSubStateSummary, ErrorCategory,
    InitializedVault, InspectedProposal, IpcError, Request, Response, VaultPhaseSummary,
    VaultStatusReport, VaultSummary, classify_error,
};

const MAX_INVITE_INPUT_BYTES: usize = 16_384;
const DAEMON_READY_TIMEOUT: Duration = Duration::from_secs(5);
const DAEMON_READY_POLL: Duration = Duration::from_millis(25);

/// Top-level CLI parser shared by both `conclave` and `cv`.
#[derive(Debug, Parser)]
#[command(
    version,
    about = "Conclave non-custodial M-of-N Monero multisig CLI and daemon",
    long_about = None
)]
pub struct Cli {
    /// Run this command locally with exclusive ownership of an offline data directory.
    #[arg(long, global = true)]
    pub offline: bool,

    /// Emit deterministic JSON output on stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Target vault name or unique hex ID prefix (defaults to sole local vault).
    #[arg(long, global = true, value_name = "NAME_OR_ID")]
    pub vault: Option<String>,

    /// Path to TOML configuration file.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Path to private Conclave data directory.
    #[arg(long, global = true, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    /// Monero network override (mainnet, stagenet, testnet).
    #[arg(long, global = true, value_name = "NETWORK")]
    pub network: Option<String>,

    /// Structured log level override (error, warn, info, debug, trace).
    #[arg(long, global = true, value_name = "LEVEL")]
    pub log_level: Option<String>,

    /// Tor routing mode override (required, preferred, disabled).
    #[arg(long, global = true, value_name = "MODE")]
    pub tor_mode: Option<String>,

    /// Tor SOCKS5h proxy URL override.
    #[arg(long, global = true, value_name = "URL")]
    pub tor_proxy: Option<String>,

    /// Nostr relay WebSocket URL override (repeatable).
    #[arg(long = "relay", global = true, value_name = "URL")]
    pub relays: Vec<String>,

    /// Upstream monerod JSON-RPC URL override.
    #[arg(long, global = true, value_name = "URL")]
    pub daemon_address: Option<String>,

    /// Path to monero-wallet-rpc binary override.
    #[arg(long, global = true, value_name = "PATH")]
    pub monero_wallet_rpc_bin: Option<PathBuf>,

    /// File descriptor from which to read unlock passphrase.
    #[arg(long, global = true, value_name = "FD")]
    pub passphrase_fd: Option<i32>,

    /// Private 0600 file from which to read unlock passphrase.
    #[arg(long, global = true, value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

/// Shared subcommand tree exposed identically by `conclave` and `cv`.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Create a new vault room and output its invite URI, cv1 token, and terminal QR code.
    Init {
        /// Human-readable vault name.
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Signing threshold M (1 <= M <= N).
        #[arg(long, value_name = "M")]
        threshold: u16,
        /// Total co-signer count N (1 <= N <= 16).
        #[arg(long, value_name = "N")]
        total: u16,
        /// Local participant alias (defaults to vault name or "initiator").
        #[arg(long, value_name = "NAME")]
        alias: Option<String>,
        /// Create an air-gapped vault invite.
        #[arg(long)]
        airgap: bool,
    },
    /// Join an invited vault room using an invite URI, cv1 token, or '-' / piped stdin.
    Join {
        /// Invite URI or cv1 token (pass '-' or pipe via stdin to avoid process-list exposure).
        #[arg(value_name = "INVITE_URI_OR_CV1_TOKEN")]
        invite: Option<String>,
        /// Local participant alias.
        #[arg(long, value_name = "NAME")]
        alias: Option<String>,
        /// Join in air-gap mode.
        #[arg(long)]
        airgap: bool,
    },
    /// Export a pending CVMSG batch to a new private file or animated QR.
    Export {
        #[arg(long, value_name = "PATH", required_unless_present = "qr")]
        out: Option<PathBuf>,
        /// Display on an interactive terminal until Ctrl-C.
        #[arg(long, conflicts_with_all = ["out", "armor"])]
        qr: bool,
        /// Encode as printable ASCII armor.
        #[arg(long)]
        armor: bool,
        /// Zero-based file peer seat. Omit for bootstrap or a single destination.
        #[arg(long, value_name = "SEAT")]
        peer: Option<u16>,
    },
    /// Check and import a CVMSG file or scanned QR stream.
    Import {
        #[arg(value_name = "PATH", required_unless_present = "qr_scan")]
        path: Option<PathBuf>,
        /// Scan with the local camera until complete or Ctrl-C.
        #[arg(long, conflicts_with = "path")]
        qr_scan: bool,
    },
    /// List all local vaults with threshold, status, epoch, balance, and pending actions.
    List,
    /// Show vault address, SAS 6-word roster fingerprint, sync freshness, balance, and baton state.
    Status {
        /// Display and verify full roster member keys and SAS fingerprint.
        #[arg(long)]
        verify_roster: bool,
    },
    /// Trigger immediate wallet refresh and partial key-image sync export.
    Sync {
        /// Block until sufficient co-signers are synced for spending.
        #[arg(long)]
        wait: bool,
    },
    /// Construct and verify a spend (or --sweep-all) proposal and dispatch it to co-signers.
    Propose {
        /// Destination Monero address (repeatable, paired in order with --amount).
        #[arg(long = "to", value_name = "XMR_ADDR")]
        to: Vec<String>,
        /// Spend amount in XMR (repeatable, paired in order with --to).
        #[arg(long = "amount", value_name = "XMR")]
        amount: Vec<String>,
        /// Optional UTF-8 memo attached to the spend intent.
        #[arg(long, value_name = "TEXT")]
        memo: Option<String>,
        /// Sweep all unlocked outputs to a single --to address without an amount.
        #[arg(long)]
        sweep_all: bool,
        /// Select exactly M-1 synchronized peer seats for a hybrid payment (repeatable).
        #[arg(long = "signer", value_name = "SEAT", conflicts_with = "sweep_all")]
        signers: Vec<u16>,
    },
    /// Independently decode and verify a proposal's txset via local describe_transfer.
    Inspect {
        /// Proposal hex ID or unique prefix (optional when only one proposal is active).
        #[arg(value_name = "PROPOSAL_ID")]
        proposal_id: Option<String>,
    },
    /// Record durable approval pinned to the locally verified intent hash and sign when holding baton.
    Approve {
        /// Proposal hex ID or unique prefix (optional when only one proposal is active).
        #[arg(value_name = "PROPOSAL_ID")]
        proposal_id: Option<String>,
    },
    /// Broadcast a rejection signal; aborts the epoch if rejection quorum (N - M + 1) is met.
    Reject {
        /// Proposal hex ID or unique prefix (optional when only one proposal is active).
        #[arg(value_name = "PROPOSAL_ID")]
        proposal_id: Option<String>,
        /// Human-readable rejection reason.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
    },
    /// Cancel own proposal if no second signer has signed yet (step == 1).
    Cancel {
        /// Proposal hex ID or unique prefix (optional when only one proposal is active).
        #[arg(value_name = "PROPOSAL_ID")]
        proposal_id: Option<String>,
    },
    /// Serve the embedded local console (default port 7447).
    Ui {
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        open: bool,
    },
    /// Run the background coordinator daemon (Nostr/Tor mailbox sync + wallet RPC supervisor).
    Daemon {
        /// Run in the foreground instead of spawning a detached background daemon.
        #[arg(long)]
        foreground: bool,
    },
    /// Print and verify the hash-chained tamper-evident local audit log.
    Audit,
}

impl Cli {
    fn to_overrides(&self) -> Overrides {
        Overrides {
            config_path: self.config.clone(),
            data_dir: self.data_dir.clone(),
            network: self.network.clone(),
            log_level: self.log_level.clone(),
            tor_mode: self.tor_mode.clone(),
            tor_proxy: self.tor_proxy.clone(),
            relays: if self.relays.is_empty() {
                None
            } else {
                Some(self.relays.clone())
            },
            daemon_address: self.daemon_address.clone(),
            monero_wallet_rpc_bin: self.monero_wallet_rpc_bin.clone(),
            passphrase_fd: self.passphrase_fd,
            passphrase_file: self.passphrase_file.clone(),
            ui_listen_addr: match self.command {
                Commands::Ui {
                    port: Some(port), ..
                } => Some(format!("127.0.0.1:{port}")),
                _ => None,
            },
            ui_open_browser: matches!(self.command, Commands::Ui { open: true, .. })
                .then_some(true),
            ..Overrides::default()
        }
    }
}

/// Resolves a vault ID from an optional `--vault <name-or-id-prefix>` selector.
///
/// When `selector` is `None`, succeeds iff exactly one local vault exists.
pub fn resolve_vault(selector: Option<&str>, vaults: &[VaultSummary]) -> Result<VaultId, AppError> {
    resolve_vault_summary(selector, vaults).map(|v| v.vault_id)
}

fn resolve_vault_summary<'a>(
    selector: Option<&str>,
    vaults: &'a [VaultSummary],
) -> Result<&'a VaultSummary, AppError> {
    match selector {
        None => match vaults.len() {
            0 => Err(AppError::InvalidInput(
                "no local vaults found; run `init` or `join` first".into(),
            )),
            1 => Ok(&vaults[0]),
            n => Err(AppError::InvalidInput(format!(
                "multiple vaults ({n}) exist; specify --vault <name-or-id-prefix>"
            ))),
        },
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(AppError::InvalidInput(
                    "vault selector must not be empty".into(),
                ));
            }
            let lower_hex = trimmed.to_ascii_lowercase();
            let is_hex_prefix =
                lower_hex.len() <= 64 && lower_hex.bytes().all(|b| b.is_ascii_hexdigit());

            let matches: Vec<&VaultSummary> = vaults
                .iter()
                .filter(|v| {
                    let name_matches = v.name.as_deref() == Some(trimmed);
                    let id_matches =
                        is_hex_prefix && hex::encode(v.vault_id).starts_with(&lower_hex);
                    name_matches || id_matches
                })
                .collect();

            match matches.len() {
                0 => Err(AppError::InvalidInput(format!(
                    "no vault matches selector '{trimmed}'"
                ))),
                1 => Ok(matches[0]),
                n => Err(AppError::InvalidInput(format!(
                    "ambiguous vault selector '{trimmed}' matched {n} vaults; provide a longer ID prefix"
                ))),
            }
        }
    }
}

#[derive(Debug)]
struct CliOutcome {
    exit_code: u8,
    message: Option<String>,
    category: Option<ErrorCategory>,
}

impl CliOutcome {
    fn ok() -> Self {
        Self {
            exit_code: 0,
            message: None,
            category: None,
        }
    }

    fn from_ipc_error(err: IpcError) -> Self {
        Self {
            exit_code: err.category.exit_code(),
            message: Some(err.message),
            category: Some(err.category),
        }
    }

    fn from_app_error(err: &AppError) -> Self {
        let cat = classify_error(err);
        Self {
            exit_code: cat.exit_code(),
            message: Some(err.to_string()),
            category: Some(cat),
        }
    }
}

/// Unified CLI and daemon entrypoint invoked by both `conclave` and `cv`.
pub fn run() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            use clap::error::ErrorKind;
            let code = match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => 0,
                _ => 1,
            };
            let _ = err.print();
            return ExitCode::from(code);
        }
    };

    let json_mode = cli.json;
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            print_error(
                json_mode,
                ErrorCategory::Operational,
                &format!("failed to initialize async runtime: {err}"),
            );
            return ExitCode::from(1);
        }
    };

    let outcome = runtime.block_on(execute(cli));
    if let Some(msg) = outcome.message {
        let cat = outcome.category.unwrap_or(ErrorCategory::Operational);
        print_error(json_mode, cat, &msg);
    }
    ExitCode::from(outcome.exit_code)
}

fn print_error(json_mode: bool, category: ErrorCategory, message: &str) {
    if json_mode {
        #[derive(Serialize)]
        struct JsonErr<'a> {
            category: ErrorCategory,
            code: u8,
            message: &'a str,
        }
        #[derive(Serialize)]
        struct JsonErrWrap<'a> {
            error: JsonErr<'a>,
        }
        let payload = JsonErrWrap {
            error: JsonErr {
                category,
                code: category.exit_code(),
                message,
            },
        };
        if let Ok(text) = serde_json::to_string_pretty(&payload) {
            eprintln!("{text}");
            return;
        }
    }
    eprintln!("error: {message}");
}

#[derive(Clone, Copy)]
enum Client<'a> {
    Daemon(&'a Path),
    Local(&'a daemon::LocalSession),
}

impl Client<'_> {
    async fn read_status(self, vault_id: VaultId) -> Result<VaultStatusReport, AppError> {
        match self {
            Self::Local(session) => session.read_status(vault_id).await,
            Self::Daemon(_) => match self
                .request(Request::Status {
                    vault_id,
                    verify_roster: false,
                })
                .await?
            {
                Response::Status(r) => Ok(r),
                Response::Error(e) => Err(crate::transfer::app_error(e)),
                _ => Err(AppError::Protocol("expected vault status".into())),
            },
        }
    }

    async fn request(self, request: Request) -> Result<Response, AppError> {
        match self {
            Self::Daemon(root) => ipc::request(root, request).await,
            Self::Local(session) => session.request(request).await,
        }
    }
}

async fn execute(cli: Cli) -> CliOutcome {
    #[cfg(not(feature = "web"))]
    if matches!(cli.command, Commands::Ui { .. }) {
        return CliOutcome::from_app_error(&AppError::InvalidInput(
            "ui requires a web build. Run npm ci && npm run build in web/, then cargo build -p conclave --features web".into()
        ));
    }
    let overrides = cli.to_overrides();
    let config = match Config::resolve(overrides.clone()) {
        Ok(cfg) => cfg,
        Err(err) => return CliOutcome::from_app_error(&err),
    };

    if cli.offline {
        if matches!(cli.command, Commands::Daemon { .. } | Commands::Ui { .. }) {
            return CliOutcome::from_app_error(&AppError::InvalidInput(
                "--offline is for single commands. The daemon inherits the root policy".into(),
            ));
        }
        let wallet = match config.wallet_factory() {
            Ok(wallet) => wallet,
            Err(err) => return CliOutcome::from_app_error(&err),
        };
        let session =
            match daemon::LocalSession::start(config.clone(), wallet, crate::SystemClock).await {
                Ok(session) => session,
                Err(err) => return CliOutcome::from_app_error(&err),
            };
        let outcome = execute_command(cli, &config, &overrides, Client::Local(&session)).await;
        if let Err(err) = session.finish().await {
            return CliOutcome::from_app_error(&err);
        }
        outcome
    } else {
        execute_command(
            cli,
            &config,
            &overrides,
            Client::Daemon(&config.general.data_dir),
        )
        .await
    }
}

async fn execute_command(
    cli: Cli,
    config: &Config,
    overrides: &Overrides,
    root: Client<'_>,
) -> CliOutcome {
    let json = cli.json;
    let vault_selector = cli.vault.clone();
    match cli.command {
        Commands::Init {
            name,
            threshold,
            total,
            alias,
            airgap,
        } => {
            if airgap {
                if let Err(err) = config.validate_offline() {
                    return CliOutcome::from_app_error(&err);
                }
            }
            let resolved_alias = alias
                .or_else(|| name.clone())
                .unwrap_or_else(|| "initiator".to_string());
            let relays = if cli.relays.is_empty() {
                None
            } else {
                Some(cli.relays)
            };
            let req = Request::Init {
                name,
                threshold_m: threshold,
                total_n: total,
                network: Some(config.general.network),
                alias: resolved_alias,
                relays,
                airgap_only: airgap,
            };
            dispatch_ipc(root, req, json).await
        }
        Commands::Join {
            invite,
            alias,
            airgap,
        } => {
            let invite_secret = match read_invite_input(invite) {
                Ok(inv) => inv,
                Err(err) => return CliOutcome::from_app_error(&err),
            };
            let params = match InviteParams::parse_any(&invite_secret) {
                Ok(p) => p,
                Err(_) => {
                    return CliOutcome::from_app_error(&AppError::InvalidInput(
                        "invalid invite URI or cv1 token".into(),
                    ));
                }
            };
            let resolved_alias = alias
                .or_else(|| params.name.clone())
                .unwrap_or_else(|| "joiner".to_string());
            if airgap || params.airgap_only {
                if let Err(err) = config.validate_offline() {
                    return CliOutcome::from_app_error(&err);
                }
            }
            let invite = invite_secret.to_string();
            let req = if airgap {
                Request::JoinAirgap {
                    invite,
                    alias: resolved_alias,
                }
            } else {
                Request::Join {
                    invite,
                    alias: resolved_alias,
                }
            };
            dispatch_ipc(root, req, json).await
        }
        Commands::Export {
            out, armor, peer, ..
        } => {
            let vault = match fetch_selected_vault(root, vault_selector.as_deref()).await {
                Ok(v) => v,
                Err(err) => return err,
            };
            match export_batch(root, vault.vault_id, peer, out.as_deref(), armor, json).await {
                Ok(()) => CliOutcome::ok(),
                Err(err) => CliOutcome::from_app_error(&err),
            }
        }
        Commands::Import { path, .. } => {
            let vault = match fetch_selected_vault(root, vault_selector.as_deref()).await {
                Ok(v) => v,
                Err(err) => return err,
            };
            match import_batch(root, vault.vault_id, path.as_deref(), json).await {
                Ok(()) => CliOutcome::ok(),
                Err(err) => CliOutcome::from_app_error(&err),
            }
        }
        Commands::List => dispatch_ipc(root, Request::List, json).await,
        Commands::Status { verify_roster } => {
            let vault = match fetch_selected_vault(root, vault_selector.as_deref()).await {
                Ok(v) => v,
                Err(err) => return err,
            };
            dispatch_ipc_with_roster_flag(
                root,
                Request::Status {
                    vault_id: vault.vault_id,
                    verify_roster,
                },
                json,
                verify_roster,
            )
            .await
        }
        Commands::Sync { wait } => {
            let vault = match fetch_selected_vault(root, vault_selector.as_deref()).await {
                Ok(v) => v,
                Err(err) => return err,
            };
            dispatch_ipc(
                root,
                Request::Sync {
                    vault_id: vault.vault_id,
                    wait,
                },
                json,
            )
            .await
        }
        Commands::Propose {
            to,
            amount,
            memo,
            sweep_all,
            signers,
        } => {
            let vault = match fetch_selected_vault(root, vault_selector.as_deref()).await {
                Ok(v) => v,
                Err(err) => return err,
            };
            // Threshold one has no peer flags. Preserve the online request unless
            // this vault has negotiated an online source for hybrid settlement.
            let selection = if !signers.is_empty() {
                Some(signers)
            } else if vault.threshold_m == 1 && !sweep_all {
                match root.read_status(vault.vault_id).await {
                    Ok(r) => r.airgap.view_source.map(|_| Vec::new()),
                    Err(err) => return CliOutcome::from_app_error(&err),
                }
            } else {
                None
            };
            let req = match build_propose_request(&vault, to, amount, memo, sweep_all, selection) {
                Ok(r) => r,
                Err(err) => return CliOutcome::from_app_error(&err),
            };
            dispatch_ipc(root, req, json).await
        }
        Commands::Inspect { proposal_id } => {
            let vault = match fetch_selected_vault(root, vault_selector.as_deref()).await {
                Ok(v) => v,
                Err(err) => return err,
            };
            let pid = match resolve_proposal_arg(root, vault.vault_id, proposal_id.as_deref()).await
            {
                Ok(p) => p,
                Err(err) => return err,
            };
            dispatch_ipc(
                root,
                Request::Inspect {
                    vault_id: vault.vault_id,
                    proposal_id: pid,
                },
                json,
            )
            .await
        }
        Commands::Approve { proposal_id } => {
            let vault = match fetch_selected_vault(root, vault_selector.as_deref()).await {
                Ok(v) => v,
                Err(err) => return err,
            };
            let pid = match resolve_proposal_arg(root, vault.vault_id, proposal_id.as_deref()).await
            {
                Ok(p) => p,
                Err(err) => return err,
            };
            dispatch_ipc(
                root,
                Request::Approve {
                    vault_id: vault.vault_id,
                    proposal_id: pid,
                },
                json,
            )
            .await
        }
        Commands::Reject {
            proposal_id,
            reason,
        } => {
            let vault = match fetch_selected_vault(root, vault_selector.as_deref()).await {
                Ok(v) => v,
                Err(err) => return err,
            };
            let pid = match resolve_proposal_arg(root, vault.vault_id, proposal_id.as_deref()).await
            {
                Ok(p) => p,
                Err(err) => return err,
            };
            dispatch_ipc(
                root,
                Request::Reject {
                    vault_id: vault.vault_id,
                    proposal_id: pid,
                    reason: reason.unwrap_or_else(|| "rejected by operator".to_string()),
                },
                json,
            )
            .await
        }
        Commands::Cancel { proposal_id } => {
            let vault = match fetch_selected_vault(root, vault_selector.as_deref()).await {
                Ok(v) => v,
                Err(err) => return err,
            };
            let pid = match resolve_proposal_arg(root, vault.vault_id, proposal_id.as_deref()).await
            {
                Ok(p) => p,
                Err(err) => return err,
            };
            dispatch_ipc(
                root,
                Request::Cancel {
                    vault_id: vault.vault_id,
                    proposal_id: pid,
                },
                json,
            )
            .await
        }
        Commands::Audit => {
            let vault = match fetch_selected_vault(root, vault_selector.as_deref()).await {
                Ok(v) => v,
                Err(err) => return err,
            };
            dispatch_ipc(
                root,
                Request::Audit {
                    vault_id: vault.vault_id,
                },
                json,
            )
            .await
        }
        #[cfg(feature = "web")]
        Commands::Ui { .. } => match crate::web::run(config, wait_for_shutdown_signal()).await {
            Ok(()) => CliOutcome::ok(),
            Err(err) => CliOutcome::from_app_error(&err),
        },
        #[cfg(not(feature = "web"))]
        Commands::Ui { .. } => unreachable!("handled before config resolution"),
        Commands::Daemon { foreground } => {
            match run_daemon_cmd(config, foreground, json, overrides, &cli.relays).await {
                Ok(()) => CliOutcome::ok(),
                Err(err) => CliOutcome::from_app_error(&err),
            }
        }
    }
}

fn read_bundle(path: &Path) -> Result<Vec<u8>, AppError> {
    use std::os::unix::fs::OpenOptionsExt;
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(AppError::InvalidInput(
            "expected a regular CVMSG file".into(),
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(AppError::InvalidInput(
            "expected a regular CVMSG file".into(),
        ));
    }
    let mut data = Vec::new();
    file.take(cvmsg::MAX_ARMOR_BYTES as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > cvmsg::MAX_ARMOR_BYTES {
        return Err(AppError::InvalidInput("CVMSG input exceeds 12 MiB".into()));
    }
    Ok(data)
}

fn install_private(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(AppError::InvalidInput(
            "expected a real destination directory".into(),
        ));
    }
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    temp.flush()?;
    temp.as_file().sync_all()?;
    // A hard link publishes only the complete file. EEXIST also protects dangling symlinks.
    fs::hard_link(temp.path(), path)?;
    temp.close()?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn decode_bundle(data: &[u8], vault_id: VaultId) -> Result<cvmsg::Bundle, AppError> {
    let bundle = cvmsg::decode(data).map_err(|err| match err {
        cvmsg::AirgapError::InvalidChecksum | cvmsg::AirgapError::VaultPrefixMismatch => {
            AppError::Protocol(err.to_string())
        }
        _ => AppError::InvalidInput(err.to_string()),
    })?;
    if bundle.vault_id != vault_id {
        return Err(AppError::Protocol(
            "CVMSG does not match the selected vault".into(),
        ));
    }
    Ok(bundle)
}

pub(crate) fn file_destination(
    status: &VaultStatusReport,
    peer: Option<u16>,
) -> Result<(Option<u16>, [u8; 32]), AppError> {
    let peers = &status.airgap.peers;
    let seat = match peer {
        Some(seat) if peers.iter().any(|p| p.seat == Some(seat)) => Some(seat),
        Some(_) => {
            return Err(AppError::InvalidInput(
                "unknown file peer. Omit --peer before roster pinning or check status".into(),
            ));
        }
        None => {
            let mut pending = peers.iter().filter(|p| p.pending > 0);
            let only = pending
                .next()
                .ok_or_else(|| AppError::InvalidState("no pending offline frames".into()))?;
            if pending.next().is_some() {
                return Err(AppError::InvalidInput(
                    "multiple destinations pending. Specify --peer SEAT".into(),
                ));
            }
            only.seat
        }
    };
    let key = match seat {
        None => [0; 32],
        Some(i) => {
            status
                .roster_members
                .iter()
                .find(|m| m.index == i)
                .ok_or_else(|| AppError::Protocol("file peer absent from roster".into()))?
                .sig_pk
        }
    };
    Ok((seat, key))
}

async fn export_batch(
    root: Client<'_>,
    vault_id: VaultId,
    peer: Option<u16>,
    out: Option<&Path>,
    armor: bool,
    json: bool,
) -> Result<(), AppError> {
    let status = root.read_status(vault_id).await?;
    let (seat, key) = file_destination(&status, peer)?;
    let data = match root {
        Client::Daemon(dir) => crate::transfer::export_bundle(dir, vault_id, key).await?,
        Client::Local(session) => session.export_bundle(vault_id, key).await?,
    };
    let bundle = decode_bundle(&data, vault_id)?;
    let bytes = if armor {
        cvmsg::encode(&bundle, true).map_err(|e| AppError::InvalidInput(e.to_string()))?
    } else {
        data
    };
    if let Some(path) = out {
        install_private(path, &bytes)?;
    } else {
        crate::qr::display(&bytes).await?;
    }
    let frames = bundle.frames.len();
    if json {
        print_json_value(&serde_json::json!({
            "vault_id":hex::encode(vault_id), "peer":seat, "frames":frames,
            "bytes":bytes.len(), "armor":armor, "phase":PhaseJson::from(&status.phase),
        }));
    } else {
        let dest = seat.map_or_else(|| "bootstrap group".into(), |s| format!("seat {s}"));
        println!("Exported {frames} frames for {dest}. Copies retained until receipt.");
    }
    Ok(())
}

async fn import_batch(
    root: Client<'_>,
    vault_id: VaultId,
    path: Option<&Path>,
    json: bool,
) -> Result<(), AppError> {
    let input = match path {
        Some(path) => read_bundle(path)?,
        None => crate::qr::scan().await?,
    };
    let bundle = decode_bundle(&input, vault_id)?;
    let data = cvmsg::encode(&bundle, false).map_err(|e| AppError::InvalidInput(e.to_string()))?;
    let report = match root {
        Client::Daemon(dir) => crate::transfer::import_bundle(dir, vault_id, &data).await?,
        Client::Local(session) => session.import_bundle(vault_id, &data).await?,
    };
    if json {
        print_json_value(&report);
    } else {
        print_counts(&report);
    }
    if report.rejected > 0 {
        return Err(AppError::Protocol(
            "one or more frames rejected. Check import counts".into(),
        ));
    }
    Ok(())
}

fn print_counts(report: &crate::transfer::ImportReport) {
    println!(
        "Applied {}, duplicate {}, deferred {}, rejected {}",
        report.applied, report.duplicate, report.deferred, report.rejected
    );
}

fn read_invite_input(arg: Option<String>) -> Result<Zeroizing<String>, AppError> {
    match arg {
        Some(raw) if raw != "-" => {
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                return Err(AppError::InvalidInput("invite must not be empty".into()));
            }
            Ok(Zeroizing::new(trimmed))
        }
        Some(_) => read_invite_from_stdin(),
        None => {
            if io::stdin().is_terminal() {
                return Err(AppError::InvalidInput(
                    "missing invite argument; pass URI/cv1 token, '-', or pipe via stdin".into(),
                ));
            }
            read_invite_from_stdin()
        }
    }
}

fn read_invite_from_stdin() -> Result<Zeroizing<String>, AppError> {
    let mut limited = io::stdin().lock().take((MAX_INVITE_INPUT_BYTES + 1) as u64);
    let mut buf = Zeroizing::new(String::new());
    limited
        .read_to_string(&mut buf)
        .map_err(|_| AppError::InvalidInput("failed reading invite from stdin".into()))?;
    if buf.len() > MAX_INVITE_INPUT_BYTES {
        return Err(AppError::InvalidInput(
            "stdin invite exceeds maximum allowed length".into(),
        ));
    }
    let trimmed = buf.trim().to_string();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput(
            "stdin did not contain an invite URI or cv1 token".into(),
        ));
    }
    Ok(Zeroizing::new(trimmed))
}

fn build_propose_request(
    vault: &VaultSummary,
    to: Vec<String>,
    amount: Vec<String>,
    memo: Option<String>,
    sweep_all: bool,
    selection: Option<Vec<u16>>,
) -> Result<Request, AppError> {
    let memo_bytes = memo.unwrap_or_default().into_bytes();
    if sweep_all {
        if !amount.is_empty() {
            return Err(AppError::InvalidInput(
                "cannot specify --amount with --sweep-all".into(),
            ));
        }
        if to.len() != 1 {
            return Err(AppError::InvalidInput(
                "--sweep-all requires exactly one --to destination address".into(),
            ));
        }
        let address = to[0].trim().to_string();
        validate_monero_address(&address, vault.network)?;
        return Ok(Request::Sweep {
            vault_id: vault.vault_id,
            address,
            memo: memo_bytes,
        });
    }

    if to.is_empty() {
        return Err(AppError::InvalidInput(
            "propose requires at least one --to and --amount pair, or --sweep-all".into(),
        ));
    }
    if to.len() != amount.len() {
        return Err(AppError::InvalidInput(format!(
            "mismatched destination count ({}) and amount count ({})",
            to.len(),
            amount.len()
        )));
    }

    let mut destinations = Vec::with_capacity(to.len());
    for (raw_addr, raw_amt) in to.into_iter().zip(amount) {
        let addr = raw_addr.trim().to_string();
        validate_monero_address(&addr, vault.network)?;
        let piconero = parse_xmr(&raw_amt)?;
        destinations.push((addr, piconero));
    }

    if let Some(signers) = selection {
        if signers.len() + 1 != usize::from(vault.threshold_m)
            || signers.iter().any(|s| *s >= vault.total_n)
            || signers
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != signers.len()
        {
            return Err(AppError::InvalidInput(
                "select exactly M-1 distinct peer seats with --signer".into(),
            ));
        }
        return Ok(Request::ProposeHybrid {
            vault_id: vault.vault_id,
            destinations,
            memo: memo_bytes,
            signers,
        });
    }
    Ok(Request::Propose {
        vault_id: vault.vault_id,
        destinations,
        memo: memo_bytes,
    })
}

async fn fetch_selected_vault(
    root: Client<'_>,
    selector: Option<&str>,
) -> Result<VaultSummary, CliOutcome> {
    let resp = root
        .request(Request::List)
        .await
        .map_err(|e| CliOutcome::from_app_error(&e))?;
    match resp {
        Response::VaultList { vaults } => resolve_vault_summary(selector, &vaults)
            .cloned()
            .map_err(|e| CliOutcome::from_app_error(&e)),
        Response::Error(err) => Err(CliOutcome::from_ipc_error(err)),
        other => Err(CliOutcome::from_app_error(&AppError::Protocol(format!(
            "unexpected IPC response to List: {other:?}"
        )))),
    }
}

async fn resolve_proposal_arg(
    root: Client<'_>,
    vault_id: VaultId,
    raw: Option<&str>,
) -> Result<Option<ProposalId>, CliOutcome> {
    let Some(sel) = raw.map(str::trim) else {
        return Ok(None);
    };
    if sel.is_empty() || sel.len() > 64 || !sel.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliOutcome::from_app_error(&AppError::InvalidInput(
            "proposal_id must be a valid hex ID or prefix".into(),
        )));
    }
    let lower = sel.to_ascii_lowercase();
    if lower.len() == 64 {
        let bytes = hex::decode(&lower).map_err(|_| {
            CliOutcome::from_app_error(&AppError::InvalidInput("invalid proposal_id hex".into()))
        })?;
        let pid = ProposalId::try_from(bytes.as_slice()).map_err(|_| {
            CliOutcome::from_app_error(&AppError::InvalidInput("invalid proposal_id length".into()))
        })?;
        return Ok(Some(pid));
    }

    let report = root
        .read_status(vault_id)
        .await
        .map_err(|e| CliOutcome::from_app_error(&e))?;

    let mut candidates = Vec::new();
    if let Some(active) = &report.active_proposal {
        candidates.push(active.proposal_id);
    }
    for p in &report.pending_proposals {
        if !candidates.contains(&p.proposal_id) {
            candidates.push(p.proposal_id);
        }
    }
    for q in &report.quarantined_proposals {
        if !candidates.contains(&q.proposal_id) {
            candidates.push(q.proposal_id);
        }
    }

    let matches: Vec<ProposalId> = candidates
        .into_iter()
        .filter(|pid| hex::encode(pid).starts_with(&lower))
        .collect();
    match matches.len() {
        0 => Err(CliOutcome::from_app_error(&AppError::InvalidInput(format!(
            "no proposal matches prefix '{sel}'"
        )))),
        1 => Ok(Some(matches[0])),
        n => Err(CliOutcome::from_app_error(&AppError::InvalidInput(format!(
            "ambiguous proposal prefix '{sel}' matched {n} proposals"
        )))),
    }
}

async fn dispatch_ipc(root: Client<'_>, req: Request, json: bool) -> CliOutcome {
    dispatch_ipc_with_roster_flag(root, req, json, false).await
}

async fn dispatch_ipc_with_roster_flag(
    root: Client<'_>,
    req: Request,
    json: bool,
    verify_roster: bool,
) -> CliOutcome {
    let resp = match root.request(req).await {
        Ok(r) => r,
        Err(err) => return CliOutcome::from_app_error(&err),
    };
    render_response(resp, json, verify_roster)
}

fn render_response(resp: Response, json: bool, verify_roster: bool) -> CliOutcome {
    match resp {
        Response::Error(err) => CliOutcome::from_ipc_error(err),
        Response::Initialized(init) => {
            if json {
                print_json_value(&InitJson::from(&init));
            } else {
                print_init_human(&init);
            }
            CliOutcome::ok()
        }
        Response::Joined(summary) => {
            if json {
                print_json_value(&VaultSummaryJson::from(&summary));
            } else {
                println!(
                    "Joined vault {} ({}/{} on {})",
                    hex::encode(summary.vault_id),
                    summary.threshold_m,
                    summary.total_n,
                    summary.network.as_str()
                );
                print_vault_summary_line(&summary);
            }
            CliOutcome::ok()
        }
        Response::VaultList { vaults } => {
            if json {
                #[derive(Serialize)]
                struct ListWrap {
                    vaults: Vec<VaultSummaryJson>,
                }
                let list = ListWrap {
                    vaults: vaults.iter().map(VaultSummaryJson::from).collect(),
                };
                print_json_value(&list);
            } else if vaults.is_empty() {
                println!("No local vaults found.");
            } else {
                for v in &vaults {
                    print_vault_summary_line(v);
                }
            }
            CliOutcome::ok()
        }
        Response::Status(report)
        | Response::Synced(report)
        | Response::ProposalCreated(report)
        | Response::Approved(report)
        | Response::Rejected(report)
        | Response::Cancelled(report) => {
            if json {
                print_json_value(&StatusJson::from(&report));
            } else {
                print_status_human(&report, verify_roster);
            }
            CliOutcome::ok()
        }
        Response::Inspected(insp) => {
            if json {
                print_json_value(&InspectedJson::from(&insp));
            } else {
                print_inspected_human(&insp);
            }
            CliOutcome::ok()
        }
        Response::AuditPage(_) => {
            CliOutcome::from_app_error(&AppError::InvalidState("unexpected audit page".into()))
        }
        Response::AuditLog(report) => {
            if json {
                print_json_value(&AuditJson::from(&report));
            } else {
                print_audit_human(&report);
            }
            if report.chain_valid {
                CliOutcome::ok()
            } else {
                CliOutcome {
                    exit_code: ErrorCategory::SecurityVerification.exit_code(),
                    message: Some("audit log hash chain verification failed".into()),
                    category: Some(ErrorCategory::SecurityVerification),
                }
            }
        }
        Response::Pong(health) => {
            if json {
                print_json_value(&health);
            } else {
                println!(
                    "Daemon v{} ({}, tor={:?}, vaults={})",
                    health.daemon_version,
                    health.network.as_str(),
                    health.tor_mode,
                    health.vault_count
                );
            }
            CliOutcome::ok()
        }
    }
}

fn print_json_value<T: Serialize>(value: &T) {
    if let Ok(text) = serde_json::to_string_pretty(value) {
        println!("{text}");
    }
}

fn render_terminal_qr(data: &str) -> Result<String, AppError> {
    let code = QrCode::new(data.as_bytes())
        .map_err(|e| AppError::InvalidState(format!("failed generating QR code: {e}")))?;
    Ok(code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .build())
}

fn print_init_human(init: &InitializedVault) {
    println!("Vault ID:     {}", hex::encode(init.vault_id));
    if let Some(name) = &init.name {
        println!("Name:         {name}");
    }
    println!(
        "Threshold:    {}-of-{} ({})",
        init.threshold_m,
        init.total_n,
        init.network.as_str()
    );
    println!("Invite URI:   {}", init.invite_uri);
    println!("Invite Token: {}", init.invite_token);
    if let Ok(qr) = render_terminal_qr(&init.invite_token) {
        println!("\n{qr}");
    }
}

fn format_phase(phase: &VaultPhaseSummary) -> String {
    match phase {
        VaultPhaseSummary::Joining => "Joining".to_string(),
        VaultPhaseSummary::RosterLocking => "RosterLocking".to_string(),
        VaultPhaseSummary::KexRound { round } => format!("KexRound({round})"),
        VaultPhaseSummary::VerifyingAddress => "VerifyingAddress".to_string(),
        VaultPhaseSummary::Active { epoch, substate } => {
            let sub = match substate {
                EpochSubStateSummary::Syncing => "Syncing".to_string(),
                EpochSubStateSummary::Ready => "Ready".to_string(),
                EpochSubStateSummary::Proposed {
                    active_proposal_id,
                    competing_count,
                } => format!(
                    "Proposed({}, competing={competing_count})",
                    &hex::encode(active_proposal_id)[..12]
                ),
                EpochSubStateSummary::Signing { active_proposal_id } => {
                    format!("Signing({})", &hex::encode(active_proposal_id)[..12])
                }
            };
            format!("Active(epoch={epoch}, {sub})")
        }
        VaultPhaseSummary::Faulted { reason } => format!("Faulted({reason})"),
    }
}

fn print_vault_summary_line(v: &VaultSummary) {
    let short_id = &hex::encode(v.vault_id)[..12];
    let name = v.name.as_deref().unwrap_or("(unnamed)");
    let bal = match (v.unlocked_balance_piconero, v.balance_piconero) {
        (Some(u), Some(t)) => format!("{} / {} XMR", format_xmr(u), format_xmr(t)),
        _ => "unavailable".to_string(),
    };
    println!(
        "{short_id}  {name}  {}/{}  {}  {}  epoch={}  balance={}  pending={}{}",
        v.threshold_m,
        v.total_n,
        v.network.as_str(),
        format_phase(&v.phase),
        v.current_epoch,
        bal,
        v.pending_actions,
        if v.halted_pending_recovery {
            " [RECOVERY_HALT]"
        } else {
            ""
        }
    );
}

fn print_recovery(recovery: &Option<ipc::RecoverySummary>) {
    if let Some(pending) = recovery {
        println!(
            "HaltedPendingRecovery epoch {} ({})",
            pending.epoch, pending.operation
        );
    }
}

fn print_status_human(r: &VaultStatusReport, verify_roster: bool) {
    println!("Vault ID:     {}", hex::encode(r.vault_id));
    print_recovery(&r.recovery);
    if let Some(name) = &r.name {
        println!("Name:         {name}");
    }
    println!(
        "Threshold:    {}-of-{} ({})",
        r.threshold_m,
        r.total_n,
        r.network.as_str()
    );
    let seat = r
        .local_index
        .map_or_else(|| "unassigned".to_string(), |i| i.to_string());
    println!("Local Seat:   {seat} ({})", r.local_alias);
    println!("Phase:        {}", format_phase(&r.phase));
    println!(
        "Address:      {}",
        r.primary_address
            .as_deref()
            .unwrap_or("(pending DKG completion)")
    );
    println!(
        "SAS Roster:   {}",
        r.sas_words
            .as_deref()
            .unwrap_or("(pending roster lock)")
    );
    let bal_str = match (r.unlocked_balance_piconero, r.balance_piconero) {
        (Some(u), Some(t)) => format!("{} unlocked / {} total XMR", format_xmr(u), format_xmr(t)),
        _ => "unavailable".to_string(),
    };
    println!("Balance:      {bal_str}");
    println!(
        "Sync State:   {}/{} co-signers synced (wallet height {})",
        r.synced_peers_count, r.required_sync_peers, r.wallet_height
    );
    println!("Transport:    {:?}", r.transport_status);

    print_airgap(&r.airgap);
    if let Some(error) = &r.last_wallet_error {
        println!("Wallet error: {error}");
    }
    if let Some(error) = &r.last_transport_error {
        println!("Delivery error: {error}");
    }
    if let Some(active) = &r.active_proposal {
        println!(
            "Fee {} XMR, change {} XMR",
            format_xmr(active.fee),
            format_xmr(active.change_amount)
        );
        println!(
            "Baton:        proposal={} step={}/{} signers={:?} next={:?} approved={} approvals={:?} rejections={}",
            hex::encode(active.proposal_id),
            active.baton_step,
            r.threshold_m,
            active.baton_signers,
            active.assigned_next,
            active.local_approved,
            active.approvals,
            active.rejections.len()
        );
    } else {
        println!("Baton:        none");
    }

    if verify_roster {
        if let Some(rh) = r.roster_hash {
            let derived = sas_from_roster_hash(&rh);
            let matched = r.sas_words.as_deref() == Some(derived.as_str());
            println!(
                "Roster Hash:  {} (SAS verified: {matched})",
                hex::encode(rh)
            );
        }
        for m in &r.roster_members {
            println!(
                "  Seat {}: alias={} sig_pk={} nostr_pk={} synced={}",
                m.index,
                m.alias,
                hex::encode(m.sig_pk),
                hex::encode(m.nostr_pk),
                m.synced
            );
        }
    }
}

fn print_airgap(status: &ipc::AirgapStatus) {
    for peer in &status.peers {
        let name = peer
            .seat
            .map_or_else(|| "bootstrap group".into(), |s| format!("seat {s}"));
        println!("File peer {name}, {} pending", peer.pending);
    }
    if let Some(last) = &status.last_import {
        print!("Last import at {} UTC ms. ", last.at_ms);
        print_counts(&last.report);
    }
    if status.relay_free {
        println!("Relay-free setup only. Settlement requires a connected broadcaster.");
    }
    if let Some(source) = status.view_source {
        println!("Output source seat {source}. An imported view does not verify chain freshness.");
        if let (Some(epoch), Some(seq), Some(digest)) =
            (status.view_epoch, status.view_sequence, &status.view_digest)
        {
            println!(
                "View epoch {epoch}, sequence {seq}, digest {digest}, usable {}",
                status.view_usable
            );
        } else {
            println!("Waiting for an agreed view.");
        }
    }
    for warning in [&status.single_source_warning, &status.output_sync_halt]
        .into_iter()
        .flatten()
    {
        println!("{warning}");
    }
    for signer in &status.selected_signers {
        println!(
            "Selected seat {} ({:?}), sig_pk={}",
            signer.seat, signer.alias, signer.sig_pk
        );
    }
    if let Some(window) = &status.next_signing_window {
        println!(
            "Local signing window [{} .. {}) UTC ms",
            window.start_ms, window.end_exclusive_ms
        );
    }
    if status.pending_handoff {
        println!("Signed. Return the handoff to the broadcaster and import completion.");
    }
}

fn print_inspected_human(insp: &InspectedProposal) {
    print_airgap(&insp.airgap);
    println!(
        "Proposal ID:  {} (verified locally via describe_transfer: {})",
        hex::encode(insp.proposal_id),
        insp.verified_locally
    );
    println!("Epoch:        {}", insp.epoch);
    println!("Proposer:     seat {}", insp.proposer);
    println!("Intent Hash:  {}", hex::encode(insp.verified_intent_hash));
    for (i, (addr, amt)) in insp.recipients.iter().enumerate() {
        println!(
            "Recipient #{}: {addr} -> {} XMR ({amt} piconero)",
            i + 1,
            format_xmr(*amt)
        );
    }
    println!(
        "Change:       {} -> {} XMR ({} piconero)",
        if insp.change_address.is_empty() {
            "(none)"
        } else {
            &insp.change_address
        },
        format_xmr(insp.change_amount),
        insp.change_amount
    );
    println!(
        "Fee:          {} XMR ({} piconero)",
        format_xmr(insp.fee),
        insp.fee
    );
    println!("Unlock Time:  {}", insp.unlock_time);
    println!(
        "Amount In:    {} XMR ({} piconero)",
        format_xmr(insp.amount_in),
        insp.amount_in
    );
    println!("Eligible:     {:?}", insp.eligible_signers);
    println!(
        "Baton:        step={} signers={:?} next={:?}",
        insp.baton_step, insp.baton_signers, insp.assigned_next
    );
    if !insp.encrypted_memo.is_empty() {
        println!(
            "Memo:         {}",
            String::from_utf8_lossy(&insp.encrypted_memo)
        );
    }
}

fn print_audit_human(report: &AuditReport) {
    println!("Vault ID:     {}", hex::encode(report.vault_id));
    print_recovery(&report.recovery);
    println!(
        "Audit Chain:  {}",
        if report.chain_valid {
            "VALID"
        } else {
            "INVALID (tampering detected)"
        }
    );
    for entry in &report.entries {
        println!(
            "#{} [{}] {} — {} ({})",
            entry.seq,
            entry.timestamp_ms,
            entry.kind,
            entry.summary,
            &hex::encode(entry.entry_blake3)[..12]
        );
    }
}

async fn run_daemon_cmd(
    config: &Config,
    foreground: bool,
    json: bool,
    overrides: &Overrides,
    relays: &[String],
) -> Result<(), AppError> {
    config.validate()?;
    if foreground {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(());
        });
        return daemon::serve(config.clone(), shutdown_rx).await;
    }

    if matches!(config.unlock, UnlockSource::Prompt) {
        return Err(AppError::InvalidInput(
            "background daemon startup requires --passphrase-file (or run with --foreground)".into(),
        ));
    }
    let data_dir = config.ensure_data_dir()?;
    let log_path = data_dir.join("daemon.log");
    ensure_private_dir(data_dir)?;
    let log_file = open_private_log_file(&log_path)?;
    let stderr_file = log_file.try_clone()?;

    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    if let Some(cfg) = &overrides.config_path {
        cmd.arg("--config").arg(cfg);
    }
    if let Some(dd) = &overrides.data_dir {
        cmd.arg("--data-dir").arg(dd);
    }
    if let Some(net) = &overrides.network {
        cmd.arg("--network").arg(net);
    }
    if let Some(lvl) = &overrides.log_level {
        cmd.arg("--log-level").arg(lvl);
    }
    if let Some(tm) = &overrides.tor_mode {
        cmd.arg("--tor-mode").arg(tm);
    }
    if let Some(tp) = &overrides.tor_proxy {
        cmd.arg("--tor-proxy").arg(tp);
    }
    for relay in relays {
        cmd.arg("--relay").arg(relay);
    }
    if let Some(da) = &overrides.daemon_address {
        cmd.arg("--daemon-address").arg(da);
    }
    if let Some(bin) = &overrides.monero_wallet_rpc_bin {
        cmd.arg("--monero-wallet-rpc-bin").arg(bin);
    }
    if let Some(pf) = &overrides.passphrase_file {
        cmd.arg("--passphrase-file").arg(pf);
    }
    if let Some(fd) = overrides.passphrase_fd {
        cmd.arg("--passphrase-fd").arg(fd.to_string());
    }
    cmd.arg("daemon")
        .arg("--foreground")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(stderr_file));

    let mut child = cmd.spawn()?;
    let sock = daemon::daemon_socket_path(data_dir);
    let deadline = Instant::now() + DAEMON_READY_TIMEOUT;
    loop {
        if sock.exists() && ipc::request(data_dir, Request::Ping).await.is_ok() {
            if json {
                #[derive(Serialize)]
                struct DaemonStarted {
                    status: &'static str,
                    pid: u32,
                    socket: String,
                }
                print_json_value(&DaemonStarted {
                    status: "running",
                    pid: child.id(),
                    socket: sock.display().to_string(),
                });
            } else {
                println!(
                    "Conclave daemon started (pid={}, socket={})",
                    child.id(),
                    sock.display()
                );
            }
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            return Err(AppError::InvalidState(format!(
                "daemon exited prematurely with status {status}; check {}",
                log_path.display()
            )));
        }
        if Instant::now() >= deadline {
            return Err(AppError::InvalidState(format!(
                "timed out waiting for daemon socket at {}",
                sock.display()
            )));
        }
        tokio::time::sleep(DAEMON_READY_POLL).await;
    }
}

fn open_private_log_file(path: &Path) -> Result<fs::File, AppError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AppError::InvalidState(format!(
                "refusing symlink at {}",
                path.display()
            )));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        Ok(OpenOptions::new().create(true).append(true).open(path)?)
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

// --- JSON DTOs formatting 32-byte IDs/hashes as lowercase hex strings ---

#[derive(Serialize)]
struct InitJson<'a> {
    vault_id: String,
    name: &'a Option<String>,
    network: &'a str,
    threshold_m: u16,
    total_n: u16,
    invite_uri: &'a str,
    invite_token: &'a str,
}

impl<'a> From<&'a InitializedVault> for InitJson<'a> {
    fn from(v: &'a InitializedVault) -> Self {
        Self {
            vault_id: hex::encode(v.vault_id),
            name: &v.name,
            network: v.network.as_str(),
            threshold_m: v.threshold_m,
            total_n: v.total_n,
            invite_uri: &v.invite_uri,
            invite_token: &v.invite_token,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "substate", rename_all = "snake_case")]
enum SubstateJson {
    Syncing,
    Ready,
    Proposed {
        active_proposal_id: String,
        competing_count: usize,
    },
    Signing {
        active_proposal_id: String,
    },
}

#[derive(Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
enum PhaseJson {
    Joining,
    RosterLocking,
    KexRound { round: u8 },
    VerifyingAddress,
    Active { epoch: u64, substate: SubstateJson },
    Faulted { reason: String },
}

impl From<&VaultPhaseSummary> for PhaseJson {
    fn from(p: &VaultPhaseSummary) -> Self {
        match p {
            VaultPhaseSummary::Joining => Self::Joining,
            VaultPhaseSummary::RosterLocking => Self::RosterLocking,
            VaultPhaseSummary::KexRound { round } => Self::KexRound { round: *round },
            VaultPhaseSummary::VerifyingAddress => Self::VerifyingAddress,
            VaultPhaseSummary::Active { epoch, substate } => Self::Active {
                epoch: *epoch,
                substate: match substate {
                    EpochSubStateSummary::Syncing => SubstateJson::Syncing,
                    EpochSubStateSummary::Ready => SubstateJson::Ready,
                    EpochSubStateSummary::Proposed {
                        active_proposal_id,
                        competing_count,
                    } => SubstateJson::Proposed {
                        active_proposal_id: hex::encode(active_proposal_id),
                        competing_count: *competing_count,
                    },
                    EpochSubStateSummary::Signing { active_proposal_id } => SubstateJson::Signing {
                        active_proposal_id: hex::encode(active_proposal_id),
                    },
                },
            },
            VaultPhaseSummary::Faulted { reason } => Self::Faulted {
                reason: reason.clone(),
            },
        }
    }
}

#[derive(Serialize)]
struct VaultSummaryJson {
    vault_id: String,
    name: Option<String>,
    network: &'static str,
    threshold_m: u16,
    total_n: u16,
    phase: PhaseJson,
    current_epoch: u64,
    balance_piconero: Option<u64>,
    unlocked_balance_piconero: Option<u64>,
    pending_actions: usize,
    transport_status: ipc::TransportStatusSummary,
    halted_pending_recovery: bool,
}

impl From<&VaultSummary> for VaultSummaryJson {
    fn from(v: &VaultSummary) -> Self {
        Self {
            vault_id: hex::encode(v.vault_id),
            name: v.name.clone(),
            network: v.network.as_str(),
            threshold_m: v.threshold_m,
            total_n: v.total_n,
            phase: PhaseJson::from(&v.phase),
            current_epoch: v.current_epoch,
            balance_piconero: v.balance_piconero,
            unlocked_balance_piconero: v.unlocked_balance_piconero,
            pending_actions: v.pending_actions,
            transport_status: v.transport_status,
            halted_pending_recovery: v.halted_pending_recovery,
        }
    }
}

#[derive(Serialize)]
struct RosterMemberJson {
    index: u16,
    alias: String,
    sig_pk: String,
    nostr_pk: String,
    synced: bool,
}

#[derive(Serialize)]
struct PendingProposalJson {
    proposal_id: String,
    proposer: u16,
    destinations: Vec<(String, u64)>,
    fee: u64,
}

#[derive(Serialize)]
struct ActiveProposalJson {
    proposal_id: String,
    proposer: u16,
    destinations: Vec<(String, u64)>,
    fee: u64,
    change_amount: u64,
    verified_intent_hash: String,
    baton_step: u16,
    baton_signers: Vec<u16>,
    assigned_next: Option<(u16, u64)>,
    approvals: Vec<u16>,
    rejections: Vec<(u16, String)>,
    local_approved: bool,
}

impl From<&ActiveProposalSummary> for ActiveProposalJson {
    fn from(a: &ActiveProposalSummary) -> Self {
        Self {
            proposal_id: hex::encode(a.proposal_id),
            proposer: a.proposer,
            destinations: a.destinations.clone(),
            fee: a.fee,
            change_amount: a.change_amount,
            verified_intent_hash: hex::encode(a.verified_intent_hash),
            baton_step: a.baton_step,
            baton_signers: a.baton_signers.clone(),
            assigned_next: a.assigned_next,
            approvals: a.approvals.clone(),
            rejections: a.rejections.clone(),
            local_approved: a.local_approved,
        }
    }
}

#[derive(Serialize)]
struct QuarantinedJson {
    proposal_id: String,
    proposer: u16,
    reason: String,
}

#[derive(Serialize)]
struct StatusJson {
    airgap: ipc::AirgapStatus,
    vault_id: String,
    name: Option<String>,
    network: &'static str,
    threshold_m: u16,
    total_n: u16,
    local_index: Option<u16>,
    local_alias: String,
    phase: PhaseJson,
    primary_address: Option<String>,
    sas_words: Option<String>,
    roster_hash: Option<String>,
    roster_members: Vec<RosterMemberJson>,
    balance_piconero: Option<u64>,
    unlocked_balance_piconero: Option<u64>,
    wallet_height: u64,
    synced_peers_count: usize,
    required_sync_peers: usize,
    transport_status: ipc::TransportStatusSummary,
    last_transport_error: Option<String>,
    last_wallet_error: Option<String>,
    halted_pending_recovery: bool,
    halted_recovery_epochs: Vec<u64>,
    recovery: Option<ipc::RecoverySummary>,
    pending_outbox_len: usize,
    pending_proposals: Vec<PendingProposalJson>,
    active_proposal: Option<ActiveProposalJson>,
    quarantined_proposals: Vec<QuarantinedJson>,
    relay_urls: Vec<String>,
    rendezvous_retired: bool,
    auto_sync_post_spend: bool,
}

impl From<&VaultStatusReport> for StatusJson {
    fn from(r: &VaultStatusReport) -> Self {
        Self {
            airgap: r.airgap.clone(),
            vault_id: hex::encode(r.vault_id),
            name: r.name.clone(),
            network: r.network.as_str(),
            threshold_m: r.threshold_m,
            total_n: r.total_n,
            local_index: r.local_index,
            local_alias: r.local_alias.clone(),
            phase: PhaseJson::from(&r.phase),
            primary_address: r.primary_address.clone(),
            sas_words: r.sas_words.clone(),
            roster_hash: r.roster_hash.map(hex::encode),
            roster_members: r
                .roster_members
                .iter()
                .map(|m| RosterMemberJson {
                    index: m.index,
                    alias: m.alias.clone(),
                    sig_pk: hex::encode(m.sig_pk),
                    nostr_pk: hex::encode(m.nostr_pk),
                    synced: m.synced,
                })
                .collect(),
            balance_piconero: r.balance_piconero,
            unlocked_balance_piconero: r.unlocked_balance_piconero,
            wallet_height: r.wallet_height,
            synced_peers_count: r.synced_peers_count,
            required_sync_peers: r.required_sync_peers,
            transport_status: r.transport_status,
            last_transport_error: r.last_transport_error.clone(),
            last_wallet_error: r.last_wallet_error.clone(),
            halted_pending_recovery: r.halted_pending_recovery,
            halted_recovery_epochs: r.halted_recovery_epochs.clone(),
            recovery: r.recovery.clone(),
            pending_outbox_len: r.pending_outbox_len,
            pending_proposals: r
                .pending_proposals
                .iter()
                .map(|p| PendingProposalJson {
                    proposal_id: hex::encode(p.proposal_id),
                    proposer: p.proposer,
                    destinations: p.destinations.clone(),
                    fee: p.fee,
                })
                .collect(),
            active_proposal: r.active_proposal.as_ref().map(ActiveProposalJson::from),
            quarantined_proposals: r
                .quarantined_proposals
                .iter()
                .map(|q| QuarantinedJson {
                    proposal_id: hex::encode(q.proposal_id),
                    proposer: q.proposer,
                    reason: q.reason.clone(),
                })
                .collect(),
            relay_urls: r.relay_urls.clone(),
            rendezvous_retired: r.rendezvous_retired,
            auto_sync_post_spend: r.auto_sync_post_spend,
        }
    }
}

#[derive(Serialize)]
struct InspectedJson {
    airgap: ipc::AirgapStatus,
    proposal_id: String,
    epoch: u64,
    proposer: u16,
    recipients: Vec<(String, u64)>,
    change_address: String,
    change_amount: u64,
    fee: u64,
    unlock_time: u64,
    amount_in: u64,
    eligible_signers: Vec<u16>,
    baton_step: u16,
    baton_signers: Vec<u16>,
    assigned_next: Option<(u16, u64)>,
    verified_intent_hash: String,
    encrypted_memo_hex: String,
    verified_locally: bool,
}

impl From<&InspectedProposal> for InspectedJson {
    fn from(i: &InspectedProposal) -> Self {
        Self {
            airgap: i.airgap.clone(),
            proposal_id: hex::encode(i.proposal_id),
            epoch: i.epoch,
            proposer: i.proposer,
            recipients: i.recipients.clone(),
            change_address: i.change_address.clone(),
            change_amount: i.change_amount,
            fee: i.fee,
            unlock_time: i.unlock_time,
            amount_in: i.amount_in,
            eligible_signers: i.eligible_signers.clone(),
            baton_step: i.baton_step,
            baton_signers: i.baton_signers.clone(),
            assigned_next: i.assigned_next,
            verified_intent_hash: hex::encode(i.verified_intent_hash),
            encrypted_memo_hex: hex::encode(&i.encrypted_memo),
            verified_locally: i.verified_locally,
        }
    }
}

#[derive(Serialize)]
struct AuditEntryJson {
    seq: u64,
    timestamp_ms: u64,
    kind: String,
    summary: String,
    prev_entry_blake3: String,
    entry_blake3: String,
}

#[derive(Serialize)]
struct AuditJson {
    vault_id: String,
    chain_valid: bool,
    recovery: Option<ipc::RecoverySummary>,
    entries: Vec<AuditEntryJson>,
}

impl From<&AuditReport> for AuditJson {
    fn from(r: &AuditReport) -> Self {
        Self {
            vault_id: hex::encode(r.vault_id),
            chain_valid: r.chain_valid,
            recovery: r.recovery.clone(),
            entries: r
                .entries
                .iter()
                .map(|e| AuditEntryJson {
                    seq: e.seq,
                    timestamp_ms: e.timestamp_ms,
                    kind: e.kind.clone(),
                    summary: e.summary.clone(),
                    prev_entry_blake3: hex::encode(e.prev_entry_blake3),
                    entry_blake3: hex::encode(e.entry_blake3),
                })
                .collect(),
        }
    }
}
