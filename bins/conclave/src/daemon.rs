use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use conclave_core::error::TransitionError;
use conclave_core::types::{
    ActiveProposal, AuditEventKind, EpochSubState, ProposalId, UserCommand, VaultId, VaultPhase,
};
use conclave_crypto::identity::RoomBootstrapSecrets;
use conclave_crypto::invite::InviteParams;
use conclave_crypto::sas::sas_from_roster_hash;
use conclave_store::at_rest::ensure_private_dir;
use conclave_store::error::StoreError;
use conclave_store::lock::ProcessLock;
use conclave_wallet::verifier::TransferVerifier;
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::config::{Config, reject_if_symlink};
use crate::effects::AppError;
use crate::ipc::{
    self, ActiveProposalSummary, AuditEntrySummary, AuditReport, DAEMON_SOCK_FILENAME,
    DaemonHealth, EpochSubStateSummary, IPC_PROTOCOL_VERSION, InitializedVault, InspectedProposal,
    IpcError, IpcRequestEnvelope, IpcResponseEnvelope, PendingProposalSummary,
    QuarantinedProposalSummary, Request, Response, RosterMemberSummary, VaultPhaseSummary,
    VaultStatusReport, VaultSummary,
};
use crate::mailbox::{TransportFactory, VaultTransport};
use crate::offline::{LocalMode, OfflineTransport, resolve_mode};
use crate::transfer::{self, ImportReport};
use crate::vault::{
    Clock, Services, SystemClock, UnlockedRoot, VaultRuntime, VaultWalletBackend, WalletFactory,
};

const DAEMON_LOCK_FILENAME: &str = "daemon.lock";
const VAULT_LOCK_FILENAME: &str = "vault.lock";
const ACTOR_CHANNEL_CAPACITY: usize = 64;
const ACTOR_PUMP_INTERVAL: Duration = Duration::from_millis(100);
const BALANCE_QUERY_TIMEOUT: Duration = Duration::from_millis(300);
const LIST_ACTOR_TIMEOUT: Duration = Duration::from_millis(150);
const SYNC_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const SYNC_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Returns the canonical path to `daemon.lock` inside `data_dir`.
pub fn daemon_lock_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DAEMON_LOCK_FILENAME)
}

/// Returns the canonical path to `daemon.sock` inside `data_dir`.
pub fn daemon_socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join(DAEMON_SOCK_FILENAME)
}

/// Starts the Conclave daemon using the production `RpcWalletFactory`, `NostrTransportFactory`,
/// and `SystemClock` derived from `config`, serving private IPC until `shutdown` triggers.
pub async fn serve(config: Config, shutdown: oneshot::Receiver<()>) -> Result<(), AppError> {
    let wallet_factory = config.wallet_factory()?;
    let transport_factory = config.transport_factory()?;
    serve_with_services(config, wallet_factory, transport_factory, SystemClock, shutdown).await
}

/// Starts the Conclave daemon with caller-supplied wallet, transport, and clock implementations.
pub async fn serve_with_services<WF, TF, C>(
    config: Config,
    wallet_factory: WF,
    transport_factory: TF,
    clock: C,
    shutdown: oneshot::Receiver<()>,
) -> Result<(), AppError>
where
    WF: WalletFactory + Clone + 'static,
    TF: TransportFactory + Clone + 'static,
    C: Clock + Clone + 'static,
{
    // Keep the owner alive through child shutdown, including cancellation of
    // the caller. Dropping the stop sender wakes the owner in that case.
    let (stop, rx) = oneshot::channel();
    let mut owner = tokio::spawn(serve_owner(
        config,
        wallet_factory,
        transport_factory,
        clock,
        rx,
    ));
    let result = tokio::select! {
        result = &mut owner => result,
        _ = shutdown => {
            let _ = stop.send(());
            owner.await
        }
    };
    result.map_err(|_| owner_failed())?
}

fn owner_failed() -> AppError {
    AppError::InvalidState("local owner exited unexpectedly".into())
}

type Reply<R> = oneshot::Sender<Result<R, AppError>>;
enum LocalRequest {
    Command(Request, Reply<Response>),
    ReadStatus(VaultId, Reply<VaultStatusReport>),
    Import(VaultId, Vec<u8>, Reply<ImportReport>),
    Export(VaultId, [u8; 32], Reply<Vec<u8>>),
}

/// A single CLI invocation, including any selector lookups. The owner holds
/// both locks even if a caller abandons a pending request or shutdown.
#[derive(Debug)]
pub struct LocalSession {
    tx: mpsc::Sender<LocalRequest>,
    owner: tokio::task::JoinHandle<Result<(), AppError>>,
}

impl LocalSession {
    pub async fn start<WF, C>(
        config: Config,
        wallet_factory: WF,
        clock: C,
    ) -> Result<Self, AppError>
    where
        WF: WalletFactory + Clone + 'static,
        C: Clock + Clone + 'static,
    {
        let (tx, mut rx) = mpsc::channel::<LocalRequest>(1);
        let (ready, started) = oneshot::channel();
        let owner = tokio::spawn(async move {
            config.validate()?;
            config.validate_offline()?;
            let data_dir = config.ensure_data_dir()?;
            let mut lock = open_private_lock(&daemon_lock_path(data_dir), "daemon.lock")?;
            let _guard = lock.try_lock_exclusive()?;
            let root = config.unlock_root()?;
            let ctx = Arc::new(DaemonContext {
                config,
                root,
                wallet_factory,
                transport_factory: OfflineTransport,
                clock,
                registry: Mutex::new(HashMap::new()),
                transfers: tokio::sync::Semaphore::new(4),
                single_shot: true,
            });
            if let Err(err) = resume_existing_vaults(&ctx).await {
                let _ = shutdown_all_actors(&ctx).await;
                return Err(err);
            }
            let _ = ready.send(());
            while let Some(req) = rx.recv().await {
                match req {
                    LocalRequest::Command(req, reply) => {
                        let _ = reply.send(dispatch_request(&ctx, req).await);
                    }
                    LocalRequest::ReadStatus(vault, reply) => {
                        let _ = reply.send(
                            ask_actor(&ctx, vault, |reply| VaultActorMsg::Status { tick: false, reply })
                                .await,
                        );
                    }
                    LocalRequest::Import(vault, data, reply) => {
                        let _ = reply.send(
                            ask_actor(&ctx, vault, |reply| VaultActorMsg::Import { data, reply })
                                .await,
                        );
                    }
                    LocalRequest::Export(vault, peer, reply) => {
                        let _ = reply.send(
                            ask_actor(&ctx, vault, |reply| VaultActorMsg::Export { peer, reply })
                                .await,
                        );
                    }
                }
            }
            shutdown_all_actors(&ctx).await
        });
        if started.await.is_err() {
            owner.await.map_err(|_| owner_failed())??;
            return Err(owner_failed());
        }
        Ok(Self { tx, owner })
    }

    pub async fn request(&self, command: Request) -> Result<Response, AppError> {
        self.call(|reply| LocalRequest::Command(command, reply))
            .await
    }

    /// Selector and destination lookups must not tick a previously approved proposal.
    pub(crate) async fn read_status(&self, vault: VaultId) -> Result<VaultStatusReport, AppError> {
        self.call(|reply| LocalRequest::ReadStatus(vault, reply)).await
    }

    pub async fn import_bundle(
        &self,
        vault: VaultId,
        data: &[u8],
    ) -> Result<ImportReport, AppError> {
        transfer::validate_total(data.len())?;
        self.call(|reply| LocalRequest::Import(vault, data.to_vec(), reply))
            .await
    }

    pub async fn export_bundle(&self, vault: VaultId, peer: [u8; 32]) -> Result<Vec<u8>, AppError> {
        self.call(|reply| LocalRequest::Export(vault, peer, reply))
            .await
    }

    async fn call<R>(&self, build: impl FnOnce(Reply<R>) -> LocalRequest) -> Result<R, AppError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(build(reply))
            .await
            .map_err(|_| owner_failed())?;
        rx.await.map_err(|_| owner_failed())?
    }

    pub async fn finish(self) -> Result<(), AppError> {
        drop(self.tx);
        self.owner.await.map_err(|_| owner_failed())?
    }
}

async fn serve_owner<WF, TF, C>(
    config: Config,
    wallet_factory: WF,
    transport_factory: TF,
    clock: C,
    shutdown: oneshot::Receiver<()>,
) -> Result<(), AppError>
where
    WF: WalletFactory + Clone + 'static,
    TF: TransportFactory + Clone + 'static,
    C: Clock + Clone + 'static,
{
    config.validate()?;
    let data_dir = config.ensure_data_dir()?;

    let lock_path = daemon_lock_path(data_dir);
    let mut daemon_lock = open_private_lock(&lock_path, "daemon.lock")?;
    let _daemon_guard = daemon_lock.try_lock_exclusive()?;
    verify_private_regular_file(&lock_path, "daemon.lock")?;

    let root = config.unlock_root()?;

    let sock_path = daemon_socket_path(root.data_dir());
    remove_stale_socket_if_present(&sock_path)?;

    let listener = UnixListener::bind(&sock_path)?;
    set_private_file_permissions(&sock_path)?;
    let mut socket_guard = SocketCleanupGuard::new(sock_path.clone());

    let ctx = Arc::new(DaemonContext {
        config,
        root,
        wallet_factory,
        transport_factory,
        clock,
        registry: Mutex::new(HashMap::new()),
        transfers: tokio::sync::Semaphore::new(4),
        single_shot: false,
    });

    if let Err(err) = resume_existing_vaults(&ctx).await {
        let _ = shutdown_all_actors(&ctx).await;
        socket_guard.remove_now();
        return Err(err);
    }

    let mut connection_tasks = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        let ctx_cloned = Arc::clone(&ctx);
                        connection_tasks.spawn(async move {
                            handle_ipc_connection(stream, ctx_cloned).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    }

    drop(listener);
    socket_guard.remove_now();

    while connection_tasks.join_next().await.is_some() {}
    shutdown_all_actors(&ctx).await
}

struct SocketCleanupGuard {
    path: PathBuf,
    active: bool,
}

impl SocketCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn remove_now(&mut self) {
        if self.active {
            self.active = false;
            if let Ok(meta) = fs::symlink_metadata(&self.path) {
                if !meta.file_type().is_symlink() {
                    let _ = fs::remove_file(&self.path);
                }
            }
        }
    }
}

impl Drop for SocketCleanupGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

enum VaultEntry {
    BrokenAudit(VaultSummary),
    Initializing,
    Running {
        task: tokio::task::JoinHandle<Result<(), AppError>>,
        tx: mpsc::Sender<VaultActorMsg>,
        cached_summary: Arc<std::sync::Mutex<VaultSummary>>,
    },
}

struct DaemonContext<WF, TF, C> {
    config: Config,
    root: UnlockedRoot,
    wallet_factory: WF,
    transport_factory: TF,
    clock: C,
    registry: Mutex<HashMap<VaultId, VaultEntry>>,
    transfers: tokio::sync::Semaphore,
    single_shot: bool,
}

impl<WF, TF, C> DaemonContext<WF, TF, C>
where
    WF: WalletFactory + Clone + 'static,
    TF: TransportFactory + Clone + 'static,
    C: Clock + Clone + 'static,
{
    fn build_services<F>(&self, factory: F) -> Services<WF, F, C> {
        Services::new(
            self.root.clone(),
            self.config.general.network,
            self.clock.clone(),
            self.wallet_factory.clone(),
            factory,
        )
        .with_vault_config(self.config.vault_config())
        .with_coordinator_config(self.config.coordinator_config())
        .with_outbox_retry_backoff_ms(
            self.config.transport.nostr.reconnect_backoff_ms,
            self.config
                .transport
                .nostr
                .reconnect_backoff_ms
                .max(60_000),
        )
    }
}

enum VaultActorMsg {
    Import {
        data: Vec<u8>,
        reply: Reply<ImportReport>,
    },
    Export {
        peer: [u8; 32],
        reply: Reply<Vec<u8>>,
    },
    Summary {
        reply: oneshot::Sender<Result<VaultSummary, AppError>>,
    },
    Status {
        tick: bool,
        reply: oneshot::Sender<Result<VaultStatusReport, AppError>>,
    },
    Sync {
        wait: bool,
        reply: oneshot::Sender<Result<VaultStatusReport, AppError>>,
    },
    Propose {
        command: UserCommand,
        reply: oneshot::Sender<Result<VaultStatusReport, AppError>>,
    },
    Sweep {
        address: String,
        reply: oneshot::Sender<Result<VaultStatusReport, AppError>>,
    },
    Inspect {
        proposal_id: Option<ProposalId>,
        reply: oneshot::Sender<Result<InspectedProposal, AppError>>,
    },
    ApproveReviewed {
        proposal_id: ProposalId,
        epoch: u64,
        verified_intent_hash: [u8; 32],
        reply: oneshot::Sender<Result<VaultStatusReport, AppError>>,
    },
    Approve {
        proposal_id: Option<ProposalId>,
        reply: oneshot::Sender<Result<VaultStatusReport, AppError>>,
    },
    Reject {
        proposal_id: Option<ProposalId>,
        reason: String,
        reply: oneshot::Sender<Result<VaultStatusReport, AppError>>,
    },
    Cancel {
        proposal_id: Option<ProposalId>,
        reply: oneshot::Sender<Result<VaultStatusReport, AppError>>,
    },
    AuditPage {
        after: Option<ipc::AuditCursor>,
        reply: oneshot::Sender<Result<ipc::AuditPage, AppError>>,
    },
    Audit {
        reply: oneshot::Sender<Result<AuditReport, AppError>>,
    },
}

fn open_private_lock(path: &Path, label: &str) -> Result<ProcessLock, AppError> {
    reject_if_symlink(path, label)?;
    match fs::symlink_metadata(path) {
        Ok(_) => verify_private_regular_file(path, label)?,
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(AppError::Io(err)),
    }
    Ok(ProcessLock::open(path)?)
}

pub(crate) fn verify_private_regular_file(path: &Path, label: &str) -> Result<(), AppError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AppError::InvalidState(format!(
            "{label} must be a regular non-symlink file at {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(AppError::Store(StoreError::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            }));
        }
    }
    Ok(())
}

fn remove_stale_socket_if_present(sock_path: &Path) -> Result<(), AppError> {
    match fs::symlink_metadata(sock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(AppError::InvalidState(format!(
                    "refusing symlink at {}",
                    sock_path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if !meta.file_type().is_socket() {
                    return Err(AppError::InvalidState(format!(
                        "{} exists and is not a Unix domain socket",
                        sock_path.display()
                    )));
                }
            }
            #[cfg(not(unix))]
            {
                return Err(AppError::InvalidState(
                    "Unix domain sockets are only supported on Unix platforms".into(),
                ));
            }
            fs::remove_file(sock_path)?;
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AppError::Io(err)),
    }
}

fn set_private_file_permissions(path: &Path) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

async fn resume_existing_vaults<WF, TF, C>(ctx: &Arc<DaemonContext<WF, TF, C>>) -> Result<(), AppError>
where
    WF: WalletFactory + Clone + 'static,
    TF: TransportFactory + Clone + 'static,
    C: Clock + Clone + 'static,
{
    let vaults_dir = ctx.root.vaults_dir();
    if vaults_dir.exists() {
        for entry in fs::read_dir(&vaults_dir)? {
            let entry = entry?;
            let path = entry.path();
            reject_if_symlink(&path, "vault directory")?;
        }
    }

    let vault_ids = ctx.root.list_vault_ids()?;
    let bound = ctx.root.local_mode()?;
    // A pre-policy root containing vaults can only be legacy online.
    let mode = bound.unwrap_or_default();
    if ctx.single_shot && mode == LocalMode::Online && (bound.is_some() || !vault_ids.is_empty()) {
        return Err(AppError::InvalidInput(
            "--offline requires a dedicated offline data directory".into(),
        ));
    }
    if mode == LocalMode::Offline {
        ctx.config.validate_offline()?;
    }
    // Check the complete root before opening even the first wallet. Actors
    // reacquire and recheck under their own lock for the full runtime.
    for id in &vault_ids {
        let dir = ctx.root.vault_dir(id);
        ensure_private_dir(&dir)?;
        let mut lock = open_private_lock(&dir.join(VAULT_LOCK_FILENAME), "vault.lock")?;
        let _guard = lock.try_lock_exclusive()?;
        if crate::vault::stored_mode(&ctx.root, id)? != mode {
            return Err(AppError::InvalidState(
                "inconsistent root and vault modes".into(),
            ));
        }
    }
    if !vault_ids.is_empty() {
        ctx.root.bind_mode(mode)?;
    }
    for id in vault_ids {
        let actor = match start_actor(ctx, mode, id, None).await {
            Err(AppError::Store(StoreError::InvalidAuditChain { .. })) if !ctx.single_shot => {
                let params = crate::vault::stored_invite(&ctx.root, &id)?;
                VaultEntry::BrokenAudit(VaultSummary {
                    vault_id: id,
                    name: params.name,
                    network: params.network,
                    threshold_m: params.threshold_m,
                    total_n: params.total_n,
                    phase: VaultPhaseSummary::Faulted {
                        reason: "InvalidAuditChain".into(),
                    },
                    current_epoch: 0,
                    balance_piconero: None,
                    unlocked_balance_piconero: None,
                    pending_actions: 0,
                    transport_status: ipc::TransportStatusSummary::Offline,
                    halted_pending_recovery: true,
                })
            }
            other => other?,
        };
        ctx.registry.lock().await.insert(id, actor);
    }
    Ok(())
}

async fn shutdown_all_actors<WF, TF, C>(
    ctx: &Arc<DaemonContext<WF, TF, C>>,
) -> Result<(), AppError> {
    // Dropping the last sender drains every actor. Join after the runtime and
    // its vault.lock have dropped, before releasing daemon.lock.
    let tasks: Vec<_> = ctx
        .registry
        .lock()
        .await
        .drain()
        .filter_map(|(_, entry)| match entry {
            VaultEntry::Running { task, .. } => Some(task),
            VaultEntry::Initializing | VaultEntry::BrokenAudit(_) => None,
        })
        .collect();
    let mut result = Ok(());
    for task in tasks {
        let finished = task.await.map_err(|_| owner_failed()).and_then(|r| r);
        result = result.and(finished);
    }
    result
}

async fn handle_ipc_connection<WF, TF, C>(
    mut stream: UnixStream,
    ctx: Arc<DaemonContext<WF, TF, C>>,
) where
    WF: WalletFactory + Clone + 'static,
    TF: TransportFactory + Clone + 'static,
    C: Clock + Clone + 'static,
{
    let Ok(first) = tokio::time::timeout(transfer::IDLE, ipc::read_frame(&mut stream)).await else {
        return;
    };
    let raw_req = match first {
        Ok(bytes) => bytes,
        Err(ipc::FrameReadError::Eof) => return,
        Err(err) => {
            let app_err = err.into_app_error();
            let _ = send_error_response(&mut stream, &app_err).await;
            return;
        }
    };

    let req_env: IpcRequestEnvelope = match serde_json::from_slice(&raw_req) {
        Ok(env) => env,
        Err(err) => {
            let app_err = AppError::InvalidInput(format!("invalid IPC request JSON: {err}"));
            let _ = send_error_response(&mut stream, &app_err).await;
            return;
        }
    };

    if req_env.version != IPC_PROTOCOL_VERSION {
        let app_err = AppError::InvalidInput(format!(
            "unsupported IPC protocol version {} (expected {IPC_PROTOCOL_VERSION})",
            req_env.version
        ));
        let _ = send_error_response(&mut stream, &app_err).await;
        return;
    }

    if matches!(
        req_env.command,
        Request::BeginImport { .. } | Request::BeginExport { .. }
    ) {
        if let Err(err) = handle_transfer(&ctx, &mut stream, req_env.command).await {
            if !matches!(err, AppError::Io(_)) {
                let _ =
                    tokio::time::timeout(transfer::IDLE, send_error_response(&mut stream, &err))
                        .await;
            }
        }
        return;
    }
    let response = match dispatch_request(&ctx, req_env.command).await {
        Ok(resp) => resp,
        Err(err) => Response::Error(IpcError::from_app_error(&err)),
    };

    let env = IpcResponseEnvelope {
        version: IPC_PROTOCOL_VERSION,
        response,
    };
    if let Ok(bytes) = serde_json::to_vec(&env) {
        let _ = ipc::write_frame(&mut stream, &bytes).await;
        let _ = stream.flush().await;
    }
}

async fn handle_transfer<WF, TF, C>(
    ctx: &Arc<DaemonContext<WF, TF, C>>,
    stream: &mut UnixStream,
    command: Request,
) -> Result<(), AppError>
where
    WF: WalletFactory + Clone + 'static,
    TF: TransportFactory + Clone + 'static,
    C: Clock + Clone + 'static,
{
    transfer::authenticate(stream, ctx.root.data_dir())?;
    let _permit = ctx
        .transfers
        .try_acquire()
        .map_err(|_| AppError::InvalidState("four active bundle transfers".into()))?;
    let (vault, total, export) = match command {
        Request::BeginImport { vault_id, total } => {
            lookup_vault_actor(ctx, vault_id).await?;
            (vault_id, total, None)
        }
        Request::BeginExport { vault_id, peer } => {
            let data =
                ask_actor(ctx, vault_id, |reply| VaultActorMsg::Export { peer, reply }).await?;
            (vault_id, data.len(), Some(data))
        }
        _ => return Err(AppError::InvalidInput("expected transfer".into())),
    };
    let report = match transfer::stream(stream, vault, total, export).await? {
        Some(data) => {
            Some(ask_actor(ctx, vault, |reply| VaultActorMsg::Import { data, reply }).await?)
        }
        None => None,
    };
    transfer::complete(stream, report).await
}

async fn send_error_response(stream: &mut UnixStream, err: &AppError) -> Result<(), AppError> {
    let env = IpcResponseEnvelope {
        version: IPC_PROTOCOL_VERSION,
        response: Response::Error(IpcError::from_app_error(err)),
    };
    let bytes = serde_json::to_vec(&env).map_err(|e| AppError::InvalidInput(e.to_string()))?;
    ipc::write_frame(stream, &bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn dispatch_request<WF, TF, C>(
    ctx: &Arc<DaemonContext<WF, TF, C>>,
    req: Request,
) -> Result<Response, AppError>
where
    WF: WalletFactory + Clone + 'static,
    TF: TransportFactory + Clone + 'static,
    C: Clock + Clone + 'static,
{
    let airgap_join = matches!(req, Request::JoinAirgap { .. });
    match req {
        Request::BeginImport { .. } | Request::BeginExport { .. } => Err(AppError::InvalidInput(
            "expected dedicated connection".into(),
        )),
        Request::Ping => {
            let reg = ctx.registry.lock().await;
            let vault_count = reg
                .values()
                .filter(|entry| matches!(entry, VaultEntry::Running { .. }))
                .count();
            Ok(Response::Pong(DaemonHealth {
                protocol_version: IPC_PROTOCOL_VERSION,
                daemon_version: env!("CARGO_PKG_VERSION").to_string(),
                network: ctx.config.general.network,
                tor_mode: ctx.config.network.tor.mode,
                tor_proxy: ctx.config.network.tor.socks5_proxy.to_string(),
                vault_count,
            }))
        }
        Request::Init {
            name,
            threshold_m,
            total_n,
            network,
            alias,
            relays,
            airgap_only,
        } => {
            let target_network = network.unwrap_or(ctx.config.general.network);
            if target_network != ctx.config.general.network {
                return Err(AppError::InvalidInput(format!(
                    "requested network '{}' does not match daemon network '{}'",
                    target_network.as_str(),
                    ctx.config.general.network.as_str()
                )));
            }
            let relay_urls = if airgap_only {
                if relays.is_some_and(|v| !v.is_empty()) {
                    return Err(AppError::InvalidInput(
                        "offline invitations cannot specify relays".into(),
                    ));
                }
                Vec::new()
            } else {
                relays.unwrap_or_else(|| ctx.config.transport.nostr.relays.clone())
            };
            let mut room_seed = [0u8; 32];
            OsRng.fill_bytes(&mut room_seed);
            let params = InviteParams {
                version: 1,
                network: target_network,
                threshold_m,
                total_n,
                room_seed,
                relay_urls,
                name: name.clone(),
                airgap_only,
            };
            params.validate()?;
            let invite_uri = params.to_uri()?;
            let invite_token = params.to_bech32m()?;
            let vault_id = RoomBootstrapSecrets::from_seed(params.room_seed).vault_id();

            spawn_new_vault_actor(ctx, vault_id, params.clone(), alias, true, airgap_only).await?;

            Ok(Response::Initialized(InitializedVault {
                vault_id,
                name: params.name,
                network: params.network,
                threshold_m: params.threshold_m,
                total_n: params.total_n,
                invite_uri,
                invite_token,
            }))
        }
        Request::Join { invite, alias } | Request::JoinAirgap { invite, alias } => {
            let params = InviteParams::parse_any(&invite)
                .map_err(|_| AppError::InvalidInput("invalid invite URI or cv1 token".into()))?;
            let vault_id = RoomBootstrapSecrets::from_seed(params.room_seed).vault_id();
            spawn_new_vault_actor(ctx, vault_id, params, alias, false, airgap_join).await?;
            let summary =
                ask_actor(ctx, vault_id, |reply| VaultActorMsg::Summary { reply }).await?;
            Ok(Response::Joined(summary))
        }
        Request::List => {
            let mut summaries = Vec::new();
            let actors: Vec<(
                mpsc::Sender<VaultActorMsg>,
                Arc<std::sync::Mutex<VaultSummary>>,
            )> = {
                let reg = ctx.registry.lock().await;
                reg.values()
                    .filter_map(|entry| match entry {
                        VaultEntry::Running {
                            tx, cached_summary, ..
                        } => Some((tx.clone(), Arc::clone(cached_summary))),
                        VaultEntry::BrokenAudit(summary) => {
                            summaries.push(summary.clone());
                            None
                        }
                        VaultEntry::Initializing => None,
                    })
                    .collect()
            };
            let mut set = tokio::task::JoinSet::new();
            for (tx, cached) in actors {
                set.spawn(async move {
                    let (reply_tx, reply_rx) = oneshot::channel();
                    if tx.try_send(VaultActorMsg::Summary { reply: reply_tx }).is_ok() {
                        if let Ok(Ok(Ok(fresh))) =
                            tokio::time::timeout(LIST_ACTOR_TIMEOUT, reply_rx).await
                        {
                            return Some(fresh);
                        }
                    }
                    cached.lock().ok().map(|g| g.clone())
                });
            }
            while let Some(res) = set.join_next().await {
                if let Ok(Some(summary)) = res {
                    summaries.push(summary);
                }
            }
            summaries.sort_by_key(|s| s.vault_id);
            Ok(Response::VaultList { vaults: summaries })
        }
        Request::Status { vault_id, .. } => {
            let report = ask_actor(ctx, vault_id, |reply| VaultActorMsg::Status {
                tick: ctx.single_shot,
                reply,
            })
            .await?;
            Ok(Response::Status(report))
        }
        Request::Sync { vault_id, wait } => {
            let report = ask_actor(ctx, vault_id, |reply| VaultActorMsg::Sync {
                wait,
                reply,
            })
            .await?;
            Ok(Response::Synced(report))
        }
        Request::Propose {
            vault_id,
            destinations,
            memo,
        } => {
            let report = ask_actor(ctx, vault_id, |reply| VaultActorMsg::Propose {
                command: UserCommand::Propose { destinations, memo },
                reply,
            })
            .await?;
            Ok(Response::ProposalCreated(report))
        }
        Request::ProposeHybrid {
            vault_id,
            destinations,
            memo,
            signers,
        } => {
            let report = ask_actor(ctx, vault_id, |reply| VaultActorMsg::Propose {
                command: UserCommand::ProposeHybrid {
                    destinations,
                    memo,
                    signers: signers
                        .into_iter()
                        .map(conclave_core::types::MemberIndex)
                        .collect(),
                },
                reply,
            })
            .await?;
            Ok(Response::ProposalCreated(report))
        }
        Request::Sweep {
            vault_id,
            address,
            memo: _,
        } => {
            if address.trim().is_empty() {
                return Err(AppError::InvalidInput(
                    "sweep destination address must not be empty".into(),
                ));
            }
            let report = ask_actor(ctx, vault_id, |reply| VaultActorMsg::Sweep {
                address,
                reply,
            })
            .await?;
            Ok(Response::ProposalCreated(report))
        }
        Request::Inspect {
            vault_id,
            proposal_id,
        } => {
            let inspected = ask_actor(ctx, vault_id, |reply| VaultActorMsg::Inspect {
                proposal_id,
                reply,
            })
            .await?;
            Ok(Response::Inspected(inspected))
        }
        Request::ApproveReviewed { vault_id, proposal_id, epoch, verified_intent_hash } => {
            let report = ask_actor(ctx, vault_id, |reply| VaultActorMsg::ApproveReviewed {
                proposal_id,
                epoch,
                verified_intent_hash,
                reply,
            }).await?;
            Ok(Response::Approved(report))
        }
        Request::Approve {
            vault_id,
            proposal_id,
        } => {
            let report = ask_actor(ctx, vault_id, |reply| VaultActorMsg::Approve {
                proposal_id,
                reply,
            })
            .await?;
            Ok(Response::Approved(report))
        }
        Request::Reject {
            vault_id,
            proposal_id,
            reason,
        } => {
            let report = ask_actor(ctx, vault_id, |reply| VaultActorMsg::Reject {
                proposal_id,
                reason,
                reply,
            })
            .await?;
            Ok(Response::Rejected(report))
        }
        Request::Cancel {
            vault_id,
            proposal_id,
        } => {
            let report = ask_actor(ctx, vault_id, |reply| VaultActorMsg::Cancel {
                proposal_id,
                reply,
            })
            .await?;
            Ok(Response::Cancelled(report))
        }
        Request::AuditPage { vault_id, after } => {
            if matches!(
                ctx.registry.lock().await.get(&vault_id),
                Some(VaultEntry::BrokenAudit(_))
            ) {
                return Ok(Response::AuditPage(broken_audit(vault_id)));
            }
            let page = ask_actor(ctx, vault_id, |reply| VaultActorMsg::AuditPage {
                after,
                reply,
            })
            .await?;
            Ok(Response::AuditPage(page))
        }
        Request::Audit { vault_id } => {
            let report = ask_actor(ctx, vault_id, |reply| VaultActorMsg::Audit { reply }).await?;
            Ok(Response::AuditLog(report))
        }
    }
}

async fn ask_actor<WF, TF, C, R, F>(
    ctx: &Arc<DaemonContext<WF, TF, C>>,
    vault_id: VaultId,
    build_msg: F,
) -> Result<R, AppError>
where
    WF: WalletFactory + Clone + 'static,
    TF: TransportFactory + Clone + 'static,
    C: Clock + Clone + 'static,
    F: FnOnce(oneshot::Sender<Result<R, AppError>>) -> VaultActorMsg,
{
    let tx = lookup_vault_actor(ctx, vault_id).await?;
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(build_msg(reply_tx))
        .await
        .map_err(|_| AppError::InvalidState("vault actor unavailable".into()))?;
    reply_rx
        .await
        .map_err(|_| AppError::InvalidState("vault actor dropped reply".into()))?
}

async fn spawn_new_vault_actor<WF, TF, C>(
    ctx: &Arc<DaemonContext<WF, TF, C>>,
    vault_id: VaultId,
    params: InviteParams,
    alias: String,
    is_initiator: bool,
    airgap: bool,
) -> Result<(), AppError>
where
    WF: WalletFactory + Clone + 'static,
    TF: TransportFactory + Clone + 'static,
    C: Clock + Clone + 'static,
{
    let mode = resolve_mode(airgap, &params);
    if mode == LocalMode::Offline {
        ctx.config.validate_offline()?;
    } else if ctx.single_shot {
        return Err(AppError::InvalidInput(
            "use --airgap for an offline invitation or join".into(),
        ));
    }
    if params.network != ctx.config.general.network || alias.trim().is_empty() {
        return Err(AppError::InvalidInput(
            "check invitation network and local alias".into(),
        ));
    }
    ctx.wallet_factory
        .capabilities()
        .validate(params.threshold_m, params.total_n)?;
    {
        let mut reg = ctx.registry.lock().await;
        if reg.contains_key(&vault_id) || ctx.root.vault_dir(&vault_id).exists() {
            return Err(AppError::InvalidInput(format!(
                "vault {} already exists",
                hex::encode(vault_id)
            )));
        }
        ctx.root.bind_mode(mode)?;
        reg.insert(vault_id, VaultEntry::Initializing);
    }

    let new = Some(NewVault {
        params,
        alias,
        is_initiator,
    });
    let result = start_actor(ctx, mode, vault_id, new).await;
    let mut reg = ctx.registry.lock().await;
    reg.remove(&vault_id);
    reg.insert(vault_id, result?);
    Ok(())
}

struct NewVault {
    params: InviteParams,
    alias: String,
    is_initiator: bool,
}

async fn start_actor<WF, TF, C>(
    ctx: &DaemonContext<WF, TF, C>,
    mode: LocalMode,
    id: VaultId,
    new: Option<NewVault>,
) -> Result<VaultEntry, AppError>
where
    WF: WalletFactory + Clone + 'static,
    TF: TransportFactory + Clone + 'static,
    C: Clock + Clone + 'static,
{
    match mode {
        LocalMode::Online => {
            launch(ctx.build_services(ctx.transport_factory.clone()), id, new, false).await
        }
        LocalMode::Offline => {
            launch(ctx.build_services(OfflineTransport), id, new, ctx.single_shot).await
        }
    }
}

async fn launch<WF, TF, C>(
    services: Services<WF, TF, C>,
    id: VaultId,
    new: Option<NewVault>,
    single_shot: bool,
) -> Result<VaultEntry, AppError>
where
    WF: WalletFactory + Clone + 'static,
    TF: TransportFactory + Clone + 'static,
    C: Clock + Clone + 'static,
{
    let dir = services.root.vault_dir(&id);
    let clock = services.clock.clone();
    let (ready, started) = oneshot::channel();
    let (tx, rx) = mpsc::channel(ACTOR_CHANNEL_CAPACITY);
    let task = tokio::spawn(async move {
        if new.is_some() {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        let mut lock = open_private_lock(&dir.join(VAULT_LOCK_FILENAME), "vault.lock")?;
        let _guard = lock.try_lock_exclusive()?;
        let runtime = if let Some(vault) = new {
            let init = VaultRuntime::init_participant(
                vault.is_initiator,
                vault.params,
                vault.alias,
                services,
                true,
            )
            .await;
            if init.is_err() {
                let _ = fs::remove_dir_all(&dir);
            }
            init?
        } else {
            VaultRuntime::resume(id, services).await?
        };
        let summary = Arc::new(std::sync::Mutex::new(build_vault_summary(&runtime).await));
        let _ = ready.send(Arc::clone(&summary));
        run_vault_actor(runtime, clock, rx, summary, single_shot).await
    });
    match started.await {
        Ok(cached_summary) => Ok(VaultEntry::Running {
            task,
            tx,
            cached_summary,
        }),
        Err(_) => {
            task.await.map_err(|_| owner_failed())??;
            Err(owner_failed())
        }
    }
}

async fn lookup_vault_actor<WF, TF, C>(
    ctx: &Arc<DaemonContext<WF, TF, C>>,
    vault_id: VaultId,
) -> Result<mpsc::Sender<VaultActorMsg>, AppError> {
    let reg = ctx.registry.lock().await;
    match reg.get(&vault_id) {
        Some(VaultEntry::Running { tx, .. }) => Ok(tx.clone()),
        Some(VaultEntry::BrokenAudit(_)) => {
            Err(AppError::InvalidState("invalid audit chain".into()))
        }
        Some(VaultEntry::Initializing) => Err(AppError::InvalidState(format!(
            "vault {} is still initializing",
            hex::encode(vault_id)
        ))),
        None => Err(AppError::InvalidInput(format!(
            "unknown vault {}",
            hex::encode(vault_id)
        ))),
    }
}

async fn run_vault_actor<W, T, C>(
    mut runtime: VaultRuntime<W, T>,
    clock: C,
    mut rx: mpsc::Receiver<VaultActorMsg>,
    cached_summary: Arc<std::sync::Mutex<VaultSummary>>,
    single_shot: bool,
) -> Result<(), AppError>
where
    W: VaultWalletBackend,
    T: VaultTransport,
    C: Clock,
{
    let mut pump_interval = tokio::time::interval(ACTOR_PUMP_INTERVAL);
    pump_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            maybe_msg = rx.recv() => {
                let Some(msg) = maybe_msg else {
                    return runtime.shutdown().await;
                };
                match msg {
                    VaultActorMsg::Import { data, reply } => {
                        let result = runtime.coordinator_mut().import_cvmsg(&clock, &data).await
                            .and_then(|report| {
                                runtime.coordinator().store().record_import(clock.now_ms(), report)?;
                                Ok(report)
                            });
                        let snap = build_vault_summary_without_wallet(&runtime);
                        update_cached_summary(&cached_summary, &snap);
                        let _ = reply.send(result);
                    }
                    VaultActorMsg::Export { peer, reply } => {
                        let _ = reply.send(runtime.coordinator().export_cvmsg(peer));
                    }
                    VaultActorMsg::Summary { reply } => {
                        let res = build_vault_summary(&runtime).await;
                        update_cached_summary(&cached_summary, &res);
                        let _ = reply.send(Ok(res));
                    }
                    VaultActorMsg::Status { tick, reply } => {
                        let res = async {
                            if tick {
                                runtime.pump(clock.now_ms()).await?;
                            }
                            build_status_report(&runtime, clock.now_ms()).await
                        }.await;
                        let snap = build_vault_summary_without_wallet(&runtime);
                        update_cached_summary(&cached_summary, &snap);
                        let _ = reply.send(res);
                    }
                    VaultActorMsg::Sync { wait, reply } => {
                        let res = handle_sync(&mut runtime, &clock, wait).await;
                        let snap = build_vault_summary_without_wallet(&runtime);
                        update_cached_summary(&cached_summary, &snap);
                        let _ = reply.send(res);
                    }
                    VaultActorMsg::Propose { command, reply } => {
                        let res = handle_command(&mut runtime, clock.now_ms(), command).await;
                        let snap = build_vault_summary_without_wallet(&runtime);
                        update_cached_summary(&cached_summary, &snap);
                        let _ = reply.send(res);
                    }
                    VaultActorMsg::Sweep { address, reply } => {
                        let res = handle_command(
                            &mut runtime,
                            clock.now_ms(),
                            UserCommand::Sweep { address },
                        ).await;
                        let snap = build_vault_summary_without_wallet(&runtime);
                        update_cached_summary(&cached_summary, &snap);
                        let _ = reply.send(res);
                    }
                    VaultActorMsg::Inspect { proposal_id, reply } => {
                        let res = handle_inspect(&runtime, proposal_id, clock.now_ms()).await;
                        let _ = reply.send(res);
                    }
                    VaultActorMsg::ApproveReviewed { proposal_id, epoch, verified_intent_hash, reply } => {
                        let res = approve_reviewed(&mut runtime, &clock, proposal_id, epoch, verified_intent_hash).await;
                        let snap = build_vault_summary_without_wallet(&runtime);
                        update_cached_summary(&cached_summary, &snap);
                        let _ = reply.send(res);
                    }
                    VaultActorMsg::Approve { proposal_id, reply } => {
                        let res = match resolve_proposal_id(&runtime, proposal_id) {
                            Ok(pid) => {
                                let precheck = if is_active_proposal_id(&runtime, pid) {
                                    match runtime.state().check_selected_signer() {
                                        Ok(()) => handle_inspect(&runtime, Some(pid), clock.now_ms()).await.map(|_| ()),
                                        Err(e) => Err(AppError::Transition(e)),
                                    }
                                } else {
                                    Ok(())
                                };
                                match precheck {
                                    Ok(()) => {
                                        handle_command(
                                            &mut runtime,
                                            clock.now_ms(),
                                            UserCommand::Approve { proposal_id: pid },
                                        )
                                        .await
                                    }
                                    Err(err) => Err(err),
                                }
                            }
                            Err(err) => Err(err),
                        };
                        let snap = build_vault_summary_without_wallet(&runtime);
                        update_cached_summary(&cached_summary, &snap);
                        let _ = reply.send(res);
                    }
                    VaultActorMsg::Reject { proposal_id, reason, reply } => {
                        let res = match resolve_proposal_id(&runtime, proposal_id) {
                            Ok(pid) => handle_command(
                                &mut runtime,
                                clock.now_ms(),
                                UserCommand::Reject { proposal_id: pid, reason },
                            ).await,
                            Err(err) => Err(err),
                        };
                        let snap = build_vault_summary_without_wallet(&runtime);
                        update_cached_summary(&cached_summary, &snap);
                        let _ = reply.send(res);
                    }
                    VaultActorMsg::Cancel { proposal_id, reply } => {
                        let res = match resolve_proposal_id(&runtime, proposal_id) {
                            Ok(pid) => handle_command(
                                &mut runtime,
                                clock.now_ms(),
                                UserCommand::CancelProposal { proposal_id: pid },
                            ).await,
                            Err(err) => Err(err),
                        };
                        let snap = build_vault_summary_without_wallet(&runtime);
                        update_cached_summary(&cached_summary, &snap);
                        let _ = reply.send(res);
                    }
                    VaultActorMsg::AuditPage{after,reply}=>{
                        let _=reply.send(build_audit_page(runtime.coordinator().store(),after));
                    }
                    VaultActorMsg::Audit { reply } => {
                        let res = build_audit_report(&runtime);
                        let _ = reply.send(res);
                    }
                }
            }
            _ = pump_interval.tick() => {
                if !single_shot {
                    let _ = runtime.pump(clock.now_ms()).await;
                }
                runtime.coordinator_mut().pump_deferred(&clock).await;
                let snap = build_vault_summary_without_wallet(&runtime);
                update_cached_summary(&cached_summary, &snap);
            }
        }
    }
}

fn update_cached_summary(
    cached: &std::sync::Mutex<VaultSummary>,
    fresh: &VaultSummary,
) {
    if let Ok(mut guard) = cached.lock() {
        *guard = fresh.clone();
    }
}

async fn handle_sync<W: VaultWalletBackend, T: VaultTransport, C: Clock>(
    runtime: &mut VaultRuntime<W, T>,
    clock: &C,
    wait: bool,
) -> Result<VaultStatusReport, AppError> {
    runtime.trigger_manual_sync(clock.now_ms()).await?;
    if wait {
        let deadline = tokio::time::Instant::now() + SYNC_WAIT_TIMEOUT;
        while matches!(
            runtime.state().phase,
            VaultPhase::Active {
                substate: EpochSubState::Syncing,
                ..
            }
        ) {
            if tokio::time::Instant::now() >= deadline {
                return Err(AppError::InvalidState(
                    "timed out waiting for co-signer key-image sync".into(),
                ));
            }
            tokio::time::sleep(SYNC_WAIT_POLL_INTERVAL).await;
            let _ = runtime.pump(clock.now_ms()).await;
        }
    }
    build_status_report(runtime, clock.now_ms()).await
}

async fn handle_command<W: VaultWalletBackend, T: VaultTransport>(
    runtime: &mut VaultRuntime<W, T>,
    now_ms: u64,
    cmd: UserCommand,
) -> Result<VaultStatusReport, AppError> {
    runtime.apply_command(now_ms, cmd).await?;
    build_status_report(runtime, now_ms).await
}

// Keep the wallet read and the approval in one actor turn. No command, tick or
// inbound frame may run between the second verification and recording intent.
async fn approve_reviewed<W: VaultWalletBackend, T: VaultTransport>(
    runtime: &mut VaultRuntime<W, T>,
    clock: &impl Clock,
    proposal_id: ProposalId,
    epoch: u64,
    verified_intent_hash: [u8; 32],
) -> Result<VaultStatusReport, AppError> {
    let state = runtime.state();
    if runtime.is_halted_pending_recovery()
        || state.current_epoch() != epoch
        || !is_active_proposal_id(runtime, proposal_id)
        || state.quarantined_proposals.iter().any(|q| q.proposal_id == proposal_id)
    {
        return Err(AppError::InvalidState("proposal unavailable for approval".into()));
    }
    state.check_selected_signer().map_err(AppError::Transition)?;
    let inspected = handle_inspect(runtime, Some(proposal_id), clock.now_ms()).await?;
    if !inspected.verified_locally
        || inspected.epoch != epoch
        || inspected.verified_intent_hash != verified_intent_hash
    {
        return Err(AppError::InvalidState("proposal review is stale".into()));
    }
    handle_command(runtime, clock.now_ms(), UserCommand::Approve { proposal_id }).await
}

async fn handle_inspect<W: VaultWalletBackend, T: VaultTransport>(
    runtime: &VaultRuntime<W, T>,
    proposal_id: Option<ProposalId>,
    now_ms: u64,
) -> Result<InspectedProposal, AppError> {
    let state = runtime.state();
    let epoch = match &state.phase {
        VaultPhase::Active { epoch, .. } => *epoch,
        _ => {
            return Err(AppError::InvalidState(
                "proposal inspection requires Active vault phase".into(),
            ));
        }
    };

    let target = select_inspectable_proposal(runtime, proposal_id)?;
    let summary = runtime
        .coordinator()
        .wallet()
        .describe_multisig_tx(&target.baton.txset_hex)
        .await?;
    let vault_addr = state
        .vault_primary_address
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            AppError::InvalidState("vault primary address is missing during inspection".into())
        })?;

    TransferVerifier::verify(
        &state.vault_id,
        epoch,
        vault_addr,
        &target.intent,
        &target.verified_intent_hash,
        std::slice::from_ref(&summary),
        &runtime.coordinator().config().verifier,
    )?;

    Ok(InspectedProposal {
        airgap: crate::offline::status(runtime, now_ms)?
            .for_inspection(is_active_proposal_id(runtime, target.proposal_id)),
        proposal_id: target.proposal_id,
        epoch,
        proposer: target.proposer,
        recipients: summary.recipients,
        change_address: summary.change_address,
        change_amount: summary.change_amount,
        fee: summary.fee,
        unlock_time: summary.unlock_time,
        amount_in: summary.amount_in,
        eligible_signers: target
            .intent
            .eligible_signers
            .iter()
            .map(|m| m.0)
            .collect(),
        baton_step: target.baton.step,
        baton_signers: target.baton.signers.iter().map(|m| m.0).collect(),
        assigned_next: target.baton.assigned_next.map(|(m, ts)| (m.0, ts)),
        verified_intent_hash: target.verified_intent_hash,
        encrypted_memo: target.intent.encrypted_memo,
        verified_locally: true,
    })
}

struct InspectTarget {
    proposal_id: ProposalId,
    proposer: u16,
    intent: conclave_core::types::CanonicalSpendIntent,
    verified_intent_hash: [u8; 32],
    baton: conclave_core::types::BatonCheckpoint,
}

fn select_inspectable_proposal<W: VaultWalletBackend, T: VaultTransport>(
    runtime: &VaultRuntime<W, T>,
    proposal_id: Option<ProposalId>,
) -> Result<InspectTarget, AppError> {
    let state = runtime.state();
    let mut candidates = Vec::new();
    match &state.phase {
        VaultPhase::Active {
            substate: EpochSubState::Proposed { active, competing },
            ..
        } => {
            candidates.push(InspectTarget {
                proposal_id: active.proposal_id,
                proposer: active.proposer.0,
                intent: active.intent.clone(),
                verified_intent_hash: active.verified_intent_hash,
                baton: active.baton.clone(),
            });
            for c in competing {
                candidates.push(InspectTarget {
                    proposal_id: c.proposal_id,
                    proposer: c.proposer.0,
                    intent: c.intent.clone(),
                    verified_intent_hash: c.verified_intent_hash,
                    baton: c.baton.clone(),
                });
            }
        }
        VaultPhase::Active {
            substate: EpochSubState::Signing { active },
            ..
        } => {
            candidates.push(InspectTarget {
                proposal_id: active.proposal_id,
                proposer: active.proposer.0,
                intent: active.intent.clone(),
                verified_intent_hash: active.verified_intent_hash,
                baton: active.baton.clone(),
            });
        }
        _ => {}
    }
    for pending in state.pending_proposals.values() {
        if !candidates.iter().any(|c| c.proposal_id == pending.proposal_id) {
            candidates.push(InspectTarget {
                proposal_id: pending.proposal_id,
                proposer: pending.proposer.0,
                intent: pending.intent.clone(),
                verified_intent_hash: pending.verified_intent_hash,
                baton: pending.initial_baton.clone(),
            });
        }
    }

    if let Some(pid) = proposal_id {
        return candidates
            .into_iter()
            .find(|c| c.proposal_id == pid)
            .ok_or(AppError::Transition(TransitionError::ProposalNotFound(pid)));
    }
    match candidates.len() {
        0 => Err(AppError::InvalidState(
            "no active or pending proposal available".into(),
        )),
        1 => candidates
            .into_iter()
            .next()
            .ok_or_else(|| AppError::InvalidState("missing proposal".into())),
        _ => Err(AppError::InvalidInput(
            "multiple proposals present; specify proposal_id explicitly".into(),
        )),
    }
}

fn is_active_proposal_id<W: VaultWalletBackend, T: VaultTransport>(
    runtime: &VaultRuntime<W, T>,
    proposal_id: ProposalId,
) -> bool {
    match &runtime.state().phase {
        VaultPhase::Active {
            substate:
                EpochSubState::Proposed { active, .. } | EpochSubState::Signing { active },
            ..
        } => active.proposal_id == proposal_id,
        _ => false,
    }
}

fn resolve_proposal_id<W: VaultWalletBackend, T: VaultTransport>(
    runtime: &VaultRuntime<W, T>,
    proposal_id: Option<ProposalId>,
) -> Result<ProposalId, AppError> {
    if let Some(pid) = proposal_id {
        return Ok(pid);
    }
    let state = runtime.state();
    let mut ids = Vec::new();
    match &state.phase {
        VaultPhase::Active {
            substate: EpochSubState::Proposed { active, competing },
            ..
        } => {
            ids.push(active.proposal_id);
            for c in competing {
                ids.push(c.proposal_id);
            }
        }
        VaultPhase::Active {
            substate: EpochSubState::Signing { active },
            ..
        } => {
            ids.push(active.proposal_id);
        }
        _ => {}
    }
    for pid in state.pending_proposals.keys() {
        if !ids.contains(pid) {
            ids.push(*pid);
        }
    }

    match ids.len() {
        0 => Err(AppError::InvalidState(
            "no active or pending proposal in current epoch".into(),
        )),
        1 => Ok(ids[0]),
        _ => Err(AppError::InvalidInput(
            "multiple proposals present; specify proposal_id explicitly".into(),
        )),
    }
}

async fn query_balance_bounded<W: VaultWalletBackend, T: VaultTransport>(
    runtime: &VaultRuntime<W, T>,
) -> (Option<u64>, Option<u64>) {
    if !matches!(runtime.state().phase, VaultPhase::Active { .. }) {
        return (None, None);
    }
    match tokio::time::timeout(
        BALANCE_QUERY_TIMEOUT,
        runtime.coordinator().wallet().balance(),
    )
    .await
    {
        Ok(Ok((bal, unlocked))) => (Some(bal), Some(unlocked)),
        _ => (None, None),
    }
}

async fn build_vault_summary<W: VaultWalletBackend, T: VaultTransport>(
    runtime: &VaultRuntime<W, T>,
) -> VaultSummary {
    let (balance_piconero, unlocked_balance_piconero) = query_balance_bounded(runtime).await;
    let mut summary = build_vault_summary_without_wallet(runtime);
    summary.balance_piconero = balance_piconero;
    summary.unlocked_balance_piconero = unlocked_balance_piconero;
    summary
}

fn build_vault_summary_without_wallet<W: VaultWalletBackend, T: VaultTransport>(
    runtime: &VaultRuntime<W, T>,
) -> VaultSummary {
    let state = runtime.state();
    let pending_actions = match &state.phase {
        VaultPhase::Active {
            substate: EpochSubState::Proposed { active: _, competing },
            ..
        } => 1usize.saturating_add(competing.len()),
        VaultPhase::Active {
            substate: EpochSubState::Signing { .. },
            ..
        } => 1,
        _ => 0,
    }
    .saturating_add(state.pending_proposals.len());

    VaultSummary {
        vault_id: state.vault_id,
        name: runtime.invite_params().name.clone(),
        network: state.network,
        threshold_m: state.threshold_m,
        total_n: state.total_n,
        phase: summarize_phase(&state.phase),
        current_epoch: state.current_epoch(),
        balance_piconero: None,
        unlocked_balance_piconero: None,
        pending_actions,
        transport_status: if T::MODE == LocalMode::Offline {
            ipc::TransportStatusSummary::Offline
        } else {
            runtime.transport_status().into()
        },
        halted_pending_recovery: runtime.is_halted_pending_recovery(),
    }
}

async fn build_status_report<W: VaultWalletBackend, T: VaultTransport>(
    runtime: &VaultRuntime<W, T>,
    now_ms: u64,
) -> Result<VaultStatusReport, AppError> {
    let state = runtime.state();
    let (balance_piconero, unlocked_balance_piconero) = query_balance_bounded(runtime).await;
    let sas_words = state.roster_hash.as_ref().map(sas_from_roster_hash);

    let roster_members = state
        .members
        .iter()
        .map(|m| RosterMemberSummary {
            index: m.index.0,
            alias: m.alias.clone(),
            sig_pk: m.sig_pk,
            nostr_pk: m.nostr_pk,
            synced: state.synced_peers.contains_key(&m.index)
                || state.local_index == Some(m.index),
        })
        .collect();

    let pending_proposals = state
        .pending_proposals
        .values()
        .map(|p| PendingProposalSummary {
            proposal_id: p.proposal_id,
            proposer: p.proposer.0,
            destinations: p.intent.recipients.clone(),
            fee: p.intent.fee,
        })
        .collect();

    let active_proposal = match &state.phase {
        VaultPhase::Active {
            substate:
                EpochSubState::Proposed { active, .. } | EpochSubState::Signing { active },
            ..
        } => Some(summarize_active_proposal(
            active,
            conclave_core::fsm::proposal_baton_owner(state, active, now_ms).map(|m| m.0),
            state
                .local_approval
                .as_ref()
                .is_some_and(|la| la.proposal_id == active.proposal_id),
        )),
        _ => None,
    };

    let quarantined_proposals = state
        .quarantined_proposals
        .iter()
        .map(|q| QuarantinedProposalSummary {
            proposal_id: q.proposal_id,
            proposer: q.proposer.0,
            reason: q.reason.clone(),
        })
        .collect();

    let halted_recovery_epochs = runtime
        .coordinator()
        .halted_recovery_epochs()
        .iter()
        .copied()
        .collect();

    let airgap = crate::offline::status(runtime, now_ms)?;
    let pending_outbox_len = if T::MODE == LocalMode::Offline {
        airgap.peers.iter().map(|peer| peer.pending).sum()
    } else {
        runtime.pending_outbox_len()?
    };
    Ok(VaultStatusReport {
        airgap,
        vault_id: state.vault_id,
        name: runtime.invite_params().name.clone(),
        network: state.network,
        threshold_m: state.threshold_m,
        total_n: state.total_n,
        local_index: state.local_index.map(|m| m.0),
        local_alias: state.local_alias.clone(),
        phase: summarize_phase(&state.phase),
        primary_address: state.vault_primary_address.clone(),
        sas_words,
        roster_hash: state.roster_hash,
        roster_members,
        balance_piconero,
        unlocked_balance_piconero,
        wallet_height: state.wallet_height,
        synced_peers_count: state.synced_peers.len(),
        required_sync_peers: usize::from(state.threshold_m.saturating_sub(1)),
        transport_status: if T::MODE == LocalMode::Offline {
            ipc::TransportStatusSummary::Offline
        } else {
            runtime.transport_status().into()
        },
        last_transport_error: match runtime.coordinator().deferred_replay {
            crate::delivery::DeferredReplay::Blocked(message) => Some(
                runtime.last_transport_error().map_or_else(
                    || message.to_owned(),
                    |error| format!("{message} {error}"),
                ),
            ),
            _ => runtime.last_transport_error().map(str::to_string),
        },
        last_wallet_error: runtime.last_wallet_error().map(str::to_string),
        halted_pending_recovery: runtime.is_halted_pending_recovery(),
        halted_recovery_epochs,
        recovery: recovery_summary(runtime)?,
        pending_outbox_len,
        pending_proposals,
        active_proposal,
        quarantined_proposals,
        relay_urls: runtime.invite_params().relay_urls.clone(),
        rendezvous_retired: runtime.is_rendezvous_retired(),
        auto_sync_post_spend: runtime.coordinator().config().auto_sync_post_spend,
    })
}

fn summarize_active_proposal(
    active: &ActiveProposal,
    baton_owner: Option<u16>,
    local_approved: bool,
) -> ActiveProposalSummary {
    ActiveProposalSummary {
        proposal_id: active.proposal_id,
        proposer: active.proposer.0,
        destinations: active.intent.recipients.clone(),
        fee: active.intent.fee,
        change_amount: active.intent.change_amount,
        verified_intent_hash: active.verified_intent_hash,
        baton_step: active.baton.step,
        baton_signers: active.baton.signers.iter().map(|m| m.0).collect(),
        assigned_next: active.baton.assigned_next.map(|(m, ts)| (m.0, ts)),
        baton_owner,
        approvals: active.approvals.iter().map(|m| m.0).collect(),
        rejections: active
            .rejections
            .iter()
            .map(|(m, reason)| (m.0, reason.clone()))
            .collect(),
        local_approved,
    }
}

fn summarize_phase(phase: &VaultPhase) -> VaultPhaseSummary {
    match phase {
        VaultPhase::Joining => VaultPhaseSummary::Joining,
        VaultPhase::RosterLocking => VaultPhaseSummary::RosterLocking,
        VaultPhase::KexRound { round } => VaultPhaseSummary::KexRound { round: *round },
        VaultPhase::VerifyingAddress => VaultPhaseSummary::VerifyingAddress,
        VaultPhase::Active { epoch, substate } => VaultPhaseSummary::Active {
            epoch: *epoch,
            substate: match substate {
                EpochSubState::Syncing => EpochSubStateSummary::Syncing,
                EpochSubState::Ready => EpochSubStateSummary::Ready,
                EpochSubState::Proposed { active, competing } => EpochSubStateSummary::Proposed {
                    active_proposal_id: active.proposal_id,
                    competing_count: competing.len(),
                },
                EpochSubState::Signing { active } => EpochSubStateSummary::Signing {
                    active_proposal_id: active.proposal_id,
                },
            },
        },
        VaultPhase::Faulted(reason) => VaultPhaseSummary::Faulted {
            reason: format!("{reason:?}"),
        },
    }
}

fn recovery_summary<W: VaultWalletBackend, T: VaultTransport>(
    runtime: &VaultRuntime<W, T>,
) -> Result<Option<ipc::RecoverySummary>, AppError> {
    use conclave_store::schema::{PendingEffectKind, SignOnceRecord};
    if !runtime.is_halted_pending_recovery() {
        return Ok(None);
    }
    let epoch = runtime.state().current_epoch();
    let store = runtime.coordinator().store();
    let operation = if epoch == 0 {
        "key_exchange"
    } else if store.pending_effects()?.iter().any(|effect| {
        matches!(effect.kind, PendingEffectKind::Submission { epoch: e, .. } if e == epoch)
    }) {
        "submission"
    } else {
        match store.sign_once_state(epoch)? {
            Some(SignOnceRecord::PendingRpc { proposal_id, .. }) if proposal_id == [0; 32] => "construction",
            Some(SignOnceRecord::PendingRpc { .. }) => "signing",
            _ => "unknown",
        }
    };
    Ok(Some(ipc::RecoverySummary {
        epoch,
        operation: operation.into(),
    }))
}

fn broken_audit(vault_id: VaultId) -> ipc::AuditPage {
    ipc::AuditPage {
        vault_id,
        head: None,
        entries: Vec::new(),
        next: None,
        fragment: None,
    }
}

fn build_audit_page(
    store: &conclave_store::store::VaultStore,
    after: Option<ipc::AuditCursor>,
) -> Result<ipc::AuditPage, AppError> {
    let vault_id = store.vault_id();
    let offset = after.as_ref().map_or(0, |c| c.offset);
    let start = after.as_ref().map_or(1, |c| {
        if offset == 0 {
            c.seq.saturating_add(1)
        } else {
            c.seq
        }
    });
    let mut entries = Vec::new();
    let mut fragment = None;
    // Reserve space for the envelope, vault, head and cursor.
    let mut remaining = ipc::MAX_IPC_FRAME_BYTES - 2048;
    let mut more = false;
    let result = store.visit_audit_chain(|entry| {
        if more || entry.seq < start {
            return;
        }
        if fragment.is_some() || entries.len() >= 512 {
            more = true;
            return;
        }
        let size = serde_json::to_vec(&entry).map_or(usize::MAX, |bytes| bytes.len() + 1);
        if size <= remaining && offset == 0 {
            remaining -= size;
            entries.push(entry);
        } else if !entries.is_empty() {
            more = true;
        } else if size > remaining {
            // Only split the public projection. This keeps private reasons out
            // of the response even when their encoded size forced a split.
            let row = ipc::audit::project(&entry).to_string();
            // Escaping a substring of JSON can at most double its size.
            const CHUNK: usize = 384 * 1024;
            if offset >= row.len() || !row.is_char_boundary(offset) {
                more = true;
                return;
            }
            let mut end = row.len().min(offset + CHUNK);
            while !row.is_char_boundary(end) {
                end -= 1;
            }
            fragment = Some(ipc::AuditFragment {
                seq: entry.seq,
                offset,
                text: row[offset..end].into(),
                last: end == row.len(),
            });
        } else {
            more = true;
        }
    });
    let head = match result {
        Err(StoreError::InvalidAuditChain { .. }) => return Ok(broken_audit(vault_id)),
        result => result?,
    };
    if after
        .is_some_and(|c| c.head != head || c.seq == 0 || (entries.is_empty() && fragment.is_none()))
    {
        return Err(AppError::InvalidState(
            "audit history changed or stale cursor".into(),
        ));
    }
    let next = match &fragment {
        Some(f) if !f.last => Some(ipc::AuditCursor {
            seq: f.seq,
            head,
            offset: f.offset + f.text.len(),
        }),
        Some(f) if more => Some(ipc::AuditCursor {
            seq: f.seq,
            head,
            offset: 0,
        }),
        None if more => entries.last().map(|e| ipc::AuditCursor {
            seq: e.seq,
            head,
            offset: 0,
        }),
        _ => None,
    };
    Ok(ipc::AuditPage {
        vault_id,
        head: Some(head),
        entries,
        next,
        fragment,
    })
}

fn build_audit_report<W: VaultWalletBackend, T: VaultTransport>(
    runtime: &VaultRuntime<W, T>,
) -> Result<AuditReport, AppError> {
    let store = runtime.coordinator().store();
    let chain_valid = match store.verify_audit_chain() {
        Ok(()) => true,
        Err(StoreError::InvalidAuditChain { .. }) => false,
        Err(err) => return Err(AppError::Store(err)),
    };
    let entries = store
        .read_audit_log()?
        .into_iter()
        .map(|entry| {
            let (kind, summary) = format_audit_kind(&entry.kind);
            AuditEntrySummary {
                seq: entry.seq,
                timestamp_ms: entry.timestamp_ms,
                kind: kind.to_string(),
                summary,
                prev_entry_blake3: entry.prev_entry_blake3,
                entry_blake3: entry.entry_blake3,
            }
        })
        .collect();
    Ok(AuditReport {
        vault_id: runtime.vault_id(),
        chain_valid,
        recovery: recovery_summary(runtime)?,
        entries,
    })
}

fn format_audit_kind(kind: &AuditEventKind) -> (&'static str, String) {
    match kind {
        AuditEventKind::DkgRoundCompleted { round } => {
            ("dkg_round_completed", format!("DKG round {round}"))
        }
        AuditEventKind::KeyImagesImported {
            sender, n_outputs, ..
        } => (
            "key_images_imported",
            format!("{}: {n_outputs} outputs", sender.0),
        ),
        AuditEventKind::ViewKeyImagesImported { view, n_outputs } => (
            "view_key_images_imported",
            format!("view {}: {n_outputs} outputs", view.sequence),
        ),
        AuditEventKind::IntentVerified {
            verified_intent_hash,
            ..
        } => ("intent_verified", hex::encode(verified_intent_hash)),
        AuditEventKind::VaultCreated => ("vault_created", "vault created".to_string()),
        AuditEventKind::RosterLocked { roster_hash } => (
            "roster_locked",
            format!("roster locked ({})", hex::encode(&roster_hash[..8])),
        ),
        AuditEventKind::VaultActivated { address_blake3 } => (
            "vault_activated",
            format!("vault activated ({})", hex::encode(&address_blake3[..8])),
        ),
        AuditEventKind::AddressDivergenceDetected { from, .. } => (
            "address_divergence_detected",
            format!("address divergence reported by member {}", from.0),
        ),
        AuditEventKind::ProposalCreated {
            epoch,
            proposal_id,
            proposer,
        } => (
            "proposal_created",
            format!(
                "epoch {epoch} proposal {} created by member {}",
                hex::encode(&proposal_id[..8]),
                proposer.0
            ),
        ),
        AuditEventKind::ProposalQuarantined {
            epoch,
            proposal_id,
            proposer,
            reason,
        } => (
            "proposal_quarantined",
            format!(
                "epoch {epoch} proposal {} from member {} quarantined: {reason}",
                hex::encode(&proposal_id[..8]),
                proposer.0
            ),
        ),
        AuditEventKind::ApprovalRecorded {
            epoch,
            proposal_id,
            approver,
        } => (
            "approval_recorded",
            format!(
                "epoch {epoch} approval by member {} for {}",
                approver.0,
                hex::encode(&proposal_id[..8])
            ),
        ),
        AuditEventKind::BatonTamperingDetected {
            epoch,
            proposal_id,
            step,
            reason,
        } => (
            "baton_tampering_detected",
            format!(
                "epoch {epoch} step {step} tampering on {}: {reason}",
                hex::encode(&proposal_id[..8])
            ),
        ),
        AuditEventKind::SignedBatonStep {
            epoch,
            proposal_id,
            step,
        } => (
            "signed_baton_step",
            format!(
                "epoch {epoch} signed baton step {step} for {}",
                hex::encode(&proposal_id[..8])
            ),
        ),
        AuditEventKind::TxSubmitted {
            epoch,
            proposal_id,
            tx_hashes,
        } => (
            "tx_submitted",
            format!(
                "epoch {epoch} submitted {} ({})",
                hex::encode(&proposal_id[..8]),
                tx_hashes.join(",")
            ),
        ),
        AuditEventKind::EpochAborted { epoch, reason } => (
            "epoch_aborted",
            format!("epoch {epoch} aborted: {reason}"),
        ),
    }
}
