use std::fmt;
use std::fs;
use std::future::Future;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use conclave_core::types::{
    EpochSubState, MemberPublicKeys, Network, UserCommand, VaultConfig, VaultId, VaultInput,
    VaultPhase, VaultState, WalletEvent, canonical_cbor,
};
use conclave_crypto::identity::{MemberIdentity, RoomBootstrapSecrets};
use conclave_crypto::invite::InviteParams;
use conclave_store::at_rest::{MasterKey, VaultCipher, ensure_private_dir, write_private_file};
use conclave_store::error::StoreError;
use conclave_store::schema::VaultSecrets;
use conclave_store::store::VaultStore;
use conclave_transport::giftwrap::MailboxKeys;
use conclave_transport::nostr_mailbox::{
    DEFAULT_MAX_RECONNECT_BACKOFF_MS, DEFAULT_RECONNECT_BACKOFF_MS,
};
use conclave_transport::tor::TransportStatus;
use conclave_wallet::backend::{WalletBackend, WalletError};
use conclave_wallet::supervisor::{OfflineConfig, RpcWallet, WalletConfig};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::coordinator::Coordinator;
use crate::effects::{AppError, CoordinatorConfig};
use crate::mailbox::{MailboxDriver, TransportFactory, VaultTransport, parse_relay_urls};
use crate::offline::{LocalMode, resolve_mode};

const VAULTS_SUBDIR: &str = "vaults";
const WALLET_SUBDIR: &str = "wallet";
const STATE_DB_FILENAME: &str = "state.redb";
const RUNTIME_META_FILENAME: &str = "runtime.enc";
const RUNTIME_META_TMP_FILENAME: &str = "runtime.enc.tmp";
const RUNTIME_META_TABLE: &str = "vault_runtime_meta";
const RUNTIME_META_KEY: &[u8] = b"v1";
const RUNTIME_META_VERSION: u16 = 1;
const WALLET_PASSWORD_RANDOM_BYTES: usize = 32;

/// Clock abstraction supplying current UNIX epoch milliseconds.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

impl fmt::Debug for dyn Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Clock")
    }
}

/// System wall-clock implementation of [`Clock`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

/// Unlocked private storage root (`0700` data dir + in-memory Argon2id [`MasterKey`]).
#[derive(Clone)]
pub struct UnlockedRoot {
    data_dir: PathBuf,
    master_key: Arc<MasterKey>,
}

impl fmt::Debug for UnlockedRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedRoot")
            .field("data_dir", &self.data_dir)
            .field("master_key", &"[REDACTED]")
            .finish()
    }
}

impl UnlockedRoot {
    /// Opens an unlocked private root, enforcing `0700` permissions on `data_dir` and `vaults/`.
    pub fn open(data_dir: PathBuf, master_key: Arc<MasterKey>) -> Result<Self, AppError> {
        ensure_private_dir(&data_dir)?;
        ensure_private_dir(&data_dir.join(VAULTS_SUBDIR))?;
        Ok(Self {
            data_dir,
            master_key,
        })
    }

    /// Returns the base data directory path.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Returns the `vaults/` directory path inside the private root.
    pub fn vaults_dir(&self) -> PathBuf {
        self.data_dir.join(VAULTS_SUBDIR)
    }

    /// Returns the per-vault directory `<data_dir>/vaults/<vault_id_hex>`.
    pub fn vault_dir(&self, vault_id: &VaultId) -> PathBuf {
        self.vaults_dir().join(hex::encode(vault_id))
    }

    /// Returns the per-vault wallet directory `<data_dir>/vaults/<vault_id_hex>/wallet`.
    pub fn wallet_dir(&self, vault_id: &VaultId) -> PathBuf {
        self.vault_dir(vault_id).join(WALLET_SUBDIR)
    }

    /// Returns the unlocked [`MasterKey`].
    pub fn master_key(&self) -> &Arc<MasterKey> {
        &self.master_key
    }

    /// Enumerates all initialized vault IDs under `<data_dir>/vaults/`.
    pub fn list_vault_ids(&self) -> Result<Vec<VaultId>, AppError> {
        let vaults_dir = self.vaults_dir();
        if !vaults_dir.exists() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::new();
        for entry in fs::read_dir(&vaults_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() || !path.join(STATE_DB_FILENAME).is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.len() != 64 {
                continue;
            }
            if let Ok(bytes) = hex::decode(name) {
                if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                    ids.push(arr);
                }
            }
        }
        ids.sort();
        Ok(ids)
    }
}

/// Supported threshold bounds advertised by a wallet backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalletCapabilities {
    pub min_threshold_m: u16,
    pub min_total_n: u16,
    pub max_total_n: u16,
}

impl WalletCapabilities {
    /// Capabilities verified against Monero CLI v0.18.5.5 (`2 <= N <= 16`, `1 <= M <= N`).
    pub const fn monero_v0_18() -> Self {
        Self {
            min_threshold_m: 1,
            min_total_n: 2,
            max_total_n: 16,
        }
    }

    /// Full `conclave-core` threshold range (`1 <= M <= N <= 16`).
    pub const fn core_full() -> Self {
        Self {
            min_threshold_m: 1,
            min_total_n: 1,
            max_total_n: 16,
        }
    }

    /// Validates `(threshold_m, total_n)` against both core protocol rules and backend limits.
    pub fn validate(&self, threshold_m: u16, total_n: u16) -> Result<(), AppError> {
        if threshold_m == 0 || total_n == 0 || threshold_m > total_n || total_n > 16 {
            return Err(AppError::InvalidInput(format!(
                "invalid M-of-N parameters {threshold_m}-of-{total_n}"
            )));
        }
        if threshold_m < self.min_threshold_m
            || total_n < self.min_total_n
            || total_n > self.max_total_n
        {
            return Err(AppError::Wallet(WalletError::Unsupported(format!(
                "wallet backend does not support {threshold_m}-of-{total_n} multisig (supported: {min_m}<=M<=N, {min_n}<=N<={max_n})",
                min_m = self.min_threshold_m,
                min_n = self.min_total_n,
                max_n = self.max_total_n
            ))));
        }
        Ok(())
    }
}

/// Live wallet backend extension adding deterministic owned-output fingerprinting and shutdown.
pub trait VaultWalletBackend: WalletBackend {
    /// Returns a deterministic BLAKE3 digest over sorted stable owned-output identities.
    fn output_fingerprint(&self) -> impl Future<Output = Result<[u8; 32], WalletError>> + Send;

    /// Gracefully shuts down any underlying wallet child process.
    fn shutdown(&mut self) -> impl Future<Output = Result<(), WalletError>> + Send {
        async { Ok(()) }
    }
}

impl VaultWalletBackend for RpcWallet {
    fn output_fingerprint(&self) -> impl Future<Output = Result<[u8; 32], WalletError>> + Send {
        RpcWallet::output_fingerprint(self)
    }

    fn shutdown(&mut self) -> impl Future<Output = Result<(), WalletError>> + Send {
        RpcWallet::shutdown(self)
    }
}

/// Factory opening or spawning per-vault [`VaultWalletBackend`] instances.
pub trait WalletFactory: Send + Sync {
    type Wallet: VaultWalletBackend;

    /// Returns the supported multisig threshold bounds for wallets created by this factory.
    fn capabilities(&self) -> WalletCapabilities {
        WalletCapabilities::monero_v0_18()
    }

    /// A network-dependent adapter cannot be reused as an offline wallet.
    fn open_offline(
        &self,
        _vault_id: &VaultId,
        _wallet_dir: &Path,
        _network: Network,
        _wallet_password: Zeroizing<String>,
    ) -> impl Future<Output = Result<Self::Wallet, AppError>> + Send {
        async {
            Err(AppError::InvalidInput(
                "wallet backend does not support offline mode".into(),
            ))
        }
    }

    /// Opens or spawns a per-vault wallet adapter bound to `wallet_dir` with `wallet_password`.
    fn open_wallet(
        &self,
        vault_id: &VaultId,
        wallet_dir: &Path,
        network: Network,
        wallet_password: Zeroizing<String>,
    ) -> impl Future<Output = Result<Self::Wallet, AppError>> + Send;
}

/// Production [`WalletFactory`] supervising isolated loopback `monero-wallet-rpc` children.
#[derive(Debug, Clone)]
pub struct RpcWalletFactory {
    binary_path: PathBuf,
    daemon_url: Url,
    trusted_daemon: bool,
    timeout: Duration,
    capabilities: WalletCapabilities,
}

impl RpcWalletFactory {
    /// Creates an [`RpcWalletFactory`] pointing at `binary_path` and `daemon_url`.
    pub fn new(
        binary_path: PathBuf,
        daemon_url: Url,
        trusted_daemon: bool,
        timeout: Duration,
    ) -> Self {
        Self {
            binary_path,
            daemon_url,
            trusted_daemon,
            timeout,
            capabilities: WalletCapabilities::monero_v0_18(),
        }
    }

    /// Overrides the advertised [`WalletCapabilities`].
    pub fn with_capabilities(mut self, capabilities: WalletCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }
}

impl WalletFactory for RpcWalletFactory {
    type Wallet = RpcWallet;

    fn capabilities(&self) -> WalletCapabilities {
        self.capabilities
    }

    async fn open_offline(
        &self,
        _vault_id: &VaultId,
        wallet_dir: &Path,
        network: Network,
        wallet_password: Zeroizing<String>,
    ) -> Result<Self::Wallet, AppError> {
        let config = OfflineConfig {
            binary_path: self.binary_path.clone(),
            wallet_dir: wallet_dir.to_path_buf(),
            network,
            timeout: self.timeout,
        };
        Ok(RpcWallet::start_offline(config, wallet_password).await?)
    }

    async fn open_wallet(
        &self,
        _vault_id: &VaultId,
        wallet_dir: &Path,
        network: Network,
        wallet_password: Zeroizing<String>,
    ) -> Result<Self::Wallet, AppError> {
        let cfg = WalletConfig {
            binary_path: self.binary_path.clone(),
            wallet_dir: wallet_dir.to_path_buf(),
            network,
            daemon_url: self.daemon_url.clone(),
            trusted_daemon: self.trusted_daemon,
            timeout: self.timeout,
        };
        Ok(RpcWallet::start(cfg, wallet_password).await?)
    }
}

/// Dependency bundle passed to [`VaultRuntime::create`], [`VaultRuntime::join`], and [`VaultRuntime::resume`].
#[derive(Clone)]
pub struct Services<WF, TF, C = SystemClock> {
    pub root: UnlockedRoot,
    pub network: Network,
    pub clock: C,
    pub wallet_factory: WF,
    pub transport_factory: TF,
    pub vault_config: VaultConfig,
    pub coordinator_config: CoordinatorConfig,
    pub wallet_poll_interval_ms: u64,
    pub outbox_retry_backoff_ms: u64,
    pub max_outbox_retry_backoff_ms: u64,
}

impl<WF, TF, C> fmt::Debug for Services<WF, TF, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Services")
            .field("root", &self.root)
            .field("network", &self.network)
            .field("vault_config", &self.vault_config)
            .field("coordinator_config", &self.coordinator_config)
            .field("wallet_poll_interval_ms", &self.wallet_poll_interval_ms)
            .field("outbox_retry_backoff_ms", &self.outbox_retry_backoff_ms)
            .finish_non_exhaustive()
    }
}

impl<WF, TF, C> Services<WF, TF, C> {
    /// Constructs a [`Services`] bundle with default timing and verification configuration.
    pub fn new(
        root: UnlockedRoot,
        network: Network,
        clock: C,
        wallet_factory: WF,
        transport_factory: TF,
    ) -> Self {
        Self {
            root,
            network,
            clock,
            wallet_factory,
            transport_factory,
            vault_config: VaultConfig::default(),
            coordinator_config: CoordinatorConfig::default(),
            wallet_poll_interval_ms: 0,
            outbox_retry_backoff_ms: DEFAULT_RECONNECT_BACKOFF_MS,
            max_outbox_retry_backoff_ms: DEFAULT_MAX_RECONNECT_BACKOFF_MS,
        }
    }

    /// Overrides the protocol timing [`VaultConfig`].
    pub fn with_vault_config(mut self, vault_config: VaultConfig) -> Self {
        self.vault_config = vault_config;
        self
    }

    /// Overrides the [`CoordinatorConfig`] (transfer verifier and `auto_sync_post_spend`).
    pub fn with_coordinator_config(mut self, coordinator_config: CoordinatorConfig) -> Self {
        self.coordinator_config = coordinator_config;
        self
    }

    /// Sets the minimum interval in milliseconds between wallet ledger/output polls in `pump`.
    pub fn with_wallet_poll_interval_ms(mut self, interval_ms: u64) -> Self {
        self.wallet_poll_interval_ms = interval_ms;
        self
    }

    /// Sets the base and maximum outbox retry backoff in milliseconds.
    pub fn with_outbox_retry_backoff_ms(mut self, base_ms: u64, max_ms: u64) -> Self {
        self.outbox_retry_backoff_ms = base_ms;
        self.max_outbox_retry_backoff_ms = max_ms;
        self
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredInviteParams {
    version: u8,
    #[zeroize(skip)]
    network: Network,
    threshold_m: u16,
    total_n: u16,
    room_seed: [u8; 32],
    relay_urls: Vec<String>,
    name: Option<String>,
    airgap_only: bool,
}

impl From<&InviteParams> for StoredInviteParams {
    fn from(params: &InviteParams) -> Self {
        Self {
            version: params.version,
            network: params.network,
            threshold_m: params.threshold_m,
            total_n: params.total_n,
            room_seed: params.room_seed,
            relay_urls: params.relay_urls.clone(),
            name: params.name.clone(),
            airgap_only: params.airgap_only,
        }
    }
}

impl TryFrom<&StoredInviteParams> for InviteParams {
    type Error = AppError;

    fn try_from(stored: &StoredInviteParams) -> Result<Self, AppError> {
        let params = Self {
            version: stored.version,
            network: stored.network,
            threshold_m: stored.threshold_m,
            total_n: stored.total_n,
            room_seed: stored.room_seed,
            relay_urls: stored.relay_urls.clone(),
            name: stored.name.clone(),
            airgap_only: stored.airgap_only,
        };
        params.validate()?;
        Ok(params)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct VaultRuntimeMeta {
    #[serde(default)]
    mode: LocalMode,
    version: u16,
    invite: StoredInviteParams,
    last_output_fingerprint: Option<[u8; 32]>,
    last_exported_epoch: Option<u64>,
    needs_sync_export: bool,
    rendezvous_retired: bool,
    recent_outer_ids: Vec<[u8; 32]>,
}

impl fmt::Debug for VaultRuntimeMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultRuntimeMeta")
            .field("version", &self.version)
            .field("needs_sync_export", &self.needs_sync_export)
            .field("rendezvous_retired", &self.rendezvous_retired)
            .field("recent_outer_ids_len", &self.recent_outer_ids.len())
            .finish_non_exhaustive()
    }
}

impl VaultRuntimeMeta {
    fn new(params: &InviteParams, pinned_roster: bool, mode: LocalMode) -> Self {
        Self {
            mode,
            version: RUNTIME_META_VERSION,
            invite: StoredInviteParams::from(params),
            last_output_fingerprint: None,
            last_exported_epoch: None,
            needs_sync_export: false,
            rendezvous_retired: pinned_roster,
            recent_outer_ids: Vec::new(),
        }
    }

    fn save(
        &self,
        vault_dir: &Path,
        vault_id: &VaultId,
        master_key: &MasterKey,
    ) -> Result<(), AppError> {
        let cipher = VaultCipher::for_vault(master_key, vault_id);
        let mut pt = canonical_cbor(self)?;
        let ct_res = cipher.encrypt(RUNTIME_META_TABLE, RUNTIME_META_KEY, &pt);
        pt.zeroize();
        let ct = ct_res?;

        let tmp_path = vault_dir.join(RUNTIME_META_TMP_FILENAME);
        let final_path = vault_dir.join(RUNTIME_META_FILENAME);
        crate::config::reject_if_symlink(&tmp_path, "runtime.enc.tmp")?;
        write_private_file(&tmp_path, &ct)?;
        fs::rename(&tmp_path, &final_path)?;
        fs::File::open(vault_dir)?.sync_all()?;
        Ok(())
    }

    fn load(
        vault_dir: &Path,
        vault_id: &VaultId,
        master_key: &MasterKey,
    ) -> Result<Self, AppError> {
        let path = vault_dir.join(RUNTIME_META_FILENAME);
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(AppError::InvalidState(
                "vault runtime metadata must be a regular non-symlink file".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(AppError::Store(StoreError::InsecurePermissions {
                    path,
                    mode,
                }));
            }
        }
        let ct = fs::read(&path)?;
        let cipher = VaultCipher::for_vault(master_key, vault_id);
        let mut pt = cipher.decrypt(RUNTIME_META_TABLE, RUNTIME_META_KEY, &ct)?;
        let mut cursor = Cursor::new(&pt);
        let parsed: Result<Self, _> = ciborium::from_reader(&mut cursor);
        let consumed = usize::try_from(cursor.position()).unwrap_or(usize::MAX);
        let pt_len = pt.len();
        pt.zeroize();

        let decoded =
            parsed.map_err(|e| AppError::Store(StoreError::Serialization(e.to_string())))?;
        if consumed != pt_len || decoded.version != RUNTIME_META_VERSION {
            return Err(AppError::Store(StoreError::InvalidKeyOrCorrupt));
        }
        Ok(decoded)
    }
}

pub(crate) fn stored_invite(root: &UnlockedRoot, id: &VaultId) -> Result<InviteParams, AppError> {
    let meta = VaultRuntimeMeta::load(&root.vault_dir(id), id, root.master_key())?;
    InviteParams::try_from(&meta.invite)
}

/// Authenticate each vault policy before starting any wallet in the root.
pub(crate) fn stored_mode(root: &UnlockedRoot, id: &VaultId) -> Result<LocalMode, AppError> {
    let meta = VaultRuntimeMeta::load(&root.vault_dir(id), id, root.master_key())?;
    let invite = InviteParams::try_from(&meta.invite)?;
    if resolve_mode(meta.mode == LocalMode::Offline, &invite) != meta.mode {
        return Err(AppError::InvalidState(
            "inconsistent invitation and vault mode".into(),
        ));
    }
    Ok(meta.mode)
}

/// Live single-vault runtime binding [`Coordinator`], encrypted [`VaultStore`], mailbox transport,
/// wallet lifecycle, and automatic post-spend output synchronization.
pub struct VaultRuntime<W: VaultWalletBackend, T: VaultTransport> {
    coordinator: Coordinator<W, T>,
    mailbox: MailboxDriver,
    vault_dir: PathBuf,
    master_key: Arc<MasterKey>,
    invite_params: InviteParams,
    meta: VaultRuntimeMeta,
    last_seen_export_count: u64,
    next_wallet_poll_ms: u64,
    wallet_poll_interval_ms: u64,
    last_wallet_error: Option<String>,
}

impl<W: VaultWalletBackend, T: VaultTransport> fmt::Debug for VaultRuntime<W, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultRuntime")
            .field("vault_id", &self.vault_id())
            .field("phase", &self.state().phase)
            .field("transport_status", &self.transport_status())
            .field(
                "halted_pending_recovery",
                &self.is_halted_pending_recovery(),
            )
            .finish_non_exhaustive()
    }
}

impl<W: VaultWalletBackend, T: VaultTransport> VaultRuntime<W, T> {
    /// Creates a new vault room as the initiator from `params` and `alias`.
    pub async fn create<WF, TF, C>(
        params: InviteParams,
        alias: String,
        services: Services<WF, TF, C>,
    ) -> Result<Self, AppError>
    where
        WF: WalletFactory<Wallet = W>,
        TF: TransportFactory<Transport = T>,
        C: Clock + Clone + 'static,
    {
        Self::init_participant(true, params, alias, services, false).await
    }

    /// Joins an existing vault room from `params` and `alias`.
    pub async fn join<WF, TF, C>(
        params: InviteParams,
        alias: String,
        services: Services<WF, TF, C>,
    ) -> Result<Self, AppError>
    where
        WF: WalletFactory<Wallet = W>,
        TF: TransportFactory<Transport = T>,
        C: Clock + Clone + 'static,
    {
        Self::init_participant(false, params, alias, services, false).await
    }

    pub(crate) async fn init_participant<WF, TF, C>(
        is_initiator: bool,
        params: InviteParams,
        alias: String,
        services: Services<WF, TF, C>,
        directory_locked: bool,
    ) -> Result<Self, AppError>
    where
        WF: WalletFactory<Wallet = W>,
        TF: TransportFactory<Transport = T>,
        C: Clock + Clone + 'static,
    {
        params.validate()?;
        if alias.trim().is_empty() {
            return Err(AppError::InvalidInput(
                "participant alias must not be empty".into(),
            ));
        }
        if params.network != services.network {
            return Err(AppError::InvalidInput(format!(
                "invite network '{}' does not match configured network '{}'",
                params.network.as_str(),
                services.network.as_str()
            )));
        }
        services
            .wallet_factory
            .capabilities()
            .validate(params.threshold_m, params.total_n)?;
        if T::MODE == LocalMode::Online {
            if resolve_mode(false, &params) != LocalMode::Online {
                return Err(AppError::InvalidInput(
                    "invitation requires offline mode".into(),
                ));
            }
            parse_relay_urls(&params.relay_urls)?;
        }

        let bootstrap = RoomBootstrapSecrets::from_seed(params.room_seed);
        let vault_id = bootstrap.vault_id();
        let vault_dir = services.root.vault_dir(&vault_id);
        if !directory_locked && vault_dir.exists() {
            return Err(AppError::InvalidState(
                "vault directory already exists on disk".into(),
            ));
        }

        let mut rng = OsRng;
        let identity = MemberIdentity::generate(&mut rng);
        let nostr_pk = identity.nostr_pubkey()?;
        let _ = bootstrap.rendezvous_nostr_pk()?;
        let wallet_password = generate_wallet_password_hex(&mut rng);

        let local_keys = MemberPublicKeys {
            sig_pk: identity.sig_verifying_key_bytes(),
            x25519_pk: identity.x25519_public_bytes(),
            nostr_pk,
        };
        let now_ms = services.clock.now_ms();
        let (mut state, mut initial_effects) = if is_initiator {
            VaultState::new_initiator(
                vault_id,
                params.network,
                params.threshold_m,
                params.total_n,
                now_ms,
                local_keys,
                alias,
                services.vault_config.clone(),
            )?
        } else {
            VaultState::new_joiner(
                vault_id,
                params.network,
                params.threshold_m,
                params.total_n,
                now_ms,
                local_keys,
                alias,
                services.vault_config.clone(),
            )?
        };

        if T::MODE == LocalMode::Offline {
            state.declare_offline(
                &mut initial_effects,
                params.airgap_only || params.relay_urls.is_empty(),
            )?;
        }
        let wallet_dir = services.root.wallet_dir(&vault_id);
        let init_res = Self::setup_vault_resources(
            &vault_dir,
            &wallet_dir,
            vault_id,
            now_ms,
            state,
            initial_effects,
            &params,
            bootstrap,
            identity,
            wallet_password,
            &services,
        )
        .await;

        match init_res {
            Ok(runtime) => Ok(runtime),
            Err(err) => {
                if !directory_locked {
                    let _ = fs::remove_dir_all(&vault_dir);
                }
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn setup_vault_resources<WF, TF, C>(
        vault_dir: &Path,
        wallet_dir: &Path,
        vault_id: VaultId,
        now_ms: u64,
        state: VaultState,
        initial_effects: Vec<conclave_core::types::Effect>,
        params: &InviteParams,
        bootstrap: RoomBootstrapSecrets,
        identity: MemberIdentity,
        wallet_password: Zeroizing<String>,
        services: &Services<WF, TF, C>,
    ) -> Result<Self, AppError>
    where
        WF: WalletFactory<Wallet = W>,
        TF: TransportFactory<Transport = T>,
        C: Clock + Clone + 'static,
    {
        services.root.bind_mode(T::MODE)?;
        let store = VaultStore::open(vault_dir, vault_id, services.root.master_key())?;
        let secrets = VaultSecrets {
            room_seed: *bootstrap.room_seed(),
            member_master_secret: *identity.master_secret(),
            wallet_password: wallet_password.to_string(),
        };
        store.save_secrets(&secrets)?;

        let mut meta = VaultRuntimeMeta::new(params, state.pinned_roster, T::MODE);
        meta.save(vault_dir, &vault_id, services.root.master_key())?;

        let mut wallet = Self::open_wallet(
            &services.wallet_factory,
            &vault_id,
            wallet_dir,
            params.network,
            wallet_password,
        )
        .await?;
        if let Err(err) = wallet.create_or_open_vault_wallet(&vault_id).await {
            let _ = wallet.shutdown().await;
            return Err(AppError::Wallet(err));
        }

        let (mut coordinator, mut mailbox) = Self::attach_wallet(
            wallet, state, store, bootstrap, identity, params, &meta, services,
        )
        .await?;
        let startup = async {
            coordinator
                .apply_initial_effects(now_ms, initial_effects)
                .await?;
            if coordinator.sync_export_count() > 0 {
                if let Ok(fp) = coordinator.wallet().output_fingerprint().await {
                    meta.last_output_fingerprint = Some(fp);
                }
                meta.last_exported_epoch = Some(coordinator.state().current_epoch());
                meta.save(vault_dir, &vault_id, services.root.master_key())?;
            }
            mailbox
                .flush_outbox_with_backoff(now_ms, &mut coordinator)
                .await
        }
        .await;
        if let Err(err) = startup {
            let _ = coordinator.wallet_mut().shutdown().await;
            return Err(err);
        }

        let last_seen_export_count = coordinator.sync_export_count();
        Ok(Self {
            coordinator,
            mailbox,
            vault_dir: vault_dir.to_path_buf(),
            master_key: Arc::clone(services.root.master_key()),
            invite_params: params.clone(),
            meta,
            last_seen_export_count,
            next_wallet_poll_ms: now_ms,
            wallet_poll_interval_ms: services.wallet_poll_interval_ms,
            last_wallet_error: None,
        })
    }

    /// Keep ownership of the wallet until all fallible mailbox and coordinator
    /// setup has succeeded, so shutdown finishes before the actor releases its lock.
    #[allow(clippy::too_many_arguments)]
    async fn attach_wallet<WF, TF, C>(
        mut wallet: W,
        state: VaultState,
        store: VaultStore,
        bootstrap: RoomBootstrapSecrets,
        identity: MemberIdentity,
        params: &InviteParams,
        meta: &VaultRuntimeMeta,
        services: &Services<WF, TF, C>,
    ) -> Result<(Coordinator<W, T>, MailboxDriver), AppError>
    where
        TF: TransportFactory<Transport = T>,
        C: Clock + Clone + 'static,
    {
        let setup = async {
            let relays: &[String] = if T::MODE == LocalMode::Offline {
                &[]
            } else {
                &params.relay_urls
            };
            let mailbox_keys = MailboxKeys::from_member_identity(&identity)?;
            let mut transport = services
                .transport_factory
                .create_transport(&store.vault_id(), relays, mailbox_keys)
                .await?;
            let mailbox = MailboxDriver::connect(
                &store,
                &mut transport,
                &bootstrap,
                &identity,
                relays,
                state.pinned_roster,
                &meta.recent_outer_ids,
                services.outbox_retry_backoff_ms,
                services.max_outbox_retry_backoff_ms,
            )
            .await?;
            let attach = Coordinator::prepare(
                state,
                store,
                transport,
                bootstrap,
                identity,
                services.coordinator_config.clone(),
            )?;
            Ok((attach, mailbox))
        }
        .await;
        match setup {
            Ok((attach, mailbox)) => {
                let mut coordinator = attach(wallet);
                coordinator.set_clock(services.clock.clone());
                Ok((coordinator, mailbox))
            }
            Err(err) => {
                let _ = wallet.shutdown().await;
                Err(err)
            }
        }
    }

    async fn open_wallet<WF: WalletFactory<Wallet = W>>(
        factory: &WF,
        id: &VaultId,
        dir: &Path,
        network: Network,
        password: Zeroizing<String>,
    ) -> Result<W, AppError> {
        match T::MODE {
            LocalMode::Offline => factory.open_offline(id, dir, network, password).await,
            LocalMode::Online => factory.open_wallet(id, dir, network, password).await,
        }
    }

    /// Reopens a persisted vault from the unlocked private root and reconciles recovery state.
    pub async fn resume<WF, TF, C>(
        id: VaultId,
        services: Services<WF, TF, C>,
    ) -> Result<Self, AppError>
    where
        WF: WalletFactory<Wallet = W>,
        TF: TransportFactory<Transport = T>,
        C: Clock + Clone + 'static,
    {
        let vault_dir = services.root.vault_dir(&id);
        if !vault_dir.is_dir() || !vault_dir.join(STATE_DB_FILENAME).is_file() {
            return Err(AppError::InvalidState(
                "vault does not exist in unlocked root".into(),
            ));
        }

        let store = VaultStore::open(&vault_dir, id, services.root.master_key())?;
        // Fail before wallet activation, including on unreadable audit ciphertext.
        store.verify_audit_chain()?;
        let secrets = store.load_secrets()?.ok_or_else(|| {
            AppError::InvalidState("missing encrypted VaultSecrets on disk".into())
        })?;
        let state = store.load_fsm_snapshot()?.ok_or_else(|| {
            AppError::InvalidState("missing encrypted FSM snapshot on disk".into())
        })?;
        let mut meta = VaultRuntimeMeta::load(&vault_dir, &id, services.root.master_key())?;
        let invite_params = InviteParams::try_from(&meta.invite)?;

        if state.local_offline() != (T::MODE == LocalMode::Offline)
            || meta.mode != T::MODE
            || services.root.local_mode()?.unwrap_or_default() != meta.mode
            || resolve_mode(meta.mode == LocalMode::Offline, &invite_params) != meta.mode
        {
            return Err(AppError::InvalidState(
                "vault does not match local mode".into(),
            ));
        }
        if state.network != services.network {
            return Err(AppError::InvalidInput(format!(
                "stored vault network '{}' does not match configured network '{}'",
                state.network.as_str(),
                services.network.as_str()
            )));
        }
        services
            .wallet_factory
            .capabilities()
            .validate(state.threshold_m, state.total_n)?;

        let bootstrap = RoomBootstrapSecrets::from_seed(secrets.room_seed);
        if bootstrap.vault_id() != id {
            return Err(AppError::InvalidState(
                "stored room_seed does not match VaultId".into(),
            ));
        }
        let identity = MemberIdentity::from_master_secret(secrets.member_master_secret);
        let wallet_password = Zeroizing::new(secrets.wallet_password.clone());

        let wallet_dir = services.root.wallet_dir(&id);
        let mut wallet = Self::open_wallet(
            &services.wallet_factory,
            &id,
            &wallet_dir,
            state.network,
            wallet_password,
        )
        .await?;
        if let Err(err) = wallet.create_or_open_vault_wallet(&id).await {
            let _ = wallet.shutdown().await;
            return Err(AppError::Wallet(err));
        }
        if matches!(state.phase, VaultPhase::Active { .. }) {
            let status = match wallet.multisig_status().await {
                Ok(st) => st,
                Err(err) => {
                    let _ = wallet.shutdown().await;
                    return Err(AppError::Wallet(err));
                }
            };
            if !status.is_multisig
                || !status.ready
                || status.threshold != state.threshold_m
                || status.total != state.total_n
            {
                let _ = wallet.shutdown().await;
                return Err(AppError::Wallet(WalletError::InvalidState(
                    "reopened wallet multisig status does not match Active vault".into(),
                )));
            }
        }

        let pinned_roster = state.pinned_roster;
        let (mut coordinator, mut mailbox) = Self::attach_wallet(
            wallet,
            state,
            store,
            bootstrap,
            identity,
            &invite_params,
            &meta,
            &services,
        )
        .await?;
        let mut last_wallet_error = None;
        let startup = async {
            match coordinator.recover_local().await {
                Ok(()) | Err(AppError::HaltedPendingRecovery { .. }) => {}
                Err(err @ AppError::Wallet(_)) if coordinator.is_halted_pending_recovery() => {
                    last_wallet_error = Some(err.to_string());
                }
                Err(err) => return Err(err),
            }

            let mut meta_dirty = false;
            if pinned_roster && !meta.rendezvous_retired {
                meta.rendezvous_retired = true;
                meta_dirty = true;
            }
            if let VaultPhase::Active {
                epoch,
                substate: EpochSubState::Syncing,
            } = coordinator.state().phase
            {
                if meta.last_exported_epoch != Some(epoch) && !meta.needs_sync_export {
                    meta.needs_sync_export = true;
                    meta_dirty = true;
                }
            }
            if meta_dirty {
                meta.save(&vault_dir, &id, services.root.master_key())?;
            }
            let now_ms = services.clock.now_ms();
            mailbox
                .flush_outbox_with_backoff(now_ms, &mut coordinator)
                .await?;
            Ok(now_ms)
        }
        .await;
        let now_ms = match startup {
            Ok(now_ms) => now_ms,
            Err(err) => {
                let _ = coordinator.wallet_mut().shutdown().await;
                return Err(err);
            }
        };

        let last_seen_export_count = coordinator.sync_export_count();
        Ok(Self {
            coordinator,
            mailbox,
            vault_dir,
            master_key: Arc::clone(services.root.master_key()),
            invite_params,
            meta,
            last_seen_export_count,
            next_wallet_poll_ms: now_ms,
            wallet_poll_interval_ms: services.wallet_poll_interval_ms,
            last_wallet_error,
        })
    }

    /// Drives one serial pump cycle: wallet ledger/output-fingerprint polling,
    /// inbound replay/dedup, rendezvous retirement, clock ticks, and outbox backoff retries.
    pub async fn pump(&mut self, now_ms: u64) -> Result<(), AppError> {
        let mut meta_dirty = false;

        if T::MODE == LocalMode::Online
            && matches!(self.coordinator.state().phase, VaultPhase::Active { .. })
            && now_ms >= self.next_wallet_poll_ms
        {
            self.next_wallet_poll_ms = now_ms.saturating_add(self.wallet_poll_interval_ms);
            if self.state().hybrid.agreement.is_some() {
                match self.coordinator.sync_outputs(now_ms).await {
                    Ok(()) => self.last_wallet_error = None,
                    Err(err) if is_transient_wallet_app_err(&err) => {
                        self.last_wallet_error = Some(err.to_string())
                    }
                    Err(err) => return Err(err),
                }
            } else if self.poll_wallet_outputs(now_ms).await? {
                meta_dirty = true;
            }
        }

        let drain_res = self
            .mailbox
            .drain_and_apply(
                now_ms,
                &mut self.coordinator,
                &mut self.meta.recent_outer_ids,
            )
            .await;
        if self.sync_export_checkpoint_after_step().await {
            meta_dirty = true;
        }
        if let Err(err) = drain_res {
            if is_transient_wallet_app_err(&err) {
                self.last_wallet_error = Some(err.to_string());
            } else {
                if meta_dirty {
                    self.save_meta()?;
                }
                return Err(err);
            }
        } else if drain_res.unwrap_or(false) {
            meta_dirty = true;
        }

        if self
            .mailbox
            .maybe_retire_rendezvous(&mut self.coordinator)
            .await?
        {
            self.meta.rendezvous_retired = true;
            meta_dirty = true;
            if self
                .mailbox
                .drain_and_apply(
                    now_ms,
                    &mut self.coordinator,
                    &mut self.meta.recent_outer_ids,
                )
                .await?
            {
                meta_dirty = true;
            }
            if self.sync_export_checkpoint_after_step().await {
                meta_dirty = true;
            }
        }

        if T::MODE == LocalMode::Online
            && self.state().hybrid.agreement.is_none()
            && self.meta.needs_sync_export
        {
            if let VaultPhase::Active {
                epoch,
                substate: EpochSubState::Syncing,
            } = self.coordinator.state().phase
            {
                if self.coordinator.config().auto_sync_post_spend || epoch < 2 {
                    match self.coordinator.run_pending_export_sync_info(now_ms).await {
                        Ok(()) => {
                            if self.sync_export_checkpoint_after_step().await {
                                meta_dirty = true;
                            }
                        }
                        Err(err) if is_transient_wallet_app_err(&err) => {
                            self.last_wallet_error = Some(err.to_string());
                        }
                        Err(err) => {
                            if meta_dirty {
                                self.save_meta()?;
                            }
                            return Err(err);
                        }
                    }
                } else {
                    self.meta.needs_sync_export = false;
                    meta_dirty = true;
                }
            }
        }

        match self
            .coordinator
            .apply_without_flush(now_ms, VaultInput::Tick)
            .await
        {
            Ok(()) => {
                if self.sync_export_checkpoint_after_step().await {
                    meta_dirty = true;
                }
            }
            Err(AppError::HaltedPendingRecovery { .. }) => {}
            Err(err) if is_transient_wallet_app_err(&err) => {
                self.last_wallet_error = Some(err.to_string());
            }
            Err(err) => {
                if meta_dirty {
                    self.save_meta()?;
                }
                return Err(err);
            }
        }

        self.mailbox
            .flush_outbox_with_backoff(now_ms, &mut self.coordinator)
            .await?;

        if meta_dirty {
            self.save_meta()?;
        }
        Ok(())
    }

    /// Executes an operator [`UserCommand`] and attempts immediate outbox delivery.
    pub async fn apply_command(&mut self, now_ms: u64, cmd: UserCommand) -> Result<(), AppError> {
        if T::MODE == LocalMode::Offline
            && !matches!(
                cmd,
                UserCommand::Approve { .. } | UserCommand::Reject { .. }
            )
        {
            return Err(AppError::InvalidInput(
                "offline members may only approve or reject an existing proposal".into(),
            ));
        }
        self.coordinator
            .apply_without_flush(now_ms, VaultInput::Command(cmd))
            .await?;
        let _ = self.sync_export_checkpoint_after_step().await;
        self.save_meta()?;
        self.mailbox
            .flush_outbox_with_backoff(now_ms, &mut self.coordinator)
            .await?;
        Ok(())
    }

    /// Forces a wallet refresh, output check, and fresh `SyncInfo` export when `Active`.
    pub async fn trigger_manual_sync(&mut self, now_ms: u64) -> Result<(), AppError> {
        if T::MODE == LocalMode::Offline {
            return Err(AppError::InvalidInput(
                "offline sync requires an imported output view".into(),
            ));
        }
        if !matches!(self.coordinator.state().phase, VaultPhase::Active { .. }) {
            return Err(AppError::InvalidState(
                "manual sync requires Active vault phase".into(),
            ));
        }
        if self.state().hybrid.agreement.is_some() {
            self.coordinator.sync_outputs(now_ms).await?;
            if let Some(message) = self.state().output_sync_halt() {
                return Err(AppError::InvalidState(message.into()));
            }
            self.mailbox
                .flush_outbox_with_backoff(now_ms, &mut self.coordinator)
                .await?;
            return Ok(());
        }
        let wallet_height = self.coordinator.wallet().refresh().await?;
        let fp = self.coordinator.wallet().output_fingerprint().await?;
        let prev_export_count = self.coordinator.sync_export_count();

        match &self.coordinator.state().phase {
            VaultPhase::Active {
                substate: EpochSubState::Ready,
                ..
            } if self.coordinator.state().pending_propose_memo.is_none() => {
                self.meta.needs_sync_export = true;
                self.save_meta()?;
                self.coordinator
                    .apply_without_flush_forcing_sync_export(
                        now_ms,
                        VaultInput::Wallet(WalletEvent::NewOutputsDetected { wallet_height }),
                    )
                    .await?;
            }
            VaultPhase::Active {
                substate: EpochSubState::Syncing,
                ..
            } => {
                self.meta.needs_sync_export = true;
                self.save_meta()?;
                if wallet_height > self.coordinator.state().wallet_height {
                    self.coordinator
                        .apply_without_flush_forcing_sync_export(
                            now_ms,
                            VaultInput::Wallet(WalletEvent::NewOutputsDetected { wallet_height }),
                        )
                        .await?;
                } else {
                    self.coordinator.force_export_sync_info(now_ms).await?;
                }
            }
            _ => {
                self.coordinator
                    .apply_without_flush(
                        now_ms,
                        VaultInput::Wallet(WalletEvent::NewOutputsDetected { wallet_height }),
                    )
                    .await?;
            }
        }

        let exported = self.coordinator.sync_export_count() > prev_export_count;
        if exported {
            self.meta.last_output_fingerprint = Some(fp);
        }
        let _ = self.sync_export_checkpoint_after_step().await;
        if !exported
            && !self.coordinator.config().auto_sync_post_spend
            && self.coordinator.state().current_epoch() >= 2
        {
            self.meta.needs_sync_export = false;
        }
        self.save_meta()?;
        self.mailbox
            .flush_outbox_with_backoff(now_ms, &mut self.coordinator)
            .await?;
        Ok(())
    }

    /// Persists final metadata and shuts down any supervised wallet child process.
    pub async fn shutdown(&mut self) -> Result<(), AppError> {
        let saved = self.save_meta();
        self.coordinator.wallet_mut().shutdown().await?;
        saved
    }

    /// Returns the 32-byte `VaultId`.
    pub fn vault_id(&self) -> VaultId {
        self.coordinator.state().vault_id
    }

    /// Returns the authoritative local [`VaultState`].
    pub fn state(&self) -> &VaultState {
        self.coordinator.state()
    }

    /// Returns a reference to the underlying [`Coordinator`].
    pub fn coordinator(&self) -> &Coordinator<W, T> {
        &self.coordinator
    }

    /// Returns a mutable reference to the underlying [`Coordinator`].
    pub fn coordinator_mut(&mut self) -> &mut Coordinator<W, T> {
        &mut self.coordinator
    }

    /// Returns the invite parameters associated with this vault.
    pub fn invite_params(&self) -> &InviteParams {
        &self.invite_params
    }

    /// Returns the current Tor / transport reachability status.
    pub fn transport_status(&self) -> TransportStatus {
        self.coordinator.transport().status()
    }

    /// Returns the most recent redacted transport error message, if any.
    pub fn last_transport_error(&self) -> Option<&str> {
        self.mailbox.last_transport_error()
    }

    /// A durable output halt remains visible across restarts and successful polls.
    pub fn last_wallet_error(&self) -> Option<&str> {
        self.state()
            .output_sync_halt()
            .or(self.last_wallet_error.as_deref())
    }

    /// Returns `true` if the vault is currently halted pending crash recovery in the active epoch.
    pub fn is_halted_pending_recovery(&self) -> bool {
        self.coordinator.is_halted_pending_recovery()
    }

    /// Returns `true` once the temporary rendezvous mailbox subscription has been retired.
    pub fn is_rendezvous_retired(&self) -> bool {
        self.mailbox.rendezvous_retired()
    }

    /// Returns the number of inbound frames currently buffered awaiting post-roster `k_vault`.
    pub fn pending_unseal_len(&self) -> usize {
        self.mailbox.pending_unseal_len()
    }

    /// Counts queued relay entries or the next offline batch per peer.
    pub fn pending_outbox_len(&self) -> Result<usize, AppError> {
        if T::MODE == LocalMode::Offline {
            let mut peers = crate::delivery::file_peers(self.state()).collect::<Vec<_>>();
            if peers.is_empty() {
                peers.push([0; 32]);
            }
            let mut count = 0;
            for peer in peers {
                count += self.coordinator.store().pending_for(peer, 256)?.len();
            }
            return Ok(count);
        }
        Ok(self.coordinator.store().list_outbox()?.len())
    }

    /// Returns the earliest timestamp in milliseconds when an outbox retry is next eligible.
    pub fn next_retry_at_ms(&self) -> Option<u64> {
        self.mailbox.next_retry_at_ms()
    }

    async fn poll_wallet_outputs(&mut self, now_ms: u64) -> Result<bool, AppError> {
        let wallet_height = match self.coordinator.wallet().refresh().await {
            Ok(h) => h,
            Err(err)
                if matches!(
                    err,
                    WalletError::Transport(_)
                        | WalletError::ProcessUnavailable(_)
                        | WalletError::Io(_)
                ) =>
            {
                self.last_wallet_error = Some(err.to_string());
                return Ok(false);
            }
            Err(err) => return Err(AppError::Wallet(err)),
        };

        let fp = match self.coordinator.wallet().output_fingerprint().await {
            Ok(fp) => fp,
            Err(err)
                if matches!(
                    err,
                    WalletError::Transport(_)
                        | WalletError::ProcessUnavailable(_)
                        | WalletError::Io(_)
                ) =>
            {
                self.last_wallet_error = Some(err.to_string());
                return Ok(false);
            }
            Err(err) => return Err(AppError::Wallet(err)),
        };
        self.last_wallet_error = None;

        let mut meta_dirty = false;
        let phase = self.coordinator.state().phase.clone();
        match phase {
            VaultPhase::Active {
                epoch,
                substate: EpochSubState::Ready,
            } if self.coordinator.state().pending_propose_memo.is_none() => {
                if let Some(prev_fp) = self.meta.last_output_fingerprint {
                    if fp != prev_fp {
                        self.meta.needs_sync_export = true;
                        self.save_meta()?;
                        match self
                            .coordinator
                            .apply_without_flush(
                                now_ms,
                                VaultInput::Wallet(WalletEvent::NewOutputsDetected {
                                    wallet_height,
                                }),
                            )
                            .await
                        {
                            Ok(()) => {
                                let exported = self.sync_export_checkpoint_after_step().await;
                                if exported {
                                    self.meta.last_exported_epoch = Some(epoch);
                                } else if !self.coordinator.config().auto_sync_post_spend
                                    && epoch >= 2
                                {
                                    self.meta.needs_sync_export = false;
                                }
                                self.meta.last_output_fingerprint = Some(fp);
                                meta_dirty = true;
                            }
                            Err(err) if is_transient_wallet_app_err(&err) => {
                                self.last_wallet_error = Some(err.to_string());
                            }
                            Err(err) => return Err(err),
                        }
                    }
                } else {
                    self.meta.last_output_fingerprint = Some(fp);
                    meta_dirty = true;
                }
            }
            VaultPhase::Active {
                epoch,
                substate: EpochSubState::Syncing,
            } => {
                if wallet_height > self.coordinator.state().wallet_height
                    || (wallet_height == self.coordinator.state().wallet_height
                        && self
                            .meta
                            .last_output_fingerprint
                            .is_some_and(|old| old != fp))
                {
                    self.meta.needs_sync_export = true;
                    self.save_meta()?;
                    match self
                        .coordinator
                        .apply_without_flush(
                            now_ms,
                            VaultInput::Wallet(WalletEvent::NewOutputsDetected { wallet_height }),
                        )
                        .await
                    {
                        Ok(()) => {
                            if self.sync_export_checkpoint_after_step().await {
                                self.meta.last_exported_epoch = Some(epoch);
                            } else if !self.coordinator.config().auto_sync_post_spend && epoch >= 2
                            {
                                self.meta.needs_sync_export = false;
                            }
                            self.meta.last_output_fingerprint = Some(fp);
                            meta_dirty = true;
                        }
                        Err(err) if is_transient_wallet_app_err(&err) => {
                            self.last_wallet_error = Some(err.to_string());
                        }
                        Err(err) => return Err(err),
                    }
                } else if self.meta.last_output_fingerprint.is_none()
                    && !self.meta.needs_sync_export
                {
                    self.meta.last_output_fingerprint = Some(fp);
                    meta_dirty = true;
                }
            }
            VaultPhase::Active {
                substate: EpochSubState::Proposed { .. } | EpochSubState::Signing { .. },
                ..
            } if wallet_height > self.coordinator.state().wallet_height => {
                let _ = self
                    .coordinator
                    .apply_without_flush(
                        now_ms,
                        VaultInput::Wallet(WalletEvent::NewOutputsDetected { wallet_height }),
                    )
                    .await;
            }
            _ => {}
        }

        Ok(meta_dirty)
    }

    async fn sync_export_checkpoint_after_step(&mut self) -> bool {
        let mut dirty = false;
        let current_count = self.coordinator.sync_export_count();
        if current_count != self.last_seen_export_count {
            self.last_seen_export_count = current_count;
            self.meta.needs_sync_export = false;
            self.meta.last_exported_epoch = Some(self.coordinator.state().current_epoch());
            if let Ok(fp) = self.coordinator.wallet().output_fingerprint().await {
                self.meta.last_output_fingerprint = Some(fp);
            }
            dirty = true;
        } else if let VaultPhase::Active {
            epoch,
            substate: EpochSubState::Syncing,
        } = self.coordinator.state().phase
        {
            if (self.coordinator.config().auto_sync_post_spend || epoch < 2)
                && self.meta.last_exported_epoch != Some(epoch)
                && !self.meta.needs_sync_export
            {
                self.meta.needs_sync_export = true;
                dirty = true;
            }
        }
        dirty
    }

    fn save_meta(&self) -> Result<(), AppError> {
        self.meta
            .save(&self.vault_dir, &self.vault_id(), &self.master_key)
    }
}

fn generate_wallet_password_hex(rng: &mut OsRng) -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; WALLET_PASSWORD_RANDOM_BYTES]);
    rng.fill_bytes(raw.as_mut());
    Zeroizing::new(hex::encode(raw.as_ref()))
}

fn is_transient_wallet_app_err(err: &AppError) -> bool {
    matches!(
        err,
        AppError::Wallet(
            WalletError::Transport(_) | WalletError::ProcessUnavailable(_) | WalletError::Io(_)
        )
    )
}
