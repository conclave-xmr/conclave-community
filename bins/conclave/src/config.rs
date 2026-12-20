use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind, IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use conclave_core::types::{Network, VaultConfig, VaultId};
use conclave_store::at_rest::{KdfParams, MasterKey, ensure_private_dir};
use conclave_store::error::StoreError;
use conclave_transport::nostr_mailbox::{
    DEFAULT_MAX_RECONNECT_BACKOFF_MS, DEFAULT_PUBLISH_ACK_TIMEOUT, DEFAULT_RECONNECT_BACKOFF_MS,
    RelayConfig,
};
use conclave_transport::tor::{DEFAULT_TOR_PROXY_URL, RoutePolicy, TorMode, is_onion_url};
use serde::Deserialize;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::effects::{AppError, CoordinatorConfig};
use crate::mailbox::{NostrTransportFactory, parse_relay_urls};
use crate::vault::{RpcWalletFactory, UnlockedRoot};

/// Environment variable overriding the TOML configuration file path.
pub const ENV_CONFIG: &str = "CONCLAVE_CONFIG";
/// Environment variable overriding the private data directory.
pub const ENV_DATA_DIR: &str = "CONCLAVE_DATA_DIR";
/// Environment variable overriding the Tor SOCKS5h proxy endpoint.
pub const ENV_TOR_PROXY: &str = "CONCLAVE_TOR_PROXY";
/// Environment variable overriding structured log verbosity.
pub const ENV_LOG: &str = "CONCLAVE_LOG";

const DEFAULT_LOG_LEVEL: &str = "info";
const DEFAULT_UI_LISTEN_ADDR: &str = "127.0.0.1:7447";
const DEFAULT_WALLET_BIN: &str = "monero-wallet-rpc";
const DEFAULT_DAEMON_ADDRESS: &str = "http://127.0.0.1:18081";
const DEFAULT_WALLET_TIMEOUT_SECS: u64 = 30;
const MAX_CONFIG_FILE_BYTES: u64 = 1_048_576;
const MAX_PASSPHRASE_BYTES: usize = 4096;

fn default_relays() -> Vec<String> {
    vec![
        "wss://nos.lol".to_string(),
        "wss://relay.damus.io".to_string(),
        "wss://relay.primal.net".to_string(),
    ]
}

/// Source of master key / passphrase unlock material for opening the local encrypted store.
#[derive(Clone)]
pub enum UnlockSource {
    Prompt,
    Fd(i32),
    PrivateFile(PathBuf),
    Passphrase(Zeroizing<String>),
    MasterKey(Arc<MasterKey>),
}

impl fmt::Debug for UnlockSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prompt => f.write_str("Prompt"),
            Self::Fd(fd) => f.debug_tuple("Fd").field(fd).finish(),
            Self::PrivateFile(path) => f.debug_tuple("PrivateFile").field(path).finish(),
            Self::Passphrase(_) => f.write_str("Passphrase([REDACTED])"),
            Self::MasterKey(_) => f.write_str("MasterKey([REDACTED])"),
        }
    }
}

/// Explicit CLI overrides applied at highest precedence (`flags > env > TOML > built-ins`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Overrides {
    pub config_path: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub network: Option<String>,
    pub log_level: Option<String>,
    pub tor_mode: Option<String>,
    pub tor_proxy: Option<String>,
    pub relays: Option<Vec<String>>,
    pub min_write_quorum: Option<usize>,
    pub reconnect_backoff_ms: Option<u64>,
    pub monero_wallet_rpc_bin: Option<PathBuf>,
    pub daemon_address: Option<String>,
    pub trusted_daemon: Option<bool>,
    pub daemon_socks5_proxy: Option<String>,
    pub baton_lease_secs: Option<u64>,
    pub baton_fallback_slot_secs: Option<u64>,
    pub clock_skew_guard_secs: Option<u64>,
    pub auto_sync_post_spend: Option<bool>,
    pub ui_listen_addr: Option<String>,
    pub ui_open_browser: Option<bool>,
    pub passphrase_fd: Option<i32>,
    pub passphrase_file: Option<PathBuf>,
}

/// Resolved general configuration section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneralConfig {
    pub network: Network,
    pub data_dir: PathBuf,
    pub log_level: String,
}

/// Resolved Tor routing configuration section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorConfig {
    pub mode: TorMode,
    pub socks5_proxy: Url,
}

/// Resolved network configuration section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    pub tor: TorConfig,
}

/// Resolved Nostr mailbox configuration section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NostrConfig {
    pub relays: Vec<String>,
    pub min_write_quorum: Option<usize>,
    pub reconnect_backoff_ms: u64,
}

/// Resolved transport configuration section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportConfig {
    pub nostr: NostrConfig,
}

/// Resolved managed `monero-wallet-rpc` configuration section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletSection {
    pub monero_wallet_rpc_bin: PathBuf,
    pub daemon_address: Url,
    pub trusted_daemon: bool,
    pub daemon_socks5_proxy: Option<String>,
}

/// Resolved coordinator timing and post-spend sync configuration section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorSection {
    pub baton_lease_secs: u64,
    pub baton_fallback_slot_secs: u64,
    pub clock_skew_guard_secs: u64,
    pub auto_sync_post_spend: bool,
}

/// Resolved loopback Web UI configuration section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiConfig {
    pub listen_addr: SocketAddr,
    pub open_browser: bool,
}

/// Complete validated Conclave configuration resolved via `flags > env > TOML > built-ins`.
#[derive(Clone)]
pub struct Config {
    explicit_endpoints: bool,
    pub config_path: Option<PathBuf>,
    pub general: GeneralConfig,
    pub network: NetworkConfig,
    pub transport: TransportConfig,
    pub wallet: WalletSection,
    pub coordinator: CoordinatorSection,
    pub ui: UiConfig,
    pub unlock: UnlockSource,
    pub kdf_params: KdfParams,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("config_path", &self.config_path)
            .field("general", &self.general)
            .field("network", &self.network)
            .field("transport", &self.transport)
            .field("wallet", &self.wallet)
            .field("coordinator", &self.coordinator)
            .field("ui", &self.ui)
            .field("unlock", &self.unlock)
            .field("kdf_params", &self.kdf_params)
            .finish()
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlRoot {
    #[serde(default)]
    general: TomlGeneral,
    #[serde(default)]
    network: TomlNetwork,
    #[serde(default)]
    transport: TomlTransport,
    #[serde(default)]
    wallet: TomlWallet,
    #[serde(default)]
    coordinator: TomlCoordinator,
    #[serde(default)]
    ui: TomlUi,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlGeneral {
    network: Option<String>,
    data_dir: Option<PathBuf>,
    log_level: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlNetwork {
    #[serde(default)]
    tor: TomlTor,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlTor {
    mode: Option<String>,
    socks5_proxy: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlTransport {
    #[serde(default)]
    nostr: TomlNostr,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlNostr {
    relays: Option<Vec<String>>,
    min_write_quorum: Option<usize>,
    reconnect_backoff_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlWallet {
    monero_wallet_rpc_bin: Option<PathBuf>,
    daemon_address: Option<String>,
    trusted_daemon: Option<bool>,
    daemon_socks5_proxy: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlCoordinator {
    baton_lease_secs: Option<u64>,
    baton_fallback_slot_secs: Option<u64>,
    clock_skew_guard_secs: Option<u64>,
    auto_sync_post_spend: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlUi {
    listen_addr: Option<String>,
    open_browser: Option<bool>,
}

impl Config {
    /// Resolves configuration from process environment, optional TOML file, built-ins, and `flags`.
    pub fn resolve(flags: Overrides) -> Result<Self, AppError> {
        Self::resolve_with_env(flags, |key| std::env::var(key).ok())
    }

    /// Resolves configuration using a caller-supplied environment lookup (`flags > env > TOML > built-ins`).
    pub fn resolve_with_env<F>(flags: Overrides, mut get_env: F) -> Result<Self, AppError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let explicit_config_path = if let Some(ref path) = flags.config_path {
            if path.as_os_str().is_empty() {
                return Err(AppError::InvalidInput(
                    "config_path override must not be empty".into(),
                ));
            }
            Some((path.clone(), true))
        } else if let Some(env_cfg) = non_empty_env(&mut get_env, ENV_CONFIG)? {
            Some((PathBuf::from(env_cfg), true))
        } else if let Some(default_path) = default_config_path(&mut get_env) {
            if fs::symlink_metadata(&default_path).is_ok() {
                Some((default_path, false))
            } else {
                None
            }
        } else {
            None
        };

        let (config_path, toml_root) = match explicit_config_path {
            Some((path, _required)) => {
                let raw = read_private_config_toml(&path)?;
                let parsed: TomlRoot = toml::from_str(&raw).map_err(|e| {
                    AppError::InvalidInput(format!("invalid TOML configuration: {e}"))
                })?;
                (Some(path), parsed)
            }
            None => (None, TomlRoot::default()),
        };

        Self::build_from_parts(config_path, toml_root, flags, get_env)
    }

    /// Parses an explicit TOML configuration string and applies `flags` and `get_env` precedence.
    pub fn from_toml_str<F>(
        toml_str: &str,
        flags: Overrides,
        get_env: F,
    ) -> Result<Self, AppError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let parsed: TomlRoot = toml::from_str(toml_str)
            .map_err(|e| AppError::InvalidInput(format!("invalid TOML configuration: {e}")))?;
        Self::build_from_parts(None, parsed, flags, get_env)
    }

    fn build_from_parts<F>(
        config_path: Option<PathBuf>,
        toml_root: TomlRoot,
        flags: Overrides,
        mut get_env: F,
    ) -> Result<Self, AppError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let env_data_dir = non_empty_env(&mut get_env, ENV_DATA_DIR)?.map(PathBuf::from);
        let env_tor_proxy = non_empty_env(&mut get_env, ENV_TOR_PROXY)?;
        let env_log_level = non_empty_env(&mut get_env, ENV_LOG)?;

        let explicit_endpoints = flags.daemon_address.is_some()
            || toml_root.wallet.daemon_address.is_some()
            || flags.tor_proxy.is_some()
            || env_tor_proxy.is_some()
            || toml_root.network.tor.socks5_proxy.is_some()
            || flags.relays.is_some()
            || toml_root.transport.nostr.relays.is_some();

        let data_dir = match flags.data_dir {
            Some(p) => {
                if p.as_os_str().is_empty() {
                    return Err(AppError::InvalidInput(
                        "data_dir override must not be empty".into(),
                    ));
                }
                p
            }
            None => match env_data_dir {
                Some(p) => p,
                None => match toml_root.general.data_dir {
                    Some(p) => {
                        if p.as_os_str().is_empty() {
                            return Err(AppError::InvalidInput(
                                "TOML general.data_dir must not be empty".into(),
                            ));
                        }
                        p
                    }
                    None => default_data_dir(&mut get_env)?,
                },
            },
        };

        let network_raw = flags
            .network
            .or(toml_root.general.network)
            .unwrap_or_else(|| "mainnet".to_string());
        let network = parse_network(&network_raw)?;

        let log_level = flags
            .log_level
            .or(env_log_level)
            .or(toml_root.general.log_level)
            .unwrap_or_else(|| DEFAULT_LOG_LEVEL.to_string());
        validate_log_level(&log_level)?;

        let tor_mode_raw = flags
            .tor_mode
            .or(toml_root.network.tor.mode)
            .unwrap_or_else(|| "required".to_string());
        let tor_mode = parse_tor_mode(&tor_mode_raw)?;

        let tor_proxy_raw = flags
            .tor_proxy
            .or(env_tor_proxy)
            .or(toml_root.network.tor.socks5_proxy)
            .unwrap_or_else(|| DEFAULT_TOR_PROXY_URL.to_string());
        let socks5_proxy = parse_tor_proxy(&tor_proxy_raw)?;

        let relays = flags
            .relays
            .or(toml_root.transport.nostr.relays)
            .unwrap_or_else(default_relays);
        let min_write_quorum = flags
            .min_write_quorum
            .or(toml_root.transport.nostr.min_write_quorum);
        let reconnect_backoff_ms = flags
            .reconnect_backoff_ms
            .or(toml_root.transport.nostr.reconnect_backoff_ms)
            .unwrap_or(DEFAULT_RECONNECT_BACKOFF_MS);

        let monero_wallet_rpc_bin = flags
            .monero_wallet_rpc_bin
            .or(toml_root.wallet.monero_wallet_rpc_bin)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_WALLET_BIN));
        let daemon_address_raw = flags
            .daemon_address
            .or(toml_root.wallet.daemon_address)
            .unwrap_or_else(|| DEFAULT_DAEMON_ADDRESS.to_string());
        let daemon_address = parse_daemon_address(&daemon_address_raw)?;
        let trusted_daemon = flags
            .trusted_daemon
            .or(toml_root.wallet.trusted_daemon)
            .unwrap_or(true);
        let daemon_socks5_proxy = flags
            .daemon_socks5_proxy
            .or(toml_root.wallet.daemon_socks5_proxy);

        let defaults = VaultConfig::default();
        let baton_lease_secs = flags
            .baton_lease_secs
            .or(toml_root.coordinator.baton_lease_secs)
            .unwrap_or(defaults.baton_lease_secs);
        let baton_fallback_slot_secs = flags
            .baton_fallback_slot_secs
            .or(toml_root.coordinator.baton_fallback_slot_secs)
            .unwrap_or(defaults.baton_fallback_slot_secs);
        let clock_skew_guard_secs = flags
            .clock_skew_guard_secs
            .or(toml_root.coordinator.clock_skew_guard_secs)
            .unwrap_or(defaults.clock_skew_guard_secs);
        let auto_sync_post_spend = flags
            .auto_sync_post_spend
            .or(toml_root.coordinator.auto_sync_post_spend)
            .unwrap_or(true);

        let ui_listen_raw = flags
            .ui_listen_addr
            .or(toml_root.ui.listen_addr)
            .unwrap_or_else(|| DEFAULT_UI_LISTEN_ADDR.to_string());
        let listen_addr = parse_loopback_listen_addr(&ui_listen_raw)?;
        let open_browser = flags
            .ui_open_browser
            .or(toml_root.ui.open_browser)
            .unwrap_or(false);

        let unlock = match (flags.passphrase_fd, flags.passphrase_file) {
            (Some(_), Some(_)) => {
                return Err(AppError::InvalidInput(
                    "ambiguous unlock flags: specify either passphrase_fd or passphrase_file, not both"
                        .into(),
                ));
            }
            (Some(fd), None) => {
                if fd < 0 {
                    return Err(AppError::InvalidInput(
                        "passphrase_fd must be non-negative".into(),
                    ));
                }
                UnlockSource::Fd(fd)
            }
            (None, Some(path)) => {
                if path.as_os_str().is_empty() {
                    return Err(AppError::InvalidInput(
                        "passphrase_file path must not be empty".into(),
                    ));
                }
                UnlockSource::PrivateFile(path)
            }
            (None, None) => UnlockSource::Prompt,
        };

        let cfg = Self {
            explicit_endpoints,
            config_path,
            general: GeneralConfig {
                network,
                data_dir,
                log_level,
            },
            network: NetworkConfig {
                tor: TorConfig {
                    mode: tor_mode,
                    socks5_proxy,
                },
            },
            transport: TransportConfig {
                nostr: NostrConfig {
                    relays,
                    min_write_quorum,
                    reconnect_backoff_ms,
                },
            },
            wallet: WalletSection {
                monero_wallet_rpc_bin,
                daemon_address,
                trusted_daemon,
                daemon_socks5_proxy,
            },
            coordinator: CoordinatorSection {
                baton_lease_secs,
                baton_fallback_slot_secs,
                clock_skew_guard_secs,
                auto_sync_post_spend,
            },
            ui: UiConfig {
                listen_addr,
                open_browser,
            },
            unlock,
            kdf_params: KdfParams::standard(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Overrides the unlock source (for interactive prompts, private files, or tests).
    pub fn with_unlock(mut self, unlock: UnlockSource) -> Self {
        self.unlock = unlock;
        self
    }

    /// Overrides the Argon2id [`KdfParams`].
    pub fn with_kdf_params(mut self, kdf_params: KdfParams) -> Self {
        self.kdf_params = kdf_params;
        self
    }

    /// Validates all cross-field invariants, routing bounds, relay URLs, and loopback constraints.
    pub fn validate(&self) -> Result<(), AppError> {
        if self.general.data_dir.as_os_str().is_empty() {
            return Err(AppError::InvalidInput("data_dir must not be empty".into()));
        }
        validate_log_level(&self.general.log_level)?;

        let route = RoutePolicy::new(
            self.network.tor.mode,
            self.network.tor.socks5_proxy.clone(),
            "conclave",
        )?;
        let parsed_relays = parse_relay_urls(&self.transport.nostr.relays)?;
        if route.mode == TorMode::Disabled && parsed_relays.iter().any(is_onion_url) {
            return Err(AppError::InvalidInput(
                "cannot configure .onion relay URLs when Tor mode is disabled".into(),
            ));
        }

        if self.transport.nostr.reconnect_backoff_ms == 0 {
            return Err(AppError::InvalidInput(
                "reconnect_backoff_ms must be greater than 0".into(),
            ));
        }
        let mut relay_cfg = RelayConfig::new(parsed_relays)
            .with_reconnect_backoff_ms(self.transport.nostr.reconnect_backoff_ms);
        if let Some(q) = self.transport.nostr.min_write_quorum {
            relay_cfg = relay_cfg.with_quorum(q);
        }
        relay_cfg.validate()?;

        if self.wallet.monero_wallet_rpc_bin.as_os_str().is_empty() {
            return Err(AppError::InvalidInput(
                "monero_wallet_rpc_bin must not be empty".into(),
            ));
        }
        if let Some(ref proxy) = self.wallet.daemon_socks5_proxy {
            if proxy.trim().is_empty() {
                return Err(AppError::InvalidInput(
                    "wallet.daemon_socks5_proxy must not be empty when set".into(),
                ));
            }
        }
        if self.coordinator.baton_lease_secs == 0 {
            return Err(AppError::InvalidInput(
                "coordinator.baton_lease_secs must be greater than 0".into(),
            ));
        }
        if self.coordinator.baton_fallback_slot_secs
            <= self.coordinator.clock_skew_guard_secs.saturating_mul(2)
        {
            return Err(AppError::InvalidInput(
                "coordinator.baton_fallback_slot_secs must exceed 2 * clock_skew_guard_secs".into(),
            ));
        }
        if self.ui.listen_addr.ip() != std::net::Ipv4Addr::LOCALHOST {
            return Err(AppError::InvalidInput(
                "ui.listen_addr must remain a loopback address (127.0.0.1)".into(),
            ));
        }
        Ok(())
    }

    /// Reject explicit network settings even when equal to a built-in default.
    pub(crate) fn validate_offline(&self) -> Result<(), AppError> {
        if self.explicit_endpoints
            || self.wallet.daemon_socks5_proxy.is_some()
            || self.wallet.daemon_address != parse_daemon_address(DEFAULT_DAEMON_ADDRESS)?
            || self.network.tor.socks5_proxy != parse_tor_proxy(DEFAULT_TOR_PROXY_URL)?
            || self.transport.nostr.relays != default_relays()
        {
            return Err(AppError::InvalidInput(
                "offline mode does not accept wallet, relay or proxy endpoints".into(),
            ));
        }
        Ok(())
    }

    /// Derives a per-vault Tor [`RoutePolicy`] using a unique `vault_tag` for `IsolateSOCKSAuth`.
    pub fn route_policy_for_vault(&self, vault_id: &VaultId) -> Result<RoutePolicy, AppError> {
        if self.network.tor.mode == TorMode::Disabled {
            return Ok(RoutePolicy::disabled());
        }
        let tag = format!("conclave-{}", hex::encode(&vault_id[..8]));
        Ok(RoutePolicy::new(
            self.network.tor.mode,
            self.network.tor.socks5_proxy.clone(),
            tag,
        )?)
    }

    /// Builds the base [`NostrTransportFactory`] honoring Tor routing, quorum, and backoff settings.
    pub fn transport_factory(&self) -> Result<NostrTransportFactory, AppError> {
        let base_policy = if self.network.tor.mode == TorMode::Disabled {
            RoutePolicy::disabled()
        } else {
            RoutePolicy::new(
                self.network.tor.mode,
                self.network.tor.socks5_proxy.clone(),
                "conclave",
            )?
        };
        let mut factory = NostrTransportFactory::new(base_policy)
            .with_quorum(self.transport.nostr.min_write_quorum)
            .with_reconnect_backoff_ms(self.transport.nostr.reconnect_backoff_ms)
            .with_max_reconnect_backoff_ms(DEFAULT_MAX_RECONNECT_BACKOFF_MS)
            .with_publish_timeout(DEFAULT_PUBLISH_ACK_TIMEOUT);
        if self.transport.nostr.reconnect_backoff_ms > DEFAULT_MAX_RECONNECT_BACKOFF_MS {
            factory = factory.with_max_reconnect_backoff_ms(self.transport.nostr.reconnect_backoff_ms);
        }
        Ok(factory)
    }

    /// Builds the production [`RpcWalletFactory`] from `[wallet]` settings.
    pub fn wallet_factory(&self) -> Result<RpcWalletFactory, AppError> {
        Ok(RpcWalletFactory::new(
            self.wallet.monero_wallet_rpc_bin.clone(),
            self.wallet.daemon_address.clone(),
            self.wallet.trusted_daemon,
            Duration::from_secs(DEFAULT_WALLET_TIMEOUT_SECS),
        ))
    }

    /// Returns protocol timing [`VaultConfig`] derived from `[coordinator]`.
    pub fn vault_config(&self) -> VaultConfig {
        let defaults = VaultConfig::default();
        VaultConfig {
            baton_lease_secs: self.coordinator.baton_lease_secs,
            baton_fallback_slot_secs: self.coordinator.baton_fallback_slot_secs,
            clock_skew_guard_secs: self.coordinator.clock_skew_guard_secs,
            sync_collect_grace_ms: defaults.sync_collect_grace_ms,
        }
    }

    /// Returns [`CoordinatorConfig`] honoring `coordinator.auto_sync_post_spend`.
    pub fn coordinator_config(&self) -> CoordinatorConfig {
        CoordinatorConfig {
            auto_sync_post_spend: self.coordinator.auto_sync_post_spend,
            ..CoordinatorConfig::default()
        }
    }

    /// Validates `data_dir` is a non-symlink `0700` directory (creating it if absent).
    pub fn ensure_data_dir(&self) -> Result<&Path, AppError> {
        let data_dir = &self.general.data_dir;
        reject_if_symlink(data_dir, "data_dir")?;
        ensure_private_dir(data_dir)?;
        reject_if_symlink(data_dir, "data_dir")?;
        Ok(data_dir.as_path())
    }

    /// Validates `data_dir` permissions/non-symlink invariants, loads or creates `master.salt`,
    /// stretches the unlock material, and opens [`UnlockedRoot`].
    pub fn unlock_root(&self) -> Result<UnlockedRoot, AppError> {
        let data_dir = self.ensure_data_dir()?;

        let vaults_dir = data_dir.join("vaults");
        reject_if_symlink(&vaults_dir, "vaults directory")?;
        ensure_private_dir(&vaults_dir)?;
        reject_if_symlink(&vaults_dir, "vaults directory")?;

        let salt_path = data_dir.join("master.salt");
        reject_if_symlink(&salt_path, "master.salt")?;
        let salt = MasterKey::load_or_create_salt(data_dir)?;

        let master_key = match &self.unlock {
            UnlockSource::MasterKey(mk) => Arc::clone(mk),
            UnlockSource::Passphrase(pw) => {
                if pw.trim().is_empty() {
                    return Err(AppError::InvalidInput(
                        "unlock passphrase must not be empty".into(),
                    ));
                }
                Arc::new(MasterKey::derive_from_passphrase(
                    pw.as_bytes(),
                    &salt,
                    self.kdf_params,
                )?)
            }
            UnlockSource::Fd(fd) => {
                let pw = read_passphrase_from_fd(*fd)?;
                Arc::new(MasterKey::derive_from_passphrase(
                    pw.as_bytes(),
                    &salt,
                    self.kdf_params,
                )?)
            }
            UnlockSource::PrivateFile(path) => {
                let pw = read_passphrase_from_private_file(path)?;
                Arc::new(MasterKey::derive_from_passphrase(
                    pw.as_bytes(),
                    &salt,
                    self.kdf_params,
                )?)
            }
            UnlockSource::Prompt => {
                let pw = prompt_passphrase()?;
                Arc::new(MasterKey::derive_from_passphrase(
                    pw.as_bytes(),
                    &salt,
                    self.kdf_params,
                )?)
            }
        };

        UnlockedRoot::open(data_dir.to_path_buf(), master_key)
    }
}

pub(crate) fn reject_if_symlink(path: &Path, label: &str) -> Result<(), AppError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(AppError::InvalidState(format!(
                    "refusing symlink for {label} at {}",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(AppError::Io(err)),
    }
}

fn non_empty_env<F>(get_env: &mut F, key: &str) -> Result<Option<String>, AppError>
where
    F: FnMut(&str) -> Option<String>,
{
    match get_env(key) {
        None => Ok(None),
        Some(val) if val.trim().is_empty() => Err(AppError::InvalidInput(format!(
            "environment variable {key} must not be empty when set"
        ))),
        Some(val) => Ok(Some(val)),
    }
}

fn default_config_path<F>(get_env: &mut F) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(xdg) = get_env("XDG_CONFIG_HOME").filter(|s| !s.trim().is_empty()) {
        return Some(PathBuf::from(xdg).join("conclave").join("config.toml"));
    }
    get_env("HOME")
        .filter(|s| !s.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".config").join("conclave").join("config.toml"))
}

fn default_data_dir<F>(get_env: &mut F) -> Result<PathBuf, AppError>
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(xdg) = get_env("XDG_DATA_HOME").filter(|s| !s.trim().is_empty()) {
        return Ok(PathBuf::from(xdg).join("conclave"));
    }
    let home = get_env("HOME").filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        AppError::InvalidInput(
            "cannot determine default data_dir: neither --data-dir, CONCLAVE_DATA_DIR, XDG_DATA_HOME, nor HOME is set".into(),
        )
    })?;
    Ok(PathBuf::from(home).join(".local").join("share").join("conclave"))
}

fn read_private_config_toml(path: &Path) -> Result<String, AppError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AppError::InvalidInput(format!(
            "config file must be a regular non-symlink file: {}",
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
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(AppError::InvalidInput(
            "config file exceeds maximum allowed size".into(),
        ));
    }
    Ok(fs::read_to_string(path)?)
}

fn parse_network(raw: &str) -> Result<Network, AppError> {
    Network::from_str_name(raw.trim()).ok_or_else(|| {
        AppError::InvalidInput(format!(
            "invalid network '{raw}' (expected mainnet, stagenet, or testnet)"
        ))
    })
}

fn validate_log_level(raw: &str) -> Result<(), AppError> {
    match raw {
        "error" | "warn" | "info" | "debug" | "trace" => Ok(()),
        _ => Err(AppError::InvalidInput(format!(
            "invalid log_level '{raw}' (expected error, warn, info, debug, or trace)"
        ))),
    }
}

fn parse_tor_mode(raw: &str) -> Result<TorMode, AppError> {
    match raw.trim() {
        "required" => Ok(TorMode::Required),
        "preferred" => Ok(TorMode::Preferred),
        "disabled" => Ok(TorMode::Disabled),
        other => Err(AppError::InvalidInput(format!(
            "invalid network.tor.mode '{other}' (expected required, preferred, or disabled)"
        ))),
    }
}

fn parse_tor_proxy(raw: &str) -> Result<Url, AppError> {
    let url = Url::parse(raw.trim())
        .map_err(|e| AppError::InvalidInput(format!("invalid Tor SOCKS5h proxy URL: {e}")))?;
    if url.scheme() != "socks5h" {
        return Err(AppError::InvalidInput(format!(
            "Tor proxy must use socks5h:// scheme, got '{}'",
            url.scheme()
        )));
    }
    Ok(url)
}

fn parse_daemon_address(raw: &str) -> Result<Url, AppError> {
    let url = Url::parse(raw.trim())
        .map_err(|e| AppError::InvalidInput(format!("invalid wallet.daemon_address URL: {e}")))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(AppError::InvalidInput(format!(
            "wallet.daemon_address must use http:// or https://, got '{}'",
            url.scheme()
        )));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(AppError::InvalidInput(
            "wallet.daemon_address missing host".into(),
        ));
    }
    Ok(url)
}

fn parse_loopback_listen_addr(raw: &str) -> Result<SocketAddr, AppError> {
    let addr: SocketAddr = raw.trim().parse().map_err(|e| {
        AppError::InvalidInput(format!("invalid ui.listen_addr socket address: {e}"))
    })?;
    if addr.ip() != std::net::Ipv4Addr::LOCALHOST {
        return Err(AppError::InvalidInput(format!(
            "ui.listen_addr must be a loopback address (127.0.0.1), got {}",
            addr.ip()
        )));
    }
    Ok(addr)
}

fn read_passphrase_from_private_file(path: &Path) -> Result<Zeroizing<String>, AppError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AppError::InvalidInput(
            "passphrase file must be a regular non-symlink file".into(),
        ));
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
    let file = File::open(path)?;
    read_passphrase_bounded(file)
}

fn read_passphrase_from_fd(fd: i32) -> Result<Zeroizing<String>, AppError> {
    if fd < 0 {
        return Err(AppError::InvalidInput(
            "passphrase_fd must be non-negative".into(),
        ));
    }
    if fd == 0 {
        return read_passphrase_bounded(io::stdin().lock());
    }
    let dev_fd = PathBuf::from(format!("/dev/fd/{fd}"));
    let file = match File::open(&dev_fd) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let proc_fd = PathBuf::from(format!("/proc/self/fd/{fd}"));
            File::open(&proc_fd)?
        }
        Err(err) => return Err(AppError::Io(err)),
    };
    read_passphrase_bounded(file)
}

fn read_passphrase_bounded<R: Read>(reader: R) -> Result<Zeroizing<String>, AppError> {
    let mut limited = BufReader::new(reader.take((MAX_PASSPHRASE_BYTES + 1) as u64));
    let mut line = Zeroizing::new(String::new());
    limited
        .read_line(&mut line)
        .map_err(|_| AppError::InvalidInput("failed reading passphrase material".into()))?;
    if line.len() > MAX_PASSPHRASE_BYTES {
        return Err(AppError::InvalidInput(
            "passphrase exceeds maximum length".into(),
        ));
    }
    let trimmed_len = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(trimmed_len);
    if line.trim().is_empty() {
        return Err(AppError::InvalidInput(
            "unlock passphrase must not be empty".into(),
        ));
    }
    Ok(line)
}

fn prompt_passphrase() -> Result<Zeroizing<String>, AppError> {
    if !io::stdin().is_terminal() {
        return Err(AppError::InvalidInput(
            "interactive passphrase prompt requires a TTY; pass --passphrase-fd or --passphrase-file"
                .into(),
        ));
    }
    let mut stderr = io::stderr();
    stderr.write_all(b"Conclave passphrase: ")?;
    stderr.flush()?;

    // Disable terminal echo without unsafe libc FFI; restore unconditionally on drop.
    struct EchoGuard(bool);
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if self.0 {
                let _ = std::process::Command::new("stty")
                    .arg("echo")
                    .stdin(std::process::Stdio::inherit())
                    .status();
            }
        }
    }
    let echo_disabled = std::process::Command::new("stty")
        .arg("-echo")
        .stdin(std::process::Stdio::inherit())
        .status()
        .is_ok_and(|s| s.success());
    let _guard = EchoGuard(echo_disabled);

    let mut raw = Zeroizing::new(String::new());
    let read_res = io::stdin().lock().read_line(&mut raw);
    drop(_guard);
    let _ = stderr.write_all(b"\n");
    let _ = stderr.flush();

    read_res.map_err(|_| AppError::InvalidInput("failed reading interactive passphrase".into()))?;
    let trimmed_len = raw.trim_end_matches(['\r', '\n']).len();
    raw.truncate(trimmed_len);
    if raw.trim().is_empty() {
        raw.zeroize();
        return Err(AppError::InvalidInput(
            "unlock passphrase must not be empty".into(),
        ));
    }
    Ok(raw)
}
