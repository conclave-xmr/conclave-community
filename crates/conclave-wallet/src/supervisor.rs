use std::collections::HashSet;
use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use conclave_core::types::Network;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::process::{Child, Command};
use tokio::time::Instant;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::backend::WalletError;
use crate::rpc_driver::RpcClient;

const MAX_BIND_ATTEMPTS: usize = 5;
const READINESS_POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
const RPC_USERNAME: &str = "conclave";

/// Configuration for supervising an isolated loopback `monero-wallet-rpc` process.
#[derive(Clone, Debug)]
pub struct WalletConfig {
    pub binary_path: PathBuf,
    pub wallet_dir: PathBuf,
    pub network: Network,
    pub daemon_url: Url,
    pub trusted_daemon: bool,
    pub timeout: Duration,
}

/// Local process options only. No daemon, proxy, or RPC endpoint is accepted.
#[derive(Clone, Debug)]
pub struct OfflineConfig {
    pub binary_path: PathBuf,
    pub wallet_dir: PathBuf,
    pub network: Network,
    pub timeout: Duration,
}

#[derive(Clone)]
struct Daemon {
    url: Url,
    trusted: bool,
}

#[derive(Default)]
pub(crate) struct SetupState {
    pub bound_vault_id: Option<[u8; 32]>,
    pub expected_config: Option<(u16, u16)>,
    pub kex_round: Option<u8>,
}

/// Supervised per-vault loopback `monero-wallet-rpc` child process and authenticated RPC driver.
pub struct RpcWallet {
    config: OfflineConfig,
    daemon: Option<Daemon>,
    wallet_password: Zeroizing<String>,
    rpc: RpcClient,
    child: Option<Child>,
    config_file_path: PathBuf,
    setup_state: tokio::sync::Mutex<SetupState>,
}

impl fmt::Debug for RpcWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcWallet")
            .field("endpoint", &self.rpc.endpoint().as_str())
            .field("wallet_dir", &self.config.wallet_dir)
            .field("network", &self.config.network)
            .field("offline", &self.is_offline())
            .field("wallet_password", &"<redacted>")
            .field("rpc_credentials", &"<redacted>")
            .field("running", &self.child.is_some())
            .finish()
    }
}

impl Drop for RpcWallet {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Ok(None) = child.try_wait() {
                let _ = child.start_kill();
                let _ = child.try_wait();
            }
        }
        remove_ephemeral_file(&self.config_file_path);
    }
}

enum AttemptError {
    Retryable(WalletError),
    Fatal(WalletError),
}

impl RpcWallet {
    /// Validates configuration, starts an isolated loopback `monero-wallet-rpc` child process
    /// with an ephemeral `0600` Digest login config, and waits for authenticated readiness.
    pub async fn start(
        config: WalletConfig,
        password: Zeroizing<String>,
    ) -> Result<Self, WalletError> {
        validate_daemon_url(&config.daemon_url)?;
        let daemon = Daemon {
            url: config.daemon_url,
            trusted: config.trusted_daemon,
        };
        let local = OfflineConfig {
            binary_path: config.binary_path,
            wallet_dir: config.wallet_dir,
            network: config.network,
            timeout: config.timeout,
        };
        Self::launch(local, Some(daemon), password).await
    }

    /// Start an isolated child with refresh disabled before any wallet is opened.
    pub async fn start_offline(
        config: OfflineConfig,
        password: Zeroizing<String>,
    ) -> Result<Self, WalletError> {
        Self::launch(config, None, password).await
    }

    async fn launch(
        config: OfflineConfig,
        daemon: Option<Daemon>,
        password: Zeroizing<String>,
    ) -> Result<Self, WalletError> {
        validate_config(&config)?;
        ensure_private_wallet_dir(&config.wallet_dir)?;

        let mut used_ports = HashSet::new();
        let mut last_err = None;

        for _ in 0..MAX_BIND_ATTEMPTS {
            let port = allocate_unique_loopback_port(&mut used_ports)?;
            match start_attempt(&config, daemon.as_ref(), &password, port).await {
                Ok(wallet) => return Ok(wallet),
                Err(AttemptError::Fatal(err)) => return Err(err),
                Err(AttemptError::Retryable(err)) => {
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            WalletError::ProcessUnavailable(
                "exhausted loopback port attempts starting wallet RPC".into(),
            )
        }))
    }

    /// Gracefully shuts down the supervised child process, falling back to `SIGKILL` + wait
    /// after timeout, and removes the ephemeral credential file.
    pub async fn shutdown(&mut self) -> Result<(), WalletError> {
        let Some(mut child) = self.child.take() else {
            remove_ephemeral_file(&self.config_file_path);
            return Ok(());
        };

        let result = shutdown_child(&self.rpc, &mut child, self.config.timeout).await;
        remove_ephemeral_file(&self.config_file_path);
        result
    }

    /// Returns the loopback JSON-RPC endpoint URL of the supervised process.
    pub fn endpoint_url(&self) -> &Url {
        self.rpc.endpoint()
    }

    pub(crate) fn is_offline(&self) -> bool {
        self.daemon.is_none()
    }

    /// Only reopen the previous wallet. Never create a replacement on missing files.
    pub(crate) async fn restart_online(&mut self) -> Result<(), WalletError> {
        let daemon = self
            .daemon
            .clone()
            .ok_or_else(|| WalletError::Unsupported("offline restart".into()))?;
        let mut replacement = Self::launch(
            self.config.clone(),
            Some(daemon),
            self.wallet_password.clone(),
        )
        .await?;
        replacement.open_existing_wallet().await?;
        std::mem::swap(&mut replacement.setup_state, &mut self.setup_state);
        *self = replacement;
        Ok(())
    }

    pub(crate) fn config(&self) -> &OfflineConfig {
        &self.config
    }

    #[allow(dead_code)]
    pub(crate) fn wallet_password(&self) -> &Zeroizing<String> {
        &self.wallet_password
    }

    pub(crate) fn setup_state(&self) -> &tokio::sync::Mutex<SetupState> {
        &self.setup_state
    }

    /// Executes a serialized, authenticated JSON-RPC call against the supervised wallet process.
    #[allow(dead_code)]
    pub(crate) async fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: P,
    ) -> Result<R, WalletError> {
        if self.child.is_none() {
            return Err(WalletError::ProcessUnavailable(
                "wallet child stopped".into(),
            ));
        }
        // Fail closed for future RPC methods until their offline behavior is proven.
        if self.is_offline()
            && !matches!(
                method,
                "create_wallet"
                    | "open_wallet"
                    | "is_multisig"
                    | "get_address"
                    | "prepare_multisig"
                    | "make_multisig"
                    | "exchange_multisig_keys"
                    | "incoming_transfers"
                    | "import_outputs"
                    | "export_multisig_info"
                    | "import_multisig_info"
                    | "describe_transfer"
                    | "sign_multisig"
            )
        {
            return Err(WalletError::Unsupported(
                "operation requires an online wallet".into(),
            ));
        }
        self.rpc
            .call(method, params)
            .await
            .map_err(|err| match err {
                WalletError::Rpc { code, .. }
                    if self.is_offline() || method == "export_outputs" =>
                {
                    WalletError::Rpc {
                        code,
                        message: "wallet operation rejected".into(),
                    }
                }
                other => other,
            })
    }
}

async fn start_attempt(
    config: &OfflineConfig,
    daemon: Option<&Daemon>,
    wallet_password: &Zeroizing<String>,
    port: u16,
) -> Result<RpcWallet, AttemptError> {
    let mut raw_secret = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw_secret.as_mut());
    let rpc_password = Zeroizing::new(hex::encode(raw_secret.as_ref()));

    let config_file_path = write_ephemeral_rpc_config(&config.wallet_dir, &rpc_password)
        .map_err(AttemptError::Fatal)?;

    let mut cmd = build_wallet_command(config, daemon, port, &config_file_path);
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            remove_ephemeral_file(&config_file_path);
            return Err(AttemptError::Fatal(WalletError::ProcessUnavailable(
                format!("failed to spawn wallet RPC binary: {err}"),
            )));
        }
    };

    let endpoint = match Url::parse(&format!("http://127.0.0.1:{port}/json_rpc")) {
        Ok(url) => url,
        Err(err) => {
            kill_and_reap(&mut child).await;
            remove_ephemeral_file(&config_file_path);
            return Err(AttemptError::Fatal(WalletError::InvalidState(format!(
                "invalid loopback RPC endpoint URL: {err}"
            ))));
        }
    };

    let rpc = match RpcClient::new(
        endpoint,
        RPC_USERNAME.to_string(),
        rpc_password,
        config.timeout,
    ) {
        Ok(client) => client,
        Err(err) => {
            kill_and_reap(&mut child).await;
            remove_ephemeral_file(&config_file_path);
            return Err(AttemptError::Fatal(err));
        }
    };

    let deadline = Instant::now() + config.timeout;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                remove_ephemeral_file(&config_file_path);
                return Err(AttemptError::Retryable(WalletError::ProcessUnavailable(
                    format!("wallet RPC exited before readiness ({status})"),
                )));
            }
            Ok(None) => {}
            Err(err) => {
                kill_and_reap(&mut child).await;
                remove_ephemeral_file(&config_file_path);
                return Err(AttemptError::Fatal(WalletError::Io(err)));
            }
        }

        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            kill_and_reap(&mut child).await;
            remove_ephemeral_file(&config_file_path);
            return Err(AttemptError::Fatal(WalletError::ProcessUnavailable(
                "wallet RPC readiness timed out".into(),
            )));
        };
        if remaining.is_zero() {
            kill_and_reap(&mut child).await;
            remove_ephemeral_file(&config_file_path);
            return Err(AttemptError::Fatal(WalletError::ProcessUnavailable(
                "wallet RPC readiness timed out".into(),
            )));
        }

        let (method, params) = if daemon.is_none() {
            ("auto_refresh", serde_json::json!({"enable": false}))
        } else {
            ("get_version", serde_json::json!({}))
        };
        let probe_res =
            tokio::time::timeout(remaining, rpc.call::<_, serde_json::Value>(method, params)).await;

        match probe_res {
            Ok(Ok(_)) => {
                return Ok(RpcWallet {
                    config: config.clone(),
                    daemon: daemon.cloned(),
                    wallet_password: wallet_password.clone(),
                    rpc,
                    child: Some(child),
                    config_file_path,
                    setup_state: tokio::sync::Mutex::new(SetupState::default()),
                });
            }
            Ok(Err(err @ WalletError::Auth(_))) => {
                kill_and_reap(&mut child).await;
                remove_ephemeral_file(&config_file_path);
                return Err(AttemptError::Retryable(err));
            }
            Ok(Err(_)) => {
                // Child may still be starting its RPC listener, or exited after bind collision.
                if let Ok(Some(status)) = child.try_wait() {
                    remove_ephemeral_file(&config_file_path);
                    return Err(AttemptError::Retryable(WalletError::ProcessUnavailable(
                        format!("wallet RPC exited during startup ({status})"),
                    )));
                }
                let sleep_for = READINESS_POLL_INTERVAL.min(remaining);
                tokio::time::sleep(sleep_for).await;
            }
            Err(_elapsed) => {
                kill_and_reap(&mut child).await;
                remove_ephemeral_file(&config_file_path);
                return Err(AttemptError::Fatal(WalletError::ProcessUnavailable(
                    "wallet RPC readiness timed out".into(),
                )));
            }
        }
    }
}

async fn shutdown_child(
    rpc: &RpcClient,
    child: &mut Child,
    timeout: Duration,
) -> Result<(), WalletError> {
    match child.try_wait() {
        Ok(Some(_)) => return Ok(()),
        Ok(None) => {}
        Err(err) => return Err(WalletError::Io(err)),
    }

    let grace = timeout.min(MAX_SHUTDOWN_GRACE);
    let deadline = Instant::now() + grace;

    let stop_budget = grace / 2;
    if !stop_budget.is_zero() {
        let _ = tokio::time::timeout(
            stop_budget,
            rpc.call::<_, serde_json::Value>("stop_wallet", serde_json::json!({})),
        )
        .await;
    }

    if let Ok(Some(_)) = child.try_wait() {
        return Ok(());
    }

    #[cfg(unix)]
    if let Some(pid) = child.id() {
        let _ = std::process::Command::new("/bin/kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    match tokio::time::timeout_at(deadline, child.wait()).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(err)) => Err(WalletError::Io(err)),
        Err(_elapsed) => {
            kill_and_reap(child).await;
            Ok(())
        }
    }
}

async fn kill_and_reap(child: &mut Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

fn validate_config(config: &OfflineConfig) -> Result<(), WalletError> {
    if config.timeout.is_zero() {
        return Err(WalletError::InvalidState(
            "wallet timeout must be nonzero".into(),
        ));
    }

    let bin_meta = fs::metadata(&config.binary_path)
        .map_err(|_| WalletError::ProcessUnavailable("wallet RPC binary does not exist".into()))?;
    if !bin_meta.is_file() {
        return Err(WalletError::ProcessUnavailable(
            "wallet RPC binary path is not a regular file".into(),
        ));
    }

    Ok(())
}

fn validate_daemon_url(url: &Url) -> Result<(), WalletError> {
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(WalletError::InvalidState(
            "daemon URL must use http or https".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(WalletError::InvalidState(
            "daemon URL must not embed credentials".into(),
        ));
    }
    let Some(host) = url.host() else {
        return Err(WalletError::InvalidState(
            "daemon URL must include a host".into(),
        ));
    };

    if !is_loopback_host(&host) && scheme != "https" {
        return Err(WalletError::InvalidState(
            "unprotected remote daemon configuration: HTTPS is required for non-loopback daemons"
                .into(),
        ));
    }

    Ok(())
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
    }
}

fn ensure_private_wallet_dir(wallet_dir: &Path) -> Result<(), WalletError> {
    match fs::symlink_metadata(wallet_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(WalletError::InvalidState(
                    "wallet_dir must be a non-symlink directory".into(),
                ));
            }
            #[cfg(unix)]
            fs::set_permissions(wallet_dir, fs::Permissions::from_mode(0o700))?;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(parent) = wallet_dir.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(wallet_dir) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == ErrorKind::AlreadyExists => {}
                Err(create_err) => return Err(WalletError::Io(create_err)),
            }
            #[cfg(unix)]
            fs::set_permissions(wallet_dir, fs::Permissions::from_mode(0o700))?;
        }
        Err(err) => return Err(WalletError::Io(err)),
    }

    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(wallet_dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(WalletError::InvalidState(
                "wallet_dir must be a non-symlink directory".into(),
            ));
        }
        if (meta.permissions().mode() & 0o777) != 0o700 {
            return Err(WalletError::InvalidState(
                "failed to enforce 0700 permissions on wallet_dir".into(),
            ));
        }
    }

    Ok(())
}

fn write_ephemeral_rpc_config(
    wallet_dir: &Path,
    rpc_password: &Zeroizing<String>,
) -> Result<PathBuf, WalletError> {
    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let path = wallet_dir.join(format!(".rpc-auth-{}.conf", hex::encode(suffix)));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);

    let mut file = options.open(&path)?;
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

    let contents = Zeroizing::new(format!(
        "rpc-login={RPC_USERNAME}:{}\n",
        rpc_password.as_str()
    ));
    if let Err(err) = file
        .write_all(contents.as_bytes())
        .and_then(|()| file.flush())
    {
        remove_ephemeral_file(&path);
        return Err(WalletError::Io(err));
    }

    Ok(path)
}

fn remove_ephemeral_file(path: &Path) {
    if !path.as_os_str().is_empty() {
        let _ = fs::remove_file(path);
    }
}

fn allocate_unique_loopback_port(used_ports: &mut HashSet<u16>) -> Result<u16, WalletError> {
    let mut held_collisions = Vec::new();
    for _ in 0..16 {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        if used_ports.insert(port) {
            drop(listener);
            drop(held_collisions);
            return Ok(port);
        }
        held_collisions.push(listener);
    }
    Err(WalletError::ProcessUnavailable(
        "failed to allocate unique loopback port".into(),
    ))
}

fn build_wallet_command(
    config: &OfflineConfig,
    daemon: Option<&Daemon>,
    port: u16,
    config_file_path: &Path,
) -> Command {
    let mut cmd = Command::new(&config.binary_path);
    cmd.arg("--wallet-dir")
        .arg(&config.wallet_dir)
        .arg("--rpc-bind-ip")
        .arg("127.0.0.1")
        .arg("--rpc-bind-port")
        .arg(port.to_string())
        .arg("--rpc-ssl")
        .arg("disabled")
        .arg("--disable-rpc-ban")
        .arg("--non-interactive")
        .arg("--config-file")
        .arg(config_file_path)
        .arg("--log-file");
    if let Some(daemon) = daemon {
        cmd.arg(config.wallet_dir.join("wallet-rpc.log"))
            .arg("--daemon-address")
            .arg(format_daemon_address(&daemon.url))
            .arg("--daemon-ssl")
            .arg(if daemon.url.scheme() == "https" {
                "enabled"
            } else {
                "disabled"
            })
            .arg(if daemon.trusted {
                "--trusted-daemon"
            } else {
                "--untrusted-daemon"
            });
    } else {
        cmd.arg("/dev/null")
            .arg("--offline")
            .arg("--untrusted-daemon");
    }

    match config.network {
        Network::Mainnet => {}
        Network::Stagenet => {
            cmd.arg("--stagenet");
        }
        Network::Testnet => {
            cmd.arg("--testnet");
        }
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    cmd
}

fn format_daemon_address(url: &Url) -> String {
    let host = url.host_str().unwrap_or("127.0.0.1");
    let port = url.port_or_known_default().unwrap_or(18081);
    format!("{host}:{port}")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn daemon_url_policy_rejects_unprotected_remote_and_allows_loopback_or_https() {
        for bad in [
            "http://192.168.1.2:18081",
            "http://public.node.invalid:18081",
            "http://example.onion:18081",
            "http://0.0.0.0:18081",
            "ftp://127.0.0.1:18081",
            "http://user:pw@127.0.0.1:18081",
        ] {
            let url = Url::parse(bad).unwrap();
            assert!(
                matches!(validate_daemon_url(&url), Err(WalletError::InvalidState(_))),
                "expected rejection for {bad}"
            );
        }

        for good in [
            "http://127.0.0.1:18081",
            "http://[::1]:18081",
            "http://localhost:18081",
            "https://remote.node.example:18081",
        ] {
            let url = Url::parse(good).unwrap();
            assert!(
                validate_daemon_url(&url).is_ok(),
                "expected acceptance for {good}"
            );
        }
    }
}
