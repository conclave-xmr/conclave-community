#![allow(clippy::unwrap_used, clippy::expect_used)]

use conclave::{
    AppError, Config, Overrides, Request, Response, SystemClock, TransportFactory, UnlockSource,
    VaultWalletBackend, WalletFactory, daemon, ipc,
};
use conclave_core::types::{Network, VaultId, VerifiedTransferSummary};
use conclave_store::at_rest::KdfParams;
use conclave_wallet::backend::{
    KexStepOutput, MultisigStatus, SigningTopology, WalletBackend, WalletError,
};
use serde_json::Value;
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, sync::oneshot, time::timeout};
use zeroize::Zeroizing;

pub(super) const CV: &str = env!("CARGO_BIN_EXE_cv");
pub(super) const CONCLAVE: &str = env!("CARGO_BIN_EXE_conclave");
#[derive(Clone, Default)]
pub(super) struct Wallet;
pub(super) static WALLET_OPENS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
impl WalletBackend for Wallet {
    fn signing_topology(&self) -> SigningTopology {
        SigningTopology::SequentialBaton
    }
    async fn create_or_open_vault_wallet(&self, _: &VaultId) -> Result<(), WalletError> {
        WALLET_OPENS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
    async fn balance(&self) -> Result<(u64, u64), WalletError> {
        Ok((0, 0))
    }
    async fn refresh(&self) -> Result<u64, WalletError> {
        panic!("online refresh")
    }
    async fn multisig_status(&self) -> Result<MultisigStatus, WalletError> {
        Ok(MultisigStatus {
            is_multisig: true,
            kex_is_done: true,
            ready: true,
            threshold: 2,
            total: 2,
        })
    }
    async fn primary_address(&self) -> Result<String, WalletError> {
        Ok("fixture-address".into())
    }
    async fn prepare_multisig(&self) -> Result<String, WalletError> {
        Ok("local".into())
    }
    async fn make_multisig(&self, _: u16, _: &[String]) -> Result<KexStepOutput, WalletError> {
        Ok(KexStepOutput {
            address: Some("fixture-address".into()),
            next_multisig_info: None,
            status: MultisigStatus {
                is_multisig: true,
                kex_is_done: true,
                ready: true,
                threshold: 2,
                total: 2,
            },
        })
    }
    async fn exchange_multisig_keys(&self, _: &[String]) -> Result<KexStepOutput, WalletError> {
        unreachable!()
    }
    async fn export_sync_info(&self) -> Result<String, WalletError> {
        unreachable!()
    }
    async fn import_sync_info(&self, _: &[String]) -> Result<u64, WalletError> {
        unreachable!()
    }
    async fn construct_multisig_tx(
        &self,
        _: &[(String, u64)],
        _: &[u32],
    ) -> Result<String, WalletError> {
        unreachable!()
    }
    async fn describe_multisig_tx(&self, _: &str) -> Result<VerifiedTransferSummary, WalletError> {
        unreachable!()
    }
    async fn sign_multisig_tx(&self, _: &str) -> Result<(String, Vec<String>), WalletError> {
        unreachable!()
    }
    async fn submit_multisig_tx(&self, _: &str) -> Result<Vec<String>, WalletError> {
        unreachable!()
    }
}
impl VaultWalletBackend for Wallet {
    async fn output_fingerprint(&self) -> Result<[u8; 32], WalletError> {
        unreachable!()
    }
    async fn shutdown(&mut self) -> Result<(), WalletError> {
        Ok(())
    }
}
impl WalletFactory for Wallet {
    type Wallet = Self;
    async fn open_wallet(
        &self,
        _: &VaultId,
        _: &Path,
        _: Network,
        _: Zeroizing<String>,
    ) -> Result<Self, AppError> {
        Ok(self.clone())
    }
    async fn open_offline(
        &self,
        _: &VaultId,
        _: &Path,
        _: Network,
        _: Zeroizing<String>,
    ) -> Result<Self, AppError> {
        Ok(self.clone())
    }
}
#[derive(Clone)]
pub(super) struct Disconnected;
impl TransportFactory for Disconnected {
    type Transport = conclave_transport::nostr_mailbox::NostrTransport;
    async fn create_transport(
        &self,
        _: &VaultId,
        _: &[String],
        _: conclave_transport::giftwrap::MailboxKeys,
    ) -> Result<Self::Transport, AppError> {
        Err(AppError::Transport(
            conclave_transport::traits::TransportError::ConnectionClosed,
        ))
    }
}

pub(super) fn config(dir: &Path) -> Config {
    Config::resolve_with_env(
        Overrides {
            data_dir: Some(dir.to_path_buf()),
            ..Overrides::default()
        },
        |_| None,
    )
    .unwrap()
    .with_unlock(UnlockSource::Passphrase(Zeroizing::new(
        "fixture-passphrase".into(),
    )))
    .with_kdf_params(KdfParams::fast_for_tests())
}
pub(super) async fn start(
    cfg: &Config,
) -> (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), AppError>>,
) {
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(daemon::serve_with_services(
        cfg.clone(),
        Wallet,
        Disconnected,
        SystemClock,
        rx,
    ));
    for _ in 0..200 {
        if matches!(
            ipc::request(&cfg.general.data_dir, Request::Ping).await,
            Ok(Response::Pong(_))
        ) {
            return (tx, task);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("daemon unavailable");
}

pub(super) async fn cli(
    bin: &str,
    root: &Path,
    args: &[&str],
    input: Option<&str>,
    expected: i32,
) -> Value {
    let mut cmd = Command::new(bin);
    let mut child = cmd
        .env_clear()
        .env("PATH", root)
        .arg("--data-dir")
        .arg(root)
        .arg("--json")
        .args(args)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .await
            .unwrap();
    }
    let output = timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .expect("CLI timeout")
        .unwrap();
    assert_eq!(output.status.code(), Some(expected), "command {}", args[0]);
    for pipe in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(pipe);
        if let Some(secret) = input {
            assert!(!text.contains(secret));
        }
        assert!(
            !text.contains("BEGIN CONCLAVE MESSAGE")
                && !text.contains("CVMSG\x01")
                && !text.contains("fixture-passphrase")
                && !text.to_ascii_lowercase().contains("ur:bytes/")
                && !text.contains(['█', '▀', '▄'])
        );
    }
    if expected == 0 {
        assert!(output.stderr.is_empty());
        serde_json::from_slice(&output.stdout).unwrap()
    } else {
        assert!(output.stdout.is_empty());
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"]["code"], expected);
        error
    }
}

pub(super) async fn init(a: &Path) -> Value {
    cli(
        CONCLAVE,
        a,
        &[
            "init",
            "--airgap",
            "--name",
            "vault",
            "--alias",
            "A",
            "--threshold",
            "2",
            "--total",
            "2",
        ],
        None,
        0,
    )
    .await
}

pub(super) async fn stop(
    (stop, task): (
        oneshot::Sender<()>,
        tokio::task::JoinHandle<Result<(), AppError>>,
    ),
) {
    stop.send(()).unwrap();
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
