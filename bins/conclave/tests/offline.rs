#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use conclave::ipc::{self, TransportStatusSummary};
use conclave::offline::{LocalMode, OfflineTransport, resolve_mode, run_once_with_services};
use conclave::{
    AppError, Config, Overrides, Request, Response, SystemClock, TransportFactory, UnlockSource,
    VaultWalletBackend, WalletFactory, daemon,
};
use conclave_core::types::{Network, VaultId, VerifiedTransferSummary};
use conclave_crypto::invite::InviteParams;
use conclave_store::at_rest::KdfParams;
use conclave_store::error::StoreError;
use conclave_store::lock::ProcessLock;
use conclave_transport::giftwrap::MailboxKeys;
use conclave_transport::traits::{OutboundEnvelope, Transport};
use conclave_wallet::backend::{
    KexStepOutput, MultisigStatus, SigningTopology, WalletBackend, WalletError,
};
use tokio::sync::{Notify, oneshot};
use zeroize::Zeroizing;

#[derive(Default, Clone)]
struct LocalWallet {
    opens: Arc<AtomicUsize>,
    closes: Arc<AtomicUsize>,
    block: Arc<AtomicBool>,
    closing: Arc<Notify>,
    release: Arc<Notify>,
}

impl WalletBackend for LocalWallet {
    fn signing_topology(&self) -> SigningTopology {
        SigningTopology::SequentialBaton
    }
    async fn create_or_open_vault_wallet(&self, _: &VaultId) -> Result<(), WalletError> {
        Ok(())
    }
    async fn balance(&self) -> Result<(u64, u64), WalletError> {
        Ok((0, 0))
    }
    async fn refresh(&self) -> Result<u64, WalletError> {
        panic!("online refresh")
    }
    async fn multisig_status(&self) -> Result<MultisigStatus, WalletError> {
        unreachable!()
    }
    async fn primary_address(&self) -> Result<String, WalletError> {
        unreachable!()
    }
    async fn prepare_multisig(&self) -> Result<String, WalletError> {
        unreachable!()
    }
    async fn make_multisig(&self, _: u16, _: &[String]) -> Result<KexStepOutput, WalletError> {
        unreachable!()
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

impl VaultWalletBackend for LocalWallet {
    async fn output_fingerprint(&self) -> Result<[u8; 32], WalletError> {
        unreachable!()
    }
    async fn shutdown(&mut self) -> Result<(), WalletError> {
        if self.block.load(Ordering::SeqCst) {
            self.closing.notify_one();
            self.release.notified().await;
        }
        self.closes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

impl WalletFactory for LocalWallet {
    type Wallet = Self;
    async fn open_wallet(
        &self,
        _: &VaultId,
        _: &Path,
        _: Network,
        _: Zeroizing<String>,
    ) -> Result<Self, AppError> {
        panic!("online wallet")
    }
    async fn open_offline(
        &self,
        _: &VaultId,
        dir: &Path,
        _: Network,
        _: Zeroizing<String>,
    ) -> Result<Self, AppError> {
        let vault = dir.parent().unwrap();
        assert!(vault.join("runtime.enc").is_file());
        assert!(
            vault
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("mode.enc")
                .is_file()
        );
        assert_busy(&vault.join("vault.lock"));
        self.opens.fetch_add(1, Ordering::SeqCst);
        Ok(self.clone())
    }
}

#[derive(Clone)]
struct NoNetwork;
impl WalletFactory for NoNetwork {
    type Wallet = LocalWallet;
    async fn open_wallet(
        &self,
        _: &VaultId,
        _: &Path,
        _: Network,
        _: Zeroizing<String>,
    ) -> Result<LocalWallet, AppError> {
        panic!("online-only wallet")
    }
}

impl TransportFactory for NoNetwork {
    type Transport = conclave_transport::nostr_mailbox::NostrTransport;
    async fn create_transport(
        &self,
        _: &VaultId,
        _: &[String],
        _: MailboxKeys,
    ) -> Result<Self::Transport, AppError> {
        panic!("network factory")
    }
}

fn config(dir: &Path) -> Config {
    Config::resolve_with_env(
        Overrides {
            data_dir: Some(dir.to_path_buf()),
            ..Overrides::default()
        },
        |_| None,
    )
    .unwrap()
    .with_unlock(UnlockSource::Passphrase(Zeroizing::new("fixture".into())))
    .with_kdf_params(KdfParams::fast_for_tests())
}

fn init(airgap_only: bool) -> Request {
    Request::Init {
        name: None,
        threshold_m: 2,
        total_n: 3,
        network: None,
        alias: "a".into(),
        relays: None,
        airgap_only,
    }
}

fn assert_busy(path: &Path) {
    let mut lock = ProcessLock::open(path).unwrap();
    assert!(matches!(
        lock.try_lock_exclusive(),
        Err(StoreError::LockBusy { .. })
    ));
}

async fn start(
    cfg: &Config,
    wallet: &LocalWallet,
) -> (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), AppError>>,
) {
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(daemon::serve_with_services(
        cfg.clone(),
        wallet.clone(),
        NoNetwork,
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

#[tokio::test]
async fn offline_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("c");
    let cfg = config(&dir);
    let wallet = LocalWallet::default();
    let invite = InviteParams {
        version: 1,
        network: Network::Mainnet,
        threshold_m: 2,
        total_n: 3,
        room_seed: [7; 32],
        relay_urls: vec!["wss://example.invalid".into()],
        name: None,
        airgap_only: false,
    };
    assert_eq!(resolve_mode(false, &invite), LocalMode::Online);
    assert_eq!(resolve_mode(true, &invite), LocalMode::Offline);
    let (stop, task) = start(&cfg, &wallet).await;
    let mut child = Command::new(env!("CARGO_BIN_EXE_cv"))
        .env_clear()
        .arg("--data-dir")
        .arg(&dir)
        .args(["join", "--airgap", "--alias", "c", "-"])
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(invite.to_uri().unwrap().as_bytes())
        .await
        .unwrap();
    match tokio::time::timeout(Duration::from_secs(10), child.wait()).await {
        Ok(status) => assert!(status.unwrap().success()),
        Err(_) => {
            let _ = child.start_kill();
            child.wait().await.unwrap();
            panic!("timed out joining offline vault");
        }
    }
    let Response::VaultList { vaults } = ipc::request(&dir, Request::List).await.unwrap() else {
        panic!()
    };
    let summary = &vaults[0];
    assert_eq!(summary.transport_status, TransportStatusSummary::Offline);
    let Response::Status(report) = ipc::request(
        &dir,
        Request::Status {
            vault_id: summary.vault_id,
            verify_roster: false,
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    assert!(report.pending_outbox_len > 0);
    assert!(matches!(
        ipc::request(
            &dir,
            Request::Sweep {
                vault_id: summary.vault_id,
                address: "invalid".into(),
                memo: vec![]
            }
        )
        .await
        .unwrap(),
        Response::Error(_)
    ));
    assert!(matches!(
        ipc::request(&dir, init(false)).await.unwrap(),
        Response::Error(_)
    ));
    assert_eq!(wallet.opens.load(Ordering::SeqCst), 1);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();

    let mut changed = cfg.clone();
    changed.wallet.daemon_address = "http://example.invalid:18081".parse().unwrap();
    assert!(
        daemon::serve_with_services(
            changed,
            wallet.clone(),
            NoNetwork,
            SystemClock,
            oneshot::channel().1
        )
        .await
        .is_err()
    );
    assert_eq!(wallet.opens.load(Ordering::SeqCst), 1);

    let (stop, task) = start(&cfg, &wallet).await;
    let Response::VaultList { vaults } = ipc::request(&dir, Request::List).await.unwrap() else {
        panic!()
    };
    assert_eq!(vaults[0].transport_status, TransportStatusSummary::Offline);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    let rt = conclave::VaultRuntime::resume(
        summary.vault_id,
        conclave::Services::new(
            cfg.unlock_root().unwrap(),
            Network::Mainnet,
            SystemClock,
            wallet.clone(),
            NoNetwork,
        ),
    )
    .await;
    assert!(rt.is_err());

    let root = config(&tmp.path().join("a"));
    let Response::Initialized(details) =
        run_once_with_services(root, wallet.clone(), SystemClock, init(true))
            .await
            .unwrap()
    else {
        panic!()
    };
    for secret in [&details.invite_uri, &details.invite_token] {
        let parsed = InviteParams::parse_any(secret).unwrap();
        assert!(parsed.relay_urls.is_empty());
        assert_eq!(resolve_mode(false, &parsed), LocalMode::Offline);
    }
    let peer = config(&tmp.path().join("b"));
    let (stop, task) = start(&peer, &wallet).await;
    assert!(matches!(
        ipc::request(
            &peer.general.data_dir,
            Request::Join {
                invite: details.invite_token,
                alias: "b".into()
            }
        )
        .await
        .unwrap(),
        Response::Joined(_)
    ));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(
        wallet.opens.load(Ordering::SeqCst),
        wallet.closes.load(Ordering::SeqCst)
    );
    assert!(
        OfflineTransport
            .publish(OutboundEnvelope {
                recipient_nostr_pk: [0; 32],
                sealed_frame: vec![]
            })
            .await
            .is_err()
    );
    assert!(matches!(
        run_once_with_services(cfg.clone(), NoNetwork, SystemClock, Request::List).await,
        Err(AppError::InvalidInput(_))
    ));
    // A missing root marker must never downgrade a vault with ordinary relay hints.
    std::fs::rename(dir.join("mode.enc"), dir.join("mode.bak")).unwrap();
    let count = wallet.opens.load(Ordering::SeqCst);
    assert!(matches!(
        daemon::serve_with_services(
            cfg,
            wallet.clone(),
            NoNetwork,
            SystemClock,
            oneshot::channel().1
        )
        .await,
        Err(AppError::InvalidState(_))
    ));
    assert_eq!(wallet.opens.load(Ordering::SeqCst), count);
}

#[tokio::test]
async fn offline_locks() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("c");
    let cfg = config(&dir);
    let wallet = LocalWallet::default();
    cfg.ensure_data_dir().unwrap();
    let socket = daemon::daemon_socket_path(&dir);
    drop(UnixListener::bind(&socket).unwrap());
    assert!(ipc::request(&dir, Request::List).await.is_err());
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new(env!("CARGO_BIN_EXE_cv"))
            .env_clear()
            .arg("--data-dir")
            .arg(&dir)
            .arg("list")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!result.status.success());
    assert!(!dir.join("master.salt").exists());
    let Response::Initialized(details) =
        run_once_with_services(cfg.clone(), wallet.clone(), SystemClock, init(true))
            .await
            .unwrap()
    else {
        panic!()
    };
    let vault_lock = dir
        .join("vaults")
        .join(hex::encode(details.vault_id))
        .join("vault.lock");
    let mut held = ProcessLock::open(&vault_lock).unwrap();
    let guard = held.try_lock_exclusive().unwrap();
    assert!(matches!(
        run_once_with_services(cfg.clone(), wallet.clone(), SystemClock, Request::List).await,
        Err(AppError::Store(StoreError::LockBusy { .. }))
    ));
    drop(guard);

    let (stop, task) = start(&cfg, &wallet).await;
    assert!(matches!(
        run_once_with_services(cfg.clone(), wallet.clone(), SystemClock, Request::List).await,
        Err(AppError::Store(StoreError::LockBusy { .. }))
    ));
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    wallet.block.store(true, Ordering::SeqCst);
    let once = tokio::spawn(run_once_with_services(
        cfg.clone(),
        wallet.clone(),
        SystemClock,
        Request::List,
    ));
    tokio::time::timeout(Duration::from_secs(3), wallet.closing.notified())
        .await
        .unwrap();
    once.abort();
    let _ = once.await;
    assert_busy(&daemon::daemon_lock_path(&dir));
    assert_busy(&vault_lock);
    wallet.block.store(false, Ordering::SeqCst);
    wallet.release.notify_one();
    for _ in 0..100 {
        if wallet.closes.load(Ordering::SeqCst) == wallet.opens.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        wallet.closes.load(Ordering::SeqCst),
        wallet.opens.load(Ordering::SeqCst)
    );
    run_once_with_services(cfg, wallet, SystemClock, Request::List)
        .await
        .unwrap();
}

#[tokio::test]
async fn resume_failure_awaits_shutdown() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("c");
    let cfg = config(&dir);
    let wallet = LocalWallet::default();
    let Response::Initialized(details) =
        run_once_with_services(cfg.clone(), wallet.clone(), SystemClock, init(true))
            .await
            .unwrap()
    else {
        panic!()
    };
    let id = details.vault_id;
    let root = cfg.unlock_root().unwrap();
    let vault = root.vault_dir(&id);
    // Simulate interruption between committing roster pinning and checkpointing
    // rendezvous retirement. Force that metadata write to fail on resume.
    {
        let store = conclave_store::store::VaultStore::open(&vault, id, root.master_key()).unwrap();
        let mut state = store.load_fsm_snapshot().unwrap().unwrap();
        assert!(!state.pinned_roster);
        state.pinned_roster = true;
        store.save_fsm_snapshot(&state).unwrap();
    }
    std::fs::create_dir(vault.join("runtime.enc.tmp")).unwrap();
    wallet.block.store(true, Ordering::SeqCst);
    let mut once = tokio::spawn(run_once_with_services(
        cfg,
        wallet.clone(),
        SystemClock,
        Request::List,
    ));
    tokio::select! {
        _ = wallet.closing.notified() => {}
        _ = &mut once => panic!("startup failure returned before child shutdown"),
        _ = tokio::time::sleep(Duration::from_secs(3)) => panic!("shutdown did not start"),
    }
    assert_busy(&daemon::daemon_lock_path(&dir));
    assert_busy(&vault.join("vault.lock"));
    wallet.release.notify_one();
    assert!(matches!(
        once.await.unwrap(),
        Err(AppError::Store(StoreError::Io(_)))
    ));
    assert_eq!(wallet.opens.load(Ordering::SeqCst), 2);
    assert_eq!(wallet.closes.load(Ordering::SeqCst), 2);
}
