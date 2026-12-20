#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use conclave::config::{Config, Overrides, UnlockSource};
use conclave::daemon;
use conclave::ipc::{
    self, ErrorCategory, IPC_PROTOCOL_VERSION, MAX_IPC_FRAME_BYTES, Request, Response,
    TransportStatusSummary, VaultPhaseSummary,
};
use conclave::{
    AppError, Clock, TransportFactory, VaultTransport, VaultWalletBackend, WalletCapabilities,
    WalletFactory,
};
use conclave_core::types::{Network, VaultId, VerifiedTransferSummary};
use conclave_store::at_rest::{KdfParams, MasterKey, ensure_private_dir, write_private_file};
use conclave_store::error::StoreError;
use conclave_store::lock::ProcessLock;
use conclave_transport::giftwrap::MailboxKeys;
use conclave_transport::tor::{TorMode, TransportStatus};
use conclave_transport::traits::{
    InboundEnvelope, InboundStream, MailboxSubscription, OutboundEnvelope, PublishReceipt,
    Transport, TransportError,
};
use conclave_wallet::backend::{
    KexStepOutput, MultisigStatus, SigningTopology, WalletBackend, WalletError,
};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::sync::{Notify, mpsc, oneshot};
use zeroize::Zeroizing;

const BASE_NOW_MS: u64 = 1_700_000_000_000;
const TEST_VAULT_ADDR: &str = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
const TEST_DEST_ADDR: &str = "48edfHu7V9Z84YzzMa6fUueoELZ9ZRXq9VetWzYGzKt52XU5xvqgzYnDK9URnRoJMk1j8nLwEVsaSWJ4fhdUyZijBGUicoD";

#[derive(Clone, Debug)]
struct TestClock {
    now_ms: Arc<AtomicU64>,
}

impl TestClock {
    fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(initial_ms)),
        }
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MockTxSet {
    epoch: u64,
    nonce: u64,
    txs: Vec<VerifiedTransferSummary>,
    signers: Vec<usize>,
    tx_hashes: Vec<String>,
}

type SubscriberMap = Arc<Mutex<HashMap<[u8; 32], Vec<mpsc::Sender<InboundEnvelope>>>>>;
type BlockerMap = Arc<Mutex<HashMap<VaultId, (Arc<Notify>, Arc<AtomicBool>)>>>;

#[derive(Debug, Clone, Default)]
struct MockBus {
    subscribers: SubscriberMap,
    history: Arc<Mutex<Vec<InboundEnvelope>>>,
    next_id: Arc<AtomicU64>,
}

impl MockBus {
    fn publish_env(&self, env: OutboundEnvelope) -> PublishReceipt {
        let seq = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let mut outer_id = [0u8; 32];
        outer_id[..8].copy_from_slice(&seq.to_be_bytes());
        let inbound = InboundEnvelope {
            outer_event_id: outer_id,
            received_via_relay: "ws://127.0.0.1:7777".into(),
            recipient_nostr_pk: env.recipient_nostr_pk,
            sealed_frame: env.sealed_frame,
        };
        self.history.lock().unwrap().push(inbound.clone());
        if let Some(senders) = self.subscribers.lock().unwrap().get(&env.recipient_nostr_pk) {
            for tx in senders {
                let _ = tx.try_send(inbound.clone());
            }
        }
        PublishReceipt {
            outer_event_id: outer_id,
            acked_relays: 1,
        }
    }

    fn subscribe(&self, keys: Vec<MailboxSubscription>) -> InboundStream {
        let (tx, rx) = mpsc::channel(64);
        let history = self.history.lock().unwrap().clone();
        let mut subs = self.subscribers.lock().unwrap();
        for sub in keys {
            for past in &history {
                if past.recipient_nostr_pk == sub.mailbox_pk {
                    let _ = tx.try_send(past.clone());
                }
            }
            subs.entry(sub.mailbox_pk).or_default().push(tx.clone());
        }
        rx
    }
}

#[derive(Debug)]
struct MockWalletControl {
    vault_address: String,
    height: u64,
    balance: u64,
    unlocked_balance: u64,
    next_nonce: u64,
}

#[derive(Debug, Clone)]
struct MockWallet {
    inner: Arc<Mutex<MockWalletControl>>,
    block_refresh: Option<Arc<Notify>>,
    refresh_blocked: Arc<AtomicBool>,
    shutdown_count: Arc<AtomicUsize>,
}

impl WalletBackend for MockWallet {
    fn signing_topology(&self) -> SigningTopology {
        SigningTopology::SequentialBaton
    }

    async fn create_or_open_vault_wallet(&self, _vault_id: &[u8; 32]) -> Result<(), WalletError> {
        Ok(())
    }

    async fn multisig_status(&self) -> Result<MultisigStatus, WalletError> {
        Ok(MultisigStatus {
            is_multisig: true,
            kex_is_done: true,
            ready: true,
            threshold: 1,
            total: 1,
        })
    }

    async fn primary_address(&self) -> Result<String, WalletError> {
        Ok(self.inner.lock().unwrap().vault_address.clone())
    }

    async fn balance(&self) -> Result<(u64, u64), WalletError> {
        let g = self.inner.lock().unwrap();
        Ok((g.balance, g.unlocked_balance))
    }

    async fn refresh(&self) -> Result<u64, WalletError> {
        if let Some(ref gate) = self.block_refresh {
            if self.refresh_blocked.load(Ordering::SeqCst) {
                gate.notified().await;
            }
        }
        Ok(self.inner.lock().unwrap().height)
    }

    async fn prepare_multisig(&self) -> Result<String, WalletError> {
        Ok("MultisigV1_1of1".into())
    }

    async fn make_multisig(
        &self,
        threshold: u16,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        let total = u16::try_from(peer_infos.len() + 1).unwrap_or(1);
        let addr = self.inner.lock().unwrap().vault_address.clone();
        Ok(KexStepOutput {
            address: Some(addr),
            next_multisig_info: None,
            status: MultisigStatus {
                is_multisig: true,
                kex_is_done: true,
                ready: true,
                threshold,
                total,
            },
        })
    }

    async fn exchange_multisig_keys(
        &self,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        let total = u16::try_from(peer_infos.len() + 1).unwrap_or(1);
        let addr = self.inner.lock().unwrap().vault_address.clone();
        Ok(KexStepOutput {
            address: Some(addr),
            next_multisig_info: None,
            status: MultisigStatus {
                is_multisig: true,
                kex_is_done: true,
                ready: true,
                threshold: total,
                total,
            },
        })
    }

    async fn export_sync_info(&self) -> Result<String, WalletError> {
        Ok("sync_info_1of1".into())
    }

    async fn import_sync_info(&self, _peer_infos: &[String]) -> Result<u64, WalletError> {
        Ok(1)
    }

    async fn construct_multisig_tx(
        &self,
        destinations: &[(String, u64)],
        _subtract_fee_from: &[u32],
    ) -> Result<String, WalletError> {
        let mut g = self.inner.lock().unwrap();
        let fee = 10_000_000u64;
        let send_total: u64 = destinations.iter().map(|(_, a)| *a).sum();
        let change_amount = g
            .unlocked_balance
            .checked_sub(send_total.saturating_add(fee))
            .ok_or(WalletError::InsufficientUnlockedBalance {
                needed: send_total.saturating_add(fee),
                available: g.unlocked_balance,
            })?;
        let tx = MockTxSet {
            epoch: 1,
            nonce: g.next_nonce,
            txs: vec![VerifiedTransferSummary {
                recipients: destinations.to_vec(),
                change_address: g.vault_address.clone(),
                change_amount,
                fee,
                unlock_time: 0,
                amount_in: g.unlocked_balance,
                dummy_outputs: 0,
                payment_id: String::new(),
            }],
            signers: Vec::new(),
            tx_hashes: Vec::new(),
        };
        g.next_nonce += 1;
        Ok(serde_json::to_string(&tx).unwrap())
    }

    async fn describe_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<VerifiedTransferSummary, WalletError> {
        let parsed: MockTxSet = serde_json::from_str(multisig_txset_hex)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        Ok(parsed.txs.into_iter().next().unwrap())
    }

    async fn sign_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<(String, Vec<String>), WalletError> {
        let mut parsed: MockTxSet = serde_json::from_str(multisig_txset_hex)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        parsed.signers.push(0);
        let hashes = vec![format!("txhash_{}", parsed.nonce)];
        parsed.tx_hashes = hashes.clone();
        Ok((serde_json::to_string(&parsed).unwrap(), hashes))
    }

    async fn submit_multisig_tx(
        &self,
        signed_tx_data_hex: &str,
    ) -> Result<Vec<String>, WalletError> {
        let parsed: MockTxSet = serde_json::from_str(signed_tx_data_hex)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        if parsed.tx_hashes.is_empty() {
            Ok(vec![format!("txhash_{}", parsed.nonce)])
        } else {
            Ok(parsed.tx_hashes)
        }
    }
}

impl VaultWalletBackend for MockWallet {
    async fn output_fingerprint(&self) -> Result<[u8; 32], WalletError> {
        Ok([0x11; 32])
    }

    async fn shutdown(&mut self) -> Result<(), WalletError> {
        self.shutdown_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct MockWalletFactory {
    spawned_count: Arc<AtomicUsize>,
    shutdown_count: Arc<AtomicUsize>,
    blocked_vaults: BlockerMap,
}

impl MockWalletFactory {
    fn new() -> Self {
        Self {
            spawned_count: Arc::new(AtomicUsize::new(0)),
            shutdown_count: Arc::new(AtomicUsize::new(0)),
            blocked_vaults: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn set_refresh_blocker(&self, vault_id: VaultId, notify: Arc<Notify>, active: Arc<AtomicBool>) {
        self.blocked_vaults
            .lock()
            .unwrap()
            .insert(vault_id, (notify, active));
    }
}

impl WalletFactory for MockWalletFactory {
    type Wallet = MockWallet;

    fn capabilities(&self) -> WalletCapabilities {
        WalletCapabilities::core_full()
    }

    async fn open_wallet(
        &self,
        vault_id: &VaultId,
        _wallet_dir: &Path,
        _network: Network,
        _wallet_password: Zeroizing<String>,
    ) -> Result<Self::Wallet, AppError> {
        self.spawned_count.fetch_add(1, Ordering::SeqCst);
        let blocker = self.blocked_vaults.lock().unwrap().get(vault_id).cloned();
        let (block_refresh, refresh_blocked) = match blocker {
            Some((n, b)) => (Some(n), b),
            None => (None, Arc::new(AtomicBool::new(false))),
        };
        Ok(MockWallet {
            inner: Arc::new(Mutex::new(MockWalletControl {
                vault_address: TEST_VAULT_ADDR.to_string(),
                height: 100,
                balance: 10_000_000_000_000,
                unlocked_balance: 10_000_000_000_000,
                next_nonce: 1,
            })),
            block_refresh,
            refresh_blocked,
            shutdown_count: Arc::clone(&self.shutdown_count),
        })
    }
}

#[derive(Debug)]
struct MockTransport {
    status: TransportStatus,
    bus: MockBus,
}

impl Transport for MockTransport {
    async fn publish(&self, env: OutboundEnvelope) -> Result<PublishReceipt, TransportError> {
        Ok(self.bus.publish_env(env))
    }

    async fn subscribe_mailboxes(
        &self,
        mailbox_keys: Vec<MailboxSubscription>,
    ) -> Result<InboundStream, TransportError> {
        Ok(self.bus.subscribe(mailbox_keys))
    }
}

impl VaultTransport for MockTransport {
    fn status(&self) -> TransportStatus {
        self.status
    }
}

#[derive(Clone, Debug)]
struct MockTransportFactory {
    status: Arc<Mutex<TransportStatus>>,
    bus: MockBus,
}

impl MockTransportFactory {
    fn new(status: TransportStatus) -> Self {
        Self {
            status: Arc::new(Mutex::new(status)),
            bus: MockBus::default(),
        }
    }
}

impl TransportFactory for MockTransportFactory {
    type Transport = MockTransport;

    async fn create_transport(
        &self,
        _vault_id: &VaultId,
        _relay_urls: &[String],
        _keys: MailboxKeys,
    ) -> Result<Self::Transport, AppError> {
        Ok(MockTransport {
            status: *self.status.lock().unwrap(),
            bus: self.bus.clone(),
        })
    }
}

fn test_config(data_dir: &Path) -> Config {
    let mut cfg = Config::resolve_with_env(
        Overrides {
            data_dir: Some(data_dir.to_path_buf()),
            network: Some("mainnet".into()),
            tor_mode: Some("disabled".into()),
            relays: Some(vec!["ws://127.0.0.1:7777".into()]),
            min_write_quorum: Some(1),
            ..Overrides::default()
        },
        |_| None,
    )
    .unwrap();
    cfg = cfg
        .with_unlock(UnlockSource::Passphrase(Zeroizing::new(
            "test-daemon-passphrase".into(),
        )))
        .with_kdf_params(KdfParams::fast_for_tests());
    cfg
}

async fn wait_for_socket_ready(data_dir: &Path) {
    for _ in 0..100 {
        if let Ok(Response::Pong(_)) = ipc::request(data_dir, Request::Ping).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("daemon IPC socket did not become ready in time");
}

async fn send_raw_ipc_frame(sock_path: &Path, raw_frame: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = UnixStream::connect(sock_path).await?;
    stream.write_all(raw_frame).await?;
    stream.flush().await?;
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    assert!(len <= MAX_IPC_FRAME_BYTES);
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

#[tokio::test]
async fn daemon_lock() {
    // 1. Refuse insecure 0750 data_dir permissions.
    {
        let tmp = TempDir::new().unwrap();
        let bad_dir = tmp.path().join("bad_root");
        fs::create_dir(&bad_dir).unwrap();
        fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o750)).unwrap();
        let (_tx, rx) = oneshot::channel();
        let err = daemon::serve(test_config(&bad_dir), rx).await.unwrap_err();
        assert!(matches!(
            err,
            AppError::Store(StoreError::InsecurePermissions { .. })
        ));
    }

    // 2. Refuse symlinked data_dir, vaults dir, daemon.lock, and daemon.sock.
    {
        let tmp = TempDir::new().unwrap();
        let real_dir = tmp.path().join("real");
        ensure_private_dir(&real_dir).unwrap();
        let sym_dir = tmp.path().join("sym_root");
        symlink(&real_dir, &sym_dir).unwrap();
        let (_tx, rx) = oneshot::channel();
        assert!(daemon::serve(test_config(&sym_dir), rx).await.is_err());

        let root_sym_lock = tmp.path().join("root_sym_lock");
        ensure_private_dir(&root_sym_lock).unwrap();
        let lock_target = tmp.path().join("outside_lock");
        write_private_file(&lock_target, b"").unwrap();
        symlink(&lock_target, daemon::daemon_lock_path(&root_sym_lock)).unwrap();
        let (_tx, rx) = oneshot::channel();
        assert!(daemon::serve(test_config(&root_sym_lock), rx).await.is_err());

        let root_sym_sock = tmp.path().join("root_sym_sock");
        ensure_private_dir(&root_sym_sock).unwrap();
        let sock_target = tmp.path().join("outside_target");
        write_private_file(&sock_target, b"keep-me").unwrap();
        symlink(&sock_target, daemon::daemon_socket_path(&root_sym_sock)).unwrap();
        let (_tx, rx) = oneshot::channel();
        assert!(daemon::serve(test_config(&root_sym_sock), rx).await.is_err());
        assert_eq!(fs::read(&sock_target).unwrap(), b"keep-me");

        // Regular non-socket file at daemon.sock must also be refused without deletion.
        let root_reg_sock = tmp.path().join("root_reg_sock");
        ensure_private_dir(&root_reg_sock).unwrap();
        write_private_file(&daemon::daemon_socket_path(&root_reg_sock), b"not-a-socket").unwrap();
        let (_tx, rx) = oneshot::channel();
        assert!(daemon::serve(test_config(&root_reg_sock), rx).await.is_err());
        assert_eq!(
            fs::read(daemon::daemon_socket_path(&root_reg_sock)).unwrap(),
            b"not-a-socket"
        );
    }

    // 3. Stale socket recovery + 0700/0600 permissions + second daemon lock refusal + clean exit & child cleanup.
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("private_root");
    ensure_private_dir(&root).unwrap();

    // Plant a genuine stale Unix domain socket at daemon.sock (unbound by dropping listener).
    let stale_sock = daemon::daemon_socket_path(&root);
    {
        let listener = StdUnixListener::bind(&stale_sock).unwrap();
        drop(listener);
    }
    assert!(fs::symlink_metadata(&stale_sock).unwrap().file_type().is_socket());

    let wf = MockWalletFactory::new();
    let tf = MockTransportFactory::new(TransportStatus::Ready);
    let clock = TestClock::new(BASE_NOW_MS);

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let cfg = test_config(&root);
    let wf_clone = wf.clone();
    let tf_clone = tf.clone();
    let server_handle = tokio::spawn(async move {
        daemon::serve_with_services(cfg, wf_clone, tf_clone, clock, shutdown_rx).await
    });

    wait_for_socket_ready(&root).await;

    // Verify 0700 / 0600 permissions across data_dir, vaults/, master.salt, daemon.lock, daemon.sock.
    assert_eq!(
        fs::symlink_metadata(&root).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(root.join("vaults"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(root.join("master.salt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::symlink_metadata(daemon::daemon_lock_path(&root))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::symlink_metadata(&stale_sock)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // Second daemon instance against same root MUST fail with LockBusy and MUST NOT break daemon 1's socket!
    let (_tx2, rx2) = oneshot::channel();
    let err2 = daemon::serve(test_config(&root), rx2).await.unwrap_err();
    assert!(matches!(err2, AppError::Store(StoreError::LockBusy { .. })));
    assert!(matches!(
        ipc::request(&root, Request::Ping).await.unwrap(),
        Response::Pong(_)
    ));

    // Never bypass daemon.lock even if a connection attempt fails on a missing/dead socket,
    // and verify daemon.lock is acquired BEFORE touching master.salt, vaults/, or unlock material.
    assert!(ipc::request(&tmp.path().join("nonexistent"), Request::Ping).await.is_err());
    {
        let isolated = tmp.path().join("lock_without_sock");
        ensure_private_dir(&isolated).unwrap();
        let mut held = ProcessLock::open(&daemon::daemon_lock_path(&isolated)).unwrap();
        let _g = held.try_lock_exclusive().unwrap();
        let (_tx_iso, rx_iso) = oneshot::channel();
        let locked_cfg = test_config(&isolated).with_unlock(UnlockSource::PrivateFile(
            tmp.path().join("missing-unlock-file.txt"),
        ));
        let err_iso = daemon::serve_with_services(
            locked_cfg,
            wf.clone(),
            tf.clone(),
            TestClock::new(BASE_NOW_MS),
            rx_iso,
        )
        .await
        .unwrap_err();
        assert!(matches!(err_iso, AppError::Store(StoreError::LockBusy { .. })));
        assert!(!isolated.join("master.salt").exists());
        assert!(!isolated.join("vaults").exists());
    }

    // Create a 1-of-1 vault via IPC so a wallet child + per-vault lock are active.
    let init_resp = ipc::request(
        &root,
        Request::Init {
            name: Some("lock-test".into()),
            threshold_m: 1,
            total_n: 1,
            network: Some(Network::Mainnet),
            alias: "alice".into(),
            relays: None,
            airgap_only: false,
        },
    )
    .await
    .unwrap();
    let vault_id = match init_resp {
        Response::Initialized(info) => info.vault_id,
        other => panic!("unexpected init response: {other:?}"),
    };
    assert_eq!(wf.spawned_count.load(Ordering::SeqCst), 1);

    // Per-vault vault.lock MUST be exclusively held while daemon owns the vault!
    let vault_lock_path = root
        .join("vaults")
        .join(hex::encode(vault_id))
        .join("vault.lock");
    let mut external_vault_lock = ProcessLock::open(&vault_lock_path).unwrap();
    assert!(matches!(
        external_vault_lock.try_lock_exclusive(),
        Err(StoreError::LockBusy { .. })
    ));

    // Clean shutdown removes daemon.sock and shuts down all wallet children.
    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
    assert!(matches!(
        fs::symlink_metadata(&stale_sock),
        Err(e) if e.kind() == ErrorKind::NotFound
    ));
    assert_eq!(wf.shutdown_count.load(Ordering::SeqCst), 1);

    // After daemon exits, both daemon.lock and vault.lock are released.
    {
        let _g = external_vault_lock.try_lock_exclusive().unwrap();
    }

    // Never bypass per-vault lock on resume if another process holds vault.lock.
    let mut blocker_lock = ProcessLock::open(&vault_lock_path).unwrap();
    let blocker_guard = blocker_lock.try_lock_exclusive().unwrap();
    let (_tx3, rx3) = oneshot::channel();
    let err3 = daemon::serve_with_services(
        test_config(&root),
        wf.clone(),
        tf.clone(),
        TestClock::new(BASE_NOW_MS),
        rx3,
    )
    .await
    .unwrap_err();
    assert!(matches!(err3, AppError::Store(StoreError::LockBusy { .. })));
    drop(blocker_guard);
}

#[test]
fn daemon_config() {
    let tmp = TempDir::new().unwrap();

    // 1. Repository config/config.example.toml parses cleanly and defaults auto_sync_post_spend = true.
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("config/config.example.toml");
    let example_toml = fs::read_to_string(&example_path).unwrap();
    assert!(Config::from_toml_str(&example_toml, Overrides::default(), |_| None).is_err());
    let example_cfg = Config::from_toml_str(&example_toml, Overrides::default(), |k| {
        (k == "HOME").then(|| "/tmp/conclave-home".to_string())
    })
    .unwrap();
    assert_eq!(example_cfg.general.network, Network::Mainnet);
    assert_eq!(example_cfg.network.tor.mode, TorMode::Required);
    assert_eq!(
        example_cfg.network.tor.socks5_proxy.as_str(),
        "socks5h://127.0.0.1:9050"
    );
    assert!(example_cfg.coordinator.auto_sync_post_spend);
    assert_eq!(example_cfg.ui.listen_addr.to_string(), "127.0.0.1:7447");

    // 2. Precedence: flags > env > TOML > built-ins.
    let toml_path = tmp.path().join("config.toml");
    let toml_data_dir = tmp.path().join("toml_data");
    let env_data_dir = tmp.path().join("env_data");
    let flag_data_dir = tmp.path().join("flag_data");
    let toml_content = format!(
        r#"
[general]
network = "stagenet"
data_dir = "{}"
log_level = "warn"

[network.tor]
mode = "preferred"
socks5_proxy = "socks5h://127.0.0.1:9150"

[transport.nostr]
relays = ["wss://relay.example.com"]
min_write_quorum = 1
reconnect_backoff_ms = 2500

[coordinator]
auto_sync_post_spend = false
"#,
        toml_data_dir.display()
    );
    write_private_file(&toml_path, toml_content.as_bytes()).unwrap();

    let mut env_map = BTreeMap::new();
    env_map.insert(
        "CONCLAVE_CONFIG".to_string(),
        toml_path.to_string_lossy().into_owned(),
    );
    env_map.insert(
        "CONCLAVE_DATA_DIR".to_string(),
        env_data_dir.to_string_lossy().into_owned(),
    );
    env_map.insert(
        "CONCLAVE_TOR_PROXY".to_string(),
        "socks5h://127.0.0.1:9055".to_string(),
    );
    env_map.insert("CONCLAVE_LOG".to_string(), "debug".to_string());

    // Env overrides TOML; TOML overrides built-ins.
    let cfg_env = Config::resolve_with_env(Overrides::default(), |k| env_map.get(k).cloned()).unwrap();
    assert_eq!(cfg_env.general.network, Network::Stagenet);
    assert_eq!(cfg_env.general.data_dir, env_data_dir);
    assert_eq!(cfg_env.general.log_level, "debug");
    assert_eq!(cfg_env.network.tor.mode, TorMode::Preferred);
    assert_eq!(
        cfg_env.network.tor.socks5_proxy.as_str(),
        "socks5h://127.0.0.1:9055"
    );
    assert!(!cfg_env.coordinator.auto_sync_post_spend);

    // Flags override env.
    let cfg_flags = Config::resolve_with_env(
        Overrides {
            data_dir: Some(flag_data_dir.clone()),
            tor_proxy: Some("socks5h://127.0.0.1:9250".into()),
            log_level: Some("trace".into()),
            auto_sync_post_spend: Some(true),
            ..Overrides::default()
        },
        |k| env_map.get(k).cloned(),
    )
    .unwrap();
    assert_eq!(cfg_flags.general.data_dir, flag_data_dir);
    assert_eq!(
        cfg_flags.network.tor.socks5_proxy.as_str(),
        "socks5h://127.0.0.1:9250"
    );
    assert_eq!(cfg_flags.general.log_level, "trace");
    assert!(cfg_flags.coordinator.auto_sync_post_spend);

    // 3. Per-vault proxy isolation: distinct VaultIds derive distinct stream-isolation tags over socks5h://.
    let rp1 = cfg_flags.route_policy_for_vault(&[0xAA; 32]).unwrap();
    let rp2 = cfg_flags.route_policy_for_vault(&[0xBB; 32]).unwrap();
    assert_eq!(rp1.socks5_proxy, rp2.socks5_proxy);
    assert_ne!(rp1.vault_tag, rp2.vault_tag);
    assert!(rp1.validate().is_ok());
    assert!(rp2.validate().is_ok());

    // 4. Rejects insecure config.toml permissions, symlinks, unknown TOML keys, and ambiguous/bad overrides.
    let bad_perms_cfg = tmp.path().join("bad_perms.toml");
    fs::write(&bad_perms_cfg, "[general]\nnetwork = \"mainnet\"\n").unwrap();
    fs::set_permissions(&bad_perms_cfg, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        Config::resolve_with_env(
            Overrides {
                config_path: Some(bad_perms_cfg),
                ..Overrides::default()
            },
            |_| None
        )
        .is_err()
    );

    let sym_cfg = tmp.path().join("sym.toml");
    symlink(&toml_path, &sym_cfg).unwrap();
    assert!(
        Config::resolve_with_env(
            Overrides {
                config_path: Some(sym_cfg),
                ..Overrides::default()
            },
            |_| None
        )
        .is_err()
    );

    // Ambiguous / unknown TOML field & ambiguous network / log / proxy / UI bind.
    assert!(Config::from_toml_str("[general]\nunknown_key = 1\n", Overrides::default(), |_| None).is_err());
    assert!(
        Config::resolve_with_env(
            Overrides {
                network: Some("main".into()),
                ..Overrides::default()
            },
            |_| None
        )
        .is_err()
    );
    assert!(
        Config::resolve_with_env(
            Overrides {
                tor_proxy: Some("socks5://127.0.0.1:9050".into()),
                ..Overrides::default()
            },
            |_| None
        )
        .is_err()
    );
    assert!(
        Config::resolve_with_env(
            Overrides {
                ui_listen_addr: Some("0.0.0.0:7447".into()),
                ..Overrides::default()
            },
            |_| None
        )
        .is_err()
    );
    assert!(
        Config::resolve_with_env(
            Overrides {
                passphrase_fd: Some(3),
                passphrase_file: Some(tmp.path().join("pw.txt")),
                ..Overrides::default()
            },
            |_| None
        )
        .is_err()
    );

    // 5. Private passphrase file, --passphrase-fd, insecure file rejection, & secret redaction in Debug output.
    let pw_file = tmp.path().join("pw.txt");
    write_private_file(&pw_file, b"super-secret-passphrase\n").unwrap();
    let secret_cfg = Config::resolve(Overrides {
        data_dir: Some(tmp.path().join("pw_data")),
        passphrase_file: Some(pw_file.clone()),
        ..Overrides::default()
    })
    .unwrap()
    .with_kdf_params(KdfParams::fast_for_tests());
    let dbg = format!("{secret_cfg:?}");
    assert!(!dbg.contains("super-secret-passphrase"));
    let _unlocked_from_file = secret_cfg.unlock_root().unwrap();

    // Passphrase FD reading via AsRawFd (no unsafe) and 0644 passphrase file rejection.
    {
        use std::os::fd::AsRawFd;
        let pw_fd_file = fs::File::open(&pw_file).unwrap();
        let fd_cfg = Config::resolve(Overrides {
            data_dir: Some(tmp.path().join("pw_fd_data")),
            passphrase_fd: Some(pw_fd_file.as_raw_fd()),
            ..Overrides::default()
        })
        .unwrap()
        .with_kdf_params(KdfParams::fast_for_tests());
        let _unlocked_from_fd = fd_cfg.unlock_root().unwrap();
    }

    let bad_pw_file = tmp.path().join("bad_pw.txt");
    fs::write(&bad_pw_file, b"secret\n").unwrap();
    fs::set_permissions(&bad_pw_file, fs::Permissions::from_mode(0o644)).unwrap();
    let bad_pw_cfg = Config::resolve_with_env(
        Overrides {
            data_dir: Some(tmp.path().join("bad_pw_data")),
            passphrase_file: Some(bad_pw_file),
            ..Overrides::default()
        },
        |_| None,
    )
    .unwrap();
    assert!(matches!(
        bad_pw_cfg.unlock_root(),
        Err(AppError::Store(StoreError::InsecurePermissions { .. }))
    ));
}

#[tokio::test]
async fn daemon_ipc() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("ipc_root");
    ensure_private_dir(&root).unwrap();

    // Seed a HaltedPendingRecovery vault C on disk before starting the daemon so we verify status & error mapping.
    let mk = Arc::new(
        MasterKey::derive_from_passphrase(
            b"test-daemon-passphrase",
            &MasterKey::load_or_create_salt(&root).unwrap(),
            KdfParams::fast_for_tests(),
        )
        .unwrap(),
    );
    let unlocked = conclave::UnlockedRoot::open(root.clone(), Arc::clone(&mk)).unwrap();
    let halt_wf = MockWalletFactory::new();
    let halt_tf = MockTransportFactory::new(TransportStatus::OfflineTorUnreachable);
    let halt_services = conclave::Services::new(
        unlocked,
        Network::Mainnet,
        TestClock::new(BASE_NOW_MS),
        halt_wf,
        halt_tf,
    );
    let halted_params = conclave_crypto::invite::InviteParams {
        version: 1,
        network: Network::Mainnet,
        threshold_m: 1,
        total_n: 1,
        room_seed: [0x99; 32],
        relay_urls: vec!["ws://127.0.0.1:7777".into()],
        name: Some("halted-vault".into()),
        airgap_only: false,
    };
    let mut halted_rt =
        conclave::VaultRuntime::create(halted_params, "carol".into(), halt_services)
            .await
            .unwrap();
    let halted_vault_id = halted_rt.vault_id();
    // Reserve PendingRpc at epoch 1 to simulate crash mid-signing/construct -> HaltedPendingRecovery on resume.
    halted_rt
        .coordinator()
        .store()
        .reserve_sign_once(1, [0x12; 32], [0x34; 32], BASE_NOW_MS)
        .unwrap();
    halted_rt.shutdown().await.unwrap();
    drop(halted_rt);

    let wf = MockWalletFactory::new();
    let tf = MockTransportFactory::new(TransportStatus::OfflineTorUnreachable);
    let clock = TestClock::new(BASE_NOW_MS);

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let cfg = test_config(&root);
    let wf_clone = wf.clone();
    let tf_clone = tf.clone();
    let server_handle = tokio::spawn(async move {
        daemon::serve_with_services(cfg, wf_clone, tf_clone, clock, shutdown_rx).await
    });

    wait_for_socket_ready(&root).await;
    let sock_path = daemon::daemon_socket_path(&root);

    // 1. Invalid IPC protocol version.
    let bad_ver_json = serde_json::json!({
        "version": IPC_PROTOCOL_VERSION + 99,
        "command": { "kind": "ping" }
    })
    .to_string();
    let mut bad_ver_frame = (bad_ver_json.len() as u32).to_be_bytes().to_vec();
    bad_ver_frame.extend_from_slice(bad_ver_json.as_bytes());
    let resp_bytes = send_raw_ipc_frame(&sock_path, &bad_ver_frame).await.unwrap();
    let err_env: ipc::IpcResponseEnvelope = serde_json::from_slice(&resp_bytes).unwrap();
    assert!(matches!(err_env.response, Response::Error(_)));

    // 2. Oversized request (> 1 MiB) is rejected cleanly without harming subsequent requests.
    let oversized_len = ((MAX_IPC_FRAME_BYTES + 1) as u32).to_be_bytes();
    let mut stream = UnixStream::connect(&sock_path).await.unwrap();
    stream.write_all(&oversized_len).await.unwrap();
    stream.flush().await.unwrap();
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).await.is_ok() {
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.unwrap();
        let ov_env: ipc::IpcResponseEnvelope = serde_json::from_slice(&body).unwrap();
        assert!(matches!(ov_env.response, Response::Error(_)));
    }
    drop(stream);

    // 3. Truncated JSON is rejected cleanly without harming subsequent requests.
    let truncated_payload = br#"{"version":1,"command":{"kind":"#;
    let mut trunc_frame = (truncated_payload.len() as u32).to_be_bytes().to_vec();
    trunc_frame.extend_from_slice(truncated_payload);
    let trunc_resp = send_raw_ipc_frame(&sock_path, &trunc_frame).await.unwrap();
    let trunc_env: ipc::IpcResponseEnvelope = serde_json::from_slice(&trunc_resp).unwrap();
    assert!(matches!(trunc_env.response, Response::Error(_)));

    // Verify daemon remained healthy after invalid frames.
    assert!(matches!(
        ipc::request(&root, Request::Ping).await.unwrap(),
        Response::Pong(_)
    ));

    // 4. Status exposes TransportStatus::OfflineTorUnreachable and HaltedPendingRecovery.
    let halted_status = match ipc::request(
        &root,
        Request::Status {
            vault_id: halted_vault_id,
            verify_roster: false,
        },
    )
    .await
    .unwrap()
    {
        Response::Status(st) => st,
        other => panic!("unexpected status response: {other:?}"),
    };
    assert_eq!(
        halted_status.transport_status,
        TransportStatusSummary::OfflineTorUnreachable
    );
    assert!(halted_status.halted_pending_recovery);

    let halted_propose = ipc::request(
        &root,
        Request::Propose {
            vault_id: halted_vault_id,
            destinations: vec![(TEST_DEST_ADDR.into(), 1_000_000_000_000)],
            memo: Vec::new(),
        },
    )
    .await
    .unwrap();
    match halted_propose {
        Response::Error(err) => {
            assert_eq!(err.category, ErrorCategory::PreconditionNotReady);
            assert_eq!(err.category.exit_code(), 4);
        }
        other => panic!("expected PreconditionNotReady error, got {other:?}"),
    }

    // 5. Independent concurrent vault progress: Vault A blocks on wallet refresh, 2-of-2 Vault B completes Propose/Inspect/Cancel/Audit.
    let resp_b = ipc::request(
        &root,
        Request::Init {
            name: Some("vault-b".into()),
            threshold_m: 2,
            total_n: 2,
            network: Some(Network::Mainnet),
            alias: "bob".into(),
            relays: None,
            airgap_only: false,
        },
    )
    .await
    .unwrap();
    let (vault_b, invite_b) = match resp_b {
        Response::Initialized(info) => (info.vault_id, info.invite_uri),
        other => panic!("unexpected init B: {other:?}"),
    };

    // Spin up a peer VaultRuntime sharing the same MockBus to complete 2-of-2 KEX + initial sync with Vault B.
    let peer_tmp = TempDir::new().unwrap();
    let peer_root_dir = peer_tmp.path().join("peer_root");
    ensure_private_dir(&peer_root_dir).unwrap();
    let peer_mk = Arc::new(
        MasterKey::derive_from_passphrase(
            b"peer-passphrase",
            &MasterKey::load_or_create_salt(&peer_root_dir).unwrap(),
            KdfParams::fast_for_tests(),
        )
        .unwrap(),
    );
    let peer_unlocked = conclave::UnlockedRoot::open(peer_root_dir, peer_mk).unwrap();
    let peer_services = conclave::Services::new(
        peer_unlocked,
        Network::Mainnet,
        TestClock::new(BASE_NOW_MS),
        wf.clone(),
        tf.clone(),
    );
    let peer_params = conclave_crypto::invite::InviteParams::parse_any(&invite_b).unwrap();
    let mut peer_rt = conclave::VaultRuntime::join(peer_params, "dave".into(), peer_services)
        .await
        .unwrap();
    let peer_task = tokio::spawn(async move {
        for i in 0..200u64 {
            let _ = peer_rt.pump(BASE_NOW_MS + i * 25).await;
            if matches!(
                peer_rt.state().phase,
                conclave_core::types::VaultPhase::Active {
                    substate: conclave_core::types::EpochSubState::Ready,
                    ..
                }
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        peer_rt
    });

    // Wait until daemon's Vault B reaches Active Ready.
    let mut vault_b_ready = false;
    let mut last_phase = None;
    for _ in 0..120 {
        if let Ok(Response::Status(st)) = ipc::request(
            &root,
            Request::Status {
                vault_id: vault_b,
                verify_roster: true,
            },
        )
        .await
        {
            if matches!(
                st.phase,
                VaultPhaseSummary::Active {
                    substate: ipc::EpochSubStateSummary::Ready,
                    ..
                }
            ) {
                vault_b_ready = true;
                break;
            }
            last_phase = Some((st.phase, st.last_wallet_error, st.last_transport_error, st.synced_peers_count));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(vault_b_ready, "Vault B did not reach Active Ready; last={last_phase:?}");
    let mut peer_rt = peer_task.await.unwrap();
    peer_rt.shutdown().await.unwrap();

    // Arm blocker on Vault A2's next refresh (triggered by Request::Sync).
    let gate = Arc::new(Notify::new());
    let blocked = Arc::new(AtomicBool::new(false));
    let blocker_params_seed = [0x55; 32];
    let blocker_vault_id =
        conclave_crypto::identity::RoomBootstrapSecrets::from_seed(blocker_params_seed).vault_id();
    wf.set_refresh_blocker(blocker_vault_id, Arc::clone(&gate), Arc::clone(&blocked));
    let blocked_invite = conclave_crypto::invite::InviteParams {
        version: 1,
        network: Network::Mainnet,
        threshold_m: 1,
        total_n: 1,
        room_seed: blocker_params_seed,
        relay_urls: vec!["ws://127.0.0.1:7777".into()],
        name: Some("blocked-vault".into()),
        airgap_only: false,
    }
    .to_uri()
    .unwrap();
    let joined_blocked = ipc::request(
        &root,
        Request::Join {
            invite: blocked_invite,
            alias: "alice-blocked".into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(joined_blocked, Response::Joined(_)));

    // Arm Vault A2's refresh barrier and issue Sync in the background.
    blocked.store(true, Ordering::SeqCst);
    let root_clone = root.clone();
    let sync_a_task = tokio::spawn(async move {
        ipc::request(
            &root_clone,
            Request::Sync {
                vault_id: blocker_vault_id,
                wait: false,
            },
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // While Vault A2 is blocked inside its actor, Vault B MUST make immediate progress!
    let prop_b = ipc::request(
        &root,
        Request::Propose {
            vault_id: vault_b,
            destinations: vec![(TEST_DEST_ADDR.into(), 1_000_000_000_000)],
            memo: b"conclave-test".to_vec(),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(prop_b, Response::ProposalCreated(_)),
        "expected ProposalCreated, got {prop_b:?}"
    );

    let insp_b = ipc::request(
        &root,
        Request::Inspect {
            vault_id: vault_b,
            proposal_id: None,
        },
    )
    .await
    .unwrap();
    let proposal_id = match insp_b {
        Response::Inspected(info) => {
            assert!(info.verified_locally);
            assert_eq!(info.recipients, vec![(TEST_DEST_ADDR.into(), 1_000_000_000_000)]);
            info.proposal_id
        }
        other => panic!("unexpected inspect response: {other:?}"),
    };

    let cancel_b = ipc::request(
        &root,
        Request::Cancel {
            vault_id: vault_b,
            proposal_id: Some(proposal_id),
        },
    )
    .await
    .unwrap();
    assert!(matches!(cancel_b, Response::Cancelled(_)));

    // Exercise List, Approve (empty epoch precondition), Reject (empty epoch precondition), and Sweep.
    let list_resp = ipc::request(&root, Request::List).await.unwrap();
    assert!(matches!(
        list_resp,
        Response::VaultList { ref vaults } if vaults.len() == 3
    ));
    assert!(matches!(
        ipc::request(
            &root,
            Request::Approve {
                vault_id: vault_b,
                proposal_id: None,
            },
        )
        .await
        .unwrap(),
        Response::Error(err) if err.category == ErrorCategory::PreconditionNotReady
    ));
    assert!(matches!(
        ipc::request(
            &root,
            Request::Reject {
                vault_id: vault_b,
                proposal_id: None,
                reason: "nope".into(),
            },
        )
        .await
        .unwrap(),
        Response::Error(err) if err.category == ErrorCategory::PreconditionNotReady
    ));
    assert!(matches!(
        ipc::request(
            &root,
            Request::Sweep {
                vault_id: vault_b,
                address: TEST_DEST_ADDR.into(),
                memo: Vec::new(),
            },
        )
        .await
        .unwrap(),
        Response::Error(err) if err.category == ErrorCategory::PreconditionNotReady
    ));

    let audit_b = ipc::request(&root, Request::Audit { vault_id: vault_b })
        .await
        .unwrap();
    assert!(matches!(
        audit_b,
        Response::AuditLog(ref rep) if rep.chain_valid && !rep.entries.is_empty()
    ));

    // Confirm Vault A2 is still waiting on the barrier, then release it and verify it completes.
    assert!(!sync_a_task.is_finished());
    blocked.store(false, Ordering::SeqCst);
    gate.notify_waiters();
    let sync_a_res = tokio::time::timeout(Duration::from_secs(5), sync_a_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(sync_a_res, Response::Synced(_)));

    // Clean exit.
    shutdown_tx.send(()).unwrap();
    server_handle.await.unwrap().unwrap();
    assert!(!sock_path.exists());
}
