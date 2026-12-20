use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use conclave::config::{Config, Overrides, UnlockSource};
use conclave::daemon;
use conclave::{
    AppError, Clock, TransportFactory, VaultTransport, VaultWalletBackend, WalletCapabilities,
    WalletFactory,
};
use conclave_core::types::{Network, VaultId, VerifiedTransferSummary};
use conclave_store::at_rest::{KdfParams, MasterKey, ensure_private_dir};
use conclave_transport::giftwrap::MailboxKeys;
use conclave_transport::tor::TransportStatus;
use conclave_transport::traits::{
    InboundEnvelope, InboundStream, MailboxSubscription, OutboundEnvelope, PublishReceipt,
    Transport, TransportError,
};
use conclave_wallet::backend::{
    KexStepOutput, MultisigStatus, SigningTopology, WalletBackend, WalletError,
};
use conclave_wallet::verifier::VerificationFailure;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tiny_keccak::{Hasher, Keccak};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

const BASE_NOW_MS: u64 = 1_700_000_000_000;
const MAINNET_VAULT_ADDR: &str = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
const MAINNET_DEST_ADDR_1: &str = "48edfHu7V9Z84YzzMa6fUueoELZ9ZRXq9VetWzYGzKt52XU5xvqgzYnDK9URnRoJMk1j8nLwEVsaSWJ4fhdUyZijBGUicoD";
const MAINNET_DEST_ADDR_2: &str = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

fn encode_monero_base58_address(prefix: u8, spend_seed: u8, view_seed: u8) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const BLOCK_ENCODED_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

    let mut data = Vec::with_capacity(69);
    data.push(prefix);
    data.extend_from_slice(&[spend_seed; 32]);
    data.extend_from_slice(&[view_seed; 32]);

    let mut keccak = Keccak::v256();
    keccak.update(&data);
    let mut hash = [0u8; 32];
    keccak.finalize(&mut hash);
    data.extend_from_slice(&hash[..4]);

    let mut out = String::new();
    for chunk in data.chunks(8) {
        let out_len = BLOCK_ENCODED_SIZES[chunk.len()];
        let mut num = 0u128;
        for &b in chunk {
            num = (num << 8) | u128::from(b);
        }
        let mut chars = vec!['1'; out_len];
        for i in (0..out_len).rev() {
            let rem = (num % 58) as usize;
            num /= 58;
            chars[i] = ALPHABET[rem] as char;
        }
        out.extend(chars);
    }
    out
}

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

    fn advance_ms(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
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

#[derive(Debug, Clone, Default)]
struct MockBus {
    paused: Arc<Mutex<Option<Vec<InboundEnvelope>>>>,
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
        if let Some(queue) = self.paused.lock().unwrap().as_mut() {
            queue.push(inbound);
        } else {
            self.deliver(inbound);
        }
        PublishReceipt {
            outer_event_id: outer_id,
            acked_relays: 1,
        }
    }

    fn deliver(&self, inbound: InboundEnvelope) {
        self.history.lock().unwrap().push(inbound.clone());
        if let Some(senders) = self.subscribers.lock().unwrap().get(&inbound.recipient_nostr_pk) {
            for tx in senders {
                let _ = tx.try_send(inbound.clone());
            }
        }
    }

    fn subscribe(&self, keys: Vec<MailboxSubscription>) -> InboundStream {
        let (tx, rx) = mpsc::channel(128);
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
struct MockTransport {
    bus: MockBus,
    fail_publish: Arc<AtomicBool>,
}

impl Transport for MockTransport {
    async fn subscribe_mailboxes(
        &self,
        keys: Vec<MailboxSubscription>,
    ) -> Result<InboundStream, TransportError> {
        Ok(self.bus.subscribe(keys))
    }

    async fn publish(&self, envelope: OutboundEnvelope) -> Result<PublishReceipt, TransportError> {
        if self.fail_publish.load(Ordering::SeqCst) {
            return Err(TransportError::TorUnreachable(
                "tor socks5 proxy unreachable".into(),
            ));
        }
        Ok(self.bus.publish_env(envelope))
    }
}

impl VaultTransport for MockTransport {
    fn status(&self) -> TransportStatus {
        if self.fail_publish.load(Ordering::SeqCst) {
            TransportStatus::OfflineTorUnreachable
        } else {
            TransportStatus::Online
        }
    }
}

#[derive(Debug, Clone)]
struct MockTransportFactory {
    bus: MockBus,
    fail_publish: Arc<AtomicBool>,
}

impl MockTransportFactory {
    fn new(bus: MockBus) -> Self {
        Self {
            bus,
            fail_publish: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl TransportFactory for MockTransportFactory {
    type Transport = MockTransport;

    async fn create_transport(
        &self,
        _vault_id: &VaultId,
        _relays: &[String],
        _mailbox_keys: MailboxKeys,
    ) -> Result<Self::Transport, AppError> {
        if self.fail_publish.load(Ordering::SeqCst) {
            return Err(AppError::Transport(TransportError::TorUnreachable(
                "tor socks5 proxy unreachable".into(),
            )));
        }
        Ok(MockTransport {
            bus: self.bus.clone(),
            fail_publish: Arc::clone(&self.fail_publish),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DescribeTamperMode {
    None,
    TamperRecipient,
    #[cfg(feature="web")]
    Change,
    #[cfg(feature="web")]
    Unlock,
}

#[derive(Debug)]
struct MockWalletControl {
    vault_address: String,
    height: u64,
    balance: u64,
    unlocked_balance: u64,
    next_nonce: u64,
    threshold: u16,
    total: u16,
    member_seat: usize,
    tamper_mode: DescribeTamperMode,
    sweep_foreign_change: bool,
    sweep_multiple_desc: bool,
}

#[derive(Debug, Clone)]
struct MockWallet {
    inner: Arc<Mutex<MockWalletControl>>,
}

impl MockWallet {
    fn new(vault_address: String, threshold: u16, total: u16, member_seat: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockWalletControl {
                vault_address,
                height: 100,
                balance: 10_000_000_000_000,
                unlocked_balance: 10_000_000_000_000,
                next_nonce: 1,
                threshold,
                total,
                member_seat,
                tamper_mode: DescribeTamperMode::None,
                sweep_foreign_change: false,
                sweep_multiple_desc: false,
            })),
        }
    }
}

impl WalletBackend for MockWallet {
    fn signing_topology(&self) -> SigningTopology {
        SigningTopology::SequentialBaton
    }

    async fn create_or_open_vault_wallet(&self, _vault_id: &[u8; 32]) -> Result<(), WalletError> {
        Ok(())
    }

    async fn multisig_status(&self) -> Result<MultisigStatus, WalletError> {
        let g = self.inner.lock().unwrap();
        Ok(MultisigStatus {
            is_multisig: true,
            kex_is_done: true,
            ready: true,
            threshold: g.threshold,
            total: g.total,
        })
    }

    async fn primary_address(&self) -> Result<String, WalletError> {
        Ok(self.inner.lock().unwrap().vault_address.clone())
    }

    async fn balance(&self) -> Result<(u64, u64), WalletError> {
        let g = self.inner.lock().unwrap();
        Ok((g.balance, g.unlocked_balance))
    }

    #[cfg(feature = "web")]
    async fn hybrid_output_view(&self) -> Result<([u8;32],u64), WalletError> {
        Ok(([7;32],1))
    }

    async fn refresh(&self) -> Result<u64, WalletError> {
        Ok(self.inner.lock().unwrap().height)
    }

    async fn prepare_multisig(&self) -> Result<String, WalletError> {
        let seat = self.inner.lock().unwrap().member_seat;
        Ok(format!("MultisigV1_r1_{seat}"))
    }

    async fn make_multisig(
        &self,
        threshold: u16,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        let total = u16::try_from(peer_infos.len() + 1).unwrap_or(1);
        let g = self.inner.lock().unwrap();
        if total == 1 {
            Ok(KexStepOutput {
                address: Some(g.vault_address.clone()),
                next_multisig_info: None,
                status: MultisigStatus {
                    is_multisig: true,
                    kex_is_done: true,
                    ready: true,
                    threshold,
                    total,
                },
            })
        } else {
            Ok(KexStepOutput {
                address: None,
                next_multisig_info: Some(format!("MultisigV1_r2_{}", g.member_seat)),
                status: MultisigStatus {
                    is_multisig: true,
                    kex_is_done: false,
                    ready: false,
                    threshold,
                    total,
                },
            })
        }
    }

    async fn exchange_multisig_keys(
        &self,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        let total = u16::try_from(peer_infos.len() + 1).unwrap_or(1);
        let g = self.inner.lock().unwrap();
        Ok(KexStepOutput {
            address: Some(g.vault_address.clone()),
            next_multisig_info: None,
            status: MultisigStatus {
                is_multisig: true,
                kex_is_done: true,
                ready: true,
                threshold: g.threshold,
                total,
            },
        })
    }

    async fn export_sync_info(&self) -> Result<String, WalletError> {
        let seat = self.inner.lock().unwrap().member_seat;
        Ok(format!("sync_info_seat_{seat}"))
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
        let send_total: u64 = destinations.iter().try_fold(0u64, |acc, (_, a)| acc.checked_add(*a)).ok_or(
            WalletError::InvalidState("overflow".into()),
        )?;
        let needed = send_total.saturating_add(fee);
        let change_amount = g
            .unlocked_balance
            .checked_sub(needed)
            .ok_or(WalletError::InsufficientUnlockedBalance {
                needed,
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
            signers: vec![g.member_seat],
            tx_hashes: vec![format!("txhash_{}", g.next_nonce)],
        };
        g.next_nonce += 1;
        Ok(hex::encode(serde_json::to_vec(&tx).unwrap()))
    }

    async fn sweep(&self, address: &str) -> Result<String, WalletError> {
        let mut g = self.inner.lock().unwrap();
        let fee = 10_000_000u64;
        if g.unlocked_balance <= fee {
            return Err(WalletError::InsufficientUnlockedBalance {
                needed: fee + 1,
                available: g.unlocked_balance,
            });
        }
        let amount_in = g.unlocked_balance;
        let mut change_amount = 0u64;
        let mut change_address = String::new();
        let mut swept_amount = amount_in - fee;

        if g.sweep_foreign_change {
            change_amount = 1_000;
            swept_amount -= change_amount;
            change_address = MAINNET_DEST_ADDR_1.to_string();
        }

        let summary = VerifiedTransferSummary {
            recipients: vec![(address.to_string(), swept_amount)],
            change_address,
            change_amount,
            fee,
            unlock_time: 0,
            amount_in,
            dummy_outputs: 0,
            payment_id: String::new(),
        };
        let txs = if g.sweep_multiple_desc {
            vec![summary.clone(), summary]
        } else {
            vec![summary]
        };

        let tx = MockTxSet {
            epoch: 1,
            nonce: g.next_nonce,
            txs,
            signers: vec![g.member_seat],
            tx_hashes: vec![format!("sweep_txhash_{}", g.next_nonce)],
        };
        g.next_nonce += 1;
        Ok(hex::encode(serde_json::to_vec(&tx).unwrap()))
    }

    async fn describe_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<VerifiedTransferSummary, WalletError> {
        let bytes = hex::decode(multisig_txset_hex)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        let tx: MockTxSet = serde_json::from_slice(&bytes)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        if tx.txs.len() != 1 {
            return Err(WalletError::Verification(
                VerificationFailure::BatchCountNotOne(tx.txs.len()),
            ));
        }
        let mut summary = tx.txs[0].clone();
        let tamper_mode = self.inner.lock().unwrap().tamper_mode;
        match tamper_mode {
            DescribeTamperMode::None => {}
            #[cfg(feature="web")]
            DescribeTamperMode::Change => summary.change_address = MAINNET_DEST_ADDR_1.into(),
            #[cfg(feature="web")]
            DescribeTamperMode::Unlock => summary.unlock_time = 1,
            DescribeTamperMode::TamperRecipient => {
                if let Some(first) = summary.recipients.first_mut() {
                    first.0 = encode_monero_base58_address(18, 0x99, 0x88);
                }
            }
        }
        Ok(summary)
    }

    async fn sign_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<(String, Vec<String>), WalletError> {
        let bytes = hex::decode(multisig_txset_hex)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        let mut tx: MockTxSet = serde_json::from_slice(&bytes)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        let seat = self.inner.lock().unwrap().member_seat;
        tx.signers.push(seat);
        let hashes = tx.tx_hashes.clone();
        Ok((hex::encode(serde_json::to_vec(&tx).unwrap()), hashes))
    }

    async fn submit_multisig_tx(
        &self,
        signed_tx_data_hex: &str,
    ) -> Result<Vec<String>, WalletError> {
        let bytes = hex::decode(signed_tx_data_hex)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        let tx: MockTxSet = serde_json::from_slice(&bytes)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        Ok(tx.tx_hashes)
    }
}

impl VaultWalletBackend for MockWallet {
    async fn output_fingerprint(&self) -> Result<[u8; 32], WalletError> {
        let g = self.inner.lock().unwrap();
        Ok(*blake3::hash(&g.height.to_be_bytes()).as_bytes())
    }
}

#[derive(Clone)]
struct MockWalletFactory {
    wallet: MockWallet,
}

impl WalletFactory for MockWalletFactory {
    type Wallet = MockWallet;

    fn capabilities(&self) -> WalletCapabilities {
        WalletCapabilities::core_full()
    }

    async fn open_wallet(
        &self,
        _vault_id: &VaultId,
        _wallet_dir: &Path,
        _network: Network,
        _wallet_password: Zeroizing<String>,
    ) -> Result<Self::Wallet, AppError> {
        Ok(self.wallet.clone())
    }
}

fn make_test_config(root: &Path, network: Network) -> Config {
    let salt = MasterKey::load_or_create_salt(root).unwrap();
    let master_key = Arc::new(
        MasterKey::derive_from_passphrase(b"test-passphrase", &salt, KdfParams::fast_for_tests())
            .unwrap(),
    );
    Config::resolve_with_env(
        Overrides {
            data_dir: Some(root.to_path_buf()),
            network: Some(network.as_str().into()),
            tor_mode: Some("disabled".into()),
            relays: Some(vec!["ws://127.0.0.1:7777".into()]),
            ..Overrides::default()
        },
        |_| None,
    )
    .unwrap()
    .with_unlock(UnlockSource::MasterKey(master_key))
    .with_kdf_params(KdfParams::fast_for_tests())
}

struct DaemonHandle {
    _temp: TempDir,
    data_dir: std::path::PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<Result<(), AppError>>>,
}

impl DaemonHandle {
    async fn start(
        network: Network,
        wallet: MockWallet,
        transport_factory: MockTransportFactory,
    ) -> Self {
        Self::start_with_clock(
            network,
            wallet,
            transport_factory,
            TestClock::new(BASE_NOW_MS),
        )
        .await
    }

    async fn start_with_clock(
        network: Network,
        wallet: MockWallet,
        transport_factory: MockTransportFactory,
        clock: TestClock,
    ) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join("data");
        ensure_private_dir(&data_dir).unwrap();
        let cfg = make_test_config(&data_dir, network);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let join = tokio::spawn(daemon::serve_with_services(
            cfg,
            MockWalletFactory { wallet },
            transport_factory,
            clock,
            shutdown_rx,
        ));
        let sock = daemon::daemon_socket_path(&data_dir);
        for _ in 0..200 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(sock.exists(), "daemon.sock did not appear");
        Self {
            _temp: temp,
            data_dir,
            shutdown_tx: Some(shutdown_tx),
            join: Some(join),
        }
    }

    fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.await;
        }
    }
}
