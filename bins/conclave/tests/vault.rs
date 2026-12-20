#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use conclave::{
    AppError, Clock, CoordinatorConfig, NostrTransportFactory, Services, UnlockedRoot,
    VaultRuntime, VaultWalletBackend, WalletCapabilities, WalletFactory,
};
use conclave_core::types::{
    EpochSubState, FramePayload, Network, UnsignedConclaveFrame, UserCommand, VaultConfig, VaultId,
    VaultPhase, VerifiedTransferSummary,
};
use conclave_crypto::frame::{seal_frame, sign_frame};
use conclave_crypto::identity::{MemberIdentity, RoomBootstrapSecrets};
use conclave_crypto::invite::InviteParams;
use conclave_store::at_rest::{KdfParams, MasterKey};
use conclave_transport::chunks::wrap_frame_for_limit;
use conclave_transport::giftwrap::{MailboxKeys, WrapOptions};
use conclave_transport::nostr_mailbox::NostrTransport;
use conclave_transport::tor::{RoutePolicy, TransportStatus};
use conclave_wallet::backend::{
    KexStepOutput, MultisigStatus, SigningTopology, WalletBackend, WalletError,
};
use conclave_wallet::verifier::VerificationFailure;
use futures_util::{SinkExt as _, StreamExt as _};
use nostr::event::Event;
use nostr::message::{ClientMessage, RelayMessage};
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, broadcast};
use tokio_tungstenite::tungstenite::Message;
use url::Url;
use zeroize::Zeroizing;

const BASE_NOW_MS: u64 = 1_700_000_000_000;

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

    fn set(&self, ms: u64) {
        self.now_ms.store(ms, Ordering::SeqCst);
    }

    fn get(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.get()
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

#[derive(Debug)]
struct MockWalletState {
    id: usize,
    threshold: u16,
    total: u16,
    vault_address: String,
    kex_round: u8,
    ready: bool,
    height: u64,
    balance: u64,
    unlocked_balance: u64,
    outputs: Vec<(u64, String, u64)>,
    next_nonce: u64,
    export_payload_pad_bytes: usize,
    export_calls: usize,
    import_calls: usize,
    submitted_txs: Vec<(String, Vec<String>)>,
    last_password: Option<String>,
    fail_next_export: bool,
}

#[derive(Debug, Clone)]
struct MockVaultWallet {
    inner: Arc<Mutex<MockWalletState>>,
}

impl MockVaultWallet {
    fn new(id: usize, threshold: u16, total: u16, vault_address: String) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockWalletState {
                id,
                threshold,
                total,
                vault_address,
                kex_round: 0,
                ready: false,
                height: 100,
                balance: 10_000_000_000_000,
                unlocked_balance: 10_000_000_000_000,
                outputs: vec![(0, "init_tx".into(), 10_000_000_000_000)],
                next_nonce: 1,
                export_payload_pad_bytes: 0,
                export_calls: 0,
                import_calls: 0,
                submitted_txs: Vec::new(),
                last_password: None,
                fail_next_export: false,
            })),
        }
    }

    fn set_fail_next_export(&self, fail: bool) {
        self.inner.lock().unwrap().fail_next_export = fail;
    }

    fn add_output_at_same_height(&self, tx_hash: &str, amount: u64) {
        let mut g = self.inner.lock().unwrap();
        let idx = g.outputs.len() as u64;
        g.outputs.push((idx, tx_hash.to_string(), amount));
        g.balance = g.balance.saturating_add(amount);
        g.unlocked_balance = g.unlocked_balance.saturating_add(amount);
    }

    fn set_export_pad_bytes(&self, pad: usize) {
        self.inner.lock().unwrap().export_payload_pad_bytes = pad;
    }

    fn export_calls(&self) -> usize {
        self.inner.lock().unwrap().export_calls
    }

    fn import_calls(&self) -> usize {
        self.inner.lock().unwrap().import_calls
    }

    fn submitted_count(&self) -> usize {
        self.inner.lock().unwrap().submitted_txs.len()
    }

    fn last_password(&self) -> Option<String> {
        self.inner.lock().unwrap().last_password.clone()
    }
}

impl WalletBackend for MockVaultWallet {
    fn signing_topology(&self) -> SigningTopology {
        SigningTopology::SequentialBaton
    }

    async fn create_or_open_vault_wallet(&self, _vault_id: &[u8; 32]) -> Result<(), WalletError> {
        Ok(())
    }

    async fn multisig_status(&self) -> Result<MultisigStatus, WalletError> {
        let g = self.inner.lock().unwrap();
        Ok(MultisigStatus {
            is_multisig: g.kex_round >= 2,
            kex_is_done: g.ready,
            ready: g.ready,
            threshold: if g.kex_round >= 2 { g.threshold } else { 0 },
            total: if g.kex_round >= 2 { g.total } else { 0 },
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
        Ok(self.inner.lock().unwrap().height)
    }

    async fn prepare_multisig(&self) -> Result<String, WalletError> {
        let mut g = self.inner.lock().unwrap();
        g.kex_round = 1;
        Ok(format!("MultisigV1:id={}:r=1", g.id))
    }

    async fn make_multisig(
        &self,
        threshold: u16,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        let mut g = self.inner.lock().unwrap();
        if peer_infos.len() + 1 != usize::from(g.total) {
            return Err(WalletError::InvalidState("peer count mismatch".into()));
        }
        for info in peer_infos {
            if !info.starts_with("MultisigV1:id=") || !info.ends_with(":r=1") {
                return Err(WalletError::InvalidResponse(format!(
                    "unexpected round-1 KEX info: {info}"
                )));
            }
        }
        g.kex_round = 2;
        let terminal_round = u8::try_from(g.total.saturating_sub(g.threshold) + 2).unwrap_or(2);
        let ready = g.kex_round >= terminal_round;
        g.ready = ready;
        Ok(KexStepOutput {
            address: if ready {
                Some(g.vault_address.clone())
            } else {
                None
            },
            next_multisig_info: if ready {
                None
            } else {
                Some(format!("MultisigxV2:id={}:r=2", g.id))
            },
            status: MultisigStatus {
                is_multisig: true,
                kex_is_done: ready,
                ready,
                threshold,
                total: g.total,
            },
        })
    }

    async fn exchange_multisig_keys(
        &self,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        let mut g = self.inner.lock().unwrap();
        if peer_infos.len() + 1 != usize::from(g.total) {
            return Err(WalletError::InvalidState("peer count mismatch".into()));
        }
        for info in peer_infos {
            if !info.starts_with("MultisigxV2:id=") {
                return Err(WalletError::InvalidResponse(format!(
                    "unexpected round-2+ KEX info: {info}"
                )));
            }
        }
        g.kex_round = g.kex_round.saturating_add(1);
        let terminal_round = u8::try_from(g.total.saturating_sub(g.threshold) + 2).unwrap_or(3);
        let ready = g.kex_round >= terminal_round;
        g.ready = ready;
        Ok(KexStepOutput {
            address: if ready {
                Some(g.vault_address.clone())
            } else {
                None
            },
            next_multisig_info: if ready {
                None
            } else {
                Some(format!("MultisigxV2:id={}:r={}", g.id, g.kex_round))
            },
            status: MultisigStatus {
                is_multisig: true,
                kex_is_done: ready,
                ready,
                threshold: g.threshold,
                total: g.total,
            },
        })
    }

    async fn export_sync_info(&self) -> Result<String, WalletError> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_next_export {
            g.fail_next_export = false;
            return Err(WalletError::Transport("simulated export RPC glitch".into()));
        }
        g.export_calls += 1;
        let mut s = format!("sync:{}:h={}:n={}", g.id, g.height, g.outputs.len());
        if g.export_payload_pad_bytes > 0 {
            s.push(':');
            s.extend(std::iter::repeat_n('a', g.export_payload_pad_bytes));
        }
        Ok(s)
    }

    async fn import_sync_info(&self, _peer_infos: &[String]) -> Result<u64, WalletError> {
        let mut g = self.inner.lock().unwrap();
        g.import_calls += 1;
        Ok(g.outputs.len() as u64)
    }

    async fn construct_multisig_tx(
        &self,
        destinations: &[(String, u64)],
        _subtract_fee_from: &[u32],
    ) -> Result<String, WalletError> {
        let mut g = self.inner.lock().unwrap();
        let nonce = g.next_nonce;
        g.next_nonce += 1;
        let total_send: u64 = destinations.iter().map(|(_, a)| *a).sum();
        let fee = 20_000_000u64;
        let amount_in = g.unlocked_balance;
        let change_amount = amount_in.saturating_sub(total_send + fee);
        let summary = VerifiedTransferSummary {
            recipients: destinations.to_vec(),
            change_address: g.vault_address.clone(),
            change_amount,
            fee,
            unlock_time: 0,
            amount_in,
            dummy_outputs: 0,
            payment_id: String::new(),
        };
        let txset = MockTxSet {
            epoch: nonce,
            nonce,
            txs: vec![summary],
            signers: vec![g.id],
            tx_hashes: vec![format!("tx_{}_{}", g.id, nonce)],
        };
        Ok(serde_json::to_string(&txset).unwrap())
    }

    async fn describe_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<VerifiedTransferSummary, WalletError> {
        let txset: MockTxSet = serde_json::from_str(multisig_txset_hex)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        if txset.txs.len() != 1 {
            return Err(WalletError::Verification(
                VerificationFailure::BatchCountNotOne(txset.txs.len()),
            ));
        }
        Ok(txset.txs[0].clone())
    }

    async fn sign_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<(String, Vec<String>), WalletError> {
        let g = self.inner.lock().unwrap();
        let mut txset: MockTxSet = serde_json::from_str(multisig_txset_hex)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        txset.signers.push(g.id);
        let hashes = txset.tx_hashes.clone();
        Ok((serde_json::to_string(&txset).unwrap(), hashes))
    }

    async fn submit_multisig_tx(
        &self,
        signed_tx_data_hex: &str,
    ) -> Result<Vec<String>, WalletError> {
        let mut g = self.inner.lock().unwrap();
        let txset: MockTxSet = serde_json::from_str(signed_tx_data_hex)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        if txset.signers.len() < usize::from(g.threshold) {
            return Err(WalletError::InvalidState("insufficient signers".into()));
        }
        let change_amount = txset.txs[0].change_amount;
        g.balance = change_amount;
        g.unlocked_balance = change_amount;
        let hashes = txset.tx_hashes.clone();
        g.submitted_txs
            .push((signed_tx_data_hex.to_string(), hashes.clone()));
        Ok(hashes)
    }
}

impl VaultWalletBackend for MockVaultWallet {
    async fn output_fingerprint(&self) -> Result<[u8; 32], WalletError> {
        let g = self.inner.lock().unwrap();
        let mut hasher = blake3::Hasher::new_derive_key("mock.output-fingerprint.v1");
        hasher.update(&(g.outputs.len() as u64).to_le_bytes());
        for (idx, tx_hash, amount) in &g.outputs {
            hasher.update(&idx.to_le_bytes());
            hasher.update(tx_hash.as_bytes());
            hasher.update(&amount.to_le_bytes());
        }
        Ok(*hasher.finalize().as_bytes())
    }
}

#[derive(Clone, Debug)]
struct MockWalletFactory {
    wallet: MockVaultWallet,
    capabilities: WalletCapabilities,
}

impl MockWalletFactory {
    fn new(wallet: MockVaultWallet) -> Self {
        Self {
            wallet,
            capabilities: WalletCapabilities::monero_v0_18(),
        }
    }

    fn with_capabilities(mut self, capabilities: WalletCapabilities) -> Self {
        self.capabilities = capabilities;
        self
    }
}

impl WalletFactory for MockWalletFactory {
    type Wallet = MockVaultWallet;

    fn capabilities(&self) -> WalletCapabilities {
        self.capabilities
    }

    async fn open_wallet(
        &self,
        _vault_id: &VaultId,
        _wallet_dir: &Path,
        _network: Network,
        wallet_password: Zeroizing<String>,
    ) -> Result<Self::Wallet, AppError> {
        let mut g = self.wallet.inner.lock().unwrap();
        if let Some(prev) = &g.last_password {
            assert_eq!(
                prev,
                wallet_password.as_str(),
                "wallet_password must stay identical across resume"
            );
        }
        assert_eq!(
            wallet_password.len(),
            64,
            "wallet password must be 32 random bytes encoded as 64 hex chars"
        );
        assert!(hex::decode(wallet_password.as_str()).is_ok());
        g.last_password = Some(wallet_password.to_string());
        Ok(self.wallet.clone())
    }
}

#[derive(Clone, Debug)]
enum PublishBehavior {
    Normal,
    RejectAll(String),
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
struct RecordedReq {
    p_tags: Vec<String>,
    since: Option<u64>,
}

#[derive(Clone, Debug)]
struct ConnScript {
    events: Vec<Event>,
    send_eose: bool,
    disconnect_after_events: Option<usize>,
}

#[derive(Clone)]
struct RelayBehavior {
    max_message_length: Option<usize>,
    publish: PublishBehavior,
    replay_plan: Arc<Mutex<Vec<ConnScript>>>,
    conn_counter: Arc<AtomicUsize>,
}

struct FakeRelay {
    url: Url,
    stored_events: Arc<Mutex<Vec<Event>>>,
    reqs: Arc<Mutex<Vec<RecordedReq>>>,
    closed_subs: Arc<AtomicUsize>,
    behavior: Arc<Mutex<RelayBehavior>>,
    live_tx: broadcast::Sender<Event>,
    eose_tx: broadcast::Sender<()>,
    shutdown: Arc<Notify>,
    _task: tokio::task::JoinHandle<()>,
}

impl FakeRelay {
    async fn start(max_message_length: Option<usize>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let url = Url::parse(&format!("ws://{addr}")).unwrap();

        let stored_events = Arc::new(Mutex::new(Vec::new()));
        let reqs = Arc::new(Mutex::new(Vec::new()));
        let closed_subs = Arc::new(AtomicUsize::new(0));
        let behavior = Arc::new(Mutex::new(RelayBehavior {
            max_message_length,
            publish: PublishBehavior::Normal,
            replay_plan: Arc::new(Mutex::new(Vec::new())),
            conn_counter: Arc::new(AtomicUsize::new(0)),
        }));
        let (live_tx, _) = broadcast::channel(512);
        let (eose_tx, _) = broadcast::channel(64);
        let shutdown = Arc::new(Notify::new());

        let stored_bg = Arc::clone(&stored_events);
        let reqs_bg = Arc::clone(&reqs);
        let closed_bg = Arc::clone(&closed_subs);
        let behavior_bg = Arc::clone(&behavior);
        let live_bg = live_tx.clone();
        let eose_bg = eose_tx.clone();
        let shutdown_bg = Arc::clone(&shutdown);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_bg.notified() => break,
                    accept_res = listener.accept() => {
                        let Ok((stream, _)) = accept_res else {
                            break;
                        };
                        let stored = Arc::clone(&stored_bg);
                        let reqs = Arc::clone(&reqs_bg);
                        let closed = Arc::clone(&closed_bg);
                        let behavior = Arc::clone(&behavior_bg);
                        let live_tx = live_bg.clone();
                        let eose_tx = eose_bg.clone();
                        tokio::spawn(async move {
                            handle_relay_conn(stream, stored, reqs, closed, behavior, live_tx, eose_tx).await;
                        });
                    }
                }
            }
        });

        Self {
            url,
            stored_events,
            reqs,
            closed_subs,
            behavior,
            live_tx,
            eose_tx,
            shutdown,
            _task: task,
        }
    }

    fn set_publish_behavior(&self, publish: PublishBehavior) {
        self.behavior.lock().unwrap().publish = publish;
    }

    fn set_scripts(&self, scripts: Vec<ConnScript>) {
        let guard = self.behavior.lock().unwrap();
        guard.conn_counter.store(0, Ordering::SeqCst);
        *guard.replay_plan.lock().unwrap() = scripts;
    }

    fn inject_event(&self, event: Event) {
        self.stored_events.lock().unwrap().push(event.clone());
        let _ = self.live_tx.send(event);
    }

    fn send_eose_to_subscribers(&self) {
        let _ = self.eose_tx.send(());
    }

    fn replay_stored_to_live(&self) {
        let events = self.stored_events.lock().unwrap().clone();
        for ev in events {
            let _ = self.live_tx.send(ev);
        }
    }

    fn stored_count(&self) -> usize {
        self.stored_events.lock().unwrap().len()
    }

    fn reqs(&self) -> Vec<RecordedReq> {
        self.reqs.lock().unwrap().clone()
    }

    fn closed_count(&self) -> usize {
        self.closed_subs.load(Ordering::SeqCst)
    }
}

impl Drop for FakeRelay {
    fn drop(&mut self) {
        self.shutdown.notify_waiters();
    }
}

fn event_matches_filter(ev: &Event, f: &nostr::filter::Filter) -> bool {
    let kind_ok = f
        .kinds
        .as_ref()
        .map(|ks| ks.contains(&ev.kind))
        .unwrap_or(true);
    let p_ok = f
        .generic_tags
        .iter()
        .find(|(t, _)| t.as_str() == "p")
        .map(|(_, pks)| {
            ev.tags.iter().any(|tag| {
                tag.kind() == "p" && tag.content().map(|c| pks.contains(c)).unwrap_or(false)
            })
        })
        .unwrap_or(true);
    let since_ok = f.since.map(|s| ev.created_at >= s).unwrap_or(true);
    kind_ok && p_ok && since_ok
}

async fn handle_relay_conn(
    mut stream: TcpStream,
    stored_events: Arc<Mutex<Vec<Event>>>,
    reqs: Arc<Mutex<Vec<RecordedReq>>>,
    closed_subs: Arc<AtomicUsize>,
    behavior: Arc<Mutex<RelayBehavior>>,
    live_tx: broadcast::Sender<Event>,
    eose_tx: broadcast::Sender<()>,
) {
    let mut peek_buf = [0u8; 2048];
    let n = match stream.peek(&mut peek_buf).await {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let head = String::from_utf8_lossy(&peek_buf[..n]).to_ascii_lowercase();

    if !head.contains("upgrade: websocket") {
        let max_len = behavior.lock().unwrap().max_message_length;
        let body = match max_len {
            Some(limit) => format!(r#"{{"limitation":{{"max_message_length":{limit}}}}}"#),
            None => "{}".to_string(),
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        return;
    }

    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };

    let mut live_rx = live_tx.subscribe();
    let mut eose_rx = eose_tx.subscribe();
    let mut subs: HashMap<nostr::message::SubscriptionId, Vec<nostr::filter::Filter>> =
        HashMap::new();
    let mut sent_ids: HashSet<[u8; 32]> = HashSet::new();

    loop {
        tokio::select! {
            eose_res = eose_rx.recv() => {
                if eose_res.is_ok() {
                    for sub_id in subs.keys() {
                        let eose = RelayMessage::eose(sub_id.clone());
                        if ws.send(Message::Text(eose.as_json().into())).await.is_err() {
                            return;
                        }
                    }
                }
            }
            live_res = live_rx.recv() => {
                if let Ok(ev) = live_res {
                    let ev_id = ev.id.to_bytes();
                    for (sub_id, filters) in &subs {
                        if filters.iter().any(|f| event_matches_filter(&ev, f)) {
                            sent_ids.insert(ev_id);
                            let msg = RelayMessage::event(sub_id.clone(), ev.clone());
                            if ws.send(Message::Text(msg.as_json().into())).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
            ws_msg = ws.next() => {
                let Some(Ok(msg)) = ws_msg else {
                    break;
                };
                let Message::Text(txt) = msg else {
                    if matches!(msg, Message::Close(_)) {
                        let _ = ws.close(None).await;
                        break;
                    }
                    continue;
                };
                let Ok(client_msg) = ClientMessage::from_json(txt.as_str()) else {
                    continue;
                };
                match client_msg {
                    ClientMessage::Event(event) => {
                        let event = event.into_owned();
                        let pub_mode = behavior.lock().unwrap().publish.clone();
                        match pub_mode {
                            PublishBehavior::Normal => {
                                let id = event.id;
                                {
                                    let mut guard = stored_events.lock().unwrap();
                                    if !guard.iter().any(|e| e.id == id) {
                                        guard.push(event.clone());
                                    }
                                }
                                let _ = live_tx.send(event);
                                let ok = RelayMessage::ok(id, true, "");
                                if ws.send(Message::Text(ok.as_json().into())).await.is_err() {
                                    break;
                                }
                            }
                            PublishBehavior::RejectAll(reason) => {
                                let ok = RelayMessage::ok(event.id, false, reason);
                                if ws.send(Message::Text(ok.as_json().into())).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    ClientMessage::Req { subscription_id, filters } => {
                        for filter in &filters {
                            let p_tags: Vec<String> = filter
                                .generic_tags
                                .iter()
                                .filter(|(tag, _)| tag.as_str() == "p")
                                .flat_map(|(_, vals)| vals.iter().cloned())
                                .collect();
                            reqs.lock().unwrap().push(RecordedReq {
                                p_tags,
                                since: filter.since.map(|t| t.as_secs()),
                            });
                        }
                        let owned_filters: Vec<nostr::filter::Filter> =
                            filters.into_iter().map(|c| c.into_owned()).collect();
                        let sub_id = subscription_id.into_owned();
                        subs.insert(sub_id.clone(), owned_filters.clone());

                        let script_opt = {
                            let guard = behavior.lock().unwrap();
                            let plan = guard.replay_plan.lock().unwrap();
                            if plan.is_empty() {
                                None
                            } else {
                                let c = guard.conn_counter.fetch_add(1, Ordering::SeqCst);
                                Some(plan.get(c).cloned().unwrap_or_else(|| plan.last().unwrap().clone()))
                            }
                        };

                        if let Some(script) = script_opt {
                            let mut sent = 0usize;
                            let mut dropped = false;
                            for ev in script.events {
                                if owned_filters.iter().any(|f| event_matches_filter(&ev, f)) {
                                    let msg = RelayMessage::event(sub_id.clone(), ev);
                                    if ws.send(Message::Text(msg.as_json().into())).await.is_err() {
                                        dropped = true;
                                        break;
                                    }
                                    sent += 1;
                                    if let Some(limit) = script.disconnect_after_events {
                                        if sent >= limit {
                                            dropped = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            if dropped {
                                let _ = ws.close(None).await;
                                break;
                            }
                            if script.send_eose {
                                let eose = RelayMessage::eose(sub_id);
                                let _ = ws.send(Message::Text(eose.as_json().into())).await;
                            }
                        } else {
                            let snapshot: Vec<Event> = stored_events
                                .lock()
                                .unwrap()
                                .iter()
                                .filter(|ev| owned_filters.iter().any(|f| event_matches_filter(ev, f)))
                                .cloned()
                                .collect();
                            for ev in snapshot {
                                sent_ids.insert(ev.id.to_bytes());
                                let msg = RelayMessage::event(sub_id.clone(), ev);
                                if ws.send(Message::Text(msg.as_json().into())).await.is_err() {
                                    return;
                                }
                            }
                            let eose = RelayMessage::eose(sub_id);
                            if ws.send(Message::Text(eose.as_json().into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    ClientMessage::Close(sub_id) => {
                        subs.remove(sub_id.as_ref());
                        closed_subs.fetch_add(1, Ordering::SeqCst);
                    }
                    _ => {}
                }
            }
        }
    }
}

fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn make_services(
    root: UnlockedRoot,
    network: Network,
    clock: TestClock,
    wallet: MockVaultWallet,
    quorum: usize,
) -> Services<MockWalletFactory, NostrTransportFactory, TestClock> {
    let wf = MockWalletFactory::new(wallet);
    let tf = NostrTransportFactory::new(RoutePolicy::disabled())
        .with_quorum(Some(quorum))
        .with_reconnect_backoff_ms(30)
        .with_publish_timeout(Duration::from_secs(2));
    Services::new(root, network, clock, wf, tf)
        .with_vault_config(VaultConfig {
            sync_collect_grace_ms: 0,
            ..VaultConfig::default()
        })
        .with_outbox_retry_backoff_ms(1_000, 10_000)
}

fn make_unlocked_root(data_dir: &Path, pass: &[u8]) -> UnlockedRoot {
    let salt = MasterKey::load_or_create_salt(data_dir).unwrap();
    let mk = Arc::new(
        MasterKey::derive_from_passphrase(pass, &salt, KdfParams::fast_for_tests()).unwrap(),
    );
    UnlockedRoot::open(data_dir.to_path_buf(), mk).unwrap()
}

async fn pump_all(
    nodes: &mut [VaultRuntime<MockVaultWallet, NostrTransport>],
    clock: &TestClock,
    rounds: usize,
) {
    for r in 0..rounds {
        let now = clock.get() + (r as u64) * 5;
        for node in nodes.iter_mut() {
            node.pump(now).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn vault_bootstrap() {
    let relay = FakeRelay::start(None).await;
    let clock = TestClock::new(BASE_NOW_MS);

    let seed = [0x24u8; 32];
    let bootstrap = RoomBootstrapSecrets::from_seed(seed);
    let vault_id = bootstrap.vault_id();
    let base_params = InviteParams {
        version: 1,
        network: Network::Stagenet,
        threshold_m: 2,
        total_n: 3,
        room_seed: seed,
        relay_urls: vec![relay.url.to_string()],
        name: Some("vault-bootstrap".into()),
        airgap_only: false,
    };

    // 1. Wrong network rejected BEFORE allocating vault directory.
    {
        let tmp = TempDir::new().unwrap();
        let root = make_unlocked_root(&tmp.path().join("data"), b"pw-wrong-net");
        let w = MockVaultWallet::new(0, 2, 3, "5VaultAddr".into());
        let services_mainnet =
            make_services(root.clone(), Network::Mainnet, clock.clone(), w.clone(), 1);
        let err = VaultRuntime::create(base_params.clone(), "alice".into(), services_mainnet)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::InvalidInput(_)));
        assert!(!root.vault_dir(&vault_id).exists());

        let services_mainnet_j = make_services(root.clone(), Network::Mainnet, clock.clone(), w, 1);
        let err_j = VaultRuntime::join(base_params.clone(), "bob".into(), services_mainnet_j)
            .await
            .unwrap_err();
        assert!(matches!(err_j, AppError::InvalidInput(_)));
        assert!(!root.vault_dir(&vault_id).exists());
    }

    // 2. Unsupported backend thresholds rejected BEFORE allocating vault directory.
    {
        let tmp = TempDir::new().unwrap();
        let root = make_unlocked_root(&tmp.path().join("data"), b"pw-thresh");
        let w = MockVaultWallet::new(0, 1, 1, "5VaultAddr".into());
        let one_of_one = InviteParams {
            threshold_m: 1,
            total_n: 1,
            ..base_params.clone()
        };
        let err = VaultRuntime::create(
            one_of_one,
            "solo".into(),
            make_services(root.clone(), Network::Stagenet, clock.clone(), w.clone(), 1),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            AppError::InvalidInput(_) | AppError::Wallet(WalletError::Unsupported(_))
        ));
        assert!(
            !root
                .vault_dir(&RoomBootstrapSecrets::from_seed(seed).vault_id())
                .exists()
        );

        // Custom backend cap (min_threshold=2, max_total=4) rejects 1/2 and 2/5.
        let custom_wf = MockWalletFactory::new(w).with_capabilities(WalletCapabilities {
            min_threshold_m: 2,
            min_total_n: 2,
            max_total_n: 4,
        });
        let tf = NostrTransportFactory::new(RoutePolicy::disabled()).with_quorum(Some(1));
        let services_custom = Services::new(
            root.clone(),
            Network::Stagenet,
            clock.clone(),
            custom_wf,
            tf,
        );
        let one_of_two = InviteParams {
            threshold_m: 1,
            total_n: 2,
            ..base_params.clone()
        };
        assert!(
            VaultRuntime::create(one_of_two, "a".into(), services_custom)
                .await
                .is_err()
        );
        assert!(!root.vault_dir(&vault_id).exists());
    }

    // 3. Also test explicit 0700/0600 permissions + encrypted at-rest files + both invite encodings + live pubkeys.
    let uri = base_params.to_uri().unwrap();
    let cv1 = base_params.to_bech32m().unwrap();
    let parsed_uri = InviteParams::parse_any(&uri).unwrap();
    let parsed_cv1 = InviteParams::parse_any(&cv1).unwrap();

    let dir0 = TempDir::new().unwrap();
    let dir1 = TempDir::new().unwrap();
    let dir2 = TempDir::new().unwrap();
    let root0 = make_unlocked_root(&dir0.path().join("data"), b"pass0");
    let root1 = make_unlocked_root(&dir1.path().join("data"), b"pass1");
    let root2 = make_unlocked_root(&dir2.path().join("data"), b"pass2");

    let addr = "5VaultSharedBootstrapAddr2of3".to_string();
    let w0 = MockVaultWallet::new(0, 2, 3, addr.clone());
    let w1 = MockVaultWallet::new(1, 2, 3, addr.clone());
    let w2 = MockVaultWallet::new(2, 2, 3, addr.clone());

    let mut n0 = VaultRuntime::create(
        base_params.clone(),
        "alice".into(),
        make_services(
            root0.clone(),
            Network::Stagenet,
            clock.clone(),
            w0.clone(),
            1,
        ),
    )
    .await
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let vdir = root0.vault_dir(&vault_id);
        assert_eq!(
            std::fs::metadata(&vdir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(vdir.join("state.redb"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(vdir.join("runtime.enc"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let raw_meta = std::fs::read(vdir.join("runtime.enc")).unwrap();
        assert!(
            !raw_meta
                .windows(relay.url.as_str().len())
                .any(|w| w == relay.url.as_str().as_bytes())
        );
    }
    let mut n1 = VaultRuntime::join(
        parsed_uri,
        "bob".into(),
        make_services(
            root1.clone(),
            Network::Stagenet,
            clock.clone(),
            w1.clone(),
            1,
        ),
    )
    .await
    .unwrap();

    // Live secp256k1 mailbox key != Milestone 0 placeholder.
    assert_eq!(
        n0.state().local_keys.nostr_pk,
        n0.coordinator().identity().nostr_pubkey().unwrap()
    );
    assert_ne!(
        n0.state().local_keys.nostr_pk,
        n0.coordinator().identity().nostr_pubkey_placeholder()
    );

    // Inject invalid JoinRequest (bad join_auth_mac), bad Ed25519 signature, and wrong vault_id to rendezvous mailbox.
    let rogue_id = MemberIdentity::from_master_secret([0x99; 32]);
    let rogue_pk = rogue_id.nostr_pubkey().unwrap();
    let bad_join_unsigned = UnsignedConclaveFrame {
        version: 1,
        vault_id,
        epoch: 0,
        seq_hint: 1,
        created_at_ms: clock.get(),
        sender_sig_pk: rogue_id.sig_verifying_key_bytes(),
        payload: FramePayload::JoinRequest {
            member_sig_pk: rogue_id.sig_verifying_key_bytes(),
            member_x25519_pk: rogue_id.x25519_public_bytes(),
            member_nostr_pk: rogue_pk,
            alias: "rogue".into(),
            join_auth_mac: [0xDE; 32],
        },
    };
    let bad_join_signed = sign_frame(bad_join_unsigned, &rogue_id.sig_signing_key()).unwrap();
    let mut rng = StdRng::seed_from_u64(999);
    let bad_join_sealed = seal_frame(&bad_join_signed, bootstrap.k_bootstrap(), &mut rng).unwrap();
    let rogue_mailbox = MailboxKeys::from_member_identity(&rogue_id).unwrap();
    for g in wrap_frame_for_limit(
        &rogue_mailbox,
        bootstrap.rendezvous_nostr_pk().unwrap(),
        &bad_join_sealed,
        1_048_576,
        current_unix_secs(),
        WrapOptions::default(),
    )
    .unwrap()
    {
        relay.inject_event(g.into_event());
    }

    let mut bad_sig_frame = bad_join_signed.clone();
    bad_sig_frame.signature.0[0] ^= 0xFF;
    let bad_sig_sealed = seal_frame(&bad_sig_frame, bootstrap.k_bootstrap(), &mut rng).unwrap();
    for g in wrap_frame_for_limit(
        &rogue_mailbox,
        bootstrap.rendezvous_nostr_pk().unwrap(),
        &bad_sig_sealed,
        1_048_576,
        current_unix_secs(),
        WrapOptions::default(),
    )
    .unwrap()
    {
        relay.inject_event(g.into_event());
    }

    let wrong_vid_unsigned = UnsignedConclaveFrame {
        version: 1,
        vault_id: [0xFE; 32],
        epoch: 0,
        seq_hint: 2,
        created_at_ms: clock.get() + 1,
        sender_sig_pk: rogue_id.sig_verifying_key_bytes(),
        payload: FramePayload::JoinRequest {
            member_sig_pk: rogue_id.sig_verifying_key_bytes(),
            member_x25519_pk: rogue_id.x25519_public_bytes(),
            member_nostr_pk: rogue_pk,
            alias: "rogue".into(),
            join_auth_mac: [0xDE; 32],
        },
    };
    let wrong_vid_signed = sign_frame(wrong_vid_unsigned, &rogue_id.sig_signing_key()).unwrap();
    let wrong_vid_sealed =
        seal_frame(&wrong_vid_signed, bootstrap.k_bootstrap(), &mut rng).unwrap();
    for g in wrap_frame_for_limit(
        &rogue_mailbox,
        bootstrap.rendezvous_nostr_pk().unwrap(),
        &wrong_vid_sealed,
        1_048_576,
        current_unix_secs(),
        WrapOptions::default(),
    )
    .unwrap()
    {
        relay.inject_event(g.into_event());
    }

    // Pump n0 and n1 so they absorb each other's JoinRequest and drop all rejected frames cleanly.
    tokio::time::sleep(Duration::from_millis(50)).await;
    n0.pump(clock.get() + 10).await.unwrap();
    n1.pump(clock.get() + 10).await.unwrap();
    assert_eq!(n0.state().join_candidates.len(), 2);
    assert!(
        !n0.state()
            .join_candidates
            .contains_key(&rogue_id.sig_verifying_key_bytes())
    );

    // Restart n0 BEFORE roster lock (while still in Joining).
    drop(n0);
    let mut n0 = VaultRuntime::resume(
        vault_id,
        make_services(
            root0.clone(),
            Network::Stagenet,
            clock.clone(),
            w0.clone(),
            1,
        ),
    )
    .await
    .unwrap();
    assert_eq!(n0.state().phase, VaultPhase::Joining);

    // Join n2 via Bech32m token (`cv1...`) while holding historical JoinRequests and EOSE back from n2
    // so n2 receives a genuine k_vault-encrypted KexPayload(1) while join_candidates.len() < total_n
    // and k_vault().is_none().
    relay.set_scripts(vec![ConnScript {
        events: vec![],
        send_eose: false,
        disconnect_after_events: None,
    }]);
    let mut n2 = VaultRuntime::join(
        parsed_cv1,
        "carol".into(),
        make_services(
            root2.clone(),
            Network::Stagenet,
            clock.clone(),
            w2.clone(),
            1,
        ),
    )
    .await
    .unwrap();
    let n2_pk = n2.state().local_keys.nostr_pk;

    // 4. n0 and n1 absorb n2's JoinRequest, derive k_vault, and emit RosterCommits.
    //    n2 pumps RosterCommits into pending_future_frames while still lacking n0/n1 JoinRequests.
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(15)).await;
        n0.pump(clock.get() + 20).await.unwrap();
        n1.pump(clock.get() + 20).await.unwrap();
    }
    assert_eq!(n0.state().phase, VaultPhase::RosterLocking);
    assert_eq!(n1.state().phase, VaultPhase::RosterLocking);
    assert!(n0.coordinator().k_vault().is_some());
    tokio::time::sleep(Duration::from_millis(30)).await;
    n2.pump(clock.get() + 22).await.unwrap();
    assert!(n2.state().join_candidates.len() < 3);
    assert!(n2.coordinator().k_vault().is_none());
    assert_eq!(
        n2.coordinator().transport().uncommitted_deliveries(n2_pk),
        0
    );

    // Inject n0's genuine round-1 KexPayload(1) sealed under k_vault to n2's personal mailbox BEFORE
    // n2 has k_vault or EOSE, then fire EOSE and pump n2.
    let n0_round1_info = w0.prepare_multisig().await.unwrap();
    assert_eq!(n0_round1_info, "MultisigV1:id=0:r=1");
    let early_kex_unsigned = UnsignedConclaveFrame {
        version: 1,
        vault_id,
        epoch: 0,
        seq_hint: 55,
        created_at_ms: clock.get() + 25,
        sender_sig_pk: n0.coordinator().identity().sig_verifying_key_bytes(),
        payload: FramePayload::KexPayload {
            round: 1,
            multisig_info: n0_round1_info.clone(),
        },
    };
    let early_kex_signed = sign_frame(
        early_kex_unsigned,
        &n0.coordinator().identity().sig_signing_key(),
    )
    .unwrap();
    let early_kex_sealed = seal_frame(
        &early_kex_signed,
        &n0.coordinator().k_vault().unwrap(),
        &mut rng,
    )
    .unwrap();
    let n0_mb = MailboxKeys::from_member_identity(n0.coordinator().identity()).unwrap();
    for g in wrap_frame_for_limit(
        &n0_mb,
        n2_pk,
        &early_kex_sealed,
        1_048_576,
        current_unix_secs(),
        WrapOptions::default(),
    )
    .unwrap()
    {
        relay.inject_event(g.into_event());
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while n2.coordinator().transport().uncommitted_deliveries(n2_pk) < 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for early KexPayload(1) to arrive at n2 transport"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    relay.send_eose_to_subscribers();
    tokio::time::sleep(Duration::from_millis(30)).await;

    n2.pump(clock.get() + 25).await.unwrap();
    // MUST still be awaiting k_vault: pending_unseal buffered it, uncommitted delivery + EOSE watermark withheld!
    assert!(n2.state().join_candidates.len() < 3);
    assert!(n2.coordinator().k_vault().is_none());
    assert_eq!(n2.pending_unseal_len(), 1);
    assert_eq!(
        n2.coordinator().transport().uncommitted_deliveries(n2_pk),
        1
    );
    assert_eq!(
        n2.coordinator()
            .transport()
            .durable_watermark(relay.url.as_str(), n2_pk),
        None
    );
    assert_eq!(
        n2.coordinator()
            .store()
            .watermark(relay.url.as_str(), n2_pk)
            .unwrap(),
        None
    );

    // Deliver the remaining JoinRequests to n2 and pump -> n2 derives k_vault, replays
    // pending_unseal, confirms delivery, unlocks watermark, and installs n0's real round-1 info!
    relay.set_scripts(vec![]);
    relay.replay_stored_to_live();
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(15)).await;
        n2.pump(clock.get() + 28).await.unwrap();
        if n2.coordinator().k_vault().is_some() {
            break;
        }
    }
    assert!(n2.coordinator().k_vault().is_some());
    assert_eq!(n2.pending_unseal_len(), 0);
    assert_eq!(
        n2.coordinator().transport().uncommitted_deliveries(n2_pk),
        0
    );
    assert!(
        n2.coordinator()
            .store()
            .watermark(relay.url.as_str(), n2_pk)
            .unwrap()
            .is_some(),
        "withheld watermark must commit once pending_unseal replays"
    );
    let n0_sig_pk = n0.coordinator().identity().sig_verifying_key_bytes();
    let n0_idx = n2
        .state()
        .members
        .iter()
        .find(|m| m.sig_pk == n0_sig_pk)
        .unwrap()
        .index;
    assert_eq!(
        n2.state()
            .kex_payloads
            .get(&1)
            .and_then(|m| m.get(&n0_idx))
            .map(String::as_str),
        Some(n0_round1_info.as_str())
    );

    // Converge all three nodes across RosterLocking -> KexRound -> VerifyingAddress -> Active.
    for _ in 0..16 {
        tokio::time::sleep(Duration::from_millis(15)).await;
        n2.pump(clock.get() + 30).await.unwrap();
        n0.pump(clock.get() + 30).await.unwrap();
        n1.pump(clock.get() + 30).await.unwrap();
    }
    assert!(n0.state().pinned_roster);
    assert!(n1.state().pinned_roster);
    assert!(n2.state().pinned_roster);
    assert!(n0.is_rendezvous_retired());
    assert!(n1.is_rendezvous_retired());
    assert!(n2.is_rendezvous_retired());
    assert!(
        relay.closed_count() > 0,
        "rendezvous subscription must retire after roster lock"
    );

    // Late roster traffic after roster lock: valid duplicate RosterCommit + conflicting late JoinRequest.
    let n1_commit = FramePayload::RosterCommit {
        roster_hash: n1.state().roster_hash.unwrap(),
        members: n1.state().members.clone(),
    };
    let late_commit_unsigned = UnsignedConclaveFrame {
        version: 1,
        vault_id,
        epoch: 0,
        seq_hint: 99,
        created_at_ms: clock.get() + 40,
        sender_sig_pk: n1.coordinator().identity().sig_verifying_key_bytes(),
        payload: n1_commit,
    };
    let late_commit = sign_frame(
        late_commit_unsigned,
        &n1.coordinator().identity().sig_signing_key(),
    )
    .unwrap();
    let late_commit_sealed = seal_frame(&late_commit, bootstrap.k_bootstrap(), &mut rng).unwrap();
    let n1_mb = MailboxKeys::from_member_identity(n1.coordinator().identity()).unwrap();
    for g in wrap_frame_for_limit(
        &n1_mb,
        n0.state().local_keys.nostr_pk,
        &late_commit_sealed,
        1_048_576,
        current_unix_secs(),
        WrapOptions::default(),
    )
    .unwrap()
    {
        relay.inject_event(g.into_event());
    }
    let conflict_join_unsigned = UnsignedConclaveFrame {
        version: 1,
        vault_id,
        epoch: 0,
        seq_hint: 100,
        created_at_ms: clock.get() + 41,
        sender_sig_pk: n1.coordinator().identity().sig_verifying_key_bytes(),
        payload: FramePayload::JoinRequest {
            member_sig_pk: n1.coordinator().identity().sig_verifying_key_bytes(),
            member_x25519_pk: [0xAA; 32],
            member_nostr_pk: n1.state().local_keys.nostr_pk,
            alias: "imposter-alias".into(),
            join_auth_mac: bootstrap.compute_join_proof(
                &n1.coordinator().identity().sig_verifying_key_bytes(),
                &n1.state().local_keys.nostr_pk,
            ),
        },
    };
    let conflict_join = sign_frame(
        conflict_join_unsigned,
        &n1.coordinator().identity().sig_signing_key(),
    )
    .unwrap();
    let conflict_sealed = seal_frame(&conflict_join, bootstrap.k_bootstrap(), &mut rng).unwrap();
    for g in wrap_frame_for_limit(
        &n1_mb,
        n0.state().local_keys.nostr_pk,
        &conflict_sealed,
        1_048_576,
        current_unix_secs(),
        WrapOptions::default(),
    )
    .unwrap()
    {
        relay.inject_event(g.into_event());
    }

    // Restart n1 AFTER roster lock (during KEX or Active) -> must resume with k_vault & retired rendezvous.
    drop(n1);
    let n1 = VaultRuntime::resume(
        vault_id,
        make_services(
            root1.clone(),
            Network::Stagenet,
            clock.clone(),
            w1.clone(),
            1,
        ),
    )
    .await
    .unwrap();
    assert!(n1.coordinator().k_vault().is_some());
    assert!(n1.is_rendezvous_retired());

    let mut nodes = vec![n0, n1, n2];
    pump_all(&mut nodes, &clock, 48).await;

    assert_ne!(w0.last_password(), w1.last_password());
    assert!(relay.stored_count() > 0);
    for (i, node) in nodes.iter().enumerate() {
        assert!(
            matches!(node.state().phase, VaultPhase::Active { epoch: 1, .. }),
            "node {i} expected Active epoch 1, got {:?}, kex_payloads={:?}, outbox={:?}, pending_unseal={:?}",
            node.state().phase,
            node.state().kex_payloads,
            node.pending_outbox_len(),
            node.state().pending_future_frames.len()
        );
        assert_eq!(
            node.state().vault_primary_address.as_deref(),
            Some(addr.as_str())
        );
        node.coordinator().store().verify_audit_chain().unwrap();
    }
}

#[tokio::test]
async fn vault_pump() {
    // 1. Setup 2-of-3 vault over two relays (relay_a 20 KiB limit for multi-chunk testing, relay_b standard).
    let relay_a = FakeRelay::start(Some(20_480)).await;
    let relay_b = FakeRelay::start(None).await;
    let clock = TestClock::new(BASE_NOW_MS);

    let seed = [0x42u8; 32];
    let params = InviteParams {
        version: 1,
        network: Network::Stagenet,
        threshold_m: 2,
        total_n: 3,
        room_seed: seed,
        relay_urls: vec![relay_a.url.to_string(), relay_b.url.to_string()],
        name: Some("vault-pump".into()),
        airgap_only: false,
    };

    let d0 = TempDir::new().unwrap();
    let d1 = TempDir::new().unwrap();
    let d2 = TempDir::new().unwrap();
    let r0 = make_unlocked_root(&d0.path().join("data"), b"p0");
    let r1 = make_unlocked_root(&d1.path().join("data"), b"p1");
    let r2 = make_unlocked_root(&d2.path().join("data"), b"p2");

    let addr = "5PumpVaultAddr2of3".to_string();
    let w0 = MockVaultWallet::new(0, 2, 3, addr.clone());
    let w1 = MockVaultWallet::new(1, 2, 3, addr.clone());
    let w2 = MockVaultWallet::new(2, 2, 3, addr.clone());

    let mut nodes = vec![
        VaultRuntime::create(
            params.clone(),
            "alice".into(),
            make_services(r0.clone(), Network::Stagenet, clock.clone(), w0.clone(), 2),
        )
        .await
        .unwrap(),
        VaultRuntime::join(
            params.clone(),
            "bob".into(),
            make_services(r1.clone(), Network::Stagenet, clock.clone(), w1.clone(), 2),
        )
        .await
        .unwrap(),
        VaultRuntime::join(
            params.clone(),
            "carol".into(),
            make_services(r2.clone(), Network::Stagenet, clock.clone(), w2.clone(), 2),
        )
        .await
        .unwrap(),
    ];

    pump_all(&mut nodes, &clock, 30).await;
    for (idx, n) in nodes.iter().enumerate() {
        assert!(
            matches!(
                n.state().phase,
                VaultPhase::Active {
                    epoch: 1,
                    substate: EpochSubState::Ready
                }
            ),
            "node {idx} stuck in phase {:?}, kex_payloads={:?}, synced={:?}, outbox={:?}",
            n.state().phase,
            n.state().kex_payloads.keys().collect::<Vec<_>>(),
            n.state().synced_peers.keys().collect::<Vec<_>>(),
            n.pending_outbox_len()
        );
    }

    // 2. Duplicates: inject identical outer gift AND distinct outer wrap over same SyncInfo frame.
    let imports_before_dup = w0.import_calls();
    let n1_sk = nodes[1].coordinator().identity().sig_signing_key();
    let n1_pk = nodes[1].coordinator().identity().sig_verifying_key_bytes();
    let n1_mb = MailboxKeys::from_member_identity(nodes[1].coordinator().identity()).unwrap();
    let k_vault = nodes[1].coordinator().k_vault().unwrap();
    let vault_id = nodes[0].vault_id();

    let dup_hex = "dup_sync_hex_1".to_string();
    let dup_hash = *blake3::hash(dup_hex.as_bytes()).as_bytes();
    let dup_frame = sign_frame(
        UnsignedConclaveFrame {
            version: 1,
            vault_id,
            epoch: 1,
            seq_hint: 500,
            created_at_ms: clock.get() + 50,
            sender_sig_pk: n1_pk,
            payload: FramePayload::SyncInfo {
                wallet_height: 100,
                info_hash: dup_hash,
                info_hex: dup_hex,
            },
        },
        &n1_sk,
    )
    .unwrap();
    let mut rng = StdRng::seed_from_u64(777);
    let dup_sealed = seal_frame(&dup_frame, &k_vault, &mut rng).unwrap();
    let g_dup_a = wrap_frame_for_limit(
        &n1_mb,
        nodes[0].state().local_keys.nostr_pk,
        &dup_sealed,
        1_048_576,
        current_unix_secs(),
        WrapOptions::default(),
    )
    .unwrap();
    let g_dup_b = wrap_frame_for_limit(
        &n1_mb,
        nodes[0].state().local_keys.nostr_pk,
        &dup_sealed,
        1_048_576,
        current_unix_secs(),
        WrapOptions::default(),
    )
    .unwrap();
    // Same outer event on both relays + second distinct outer wrap over identical msg_id:
    relay_a.inject_event(g_dup_a[0].clone().into_event());
    relay_b.inject_event(g_dup_a[0].clone().into_event());
    relay_b.inject_event(g_dup_b[0].clone().into_event());
    tokio::time::sleep(Duration::from_millis(30)).await;
    nodes[0].pump(clock.get() + 60).await.unwrap();
    assert_eq!(w0.import_calls(), imports_before_dup + 1);

    // 3. Over-quota future traffic (> 8 frames for epoch 2) followed by valid current epoch 1 traffic.
    let n2_sk = nodes[2].coordinator().identity().sig_signing_key();
    let n2_pk = nodes[2].coordinator().identity().sig_verifying_key_bytes();
    let n2_mb = MailboxKeys::from_member_identity(nodes[2].coordinator().identity()).unwrap();
    for idx in 0..10u64 {
        let info_hex = format!("future_sync_{idx}");
        let info_hash = *blake3::hash(info_hex.as_bytes()).as_bytes();
        let fut_frame = sign_frame(
            UnsignedConclaveFrame {
                version: 1,
                vault_id,
                epoch: 2,
                seq_hint: 1_000 + idx,
                created_at_ms: clock.get() + 100 + idx,
                sender_sig_pk: n2_pk,
                payload: FramePayload::SyncInfo {
                    wallet_height: 100 + idx,
                    info_hash,
                    info_hex,
                },
            },
            &n2_sk,
        )
        .unwrap();
        let sealed = seal_frame(&fut_frame, &k_vault, &mut rng).unwrap();
        let gifts = wrap_frame_for_limit(
            &n2_mb,
            nodes[0].state().local_keys.nostr_pk,
            &sealed,
            1_048_576,
            current_unix_secs(),
            WrapOptions::default(),
        )
        .unwrap();
        relay_b.inject_event(gifts[0].clone().into_event());
    }
    let cur_hex = "current_epoch1_after_overquota".to_string();
    let cur_hash = *blake3::hash(cur_hex.as_bytes()).as_bytes();
    let cur_frame = sign_frame(
        UnsignedConclaveFrame {
            version: 1,
            vault_id,
            epoch: 1,
            seq_hint: 1_100,
            created_at_ms: clock.get() + 120,
            sender_sig_pk: n2_pk,
            payload: FramePayload::SyncInfo {
                wallet_height: 100,
                info_hash: cur_hash,
                info_hex: cur_hex,
            },
        },
        &n2_sk,
    )
    .unwrap();
    let cur_sealed = seal_frame(&cur_frame, &k_vault, &mut rng).unwrap();
    let cur_gifts = wrap_frame_for_limit(
        &n2_mb,
        nodes[0].state().local_keys.nostr_pk,
        &cur_sealed,
        1_048_576,
        current_unix_secs(),
        WrapOptions::default(),
    )
    .unwrap();
    relay_b.inject_event(cur_gifts[0].clone().into_event());
    tokio::time::sleep(Duration::from_millis(40)).await;
    nodes[0].pump(clock.get() + 130).await.unwrap();
    assert_eq!(
        nodes[0]
            .state()
            .pending_future_frames
            .get(&n2_pk)
            .unwrap()
            .len(),
        8
    );
    assert_eq!(w0.import_calls(), imports_before_dup + 2);

    // 4. Retry after missing quorum + same-height output change triggering automatic sync!
    relay_b.set_publish_behavior(PublishBehavior::RejectAll("maintenance".into()));
    let exports_before_out = w0.export_calls();
    w0.add_output_at_same_height("same_height_tx", 1_000_000_000_000);
    clock.set(BASE_NOW_MS + 1_000);
    nodes[0].pump(clock.get()).await.unwrap();
    assert_eq!(w0.export_calls(), exports_before_out + 1);
    assert!(matches!(
        nodes[0].state().phase,
        VaultPhase::Active {
            epoch: 1,
            substate: EpochSubState::Syncing
        }
    ));
    assert!(nodes[0].pending_outbox_len().unwrap() >= 1);

    // A second deposit at the same height while the peers have yet to poll.
    w0.add_output_at_same_height("staggered", 1);
    nodes[0].pump(clock.get() + 500).await.unwrap();
    assert_eq!(w0.export_calls(), exports_before_out + 2);
    w1.add_output_at_same_height("staggered", 1);
    w2.add_output_at_same_height("staggered", 1);

    // During backoff, pump stays non-blocking & does not clear outbox; after restoring relay_b + advancing past backoff, outbox delivers!
    nodes[0].pump(clock.get() + 550).await.unwrap();
    assert!(nodes[0].pending_outbox_len().unwrap() >= 1);

    relay_b.set_publish_behavior(PublishBehavior::Normal);
    w1.add_output_at_same_height("same_height_tx", 1_000_000_000_000);
    w2.add_output_at_same_height("same_height_tx", 1_000_000_000_000);
    clock.set(BASE_NOW_MS + 3_000);
    nodes[0].pump(clock.get()).await.unwrap();
    assert_eq!(nodes[0].pending_outbox_len().unwrap(), 0);
    pump_all(&mut nodes, &clock, 16).await;
    for (i, n) in nodes.iter().enumerate() {
        assert!(
            matches!(
                n.state().phase,
                VaultPhase::Active {
                    epoch: 1,
                    substate: EpochSubState::Ready
                }
            ),
            "node {i} phase={:?}, synced={:?}, outbox={:?}",
            n.state().phase,
            n.state().synced_peers,
            n.pending_outbox_len()
        );
    }

    // 5. Interrupted EOSE across reordered chunks + restart!
    // Create a single-purpose relay pair to script chunk 0 + EOSE on relay_1, then restart + chunk 1 on relay_2.
    {
        let r_ch1 = FakeRelay::start(Some(20_480)).await;
        let r_ch2 = FakeRelay::start(Some(20_480)).await;
        let d_rx = TempDir::new().unwrap();
        let root_rx = make_unlocked_root(&d_rx.path().join("data"), b"rx-pass");
        let w_rx = MockVaultWallet::new(0, 2, 2, "5EoseVaultAddr".into());

        let eose_seed = [0x66u8; 32];
        let eose_params = InviteParams {
            version: 1,
            network: Network::Stagenet,
            threshold_m: 2,
            total_n: 2,
            room_seed: eose_seed,
            relay_urls: vec![r_ch1.url.to_string(), r_ch2.url.to_string()],
            name: Some("eose-test".into()),
            airgap_only: false,
        };
        let mut rx_rt = VaultRuntime::create(
            eose_params.clone(),
            "rx".into(),
            make_services(
                root_rx.clone(),
                Network::Stagenet,
                clock.clone(),
                w_rx.clone(),
                1,
            ),
        )
        .await
        .unwrap();

        // Add peer 1 to reach Active epoch 1 cleanly.
        let d_peer = TempDir::new().unwrap();
        let root_peer = make_unlocked_root(&d_peer.path().join("data"), b"peer-pass");
        let w_peer = MockVaultWallet::new(1, 2, 2, "5EoseVaultAddr".into());
        w_peer.set_export_pad_bytes(32_000);
        let mut peer_rt = VaultRuntime::join(
            eose_params,
            "peer".into(),
            make_services(root_peer, Network::Stagenet, clock.clone(), w_peer, 1),
        )
        .await
        .unwrap();
        let mut pair = vec![rx_rt, peer_rt];
        pump_all(&mut pair, &clock, 20).await;
        peer_rt = pair.pop().unwrap();
        rx_rt = pair.pop().unwrap();
        assert!(matches!(
            rx_rt.state().phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Ready
            }
        ));
        let rx_pk = rx_rt.state().local_keys.nostr_pk;
        let peer_sk = peer_rt.coordinator().identity().sig_signing_key();
        let peer_sig_pk = peer_rt.coordinator().identity().sig_verifying_key_bytes();
        let peer_mb = MailboxKeys::from_member_identity(peer_rt.coordinator().identity()).unwrap();
        let eose_kv = rx_rt.coordinator().k_vault().unwrap();
        let eose_vid = rx_rt.vault_id();

        // Build a large incompressible multi-chunk SyncInfo (> 20 KiB -> >= 2 chunks).
        let mut raw_bytes = vec![0u8; 24_000];
        rand::RngCore::fill_bytes(&mut rng, &mut raw_bytes);
        let big_hex = hex::encode(&raw_bytes);
        let big_hash = *blake3::hash(big_hex.as_bytes()).as_bytes();
        let big_frame = sign_frame(
            UnsignedConclaveFrame {
                version: 1,
                vault_id: eose_vid,
                epoch: 1,
                seq_hint: 777,
                created_at_ms: clock.get() + 500,
                sender_sig_pk: peer_sig_pk,
                payload: FramePayload::SyncInfo {
                    wallet_height: 101,
                    info_hash: big_hash,
                    info_hex: big_hex,
                },
            },
            &peer_sk,
        )
        .unwrap();
        let big_sealed = seal_frame(&big_frame, &eose_kv, &mut rng).unwrap();
        let chunks = wrap_frame_for_limit(
            &peer_mb,
            rx_pk,
            &big_sealed,
            20_480,
            current_unix_secs(),
            WrapOptions::default(),
        )
        .unwrap();
        assert!(chunks.len() >= 2);
        let c0 = chunks[0].clone().into_event();
        let c_rest: Vec<Event> = chunks[1..]
            .iter()
            .cloned()
            .map(|g| g.into_event())
            .collect();

        let imports_before = w_rx.import_calls();
        let wm_before = rx_rt
            .coordinator()
            .store()
            .watermark(r_ch1.url.as_str(), rx_pk)
            .unwrap();
        // Ensure system clock advances by >= 1s so EOSE timestamps strictly exceed wm_before.
        tokio::time::sleep(Duration::from_millis(1_100)).await;

        // Drop rx_rt, script r_ch1 with ONLY c0 + EOSE (incomplete bundle!), r_ch2 empty EOSE.
        drop(rx_rt);
        r_ch1.set_scripts(vec![ConnScript {
            events: vec![c0.clone()],
            send_eose: true,
            disconnect_after_events: None,
        }]);
        r_ch2.set_scripts(vec![ConnScript {
            events: vec![],
            send_eose: true,
            disconnect_after_events: None,
        }]);

        let mut rx_rt = VaultRuntime::resume(
            eose_vid,
            make_services(
                root_rx.clone(),
                Network::Stagenet,
                clock.clone(),
                w_rx.clone(),
                1,
            ),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        rx_rt.pump(clock.get() + 600).await.unwrap();
        // Bundle incomplete -> MUST NOT import yet, and MUST withhold advancing watermark for r_ch1!
        assert_eq!(w_rx.import_calls(), imports_before);
        assert_eq!(
            rx_rt
                .coordinator()
                .store()
                .watermark(r_ch1.url.as_str(), rx_pk)
                .unwrap(),
            wm_before
        );

        // Restart again! Now r_ch1 replays c0 + EOSE, and r_ch2 delivers remaining chunks + EOSE.
        drop(rx_rt);
        r_ch1.set_scripts(vec![ConnScript {
            events: vec![c0.clone()],
            send_eose: true,
            disconnect_after_events: None,
        }]);
        r_ch2.set_scripts(vec![ConnScript {
            events: c_rest.clone(),
            send_eose: true,
            disconnect_after_events: None,
        }]);

        let mut rx_rt = VaultRuntime::resume(
            eose_vid,
            make_services(
                root_rx.clone(),
                Network::Stagenet,
                clock.clone(),
                w_rx.clone(),
                1,
            ),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        rx_rt.pump(clock.get() + 700).await.unwrap();
        assert_eq!(w_rx.import_calls(), imports_before + 1);
        let wm_r1 = rx_rt
            .coordinator()
            .store()
            .watermark(r_ch1.url.as_str(), rx_pk)
            .unwrap()
            .unwrap();
        let wm_r2 = rx_rt
            .coordinator()
            .store()
            .watermark(r_ch2.url.as_str(), rx_pk)
            .unwrap()
            .unwrap();
        if let Some(prev) = wm_before {
            assert!(
                wm_r1 > prev,
                "r_ch1 watermark must advance once bundle commits"
            );
        }

        // Restart a third time with all chunks stored on relays; verify 50h lookback and zero duplicate import!
        drop(rx_rt);
        r_ch1.set_scripts(vec![]);
        r_ch2.set_scripts(vec![]);
        r_ch1.inject_event(c0);
        for ev in c_rest {
            r_ch2.inject_event(ev);
        }
        let prev_reqs = r_ch1.reqs().len();
        let mut rx_rt = VaultRuntime::resume(
            eose_vid,
            make_services(root_rx, Network::Stagenet, clock.clone(), w_rx.clone(), 1),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        rx_rt.pump(clock.get() + 750).await.unwrap();
        assert_eq!(w_rx.import_calls(), imports_before + 1);
        let new_reqs = r_ch1.reqs();
        let last_req = new_reqs[prev_reqs..].last().unwrap();
        assert_eq!(
            last_req.since,
            Some(wm_r1.min(wm_r2).saturating_sub(180_000))
        );
        drop(peer_rt);
        drop(rx_rt);
    }

    // 6. Spend #1 -> post-spend automatic sync -> Spend #2 without manual sync!
    nodes[0]
        .apply_command(
            clock.get() + 500,
            UserCommand::Propose {
                destinations: vec![("5RecipientOne".into(), 2_000_000_000_000)],
                memo: b"spend-1".to_vec(),
            },
        )
        .await
        .unwrap();
    pump_all(&mut nodes, &clock, 12).await;
    let pid1 = match &nodes[1].state().phase {
        VaultPhase::Active {
            epoch: 1,
            substate: EpochSubState::Proposed { active, .. },
        } => active.proposal_id,
        other => panic!("expected Proposed on node 1, got {other:?}"),
    };
    nodes[1]
        .apply_command(
            clock.get() + 600,
            UserCommand::Approve { proposal_id: pid1 },
        )
        .await
        .unwrap();
    // Try slot 0 interior (+20s), then slot 1 interior (+80s) depending on random MemberIndex assignment.
    clock.set(clock.get() + 20_000);
    pump_all(&mut nodes, &clock, 16).await;
    if nodes[0].state().current_epoch() < 2 {
        clock.set(clock.get() + 60_000);
        pump_all(&mut nodes, &clock, 24).await;
    }
    assert_eq!(nodes[0].state().current_epoch(), 2);
    assert_eq!(nodes[1].state().current_epoch(), 2);
    assert_eq!(nodes[2].state().current_epoch(), 2);
    assert_eq!(w1.submitted_count(), 1);

    // Simulate change output appearing at unchanged height on all wallets -> automatic sync -> Spend #2 by node 2 + node 0!
    for w in [&w0, &w1, &w2] {
        w.add_output_at_same_height("change_tx_1", 7_980_000_000_000);
    }
    clock.set(clock.get() + 2_000);
    pump_all(&mut nodes, &clock, 20).await;
    for n in &nodes {
        assert!(matches!(
            n.state().phase,
            VaultPhase::Active {
                epoch: 2,
                substate: EpochSubState::Ready
            }
        ));
    }

    nodes[2]
        .apply_command(
            clock.get() + 100,
            UserCommand::Propose {
                destinations: vec![("5RecipientTwo".into(), 1_000_000_000_000)],
                memo: b"spend-2".to_vec(),
            },
        )
        .await
        .unwrap();
    pump_all(&mut nodes, &clock, 12).await;
    let pid2 = match &nodes[0].state().phase {
        VaultPhase::Active {
            epoch: 2,
            substate: EpochSubState::Proposed { active, .. },
        } => active.proposal_id,
        other => panic!("expected Proposed on node 0, got {other:?}"),
    };
    nodes[0]
        .apply_command(
            clock.get() + 200,
            UserCommand::Approve { proposal_id: pid2 },
        )
        .await
        .unwrap();
    clock.set(clock.get() + 20_000);
    pump_all(&mut nodes, &clock, 16).await;
    if nodes[0].state().current_epoch() < 3 {
        clock.set(clock.get() + 60_000);
        pump_all(&mut nodes, &clock, 24).await;
    }
    for n in &nodes {
        assert_eq!(n.state().current_epoch(), 3);
    }

    // 7. Negative control: auto_sync_post_spend=false suppresses epoch >= 2 export!
    {
        let nc_relay = FakeRelay::start(None).await;
        let d_a = TempDir::new().unwrap();
        let d_b = TempDir::new().unwrap();
        let r_a = make_unlocked_root(&d_a.path().join("data"), b"nca");
        let r_b = make_unlocked_root(&d_b.path().join("data"), b"ncb");
        let wa = MockVaultWallet::new(0, 2, 2, "5NcVaultAddr".into());
        let wb = MockVaultWallet::new(1, 2, 2, "5NcVaultAddr".into());
        let nc_params = InviteParams {
            version: 1,
            network: Network::Stagenet,
            threshold_m: 2,
            total_n: 2,
            room_seed: [0x77; 32],
            relay_urls: vec![nc_relay.url.to_string()],
            name: Some("nc-vault".into()),
            airgap_only: false,
        };
        let mut nc_nodes = vec![
            VaultRuntime::create(
                nc_params.clone(),
                "a".into(),
                make_services(r_a, Network::Stagenet, clock.clone(), wa.clone(), 1)
                    .with_coordinator_config(CoordinatorConfig {
                        auto_sync_post_spend: false,
                        ..CoordinatorConfig::default()
                    }),
            )
            .await
            .unwrap(),
            VaultRuntime::join(
                nc_params,
                "b".into(),
                make_services(r_b, Network::Stagenet, clock.clone(), wb.clone(), 1)
                    .with_coordinator_config(CoordinatorConfig {
                        auto_sync_post_spend: false,
                        ..CoordinatorConfig::default()
                    }),
            )
            .await
            .unwrap(),
        ];
        pump_all(&mut nc_nodes, &clock, 20).await;
        nc_nodes[0]
            .apply_command(
                clock.get() + 100,
                UserCommand::Propose {
                    destinations: vec![("5DestNc".into(), 1_000_000_000_000)],
                    memo: b"nc-spend-1".to_vec(),
                },
            )
            .await
            .unwrap();
        pump_all(&mut nc_nodes, &clock, 12).await;
        let nc_pid = match &nc_nodes[1].state().phase {
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Proposed { active, .. },
            } => active.proposal_id,
            other => panic!("expected Proposed, got {other:?}"),
        };
        nc_nodes[1]
            .apply_command(
                clock.get() + 200,
                UserCommand::Approve {
                    proposal_id: nc_pid,
                },
            )
            .await
            .unwrap();
        clock.set(clock.get() + 20_000);
        pump_all(&mut nc_nodes, &clock, 15).await;
        assert_eq!(nc_nodes[0].state().current_epoch(), 2);
        assert_eq!(nc_nodes[1].state().current_epoch(), 2);
        // With auto_sync_post_spend=false, both stay stuck in Epoch 2 Syncing (no export!).
        let exports_at_e2 = wa.export_calls();
        wa.add_output_at_same_height("nc_change", 8_980_000_000_000);
        pump_all(&mut nc_nodes, &clock, 6).await;
        assert_eq!(wa.export_calls(), exports_at_e2);
        assert!(matches!(
            nc_nodes[0].state().phase,
            VaultPhase::Active {
                epoch: 2,
                substate: EpochSubState::Syncing
            }
        ));
    }

    // 8. Offline Tor unreachable keeps single vault actor responsive (non-blocking backoff).
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unused_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let tor_proxy = Url::parse(&format!("socks5h://{unused_addr}")).unwrap();
    let tor_dir = TempDir::new().unwrap();
    let tor_root = make_unlocked_root(&tor_dir.path().join("data"), b"tor-pw");
    let tor_w = MockVaultWallet::new(0, 2, 2, "5TorVaultAddr".into());
    let tor_services = Services::new(
        tor_root,
        Network::Stagenet,
        clock.clone(),
        MockWalletFactory::new(tor_w),
        NostrTransportFactory::new(
            RoutePolicy::required_with_proxy(tor_proxy, "tor-offline-test").unwrap(),
        )
        .with_quorum(Some(1))
        .with_reconnect_backoff_ms(50),
    )
    .with_coordinator_config(CoordinatorConfig {
        auto_sync_post_spend: false,
        ..CoordinatorConfig::default()
    });
    let mut tor_rt = VaultRuntime::create(
        InviteParams {
            version: 1,
            network: Network::Stagenet,
            threshold_m: 2,
            total_n: 2,
            room_seed: [0x88; 32],
            relay_urls: vec![relay_a.url.to_string()],
            name: Some("tor-offline".into()),
            airgap_only: false,
        },
        "tor-node".into(),
        tor_services,
    )
    .await
    .unwrap();
    let started = std::time::Instant::now();
    tor_rt.pump(clock.get() + 100).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(
        tor_rt.transport_status(),
        TransportStatus::OfflineTorUnreachable
    );
}

#[tokio::test]
async fn vault_resume_normalizes_unnormalized_relay_urls() {
    let relay = FakeRelay::start(None).await;
    let clock = TestClock::new(BASE_NOW_MS);
    let port = relay.url.port().unwrap();
    let unnormalized_url = format!("ws://127.0.0.1:{port}");
    assert!(!unnormalized_url.ends_with('/'));
    assert_ne!(unnormalized_url, relay.url.as_str());

    // n0 uses a single unnormalized URL (no trailing slash); n1 also includes a trailing-slash duplicate.
    let params_n0 = InviteParams {
        version: 1,
        network: Network::Stagenet,
        threshold_m: 2,
        total_n: 2,
        room_seed: [0x51; 32],
        relay_urls: vec![unnormalized_url.clone()],
        name: Some("norm-url-vault".into()),
        airgap_only: false,
    };
    let params_n1 = InviteParams {
        relay_urls: vec![unnormalized_url.clone(), relay.url.to_string()],
        ..params_n0.clone()
    };
    let vault_id = RoomBootstrapSecrets::from_seed(params_n0.room_seed).vault_id();

    let d0 = TempDir::new().unwrap();
    let d1 = TempDir::new().unwrap();
    let r0 = make_unlocked_root(&d0.path().join("data"), b"norm0");
    let r1 = make_unlocked_root(&d1.path().join("data"), b"norm1");
    let w0 = MockVaultWallet::new(0, 2, 2, "5NormVaultAddr".into());
    let w1 = MockVaultWallet::new(1, 2, 2, "5NormVaultAddr".into());

    let mut nodes = vec![
        VaultRuntime::create(
            params_n0,
            "alice".into(),
            make_services(r0.clone(), Network::Stagenet, clock.clone(), w0.clone(), 1),
        )
        .await
        .unwrap(),
        VaultRuntime::join(
            params_n1,
            "bob".into(),
            make_services(r1.clone(), Network::Stagenet, clock.clone(), w1.clone(), 1),
        )
        .await
        .unwrap(),
    ];
    pump_all(&mut nodes, &clock, 24).await;
    assert!(matches!(
        nodes[0].state().phase,
        VaultPhase::Active {
            epoch: 1,
            substate: EpochSubState::Ready
        }
    ));

    let n0_pk = nodes[0].state().local_keys.nostr_pk;
    let n0_pk_hex = hex::encode(n0_pk);
    let n1_pk = nodes[1].state().local_keys.nostr_pk;
    let n1_pk_hex = hex::encode(n1_pk);
    let persisted_wm0 = nodes[0]
        .coordinator()
        .store()
        .watermark(relay.url.as_str(), n0_pk)
        .unwrap()
        .expect("normalized watermark must be persisted on EOSE");
    let persisted_wm1 = nodes[1]
        .coordinator()
        .store()
        .watermark(relay.url.as_str(), n1_pk)
        .unwrap()
        .expect("normalized watermark must be persisted for duplicate relay URLs");
    assert!(persisted_wm0 > 180_000);
    assert!(persisted_wm1 > 180_000);
    assert_eq!(
        nodes[0]
            .coordinator()
            .store()
            .watermark(&unnormalized_url, n0_pk)
            .unwrap(),
        None
    );

    drop(nodes);
    let prev_reqs = relay.reqs().len();
    let n0_resumed = VaultRuntime::resume(
        vault_id,
        make_services(r0, Network::Stagenet, clock.clone(), w0, 1),
    )
    .await
    .unwrap();
    let n1_resumed =
        VaultRuntime::resume(vault_id, make_services(r1, Network::Stagenet, clock, w1, 1))
            .await
            .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let resume_reqs = relay.reqs();
    let member_req0 = resume_reqs[prev_reqs..]
        .iter()
        .find(|r| r.p_tags.iter().any(|p| p == &n0_pk_hex))
        .expect("resumed n0 runtime must send REQ for member mailbox");
    assert_eq!(
        member_req0.since,
        Some(persisted_wm0.saturating_sub(180_000)),
        "resume must find persisted watermark even when invite URL lacked trailing slash"
    );
    let member_req1 = resume_reqs[prev_reqs..]
        .iter()
        .find(|r| r.p_tags.iter().any(|p| p == &n1_pk_hex))
        .expect("resumed n1 runtime must send REQ for member mailbox");
    assert_eq!(
        member_req1.since,
        Some(persisted_wm1.saturating_sub(180_000)),
        "resume must find persisted watermark across deduplicated normalized relay URLs"
    );
    drop(n0_resumed);
    drop(n1_resumed);
}

#[tokio::test]
async fn vault_manual_sync_overrides_disabled_auto_sync() {
    let relay = FakeRelay::start(None).await;
    let clock = TestClock::new(BASE_NOW_MS);

    let d0 = TempDir::new().unwrap();
    let d1 = TempDir::new().unwrap();
    let r0 = make_unlocked_root(&d0.path().join("data"), b"ms0");
    let r1 = make_unlocked_root(&d1.path().join("data"), b"ms1");
    let w0 = MockVaultWallet::new(0, 2, 2, "5ManualSyncVaultAddr".into());
    let w1 = MockVaultWallet::new(1, 2, 2, "5ManualSyncVaultAddr".into());
    let params = InviteParams {
        version: 1,
        network: Network::Stagenet,
        threshold_m: 2,
        total_n: 2,
        room_seed: [0x79; 32],
        relay_urls: vec![relay.url.to_string()],
        name: Some("manual-sync-vault".into()),
        airgap_only: false,
    };

    let mut nodes = vec![
        VaultRuntime::create(
            params.clone(),
            "a".into(),
            make_services(r0, Network::Stagenet, clock.clone(), w0.clone(), 1)
                .with_coordinator_config(CoordinatorConfig {
                    auto_sync_post_spend: false,
                    ..CoordinatorConfig::default()
                }),
        )
        .await
        .unwrap(),
        VaultRuntime::join(
            params,
            "b".into(),
            make_services(r1, Network::Stagenet, clock.clone(), w1.clone(), 1)
                .with_coordinator_config(CoordinatorConfig {
                    auto_sync_post_spend: false,
                    ..CoordinatorConfig::default()
                }),
        )
        .await
        .unwrap(),
    ];
    pump_all(&mut nodes, &clock, 20).await;

    // Complete Spend #1 so both advance to Epoch 2 Syncing.
    nodes[0]
        .apply_command(
            clock.get() + 100,
            UserCommand::Propose {
                destinations: vec![("5DestManual".into(), 1_000_000_000_000)],
                memo: b"spend-1".to_vec(),
            },
        )
        .await
        .unwrap();
    pump_all(&mut nodes, &clock, 12).await;
    let pid = match &nodes[1].state().phase {
        VaultPhase::Active {
            epoch: 1,
            substate: EpochSubState::Proposed { active, .. },
        } => active.proposal_id,
        other => panic!("expected Proposed, got {other:?}"),
    };
    nodes[1]
        .apply_command(clock.get() + 200, UserCommand::Approve { proposal_id: pid })
        .await
        .unwrap();
    clock.set(clock.get() + 20_000);
    pump_all(&mut nodes, &clock, 15).await;
    assert_eq!(nodes[0].state().current_epoch(), 2);
    assert_eq!(nodes[1].state().current_epoch(), 2);

    // 1. Automatic post-spend export remains disabled when auto_sync_post_spend=false.
    let exports0_before = w0.export_calls();
    let exports1_before = w1.export_calls();
    w0.add_output_at_same_height("change_1", 8_980_000_000_000);
    w1.add_output_at_same_height("change_1", 8_980_000_000_000);
    pump_all(&mut nodes, &clock, 6).await;
    assert_eq!(w0.export_calls(), exports0_before);
    assert_eq!(w1.export_calls(), exports1_before);
    assert!(matches!(
        nodes[0].state().phase,
        VaultPhase::Active {
            epoch: 2,
            substate: EpochSubState::Syncing
        }
    ));

    // 2. If export fails transiently during trigger_manual_sync, error propagates and manual retry succeeds.
    w0.set_fail_next_export(true);
    assert!(
        nodes[0]
            .trigger_manual_sync(clock.get() + 250)
            .await
            .is_err()
    );
    assert_eq!(w0.export_calls(), exports0_before);

    // 3. Explicit trigger_manual_sync in Epoch 2 Syncing forces export & publishes SyncInfo.
    nodes[0]
        .trigger_manual_sync(clock.get() + 300)
        .await
        .unwrap();
    nodes[1]
        .trigger_manual_sync(clock.get() + 300)
        .await
        .unwrap();
    assert_eq!(w0.export_calls(), exports0_before + 1);
    assert_eq!(w1.export_calls(), exports1_before + 1);
    pump_all(&mut nodes, &clock, 12).await;
    for n in &nodes {
        assert!(matches!(
            n.state().phase,
            VaultPhase::Active {
                epoch: 2,
                substate: EpochSubState::Ready
            }
        ));
    }

    // 4. Explicit trigger_manual_sync in Epoch 2 Ready also forces export & publishes SyncInfo,
    //    while automatic pump polling remains suppressed from exporting in Epoch >= 2.
    let exports0_ready = w0.export_calls();
    let exports1_ready = w1.export_calls();
    w0.add_output_at_same_height("extra_deposit", 500_000_000_000);
    w1.add_output_at_same_height("extra_deposit", 500_000_000_000);
    nodes[0]
        .trigger_manual_sync(clock.get() + 400)
        .await
        .unwrap();
    nodes[1]
        .trigger_manual_sync(clock.get() + 400)
        .await
        .unwrap();
    assert_eq!(w0.export_calls(), exports0_ready + 1);
    assert_eq!(w1.export_calls(), exports1_ready + 1);
    pump_all(&mut nodes, &clock, 12).await;
    for n in &nodes {
        assert!(matches!(
            n.state().phase,
            VaultPhase::Active {
                epoch: 2,
                substate: EpochSubState::Ready
            }
        ));
    }

    // 5. While in Proposed (where export does not run), trigger_manual_sync must not overwrite
    //    last_output_fingerprint, and re-enabling auto_sync_post_spend after cancelling detects it.
    nodes[0]
        .apply_command(
            clock.get() + 500,
            UserCommand::Propose {
                destinations: vec![("5DestManual2".into(), 100_000_000_000)],
                memo: b"spend-2-cancel".to_vec(),
            },
        )
        .await
        .unwrap();
    let pid2 = match &nodes[0].state().phase {
        VaultPhase::Active {
            epoch: 2,
            substate: EpochSubState::Proposed { active, .. },
        } => active.proposal_id,
        other => panic!("expected Proposed, got {other:?}"),
    };
    let exports0_proposed = w0.export_calls();
    w0.add_output_at_same_height("during_proposed", 200_000_000_000);
    nodes[0]
        .trigger_manual_sync(clock.get() + 550)
        .await
        .unwrap();
    assert_eq!(w0.export_calls(), exports0_proposed);
    nodes[0]
        .apply_command(
            clock.get() + 600,
            UserCommand::CancelProposal { proposal_id: pid2 },
        )
        .await
        .unwrap();
    nodes[0].coordinator_mut().set_auto_sync_post_spend(true);
    nodes[0].pump(clock.get() + 650).await.unwrap();
    assert_eq!(w0.export_calls(), exports0_proposed + 1);
}
