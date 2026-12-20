#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use conclave::{AppError, Coordinator};
use conclave_core::types::{
    AuditEventKind, BatonCheckpoint, EpochSubState, FaultReason, FramePayload, MemberIndex,
    MemberPublicKeys, Network, ProposalId, UnsignedConclaveFrame, UserCommand, VaultConfig,
    VaultInput, VaultPhase, VaultState, VerifiedTransferSummary, canonical_cbor,
};
use conclave_crypto::frame::{sign_frame, unseal_frame, verify_frame};
use conclave_crypto::identity::{MemberIdentity, RoomBootstrapSecrets};
use conclave_store::at_rest::{KdfParams, MasterKey};
use conclave_store::schema::{PendingEffectKind, SignOnceRecord, VaultSecrets};
use conclave_store::store::VaultStore;
use conclave_transport::traits::{
    InboundEnvelope, InboundStream, MailboxSubscription, OutboundEnvelope, PublishReceipt,
    Transport, TransportError,
};
use conclave_wallet::backend::{
    KexStepOutput, MultisigStatus, SigningTopology, WalletBackend, WalletError,
};
use conclave_wallet::verifier::VerificationFailure;
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

const BASE_NOW_MS: u64 = 1_700_000_000_000;

type SubmittedTxLog = Arc<Mutex<Vec<(String, Vec<String>)>>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MockTxSet {
    epoch: u64,
    nonce: u64,
    txs: Vec<VerifiedTransferSummary>,
    signers: Vec<usize>,
    tx_hashes: Vec<String>,
}

#[derive(Debug, Clone)]
enum FaultHook {
    SubmissionRpcError,
    None,
    FailBeforeRpc(&'static str),
    FailAfterRpc(&'static str),
    ReturnCustomConstructTx(Vec<VerifiedTransferSummary>),
}

#[derive(Debug, Default)]
struct WalletStats {
    prepare_calls: usize,
    make_calls: usize,
    exchange_calls: usize,
    export_sync_calls: usize,
    import_sync_calls: usize,
    last_import: Vec<String>,
    construct_calls: usize,
    describe_calls: usize,
    sign_calls: usize,
    submit_calls: usize,
}

#[derive(Debug)]
struct MockWalletInner {
    id: usize,
    threshold: u16,
    total: u16,
    vault_address: String,
    kex_round: u8,
    ready: bool,
    status_override: Option<MultisigStatus>,
    terminal_kex_address_override: Option<String>,
    height: u64,
    balance: u64,
    unlocked_balance: u64,
    next_nonce: u64,
    submitted_txs: SubmittedTxLog,
    kex_hook: FaultHook,
    export_sync_hook: FaultHook,
    import_sync_hook: FaultHook,
    construct_hook: FaultHook,
    sign_hook: FaultHook,
    submit_hook: FaultHook,
    stats: WalletStats,
}

#[derive(Debug, Clone)]
struct TestWallet {
    inner: Arc<Mutex<MockWalletInner>>,
}

impl TestWallet {
    fn new(
        id: usize,
        threshold: u16,
        total: u16,
        vault_address: String,
        submitted_txs: SubmittedTxLog,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MockWalletInner {
                id,
                threshold,
                total,
                vault_address,
                kex_round: 0,
                ready: false,
                status_override: None,
                terminal_kex_address_override: None,
                height: 100,
                balance: 10_000_000_000_000,
                unlocked_balance: 10_000_000_000_000,
                next_nonce: 1,
                submitted_txs,
                kex_hook: FaultHook::None,
                export_sync_hook: FaultHook::None,
                import_sync_hook: FaultHook::None,
                construct_hook: FaultHook::None,
                sign_hook: FaultHook::None,
                submit_hook: FaultHook::None,
                stats: WalletStats::default(),
            })),
        }
    }

    fn stats(&self) -> (usize, usize, usize, usize, usize, usize) {
        let g = self.inner.lock().unwrap();
        (
            g.stats.prepare_calls,
            g.stats.make_calls,
            g.stats.exchange_calls,
            g.stats.construct_calls,
            g.stats.sign_calls,
            g.stats.submit_calls,
        )
    }

    fn describe_calls(&self) -> usize {
        self.inner.lock().unwrap().stats.describe_calls
    }

    fn set_construct_hook(&self, hook: FaultHook) {
        self.inner.lock().unwrap().construct_hook = hook;
    }

    fn set_sign_hook(&self, hook: FaultHook) {
        self.inner.lock().unwrap().sign_hook = hook;
    }

    fn set_submit_hook(&self, hook: FaultHook) {
        self.inner.lock().unwrap().submit_hook = hook;
    }

    fn set_kex_hook(&self, hook: FaultHook) {
        self.inner.lock().unwrap().kex_hook = hook;
    }

    fn set_export_sync_hook(&self, hook: FaultHook) {
        self.inner.lock().unwrap().export_sync_hook = hook;
    }

    fn set_import_sync_hook(&self, hook: FaultHook) {
        self.inner.lock().unwrap().import_sync_hook = hook;
    }

    fn set_terminal_kex_address_override(&self, addr: Option<String>) {
        self.inner.lock().unwrap().terminal_kex_address_override = addr;
    }

    fn set_status_override(&self, status: Option<MultisigStatus>) {
        self.inner.lock().unwrap().status_override = status;
    }
}

impl WalletBackend for TestWallet {
    fn signing_topology(&self) -> SigningTopology {
        SigningTopology::SequentialBaton
    }

    async fn create_or_open_vault_wallet(&self, _vault_id: &[u8; 32]) -> Result<(), WalletError> {
        Ok(())
    }

    async fn multisig_status(&self) -> Result<MultisigStatus, WalletError> {
        let g = self.inner.lock().unwrap();
        if let Some(status) = &g.status_override {
            return Ok(status.clone());
        }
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
        if let FaultHook::FailBeforeRpc(msg) = g.kex_hook {
            g.kex_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        g.stats.prepare_calls += 1;
        g.kex_round = 1;
        if let FaultHook::FailAfterRpc(msg) = g.kex_hook {
            g.kex_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        Ok(format!("MultisigV1:id={}:r=1", g.id))
    }

    async fn make_multisig(
        &self,
        threshold: u16,
        peer_infos: &[String],
    ) -> Result<KexStepOutput, WalletError> {
        let mut g = self.inner.lock().unwrap();
        if let FaultHook::FailBeforeRpc(msg) = g.kex_hook {
            g.kex_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        g.stats.make_calls += 1;
        if peer_infos.len() + 1 != usize::from(g.total) {
            return Err(WalletError::InvalidState("peer count mismatch".into()));
        }
        g.kex_round = 2;
        if let FaultHook::FailAfterRpc(msg) = g.kex_hook {
            g.kex_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        if let Some(status) = g.status_override.clone() {
            return Ok(KexStepOutput {
                address: None,
                next_multisig_info: if status.ready {
                    None
                } else {
                    Some(format!("MultisigxV2:id={}:r=2", g.id))
                },
                status,
            });
        }
        let terminal_round = u8::try_from(g.total.saturating_sub(g.threshold) + 2).unwrap_or(2);
        let ready = g.kex_round >= terminal_round;
        g.ready = ready;
        Ok(KexStepOutput {
            address: if ready {
                Some(
                    g.terminal_kex_address_override
                        .clone()
                        .unwrap_or_else(|| g.vault_address.clone()),
                )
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
        if let FaultHook::FailBeforeRpc(msg) = g.kex_hook {
            g.kex_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        g.stats.exchange_calls += 1;
        if peer_infos.len() + 1 != usize::from(g.total) {
            return Err(WalletError::InvalidState("peer count mismatch".into()));
        }
        g.kex_round = g.kex_round.saturating_add(1);
        if let FaultHook::FailAfterRpc(msg) = g.kex_hook {
            g.kex_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        if let Some(status) = g.status_override.clone() {
            return Ok(KexStepOutput {
                address: None,
                next_multisig_info: if status.ready {
                    None
                } else {
                    Some(format!("MultisigxV2:id={}:r={}", g.id, g.kex_round))
                },
                status,
            });
        }
        let terminal_round = u8::try_from(g.total.saturating_sub(g.threshold) + 2).unwrap_or(3);
        let ready = g.kex_round >= terminal_round;
        g.ready = ready;
        Ok(KexStepOutput {
            address: if ready {
                Some(
                    g.terminal_kex_address_override
                        .clone()
                        .unwrap_or_else(|| g.vault_address.clone()),
                )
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
        if let FaultHook::FailBeforeRpc(msg) = g.export_sync_hook {
            g.export_sync_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        g.stats.export_sync_calls += 1;
        if let FaultHook::FailAfterRpc(msg) = g.export_sync_hook {
            g.export_sync_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        Ok(format!("sync:{}:h={}", g.id, g.height))
    }

    async fn import_sync_info(&self, peer_infos: &[String]) -> Result<u64, WalletError> {
        let mut g = self.inner.lock().unwrap();
        if let FaultHook::FailBeforeRpc(msg) = g.import_sync_hook {
            g.import_sync_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        g.stats.import_sync_calls += 1;
        g.stats.last_import = peer_infos.to_vec();
        if let FaultHook::FailAfterRpc(msg) = g.import_sync_hook {
            g.import_sync_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        Ok(1)
    }

    async fn construct_multisig_tx(
        &self,
        destinations: &[(String, u64)],
        _subtract_fee_from: &[u32],
    ) -> Result<String, WalletError> {
        let mut g = self.inner.lock().unwrap();
        if let FaultHook::FailBeforeRpc(msg) = g.construct_hook {
            g.construct_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        g.stats.construct_calls += 1;
        let nonce = g.next_nonce;
        g.next_nonce += 1;

        if let FaultHook::FailAfterRpc(msg) = g.construct_hook {
            g.construct_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }

        let txs = match &g.construct_hook {
            FaultHook::ReturnCustomConstructTx(custom) => custom.clone(),
            _ => {
                let total_send: u64 = destinations.iter().map(|(_, a)| *a).sum();
                let fee = 20_000_000u64;
                let amount_in = g.unlocked_balance;
                let change_amount = amount_in.saturating_sub(total_send + fee);
                vec![VerifiedTransferSummary {
                    recipients: destinations.to_vec(),
                    change_address: g.vault_address.clone(),
                    change_amount,
                    fee,
                    unlock_time: 0,
                    amount_in,
                    dummy_outputs: 0,
                    payment_id: String::new(),
                }]
            }
        };
        g.construct_hook = FaultHook::None;

        let txset = MockTxSet {
            epoch: nonce,
            nonce,
            txs,
            signers: vec![g.id],
            tx_hashes: vec![format!("tx_{}_{}", g.id, nonce)],
        };
        Ok(serde_json::to_string(&txset).unwrap())
    }

    async fn describe_multisig_tx(
        &self,
        multisig_txset_hex: &str,
    ) -> Result<VerifiedTransferSummary, WalletError> {
        let mut g = self.inner.lock().unwrap();
        g.stats.describe_calls += 1;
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
        let mut g = self.inner.lock().unwrap();
        if let FaultHook::FailBeforeRpc(msg) = g.sign_hook {
            g.sign_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        g.stats.sign_calls += 1;
        if let FaultHook::FailAfterRpc(msg) = g.sign_hook {
            g.sign_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }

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
        if let FaultHook::FailBeforeRpc(msg) = g.submit_hook {
            g.submit_hook = FaultHook::None;
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        g.stats.submit_calls += 1;
        let txset: MockTxSet = serde_json::from_str(signed_tx_data_hex)
            .map_err(|e| WalletError::InvalidResponse(e.to_string()))?;
        if txset.signers.len() < usize::from(g.threshold) {
            return Err(WalletError::InvalidState("insufficient signers".into()));
        }
        let change_amount = txset.txs[0].change_amount;
        g.balance = change_amount;
        g.unlocked_balance = change_amount;
        g.height += 1;
        let hashes = txset.tx_hashes.clone();
        if matches!(g.submit_hook, FaultHook::SubmissionRpcError) {
            g.submit_hook = FaultHook::None;
            g.submitted_txs
                .lock()
                .unwrap()
                .push((signed_tx_data_hex.into(), hashes));
            return Err(WalletError::Rpc {
                code: -1,
                message: "unknown outcome".into(),
            });
        }
        if let FaultHook::FailAfterRpc(msg) = g.submit_hook {
            g.submit_hook = FaultHook::None;
            g.submitted_txs
                .lock()
                .unwrap()
                .push((signed_tx_data_hex.to_string(), hashes));
            return Err(WalletError::ProcessUnavailable(msg.into()));
        }
        g.submitted_txs
            .lock()
            .unwrap()
            .push((signed_tx_data_hex.to_string(), hashes.clone()));
        Ok(hashes)
    }
}

#[derive(Debug, Default)]
struct TestBusInner {
    next_event_seq: u64,
    mailboxes: BTreeMap<[u8; 32], VecDeque<InboundEnvelope>>,
    fail_all: bool,
    fail_recipient: Option<[u8; 32]>,
    published_count: usize,
}

#[derive(Debug, Clone, Default)]
struct TestBus {
    inner: Arc<Mutex<TestBusInner>>,
}

impl TestBus {
    fn endpoint(&self) -> TestTransport {
        TestTransport {
            bus: Arc::clone(&self.inner),
        }
    }

    fn set_fail_all(&self, fail: bool) {
        self.inner.lock().unwrap().fail_all = fail;
    }

    fn set_fail_recipient(&self, pk: Option<[u8; 32]>) {
        self.inner.lock().unwrap().fail_recipient = pk;
    }

    fn drain_mailbox(&self, mailbox_pk: [u8; 32]) -> Vec<InboundEnvelope> {
        let mut g = self.inner.lock().unwrap();
        g.mailboxes
            .entry(mailbox_pk)
            .or_default()
            .drain(..)
            .collect()
    }
}

#[derive(Debug, Clone)]
struct TestTransport {
    bus: Arc<Mutex<TestBusInner>>,
}

impl Transport for TestTransport {
    async fn publish(&self, env: OutboundEnvelope) -> Result<PublishReceipt, TransportError> {
        let mut g = self.bus.lock().unwrap();
        if g.fail_all || g.fail_recipient == Some(env.recipient_nostr_pk) {
            return Err(TransportError::QuorumNotMet {
                acked: 0,
                required: 1,
            });
        }
        g.next_event_seq += 1;
        let mut outer_event_id = [0u8; 32];
        outer_event_id[..8].copy_from_slice(&g.next_event_seq.to_be_bytes());
        let inbound = InboundEnvelope {
            outer_event_id,
            received_via_relay: "ws://test-relay.local".into(),
            recipient_nostr_pk: env.recipient_nostr_pk,
            sealed_frame: env.sealed_frame,
        };
        g.mailboxes
            .entry(env.recipient_nostr_pk)
            .or_default()
            .push_back(inbound);
        g.published_count += 1;
        Ok(PublishReceipt {
            outer_event_id,
            acked_relays: 1,
        })
    }

    async fn subscribe_mailboxes(
        &self,
        _mailbox_keys: Vec<MailboxSubscription>,
    ) -> Result<InboundStream, TransportError> {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        Ok(rx)
    }
}

struct NodeHarness {
    _temp_dir: TempDir,
    vault_dir: std::path::PathBuf,
    vault_id: [u8; 32],
    master_key: MasterKey,
    wallet: TestWallet,
    coord: Option<Coordinator<TestWallet, TestTransport>>,
}

impl NodeHarness {
    async fn create(
        id: usize,
        threshold: u16,
        total: u16,
        bootstrap: RoomBootstrapSecrets,
        vault_address: String,
        bus: &TestBus,
        submitted_txs: SubmittedTxLog,
    ) -> Self {
        let temp_dir = tempfile::tempdir().unwrap();
        let data_dir = temp_dir.path().join("data");
        let salt = MasterKey::load_or_create_salt(&data_dir).unwrap();
        let master_key = MasterKey::derive_from_passphrase(
            format!("pass-{id}").as_bytes(),
            &salt,
            KdfParams::fast_for_tests(),
        )
        .unwrap();
        let vault_id = bootstrap.vault_id();
        let vault_dir = data_dir.join("vault");
        let store = VaultStore::open(&vault_dir, vault_id, &master_key).unwrap();

        let mut rng = StdRng::seed_from_u64(0xDEAD_BEEF + id as u64);
        let identity = MemberIdentity::generate(&mut rng);
        let secrets = VaultSecrets {
            room_seed: *bootstrap.room_seed(),
            member_master_secret: *identity.master_secret(),
            wallet_password: format!("wallet-pw-{id}"),
        };
        store.save_secrets(&secrets).unwrap();

        let local_keys = MemberPublicKeys {
            sig_pk: identity.sig_verifying_key_bytes(),
            x25519_pk: identity.x25519_public_bytes(),
            nostr_pk: identity.nostr_pubkey().unwrap(),
        };
        let (state, effects) = if id == 0 {
            VaultState::new_initiator(
                vault_id,
                Network::Stagenet,
                threshold,
                total,
                BASE_NOW_MS,
                local_keys,
                format!("node-{id}"),
                VaultConfig::default(),
            )
            .unwrap()
        } else {
            VaultState::new_joiner(
                vault_id,
                Network::Stagenet,
                threshold,
                total,
                BASE_NOW_MS,
                local_keys,
                format!("node-{id}"),
                VaultConfig::default(),
            )
            .unwrap()
        };

        let wallet = TestWallet::new(id, threshold, total, vault_address, submitted_txs);
        let coord = Coordinator::create(
            state,
            effects,
            BASE_NOW_MS,
            store,
            wallet.clone(),
            bus.endpoint(),
            bootstrap,
            identity,
        )
        .await
        .unwrap();

        Self {
            _temp_dir: temp_dir,
            vault_dir,
            vault_id,
            master_key,
            wallet,
            coord: Some(coord),
        }
    }

    fn c(&self) -> &Coordinator<TestWallet, TestTransport> {
        self.coord.as_ref().unwrap()
    }

    fn cm(&mut self) -> &mut Coordinator<TestWallet, TestTransport> {
        self.coord.as_mut().unwrap()
    }

    fn simulate_crash_and_reopen(&mut self, bus: &TestBus) {
        self.coord = None;
        let store = VaultStore::open(&self.vault_dir, self.vault_id, &self.master_key).unwrap();
        let reopened = Coordinator::open(store, self.wallet.clone(), bus.endpoint()).unwrap();
        self.coord = Some(reopened);
    }
}

async fn deliver_all_with_filter(
    nodes: &mut [NodeHarness],
    bus: &TestBus,
    now_ms: u64,
    skip_node: Option<usize>,
) {
    for _round in 0..24 {
        let mut delivered_any = false;
        let rdv_pk = nodes[0].c().bootstrap().rendezvous_nostr_pk().unwrap();
        let rdv_msgs = bus.drain_mailbox(rdv_pk);
        if !rdv_msgs.is_empty() {
            delivered_any = true;
            for env in rdv_msgs {
                for (idx, node) in nodes.iter_mut().enumerate() {
                    if skip_node == Some(idx) || node.coord.is_none() {
                        continue;
                    }
                    if let Ok(frame) = unseal_frame(
                        &env.sealed_frame,
                        &node.vault_id,
                        node.c().bootstrap().k_bootstrap(),
                    ) {
                        let _ = verify_frame(&frame).unwrap();
                        if frame.sender_sig_pk == node.c().identity().sig_verifying_key_bytes() {
                            continue;
                        }
                        let join_auth_verified = match &frame.payload {
                            FramePayload::JoinRequest {
                                member_sig_pk,
                                member_nostr_pk,
                                join_auth_mac,
                                ..
                            } => node.c().bootstrap().verify_join_proof(
                                member_sig_pk,
                                member_nostr_pk,
                                join_auth_mac,
                            ),
                            _ => true,
                        };
                        let raw_len = canonical_cbor(&frame).unwrap().len();
                        node.cm()
                            .apply(
                                now_ms,
                                VaultInput::InboundFrame {
                                    frame,
                                    raw_len,
                                    join_auth_verified,
                                },
                            )
                            .await
                            .unwrap();
                    }
                }
            }
        }

        for (i, node) in nodes.iter_mut().enumerate() {
            if skip_node == Some(i) || node.coord.is_none() {
                continue;
            }
            let pk = node.c().identity().nostr_pubkey().unwrap();
            let msgs = bus.drain_mailbox(pk);
            if msgs.is_empty() {
                continue;
            }
            delivered_any = true;
            for env in msgs {
                let frame = match node.c().k_vault() {
                    Some(kv) => unseal_frame(&env.sealed_frame, &node.vault_id, &kv).or_else(
                        |_| {
                            unseal_frame(
                                &env.sealed_frame,
                                &node.vault_id,
                                node.c().bootstrap().k_bootstrap(),
                            )
                        },
                    ),
                    None => unseal_frame(
                        &env.sealed_frame,
                        &node.vault_id,
                        node.c().bootstrap().k_bootstrap(),
                    ),
                }
                .unwrap();
                let _ = verify_frame(&frame).unwrap();
                let raw_len = canonical_cbor(&frame).unwrap().len();
                node.cm()
                    .apply(
                        now_ms,
                        VaultInput::InboundFrame {
                            frame,
                            raw_len,
                            join_auth_verified: true,
                        },
                    )
                    .await
                    .unwrap();
            }
        }
        if !delivered_any {
            break;
        }
    }
}

async fn deliver_all(nodes: &mut [NodeHarness], bus: &TestBus, now_ms: u64) {
    deliver_all_with_filter(nodes, bus, now_ms, None).await;
}

async fn setup_cluster(
    threshold: u16,
    total: u16,
    addresses: Vec<String>,
) -> (Vec<NodeHarness>, TestBus, SubmittedTxLog) {
    let bus = TestBus::default();
    let submitted = Arc::new(Mutex::new(Vec::new()));
    let mut rng =
        StdRng::seed_from_u64(0x1122_3344 + u64::from(threshold) * 10 + u64::from(total));
    let bootstrap = RoomBootstrapSecrets::generate(&mut rng);
    let mut nodes = Vec::new();
    for (i, addr) in addresses.into_iter().enumerate() {
        let node = NodeHarness::create(
            i,
            threshold,
            total,
            RoomBootstrapSecrets::from_seed(*bootstrap.room_seed()),
            addr,
            &bus,
            submitted.clone(),
        )
        .await;
        nodes.push(node);
    }
    deliver_all(&mut nodes, &bus, BASE_NOW_MS + 1_000).await;
    (nodes, bus, submitted)
}

fn active_proposal_id(state: &VaultState) -> ProposalId {
    match &state.phase {
        VaultPhase::Active {
            substate: EpochSubState::Proposed { active, .. } | EpochSubState::Signing { active },
            ..
        } => active.proposal_id,
        other => panic!("expected active proposal, got {other:?}"),
    }
}

#[tokio::test]
async fn coordinator_effects() {
    let vault_addr =
        "5VaultSharedAddress11111111111111111111111111111111111111111111111111111111111111"
            .to_string();

    // 1. 1/1 core behavior: immediate DKG + Ready + Propose -> Submit -> Epoch 2.
    {
        let (mut nodes, _bus, submitted) = setup_cluster(1, 1, vec![vault_addr.clone()]).await;
        assert_eq!(
            nodes[0].c().state().phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Ready
            }
        );
        nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 2_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5Dest111".into(), 1_000_000_000_000)],
                    memo: b"one-of-one".to_vec(),
                }),
            )
            .await
            .unwrap();
        assert_eq!(submitted.lock().unwrap().len(), 1);
        assert_eq!(nodes[0].c().state().current_epoch(), 2);
        assert!(matches!(
            nodes[0].c().store().sign_once_state(1).unwrap(),
            Some(SignOnceRecord::Completed { .. })
        ));
        assert!(nodes[0].c().store().list_outbox().unwrap().is_empty());
        nodes[0].c().store().verify_audit_chain().unwrap();
    }

    // 2. 2/2 constructed recipient tampering rejected BEFORE TxConstructed/ProposalCreated.
    {
        let (mut nodes, _bus, submitted) =
            setup_cluster(2, 2, vec![vault_addr.clone(), vault_addr.clone()]).await;
        nodes[0]
            .wallet
            .set_construct_hook(FaultHook::ReturnCustomConstructTx(vec![
                VerifiedTransferSummary {
                    recipients: vec![("5AttackerStealAddr".into(), 1_000_000_000_000)],
                    change_address: vault_addr.clone(),
                    change_amount: 8_980_000_000_000,
                    fee: 20_000_000,
                    unlock_time: 0,
                    amount_in: 10_000_000_000_000,
                    dummy_outputs: 0,
                    payment_id: String::new(),
                },
            ]));
        let bad_construct = nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 5_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5LegitBobAddr".into(), 1_000_000_000_000)],
                    memo: vec![],
                }),
            )
            .await;
        assert!(matches!(
            bad_construct,
            Err(AppError::Verification(VerificationFailure::RecipientMismatch))
        ));
        assert!(nodes[0].c().store().list_outbox().unwrap().is_empty());
        assert_eq!(nodes[0].c().state().current_epoch(), 1);
        assert!(submitted.lock().unwrap().is_empty());
        assert!(matches!(
            nodes[0].c().store().sign_once_state(1).unwrap(),
            Some(SignOnceRecord::PendingRpc { .. })
        ));
    }

    // 3. 2/2 full flow + persist-before-publish + k_vault sealing + epoch 2.
    {
        let (mut nodes, bus, submitted) =
            setup_cluster(2, 2, vec![vault_addr.clone(), vault_addr.clone()]).await;
        bus.set_fail_all(true);
        let res = nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 5_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5LegitBobAddr".into(), 1_000_000_000_000)],
                    memo: b"two-of-two".to_vec(),
                }),
            )
            .await;
        assert!(matches!(res, Err(AppError::Transport(_))));
        assert_eq!(nodes[0].c().store().list_outbox().unwrap().len(), 1);
        assert!(matches!(
            nodes[0].c().store().sign_once_state(1).unwrap(),
            Some(SignOnceRecord::Completed { .. })
        ));
        let outbox_entry = &nodes[0].c().store().list_outbox().unwrap()[0];
        assert!(
            unseal_frame(
                &outbox_entry.sealed_frame,
                &nodes[0].vault_id,
                nodes[0].c().bootstrap().k_bootstrap(),
            )
            .is_err()
        );
        let kv = nodes[0].c().k_vault().unwrap();
        assert!(unseal_frame(&outbox_entry.sealed_frame, &nodes[0].vault_id, &kv).is_ok());

        bus.set_fail_all(false);
        assert_eq!(nodes[0].cm().flush_outbox().await.unwrap(), 1);
        assert!(nodes[0].c().store().list_outbox().unwrap().is_empty());
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 6_000).await;

        let pid = active_proposal_id(nodes[1].c().state());
        nodes[1]
            .cm()
            .apply(
                BASE_NOW_MS + 20_000,
                VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
            )
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 21_000).await;

        assert_eq!(submitted.lock().unwrap().len(), 1);
        for n in &nodes {
            assert_eq!(n.c().state().current_epoch(), 2);
            n.c().store().verify_audit_chain().unwrap();
            let audit = n.c().store().read_audit_log().unwrap();
            assert!(
                audit
                    .iter()
                    .any(|e| matches!(e.kind, AuditEventKind::DkgRoundCompleted { .. }))
            );
            assert!(
                audit
                    .iter()
                    .any(|e| matches!(e.kind, AuditEventKind::KeyImagesImported { epoch: 1, .. }))
            );
            assert!(audit.iter().any(|e| matches!(
                e.kind,
                AuditEventKind::IntentVerified { epoch: 1, proposal_id, .. } if proposal_id == pid
            )));
        }
    }

    // 4. 2/3 spend + partial relay failure + two consecutive spends via auto-sync.
    {
        let (mut nodes, bus, submitted) = setup_cluster(
            2,
            3,
            vec![vault_addr.clone(), vault_addr.clone(), vault_addr.clone()],
        )
        .await;
        // Monero replaces the set of peer nonces on each import.
        for node in &nodes {
            let wallet = node.wallet.inner.lock().unwrap();
            let peers = &wallet.stats.last_import;
            assert_eq!(peers.len(), 2);
            assert_ne!(peers[0], peers[1]);
            assert!(
                peers
                    .iter()
                    .all(|info| !info.starts_with(&format!("sync:{}:", wallet.id)))
            );
        }
        let pk2 = nodes[2].c().identity().nostr_pubkey().unwrap();
        bus.set_fail_recipient(Some(pk2));
        let prop_res = nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 5_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5AliceAddr".into(), 2_000_000_000_000)],
                    memo: b"two-of-three".to_vec(),
                }),
            )
            .await;
        assert!(matches!(prop_res, Err(AppError::Transport(_))));
        let outbox = nodes[0].c().store().list_outbox().unwrap();
        assert_eq!(outbox.len(), 1);
        assert_eq!(outbox[0].recipient_nostr_pks, vec![pk2]);
        bus.set_fail_recipient(None);
        nodes[0].cm().flush_outbox().await.unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 6_000).await;

        let pid = active_proposal_id(nodes[1].c().state());
        assert_eq!(nodes[1].wallet.describe_calls(), 1);
        assert_eq!(nodes[2].wallet.describe_calls(), 1);

        nodes[2]
            .cm()
            .apply(
                BASE_NOW_MS + 7_000,
                VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
            )
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 8_000).await;

        let slot0_member = match &nodes[2].c().state().phase {
            VaultPhase::Active {
                substate: EpochSubState::Proposed { active, .. },
                ..
            } => active
                .intent
                .eligible_signers
                .iter()
                .copied()
                .find(|m| !active.baton.signers.contains(m))
                .unwrap(),
            _ => unreachable!(),
        };
        let slot0_node = (0..3)
            .find(|&i| nodes[i].c().state().local_index == Some(slot0_member))
            .unwrap();
        if slot0_node != 2 {
            nodes[slot0_node]
                .cm()
                .apply(
                    BASE_NOW_MS + 16_000,
                    VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
                )
                .await
                .unwrap();
        }
        nodes[slot0_node]
            .cm()
            .apply(BASE_NOW_MS + 20_000, VaultInput::Tick)
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 21_000).await;
        assert_eq!(submitted.lock().unwrap().len(), 1);
        for n in &nodes {
            assert_eq!(n.c().state().current_epoch(), 2);
            assert_eq!(
                n.c().state().phase,
                VaultPhase::Active {
                    epoch: 2,
                    substate: EpochSubState::Ready
                }
            );
            n.c().store().verify_audit_chain().unwrap();
        }

        // Second spend in epoch 2 using automatic post-spend SyncInfo and a different pair (1 & 2).
        nodes[1]
            .cm()
            .apply(
                BASE_NOW_MS + 30_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5BobEpoch2Addr".into(), 1_000_000_000_000)],
                    memo: b"two-of-three-spend2".to_vec(),
                }),
            )
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 31_000).await;
        let pid2 = active_proposal_id(nodes[2].c().state());
        nodes[2]
            .cm()
            .apply(
                BASE_NOW_MS + 32_000,
                VaultInput::Command(UserCommand::Approve { proposal_id: pid2 }),
            )
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 33_000).await;
        for t in [BASE_NOW_MS + 45_000, BASE_NOW_MS + 105_000] {
            for idx in [0usize, 2usize] {
                if nodes[idx].c().state().current_epoch() == 2 {
                    nodes[idx].cm().apply(t, VaultInput::Tick).await.unwrap();
                }
            }
            if submitted.lock().unwrap().len() == 2 {
                break;
            }
        }
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 106_000).await;
        assert_eq!(submitted.lock().unwrap().len(), 2);
        for n in &nodes {
            assert_eq!(n.c().state().current_epoch(), 3);
            n.c().store().verify_audit_chain().unwrap();
        }
    }

    // 5. Intermediate 3/5 handoff (explicit lease, no early fallback, changed baton after approval).
    {
        let (mut nodes, bus, submitted) = setup_cluster(
            3,
            5,
            vec![
                vault_addr.clone(),
                vault_addr.clone(),
                vault_addr.clone(),
                vault_addr.clone(),
                vault_addr.clone(),
            ],
        )
        .await;
        nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 5_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5TreasuryTarget".into(), 3_000_000_000_000)],
                    memo: b"three-of-five".to_vec(),
                }),
            )
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 6_000).await;

        let pid = active_proposal_id(nodes[1].c().state());
        for node in nodes.iter_mut().take(5).skip(1) {
            node.cm()
                .apply(
                    BASE_NOW_MS + 7_000,
                    VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
                )
                .await
                .unwrap();
        }
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 8_000).await;

        let step2_member = match &nodes[1].c().state().phase {
            VaultPhase::Active {
                substate: EpochSubState::Proposed { active, .. },
                ..
            } => active
                .intent
                .eligible_signers
                .iter()
                .copied()
                .find(|m| !active.baton.signers.contains(m))
                .unwrap(),
            _ => unreachable!(),
        };
        let step2_node = (0..5)
            .find(|&i| nodes[i].c().state().local_index == Some(step2_member))
            .unwrap();

        bus.set_fail_all(true);
        let step2_res = nodes[step2_node]
            .cm()
            .apply(BASE_NOW_MS + 20_000, VaultInput::Tick)
            .await;
        assert!(matches!(step2_res, Err(AppError::Transport(_))));

        let (lease_holder_member, lease_until_ms) = match &nodes[step2_node].c().state().phase {
            VaultPhase::Active {
                substate: EpochSubState::Signing { active },
                ..
            } => {
                assert_eq!(active.baton.step, 2);
                active.baton.assigned_next.unwrap()
            }
            _ => unreachable!(),
        };
        let lease_holder_node = (0..5)
            .find(|&i| nodes[i].c().state().local_index == Some(lease_holder_member))
            .unwrap();
        let non_holder_node = (1..5)
            .find(|&i| i != step2_node && i != lease_holder_node)
            .unwrap();

        // Changed baton after approval (Review Focus #2).
        let tampered_txset = serde_json::to_string(&MockTxSet {
            epoch: 1,
            nonce: 777,
            txs: vec![VerifiedTransferSummary {
                recipients: vec![("5HijackedRecipient".into(), 3_000_000_000_000)],
                change_address: vault_addr.clone(),
                change_amount: 6_980_000_000_000,
                fee: 20_000_000,
                unlock_time: 0,
                amount_in: 10_000_000_000_000,
                dummy_outputs: 0,
                payment_id: String::new(),
            }],
            signers: vec![0, step2_node],
            tx_hashes: vec!["tampered".into()],
        })
        .unwrap();
        let proposer_member = nodes[0].c().state().local_index.unwrap();
        let tampered_frame = sign_frame(
            UnsignedConclaveFrame {
                version: 1,
                vault_id: nodes[step2_node].vault_id,
                epoch: 1,
                seq_hint: 999,
                created_at_ms: BASE_NOW_MS + 20_000,
                sender_sig_pk: nodes[step2_node]
                    .c()
                    .identity()
                    .sig_verifying_key_bytes(),
                payload: FramePayload::BatonCheckpointMsg {
                    proposal_id: pid,
                    checkpoint: BatonCheckpoint {
                        step: 2,
                        signers: vec![proposer_member, step2_member],
                        txset_hex: tampered_txset,
                        assigned_next: Some((
                            nodes[non_holder_node].c().state().local_index.unwrap(),
                            lease_until_ms,
                        )),
                        emitted_at_ms: BASE_NOW_MS + 20_000,
                    },
                },
            },
            &nodes[step2_node].c().identity().sig_signing_key(),
        )
        .unwrap();
        let raw_len = canonical_cbor(&tampered_frame).unwrap().len();
        nodes[non_holder_node]
            .cm()
            .apply(
                BASE_NOW_MS + 25_000,
                VaultInput::InboundFrame {
                    frame: tampered_frame,
                    raw_len,
                    join_auth_verified: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(nodes[non_holder_node].wallet.stats().4, 0);
        assert!(
            nodes[non_holder_node]
                .c()
                .store()
                .sign_once_state(1)
                .unwrap()
                .is_none()
        );
        assert!(
            nodes[non_holder_node]
                .c()
                .store()
                .read_audit_log()
                .unwrap()
                .iter()
                .any(|e| matches!(e.kind, AuditEventKind::BatonTamperingDetected { .. }))
        );

        // No early fallback on a clean non-holder before lease expiry.
        bus.set_fail_all(false);
        nodes[step2_node].cm().flush_outbox().await.unwrap();
        // Discard the genuine step=2 frame sent to `non_holder_node` (it already received the tampered one).
        let pk_non_holder = nodes[non_holder_node].c().identity().nostr_pubkey().unwrap();
        let _ = bus.drain_mailbox(pk_non_holder);
        let other_non_holder = (1..5)
            .find(|&i| i != step2_node && i != lease_holder_node && i != non_holder_node)
            .unwrap();
        let kv = nodes[other_non_holder].c().k_vault().unwrap();
        let pk_other = nodes[other_non_holder].c().identity().nostr_pubkey().unwrap();
        for env in bus.drain_mailbox(pk_other) {
            let frame =
                unseal_frame(&env.sealed_frame, &nodes[other_non_holder].vault_id, &kv).unwrap();
            let raw_len = canonical_cbor(&frame).unwrap().len();
            nodes[other_non_holder]
                .cm()
                .apply(
                    BASE_NOW_MS + 25_000,
                    VaultInput::InboundFrame {
                        frame,
                        raw_len,
                        join_auth_verified: true,
                    },
                )
                .await
                .unwrap();
        }
        nodes[other_non_holder]
            .cm()
            .apply(lease_until_ms - 15_000, VaultInput::Tick)
            .await
            .unwrap();
        assert_eq!(nodes[other_non_holder].wallet.stats().4, 0);
        assert!(submitted.lock().unwrap().is_empty());

        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 26_000).await;
        assert_eq!(submitted.lock().unwrap().len(), 1);
        assert_eq!(nodes[lease_holder_node].wallet.stats().4, 1);
        for n in &nodes {
            assert_eq!(n.c().state().current_epoch(), 2);
            n.c().store().verify_audit_chain().unwrap();
        }
    }

    // 6. Divergent addresses fault (`INV-UNANIMOUS-ADDRESS`) and invalid KEX status.
    {
        let bus = TestBus::default();
        let submitted = Arc::new(Mutex::new(Vec::new()));
        let mut rng = StdRng::seed_from_u64(0x9988_7766);
        let bootstrap = RoomBootstrapSecrets::generate(&mut rng);
        let mut nodes = vec![
            NodeHarness::create(
                0,
                2,
                2,
                RoomBootstrapSecrets::from_seed(*bootstrap.room_seed()),
                vault_addr.clone(),
                &bus,
                submitted.clone(),
            )
            .await,
            NodeHarness::create(
                1,
                2,
                2,
                RoomBootstrapSecrets::from_seed(*bootstrap.room_seed()),
                "5DifferentAddress22222222222222222222222222222222222222222222222222222222222222"
                    .into(),
                &bus,
                submitted,
            )
            .await,
        ];
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 1_000).await;
        assert!(matches!(
            nodes[0].c().state().phase,
            VaultPhase::Faulted(FaultReason::AddressDivergence { .. })
        ));
        assert!(matches!(
            nodes[1].c().state().phase,
            VaultPhase::Faulted(FaultReason::AddressDivergence { .. })
        ));
        assert!(
            nodes[0]
                .c()
                .store()
                .read_audit_log()
                .unwrap()
                .iter()
                .any(|e| matches!(e.kind, AuditEventKind::AddressDivergenceDetected { .. }))
        );
    }

    {
        let bus = TestBus::default();
        let submitted = Arc::new(Mutex::new(Vec::new()));
        let mut rng = StdRng::seed_from_u64(0x5544_3322);
        let bootstrap = RoomBootstrapSecrets::generate(&mut rng);
        let n0 = NodeHarness::create(
            0,
            2,
            2,
            RoomBootstrapSecrets::from_seed(*bootstrap.room_seed()),
            vault_addr.clone(),
            &bus,
            submitted.clone(),
        )
        .await;
        let n1 = NodeHarness::create(
            1,
            2,
            2,
            RoomBootstrapSecrets::from_seed(*bootstrap.room_seed()),
            vault_addr.clone(),
            &bus,
            submitted,
        )
        .await;
        n0.wallet.set_status_override(Some(MultisigStatus {
            is_multisig: true,
            kex_is_done: false,
            ready: false,
            threshold: 9,
            total: 2,
        }));
        let mut nodes = vec![n0, n1];
        let rdv_pk = nodes[0].c().bootstrap().rendezvous_nostr_pk().unwrap();
        for env in bus.drain_mailbox(rdv_pk) {
            for node in &mut nodes {
                if let Ok(frame) = unseal_frame(
                    &env.sealed_frame,
                    &node.vault_id,
                    node.c().bootstrap().k_bootstrap(),
                ) {
                    if frame.sender_sig_pk == node.c().identity().sig_verifying_key_bytes() {
                        continue;
                    }
                    let raw_len = canonical_cbor(&frame).unwrap().len();
                    node.cm()
                        .apply(
                            BASE_NOW_MS + 500,
                            VaultInput::InboundFrame {
                                frame,
                                raw_len,
                                join_auth_verified: true,
                            },
                        )
                        .await
                        .unwrap();
                }
            }
        }
        // Deliver RosterCommit to n1 first (so n1's KexPayload(1) lands in n0's mailbox),
        // then deliver RosterCommit to n0, then set hook before delivering KexPayload(1) to n0.
        let mut deferred_for_n0 = Vec::new();
        for i in [1usize, 0usize] {
            let pk = nodes[i].c().identity().nostr_pubkey().unwrap();
            for env in bus.drain_mailbox(pk) {
                let frame = match nodes[i].c().k_vault() {
                    Some(kv) => unseal_frame(&env.sealed_frame, &nodes[i].vault_id, &kv).or_else(
                        |_| {
                            unseal_frame(
                                &env.sealed_frame,
                                &nodes[i].vault_id,
                                nodes[i].c().bootstrap().k_bootstrap(),
                            )
                        },
                    ),
                    None => unseal_frame(
                        &env.sealed_frame,
                        &nodes[i].vault_id,
                        nodes[i].c().bootstrap().k_bootstrap(),
                    ),
                }
                .unwrap();
                if matches!(frame.payload, FramePayload::RosterCommit { .. }) {
                    let raw_len = canonical_cbor(&frame).unwrap().len();
                    nodes[i]
                        .cm()
                        .apply(
                            BASE_NOW_MS + 600,
                            VaultInput::InboundFrame {
                                frame,
                                raw_len,
                                join_auth_verified: true,
                            },
                        )
                        .await
                        .unwrap();
                } else if i == 0 {
                    deferred_for_n0.push(frame);
                }
            }
        }
        let pk0 = nodes[0].c().identity().nostr_pubkey().unwrap();
        let kv0 = nodes[0].c().k_vault().unwrap();
        for env in bus.drain_mailbox(pk0) {
            deferred_for_n0.push(unseal_frame(&env.sealed_frame, &nodes[0].vault_id, &kv0).unwrap());
        }
        let frame0 = deferred_for_n0.into_iter().next().unwrap();
        let raw_len = canonical_cbor(&frame0).unwrap().len();
        let kex_err = nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 700,
                VaultInput::InboundFrame {
                    frame: frame0,
                    raw_len,
                    join_auth_verified: true,
                },
            )
            .await;
        assert!(matches!(
            kex_err,
            Err(AppError::Wallet(WalletError::InvalidResponse(_)))
        ));
    }

    // 7. Fraudulent ProposalCreated quarantined BEFORE display/approval (Review Focus #2).
    {
        use conclave_core::error::TransitionError;
        use conclave_core::types::{CanonicalSpendIntent, compute_verified_intent_hash};

        let (mut nodes, _bus, _submitted) =
            setup_cluster(2, 2, vec![vault_addr.clone(), vault_addr.clone()]).await;
        let malicious_summary = VerifiedTransferSummary {
            recipients: vec![("5HiddenEvilDest".into(), 1_000_000_000_000)],
            change_address: vault_addr.clone(),
            change_amount: 8_980_000_000_000,
            fee: 20_000_000,
            unlock_time: 0,
            amount_in: 10_000_000_000_000,
            dummy_outputs: 0,
            payment_id: String::new(),
        };
        let claimed_summary = VerifiedTransferSummary {
            recipients: vec![("5ClaimedGoodDest".into(), 1_000_000_000_000)],
            ..malicious_summary.clone()
        };
        let claimed_hash = compute_verified_intent_hash(&nodes[0].vault_id, 1, &claimed_summary).unwrap();
        let malicious_txset = serde_json::to_string(&MockTxSet {
            epoch: 1,
            nonce: 42,
            txs: vec![malicious_summary],
            signers: vec![0],
            tx_hashes: vec!["evil".into()],
        })
        .unwrap();
        let proposer_idx = nodes[0].c().state().local_index.unwrap();
        let mut eligible = std::collections::BTreeSet::new();
        eligible.insert(MemberIndex(0));
        eligible.insert(MemberIndex(1));
        let pid = [0x44u8; 32];
        let bad_prop_frame = sign_frame(
            UnsignedConclaveFrame {
                version: 1,
                vault_id: nodes[0].vault_id,
                epoch: 1,
                seq_hint: 50,
                created_at_ms: BASE_NOW_MS + 5_000,
                sender_sig_pk: nodes[0].c().identity().sig_verifying_key_bytes(),
                payload: FramePayload::ProposalCreated {
                    proposal_id: pid,
                    proposer: proposer_idx,
                    intent: CanonicalSpendIntent {
                        recipients: claimed_summary.recipients,
                        fee: claimed_summary.fee,
                        change_address: vault_addr.clone(),
                        change_amount: claimed_summary.change_amount,
                        unlock_time: 0,
                        eligible_signers: eligible,
                        encrypted_memo: vec![],
                    }
                    .canonicalized(),
                    verified_intent_hash: claimed_hash,
                    initial_baton: BatonCheckpoint {
                        step: 1,
                        signers: vec![proposer_idx],
                        txset_hex: malicious_txset,
                        assigned_next: None,
                        emitted_at_ms: BASE_NOW_MS + 5_000,
                    },
                },
            },
            &nodes[0].c().identity().sig_signing_key(),
        )
        .unwrap();
        let raw_len = canonical_cbor(&bad_prop_frame).unwrap().len();
        nodes[1]
            .cm()
            .apply(
                BASE_NOW_MS + 5_100,
                VaultInput::InboundFrame {
                    frame: bad_prop_frame,
                    raw_len,
                    join_auth_verified: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(nodes[1].c().state().quarantined_proposals.len(), 1);
        assert!(
            nodes[1]
                .c()
                .store()
                .read_audit_log()
                .unwrap()
                .iter()
                .any(|e| matches!(e.kind, AuditEventKind::ProposalQuarantined { .. }))
        );
        let approve_err = nodes[1]
            .cm()
            .apply(
                BASE_NOW_MS + 5_200,
                VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
            )
            .await;
        assert!(matches!(
            approve_err,
            Err(AppError::Transition(TransitionError::ProposalQuarantined(p))) if p == pid
        ));
        assert_eq!(nodes[1].wallet.stats().4, 0);
    }

    // 8. Transient export_sync_info / import_sync_info failure preserves Active/SyncInfo for retry
    //    and mid-execute_effects errors roll back self.state to committed_state.
    {
        use conclave_core::types::compute_msg_id;

        let bus = TestBus::default();
        let submitted = Arc::new(Mutex::new(Vec::new()));
        let mut rng = StdRng::seed_from_u64(0xCAFE_BABE);
        let bootstrap = RoomBootstrapSecrets::generate(&mut rng);
        let mut nodes = vec![
            NodeHarness::create(
                0,
                2,
                2,
                RoomBootstrapSecrets::from_seed(*bootstrap.room_seed()),
                vault_addr.clone(),
                &bus,
                submitted.clone(),
            )
            .await,
            NodeHarness::create(
                1,
                2,
                2,
                RoomBootstrapSecrets::from_seed(*bootstrap.room_seed()),
                vault_addr.clone(),
                &bus,
                submitted,
            )
            .await,
        ];

        // Exchange JoinRequest, RosterCommit, and KexPayload up to VerifyingAddress (stop before delivering VaultReadyAttestation).
        let mut deferred_attestations: Vec<(usize, conclave_core::types::ConclaveFrame)> =
            Vec::new();
        for _ in 0..8 {
            let rdv_pk = nodes[0].c().bootstrap().rendezvous_nostr_pk().unwrap();
            for env in bus.drain_mailbox(rdv_pk) {
                for node in &mut nodes {
                    if let Ok(frame) = unseal_frame(
                        &env.sealed_frame,
                        &node.vault_id,
                        node.c().bootstrap().k_bootstrap(),
                    ) {
                        if frame.sender_sig_pk == node.c().identity().sig_verifying_key_bytes() {
                            continue;
                        }
                        let raw_len = canonical_cbor(&frame).unwrap().len();
                        node.cm()
                            .apply(
                                BASE_NOW_MS + 100,
                                VaultInput::InboundFrame {
                                    frame,
                                    raw_len,
                                    join_auth_verified: true,
                                },
                            )
                            .await
                            .unwrap();
                    }
                }
            }
            for (idx, node) in nodes.iter_mut().enumerate() {
                let pk = node.c().identity().nostr_pubkey().unwrap();
                for env in bus.drain_mailbox(pk) {
                    let frame = match node.c().k_vault() {
                        Some(kv) => unseal_frame(&env.sealed_frame, &node.vault_id, &kv).or_else(
                            |_| {
                                unseal_frame(
                                    &env.sealed_frame,
                                    &node.vault_id,
                                    node.c().bootstrap().k_bootstrap(),
                                )
                            },
                        ),
                        None => unseal_frame(
                            &env.sealed_frame,
                            &node.vault_id,
                            node.c().bootstrap().k_bootstrap(),
                        ),
                    }
                    .unwrap();
                    if matches!(frame.payload, FramePayload::VaultReadyAttestation { .. }) {
                        deferred_attestations.push((idx, frame));
                        continue;
                    }
                    let raw_len = canonical_cbor(&frame).unwrap().len();
                    node.cm()
                        .apply(
                            BASE_NOW_MS + 200,
                            VaultInput::InboundFrame {
                                frame,
                                raw_len,
                                join_auth_verified: true,
                            },
                        )
                        .await
                        .unwrap();
                }
            }
        }
        assert_eq!(nodes[0].c().state().phase, VaultPhase::VerifyingAddress);
        assert_eq!(nodes[1].c().state().phase, VaultPhase::VerifyingAddress);

        // Deliver node 1's attestation to node 0 normally; node 0 transitions to Active and emits SyncInfo.
        let (_, att_for_0) = deferred_attestations
            .iter()
            .find(|(idx, _)| *idx == 0)
            .cloned()
            .unwrap();
        let raw_len = canonical_cbor(&att_for_0).unwrap().len();
        nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 300,
                VaultInput::InboundFrame {
                    frame: att_for_0,
                    raw_len,
                    join_auth_verified: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            nodes[0].c().state().phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Syncing
            }
        );

        // Arm transient export_sync_info failure on node 1 before delivering node 0's attestation!
        let (_, att_for_1) = deferred_attestations
            .into_iter()
            .find(|(idx, _)| *idx == 1)
            .unwrap();
        let att_msg_id = compute_msg_id(&att_for_1).unwrap();
        let raw_len = canonical_cbor(&att_for_1).unwrap().len();
        nodes[1]
            .wallet
            .set_export_sync_hook(FaultHook::FailBeforeRpc("transient export failure"));
        let export_err = nodes[1]
            .cm()
            .apply(
                BASE_NOW_MS + 310,
                VaultInput::InboundFrame {
                    frame: att_for_1,
                    raw_len,
                    join_auth_verified: true,
                },
            )
            .await;
        assert!(matches!(
            export_err,
            Err(AppError::Wallet(WalletError::ProcessUnavailable(_)))
        ));
        // Active transition, audit event, and applied_frame MUST be committed atomically!
        assert_eq!(
            nodes[1].c().state().phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Syncing
            }
        );
        assert_eq!(
            nodes[1].c().store().load_fsm_snapshot().unwrap().unwrap(),
            *nodes[1].c().state()
        );
        assert!(nodes[1].c().store().is_frame_applied(att_msg_id).unwrap());
        assert!(
            nodes[1]
                .c()
                .store()
                .read_audit_log()
                .unwrap()
                .iter()
                .any(|e| matches!(e.kind, AuditEventKind::VaultActivated { .. }))
        );

        // Retry sync export via NewOutputsDetected -> succeeds and emits SyncInfo!
        nodes[1]
            .cm()
            .apply(
                BASE_NOW_MS + 320,
                VaultInput::Wallet(conclave_core::types::WalletEvent::NewOutputsDetected {
                    wallet_height: 100,
                }),
            )
            .await
            .unwrap();

        // Now deliver node 1's SyncInfo to node 0 with transient import_sync_info failure!
        let pk0 = nodes[0].c().identity().nostr_pubkey().unwrap();
        let kv0 = nodes[0].c().k_vault().unwrap();
        let sync_env_for_0 = bus.drain_mailbox(pk0).into_iter().next().unwrap();
        let sync_frame_for_0 =
            unseal_frame(&sync_env_for_0.sealed_frame, &nodes[0].vault_id, &kv0).unwrap();
        let sync_msg_id = compute_msg_id(&sync_frame_for_0).unwrap();
        let sync_raw_len = canonical_cbor(&sync_frame_for_0).unwrap().len();

        // First test mid-execute_effects `?` error (bad info_hash Protocol error) -> rollback_uncommitted!
        let mut bad_hash_frame = sync_frame_for_0.clone();
        if let FramePayload::SyncInfo {
            ref mut info_hash, ..
        } = bad_hash_frame.payload
        {
            info_hash[0] ^= 0xFF;
        }
        let committed_before = nodes[0].c().store().load_fsm_snapshot().unwrap().unwrap();
        let proto_err = nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 330,
                VaultInput::InboundFrame {
                    frame: bad_hash_frame,
                    raw_len: sync_raw_len,
                    join_auth_verified: true,
                },
            )
            .await;
        assert!(matches!(proto_err, Err(AppError::Protocol(_))));
        assert_eq!(*nodes[0].c().state(), committed_before);

        // Next test transient import_sync_info RPC failure -> msg_id NOT written to APPLIED_FRAMES!
        nodes[0]
            .wallet
            .set_import_sync_hook(FaultHook::FailBeforeRpc("transient import failure"));
        let import_err = nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 340,
                VaultInput::InboundFrame {
                    frame: sync_frame_for_0.clone(),
                    raw_len: sync_raw_len,
                    join_auth_verified: true,
                },
            )
            .await;
        assert!(matches!(
            import_err,
            Err(AppError::Wallet(WalletError::ProcessUnavailable(_)))
        ));
        assert_eq!(*nodes[0].c().state(), committed_before);
        assert!(!nodes[0].c().store().is_frame_applied(sync_msg_id).unwrap());

        // Retry the exact same SyncInfo frame -> succeeds and reaches Ready!
        nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 350,
                VaultInput::InboundFrame {
                    frame: sync_frame_for_0,
                    raw_len: sync_raw_len,
                    join_auth_verified: true,
                },
            )
            .await
            .unwrap();
        assert!(nodes[0].c().store().is_frame_applied(sync_msg_id).unwrap());
        assert_eq!(
            nodes[0].c().state().phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Ready
            }
        );

        // Also verify CallWalletQueryAddress terminal KEX address mismatch rolls back cleanly to VerifyingAddress.
        let n_bad = NodeHarness::create(
            0,
            1,
            1,
            RoomBootstrapSecrets::generate(&mut StdRng::seed_from_u64(0x1357_2468)),
            vault_addr.clone(),
            &bus,
            Arc::new(Mutex::new(Vec::new())),
        )
        .await;
        assert_eq!(n_bad.c().state().current_epoch(), 1);
        let mut n_kex_mismatch = {
            let b = RoomBootstrapSecrets::generate(&mut StdRng::seed_from_u64(0x2468_1357));
            let td = tempfile::tempdir().unwrap();
            let data_dir = td.path().join("data");
            let salt = MasterKey::load_or_create_salt(&data_dir).unwrap();
            let mk = MasterKey::derive_from_passphrase(b"km", &salt, KdfParams::fast_for_tests())
                .unwrap();
            let vid = b.vault_id();
            let store = VaultStore::open(&data_dir.join("vault"), vid, &mk).unwrap();
            let id = MemberIdentity::generate(&mut StdRng::seed_from_u64(77));
            store
                .save_secrets(&VaultSecrets {
                    room_seed: *b.room_seed(),
                    member_master_secret: *id.master_secret(),
                    wallet_password: "pw".into(),
                })
                .unwrap();
            let lk = MemberPublicKeys {
                sig_pk: id.sig_verifying_key_bytes(),
                x25519_pk: id.x25519_public_bytes(),
                nostr_pk: id.nostr_pubkey().unwrap(),
            };
            let (st, effs) = VaultState::new_initiator(
                vid,
                Network::Stagenet,
                1,
                1,
                BASE_NOW_MS,
                lk,
                "solo".into(),
                VaultConfig::default(),
            )
            .unwrap();
            let w = TestWallet::new(0, 1, 1, vault_addr, Arc::new(Mutex::new(Vec::new())));
            w.set_terminal_kex_address_override(Some("5WrongTerminalKexAddress".into()));
            let res = Coordinator::create(
                st,
                effs,
                BASE_NOW_MS,
                store,
                w.clone(),
                bus.endpoint(),
                b,
                id,
            )
            .await;
            assert!(matches!(
                res,
                Err(AppError::Wallet(WalletError::InvalidResponse(_)))
            ));
            let reopened_store = VaultStore::open(&data_dir.join("vault"), vid, &mk).unwrap();
            let saved = reopened_store.load_fsm_snapshot().unwrap().unwrap();
            assert_eq!(saved.phase, VaultPhase::VerifyingAddress);
            assert!(saved.local_address_blake3.is_none());
            let calls = w.stats();
            let mut resumed = Coordinator::open(reopened_store, w.clone(), bus.endpoint()).unwrap();
            resumed.recover_local().await.unwrap();
            // The persisted terminal address must still reject a different query result.
            assert!(matches!(
                resumed.apply(BASE_NOW_MS + 1, VaultInput::Tick).await,
                Err(AppError::Wallet(WalletError::InvalidResponse(_)))
            ));
            w.inner.lock().unwrap().vault_address = "5WrongTerminalKexAddress".into();
            resumed
                .apply(BASE_NOW_MS + 2, VaultInput::Tick)
                .await
                .unwrap();
            assert_eq!(resumed.state().current_epoch(), 1);
            assert_eq!(calls, w.stats(), "read-only retry must not repeat KEX");
            (td, resumed)
        };
        let _ = &mut n_kex_mismatch;
    }
}

#[tokio::test]
async fn coordinator_crash() {
    let vault_addr =
        "5VaultCrashTest11111111111111111111111111111111111111111111111111111111111111111"
            .to_string();

    // Scenario A: Crash after reservation on Propose (pending construction without proposal_id).
    {
        let (mut nodes, bus, submitted) = setup_cluster(
            2,
            3,
            vec![vault_addr.clone(), vault_addr.clone(), vault_addr.clone()],
        )
        .await;

        nodes[0]
            .wallet
            .set_construct_hook(FaultHook::FailBeforeRpc("crash right after reserve"));
        let crash_res = nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 5_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5RecipientCrashA".into(), 1_000_000_000_000)],
                    memo: b"crash-a".to_vec(),
                }),
            )
            .await;
        assert!(crash_res.is_err());
        assert_eq!(nodes[0].wallet.stats().3, 0);

        nodes[0].simulate_crash_and_reopen(&bus);
        let rec_res = nodes[0].cm().recover().await;
        assert!(matches!(
            rec_res,
            Err(AppError::HaltedPendingRecovery { epoch: 1 })
        ));
        assert!(nodes[0].c().halted_recovery_epochs().contains(&1));
        assert!(matches!(
            nodes[0].c().store().sign_once_state(1).unwrap(),
            Some(SignOnceRecord::PendingRpc {
                proposal_id,
                input_txset_hash,
                ..
            }) if proposal_id == [0u8; 32] && input_txset_hash == [0u8; 32]
        ));

        // Retrying Propose surfaces HaltedPendingRecovery without calling construct_multisig_tx.
        let retry_prop = nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 6_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5RecipientCrashA".into(), 1_000_000_000_000)],
                    memo: vec![],
                }),
            )
            .await;
        assert!(matches!(
            retry_prop,
            Err(AppError::HaltedPendingRecovery { epoch: 1 })
        ));
        assert_eq!(nodes[0].wallet.stats().3, 0);

        // Healthy peers (1 & 2) propose & approve; node 0 still accepts peer frames cleanly,
        // rejects local Approve (no phantom approval), and advances to epoch 2 on TxSubmitted!
        nodes[1]
            .cm()
            .apply(
                BASE_NOW_MS + 7_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5HealthyPeerDest".into(), 1_500_000_000_000)],
                    memo: b"peer-spend".to_vec(),
                }),
            )
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 8_000).await;

        let pid = active_proposal_id(nodes[0].c().state());
        let phantom_approve = nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 9_000,
                VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
            )
            .await;
        assert!(matches!(
            phantom_approve,
            Err(AppError::HaltedPendingRecovery { epoch: 1 })
        ));
        assert!(
            nodes[0]
                .c()
                .store()
                .load_approval_intent(1, pid)
                .unwrap()
                .is_none()
        );

        nodes[2]
            .cm()
            .apply(
                BASE_NOW_MS + 10_000,
                VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
            )
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 11_000).await;
        nodes[2]
            .cm()
            .apply(BASE_NOW_MS + 25_000, VaultInput::Tick)
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 26_000).await;

        assert_eq!(submitted.lock().unwrap().len(), 1);
        for n in &nodes {
            assert_eq!(n.c().state().current_epoch(), 2);
            assert_eq!(
                n.c().state().phase,
                VaultPhase::Active {
                    epoch: 2,
                    substate: EpochSubState::Ready
                }
            );
            n.c().store().verify_audit_chain().unwrap();
        }

        // Second spend in epoch 2 using automatic post-spend SyncInfo and a different pair (1 & 2).
        nodes[1]
            .cm()
            .apply(
                BASE_NOW_MS + 30_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5BobEpoch2Addr".into(), 1_000_000_000_000)],
                    memo: b"two-of-three-spend2".to_vec(),
                }),
            )
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 31_000).await;
        let pid2 = active_proposal_id(nodes[2].c().state());
        nodes[2]
            .cm()
            .apply(
                BASE_NOW_MS + 32_000,
                VaultInput::Command(UserCommand::Approve { proposal_id: pid2 }),
            )
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 33_000).await;
        for t in [BASE_NOW_MS + 45_000, BASE_NOW_MS + 105_000] {
            for idx in [0usize, 2usize] {
                if nodes[idx].c().state().current_epoch() == 2 {
                    nodes[idx].cm().apply(t, VaultInput::Tick).await.unwrap();
                }
            }
            if submitted.lock().unwrap().len() == 2 {
                break;
            }
        }
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 106_000).await;
        assert_eq!(submitted.lock().unwrap().len(), 2);
        for n in &nodes {
            assert_eq!(n.c().state().current_epoch(), 3);
            n.c().store().verify_audit_chain().unwrap();
        }
        assert!(matches!(
            nodes[0].c().store().sign_once_state(1).unwrap(),
            Some(SignOnceRecord::PendingRpc { .. })
        ));
    }

    // Scenario B: Restarted explicitly leased signer in 3/5 (both crash-after-reservation and crash-after-RPC).
    for crash_after_rpc in [false, true] {
        let (mut nodes, bus, submitted) = setup_cluster(
            3,
            5,
            vec![
                vault_addr.clone(),
                vault_addr.clone(),
                vault_addr.clone(),
                vault_addr.clone(),
                vault_addr.clone(),
            ],
        )
        .await;

        nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 5_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5LeasedCrashDest".into(), 2_000_000_000_000)],
                    memo: b"leased-crash".to_vec(),
                }),
            )
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 6_000).await;

        let pid = active_proposal_id(nodes[1].c().state());
        for node in nodes.iter_mut().take(5).skip(1) {
            node.cm()
                .apply(
                    BASE_NOW_MS + 7_000,
                    VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
                )
                .await
                .unwrap();
        }
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 8_000).await;

        let step2_member = match &nodes[1].c().state().phase {
            VaultPhase::Active {
                substate: EpochSubState::Proposed { active, .. },
                ..
            } => active
                .intent
                .eligible_signers
                .iter()
                .copied()
                .find(|m| !active.baton.signers.contains(m))
                .unwrap(),
            _ => unreachable!(),
        };
        let step2_node = (0..5)
            .find(|&i| nodes[i].c().state().local_index == Some(step2_member))
            .unwrap();

        nodes[step2_node]
            .cm()
            .apply(BASE_NOW_MS + 20_000, VaultInput::Tick)
            .await
            .unwrap();
        let (lease_holder_member, lease_until_ms) = match &nodes[step2_node].c().state().phase {
            VaultPhase::Active {
                substate: EpochSubState::Signing { active },
                ..
            } => active.baton.assigned_next.unwrap(),
            _ => unreachable!(),
        };
        let lease_holder_node = (0..5)
            .find(|&i| nodes[i].c().state().local_index == Some(lease_holder_member))
            .unwrap();

        // Arm crash on the assigned lease holder right before or after sign_multisig_tx RPC!
        if crash_after_rpc {
            nodes[lease_holder_node]
                .wallet
                .set_sign_hook(FaultHook::FailAfterRpc("crash right after sign_multisig"));
        } else {
            nodes[lease_holder_node]
                .wallet
                .set_sign_hook(FaultHook::FailBeforeRpc("crash right after reserve_sign_once"));
        }

        // Deliver step 2 BatonCheckpointMsg to the lease holder; it verifies, reserves, hits crash hook!
        let kv = nodes[lease_holder_node].c().k_vault().unwrap();
        let pk_lh = nodes[lease_holder_node]
            .c()
            .identity()
            .nostr_pubkey()
            .unwrap();
        for env in bus.drain_mailbox(pk_lh) {
            let frame =
                unseal_frame(&env.sealed_frame, &nodes[lease_holder_node].vault_id, &kv).unwrap();
            let raw_len = canonical_cbor(&frame).unwrap().len();
            let res = nodes[lease_holder_node]
                .cm()
                .apply(
                    BASE_NOW_MS + 25_000,
                    VaultInput::InboundFrame {
                        frame,
                        raw_len,
                        join_auth_verified: true,
                    },
                )
                .await;
            if let Err(err) = res {
                assert!(matches!(err, AppError::Wallet(_)));
                break;
            }
        }
        let expected_sign_calls = usize::from(crash_after_rpc);
        assert_eq!(
            nodes[lease_holder_node].wallet.stats().4,
            expected_sign_calls
        );

        // Restart the assigned lease holder; recover() surfaces HaltedPendingRecovery!
        nodes[lease_holder_node].simulate_crash_and_reopen(&bus);
        assert!(matches!(
            nodes[lease_holder_node].cm().recover().await,
            Err(AppError::HaltedPendingRecovery { epoch: 1 })
        ));
        assert!(matches!(
            nodes[lease_holder_node].c().store().sign_once_state(1).unwrap(),
            Some(SignOnceRecord::PendingRpc { proposal_id, .. }) if proposal_id == pid
        ));

        // Deliver any remaining frames to healthy peers, but skip lease_holder_node initially.
        deliver_all_with_filter(&mut nodes, &bus, BASE_NOW_MS + 26_000, Some(lease_holder_node))
            .await;

        // Tick restarted lease holder inside AND after its lease window -> MUST halt & never re-sign!
        assert!(matches!(
            nodes[lease_holder_node]
                .cm()
                .apply(lease_until_ms - 20_000, VaultInput::Tick)
                .await,
            Err(AppError::HaltedPendingRecovery { epoch: 1 })
        ));
        assert!(matches!(
            nodes[lease_holder_node]
                .cm()
                .apply(lease_until_ms + 25_000, VaultInput::Tick)
                .await,
            Err(AppError::HaltedPendingRecovery { epoch: 1 })
        ));
        assert_eq!(
            nodes[lease_holder_node].wallet.stats().4,
            expected_sign_calls
        );

        // Healthy peers must NOT fall back before lease_until_ms + 10_000.
        let backup_node = (1..5)
            .find(|&i| i != step2_node && i != lease_holder_node)
            .unwrap();
        nodes[backup_node]
            .cm()
            .apply(lease_until_ms - 5_000, VaultInput::Tick)
            .await
            .unwrap();
        assert!(submitted.lock().unwrap().is_empty());

        // After lease expires, deterministic slot fallback lets a healthy peer finish step 3 & submit!
        for t in [
            lease_until_ms + 20_000,
            lease_until_ms + 80_000,
            lease_until_ms + 140_000,
        ] {
            for (idx, node) in nodes.iter_mut().enumerate().take(5) {
                if idx != lease_holder_node {
                    node.cm().apply(t, VaultInput::Tick).await.unwrap();
                }
            }
            if !submitted.lock().unwrap().is_empty() {
                break;
            }
        }
        assert_eq!(submitted.lock().unwrap().len(), 1);

        // Deliver TxSubmitted to restarted lease holder -> advances cleanly to epoch 2!
        deliver_all(&mut nodes, &bus, lease_until_ms + 150_000).await;
        assert_eq!(nodes[lease_holder_node].c().state().current_epoch(), 2);
        assert_eq!(
            nodes[lease_holder_node].wallet.stats().4,
            expected_sign_calls
        );
        nodes[lease_holder_node]
            .c()
            .store()
            .verify_audit_chain()
            .unwrap();
    }

    // Scenario C: Crash after commit (before transport publish) -> recover flushes outbox cleanly!
    {
        let (mut nodes, bus, submitted) =
            setup_cluster(2, 2, vec![vault_addr.clone(), vault_addr.clone()]).await;
        nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 5_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5AfterCommitDest".into(), 1_000_000_000_000)],
                    memo: b"crash-after-commit".to_vec(),
                }),
            )
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 6_000).await;

        let pid = active_proposal_id(nodes[1].c().state());
        bus.set_fail_all(true);
        let res = nodes[1]
            .cm()
            .apply(
                BASE_NOW_MS + 20_000,
                VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
            )
            .await;
        assert!(matches!(res, Err(AppError::Transport(_))));
        assert_eq!(submitted.lock().unwrap().len(), 1);
        assert_eq!(nodes[1].c().state().current_epoch(), 2);
        assert!(!nodes[1].c().store().list_outbox().unwrap().is_empty());
        let sign_calls_before = nodes[1].wallet.stats().4;
        let submit_calls_before = nodes[1].wallet.stats().5;

        // Drop & reopen node 1 with healthy transport -> recover() flushes TxSubmitted with 0 duplicate RPCs!
        bus.set_fail_all(false);
        nodes[1].simulate_crash_and_reopen(&bus);
        nodes[1].cm().recover().await.unwrap();
        assert!(nodes[1].c().store().list_outbox().unwrap().is_empty());
        assert_eq!(nodes[1].wallet.stats().4, sign_calls_before);
        assert_eq!(nodes[1].wallet.stats().5, submit_calls_before);

        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 21_000).await;
        assert_eq!(nodes[0].c().state().current_epoch(), 2);
        nodes[1].c().store().verify_audit_chain().unwrap();
    }

    // Scenario D: Uncertain PendingEffectKind::Kex and PendingEffectKind::Submission across crash.
    {
        // D1: Kex crash after RPC -> recover() halts with HaltedPendingRecovery{epoch: 0}, NEVER replays KEX!
        let bus = TestBus::default();
        let submitted = Arc::new(Mutex::new(Vec::new()));
        let mut rng = StdRng::seed_from_u64(0x7766_5544);
        let bootstrap = RoomBootstrapSecrets::generate(&mut rng);
        let mut n0 = NodeHarness::create(
            0,
            2,
            2,
            RoomBootstrapSecrets::from_seed(*bootstrap.room_seed()),
            vault_addr.clone(),
            &bus,
            submitted.clone(),
        )
        .await;
        let mut n1 = NodeHarness::create(
            1,
            2,
            2,
            RoomBootstrapSecrets::from_seed(*bootstrap.room_seed()),
            vault_addr.clone(),
            &bus,
            submitted.clone(),
        )
        .await;
        // Exchange JoinRequest + RosterCommit so both reach KexRound(1) and emit KexPayload(1).
        let rdv_pk = n0.c().bootstrap().rendezvous_nostr_pk().unwrap();
        for env in bus.drain_mailbox(rdv_pk) {
            let f0 = unseal_frame(
                &env.sealed_frame,
                &n0.vault_id,
                n0.c().bootstrap().k_bootstrap(),
            )
            .unwrap();
            if f0.sender_sig_pk != n0.c().identity().sig_verifying_key_bytes() {
                let raw_len = canonical_cbor(&f0).unwrap().len();
                n0.cm()
                    .apply(
                        BASE_NOW_MS + 100,
                        VaultInput::InboundFrame {
                            frame: f0,
                            raw_len,
                            join_auth_verified: true,
                        },
                    )
                    .await
                    .unwrap();
            }
            let f1 = unseal_frame(
                &env.sealed_frame,
                &n1.vault_id,
                n1.c().bootstrap().k_bootstrap(),
            )
            .unwrap();
            if f1.sender_sig_pk != n1.c().identity().sig_verifying_key_bytes() {
                let raw_len = canonical_cbor(&f1).unwrap().len();
                n1.cm()
                    .apply(
                        BASE_NOW_MS + 100,
                        VaultInput::InboundFrame {
                            frame: f1,
                            raw_len,
                            join_auth_verified: true,
                        },
                    )
                    .await
                    .unwrap();
            }
        }
        // Deliver RosterCommit to both without consuming n1's KexPayload(1) into n0 yet:
        // process n0 first (leaving n0's KexPayload(1) in n1's mailbox), then n1's RosterCommit.
        let mut n1_kex_deferred = Vec::new();
        let pk0 = n0.c().identity().nostr_pubkey().unwrap();
        for env in bus.drain_mailbox(pk0) {
            let f = unseal_frame(
                &env.sealed_frame,
                &n0.vault_id,
                n0.c().bootstrap().k_bootstrap(),
            )
            .unwrap();
            let raw_len = canonical_cbor(&f).unwrap().len();
            n0.cm()
                .apply(
                    BASE_NOW_MS + 200,
                    VaultInput::InboundFrame {
                        frame: f,
                        raw_len,
                        join_auth_verified: true,
                    },
                )
                .await
                .unwrap();
        }
        let pk1 = n1.c().identity().nostr_pubkey().unwrap();
        for env in bus.drain_mailbox(pk1) {
            let f = match n1.c().k_vault() {
                Some(kv) => unseal_frame(&env.sealed_frame, &n1.vault_id, &kv).or_else(|_| {
                    unseal_frame(
                        &env.sealed_frame,
                        &n1.vault_id,
                        n1.c().bootstrap().k_bootstrap(),
                    )
                }),
                None => unseal_frame(
                    &env.sealed_frame,
                    &n1.vault_id,
                    n1.c().bootstrap().k_bootstrap(),
                ),
            }
            .unwrap();
            if matches!(f.payload, FramePayload::RosterCommit { .. }) {
                let raw_len = canonical_cbor(&f).unwrap().len();
                n1.cm()
                    .apply(
                        BASE_NOW_MS + 200,
                        VaultInput::InboundFrame {
                            frame: f,
                            raw_len,
                            join_auth_verified: true,
                        },
                    )
                    .await
                    .unwrap();
            } else {
                n1_kex_deferred.push(f);
            }
        }
        // Crash n0 right after make_multisig RPC when KexPayload(1) arrives!
        n0.wallet
            .set_kex_hook(FaultHook::FailAfterRpc("crash after make_multisig"));
        let kv0 = n0.c().k_vault().unwrap();
        let env0 = bus.drain_mailbox(pk0).into_iter().next().unwrap();
        let f0 = unseal_frame(&env0.sealed_frame, &n0.vault_id, &kv0).unwrap();
        let raw_len = canonical_cbor(&f0).unwrap().len();
        let _ = n1_kex_deferred;
        assert!(
            n0.cm()
                .apply(
                    BASE_NOW_MS + 300,
                    VaultInput::InboundFrame {
                        frame: f0,
                        raw_len,
                        join_auth_verified: true,
                    },
                )
                .await
                .is_err()
        );
        assert_eq!(n0.wallet.stats().1, 1);
        assert!(
            n0.c()
                .store()
                .pending_effects()
                .unwrap()
                .iter()
                .any(|p| matches!(p.kind, PendingEffectKind::Kex { round: 2, .. }))
        );
        n0.simulate_crash_and_reopen(&bus);
        assert!(matches!(
            n0.cm().recover().await,
            Err(AppError::HaltedPendingRecovery { epoch: 0 })
        ));
        assert_eq!(n0.wallet.stats().1, 1);

        for failure in [
            FaultHook::FailAfterRpc("crash after submit_multisig"),
            FaultHook::SubmissionRpcError,
        ] {
            // D2: PendingEffectKind::Submission crash after RPC -> recover halts, TxSubmitted reconciles!
            let (mut nodes, bus, _submitted) =
                setup_cluster(2, 2, vec![vault_addr.clone(), vault_addr.clone()]).await;
            nodes[0]
                .cm()
                .apply(
                    BASE_NOW_MS + 5_000,
                    VaultInput::Command(UserCommand::Propose {
                        destinations: vec![("5SubCrashDest".into(), 1_000_000_000_000)],
                        memo: vec![],
                    }),
                )
                .await
                .unwrap();
            deliver_all(&mut nodes, &bus, BASE_NOW_MS + 6_000).await;
            let pid = active_proposal_id(nodes[1].c().state());
            nodes[1].wallet.set_submit_hook(failure);
            assert!(
                nodes[1]
                    .cm()
                    .apply(
                        BASE_NOW_MS + 20_000,
                        VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
                    )
                    .await
                    .is_err()
            );
            assert_eq!(nodes[1].wallet.stats().5, 1);
            assert!(
                nodes[1]
                    .c()
                    .store()
                    .pending_effects()
                    .unwrap()
                    .iter()
                    .any(|p| matches!(p.kind, PendingEffectKind::Submission { epoch: 1, .. }))
            );
            for _ in 0..2 {
                nodes[1].simulate_crash_and_reopen(&bus);
                assert!(matches!(
                    nodes[1].cm().recover().await,
                    Err(AppError::HaltedPendingRecovery { epoch: 1 })
                ));
                assert_eq!(nodes[1].wallet.stats().5, 1);
            }

            // Peer frame TxSubmitted advances node 1 to epoch 2, and recover() clears resolved Submission!
            let peer_tx_sub = sign_frame(
                UnsignedConclaveFrame {
                    version: 1,
                    vault_id: nodes[0].vault_id,
                    epoch: 1,
                    seq_hint: 500,
                    created_at_ms: BASE_NOW_MS + 22_000,
                    sender_sig_pk: nodes[0].c().identity().sig_verifying_key_bytes(),
                    payload: FramePayload::TxSubmitted {
                        proposal_id: pid,
                        signers: vec![MemberIndex(0), MemberIndex(1)],
                        tx_hashes: vec!["tx_recovered".into()],
                    },
                },
                &nodes[0].c().identity().sig_signing_key(),
            )
            .unwrap();
            let raw_len = canonical_cbor(&peer_tx_sub).unwrap().len();
            nodes[1]
                .cm()
                .apply(
                    BASE_NOW_MS + 22_000,
                    VaultInput::InboundFrame {
                        frame: peer_tx_sub,
                        raw_len,
                        join_auth_verified: true,
                    },
                )
                .await
                .unwrap();
            assert_eq!(nodes[1].c().state().current_epoch(), 2);
            nodes[1].cm().recover().await.unwrap();
            assert!(nodes[1].c().store().pending_effects().unwrap().is_empty());
        }
    }

    // Scenario E: Crash between Phase 3 `SignOnceCompletion` commit and `PendingEffectKind::Submission`
    //             commit (both 2/2 M-th signer and 1/1) -> recover() resumes CallWalletSubmitMultisig!
    {
        use conclave_core::fsm::step;
        use conclave_core::types::WalletEvent;
        use conclave_store::store::{SignOnceCompletion, TransitionBatch};

        // E1: 2/2 M-th signer crashed right after SignOnceCompletion commit before Submission was journaled.
        let (mut nodes, bus, submitted) =
            setup_cluster(2, 2, vec![vault_addr.clone(), vault_addr.clone()]).await;
        nodes[0]
            .cm()
            .apply(
                BASE_NOW_MS + 5_000,
                VaultInput::Command(UserCommand::Propose {
                    destinations: vec![("5ResumeSub2of2".into(), 1_000_000_000_000)],
                    memo: b"resume-submit".to_vec(),
                }),
            )
            .await
            .unwrap();
        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 6_000).await;

        let pid = active_proposal_id(nodes[1].c().state());
        let active_txset = match &nodes[1].c().state().phase {
            VaultPhase::Active {
                substate: EpochSubState::Proposed { active, .. },
                ..
            } => active.baton.txset_hex.clone(),
            _ => unreachable!(),
        };
        let input_hash = *blake3::hash(active_txset.as_bytes()).as_bytes();
        let (signed_txset, tx_hashes) = nodes[1]
            .wallet
            .sign_multisig_tx(&active_txset)
            .await
            .unwrap();
        // Drive node 1 cleanly to Signing(step == 2) + SignOnceCompletion without writing Submission!
        let (mut st1, _) = step(
            nodes[1].c().state().clone(),
            BASE_NOW_MS + 20_000,
            VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
        )
        .unwrap();
        let summary = nodes[1]
            .wallet
            .describe_multisig_tx(&active_txset)
            .await
            .unwrap();
        st1 = step(
            st1,
            BASE_NOW_MS + 20_010,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: pid,
                step: 1,
                txset_hex: active_txset,
                summary,
            }),
        )
        .unwrap()
        .0;
        st1 = step(
            st1,
            BASE_NOW_MS + 20_020,
            VaultInput::Wallet(WalletEvent::MultisigSigned {
                proposal_id: pid,
                step: 2,
                new_txset_hex: signed_txset.clone(),
                tx_hashes: tx_hashes.clone(),
            }),
        )
        .unwrap()
        .0;
        nodes[1]
            .c()
            .store()
            .reserve_sign_once(1, pid, input_hash, BASE_NOW_MS + 20_020)
            .unwrap();
        nodes[1]
            .c()
            .store()
            .commit_transition(&TransitionBatch {
                snapshot: Some(st1),
                audit_events: vec![(
                    BASE_NOW_MS + 20_020,
                    AuditEventKind::SignedBatonStep {
                        epoch: 1,
                        proposal_id: pid,
                        step: 2,
                    },
                )],
                sign_once_completion: Some(SignOnceCompletion {
                    epoch: 1,
                    proposal_id: pid,
                    signed_txset_hex: signed_txset,
                    tx_hashes,
                    completed_at_ms: BASE_NOW_MS + 20_020,
                }),
                ..TransitionBatch::default()
            })
            .unwrap();
        assert!(nodes[1].c().store().pending_effects().unwrap().is_empty());
        assert!(nodes[1].c().store().list_outbox().unwrap().is_empty());
        assert_eq!(nodes[1].wallet.stats().5, 0);

        nodes[1].simulate_crash_and_reopen(&bus);
        nodes[1].cm().recover().await.unwrap();
        assert_eq!(nodes[1].wallet.stats().5, 1);
        assert_eq!(submitted.lock().unwrap().len(), 1);
        assert_eq!(nodes[1].c().state().current_epoch(), 2);
        assert!(nodes[1].c().store().pending_effects().unwrap().is_empty());
        assert!(nodes[1].c().store().list_outbox().unwrap().is_empty());

        deliver_all(&mut nodes, &bus, BASE_NOW_MS + 21_000).await;
        assert_eq!(nodes[0].c().state().current_epoch(), 2);
        nodes[1].c().store().verify_audit_chain().unwrap();

        // E2: 1/1 crash right after Phase 3 SignOnceCompletion commit, AND verify if submit fails
        //     during recover() it journals Submission so subsequent recover() halts cleanly!
        let (mut solo, bus_solo, submitted_solo) =
            setup_cluster(1, 1, vec![vault_addr]).await;
        let dest = vec![("5SoloRecoverDest".into(), 1_000_000_000_000)];
        let txset = solo[0].wallet.construct_multisig_tx(&dest, &[]).await.unwrap();
        let sum = solo[0].wallet.describe_multisig_tx(&txset).await.unwrap();
        let ih = conclave_core::types::compute_verified_intent_hash(&solo[0].vault_id, 1, &sum)
            .unwrap();
        let (mut st0, _) = step(
            solo[0].c().state().clone(),
            BASE_NOW_MS + 5_000,
            VaultInput::Command(UserCommand::Propose {
                destinations: dest,
                memo: b"solo-crash".to_vec(),
            }),
        )
        .unwrap();
        st0 = step(
            st0,
            BASE_NOW_MS + 5_010,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: txset.clone(),
                summary: sum,
                verified_intent_hash: ih,
            }),
        )
        .unwrap()
        .0;
        let solo_pid = active_proposal_id(&st0);
        solo[0]
            .c()
            .store()
            .reserve_sign_once(1, [0u8; 32], [0u8; 32], BASE_NOW_MS + 5_000)
            .unwrap();
        solo[0]
            .c()
            .store()
            .commit_transition(&TransitionBatch {
                snapshot: Some(st0),
                audit_events: vec![(
                    BASE_NOW_MS + 5_010,
                    AuditEventKind::ProposalCreated {
                        epoch: 1,
                        proposal_id: solo_pid,
                        proposer: MemberIndex(0),
                    },
                )],
                sign_once_completion: Some(SignOnceCompletion {
                    epoch: 1,
                    proposal_id: [0u8; 32],
                    signed_txset_hex: txset,
                    tx_hashes: Vec::new(),
                    completed_at_ms: BASE_NOW_MS + 5_010,
                }),
                ..TransitionBatch::default()
            })
            .unwrap();

        solo[0].simulate_crash_and_reopen(&bus_solo);
        solo[0]
            .wallet
            .set_submit_hook(FaultHook::FailAfterRpc("crash mid-submit during recover"));
        assert!(solo[0].cm().recover().await.is_err());
        assert_eq!(solo[0].wallet.stats().5, 1);
        assert_eq!(submitted_solo.lock().unwrap().len(), 1);
        assert!(
            solo[0]
                .c()
                .store()
                .pending_effects()
                .unwrap()
                .iter()
                .any(|p| matches!(p.kind, PendingEffectKind::Submission { epoch: 1, .. }))
        );
        solo[0].simulate_crash_and_reopen(&bus_solo);
        assert!(matches!(
            solo[0].cm().recover().await,
            Err(AppError::HaltedPendingRecovery { epoch: 1 })
        ));
        assert_eq!(solo[0].wallet.stats().5, 1);
    }
}
