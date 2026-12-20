use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use conclave_core::fsm::step;
use conclave_core::types::{
    AuditEventKind, ConclaveFrame, Effect, EpochSubState, FramePayload, MemberIndex,
    MemberPublicKeys, Network, ProposalId, UnsignedConclaveFrame, UserCommand, VaultConfig,
    VaultInput, VaultPhase, VaultState, WalletEvent, WalletKexOutput, canonical_cbor,
    compute_verified_intent_hash,
};
use conclave_crypto::error::CryptoError;
use conclave_crypto::frame::{seal_frame, sign_frame, unseal_frame, verify_frame};
use conclave_crypto::identity::{MemberIdentity, RoomBootstrapSecrets, derive_k_vault};
use conclave_store::at_rest::{KdfParams, MasterKey};
use conclave_store::error::StoreError;
use conclave_store::schema::{SignOnceRecord, VaultSecrets};
use conclave_store::store::VaultStore;
use conclave_transport::traits::{
    InboundEnvelope, InboundStream, MailboxSubscription, OutboundEnvelope, Transport,
    TransportError,
};
use conclave_wallet::backend::{WalletBackend, WalletError};
use conclave_wallet::verifier::{TransferVerifier, VerificationFailure, VerifierConfig};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;
use tempfile::TempDir;

use crate::mock_wallet::{MockLedger, MockMoneroWallet};
use crate::network::{ChaosConfig, ChaosEndpoint, ChaosNetwork, PartitionWindow};

const DEFAULT_INITIAL_NOW_MS: u64 = 1_700_000_000_000;
const DEFAULT_INITIAL_HEIGHT: u64 = 100;
const MAX_PENDING_UNSEAL: usize = 64;
const MAX_CLOCK_SKEW_MS: i64 = 8_000;
const OUTBOX_BASE_BACKOFF_MS: u64 = 500;
const OUTBOX_MAX_BACKOFF_SHIFT: u32 = 6;
const STALE_OUTBOX_MAX_ATTEMPTS: u32 = 12;

type OutboxItem = (Vec<[u8; 32]>, Vec<u8>);

/// Errors returned by [`SimNode`] and [`SimRunner`].
#[derive(Debug, thiserror::Error)]
pub enum SimError {
    #[error("state machine transition error: {0}")]
    Transition(#[from] conclave_core::error::TransitionError),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("wallet error: {0}")]
    Wallet(#[from] WalletError),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid simulation config: {0}")]
    InvalidConfig(String),
    #[error("simulation timeout after {elapsed_ms} ms: {reason}")]
    Timeout { elapsed_ms: u64, reason: String },
    #[error("injected crash on node {node_index} during epoch {epoch}")]
    InjectedCrash { node_index: usize, epoch: u64 },
    #[error("node {node_index} is crashed and awaiting restart")]
    NodeCrashed { node_index: usize },
    #[error("simulation invariant error: {0}")]
    Invariant(String),
}

/// Configuration driving a deterministic [`SimRunner`] instance.
#[derive(Debug, Clone)]
pub struct SimConfig {
    pub seed: u64,
    pub network: Network,
    pub threshold_m: u16,
    pub total_n: u16,
    pub vault_config: VaultConfig,
    pub chaos: ChaosConfig,
    pub clock_skews_ms: Vec<i64>,
    pub initial_now_ms: u64,
    pub initial_blockchain_height: u64,
    /// Node numbers (before canonical roster ordering) using offline wallets.
    pub offline_nodes: BTreeSet<usize>,
    pub in_memory_store: bool,
    pub shared_master_key: Option<Arc<MasterKey>>,
}

impl SimConfig {
    fn store_key(&self, node_index: usize, salt: &[u8; 32]) -> Result<Arc<MasterKey>, SimError> {
        if let Some(key) = &self.shared_master_key {
            return Ok(Arc::clone(key));
        }
        let passphrase = format!("sim-node-{node_index}-seed-{}", self.seed);
        Ok(Arc::new(MasterKey::derive_from_passphrase(
            passphrase.as_bytes(),
            salt,
            KdfParams::fast_for_tests(),
        )?))
    }

    /// Builds a [`SimConfig`] with deterministic `±8,000 ms` clock skews derived from `seed`.
    pub fn new(seed: u64, threshold_m: u16, total_n: u16, chaos: ChaosConfig) -> Self {
        let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x51A7_C10C_A001);
        let clock_skews_ms = (0..usize::from(total_n))
            .map(|_| rng.gen_range(-MAX_CLOCK_SKEW_MS..=MAX_CLOCK_SKEW_MS))
            .collect();
        Self {
            seed,
            network: Network::Stagenet,
            threshold_m,
            total_n,
            vault_config: VaultConfig::default(),
            chaos,
            clock_skews_ms,
            initial_now_ms: DEFAULT_INITIAL_NOW_MS,
            initial_blockchain_height: DEFAULT_INITIAL_HEIGHT,
            offline_nodes: BTreeSet::new(),
            in_memory_store: false,
            shared_master_key: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct OutboxRetryState {
    attempts: u32,
    next_retry_ms: u64,
}

/// Simulated Conclave participant wiring FSM, crypto envelopes, encrypted store, wallet, and chaos network.
#[derive(Debug)]
pub struct SimNode {
    node_index: usize,
    alias: String,
    temp_dir: Option<TempDir>,
    rng: ChaCha8Rng,
    store: Option<VaultStore>,
    bootstrap: RoomBootstrapSecrets,
    identity: MemberIdentity,
    state: VaultState,
    wallet: MockMoneroWallet,
    transport: ChaosEndpoint,
    inbound_stream: InboundStream,
    clock_skew_ms: i64,
    seq_hint: u64,
    k_vault: Option<[u8; 32]>,
    pending_unseal: Vec<InboundEnvelope>,
    outbox_backoff: BTreeMap<u64, OutboxRetryState>,
    halted_recovery_epochs: BTreeSet<u64>,
    halted_recovery_observed: BTreeSet<u64>,
    crashed: bool,
    crash_after_next_reserve: bool,
    suppress_auto_outbox: bool,
    defer_snapshot: bool,
    pending_snapshot: bool,
    last_created_proposal_id: Option<ProposalId>,
    notifications: Vec<String>,
}

impl SimNode {
    #[allow(clippy::too_many_arguments)]
    async fn create(
        node_index: usize,
        is_initiator: bool,
        config: &SimConfig,
        bootstrap: RoomBootstrapSecrets,
        identity: MemberIdentity,
        clock_skew_ms: i64,
        ledger: &MockLedger,
        network: &ChaosNetwork,
    ) -> Result<Self, SimError> {
        if !(-MAX_CLOCK_SKEW_MS..=MAX_CLOCK_SKEW_MS).contains(&clock_skew_ms) {
            return Err(SimError::InvalidConfig(format!(
                "clock skew {clock_skew_ms} ms exceeds ±{MAX_CLOCK_SKEW_MS} ms"
            )));
        }

        let vault_id = bootstrap.vault_id();
        let (temp_dir, store) = if config.in_memory_store {
            let key = config.store_key(node_index, &[0x5A; 32])?;
            (None, VaultStore::open_in_memory(vault_id, &key)?)
        } else {
            let td = tempfile::tempdir()?;
            let data_dir = td.path().join("data");
            let salt = MasterKey::load_or_create_salt(&data_dir)?;
            let key = config.store_key(node_index, &salt)?;
            let store = VaultStore::open(&data_dir.join("vault"), vault_id, &key)?;
            (Some(td), store)
        };

        let secrets = VaultSecrets {
            room_seed: *bootstrap.room_seed(),
            member_master_secret: *identity.master_secret(),
            wallet_password: format!("sim-wallet-pw-{node_index}"),
        };
        store.save_secrets(&secrets)?;

        let offline = config.offline_nodes.contains(&node_index);
        let wallet = MockMoneroWallet::with_mode(ledger.clone(), config.network, offline)?;
        wallet.create_or_open_vault_wallet(&vault_id).await?;

        let nostr_pk = identity.nostr_pubkey_placeholder();
        let transport = network.endpoint(nostr_pk);
        let since_secs = config.initial_now_ms / 1_000;
        let inbound_stream = transport
            .subscribe_mailboxes(vec![
                MailboxSubscription {
                    mailbox_pk: rendezvous_nostr_pk(&bootstrap),
                    since_unix_secs: since_secs,
                },
                MailboxSubscription {
                    mailbox_pk: nostr_pk,
                    since_unix_secs: since_secs,
                },
            ])
            .await?;

        let local_keys = MemberPublicKeys {
            sig_pk: identity.sig_verifying_key_bytes(),
            x25519_pk: identity.x25519_public_bytes(),
            nostr_pk,
        };
        let alias = format!("node-{node_index}");
        let local_now_ms = config.initial_now_ms.saturating_add_signed(clock_skew_ms);
        let (mut state, mut effects) = if is_initiator {
            VaultState::new_initiator(
                vault_id,
                config.network,
                config.threshold_m,
                config.total_n,
                local_now_ms,
                local_keys,
                alias.clone(),
                config.vault_config.clone(),
            )?
        } else {
            VaultState::new_joiner(
                vault_id,
                config.network,
                config.threshold_m,
                config.total_n,
                local_now_ms,
                local_keys,
                alias.clone(),
                config.vault_config.clone(),
            )?
        };

        if offline {
            state.declare_offline(
                &mut effects,
                config.offline_nodes.len() == usize::from(config.total_n),
            )?;
        }
        let mut node = Self {
            node_index,
            alias,
            temp_dir,
            rng: ChaCha8Rng::seed_from_u64(
                config.seed ^ ((node_index as u64).wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
            ),
            store: Some(store),
            bootstrap,
            identity,
            state,
            wallet,
            transport,
            inbound_stream,
            clock_skew_ms,
            seq_hint: 0,
            k_vault: None,
            pending_unseal: Vec::new(),
            outbox_backoff: BTreeMap::new(),
            halted_recovery_epochs: BTreeSet::new(),
            halted_recovery_observed: BTreeSet::new(),
            crashed: false,
            crash_after_next_reserve: false,
            suppress_auto_outbox: false,
            defer_snapshot: false,
            pending_snapshot: false,
            last_created_proposal_id: None,
            notifications: Vec::new(),
        };
        node.execute_effects(config.initial_now_ms, effects).await?;
        Ok(node)
    }

    async fn restart_from_disk(
        &mut self,
        virtual_now_ms: u64,
        network: &ChaosNetwork,
        config: &SimConfig,
    ) -> Result<(), SimError> {
        let td = self.temp_dir.as_ref().ok_or_else(|| {
            SimError::InvalidConfig("cannot restart an in-memory store from disk".into())
        })?;
        // Release the redb file lock before reopening the database from disk.
        self.store = None;
        let vault_id = self.bootstrap.vault_id();
        let data_dir = td.path().join("data");
        let salt = MasterKey::load_or_create_salt(&data_dir)?;
        let master_key = config.store_key(self.node_index, &salt)?;
        let store = VaultStore::open(&data_dir.join("vault"), vault_id, &master_key)?;
        let secrets = store
            .load_secrets()?
            .ok_or_else(|| SimError::Invariant("missing VaultSecrets on disk during restart".into()))?;
        let state = store
            .load_fsm_snapshot()?
            .ok_or_else(|| SimError::Invariant("missing FSM snapshot on disk during restart".into()))?;

        let bootstrap = RoomBootstrapSecrets::from_seed(secrets.room_seed);
        let identity = MemberIdentity::from_master_secret(secrets.member_master_secret);
        let nostr_pk = identity.nostr_pubkey_placeholder();
        let transport = network.endpoint(nostr_pk);
        let mut subs = vec![MailboxSubscription {
            mailbox_pk: nostr_pk,
            since_unix_secs: 0,
        }];
        if !state.pinned_roster {
            subs.push(MailboxSubscription {
                mailbox_pk: rendezvous_nostr_pk(&bootstrap),
                since_unix_secs: 0,
            });
        }
        let inbound_stream = transport.subscribe_mailboxes(subs).await?;

        let k_vault = state
            .roster_hash
            .map(|rh| derive_k_vault(bootstrap.room_seed(), &rh));
        if let Some(idx) = state.local_index {
            self.wallet.set_member_index(idx);
        }
        let current_epoch = state.current_epoch();
        self.wallet.set_epoch(current_epoch);

        self.halted_recovery_epochs.clear();
        self.halted_recovery_observed.clear();
        if let Some(SignOnceRecord::PendingRpc { .. }) = store.sign_once_state(current_epoch)? {
            self.halted_recovery_epochs.insert(current_epoch);
        }

        self.store = Some(store);
        self.bootstrap = bootstrap;
        self.identity = identity;
        self.state = state;
        self.transport = transport;
        self.inbound_stream = inbound_stream;
        self.k_vault = k_vault;
        self.outbox_backoff.clear();
        self.pending_unseal.clear();
        self.crashed = false;
        self.crash_after_next_reserve = false;
        self.defer_snapshot = false;
        self.pending_snapshot = false;
        let _ = virtual_now_ms;
        Ok(())
    }

    /// Returns this node's index within `SimRunner`.
    pub fn node_index(&self) -> usize {
        self.node_index
    }

    /// Returns this node's human-readable alias.
    pub fn alias(&self) -> &str {
        &self.alias
    }

    /// Returns the authoritative [`VaultState`] snapshot.
    pub fn state(&self) -> &VaultState {
        &self.state
    }

    /// Returns mutable access to [`VaultState`] (used by Byzantine injectors).
    pub fn state_mut(&mut self) -> &mut VaultState {
        &mut self.state
    }

    /// Suppresses automatic `Effect::PublishFrame` enqueueing (used by Byzantine injectors).
    pub fn set_suppress_auto_outbox(&mut self, suppress: bool) {
        self.suppress_auto_outbox = suppress;
    }

    fn store_ref(&self) -> Result<&VaultStore, SimError> {
        self.store.as_ref().ok_or(SimError::NodeCrashed {
            node_index: self.node_index,
        })
    }

    /// Returns this node's encrypted [`VaultStore`] if not currently crashed.
    pub fn store(&self) -> Option<&VaultStore> {
        self.store.as_ref()
    }

    /// Returns this node's [`MockMoneroWallet`].
    pub fn wallet(&self) -> &MockMoneroWallet {
        &self.wallet
    }

    /// Returns this node's [`MemberIdentity`].
    pub fn identity(&self) -> &MemberIdentity {
        &self.identity
    }

    /// Returns this node's [`RoomBootstrapSecrets`].
    pub fn bootstrap(&self) -> &RoomBootstrapSecrets {
        &self.bootstrap
    }

    /// Returns this node's per-vault Nostr mailbox public key.
    pub fn nostr_pk(&self) -> [u8; 32] {
        self.identity.nostr_pubkey_placeholder()
    }

    /// Returns this node's configured clock skew in milliseconds (`±8,000 ms`).
    pub fn clock_skew_ms(&self) -> i64 {
        self.clock_skew_ms
    }

    /// Returns `true` if this node is currently crashed.
    pub fn is_crashed(&self) -> bool {
        self.crashed
    }

    /// Returns all epochs where `HaltedPendingRecovery` was encountered.
    pub fn halted_recovery_epochs(&self) -> &BTreeSet<u64> {
        &self.halted_recovery_epochs
    }

    /// Returns all user notifications emitted on this node.
    pub fn notifications(&self) -> &[String] {
        &self.notifications
    }

    /// Returns `true` if `proposal_id` has passed local `describe_multisig_tx` verification.
    pub fn has_verified_proposal(&self, proposal_id: &ProposalId) -> bool {
        match &self.state.phase {
            VaultPhase::Active {
                substate: EpochSubState::Proposed { active, competing },
                ..
            } => {
                &active.proposal_id == proposal_id
                    || competing.iter().any(|p| &p.proposal_id == proposal_id)
            }
            VaultPhase::Active {
                substate: EpochSubState::Signing { active },
                ..
            } => &active.proposal_id == proposal_id,
            _ => false,
        }
    }

    /// Returns `true` if `proposal_id` is verified locally and this node is an eligible signer.
    pub fn is_eligible_for(&self, proposal_id: &ProposalId) -> bool {
        let Some(local_idx) = self.state.local_index else {
            return false;
        };
        match &self.state.phase {
            VaultPhase::Active {
                substate: EpochSubState::Proposed { active, .. },
                ..
            }
            | VaultPhase::Active {
                substate: EpochSubState::Signing { active },
                ..
            } => {
                &active.proposal_id == proposal_id
                    && active.intent.eligible_signers.contains(&local_idx)
            }
            _ => false,
        }
    }

    /// Returns the active proposal's baton step if the vault is currently in `Proposed` or `Signing`.
    pub fn active_baton_step(&self) -> Option<u16> {
        match &self.state.phase {
            VaultPhase::Active {
                substate: EpochSubState::Proposed { active, .. },
                ..
            }
            | VaultPhase::Active {
                substate: EpochSubState::Signing { active },
                ..
            } => Some(active.baton.step),
            _ => None,
        }
    }

    /// Returns the current active proposal's designated lease holder, if any.
    pub fn active_baton_lease_holder(&self) -> Option<MemberIndex> {
        match &self.state.phase {
            VaultPhase::Active {
                substate: EpochSubState::Proposed { active, .. },
                ..
            }
            | VaultPhase::Active {
                substate: EpochSubState::Signing { active },
                ..
            } => active.baton.assigned_next.map(|(holder, _)| holder),
            _ => None,
        }
    }

    /// Computes this node's skewed local clock from `virtual_now_ms`.
    pub fn local_now_ms(&self, virtual_now_ms: u64) -> u64 {
        virtual_now_ms.saturating_add_signed(self.clock_skew_ms)
    }

    /// Feeds an explicit [`VaultInput`] into `conclave_core::fsm::step` and executes all emitted effects.
    pub async fn apply_input(
        &mut self,
        virtual_now_ms: u64,
        input: VaultInput,
    ) -> Result<(), SimError> {
        if self.crashed {
            return Err(SimError::NodeCrashed {
                node_index: self.node_index,
            });
        }
        let local_now = self.local_now_ms(virtual_now_ms);
        let (next_state, effects) = step(self.state.clone(), local_now, input)?;
        if next_state.hybrid.agreement.is_some()
            && effects
                .iter()
                .any(|e| matches!(e, Effect::RecordSignOnceAndConstructTx { .. }))
        {
            self.check_local_view().await?;
        }
        self.state = next_state;
        self.sync_derived_metadata();
        self.execute_effects(virtual_now_ms, effects).await
    }

    async fn check_local_view(&self) -> Result<(), SimError> {
        let actual = self.wallet.hybrid_output_fingerprint().await?;
        if self.state.usable_view().map(|view| view.fingerprint) != Some(actual) {
            return Err(SimError::Wallet(WalletError::InvalidState(
                "wallet outputs differ from the agreed view".into(),
            )));
        }
        Ok(())
    }

    /// Signs, seals, and publishes a custom protocol payload (used by Byzantine fault injectors).
    pub async fn publish_custom_payload(
        &mut self,
        virtual_now_ms: u64,
        epoch: u64,
        payload: FramePayload,
        recipients_override: Option<Vec<[u8; 32]>>,
    ) -> Result<(), SimError> {
        let recipients = match recipients_override {
            Some(list) => list,
            None => self.resolve_recipients(&payload),
        };
        let sealed = self.sign_and_seal_payload(virtual_now_ms, epoch, payload)?;
        for pk in recipients {
            self.store_ref()?
                .enqueue_outbox(epoch, vec![pk], sealed.clone(), virtual_now_ms)?;
        }
        self.flush_outbox(virtual_now_ms).await
    }

    fn sync_derived_metadata(&mut self) {
        if self.k_vault.is_none() {
            if let Some(rh) = self.state.roster_hash {
                self.k_vault = Some(derive_k_vault(self.bootstrap.room_seed(), &rh));
            }
        }
        if let Some(idx) = self.state.local_index {
            self.wallet.set_member_index(idx);
        }
        self.wallet.set_epoch(self.state.current_epoch());
    }

    fn sign_and_seal_payload(
        &mut self,
        virtual_now_ms: u64,
        epoch: u64,
        mut payload: FramePayload,
    ) -> Result<Vec<u8>, SimError> {
        if let FramePayload::OfflineJoin {
            member_sig_pk,
            member_nostr_pk,
            join_auth_mac,
            ..
        }
        | FramePayload::JoinRequest {
            member_sig_pk,
            member_nostr_pk,
            join_auth_mac,
            ..
        } = &mut payload
        {
            *join_auth_mac = self
                .bootstrap
                .compute_join_proof(member_sig_pk, member_nostr_pk);
        }
        let use_bootstrap_key = matches!(
            payload,
            FramePayload::JoinRequest { .. }
                | FramePayload::OfflineJoin { .. }
                | FramePayload::RosterCommit { .. }
                | FramePayload::HybridAgreement(_)
        );
        self.seq_hint = self.seq_hint.saturating_add(1);
        let unsigned = UnsignedConclaveFrame {
            version: 1,
            vault_id: self.state.vault_id,
            epoch,
            seq_hint: self.seq_hint,
            created_at_ms: self.local_now_ms(virtual_now_ms),
            sender_sig_pk: self.identity.sig_verifying_key_bytes(),
            payload,
        };
        let signed = sign_frame(unsigned, &self.identity.sig_signing_key())?;
        let key = if use_bootstrap_key {
            *self.bootstrap.k_bootstrap()
        } else {
            self.k_vault.ok_or_else(|| {
                SimError::Invariant("cannot seal post-roster frame before k_vault is derived".into())
            })?
        };
        Ok(seal_frame(&signed, &key, &mut self.rng)?)
    }

    fn resolve_recipients(&self, payload: &FramePayload) -> Vec<[u8; 32]> {
        if matches!(
            payload,
            FramePayload::JoinRequest { .. } | FramePayload::OfflineJoin { .. }
        ) {
            return vec![rendezvous_nostr_pk(&self.bootstrap)];
        }
        let local_sig_pk = self.identity.sig_verifying_key_bytes();
        self.state
            .members
            .iter()
            .filter(|m| m.sig_pk != local_sig_pk)
            .filter(|m| match payload {
                FramePayload::OutputSnapshot(snapshot) => m.index == snapshot.recipient,
                FramePayload::OutputAttestation(_)
                    if self.state.hybrid.agreement.as_ref().and_then(|a| a.source)
                        == self.state.local_index =>
                {
                    !self.state.hybrid.offline.contains(&m.sig_pk)
                }
                _ => true,
            })
            .map(|m| m.nostr_pk)
            .collect()
    }

    fn build_outbox_items(
        &mut self,
        virtual_now_ms: u64,
        epoch: u64,
        payload: FramePayload,
    ) -> Result<Vec<OutboxItem>, SimError> {
        let recipients = self.resolve_recipients(&payload);
        let sealed = self.sign_and_seal_payload(virtual_now_ms, epoch, payload)?;
        Ok(recipients
            .into_iter()
            .map(|pk| (vec![pk], sealed.clone()))
            .collect())
    }

    async fn execute_effects(
        &mut self,
        virtual_now_ms: u64,
        initial_effects: Vec<Effect>,
    ) -> Result<(), SimError> {
        let mut queue: VecDeque<Effect> = initial_effects.into();
        let mut should_persist = false;

        while let Some(effect) = queue.pop_front() {
            let local_now = self.local_now_ms(virtual_now_ms);
            match effect {
                Effect::PersistState => {
                    should_persist = true;
                }
                Effect::PublishFrame { epoch, payload } => {
                    if !self.suppress_auto_outbox {
                        let items = self.build_outbox_items(virtual_now_ms, epoch, payload)?;
                        self.store_ref()?
                            .enqueue_outbox_batch(epoch, items, local_now)?;
                    }
                }
                Effect::CallWalletPrepareMultisig => {
                    let info = self.wallet.prepare_multisig().await?;
                    let (next, effs) = step(
                        self.state.clone(),
                        local_now,
                        VaultInput::Wallet(WalletEvent::KexStepCompleted {
                            round: 1,
                            output: WalletKexOutput {
                                ready: false,
                                next_multisig_info: Some(info),
                            },
                        }),
                    )?;
                    self.state = next;
                    self.sync_derived_metadata();
                    prepend_effects(&mut queue, effs);
                }
                Effect::CallWalletMakeMultisig {
                    threshold,
                    peer_infos,
                } => {
                    let round = match self.state.phase {
                        VaultPhase::KexRound { round } => round,
                        _ => 2,
                    };
                    let out = self.wallet.make_multisig(threshold, &peer_infos).await?;
                    let (next, effs) = step(
                        self.state.clone(),
                        local_now,
                        VaultInput::Wallet(WalletEvent::KexStepCompleted {
                            round,
                            output: WalletKexOutput {
                                ready: out.status.ready,
                                next_multisig_info: out.next_multisig_info,
                            },
                        }),
                    )?;
                    self.state = next;
                    self.sync_derived_metadata();
                    prepend_effects(&mut queue, effs);
                }
                Effect::CallWalletExchangeMultisigKeys { peer_infos } => {
                    let round = match self.state.phase {
                        VaultPhase::KexRound { round } => round,
                        _ => 3,
                    };
                    let out = self.wallet.exchange_multisig_keys(&peer_infos).await?;
                    let (next, effs) = step(
                        self.state.clone(),
                        local_now,
                        VaultInput::Wallet(WalletEvent::KexStepCompleted {
                            round,
                            output: WalletKexOutput {
                                ready: out.status.ready,
                                next_multisig_info: out.next_multisig_info,
                            },
                        }),
                    )?;
                    self.state = next;
                    self.sync_derived_metadata();
                    prepend_effects(&mut queue, effs);
                }
                Effect::CallWalletQueryAddress => {
                    let primary_address = self.wallet.primary_address().await?;
                    let address_blake3 = *blake3::hash(primary_address.as_bytes()).as_bytes();
                    let (next, effs) = step(
                        self.state.clone(),
                        local_now,
                        VaultInput::Wallet(WalletEvent::AddressQueried {
                            primary_address,
                            address_blake3,
                        }),
                    )?;
                    self.state = next;
                    self.sync_derived_metadata();
                    prepend_effects(&mut queue, effs);
                }
                Effect::ConfirmOutputs(view) => {
                    let fingerprint = if self.state.local_offline() {
                        let snapshot =
                            self.state.hybrid.outputs.snapshot.as_ref().ok_or_else(|| {
                                SimError::Invariant("missing signed output snapshot".into())
                            })?;
                        self.wallet.import_outputs(&snapshot.data).await?
                    } else {
                        self.wallet.hybrid_output_fingerprint().await?
                    };
                    let (next, effs) = step(
                        self.state.clone(),
                        local_now,
                        VaultInput::Wallet(WalletEvent::OutputConfirmed { view, fingerprint }),
                    )?;
                    self.state = next;
                    self.sync_derived_metadata();
                    prepend_effects(&mut queue, effs);
                }
                Effect::CallWalletExportSyncInfo => {
                    let height = if self.state.local_offline() {
                        0
                    } else {
                        self.wallet.refresh().await?
                    };
                    let info_hex = self.wallet.export_sync_info().await?;
                    let info_hash = *blake3::hash(info_hex.as_bytes()).as_bytes();
                    let (next, effs) = step(
                        self.state.clone(),
                        local_now,
                        VaultInput::Wallet(WalletEvent::SyncInfoExported {
                            wallet_height: height,
                            info_hash,
                            info_hex,
                        }),
                    )?;
                    self.state = next;
                    self.sync_derived_metadata();
                    prepend_effects(&mut queue, effs);
                }
                Effect::ImportViewSync(view) => {
                    let exports = self.state.view_sync_exports(view)?;
                    if exports.is_empty() {
                        continue;
                    }
                    let (_, owned_outputs) = self.wallet.hybrid_output_view().await?;
                    let n_outputs = self.wallet.import_sync_info(&exports).await?;
                    self.check_local_view().await?;
                    let (next, effs) = step(
                        self.state.clone(),
                        local_now,
                        VaultInput::Wallet(WalletEvent::ViewSyncImported {
                            view,
                            n_outputs,
                            owned_outputs,
                        }),
                    )?;
                    self.state = next;
                    self.sync_derived_metadata();
                    prepend_effects(&mut queue, effs);
                }
                Effect::CallWalletImportSyncInfo {
                    sender,
                    info_hash,
                    info_hex,
                } => {
                    let n_outputs = self.wallet.import_sync_info(&[info_hex]).await?;
                    let (next, effs) = step(
                        self.state.clone(),
                        local_now,
                        VaultInput::Wallet(WalletEvent::SyncInfoImported {
                            sender,
                            info_hash,
                            n_outputs,
                        }),
                    )?;
                    self.state = next;
                    self.sync_derived_metadata();
                    prepend_effects(&mut queue, effs);
                }
                Effect::RecordSignOnceAndConstructTx {
                    epoch,
                    destinations,
                } => {
                    if let Some(remaining) = self
                        .reserve_and_construct_proposal(
                            virtual_now_ms,
                            local_now,
                            epoch,
                            Some(destinations),
                            None,
                        )
                        .await?
                    {
                        should_persist = false;
                        self.pending_snapshot = false;
                        prepend_effects(&mut queue, remaining);
                    } else {
                        return Ok(());
                    }
                }
                Effect::RecordSignOnceAndSweep { epoch, address } => {
                    if let Some(remaining) = self
                        .reserve_and_construct_proposal(
                            virtual_now_ms,
                            local_now,
                            epoch,
                            None,
                            Some(address),
                        )
                        .await?
                    {
                        should_persist = false;
                        self.pending_snapshot = false;
                        prepend_effects(&mut queue, remaining);
                    } else {
                        return Ok(());
                    }
                }
                Effect::CallWalletDescribeTransfer {
                    proposal_id,
                    step: baton_step,
                    txset_hex,
                    expected_intent,
                    expected_intent_hash,
                } => {
                    let event = match self.wallet.describe_multisig_tx(&txset_hex).await {
                        Ok(summary) => {
                            let vault_addr =
                                self.state.vault_primary_address.as_deref().unwrap_or("");
                            let epoch = self.state.current_epoch();
                            match TransferVerifier::verify(
                                &self.state.vault_id,
                                epoch,
                                vault_addr,
                                &expected_intent,
                                &expected_intent_hash,
                                std::slice::from_ref(&summary),
                                &VerifierConfig::default(),
                            ) {
                                Ok(_) => WalletEvent::TransferVerified {
                                    proposal_id,
                                    step: baton_step,
                                    txset_hex,
                                    summary,
                                },
                                Err(failure) => WalletEvent::TransferVerificationFailed {
                                    proposal_id,
                                    step: baton_step,
                                    reason: failure.to_string(),
                                },
                            }
                        }
                        Err(err) => WalletEvent::TransferVerificationFailed {
                            proposal_id,
                            step: baton_step,
                            reason: err.to_string(),
                        },
                    };
                    let (next, effs) = step(
                        self.state.clone(),
                        local_now,
                        VaultInput::Wallet(event),
                    )?;
                    self.state = next;
                    self.sync_derived_metadata();
                    prepend_effects(&mut queue, effs);
                }
                Effect::PersistLocalApproval(intent) => {
                    self.store_ref()?.save_approval_intent(&intent)?;
                }
                Effect::RecordSignOnceAndSignMultisig {
                    epoch,
                    proposal_id,
                    step: target_step,
                    txset_hex,
                    verified_intent_hash: _,
                } => {
                    if self.state.hybrid.agreement.is_some() {
                        self.check_local_view().await?;
                    }
                    let input_hash = *blake3::hash(txset_hex.as_bytes()).as_bytes();
                    match self
                        .store_ref()?
                        .reserve_sign_once(epoch, proposal_id, input_hash, local_now)
                    {
                        Ok(()) => {}
                        Err(StoreError::HaltedPendingRecovery { epoch }) => {
                            self.halted_recovery_epochs.insert(epoch);
                            self.halted_recovery_observed.insert(epoch);
                            // Do NOT persist `signed_epochs` or call `sign_multisig_tx`.
                            return Ok(());
                        }
                        Err(StoreError::AlreadySignedInEpoch { .. }) => {
                            return Ok(());
                        }
                        Err(err) => return Err(SimError::Store(err)),
                    }

                    if self.crash_after_next_reserve {
                        self.crash_after_next_reserve = false;
                        self.crashed = true;
                        self.store = None;
                        return Err(SimError::InjectedCrash {
                            node_index: self.node_index,
                            epoch,
                        });
                    }

                    let (new_txset_hex, tx_hashes) =
                        self.wallet.sign_multisig_tx(&txset_hex).await?;
                    let (next, signed_effs) = step(
                        self.state.clone(),
                        local_now,
                        VaultInput::Wallet(WalletEvent::MultisigSigned {
                            proposal_id,
                            step: target_step,
                            new_txset_hex: new_txset_hex.clone(),
                            tx_hashes: tx_hashes.clone(),
                        }),
                    )?;
                    self.state = next;
                    self.sync_derived_metadata();

                    let mut outbox_payloads = Vec::new();
                    let mut audit_kind = None;
                    let mut remaining = Vec::new();

                    for eff in signed_effs {
                        match eff {
                            Effect::PersistState => {}
                            Effect::PublishFrame {
                                epoch: ep,
                                payload,
                            } => {
                                outbox_payloads.extend(
                                    self.build_outbox_items(virtual_now_ms, ep, payload)?,
                                );
                            }
                            Effect::EmitAuditEvent { kind } => {
                                if audit_kind.is_none() {
                                    audit_kind = Some(kind);
                                } else {
                                    remaining.push(Effect::EmitAuditEvent { kind });
                                }
                            }
                            other => remaining.push(other),
                        }
                    }

                    let chosen_audit = audit_kind.unwrap_or(AuditEventKind::SignedBatonStep {
                        epoch,
                        proposal_id,
                        step: target_step,
                    });
                    self.store_ref()?.complete_sign_once(
                        epoch,
                        proposal_id,
                        new_txset_hex,
                        tx_hashes,
                        local_now,
                        &self.state,
                        outbox_payloads,
                        chosen_audit,
                    )?;
                    should_persist = false;
                    self.pending_snapshot = false;
                    prepend_effects(&mut queue, remaining);
                }
                Effect::CallWalletSubmitMultisig {
                    epoch: _,
                    proposal_id,
                    signed_txset_hex,
                } => {
                    match self.wallet.submit_multisig_tx(&signed_txset_hex).await {
                        Ok(tx_hashes) => {
                            let (next, effs) = step(
                                self.state.clone(),
                                local_now,
                                VaultInput::Wallet(WalletEvent::MultisigSubmitted {
                                    proposal_id,
                                    tx_hashes,
                                }),
                            )?;
                            self.state = next;
                            self.sync_derived_metadata();
                            prepend_effects(&mut queue, effs);
                        }
                        Err(WalletError::Rpc { message, .. }) => {
                            self.notifications.push(format!(
                                "submit_multisig rejected by ledger (awaiting peer TxSubmitted): {message}"
                            ));
                        }
                        Err(err) => return Err(SimError::Wallet(err)),
                    }
                }
                Effect::StashDraftProposal(intent) => {
                    self.store_ref()?.stash_draft(&intent)?;
                }
                Effect::EmitAuditEvent { kind } => {
                    self.store_ref()?.append_audit(local_now, kind)?;
                }
                Effect::NotifyUser(msg) => {
                    self.notifications.push(msg);
                }
            }
        }

        if should_persist {
            if self.defer_snapshot {
                self.pending_snapshot = true;
            } else {
                self.store_ref()?.save_fsm_snapshot(&self.state)?;
                self.pending_snapshot = false;
            }
        }
        Ok(())
    }

    async fn reserve_and_construct_proposal(
        &mut self,
        virtual_now_ms: u64,
        local_now: u64,
        epoch: u64,
        destinations: Option<Vec<(String, u64)>>,
        sweep_address: Option<String>,
    ) -> Result<Option<Vec<Effect>>, SimError> {
        match self
            .store_ref()?
            .reserve_sign_once(epoch, [0u8; 32], [0u8; 32], local_now)
        {
            Ok(()) => {}
            Err(StoreError::HaltedPendingRecovery { epoch }) => {
                self.halted_recovery_epochs.insert(epoch);
                self.halted_recovery_observed.insert(epoch);
                return Ok(None);
            }
            Err(StoreError::AlreadySignedInEpoch { .. }) => {
                return Ok(None);
            }
            Err(err) => return Err(SimError::Store(err)),
        }

        if self.crash_after_next_reserve {
            self.crash_after_next_reserve = false;
            self.crashed = true;
            self.store = None;
            return Err(SimError::InjectedCrash {
                node_index: self.node_index,
                epoch,
            });
        }

        let txset_hex = match (&destinations, &sweep_address) {
            (Some(dests), None) => self.wallet.construct_multisig_tx(dests, &[]).await?,
            (None, Some(addr)) => self.wallet.sweep(addr).await?,
            _ => {
                return Err(SimError::Invariant(
                    "invalid construct/sweep invocation".into(),
                ));
            }
        };
        let summary = self.wallet.describe_multisig_tx(&txset_hex).await?;
        if let Some(addr) = &sweep_address {
            if summary.recipients.len() != 1
                || summary.recipients[0].0 != *addr
                || summary.recipients[0].1 == 0
            {
                return Err(SimError::Wallet(WalletError::Verification(
                    VerificationFailure::RecipientMismatch,
                )));
            }
            if let Some(vault_addr) = self.state.vault_primary_address.as_deref() {
                let change_addr = if summary.change_amount > 0 {
                    vault_addr.to_string()
                } else {
                    summary.change_address.clone()
                };
                let expected_intent = conclave_core::types::CanonicalSpendIntent {
                    recipients: vec![(addr.clone(), summary.recipients[0].1)],
                    fee: summary.fee,
                    change_address: change_addr,
                    change_amount: summary.change_amount,
                    unlock_time: 0,
                    eligible_signers: BTreeSet::new(),
                    encrypted_memo: Vec::new(),
                }
                .canonicalized();
                let expected_hash =
                    compute_verified_intent_hash(&self.state.vault_id, epoch, &summary)?;
                TransferVerifier::verify(
                    &self.state.vault_id,
                    epoch,
                    vault_addr,
                    &expected_intent,
                    &expected_hash,
                    std::slice::from_ref(&summary),
                    &VerifierConfig::default(),
                )
                .map_err(|e| SimError::Wallet(WalletError::Verification(e)))?;
            }
        }

        let verified_intent_hash =
            compute_verified_intent_hash(&self.state.vault_id, epoch, &summary)?;

        let (next, tx_effs) = step(
            self.state.clone(),
            local_now,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: txset_hex.clone(),
                summary,
                verified_intent_hash,
            }),
        )?;
        self.state = next;
        self.sync_derived_metadata();

        let mut outbox_payloads = Vec::new();
        let mut audit_kind = None;
        let mut proposal_id = [0u8; 32];
        let mut remaining = Vec::new();

        for eff in tx_effs {
            match eff {
                Effect::PersistState => {}
                Effect::PublishFrame {
                    epoch: ep,
                    payload,
                } => {
                    if let FramePayload::ProposalCreated {
                        proposal_id: pid, ..
                    } = &payload
                    {
                        proposal_id = *pid;
                        self.last_created_proposal_id = Some(*pid);
                    }
                    outbox_payloads.extend(
                        self.build_outbox_items(virtual_now_ms, ep, payload)?,
                    );
                }
                Effect::EmitAuditEvent { kind } => {
                    if let AuditEventKind::ProposalCreated {
                        proposal_id: pid, ..
                    } = &kind
                    {
                        proposal_id = *pid;
                        self.last_created_proposal_id = Some(*pid);
                    }
                    if audit_kind.is_none() {
                        audit_kind = Some(kind);
                    } else {
                        remaining.push(Effect::EmitAuditEvent { kind });
                    }
                }
                other => remaining.push(other),
            }
        }

        let chosen_audit = audit_kind.unwrap_or(AuditEventKind::ProposalCreated {
            epoch,
            proposal_id,
            proposer: self.state.local_index.unwrap_or(MemberIndex(0)),
        });
        self.store_ref()?.complete_sign_once(
            epoch,
            [0u8; 32],
            txset_hex,
            Vec::new(),
            local_now,
            &self.state,
            outbox_payloads,
            chosen_audit,
        )?;
        Ok(Some(remaining))
    }

    async fn drain_inbound(&mut self, virtual_now_ms: u64) -> Result<bool, SimError> {
        if self.crashed {
            return Ok(false);
        }
        let mut received_any = false;
        let prev_defer = self.defer_snapshot;
        // Disk-backed nodes must persist state before marking a frame applied.
        self.defer_snapshot = self.temp_dir.is_none();
        let drain_res = async {
            while let Ok(env) = self.inbound_stream.try_recv() {
                if matches!(self.state.phase, VaultPhase::Faulted(_)) {
                    break;
                }
                received_any = true;
                self.process_inbound_envelope(virtual_now_ms, env).await?;
            }
            if !matches!(self.state.phase, VaultPhase::Faulted(_))
                && self.k_vault.is_some()
                && !self.pending_unseal.is_empty()
            {
                let buffered = std::mem::take(&mut self.pending_unseal);
                for env in buffered {
                    if matches!(self.state.phase, VaultPhase::Faulted(_)) {
                        break;
                    }
                    self.process_inbound_envelope(virtual_now_ms, env).await?;
                }
            }
            Ok::<(), SimError>(())
        }
        .await;
        self.defer_snapshot = prev_defer;
        if self.pending_snapshot && !self.crashed {
            if let Some(store) = &self.store {
                store.save_fsm_snapshot(&self.state)?;
            }
            self.pending_snapshot = false;
        }
        drain_res?;
        Ok(received_any)
    }

    async fn process_inbound_envelope(
        &mut self,
        virtual_now_ms: u64,
        env: InboundEnvelope,
    ) -> Result<(), SimError> {
        if self.store_ref()?.is_outer_event_seen(env.outer_event_id)? {
            return Ok(());
        }

        let vault_id = self.state.vault_id;
        let unsealed: Result<ConclaveFrame, CryptoError> = match self.k_vault {
            Some(kv) => match unseal_frame(&env.sealed_frame, &vault_id, &kv) {
                Ok(frame) => Ok(frame),
                Err(_) => unseal_frame(&env.sealed_frame, &vault_id, self.bootstrap.k_bootstrap()),
            },
            None => unseal_frame(&env.sealed_frame, &vault_id, self.bootstrap.k_bootstrap()),
        };

        let frame = match unsealed {
            Ok(f) => f,
            Err(_) if self.k_vault.is_none() => {
                if self.pending_unseal.len() < MAX_PENDING_UNSEAL {
                    self.pending_unseal.push(env);
                }
                return Ok(());
            }
            Err(err) => return Err(SimError::Crypto(err)),
        };

        let msg_id = verify_frame(&frame)?;
        if self.store_ref()?.is_frame_applied(msg_id)? {
            return Ok(());
        }

        let join_auth_verified = match &frame.payload {
            FramePayload::OfflineJoin {
                member_sig_pk,
                member_nostr_pk,
                join_auth_mac,
                ..
            }
            | FramePayload::JoinRequest {
                member_sig_pk,
                member_nostr_pk,
                join_auth_mac,
                ..
            } => self
                .bootstrap
                .verify_join_proof(member_sig_pk, member_nostr_pk, join_auth_mac),
            _ => true,
        };
        let raw_len = canonical_cbor(&frame)?.len();
        let input = VaultInput::InboundFrame {
            frame,
            raw_len,
            join_auth_verified,
        };
        match self.apply_input(virtual_now_ms, input).await {
            // Reject only this envelope. A retry may be valid after epoch advancement.
            Err(SimError::Transition(
                conclave_core::error::TransitionError::FutureBufferFull { .. },
            )) => {
                return Ok(());
            }
            result => result?,
        }
        let local_now = self.local_now_ms(virtual_now_ms);
        self.store_ref()?.mark_seen_and_applied(
            env.outer_event_id,
            local_now / 1_000,
            msg_id,
            local_now,
        )?;
        Ok(())
    }

    async fn refresh_if_new_outputs(&mut self, virtual_now_ms: u64) -> Result<(), SimError> {
        if self.crashed || !matches!(self.state.phase, VaultPhase::Active { .. }) {
            return Ok(());
        }
        if self.state.local_offline() {
            return Ok(());
        }
        let (height, has_new) = self.wallet.refresh_with_new_outputs()?;
        if let Some(a) = &self.state.hybrid.agreement {
            if !self.wallet.known_utxo_ids().is_empty() && !self.state.hybrid.outputs.conflict {
                let fingerprint = self.wallet.hybrid_output_fingerprint().await?;
                let outputs = if a.source == self.state.local_index
                    && self.state.hybrid.outputs.candidate.is_none()
                    && self.state.accepted_view().map(|v| v.fingerprint) != Some(fingerprint)
                {
                    Some(self.wallet.export_outputs().await?)
                } else {
                    None
                };
                self.apply_input(
                    virtual_now_ms,
                    VaultInput::Wallet(WalletEvent::OutputObserved {
                        fingerprint,
                        outputs,
                    }),
                )
                .await?;
            }
        } else if has_new && height > self.state.wallet_height {
            self.apply_input(
                virtual_now_ms,
                VaultInput::Wallet(WalletEvent::NewOutputsDetected {
                    wallet_height: height,
                }),
            )
            .await?;
        }
        Ok(())
    }

    async fn flush_outbox(&mut self, virtual_now_ms: u64) -> Result<(), SimError> {
        if self.crashed {
            return Ok(());
        }
        let entries = self.store_ref()?.list_outbox()?;
        let current_epoch = self.state.current_epoch();
        let mut to_remove = Vec::new();
        for entry in entries {
            let state = self.outbox_backoff.get(&entry.seq).copied().unwrap_or_default();
            if state.next_retry_ms > virtual_now_ms {
                continue;
            }
            if entry.epoch.saturating_add(1) < current_epoch
                || (entry.epoch < current_epoch && state.attempts >= STALE_OUTBOX_MAX_ATTEMPTS)
            {
                to_remove.push(entry.seq);
                self.outbox_backoff.remove(&entry.seq);
                continue;
            }

            let mut all_ok = true;
            for &pk in &entry.recipient_nostr_pks {
                if self
                    .transport
                    .publish(OutboundEnvelope {
                        recipient_nostr_pk: pk,
                        sealed_frame: entry.sealed_frame.clone(),
                    })
                    .await
                    .is_err()
                {
                    all_ok = false;
                }
            }
            if all_ok {
                to_remove.push(entry.seq);
                self.outbox_backoff.remove(&entry.seq);
            } else {
                let shift = state.attempts.min(OUTBOX_MAX_BACKOFF_SHIFT);
                let backoff_ms = OUTBOX_BASE_BACKOFF_MS.saturating_mul(1u64 << shift);
                self.outbox_backoff.insert(
                    entry.seq,
                    OutboxRetryState {
                        attempts: state.attempts.saturating_add(1),
                        next_retry_ms: virtual_now_ms.saturating_add(backoff_ms),
                    },
                );
            }
        }
        self.store_ref()?.remove_outbox_batch(&to_remove)?;
        Ok(())
    }

    fn next_outbox_retry_ms(&self) -> Option<u64> {
        self.outbox_backoff.values().map(|s| s.next_retry_ms).min()
    }
}

fn prepend_effects(queue: &mut VecDeque<Effect>, effects: Vec<Effect>) {
    for eff in effects.into_iter().rev() {
        queue.push_front(eff);
    }
}

fn rendezvous_nostr_pk(bootstrap: &RoomBootstrapSecrets) -> [u8; 32] {
    blake3::derive_key(
        "conclave.rendezvous-nostr.v1.pk",
        bootstrap.rendezvous_nostr_sk(),
    )
}

/// Seeded multi-node deterministic simulation orchestrator.
#[derive(Debug)]
pub struct SimRunner {
    config: SimConfig,
    virtual_now_ms: u64,
    ledger: MockLedger,
    network: ChaosNetwork,
    nodes: Vec<SimNode>,
}

impl SimRunner {
    /// Reads `CONCLAVE_SIM_SEED` from the environment if valid `u64`, otherwise returns `default_seed`.
    pub fn seed_from_env(default_seed: u64) -> u64 {
        std::env::var("CONCLAVE_SIM_SEED")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(default_seed)
    }

    /// Initializes `config.total_n` [`SimNode`]s wired through [`ChaosNetwork`] and [`MockLedger`].
    pub async fn new(config: SimConfig) -> Result<Self, SimError> {
        if config.total_n == 0 || config.threshold_m == 0 || config.threshold_m > config.total_n {
            return Err(SimError::InvalidConfig(format!(
                "invalid M-of-N parameters {}-of-{}",
                config.threshold_m, config.total_n
            )));
        }
        if config.clock_skews_ms.len() != usize::from(config.total_n) {
            return Err(SimError::InvalidConfig(format!(
                "expected {} clock_skews_ms entries, got {}",
                config.total_n,
                config.clock_skews_ms.len()
            )));
        }

        let mut rng = ChaCha8Rng::seed_from_u64(config.seed);
        let mut room_seed = [0u8; 32];
        rng.fill_bytes(&mut room_seed);
        let bootstrap = RoomBootstrapSecrets::from_seed(room_seed);

        let ledger = MockLedger::new(config.initial_blockchain_height);
        let network = ChaosNetwork::new(
            config.seed ^ 0xA11C_E000_0001,
            config.initial_now_ms,
            config.chaos.clone(),
        );

        let mut nodes = Vec::with_capacity(usize::from(config.total_n));
        for i in 0..usize::from(config.total_n) {
            let mut master_secret = [0u8; 32];
            rng.fill_bytes(&mut master_secret);
            let identity = MemberIdentity::from_master_secret(master_secret);
            let skew = config.clock_skews_ms[i];
            let node = SimNode::create(
                i,
                i == 0,
                &config,
                RoomBootstrapSecrets::from_seed(*bootstrap.room_seed()),
                identity,
                skew,
                &ledger,
                &network,
            )
            .await?;
            nodes.push(node);
        }

        for node in &mut nodes {
            node.flush_outbox(config.initial_now_ms).await?;
        }

        let virtual_now_ms = config.initial_now_ms;
        Ok(Self {
            config,
            virtual_now_ms,
            ledger,
            network,
            nodes,
        })
    }

    /// Returns the shared [`MockLedger`].
    pub fn ledger(&self) -> &MockLedger {
        &self.ledger
    }

    /// Returns the shared [`ChaosNetwork`].
    pub fn network(&self) -> &ChaosNetwork {
        &self.network
    }

    /// Returns immutable slice of all [`SimNode`]s.
    pub fn nodes(&self) -> &[SimNode] {
        &self.nodes
    }

    /// Returns mutable slice of all [`SimNode`]s.
    pub fn nodes_mut(&mut self) -> &mut [SimNode] {
        &mut self.nodes
    }

    /// Returns a reference to [`SimNode`] `idx`.
    pub fn node(&self, idx: usize) -> &SimNode {
        &self.nodes[idx]
    }

    /// Returns a mutable reference to [`SimNode`] `idx`.
    pub fn node_mut(&mut self, idx: usize) -> &mut SimNode {
        &mut self.nodes[idx]
    }

    /// Returns the current simulation virtual timestamp in milliseconds.
    pub fn virtual_now_ms(&self) -> u64 {
        self.virtual_now_ms
    }

    /// Arms a simulated crash right after Phase 1 `reserve_sign_once` on `node_idx`.
    pub fn arm_crash_after_reserve_sign_once(&mut self, node_idx: usize) {
        self.nodes[node_idx].crash_after_next_reserve = true;
    }

    /// Returns `true` if `node_idx` is currently crashed.
    pub fn is_node_crashed(&self, node_idx: usize) -> bool {
        self.nodes[node_idx].is_crashed()
    }

    /// Restarts a crashed `node_idx` from its persistent encrypted `VaultStore` on disk.
    pub async fn restart_node(&mut self, node_idx: usize) -> Result<(), SimError> {
        let now_ms = self.virtual_now_ms;
        self.nodes[node_idx]
            .restart_from_disk(now_ms, &self.network, &self.config)
            .await
    }

    /// Isolates `node_idx` from the relay bus for `duration_ms` starting at `virtual_now_ms`.
    pub fn partition_node(&mut self, node_idx: usize, duration_ms: u64) {
        let pk = self.nodes[node_idx].nostr_pk();
        let start = self.virtual_now_ms;
        let end = start.saturating_add(duration_ms);
        self.network
            .add_partition(PartitionWindow::isolate_mailbox(pk, start, end));
    }

    fn handle_node_step_result(&mut self, node_idx: usize, res: Result<(), SimError>) -> Result<(), SimError> {
        match res {
            Ok(()) => Ok(()),
            Err(SimError::InjectedCrash { .. }) => {
                self.nodes[node_idx].crashed = true;
                self.nodes[node_idx].store = None;
                Ok(())
            }
            Err(other) => Err(other),
        }
    }

    /// Executes one simulation cycle (deliver due envelopes, refresh, tick, flush outboxes) and advances clock.
    pub async fn step_once(&mut self, advance_ms: u64) -> Result<(), SimError> {
        self.network.deliver_due();
        let now_ms = self.virtual_now_ms;

        for idx in 0..self.nodes.len() {
            if self.nodes[idx].crashed || matches!(self.nodes[idx].state.phase, VaultPhase::Faulted(_)) {
                continue;
            }
            let res = self.nodes[idx].drain_inbound(now_ms).await.map(|_| ());
            self.handle_node_step_result(idx, res)?;
        }

        for idx in 0..self.nodes.len() {
            if self.nodes[idx].crashed {
                continue;
            }
            if matches!(self.nodes[idx].state.phase, VaultPhase::Faulted(_)) {
                self.nodes[idx].flush_outbox(now_ms).await?;
                continue;
            }
            let isolated = self
                .network
                .is_mailbox_isolated(self.nodes[idx].nostr_pk(), now_ms);
            if isolated {
                continue;
            }
            let res = self.nodes[idx].refresh_if_new_outputs(now_ms).await;
            self.handle_node_step_result(idx, res)?;

            let cur_epoch = self.nodes[idx].state.current_epoch();
            let skip_tick = self.nodes[idx].halted_recovery_epochs.contains(&cur_epoch)
                && self.nodes[idx].halted_recovery_observed.contains(&cur_epoch);
            let has_pending_tick = self.nodes[idx].state.sync_grace_started_ms.is_some()
                || (self.nodes[idx].state.local_approval.is_some()
                    && matches!(
                        self.nodes[idx].state.phase,
                        VaultPhase::Active {
                            substate: EpochSubState::Proposed { .. } | EpochSubState::Signing { .. },
                            ..
                        }
                    ));
            if !skip_tick && has_pending_tick {
                let res = self.nodes[idx].apply_input(now_ms, VaultInput::Tick).await;
                self.handle_node_step_result(idx, res)?;
            }

            if !self.nodes[idx].crashed {
                self.nodes[idx].flush_outbox(now_ms).await?;
            }
        }

        self.virtual_now_ms = self.virtual_now_ms.saturating_add(advance_ms);
        self.network.set_now_ms(self.virtual_now_ms);
        Ok(())
    }

    fn smart_step_ms(&self, remaining_ms: u64) -> u64 {
        let now_ms = self.virtual_now_ms;
        let has_timer_active = self.nodes.iter().any(|n| {
            if n.crashed || self.network.is_mailbox_isolated(n.nostr_pk(), now_ms) {
                return false;
            }
            if n.state.sync_grace_started_ms.is_some() {
                return true;
            }
            matches!(
                n.state.phase,
                VaultPhase::Active {
                    substate: EpochSubState::Proposed { .. } | EpochSubState::Signing { .. },
                    ..
                }
            )
        });

        let next_net = self.network.next_event_ms().map(|t| t.saturating_sub(now_ms));
        let next_outbox = self
            .nodes
            .iter()
            .filter(|n| !n.crashed && !self.network.is_mailbox_isolated(n.nostr_pk(), now_ms))
            .filter_map(SimNode::next_outbox_retry_ms)
            .min()
            .map(|t| t.saturating_sub(now_ms));

        let next_event = match (next_net, next_outbox) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let step = if has_timer_active {
            next_event
                .map_or(2_000, |delta| delta.clamp(50, 2_000))
                .min(remaining_ms)
        } else {
            next_event
                .map_or(remaining_ms, |delta| delta.max(50))
                .min(remaining_ms)
        };
        step.max(1)
    }

    /// Runs simulation steps until `pred(self)` returns `true` or `max_duration_ms` elapses.
    pub async fn run_until<F>(
        &mut self,
        max_duration_ms: u64,
        mut pred: F,
    ) -> Result<(), SimError>
    where
        F: FnMut(&Self) -> bool,
    {
        if pred(self) {
            return Ok(());
        }
        let start_ms = self.virtual_now_ms;
        loop {
            let elapsed = self.virtual_now_ms.saturating_sub(start_ms);
            if elapsed >= max_duration_ms {
                return Err(SimError::Timeout {
                    elapsed_ms: elapsed,
                    reason: "simulation predicate not satisfied before deadline".into(),
                });
            }
            let remaining = max_duration_ms.saturating_sub(elapsed);
            let step_ms = self.smart_step_ms(remaining);
            self.step_once(step_ms).await?;
            if pred(self) {
                return Ok(());
            }
        }
    }

    /// Advances virtual time by `duration_ms`, processing all scheduled network events and ticks.
    pub async fn advance_and_settle(&mut self, duration_ms: u64) -> Result<(), SimError> {
        let target_ms = self.virtual_now_ms.saturating_add(duration_ms);
        while self.virtual_now_ms < target_ms {
            let remaining = target_ms.saturating_sub(self.virtual_now_ms);
            let step_ms = self.smart_step_ms(remaining);
            self.step_once(step_ms).await?;
        }
        self.step_once(0).await
    }

    /// Runs Phase I DKG until all `N` nodes reach `VaultPhase::Active { epoch: 1, .. }` with identical addresses.
    pub async fn run_dkg(&mut self, max_duration_ms: u64) -> Result<(), SimError> {
        self.run_until(max_duration_ms, |r| {
            r.nodes.iter().all(|n| {
                matches!(
                    n.state.phase,
                    VaultPhase::Active { epoch: 1, .. }
                )
            })
        })
        .await?;

        let expected_addr = self.nodes[0]
            .state
            .vault_primary_address
            .clone()
            .ok_or_else(|| SimError::Invariant("missing primary address after DKG".into()))?;
        for n in &self.nodes {
            if n.state.vault_primary_address.as_deref() != Some(expected_addr.as_str()) {
                return Err(SimError::Invariant(
                    "nodes reached Active with divergent primary addresses".into(),
                ));
            }
        }
        Ok(())
    }

    /// Funds the shared vault primary address on [`MockLedger`] with `amount_piconero`.
    pub async fn fund_vault(&mut self, amount_piconero: u64) -> Result<String, SimError> {
        let addr = self.nodes[0]
            .state
            .vault_primary_address
            .clone()
            .ok_or_else(|| SimError::Invariant("cannot fund vault before DKG completes".into()))?;
        self.ledger.fund_vault(&addr, amount_piconero);
        Ok(addr)
    }

    /// Refreshes all online nodes and waits until all non-partitioned nodes reach `EpochSubState::Ready`.
    pub async fn sync_all_ready(&mut self, max_duration_ms: u64) -> Result<(), SimError> {
        let target_height = self.ledger.blockchain_height();
        let now_ms = self.virtual_now_ms;
        for idx in 0..self.nodes.len() {
            if self.nodes[idx].crashed {
                continue;
            }
            if !self
                .network
                .is_mailbox_isolated(self.nodes[idx].nostr_pk(), now_ms)
            {
                let res = self.nodes[idx].refresh_if_new_outputs(now_ms).await;
                self.handle_node_step_result(idx, res)?;
                self.nodes[idx].flush_outbox(now_ms).await?;
            }
        }

        self.run_until(max_duration_ms, |r| {
            let now = r.virtual_now_ms;
            let online_ready = r
                .nodes
                .iter()
                .filter(|n| !n.crashed && !r.network.is_mailbox_isolated(n.nostr_pk(), now))
                .all(|n| {
                    (n.state.usable_view().is_some() || n.state.wallet_height >= target_height)
                        && matches!(
                            n.state.phase,
                            VaultPhase::Active {
                                substate: EpochSubState::Ready,
                                ..
                            }
                        )
                });
            // Wait until all online peers have imported each other's latest sync info too
            // when total_n peers are online.
            let online_count = r
                .nodes
                .iter()
                .filter(|n| !n.crashed && !r.network.is_mailbox_isolated(n.nostr_pk(), now))
                .count();
            let needed_peers = online_count.saturating_sub(1).max(usize::from(r.config.threshold_m.saturating_sub(1)));
            let all_synced = r
                .nodes
                .iter()
                .filter(|n| !n.crashed && !r.network.is_mailbox_isolated(n.nostr_pk(), now))
                .all(|n| {
                    n.state.synced_peers.len() >= needed_peers
                        && n.wallet.synced_peer_count_for_current_utxos() >= needed_peers
                });
            online_ready && all_synced
        })
        .await
    }

    /// Issues `UserCommand::Propose` on `node_idx` and returns the resulting `ProposalId`.
    pub async fn propose(
        &mut self,
        node_idx: usize,
        destinations: Vec<(String, u64)>,
        memo: Vec<u8>,
    ) -> Result<ProposalId, SimError> {
        let now_ms = self.virtual_now_ms;
        self.nodes[node_idx].last_created_proposal_id = None;
        let res = self.nodes[node_idx]
            .apply_input(
                now_ms,
                VaultInput::Command(UserCommand::Propose { destinations, memo }),
            )
            .await;
        self.handle_node_step_result(node_idx, res)?;
        if !self.nodes[node_idx].crashed {
            self.nodes[node_idx].flush_outbox(now_ms).await?;
        }
        self.nodes[node_idx]
            .last_created_proposal_id
            .ok_or_else(|| SimError::Invariant("Propose did not produce a ProposalId".into()))
    }

    /// Issues `UserCommand::Approve` for `proposal_id` on `node_idx`.
    pub async fn approve(
        &mut self,
        node_idx: usize,
        proposal_id: ProposalId,
    ) -> Result<(), SimError> {
        let now_ms = self.virtual_now_ms;
        let res = self.nodes[node_idx]
            .apply_input(now_ms, VaultInput::Command(UserCommand::Approve { proposal_id }))
            .await;
        self.handle_node_step_result(node_idx, res)?;
        if !self.nodes[node_idx].crashed {
            self.nodes[node_idx].flush_outbox(now_ms).await?;
        }
        Ok(())
    }

    /// Issues `UserCommand::Reject` for `proposal_id` on `node_idx`.
    pub async fn reject(
        &mut self,
        node_idx: usize,
        proposal_id: ProposalId,
        reason: String,
    ) -> Result<(), SimError> {
        let now_ms = self.virtual_now_ms;
        self.nodes[node_idx]
            .apply_input(
                now_ms,
                VaultInput::Command(UserCommand::Reject {
                    proposal_id,
                    reason,
                }),
            )
            .await?;
        self.nodes[node_idx].flush_outbox(now_ms).await
    }

    /// Issues `UserCommand::CancelProposal` for `proposal_id` on `node_idx`.
    pub async fn cancel_proposal(
        &mut self,
        node_idx: usize,
        proposal_id: ProposalId,
    ) -> Result<(), SimError> {
        let now_ms = self.virtual_now_ms;
        self.nodes[node_idx]
            .apply_input(
                now_ms,
                VaultInput::Command(UserCommand::CancelProposal { proposal_id }),
            )
            .await?;
        self.nodes[node_idx].flush_outbox(now_ms).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use conclave_core::types::{EpochSubState, VaultPhase};
    use conclave_store::schema::SignOnceRecord;

    use crate::network::ChaosConfig;
    use crate::runner::{SimConfig, SimRunner};

    #[tokio::test]
    async fn sim_2_of_3_two_consecutive_spends_under_chaos() {
        let seed = SimRunner::seed_from_env(0xC0AC_1A7E_0001);
        let chaos = ChaosConfig {
            drop_rate: 0.25,
            duplicate_rate: 0.30,
            latency_range_ms: 50..180_000,
            partitions: Vec::new(),
        };
        let cfg = SimConfig::new(seed, 2, 3, chaos);
        for &skew in &cfg.clock_skews_ms {
            assert!((-8_000..=8_000).contains(&skew));
        }

        let mut runner = SimRunner::new(cfg).await.unwrap();
        runner.run_dkg(120 * 60_000).await.unwrap();

        let vault_addr = runner
            .node(0)
            .state()
            .vault_primary_address
            .clone()
            .expect("vault primary address must exist after DKG");
        for i in 0..3 {
            assert_eq!(
                runner.node(i).state().vault_primary_address.as_deref(),
                Some(vault_addr.as_str())
            );
        }

        // Fund vault with 10 XMR and wait for key-image sync across nodes.
        runner.fund_vault(10_000_000_000_000).await.unwrap();
        runner.sync_all_ready(120 * 60_000).await.unwrap();

        // Spend #1 (2-of-3): 3 XMR to external recipient.
        let pid1 = runner
            .propose(
                0,
                vec![("5ExternalAliceRecipient11111111111111111111111".into(), 3_000_000_000_000)],
                b"spend-1".to_vec(),
            )
            .await
            .unwrap();

        runner
            .run_until(120 * 60_000, |r| {
                r.node(1).has_verified_proposal(&pid1) && r.node(2).has_verified_proposal(&pid1)
            })
            .await
            .unwrap();
        for i in [1usize, 2usize] {
            if runner.node(i).is_eligible_for(&pid1) {
                runner.approve(i, pid1).await.unwrap();
            }
        }

        runner
            .run_until(120 * 60_000, |r| {
                r.ledger().submitted_tx_hashes().len() == 1
                    && (0..3).all(|i| r.node(i).state().current_epoch() == 2)
            })
            .await
            .unwrap();

        // Automatic post-spend key-image resync unlocks change output in epoch 2 without manual fund/sync commands.
        runner
            .run_until(120 * 60_000, |r| {
                (0..3).all(|i| {
                    matches!(
                        r.node(i).state().phase,
                        VaultPhase::Active {
                            epoch: 2,
                            substate: EpochSubState::Ready
                        }
                    )
                })
            })
            .await
            .unwrap();

        // Spend #2 (2-of-3) on the Spend #1 change output: 2 XMR to Bob.
        let pid2 = runner
            .propose(
                1,
                vec![("5ExternalBobRecipient2222222222222222222222222".into(), 2_000_000_000_000)],
                b"spend-2".to_vec(),
            )
            .await
            .unwrap();

        runner
            .run_until(120 * 60_000, |r| {
                r.node(0).has_verified_proposal(&pid2) && r.node(2).has_verified_proposal(&pid2)
            })
            .await
            .unwrap();
        for i in [0usize, 2usize] {
            if runner.node(i).is_eligible_for(&pid2) {
                runner.approve(i, pid2).await.unwrap();
            }
        }

        runner
            .run_until(120 * 60_000, |r| {
                r.ledger().submitted_tx_hashes().len() == 2
                    && (0..3).all(|i| r.node(i).state().current_epoch() == 3)
            })
            .await
            .unwrap();

        assert_eq!(runner.ledger().submitted_tx_hashes().len(), 2);
        runner.ledger().assert_sign_once_invariant();
        for i in 0..3 {
            runner.node(i).store().unwrap().verify_audit_chain().unwrap();
        }
    }

    #[tokio::test]
    async fn future_quota_does_not_block_current_proposal() {
        use conclave_core::fsm::MAX_BUFFERED_FRAMES_PER_PEER;
        use conclave_core::types::FramePayload;

        let chaos = ChaosConfig {
            latency_range_ms: 10..11,
            ..ChaosConfig::default()
        };
        let mut cfg = SimConfig::new(123, 2, 2, chaos);
        cfg.in_memory_store = true;
        let mut runner = SimRunner::new(cfg).await.unwrap();
        runner.run_dkg(600_000).await.unwrap();
        runner.fund_vault(10_000_000_000_000).await.unwrap();
        runner.sync_all_ready(600_000).await.unwrap();

        let now = runner.virtual_now_ms();
        let peer = runner.node(0).state().local_keys.sig_pk;
        for i in 0..=MAX_BUFFERED_FRAMES_PER_PEER {
            let payload = FramePayload::ProposalCancelled {
                proposal_id: [i as u8; 32],
            };
            runner
                .node_mut(0)
                .publish_custom_payload(now, 2, payload, None)
                .await
                .unwrap();
        }
        let pid = runner
            .propose(0, vec![("5Recipient".into(), 1_000_000_000)], vec![])
            .await
            .unwrap();
        runner.advance_and_settle(100).await.unwrap();
        let receiver = runner.node(1);
        assert_eq!(
            receiver.state().pending_future_frames[&peer].len(),
            MAX_BUFFERED_FRAMES_PER_PEER
        );
        assert!(receiver.has_verified_proposal(&pid));
    }

    async fn setup_leased_baton(seed: u64) -> (SimRunner, usize) {
        let chaos = ChaosConfig {
            drop_rate: 0.0,
            duplicate_rate: 0.0,
            latency_range_ms: 50..1_000,
            partitions: Vec::new(),
        };
        let cfg = SimConfig::new(seed, 3, 5, chaos);
        let mut runner = SimRunner::new(cfg).await.unwrap();
        runner.run_dkg(30 * 60_000).await.unwrap();

        runner.fund_vault(10_000_000_000_000).await.unwrap();
        runner.sync_all_ready(30 * 60_000).await.unwrap();

        let pid = runner
            .propose(
                0,
                vec![(
                    "5ExternalTreasury111111111111111111111111111111".into(),
                    4_000_000_000_000,
                )],
                b"3-of-5-fallback".to_vec(),
            )
            .await
            .unwrap();

        runner
            .run_until(30 * 60_000, |r| {
                (1..5).all(|i| r.node(i).has_verified_proposal(&pid))
            })
            .await
            .unwrap();

        // All 4 remaining co-signers approve so step 2 assigns an explicit lease holder.
        for i in 1..5 {
            runner.approve(i, pid).await.unwrap();
        }

        // Run until step 2 emits a BatonCheckpoint with assigned_next = Some((lease_holder, _)),
        // then return before the assigned signer receives the checkpoint.
        runner
            .run_until(10 * 60_000, |r| {
                (0..5).any(|i| r.node(i).active_baton_step() == Some(2))
            })
            .await
            .unwrap();

        let lease_holder_member = (0..5)
            .find_map(|i| runner.node(i).active_baton_lease_holder())
            .expect("step 2 must assign an explicit lease holder when peers pre-approved");
        let lease_holder_node = (0..5)
            .find(|&i| runner.node(i).state().local_index == Some(lease_holder_member))
            .expect("lease holder node index must exist");
        (runner, lease_holder_node)
    }

    #[tokio::test]
    async fn restarted_pending_holder_cannot_sign_before_or_after_lease_expiry() {
        let (mut runner, holder) = setup_leased_baton(0xC0AC_1A7E_0002).await;
        let member = runner.node(holder).state().local_index.unwrap();
        let until = runner
            .nodes()
            .iter()
            .find_map(|node| match &node.state().phase {
                VaultPhase::Active {
                    substate:
                        EpochSubState::Signing { active } | EpochSubState::Proposed { active, .. },
                    ..
                } => active.baton.assigned_next.map(|(_, until)| until),
                _ => None,
            })
            .unwrap();

        runner.arm_crash_after_reserve_sign_once(holder);
        runner
            .run_until(60_000, |r| r.is_node_crashed(holder))
            .await
            .unwrap();
        runner.restart_node(holder).await.unwrap();
        assert!(matches!(
            runner
                .node(holder)
                .store()
                .unwrap()
                .sign_once_state(1)
                .unwrap(),
            Some(SignOnceRecord::PendingRpc { .. })
        ));
        let remaining = until.checked_sub(runner.virtual_now_ms()).unwrap();
        runner.advance_and_settle(remaining).await.unwrap();
        assert!(runner.ledger().submitted_tx_hashes().is_empty());
        assert!(runner.node(holder).halted_recovery_epochs().contains(&1));

        runner
            .run_until(600_000, |r| r.ledger().submitted_tx_hashes().len() == 1)
            .await
            .unwrap();
        assert_eq!(runner.ledger().sign_calls_for(member, 1), 0);
        runner.ledger().assert_sign_once_invariant();
    }

    #[tokio::test]
    async fn sim_3_of_5_mid_baton_36h_partition_falls_back_cleanly() {
        let seed = SimRunner::seed_from_env(0xC0AC_1A7E_0002);
        let (mut runner, lease_holder_node) = setup_leased_baton(seed).await;
        let lease_holder_member = runner.node(lease_holder_node).state().local_index.unwrap();
        let partition_duration_ms = 36 * 3_600 * 1_000;
        runner.partition_node(lease_holder_node, partition_duration_ms);

        // Remaining 4 online nodes wait for the 120s lease to expire, fall back via slotted ownership,
        // and finalize the 3-of-5 transaction cleanly without the partitioned lease holder.
        runner
            .run_until(60 * 60_000, |r| r.ledger().submitted_tx_hashes().len() == 1)
            .await
            .unwrap();

        assert_eq!(
            runner.ledger().sign_calls_for(lease_holder_member, 1),
            0,
            "partitioned lease holder must not have signed during partition"
        );
        runner.ledger().assert_sign_once_invariant();

        // Heal partition after 36h and verify the returning node catches up cleanly to epoch 2.
        runner
            .advance_and_settle(partition_duration_ms + 60_000)
            .await
            .unwrap();
        assert_eq!(runner.node(lease_holder_node).state().current_epoch(), 2);
        assert_eq!(runner.ledger().submitted_tx_hashes().len(), 1);
        runner.ledger().assert_sign_once_invariant();
    }

    #[tokio::test]
    async fn sim_mid_rpc_crash_halts_node_and_2_of_3_peers_finish() {
        let seed = SimRunner::seed_from_env(0xC0AC_1A7E_0003);
        let chaos = ChaosConfig {
            drop_rate: 0.0,
            duplicate_rate: 0.0,
            latency_range_ms: 50..500,
            partitions: Vec::new(),
        };
        let cfg = SimConfig::new(seed, 2, 3, chaos);
        let mut runner = SimRunner::new(cfg).await.unwrap();
        runner.run_dkg(10 * 60_000).await.unwrap();

        runner.fund_vault(10_000_000_000_000).await.unwrap();
        runner.sync_all_ready(10 * 60_000).await.unwrap();

        let pid = runner
            .propose(
                0,
                vec![("5ExternalCharlie1111111111111111111111111111111".into(), 2_500_000_000_000)],
                b"crash-recovery".to_vec(),
            )
            .await
            .unwrap();

        runner
            .run_until(10 * 60_000, |r| {
                r.node(1).has_verified_proposal(&pid) && r.node(2).has_verified_proposal(&pid)
            })
            .await
            .unwrap();

        // Arm crash immediately after Phase 1 `reserve_sign_once` on node 1, then approve on node 1 first.
        runner.arm_crash_after_reserve_sign_once(1);
        runner.approve(1, pid).await.unwrap();

        runner
            .run_until(10 * 60_000, |r| r.is_node_crashed(1))
            .await
            .unwrap();

        let node1_member = runner
            .node(1)
            .state()
            .local_index
            .expect("node 1 member index must be locked");
        assert_eq!(
            runner.ledger().sign_calls_for(node1_member, 1),
            0,
            "node 1 must crash before calling sign_multisig_tx"
        );

        // Restart node 1 from disk; PendingRpc triggers HaltedPendingRecovery and never calls sign_multisig_tx.
        runner.restart_node(1).await.unwrap();
        assert!(matches!(
            runner.node(1).store().unwrap().sign_once_state(1).unwrap(),
            Some(SignOnceRecord::PendingRpc { .. })
        ));

        // Tick while still inside node 1's window to ensure HaltedPendingRecovery blocks signing on retry too.
        runner.step_once(1_000).await.unwrap();
        assert!(runner.node(1).halted_recovery_epochs().contains(&1));
        assert_eq!(runner.ledger().sign_calls_for(node1_member, 1), 0);

        // Node 2 approves and completes Spend #1 with node 0 once node 1's slot expires.
        runner.approve(2, pid).await.unwrap();
        runner
            .run_until(15 * 60_000, |r| {
                r.ledger().submitted_tx_hashes().len() == 1
                    && r.node(0).state().current_epoch() == 2
                    && r.node(2).state().current_epoch() == 2
            })
            .await
            .unwrap();

        assert_eq!(runner.ledger().sign_calls_for(node1_member, 1), 0);
        assert!(runner.node(1).halted_recovery_epochs().contains(&1));
        runner.ledger().assert_sign_once_invariant();
    }

    #[tokio::test]
    async fn sim_sweep_executes_and_drains_vault() {
        use conclave_core::types::{UserCommand, VaultInput};

        let seed = SimRunner::seed_from_env(0xC0AC_1A7E_0099);
        let chaos = ChaosConfig {
            drop_rate: 0.0,
            duplicate_rate: 0.0,
            latency_range_ms: 50..200,
            partitions: Vec::new(),
        };
        let cfg = SimConfig::new(seed, 2, 3, chaos);
        let mut runner = SimRunner::new(cfg).await.unwrap();
        runner.run_dkg(10 * 60_000).await.unwrap();

        let vault_addr = runner
            .node(0)
            .state()
            .vault_primary_address
            .clone()
            .unwrap();
        runner.fund_vault(5_000_000_000_000).await.unwrap();
        runner.sync_all_ready(10 * 60_000).await.unwrap();

        let now = runner.virtual_now_ms();
        runner
            .node_mut(0)
            .apply_input(
                now,
                VaultInput::Command(UserCommand::Sweep {
                    address: "5SweepDest11111111111111111111111111111111111111111".into(),
                }),
            )
            .await
            .unwrap();
        let pid = runner
            .node(0)
            .last_created_proposal_id
            .expect("sweep must create proposal");

        runner
            .run_until(10 * 60_000, |r| r.node(1).has_verified_proposal(&pid))
            .await
            .unwrap();
        runner.approve(1, pid).await.unwrap();
        runner
            .run_until(10 * 60_000, |r| {
                r.ledger().submitted_tx_hashes().len() == 1
                    && r.node(0).state().current_epoch() == 2
                    && r.node(1).state().current_epoch() == 2
                    && r.node(2).state().current_epoch() == 2
            })
            .await
            .unwrap();

        assert_eq!(runner.ledger().balance_for(&vault_addr), (0, 0));
        runner.ledger().assert_sign_once_invariant();
    }
}
