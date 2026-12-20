use std::collections::{BTreeSet, VecDeque};

use crate::delivery::{self, Dispatch};
use conclave_core::fsm::step;
use conclave_core::types::{
    AuditEventKind, CanonicalSpendIntent, ConclaveFrame, Effect, EpochSubState, FramePayload,
    LocalApprovalIntent, MemberIndex, MsgId, ProposalId, UserCommand, VaultInput, VaultPhase,
    VaultState, WalletEvent, WalletKexOutput, canonical_cbor, compute_msg_id,
};
use conclave_crypto::identity::{MemberIdentity, RoomBootstrapSecrets, derive_k_vault};
use conclave_store::DeliveryOp;
use conclave_store::error::StoreError;
use conclave_store::schema::{PendingEffect, PendingEffectKind, SignOnceRecord};
use conclave_store::store::{SignOnceCompletion, TransitionBatch, VaultStore};
use conclave_transport::traits::Transport;
use conclave_wallet::backend::{WalletBackend, WalletError};
use conclave_wallet::verifier::{TransferVerifier, VerificationFailure};

use crate::effects::{
    AppError, BatonSigningCheck, CoordinatorConfig, FrameSealContext, VerifiedBatonAttestation,
    flush_outbox_entries, seal_outgoing, validate_kex_step_output, verify_baton_before_signing,
    verify_constructed_transfer,
};

#[path = "snapshot.rs"]
mod snapshot;

enum ConstructionMode {
    Transfer(Vec<(String, u64)>),
    Sweep(String),
}

#[derive(Debug, Default)]
struct PendingBatch {
    snapshot_dirty: bool,
    applied_frames: Vec<(MsgId, u64)>,
    audit_events: Vec<(u64, AuditEventKind)>,
    approvals: Vec<LocalApprovalIntent>,
    drafts: Vec<CanonicalSpendIntent>,
    dispatch: Dispatch,
    pending_effects: Vec<PendingEffect>,
    remove_pending_effects: Vec<[u8; 32]>,
    confirmed_import: Option<u64>,
}

impl PendingBatch {
    fn is_empty(&self) -> bool {
        !self.snapshot_dirty
            && self.applied_frames.is_empty()
            && self.audit_events.is_empty()
            && self.approvals.is_empty()
            && self.drafts.is_empty()
            && self.dispatch.outbox.is_empty()
            && self.dispatch.delivery.is_empty()
            && self.pending_effects.is_empty()
            && self.remove_pending_effects.is_empty()
    }
}

/// Serial vault coordinator executing `conclave-core` effects against `VaultStore`,
/// `WalletBackend`, and `Transport`.
#[derive(Debug)]
pub struct Coordinator<W: WalletBackend, T: Transport> {
    state: VaultState,
    committed_state: VaultState,
    store: VaultStore,
    wallet: W,
    transport: T,
    bootstrap: RoomBootstrapSecrets,
    identity: MemberIdentity,
    k_vault: Option<[u8; 32]>,
    seq_hint: u64,
    config: CoordinatorConfig,
    clock: Option<Box<dyn crate::Clock>>,
    input_queue: VecDeque<(u64, VaultInput, bool)>,
    halted_recovery_epochs: BTreeSet<u64>,
    output_halted: bool,
    notifications: Vec<String>,
    last_verified_baton: Option<VerifiedBatonAttestation>,
    sync_export_count: u64,
    pub(crate) deferred_replay: delivery::DeferredReplay,
}

impl<W: WalletBackend, T: Transport> Coordinator<W, T> {
    /// Wraps an initialized `VaultState`, `VaultStore`, wallet, and transport.
    pub fn new(
        state: VaultState,
        store: VaultStore,
        wallet: W,
        transport: T,
        bootstrap: RoomBootstrapSecrets,
        identity: MemberIdentity,
    ) -> Result<Self, AppError> {
        Self::with_config(
            state,
            store,
            wallet,
            transport,
            bootstrap,
            identity,
            CoordinatorConfig::default(),
        )
    }

    /// Wraps an initialized `VaultState` with an explicit [`CoordinatorConfig`].
    pub fn with_config(
        state: VaultState,
        store: VaultStore,
        wallet: W,
        transport: T,
        bootstrap: RoomBootstrapSecrets,
        identity: MemberIdentity,
        config: CoordinatorConfig,
    ) -> Result<Self, AppError> {
        let attach = Self::prepare(state, store, transport, bootstrap, identity, config)?;
        Ok(attach(wallet))
    }

    /// Complete all fallible checks before taking ownership of a supervised wallet.
    pub(crate) fn prepare(
        state: VaultState,
        store: VaultStore,
        transport: T,
        bootstrap: RoomBootstrapSecrets,
        identity: MemberIdentity,
        config: CoordinatorConfig,
    ) -> Result<impl FnOnce(W) -> Self, AppError> {
        if bootstrap.vault_id() != state.vault_id {
            return Err(AppError::InvalidState(
                "bootstrap room_seed vault_id does not match VaultState".into(),
            ));
        }
        if identity.sig_verifying_key_bytes() != state.local_keys.sig_pk {
            return Err(AppError::InvalidState(
                "member identity key does not match VaultState local_keys".into(),
            ));
        }
        if store.vault_id() != state.vault_id {
            return Err(AppError::InvalidState(
                "VaultStore vault_id does not match VaultState".into(),
            ));
        }
        if store.load_fsm_snapshot()?.is_none() {
            store.save_fsm_snapshot(&state)?;
        }
        let k_vault = state
            .roster_hash
            .map(|rh| derive_k_vault(bootstrap.room_seed(), &rh));
        let committed_state = state.clone();
        let output_halted = state.local_offline()
            && store
                .pending_effects()?
                .iter()
                .any(|p| matches!(p.kind, PendingEffectKind::OutputImport { .. }));
        let mut halted_recovery_epochs = BTreeSet::new();
        if output_halted {
            halted_recovery_epochs.insert(state.current_epoch());
        }

        Ok(move |wallet| Self {
            state,
            committed_state,
            store,
            wallet,
            transport,
            bootstrap,
            identity,
            k_vault,
            seq_hint: 0,
            config,
            clock: None,
            input_queue: VecDeque::new(),
            halted_recovery_epochs,
            output_halted,
            notifications: Vec::new(),
            last_verified_baton: None,
            sync_export_count: 0,
            deferred_replay: delivery::DeferredReplay::Pending,
        })
    }

    /// Initializes a new coordinator and runs initial effects emitted by
    /// `VaultState::new_initiator` or `VaultState::new_joiner`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create(
        state: VaultState,
        initial_effects: Vec<Effect>,
        now_ms: u64,
        store: VaultStore,
        wallet: W,
        transport: T,
        bootstrap: RoomBootstrapSecrets,
        identity: MemberIdentity,
    ) -> Result<Self, AppError> {
        Self::create_with_config(
            state,
            initial_effects,
            now_ms,
            store,
            wallet,
            transport,
            bootstrap,
            identity,
            CoordinatorConfig::default(),
        )
        .await
    }

    /// Initializes a new coordinator with custom configuration and executes initial effects.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_with_config(
        state: VaultState,
        initial_effects: Vec<Effect>,
        now_ms: u64,
        store: VaultStore,
        wallet: W,
        transport: T,
        bootstrap: RoomBootstrapSecrets,
        identity: MemberIdentity,
        config: CoordinatorConfig,
    ) -> Result<Self, AppError> {
        let mut coord = Self::create_without_flush(
            state,
            initial_effects,
            now_ms,
            store,
            wallet,
            transport,
            bootstrap,
            identity,
            config,
        )
        .await?;
        let _ = coord.flush_outbox().await?;
        Ok(coord)
    }

    /// Initializes a new coordinator with custom configuration, committing initial effects to the
    /// durable outbox without immediately publishing over [`Transport`].
    #[allow(clippy::too_many_arguments)]
    pub async fn create_without_flush(
        state: VaultState,
        initial_effects: Vec<Effect>,
        now_ms: u64,
        store: VaultStore,
        wallet: W,
        transport: T,
        bootstrap: RoomBootstrapSecrets,
        identity: MemberIdentity,
        config: CoordinatorConfig,
    ) -> Result<Self, AppError> {
        let mut coord =
            Self::with_config(state, store, wallet, transport, bootstrap, identity, config)?;
        coord.apply_initial_effects(now_ms, initial_effects).await?;
        Ok(coord)
    }

    pub(crate) async fn apply_initial_effects(
        &mut self,
        now_ms: u64,
        effects: Vec<Effect>,
    ) -> Result<(), AppError> {
        self.execute_effects(now_ms, effects, None).await
    }

    /// Reopens a persisted coordinator from an existing [`VaultStore`] on disk.
    pub fn open(store: VaultStore, wallet: W, transport: T) -> Result<Self, AppError> {
        Self::open_with_config(store, wallet, transport, CoordinatorConfig::default())
    }

    /// Reopens a persisted coordinator with an explicit [`CoordinatorConfig`].
    pub fn open_with_config(
        store: VaultStore,
        wallet: W,
        transport: T,
        config: CoordinatorConfig,
    ) -> Result<Self, AppError> {
        let secrets = store
            .load_secrets()?
            .ok_or_else(|| AppError::InvalidState("missing VaultSecrets in vault store".into()))?;
        let state = store
            .load_fsm_snapshot()?
            .ok_or_else(|| AppError::InvalidState("missing FSM snapshot in vault store".into()))?;
        let bootstrap = RoomBootstrapSecrets::from_seed(secrets.room_seed);
        let identity = MemberIdentity::from_master_secret(secrets.member_master_secret);
        Self::with_config(state, store, wallet, transport, bootstrap, identity, config)
    }

    /// Returns the authoritative local [`VaultState`] snapshot.
    pub fn state(&self) -> &VaultState {
        &self.state
    }

    /// Returns a reference to the backing encrypted [`VaultStore`].
    pub fn store(&self) -> &VaultStore {
        &self.store
    }

    /// Returns a reference to the [`WalletBackend`].
    pub fn wallet(&self) -> &W {
        &self.wallet
    }

    /// Returns a mutable reference to the [`WalletBackend`].
    pub fn wallet_mut(&mut self) -> &mut W {
        &mut self.wallet
    }

    /// Returns a reference to the [`Transport`].
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Returns a mutable reference to the [`Transport`].
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Returns the number of committed `SyncInfoExported` executions on this coordinator instance.
    pub fn sync_export_count(&self) -> u64 {
        self.sync_export_count
    }

    /// Returns the vault's [`RoomBootstrapSecrets`].
    pub fn bootstrap(&self) -> &RoomBootstrapSecrets {
        &self.bootstrap
    }

    /// Returns the local participant's [`MemberIdentity`].
    pub fn identity(&self) -> &MemberIdentity {
        &self.identity
    }

    /// Returns the derived post-roster `k_vault` AEAD key once the roster hash is locked.
    pub fn k_vault(&self) -> Option<[u8; 32]> {
        self.k_vault
    }

    /// Runtime coordinators re-read this clock at the signing boundary.
    /// Standalone deterministic callers can use the supplied input time.
    pub fn set_clock(&mut self, clock: impl crate::Clock + 'static) {
        self.clock = Some(Box::new(clock));
    }

    /// Returns the active [`CoordinatorConfig`].
    pub fn config(&self) -> &CoordinatorConfig {
        &self.config
    }

    /// Updates whether post-spend `CallWalletExportSyncInfo` executes automatically in epochs >= 2.
    pub fn set_auto_sync_post_spend(&mut self, enabled: bool) {
        self.config.auto_sync_post_spend = enabled;
    }

    /// Returns the set of epochs in which `HaltedPendingRecovery` was observed.
    pub fn halted_recovery_epochs(&self) -> &BTreeSet<u64> {
        &self.halted_recovery_epochs
    }

    /// Returns `true` if the coordinator is currently halted pending recovery for the active epoch.
    pub fn is_halted_pending_recovery(&self) -> bool {
        self.halted_recovery_epochs
            .contains(&self.state.current_epoch())
    }

    /// Returns accumulated user notifications.
    pub fn notifications(&self) -> &[String] {
        &self.notifications
    }

    /// Drains and returns accumulated user notifications.
    pub fn take_notifications(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notifications)
    }

    /// Enqueues an input onto the coordinator's serial queue without running it immediately.
    pub fn enqueue(&mut self, now_ms: u64, input: VaultInput) {
        self.input_queue.push_back((now_ms, input, false));
    }

    /// Drains all queued inputs serially.
    pub async fn drain_queue(&mut self) -> Result<(), AppError> {
        self.drain_queue_with_flush(true).await
    }

    async fn drain_queue_with_flush(&mut self, flush: bool) -> Result<(), AppError> {
        while let Some((now_ms, input, force_sync_export)) = self.input_queue.pop_front() {
            self.process_one(now_ms, input, flush, force_sync_export, None)
                .await?;
        }
        Ok(())
    }

    /// Applies one [`VaultInput`] serially via the coordinator queue and executes all resulting effects.
    pub async fn apply(&mut self, now_ms: u64, input: VaultInput) -> Result<(), AppError> {
        self.input_queue.push_back((now_ms, input, false));
        self.drain_queue_with_flush(true).await
    }

    /// Applies one [`VaultInput`] serially and persists resulting state/outbox entries without
    /// immediately flushing over [`Transport`].
    pub async fn apply_without_flush(
        &mut self,
        now_ms: u64,
        input: VaultInput,
    ) -> Result<(), AppError> {
        self.input_queue.push_back((now_ms, input, false));
        self.drain_queue_with_flush(false).await
    }

    /// Applies one [`VaultInput`] serially without flushing [`Transport`], forcing any
    /// `Effect::CallWalletExportSyncInfo` even when `auto_sync_post_spend` is `false`.
    pub async fn apply_without_flush_forcing_sync_export(
        &mut self,
        now_ms: u64,
        input: VaultInput,
    ) -> Result<(), AppError> {
        self.input_queue.push_back((now_ms, input, true));
        self.drain_queue_with_flush(false).await
    }

    /// Executes `Effect::CallWalletExportSyncInfo` when the vault is currently in
    /// `EpochSubState::Syncing` and automatic post-spend sync permits it.
    pub async fn run_pending_export_sync_info(&mut self, now_ms: u64) -> Result<(), AppError> {
        let VaultPhase::Active {
            epoch,
            substate: EpochSubState::Syncing,
        } = self.state.phase
        else {
            return Ok(());
        };
        if !self.config.auto_sync_post_spend && epoch >= 2 {
            return Ok(());
        }
        self.execute_effects(now_ms, vec![Effect::CallWalletExportSyncInfo], None)
            .await
    }

    /// Executes `Effect::CallWalletExportSyncInfo` when the vault is currently in
    /// `EpochSubState::Syncing`, bypassing `auto_sync_post_spend == false` for manual sync.
    pub async fn force_export_sync_info(&mut self, now_ms: u64) -> Result<(), AppError> {
        let VaultPhase::Active {
            substate: EpochSubState::Syncing,
            ..
        } = self.state.phase
        else {
            return Ok(());
        };
        self.execute_effects_with_options(
            now_ms,
            vec![Effect::CallWalletExportSyncInfo],
            None,
            true,
        )
        .await
    }

    /// Flushes all pending durable outbox entries over [`Transport`], removing acknowledged items.
    pub async fn flush_outbox(&mut self) -> Result<usize, AppError> {
        flush_outbox_entries(&self.store, &self.transport).await
    }

    /// Reconciles durable store state, pending effects, and `sign_once_guard` after a restart,
    /// then flushes any pending outbox entries over [`Transport`].
    pub async fn recover(&mut self) -> Result<(), AppError> {
        match self.recover_local().await {
            Ok(()) => {
                let _ = self.flush_outbox().await?;
                Ok(())
            }
            Err(err @ AppError::HaltedPendingRecovery { .. }) => {
                let _ = self.flush_outbox().await;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Reconciles durable store state, pending effects, and `sign_once_guard` after a restart
    /// without immediately flushing the durable outbox over [`Transport`].
    ///
    /// Never resets `sign_once_guard`, never replays an uncertain `PendingEffectKind::Kex`,
    /// never blindly resubmits `sign_multisig` / `construct_multisig_tx` / `submit_multisig`,
    /// and surfaces [`AppError::HaltedPendingRecovery`] when the current epoch is ambiguous.
    pub async fn recover_local(&mut self) -> Result<(), AppError> {
        self.store.verify_audit_chain()?;

        let current_epoch = self.state.current_epoch();
        let mut resolved_pending_ids = Vec::new();

        for effect in self.store.pending_effects()? {
            match effect.kind {
                PendingEffectKind::OutputImport { prior, candidate } => {
                    self.reconcile_outputs(effect.id, effect.created_at_ms, prior, candidate)
                        .await?;
                }
                PendingEffectKind::Kex { .. } => {
                    if matches!(self.state.phase, VaultPhase::Active { .. }) {
                        resolved_pending_ids.push(effect.id);
                    } else {
                        self.halted_recovery_epochs.insert(0);
                    }
                }
                PendingEffectKind::Submission { epoch, .. } => {
                    if current_epoch > epoch {
                        resolved_pending_ids.push(effect.id);
                    } else {
                        self.halted_recovery_epochs.insert(epoch);
                    }
                }
                PendingEffectKind::Custom { epoch, .. } => match epoch {
                    Some(ep) if current_epoch > ep => {
                        resolved_pending_ids.push(effect.id);
                    }
                    Some(ep) => {
                        self.halted_recovery_epochs.insert(ep);
                    }
                    None => {
                        self.halted_recovery_epochs.insert(current_epoch);
                    }
                },
            }
        }

        // A wallet may have rolled back even after the coordinator committed
        // the head. Never authorize against a missing or different local set.
        if self.state.local_offline() {
            if let Some(head) = self.state.accepted_view() {
                if self.wallet.hybrid_output_fingerprint().await.ok() != Some(head.fingerprint) {
                    self.output_halted = true;
                    self.halted_recovery_epochs.insert(current_epoch);
                    return Err(AppError::HaltedPendingRecovery {
                        epoch: current_epoch,
                    });
                }
            }
        }
        if !resolved_pending_ids.is_empty() {
            self.store.commit_transition(&TransitionBatch {
                delivery: resolved_pending_ids
                    .iter()
                    .map(|&effect_id| DeliveryOp::Unreserve { effect_id })
                    .collect(),
                remove_pending_effects: resolved_pending_ids,
                ..TransitionBatch::default()
            })?;
        }

        if current_epoch > 0 {
            if let Some(SignOnceRecord::PendingRpc { .. }) =
                self.store.sign_once_state(current_epoch)?
            {
                self.halted_recovery_epochs.insert(current_epoch);
            }
        }

        let mut resume_submission: Option<(u64, ProposalId, String, u64)> = None;
        if !self.halted_recovery_epochs.contains(&current_epoch) && current_epoch > 0 {
            if let VaultPhase::Active {
                epoch,
                substate: EpochSubState::Signing { active },
            } = &self.state.phase
            {
                if *epoch == current_epoch
                    && active.baton.step == self.state.threshold_m
                    && (self.state.hybrid.agreement.is_none()
                        || (self.state.threshold_m == 1
                            && self.state.local_index == Some(active.proposer)
                            && !self.state.local_offline()))
                {
                    match self.store.sign_once_state(current_epoch)? {
                        Some(SignOnceRecord::Completed {
                            signed_txset_hex,
                            completed_at_ms,
                            ..
                        }) if signed_txset_hex == active.baton.txset_hex
                            && !active.baton.txset_hex.is_empty() =>
                        {
                            resume_submission = Some((
                                current_epoch,
                                active.proposal_id,
                                active.baton.txset_hex.clone(),
                                completed_at_ms,
                            ));
                        }
                        Some(SignOnceRecord::Completed { .. }) => {
                            return Err(AppError::InvalidState(
                                "completed sign_once txset does not match Signing baton".into(),
                            ));
                        }
                        _ => {}
                    }
                }
            }
        }

        if let Some((epoch, proposal_id, signed_txset_hex, completed_at_ms)) = resume_submission {
            self.execute_effects(
                completed_at_ms,
                vec![Effect::CallWalletSubmitMultisig {
                    epoch,
                    proposal_id,
                    signed_txset_hex,
                }],
                None,
            )
            .await?;
        }

        if self
            .halted_recovery_epochs
            .contains(&self.state.current_epoch())
        {
            return Err(AppError::HaltedPendingRecovery {
                epoch: self.state.current_epoch(),
            });
        }
        Ok(())
    }

    /// Authenticate one original from a file or relay before changing custody.
    /// False means this message was already applied, including a local echo.
    pub async fn accept_sealed(
        &mut self,
        now_ms: u64,
        sealed: &[u8],
        via_file: bool,
    ) -> Result<bool, AppError> {
        let mut budget = usize::MAX;
        let frame = self.decode_original(sealed, &mut budget)?;
        self.accept_authenticated(now_ms, frame, sealed, via_file)
            .await
    }

    /// Both callers have already authenticated the AEAD and inner signature with unseal_frame.
    pub(crate) async fn accept_authenticated(
        &mut self,
        now_ms: u64,
        frame: ConclaveFrame,
        sealed: &[u8],
        via_file: bool,
    ) -> Result<bool, AppError> {
        let mut remaining = usize::MAX;
        self.accept_bounded(now_ms, frame, sealed, via_file, &mut remaining)
            .await
    }

    pub(crate) async fn accept_bounded(
        &mut self,
        now_ms: u64,
        frame: ConclaveFrame,
        sealed: &[u8],
        via_file: bool,
        remaining: &mut usize,
    ) -> Result<bool, AppError> {
        if frame.sender_sig_pk == self.state.local_keys.sig_pk {
            return Ok(false);
        }

        let join_auth_verified = match &frame.payload {
            FramePayload::JoinRequest {
                member_sig_pk,
                member_nostr_pk,
                join_auth_mac,
                ..
            }
            | FramePayload::OfflineJoin {
                member_sig_pk,
                member_nostr_pk,
                join_auth_mac,
                ..
            } => self
                .bootstrap
                .verify_join_proof(member_sig_pk, member_nostr_pk, join_auth_mac),
            _ => true,
        };
        if !join_auth_verified {
            return Err(conclave_core::error::TransitionError::JoinAuthInvalid.into());
        }
        let msg_id = compute_msg_id(&frame)?;
        if self.store.is_frame_applied(msg_id)? {
            if let Err(err) =
                self.retry_accepted(now_ms, &frame, msg_id, sealed, via_file, remaining)
            {
                self.rollback_uncommitted();
                return Err(err);
            }
            return Ok(false);
        }
        if self.buffered(&frame, msg_id)? {
            return Ok(false);
        }
        let raw_len = canonical_cbor(&frame)?.len();
        self.process_one(
            now_ms,
            VaultInput::InboundFrame {
                frame,
                raw_len,
                join_auth_verified,
            },
            false,
            false,
            Some((sealed, via_file)),
        )
        .await?;
        Ok(true)
    }

    fn buffered(&self, frame: &ConclaveFrame, id: MsgId) -> Result<bool, AppError> {
        if let Some(entries) = self.state.pending_future_frames.get(&frame.sender_sig_pk) {
            for entry in entries {
                if compute_msg_id(&entry.frame)? == id {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Retry only delivery. The original's applied checkpoint is authoritative.
    /// File ingress may cross to the relay once. Relay ingress only replies.
    fn retry_accepted(
        &mut self,
        now_ms: u64,
        frame: &ConclaveFrame,
        msg_id: MsgId,
        sealed: &[u8],
        file: bool,
        remaining: &mut usize,
    ) -> Result<(), AppError> {
        let offline_sender = self.state.hybrid.offline.contains(&frame.sender_sig_pk);
        if matches!(frame.payload, FramePayload::Receipt { .. }) || (!file && !offline_sender) {
            return Ok(());
        }
        let Some(payload) = delivery::receipt(&mut self.state, [msg_id]) else {
            return Ok(());
        };
        let mut batch = PendingBatch::default();
        if file && offline_sender && !self.state.local_offline() {
            batch.dispatch.deliver(
                &mut self.state,
                &self.bootstrap,
                frame,
                sealed,
                true,
                now_ms,
            )?;
        }
        self.absorb_local_effects(
            now_ms,
            vec![Effect::PublishFrame { epoch: 0, payload }],
            &mut batch,
        )?;
        if self.k_vault.is_some() {
            batch
                .dispatch
                .coalesce_retry(self, msg_id, sealed, remaining)?;
        }
        self.commit_checkpoint(&mut batch, None, None)
    }

    async fn process_one(
        &mut self,
        now_ms: u64,
        input: VaultInput,
        flush: bool,
        force_sync_export: bool,
        original: Option<(&[u8], bool)>,
    ) -> Result<(), AppError> {
        if self.output_halted && matches!(input, VaultInput::Tick) {
            return Ok(());
        }
        if self.output_halted
            && !matches!(
                &input,
                VaultInput::InboundFrame {
                    frame: ConclaveFrame {
                        payload: FramePayload::Receipt { .. },
                        ..
                    },
                    ..
                }
            )
        {
            return Err(AppError::HaltedPendingRecovery {
                epoch: self.state.current_epoch(),
            });
        }
        if self.state.hybrid.agreement.is_some()
            && matches!(
                input,
                VaultInput::Wallet(
                    WalletEvent::MultisigSubmitted { .. }
                        | WalletEvent::MultisigSigned { .. }
                        | WalletEvent::TxConstructed { .. }
                )
            )
        {
            return Err(AppError::Protocol(
                "unexpected external signing callback".into(),
            ));
        }
        let mut initial_batch = PendingBatch::default();
        if let VaultInput::InboundFrame { ref frame, .. } = input {
            if original.is_none()
                && matches!(
                    frame.payload,
                    FramePayload::HybridAgreement(_)
                        | FramePayload::OfflineJoin { .. }
                        | FramePayload::HybridProposalCreated { .. }
                        | FramePayload::TxSubmitted { .. }
                        | FramePayload::OutputSnapshot(_)
                        | FramePayload::OutputAttestation(_)
                        | FramePayload::ViewSync { .. }
                        | FramePayload::Receipt { .. }
                )
            {
                conclave_crypto::frame::verify_frame(frame)?;
            }
            let msg_id = compute_msg_id(frame)?;
            if original.is_none() {
                if self.store.is_frame_applied(msg_id)? {
                    return Ok(());
                }
                if self.buffered(frame, msg_id)? {
                    return Ok(());
                }
            }
            if matches!(frame.payload, FramePayload::TerminalHandoff(_)) {
                self.check_handoff(now_ms, frame, msg_id).await?;
            }
            if let Some((sealed, true)) = original {
                initial_batch
                    .dispatch
                    .delivery
                    .push(delivery::applied(self.state.local_keys.sig_pk, sealed));
            }
            if let FramePayload::Receipt {
                recipient,
                accepted,
            } = &frame.payload
            {
                delivery::route(&self.state, frame)?;
                initial_batch
                    .dispatch
                    .delivery
                    .extend(accepted.iter().map(|&msg_id| DeliveryOp::Release {
                        peer: *recipient,
                        msg_id,
                    }));
            }
        }
        let current_epoch = self.state.current_epoch();
        if matches!(
            input,
            VaultInput::Command(
                UserCommand::Propose { .. }
                    | UserCommand::ProposeHybrid { .. }
                    | UserCommand::Sweep { .. }
                    | UserCommand::Approve { .. }
            )
        ) && current_epoch > 0
            && self.is_halted_for_epoch(current_epoch)?
        {
            return Err(AppError::HaltedPendingRecovery {
                epoch: current_epoch,
            });
        }

        let inbound = match (&input, original) {
            (VaultInput::InboundFrame { frame, .. }, Some((sealed, file))) => {
                Some((frame.clone(), sealed, file))
            }
            _ => None,
        };
        let mut effects = self.step_and_collect(now_ms, input, &mut initial_batch)?;
        if let Some((frame, sealed, file)) = inbound {
            if let Err(err) = initial_batch.dispatch.deliver(
                &mut self.state,
                &self.bootstrap,
                &frame,
                sealed,
                file,
                now_ms,
            ) {
                self.rollback_uncommitted();
                return Err(err);
            }
            if !matches!(frame.payload, FramePayload::Receipt { .. }) {
                let ids = if !self.committed_state.pinned_roster && self.state.pinned_roster {
                    self.state
                        .applied_frames
                        .iter()
                        .copied()
                        .collect::<Vec<_>>()
                } else {
                    initial_batch
                        .applied_frames
                        .iter()
                        .map(|(id, _)| *id)
                        .collect()
                };
                if let Some(payload) = delivery::receipt(&mut self.state, ids) {
                    effects.insert(0, Effect::PublishFrame { epoch: 0, payload });
                }
            }
        }

        self.execute_effects_with_options(now_ms, effects, Some(initial_batch), force_sync_export)
            .await?;

        self.reconcile_resolved_submissions()?;
        if flush {
            let _ = self.flush_outbox().await?;
        }
        Ok(())
    }

    async fn check_handoff(
        &mut self,
        now_ms: u64,
        frame: &ConclaveFrame,
        msg_id: MsgId,
    ) -> Result<(), AppError> {
        let epoch = self.state.current_epoch();
        if self.state.hybrid.agreement.is_none()
            || frame.vault_id != self.state.vault_id
            || self
                .state
                .member_index_by_sig_pk(&frame.sender_sig_pk)
                .is_none()
            || self.state.hybrid.quarantined_handoffs.contains(&msg_id)
        {
            return Err(AppError::Protocol("invalid or quarantined handoff".into()));
        }
        if self.is_halted_for_epoch(epoch)? || self.has_unresolved_submission(epoch)? {
            return Err(AppError::HaltedPendingRecovery { epoch });
        }
        // A later signer may return the file before A has received an
        // intermediate checkpoint. Leave the handoff unacknowledged and
        // retryable until A can check its predecessor.
        if let VaultPhase::Active {
            substate: EpochSubState::Proposed { active, .. } | EpochSubState::Signing { active },
            ..
        } = &self.state.phase
        {
            if active.baton.step.saturating_add(1) < self.state.threshold_m {
                return Err(AppError::Protocol(
                    "missing intermediate signing checkpoint".into(),
                ));
            }
        }
        let completed = self.store.sign_once_state(epoch)?;
        if !matches!(completed, Some(SignOnceRecord::Completed { proposal_id, .. }) if proposal_id == [0; 32])
        {
            return Err(AppError::Protocol("no completed local construction".into()));
        }
        let err = match crate::handoff::verify_with_config(
            &mut self.wallet,
            &self.state,
            frame,
            &self.config.verifier,
        )
        .await
        {
            Ok(_) => return Ok(()),
            Err(err) => err,
        };
        // A failed transport or inconclusive CLI export can be retried
        // before a submission reservation. The adapter uses InvalidResponse
        // for a timed-out helper as well as a missing export.
        // Quarantine only authenticated mismatches, never the whole proposal.
        if !matches!(
            err,
            AppError::Transition(_)
                | AppError::Protocol(_)
                | AppError::Verification(_)
                | AppError::Wallet(WalletError::Verification(_))
        ) {
            return Err(err);
        }
        let mut snapshot = self.state.clone();
        let window = &mut snapshot.hybrid.quarantined_handoffs;
        window.push(msg_id);
        if window.len() > conclave_core::hybrid::RECEIPT_LIMIT {
            window.remove(0);
        }
        let FramePayload::TerminalHandoff(h) = &frame.payload else {
            return Err(err);
        };
        self.store.commit_transition(&TransitionBatch {
            snapshot: Some(snapshot.clone()),
            audit_events: vec![(
                now_ms,
                AuditEventKind::BatonTamperingDetected {
                    epoch,
                    proposal_id: h.proposal_id,
                    step: self.state.threshold_m,
                    reason: "terminal handoff quarantined".into(),
                },
            )],
            ..Default::default()
        })?;
        self.committed_state = snapshot.clone();
        self.state = snapshot;
        Err(AppError::Protocol("terminal handoff quarantined".into()))
    }

    fn is_halted_for_epoch(&mut self, epoch: u64) -> Result<bool, AppError> {
        if self.halted_recovery_epochs.contains(&epoch) {
            return Ok(true);
        }
        if epoch > 0 {
            if let Some(SignOnceRecord::PendingRpc { .. }) = self.store.sign_once_state(epoch)? {
                self.halted_recovery_epochs.insert(epoch);
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn sync_derived_metadata(&mut self) {
        if self.k_vault.is_none() {
            if let Some(rh) = self.state.roster_hash {
                self.k_vault = Some(derive_k_vault(self.bootstrap.room_seed(), &rh));
            }
        }
        if let Some(local_epoch) = self.last_verified_baton.as_ref().map(|v| v.epoch) {
            if local_epoch != self.state.current_epoch() {
                self.last_verified_baton = None;
            }
        }
    }

    fn rollback_uncommitted(&mut self) {
        self.state = self.committed_state.clone();
        self.k_vault = None;
        self.sync_derived_metadata();
        self.last_verified_baton = None;
    }

    fn step_and_collect(
        &mut self,
        now_ms: u64,
        input: VaultInput,
        batch: &mut PendingBatch,
    ) -> Result<Vec<Effect>, AppError> {
        let prev_applied = self.state.applied_frames.clone();
        let (next, effects) = step(self.state.clone(), now_ms, input)?;
        if !self.state.pinned_roster && next.pinned_roster {
            batch.dispatch.delivery.push(DeliveryOp::RouteBootstrap {
                peers: delivery::file_peers(&next).collect(),
            });
        }
        self.state = next;
        self.sync_derived_metadata();
        collect_newly_applied_frames(
            &prev_applied,
            &self.state.applied_frames,
            now_ms,
            &mut batch.applied_frames,
        );
        Ok(effects)
    }

    fn absorb_local_effects(
        &mut self,
        now_ms: u64,
        effects: Vec<Effect>,
        batch: &mut PendingBatch,
    ) -> Result<Vec<Effect>, AppError> {
        let mut remaining = Vec::new();
        for eff in effects {
            match eff {
                Effect::PersistState => batch.snapshot_dirty = true,
                Effect::PublishFrame { epoch, payload } => {
                    let (frame, sealed) = seal_outgoing(
                        FrameSealContext {
                            state: &self.state,
                            bootstrap: &self.bootstrap,
                            identity: &self.identity,
                            k_vault: self.k_vault,
                            seq_hint: &mut self.seq_hint,
                        },
                        now_ms,
                        epoch,
                        payload,
                    )?;
                    batch.dispatch.deliver(
                        &mut self.state,
                        &self.bootstrap,
                        &frame,
                        &sealed,
                        true,
                        now_ms,
                    )?;
                    if matches!(frame.payload, FramePayload::Receipt { .. }) {
                        batch.snapshot_dirty = true;
                    }
                }
                Effect::PersistLocalApproval(intent) => batch.approvals.push(intent),
                Effect::StashDraftProposal(intent) => batch.drafts.push(intent),
                Effect::EmitAuditEvent { kind } => batch.audit_events.push((now_ms, kind)),
                Effect::NotifyUser(msg) => self.notifications.push(msg),
                other => remaining.push(other),
            }
        }
        Ok(remaining)
    }

    fn commit_checkpoint(
        &mut self,
        batch: &mut PendingBatch,
        snapshot_override: Option<VaultState>,
        sign_once_completion: Option<SignOnceCompletion>,
    ) -> Result<(), AppError> {
        if batch.is_empty() && snapshot_override.is_none() && sign_once_completion.is_none() {
            return Ok(());
        }
        let snapshot_state = match snapshot_override {
            Some(s) => Some(s),
            None if batch.snapshot_dirty || sign_once_completion.is_some() => {
                Some(self.state.clone())
            }
            None => None,
        };
        let tb = TransitionBatch {
            snapshot: snapshot_state.clone(),
            seen_outer_events: Vec::new(),
            applied_frames: std::mem::take(&mut batch.applied_frames),
            audit_events: std::mem::take(&mut batch.audit_events),
            approvals: std::mem::take(&mut batch.approvals),
            drafts: std::mem::take(&mut batch.drafts),
            outbox: std::mem::take(&mut batch.dispatch.outbox),
            delivery: std::mem::take(&mut batch.dispatch.delivery),
            pending_effects: std::mem::take(&mut batch.pending_effects),
            remove_outbox: Vec::new(),
            remove_drafts: Vec::new(),
            remove_pending_effects: std::mem::take(&mut batch.remove_pending_effects),
            sign_once_completion,
            watermarks: Vec::new(),
        };
        batch.snapshot_dirty = false;
        self.store.commit_transition(&tb)?;
        if let Some(epoch) = batch.confirmed_import.take() {
            self.output_halted = false;
            self.halted_recovery_epochs.remove(&epoch);
        }
        if let Some(saved) = snapshot_state {
            self.committed_state = saved;
        }
        Ok(())
    }

    fn reserve_sign_once_checked(
        &mut self,
        epoch: u64,
        proposal_id: ProposalId,
        input_txset_hash: [u8; 32],
        now_ms: u64,
        batch: &mut PendingBatch,
    ) -> Result<(), AppError> {
        if self.halted_recovery_epochs.contains(&epoch) {
            return Err(AppError::HaltedPendingRecovery { epoch });
        }
        if self.state.hybrid.agreement.is_some() && self.store.sign_once_state(epoch)?.is_none() {
            // The sign-once guard has its own transaction. Claim delivery
            // space first, with a retry-stable ID even before construction.
            let effect_id = blake3::derive_key("conclave.delivery-sign.v1", &epoch.to_be_bytes());
            let mut claim = Dispatch::default();
            claim.reserve(&self.state, effect_id);
            self.store.commit_transition(&TransitionBatch {
                delivery: claim.delivery,
                ..Default::default()
            })?;
            batch
                .dispatch
                .delivery
                .push(DeliveryOp::Unreserve { effect_id });
        }
        match self
            .store
            .reserve_sign_once(epoch, proposal_id, input_txset_hash, now_ms)
        {
            Ok(()) => Ok(()),
            Err(StoreError::HaltedPendingRecovery { epoch }) => {
                self.halted_recovery_epochs.insert(epoch);
                Err(AppError::HaltedPendingRecovery { epoch })
            }
            Err(StoreError::AlreadySignedInEpoch { epoch }) => {
                if matches!(
                    self.store.sign_once_state(epoch)?,
                    Some(SignOnceRecord::PendingRpc { .. })
                ) {
                    self.halted_recovery_epochs.insert(epoch);
                    Err(AppError::HaltedPendingRecovery { epoch })
                } else {
                    Err(AppError::Store(StoreError::AlreadySignedInEpoch { epoch }))
                }
            }
            Err(err) => Err(AppError::Store(err)),
        }
    }

    fn reconcile_resolved_submissions(&self) -> Result<(), AppError> {
        let current_epoch = self.state.current_epoch();
        let resolved: Vec<[u8; 32]> = self
            .store
            .pending_effects()?
            .into_iter()
            .filter_map(|p| match p.kind {
                PendingEffectKind::Submission { epoch, .. } if current_epoch > epoch => Some(p.id),
                _ => None,
            })
            .collect();
        if !resolved.is_empty() {
            self.store.commit_transition(&TransitionBatch {
                delivery: resolved
                    .iter()
                    .map(|&effect_id| DeliveryOp::Unreserve { effect_id })
                    .collect(),
                remove_pending_effects: resolved,
                ..TransitionBatch::default()
            })?;
        }
        Ok(())
    }

    async fn execute_effects(
        &mut self,
        now_ms: u64,
        initial_effects: Vec<Effect>,
        initial_batch: Option<PendingBatch>,
    ) -> Result<(), AppError> {
        self.execute_effects_with_options(now_ms, initial_effects, initial_batch, false)
            .await
    }

    async fn execute_effects_with_options(
        &mut self,
        now_ms: u64,
        initial_effects: Vec<Effect>,
        initial_batch: Option<PendingBatch>,
        force_sync_export: bool,
    ) -> Result<(), AppError> {
        match self
            .execute_effects_inner(now_ms, initial_effects, initial_batch, force_sync_export)
            .await
        {
            Ok(()) => Ok(()),
            Err(err) => {
                self.rollback_uncommitted();
                Err(err)
            }
        }
    }

    async fn execute_effects_inner(
        &mut self,
        now_ms: u64,
        initial_effects: Vec<Effect>,
        initial_batch: Option<PendingBatch>,
        force_sync_export: bool,
    ) -> Result<(), AppError> {
        let mut queue: VecDeque<Effect> = initial_effects.into();
        let mut batch = initial_batch.unwrap_or_default();
        let mut pre_sign_snapshot: Option<VaultState> = None;
        let mut exported_sync_count: u64 = 0;

        while let Some(effect) = queue.pop_front() {
            match effect {
                Effect::PersistState
                | Effect::PublishFrame { .. }
                | Effect::PersistLocalApproval(_)
                | Effect::StashDraftProposal(_)
                | Effect::EmitAuditEvent { .. }
                | Effect::NotifyUser(_) => {
                    let _ = self.absorb_local_effects(now_ms, vec![effect], &mut batch)?;
                }
                Effect::CallWalletPrepareMultisig => {
                    let kex_id =
                        self.begin_kex_step(now_ms, 1, "prepare_multisig", Vec::new(), &mut batch)?;
                    let res = match self.wallet.prepare_multisig().await {
                        Ok(info) if info.trim().is_empty() => {
                            Err(AppError::Wallet(WalletError::InvalidResponse(
                                "prepare_multisig returned empty multisig_info".into(),
                            )))
                        }
                        Ok(info) => Ok((
                            WalletKexOutput {
                                ready: false,
                                next_multisig_info: Some(info),
                            },
                            None,
                        )),
                        Err(err) => Err(AppError::Wallet(err)),
                    };
                    self.finish_kex_step(now_ms, 1, kex_id, res, &mut batch, &mut queue)?;
                }
                Effect::CallWalletMakeMultisig {
                    threshold,
                    peer_infos,
                } => {
                    let round = match self.state.phase {
                        VaultPhase::KexRound { round } => round,
                        _ => 2,
                    };
                    let payload = canonical_cbor(&peer_infos)?;
                    let kex_id =
                        self.begin_kex_step(now_ms, round, "make_multisig", payload, &mut batch)?;
                    let res = match self.wallet.make_multisig(threshold, &peer_infos).await {
                        Ok(out) => validate_kex_step_output(
                            self.state.threshold_m,
                            self.state.total_n,
                            out,
                        ),
                        Err(err) => Err(AppError::Wallet(err)),
                    };
                    self.finish_kex_step(now_ms, round, kex_id, res, &mut batch, &mut queue)?;
                }
                Effect::CallWalletExchangeMultisigKeys { peer_infos } => {
                    let round = match self.state.phase {
                        VaultPhase::KexRound { round } => round,
                        _ => 3,
                    };
                    let payload = canonical_cbor(&peer_infos)?;
                    let kex_id = self.begin_kex_step(
                        now_ms,
                        round,
                        "exchange_multisig_keys",
                        payload,
                        &mut batch,
                    )?;
                    let res = match self.wallet.exchange_multisig_keys(&peer_infos).await {
                        Ok(out) => validate_kex_step_output(
                            self.state.threshold_m,
                            self.state.total_n,
                            out,
                        ),
                        Err(err) => Err(AppError::Wallet(err)),
                    };
                    self.finish_kex_step(now_ms, round, kex_id, res, &mut batch, &mut queue)?;
                }
                Effect::CallWalletQueryAddress => {
                    if !batch.is_empty() {
                        batch.snapshot_dirty = true;
                        self.commit_checkpoint(&mut batch, None, None)?;
                    }
                    let primary_address = self.wallet.primary_address().await?;
                    if primary_address.trim().is_empty() {
                        return Err(AppError::Wallet(WalletError::InvalidResponse(
                            "wallet returned empty primary address".into(),
                        )));
                    }
                    let address_blake3 = *blake3::hash(primary_address.as_bytes()).as_bytes();
                    if self
                        .state
                        .expected_address_hash
                        .is_some_and(|h| h != address_blake3)
                    {
                        return Err(AppError::Wallet(WalletError::InvalidResponse(
                            "primary address differs from terminal KEX address".into(),
                        )));
                    }
                    let effs = self.step_and_collect(
                        now_ms,
                        VaultInput::Wallet(WalletEvent::AddressQueried {
                            primary_address,
                            address_blake3,
                        }),
                        &mut batch,
                    )?;
                    prepend_effects(&mut queue, effs);
                }
                Effect::ConfirmOutputs(view) => {
                    let effects = self.confirm_outputs(now_ms, view, &mut batch).await?;
                    prepend_effects(&mut queue, effects);
                }
                Effect::CallWalletExportSyncInfo if self.state.hybrid.agreement.is_some() => {
                    if self.state.usable_view().is_none() {
                        continue;
                    }
                    self.check_local_view().await?;
                    let info_hex = self.wallet.export_sync_info().await?;
                    self.check_local_view().await?;
                    let info_hash = *blake3::hash(info_hex.as_bytes()).as_bytes();
                    let effects = self.step_and_collect(
                        now_ms,
                        VaultInput::Wallet(WalletEvent::SyncInfoExported {
                            wallet_height: 0,
                            info_hash,
                            info_hex,
                        }),
                        &mut batch,
                    )?;
                    prepend_effects(&mut queue, effects);
                }
                Effect::CallWalletExportSyncInfo => {
                    batch.snapshot_dirty = true;
                    self.commit_checkpoint(&mut batch, None, None)?;
                    if !force_sync_export
                        && !self.config.auto_sync_post_spend
                        && self.state.current_epoch() >= 2
                    {
                        continue;
                    }
                    let wallet_height = self.wallet.refresh().await?;
                    let info_hex = self.wallet.export_sync_info().await?;
                    if info_hex.trim().is_empty() {
                        return Err(AppError::Wallet(WalletError::InvalidResponse(
                            "export_sync_info returned empty payload".into(),
                        )));
                    }
                    let info_hash = *blake3::hash(info_hex.as_bytes()).as_bytes();
                    let effs = self.step_and_collect(
                        now_ms,
                        VaultInput::Wallet(WalletEvent::SyncInfoExported {
                            wallet_height,
                            info_hash,
                            info_hex,
                        }),
                        &mut batch,
                    )?;
                    exported_sync_count = exported_sync_count.saturating_add(1);
                    prepend_effects(&mut queue, effs);
                }
                Effect::ImportViewSync(view) => {
                    let exports = self.state.view_sync_exports(view)?;
                    if exports.is_empty() {
                        continue;
                    }
                    let owned_outputs = self.check_local_view().await?;
                    let n_outputs = self.wallet.import_sync_info(&exports).await?;
                    self.check_local_view().await?;
                    let effects = self.step_and_collect(
                        now_ms,
                        VaultInput::Wallet(WalletEvent::ViewSyncImported {
                            view,
                            n_outputs,
                            owned_outputs,
                        }),
                        &mut batch,
                    )?;
                    batch.audit_events.push((
                        now_ms,
                        AuditEventKind::ViewKeyImagesImported { view, n_outputs },
                    ));
                    prepend_effects(&mut queue, effects);
                }
                Effect::CallWalletImportSyncInfo {
                    sender,
                    info_hash,
                    info_hex,
                } => {
                    if *blake3::hash(info_hex.as_bytes()).as_bytes() != info_hash {
                        return Err(AppError::Protocol(
                            "SyncInfo info_hash does not match payload".into(),
                        ));
                    }
                    // Monero imports a set of peer data. A singleton update can
                    // otherwise leave only the last sender eligible to co-sign.
                    let mut exports = vec![info_hex];
                    for (peer, hash) in &self.state.synced_peers {
                        if *peer != sender {
                            if let Some(export) = self.state.sync_exports.get(peer) {
                                if blake3::hash(export.as_bytes()).as_bytes() == hash {
                                    exports.push(export.clone());
                                }
                            }
                        }
                    }
                    let n_outputs = self.wallet.import_sync_info(&exports).await?;
                    let effs = self.step_and_collect(
                        now_ms,
                        VaultInput::Wallet(WalletEvent::SyncInfoImported {
                            sender,
                            info_hash,
                            n_outputs,
                        }),
                        &mut batch,
                    )?;
                    batch.audit_events.push((
                        now_ms,
                        AuditEventKind::KeyImagesImported {
                            epoch: self.state.current_epoch(),
                            sender,
                            info_hash,
                            n_outputs,
                        },
                    ));
                    prepend_effects(&mut queue, effs);
                }
                Effect::RecordSignOnceAndConstructTx {
                    epoch,
                    destinations,
                } => {
                    self.execute_sign_once_construction(
                        now_ms,
                        epoch,
                        ConstructionMode::Transfer(destinations),
                        &mut batch,
                        &mut queue,
                    )
                    .await?;
                }
                Effect::RecordSignOnceAndSweep { epoch, address } => {
                    self.execute_sign_once_construction(
                        now_ms,
                        epoch,
                        ConstructionMode::Sweep(address),
                        &mut batch,
                        &mut queue,
                    )
                    .await?;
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
                                &self.config.verifier,
                            ) {
                                Ok(_) => {
                                    batch.audit_events.push((
                                        now_ms,
                                        AuditEventKind::IntentVerified {
                                            epoch,
                                            proposal_id,
                                            step: baton_step,
                                            verified_intent_hash: expected_intent_hash,
                                        },
                                    ));
                                    self.last_verified_baton = Some(VerifiedBatonAttestation {
                                        epoch,
                                        proposal_id,
                                        step: baton_step,
                                        txset_hash: *blake3::hash(txset_hex.as_bytes()).as_bytes(),
                                        verified_intent_hash: expected_intent_hash,
                                    });
                                    WalletEvent::TransferVerified {
                                        proposal_id,
                                        step: baton_step,
                                        txset_hex,
                                        summary,
                                    }
                                }
                                Err(failure) => {
                                    self.last_verified_baton = None;
                                    WalletEvent::TransferVerificationFailed {
                                        proposal_id,
                                        step: baton_step,
                                        reason: failure.to_string(),
                                    }
                                }
                            }
                        }
                        Err(
                            err @ (WalletError::Transport(_)
                            | WalletError::ProcessUnavailable(_)
                            | WalletError::Io(_)),
                        ) => {
                            self.rollback_uncommitted();
                            return Err(AppError::Wallet(err));
                        }
                        Err(err) => {
                            self.last_verified_baton = None;
                            WalletEvent::TransferVerificationFailed {
                                proposal_id,
                                step: baton_step,
                                reason: err.to_string(),
                            }
                        }
                    };

                    let mut pre_verify_snapshot = self.state.clone();
                    pre_verify_snapshot.pending_baton_verify = None;

                    let effs =
                        self.step_and_collect(now_ms, VaultInput::Wallet(event), &mut batch)?;
                    if effs
                        .iter()
                        .any(|e| matches!(e, Effect::RecordSignOnceAndSignMultisig { .. }))
                    {
                        pre_sign_snapshot = Some(pre_verify_snapshot);
                    }
                    prepend_effects(&mut queue, effs);
                }
                Effect::RecordSignOnceAndSignMultisig {
                    epoch,
                    proposal_id,
                    step: target_step,
                    txset_hex,
                    verified_intent_hash,
                } => {
                    if let Some(pre_sign) = pre_sign_snapshot.take() {
                        batch.snapshot_dirty = true;
                        self.commit_checkpoint(&mut batch, Some(pre_sign), None)?;
                    } else if !batch.is_empty() {
                        let mut fallback_pre_sign = self.committed_state.clone();
                        fallback_pre_sign.pending_baton_verify = None;
                        self.commit_checkpoint(&mut batch, Some(fallback_pre_sign), None)?;
                    }

                    let input_hash = match verify_baton_before_signing(
                        &self.state,
                        &self.store,
                        &self.wallet,
                        &self.config.verifier,
                        BatonSigningCheck {
                            epoch,
                            proposal_id,
                            target_step,
                            txset_hex: &txset_hex,
                            verified_intent_hash,
                        },
                        self.last_verified_baton.as_ref(),
                    )
                    .await
                    {
                        Ok(h) => h,
                        Err(err) => {
                            self.rollback_uncommitted();
                            return Err(err);
                        }
                    };

                    if self.state.hybrid.agreement.is_some() {
                        self.check_local_view().await?;
                    }
                    let now_ms = self.clock.as_ref().map_or(now_ms, |clock| clock.now_ms());
                    if !crate::effects::owns_signing_baton(&self.state, now_ms) {
                        // The checkpoint immediately before verification includes
                        // the approval, without the tentative signed marker.
                        self.rollback_uncommitted();
                        self.notifications.push(
                            "Baton ownership window elapsed before signing; deferring".into(),
                        );
                        continue;
                    }
                    if let Err(err) = self.reserve_sign_once_checked(
                        epoch,
                        proposal_id,
                        input_hash,
                        now_ms,
                        &mut batch,
                    ) {
                        self.rollback_uncommitted();
                        return Err(err);
                    }

                    let (new_txset_hex, tx_hashes) =
                        match self.wallet.sign_multisig_tx(&txset_hex).await {
                            Ok(pair) => pair,
                            Err(err) => {
                                self.halted_recovery_epochs.insert(epoch);
                                self.rollback_uncommitted();
                                return Err(AppError::Wallet(err));
                            }
                        };

                    let signed_effs = self.step_and_collect(
                        now_ms,
                        VaultInput::Wallet(WalletEvent::MultisigSigned {
                            proposal_id,
                            step: target_step,
                            new_txset_hex: new_txset_hex.clone(),
                            tx_hashes: tx_hashes.clone(),
                        }),
                        &mut batch,
                    )?;
                    let remaining = self.absorb_local_effects(now_ms, signed_effs, &mut batch)?;
                    batch.snapshot_dirty = true;
                    self.commit_checkpoint(
                        &mut batch,
                        None,
                        Some(SignOnceCompletion {
                            epoch,
                            proposal_id,
                            signed_txset_hex: new_txset_hex,
                            tx_hashes,
                            completed_at_ms: now_ms,
                        }),
                    )?;
                    prepend_effects(&mut queue, remaining);
                }
                Effect::CallWalletSubmitMultisig {
                    epoch,
                    proposal_id,
                    signed_txset_hex,
                } => {
                    if self.has_unresolved_submission(epoch)? {
                        self.halted_recovery_epochs.insert(epoch);
                        self.rollback_uncommitted();
                        return Err(AppError::HaltedPendingRecovery { epoch });
                    }
                    if self.state.hybrid.agreement.is_some() && self.state.threshold_m == 1 {
                        // A's construction is already terminal. No peer handoff
                        // exists, so independently verify the local set here.
                        let VaultPhase::Active {
                            substate: EpochSubState::Signing { active },
                            ..
                        } = &self.state.phase
                        else {
                            return Err(AppError::InvalidState("no immediate payment".into()));
                        };
                        self.state.check_selected_signer()?;
                        self.state.hybrid.pending_hash = Some(
                            crate::handoff::verify_signed_set(
                                &mut self.wallet,
                                &self.state,
                                active,
                                &signed_txset_hex,
                                &self.config.verifier,
                            )
                            .await?,
                        );
                    }
                    let signed_txset_hash = *blake3::hash(signed_txset_hex.as_bytes()).as_bytes();
                    let sub_pending = PendingEffect::new(
                        PendingEffectKind::Submission {
                            epoch,
                            proposal_id,
                            signed_txset_hash,
                            payload: Vec::new(),
                        },
                        now_ms,
                    )?;
                    batch.snapshot_dirty = true;
                    batch.dispatch.reserve(&self.state, sub_pending.id);
                    batch.pending_effects.push(sub_pending.clone());
                    self.commit_checkpoint(&mut batch, None, None)?;

                    if self.state.hybrid.agreement.is_some() {
                        // Until the completion checkpoint commits, even a successful
                        // RPC with an unexpected hash leaves a durable halt.
                        self.halted_recovery_epochs.insert(epoch);
                        batch.dispatch.delivery.push(DeliveryOp::Unreserve {
                            effect_id: sub_pending.id,
                        });
                    }
                    match self.wallet.submit_multisig_tx(&signed_txset_hex).await {
                        Ok(tx_hashes) => {
                            let effs = self.step_and_collect(
                                now_ms,
                                VaultInput::Wallet(WalletEvent::MultisigSubmitted {
                                    proposal_id,
                                    tx_hashes,
                                }),
                                &mut batch,
                            )?;
                            let remaining = self.absorb_local_effects(now_ms, effs, &mut batch)?;
                            batch.snapshot_dirty = true;
                            batch.remove_pending_effects.push(sub_pending.id);
                            self.commit_checkpoint(&mut batch, None, None)?;
                            self.halted_recovery_epochs.remove(&epoch);
                            prepend_effects(&mut queue, remaining);
                        }
                        // Even an RPC error cannot prove the daemon did not broadcast.
                        // Keep the durable marker until a peer reconciles this epoch.
                        Err(err) => {
                            self.halted_recovery_epochs.insert(epoch);
                            self.rollback_uncommitted();
                            return Err(AppError::Wallet(err));
                        }
                    }
                }
            }
        }

        self.commit_checkpoint(&mut batch, None, None)?;
        self.sync_export_count = self.sync_export_count.saturating_add(exported_sync_count);
        Ok(())
    }

    async fn execute_sign_once_construction(
        &mut self,
        now_ms: u64,
        epoch: u64,
        mode: ConstructionMode,
        batch: &mut PendingBatch,
        queue: &mut VecDeque<Effect>,
    ) -> Result<(), AppError> {
        if !batch.is_empty() {
            self.commit_checkpoint(batch, Some(self.committed_state.clone()), None)?;
        }
        if self.state.hybrid.agreement.is_some() {
            self.state.check_selected_signer()?;
            self.check_local_view().await?;
        }
        if let Err(err) = self.reserve_sign_once_checked(epoch, [0u8; 32], [0u8; 32], now_ms, batch)
        {
            self.rollback_uncommitted();
            return Err(err);
        }

        let tx_res = match &mode {
            ConstructionMode::Transfer(dests) => {
                self.wallet.construct_multisig_tx(dests, &[]).await
            }
            ConstructionMode::Sweep(addr) => self.wallet.sweep(addr).await,
        };
        let txset_hex = match tx_res {
            Ok(hex) => hex,
            Err(err) => {
                self.halted_recovery_epochs.insert(epoch);
                self.rollback_uncommitted();
                return Err(AppError::Wallet(err));
            }
        };
        let summary = match self.wallet.describe_multisig_tx(&txset_hex).await {
            Ok(sum) => sum,
            Err(err) => {
                self.halted_recovery_epochs.insert(epoch);
                self.rollback_uncommitted();
                return Err(AppError::Wallet(err));
            }
        };

        let expected_destinations = match mode {
            ConstructionMode::Transfer(dests) => dests,
            ConstructionMode::Sweep(addr) => {
                let Some((actual_addr, actual_amt)) = summary.recipients.first() else {
                    self.halted_recovery_epochs.insert(epoch);
                    self.rollback_uncommitted();
                    return Err(AppError::Verification(
                        VerificationFailure::RecipientMismatch,
                    ));
                };
                if summary.recipients.len() != 1 || actual_addr != &addr || *actual_amt == 0 {
                    self.halted_recovery_epochs.insert(epoch);
                    self.rollback_uncommitted();
                    return Err(AppError::Verification(
                        VerificationFailure::RecipientMismatch,
                    ));
                }
                vec![(addr, *actual_amt)]
            }
        };

        let vault_addr = match self.state.vault_primary_address.as_deref() {
            Some(addr) if !addr.trim().is_empty() => addr,
            _ => {
                self.halted_recovery_epochs.insert(epoch);
                self.rollback_uncommitted();
                return Err(AppError::InvalidState(
                    "missing vault primary address before TxConstructed".into(),
                ));
            }
        };
        let eligible_signers = self
            .state
            .pending_propose_eligible
            .clone()
            .unwrap_or_else(|| {
                let mut set: BTreeSet<MemberIndex> =
                    self.state.synced_peers.keys().copied().collect();
                if let Some(local_idx) = self.state.local_index {
                    set.insert(local_idx);
                }
                set
            });
        let encrypted_memo = self.state.pending_propose_memo.clone().unwrap_or_default();
        let verified_intent_hash = match verify_constructed_transfer(
            &self.state.vault_id,
            epoch,
            vault_addr,
            &expected_destinations,
            eligible_signers,
            encrypted_memo,
            &summary,
            &self.config.verifier,
        ) {
            Ok(h) => h,
            Err(err) => {
                self.halted_recovery_epochs.insert(epoch);
                self.rollback_uncommitted();
                return Err(err);
            }
        };

        let tx_effs = self.step_and_collect(
            now_ms,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: txset_hex.clone(),
                summary,
                verified_intent_hash,
            }),
            batch,
        )?;
        for effect in &tx_effs {
            if let Effect::EmitAuditEvent {
                kind: AuditEventKind::ProposalCreated { proposal_id, .. },
            } = effect
            {
                batch.audit_events.push((
                    now_ms,
                    AuditEventKind::IntentVerified {
                        epoch,
                        proposal_id: *proposal_id,
                        step: 1,
                        verified_intent_hash,
                    },
                ));
            }
        }
        let remaining = self.absorb_local_effects(now_ms, tx_effs, batch)?;
        batch.snapshot_dirty = true;
        self.commit_checkpoint(
            batch,
            None,
            Some(SignOnceCompletion {
                epoch,
                proposal_id: [0u8; 32],
                signed_txset_hex: txset_hex,
                tx_hashes: Vec::new(),
                completed_at_ms: now_ms,
            }),
        )?;
        prepend_effects(queue, remaining);
        Ok(())
    }

    fn begin_kex_step(
        &mut self,
        now_ms: u64,
        round: u8,
        operation: &str,
        payload: Vec<u8>,
        batch: &mut PendingBatch,
    ) -> Result<[u8; 32], AppError> {
        self.ensure_no_pending_kex()?;
        let kex_pending = PendingEffect::new(
            PendingEffectKind::Kex {
                round,
                operation: operation.to_owned(),
                payload,
            },
            now_ms,
        )?;
        let id = kex_pending.id;
        batch.snapshot_dirty = true;
        batch.dispatch.reserve(&self.state, id);
        batch.pending_effects.push(kex_pending);
        self.commit_checkpoint(batch, None, None)?;
        Ok(id)
    }

    fn finish_kex_step(
        &mut self,
        now_ms: u64,
        round: u8,
        kex_pending_id: [u8; 32],
        result: Result<(WalletKexOutput, Option<String>), AppError>,
        batch: &mut PendingBatch,
        queue: &mut VecDeque<Effect>,
    ) -> Result<(), AppError> {
        if self.state.hybrid.agreement.is_some() {
            batch.dispatch.delivery.push(DeliveryOp::Unreserve {
                effect_id: kex_pending_id,
            });
        }
        let (kex_output, terminal_addr) = match result {
            Ok(pair) => pair,
            Err(err) => {
                self.halted_recovery_epochs.insert(0);
                self.rollback_uncommitted();
                return Err(err);
            }
        };
        // Checkpoint the expected address together with VerifyingAddress.
        self.state.expected_address_hash =
            terminal_addr.map(|addr| *blake3::hash(addr.as_bytes()).as_bytes());

        let effs = self.step_and_collect(
            now_ms,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round,
                output: kex_output,
            }),
            batch,
        )?;
        let remaining = self.absorb_local_effects(now_ms, effs, batch)?;
        batch.snapshot_dirty = true;
        batch
            .audit_events
            .push((now_ms, AuditEventKind::DkgRoundCompleted { round }));
        batch.remove_pending_effects.push(kex_pending_id);
        self.commit_checkpoint(batch, None, None)?;
        prepend_effects(queue, remaining);
        Ok(())
    }

    fn ensure_no_pending_kex(&mut self) -> Result<(), AppError> {
        let has_pending_kex = self
            .store
            .pending_effects()?
            .iter()
            .any(|p| matches!(p.kind, PendingEffectKind::Kex { .. }));
        if has_pending_kex || self.halted_recovery_epochs.contains(&0) {
            self.halted_recovery_epochs.insert(0);
            self.rollback_uncommitted();
            return Err(AppError::HaltedPendingRecovery { epoch: 0 });
        }
        Ok(())
    }

    fn has_unresolved_submission(&self, epoch: u64) -> Result<bool, AppError> {
        Ok(self.store.pending_effects()?.iter().any(
            |p| matches!(p.kind, PendingEffectKind::Submission { epoch: e, .. } if e >= epoch),
        ))
    }
}

fn prepend_effects(queue: &mut VecDeque<Effect>, effects: Vec<Effect>) {
    for eff in effects.into_iter().rev() {
        queue.push_front(eff);
    }
}

fn collect_newly_applied_frames(
    prev: &BTreeSet<MsgId>,
    next: &BTreeSet<MsgId>,
    now_ms: u64,
    out: &mut Vec<(MsgId, u64)>,
) {
    for msg_id in next {
        if !prev.contains(msg_id) {
            out.push((*msg_id, now_ms));
        }
    }
}
