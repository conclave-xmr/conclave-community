//! Signed originals are shared across routes. Only the outer relay wraps change.
use crate::{AppError, Clock, Coordinator, transfer::ImportReport};
use conclave_airgap::cvmsg::{self, Bundle, MAX_BINARY_BYTES, MAX_FRAMES};
use conclave_core::types::{ConclaveFrame, FramePayload, MsgId, VaultState, compute_msg_id};
use conclave_crypto::identity::RoomBootstrapSecrets;
use conclave_crypto::{error::CryptoError, frame::unseal_bounded};
use conclave_store::store::TransitionBatch;
use conclave_store::{DeliveryOp, store::OutboxBatchItem};
use conclave_transport::traits::Transport;
use conclave_wallet::backend::WalletBackend;

type Id = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    Rendezvous,
    Relay(Id), // Nostr mailbox
    File(Id),  // signing key
    Bootstrap,
}

pub(crate) fn bootstrap_payload(payload: &FramePayload) -> bool {
    matches!(
        payload,
        FramePayload::JoinRequest { .. }
            | FramePayload::OfflineJoin { .. }
            | FramePayload::HybridAgreement(_)
            | FramePayload::RosterCommit { .. }
    )
}

pub(crate) fn file_peers(state: &VaultState) -> impl Iterator<Item = Id> + '_ {
    state
        .members
        .iter()
        .filter(|m| {
            m.sig_pk != state.local_keys.sig_pk
                && (state.local_offline() || state.hybrid.offline.contains(&m.sig_pk))
        })
        .map(|m| m.sig_pk)
}

/// Routes for a verified original. Relay forwarding additionally requires a file ingress.
pub fn route(state: &VaultState, frame: &ConclaveFrame) -> Result<Vec<Destination>, AppError> {
    let origin = frame.sender_sig_pk;
    let local = origin == state.local_keys.sig_pk;
    if frame.vault_id != state.vault_id
        || (!local && !state.members.is_empty() && state.member_index_by_sig_pk(&origin).is_none())
    {
        return Err(AppError::Protocol("invalid routing identity".into()));
    }
    let join = match &frame.payload {
        FramePayload::JoinRequest { .. } | FramePayload::OfflineJoin { .. } => true,
        FramePayload::Receipt { recipient, .. } if *recipient != origin || !state.pinned_roster => {
            return Err(AppError::Protocol("invalid receipt destination".into()));
        }
        FramePayload::TerminalHandoff(h) => {
            let broadcaster = state
                .members
                .iter()
                .find(|m| m.index == h.selection.broadcaster)
                .ok_or_else(|| AppError::Protocol("unknown broadcaster".into()))?;
            if state.hybrid.agreement.as_ref().and_then(|a| a.source) != Some(broadcaster.index)
                || (!local && broadcaster.sig_pk != state.local_keys.sig_pk)
                || origin == broadcaster.sig_pk
            {
                return Err(AppError::Protocol("invalid terminal route".into()));
            }
            // Never forward the private signed set to any observer.
            return Ok(if !local {
                vec![]
            } else if state.local_offline() {
                vec![Destination::File(broadcaster.sig_pk)]
            } else {
                vec![Destination::Relay(broadcaster.nostr_pk)]
            });
        }
        FramePayload::OutputSnapshot(snapshot) => {
            let recipient = state
                .members
                .iter()
                .find(|m| m.index == snapshot.recipient)
                .ok_or_else(|| AppError::Protocol("unknown output recipient".into()))?;
            if !state.hybrid.offline.contains(&recipient.sig_pk)
                || (!local && recipient.sig_pk != state.local_keys.sig_pk)
                || state.hybrid.agreement.as_ref().and_then(|a| a.source)
                    != state.member_index_by_sig_pk(&origin)
            {
                return Err(AppError::Protocol("invalid snapshot route".into()));
            }
            return Ok(if local {
                vec![Destination::File(recipient.sig_pk)]
            } else {
                vec![]
            });
        }
        // The source announces the view to online observers. Offline seats
        // receive the source vote only in their own signed snapshot.
        FramePayload::OutputAttestation(_)
            if state.hybrid.agreement.as_ref().and_then(|a| a.source)
                == state.member_index_by_sig_pk(&origin) =>
        {
            return Ok(state
                .members
                .iter()
                .filter(|m| {
                    local && m.sig_pk != origin && !state.hybrid.offline.contains(&m.sig_pk)
                })
                .map(|m| Destination::Relay(m.nostr_pk))
                .collect());
        }
        // Explicitly classify new private variants before allowing any forwarding.
        FramePayload::Receipt { .. }
        | FramePayload::RosterCommit { .. }
        | FramePayload::HybridAgreement(_)
        | FramePayload::KexPayload { .. }
        | FramePayload::VaultReadyAttestation { .. }
        | FramePayload::OutputAttestation(_)
        | FramePayload::ViewSync { .. }
        | FramePayload::SyncInfo { .. }
        | FramePayload::ProposalCreated { .. }
        | FramePayload::HybridProposalCreated { .. }
        | FramePayload::ApprovalSignal { .. }
        | FramePayload::RejectionSignal { .. }
        | FramePayload::ProposalCancelled { .. }
        | FramePayload::BatonCheckpointMsg { .. }
        | FramePayload::TxSubmitted { .. } => false,
    };
    let mut result = vec![];
    if state.total_n == 1 {
        return Ok(result);
    }
    let offline = state.hybrid.offline.contains(&origin);
    // A signed bootstrap commit can precede its join. The rendezvous is
    // the only group mailbox shared before the sender's mode is known.
    let early = state.members.is_empty() && !local && bootstrap_payload(&frame.payload);
    if !state.local_offline() && (local || offline || early) {
        // A retry of an offline join can arrive after the rendezvous retired.
        if (join && !state.pinned_roster) || early {
            result.push(Destination::Rendezvous);
        } else {
            result.extend(
                state
                    .members
                    .iter()
                    .filter(|m| {
                        m.sig_pk != state.local_keys.sig_pk
                            && !state.hybrid.offline.contains(&m.sig_pk)
                    })
                    .map(|m| Destination::Relay(m.nostr_pk)),
            );
        }
    }
    if !state.pinned_roster {
        result.push(Destination::Bootstrap);
    } else if local || (!state.local_offline() && !offline) {
        result.extend(file_peers(state).map(Destination::File));
    }
    Ok(result)
}

#[derive(Default, Debug)]
pub(crate) struct Dispatch {
    pub outbox: Vec<OutboxBatchItem>,
    pub delivery: Vec<DeliveryOp>,
}

impl Dispatch {
    /// Keep the quota claim and pending wallet operation in the same transaction.
    pub(crate) fn reserve(&mut self, state: &VaultState, effect_id: Id) {
        // Largest padded bucket plus XChaCha20 nonce and tag.
        let bytes = (conclave_crypto::frame::MAX_FRAME_DECOMPRESSED_BYTES as u64 + 24 + 16)
            * file_peers(state).count() as u64;
        if bytes != 0 {
            self.delivery.push(DeliveryOp::Reserve { effect_id, bytes });
        }
    }

    /// A stalled relay must not grow a queue for each retry of the same ID.
    /// Compare signed originals, since the same frame can be sealed again.
    pub(crate) fn coalesce_retry<W: WalletBackend, T: Transport>(
        &mut self,
        coordinator: &Coordinator<W, T>,
        original: MsgId,
        sealed: &[u8],
        remaining: &mut usize,
    ) -> Result<(), AppError> {
        if self.outbox.is_empty() {
            return Ok(());
        }
        for entry in coordinator.store().list_outbox()? {
            let queued_original = if entry.sealed_frame == sealed {
                true
            } else {
                // Even checking for an existing reply spends the same
                // decompression budget as decoding the incoming original.
                let frame = coordinator.decode_original(&entry.sealed_frame, remaining)?;
                if compute_msg_id(&frame)? == original {
                    true
                } else if frame.sender_sig_pk == coordinator.state().local_keys.sig_pk
                    && matches!(frame.payload,FramePayload::Receipt{ref accepted,..} if accepted.contains(&original))
                {
                    false
                } else {
                    continue;
                }
            };
            self.outbox.retain(|item| {
                (item.sealed_frame == sealed) != queued_original
                    || !item
                        .recipient_nostr_pks
                        .iter()
                        .all(|pk| entry.recipient_nostr_pks.contains(pk))
            });
            if self.outbox.is_empty() {
                break;
            }
        }
        Ok(())
    }

    pub(crate) fn deliver(
        &mut self,
        state: &mut VaultState,
        bootstrap: &RoomBootstrapSecrets,
        frame: &ConclaveFrame,
        sealed: &[u8],
        relay: bool,
        now_ms: u64,
    ) -> Result<(), AppError> {
        let msg_id = compute_msg_id(frame)?;
        let origin = frame.sender_sig_pk;
        let dests = route(state, frame)?;
        let replaced = if matches!(frame.payload, FramePayload::Receipt { .. })
            && dests.iter().any(|d| matches!(d, Destination::File(_)))
        {
            state.hybrid.receipts.insert(origin, msg_id)
        } else {
            None
        };
        for dest in dests {
            match dest {
                Destination::File(peer) => {
                    if let Some(old) = replaced {
                        self.delivery
                            .push(DeliveryOp::Release { peer, msg_id: old });
                    }
                    self.delivery.push(DeliveryOp::Retain {
                        peer,
                        msg_id,
                        sealed_frame: sealed.to_vec(),
                    });
                }
                Destination::Bootstrap => self.delivery.push(DeliveryOp::Bootstrap {
                    origin,
                    msg_id,
                    sealed_frame: sealed.to_vec(),
                }),
                Destination::Relay(_) | Destination::Rendezvous if !relay => {}
                Destination::Relay(_) | Destination::Rendezvous => {
                    let pk = if let Destination::Relay(pk) = dest {
                        pk
                    } else {
                        bootstrap.rendezvous_nostr_pk()?
                    };
                    self.outbox.push(OutboxBatchItem {
                        epoch: frame.epoch,
                        recipient_nostr_pks: vec![pk],
                        sealed_frame: sealed.to_vec(),
                        created_at_ms: now_ms,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Receipts are regenerated from durable acceptance, including duplicates.
pub(crate) fn receipt(
    state: &mut VaultState,
    accepted: impl IntoIterator<Item = MsgId>,
) -> Option<FramePayload> {
    if !state.pinned_roster || state.hybrid.agreement.is_none() {
        return None;
    }
    let window = &mut state.hybrid.accepted;
    let mut changed = false;
    for id in accepted {
        changed = true;
        window.retain(|item| item != &id);
        window.push(id);
    }
    if !changed {
        return None;
    }
    let excess = window
        .len()
        .saturating_sub(conclave_core::hybrid::RECEIPT_LIMIT);
    window.drain(..excess);
    Some(FramePayload::Receipt {
        recipient: state.local_keys.sig_pk,
        accepted: window.clone(),
    })
}

const IMPORT_BUDGET: usize = 32 * 1024 * 1024;

/// Each actor starts by checking its encrypted queue when the key is ready.
/// Failure pauses automatic work until an explicit import or a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeferredReplay {
    Pending,
    Blocked(&'static str),
    Complete,
}

impl DeferredReplay {
    fn blocked(err: &AppError) -> Self {
        use conclave_store::error::StoreError;
        Self::Blocked(match err {
            AppError::Store(StoreError::DeliveryQuota) => {
                "Deferred replay blocked by delivery quota. Please import peer receipts to free space and retry."
            }
            AppError::Wallet(_)
            | AppError::HaltedPendingRecovery { .. }
            | AppError::Store(StoreError::HaltedPendingRecovery { .. }) => {
                "Deferred replay blocked. Check wallet recovery before repeating the import."
            }
            _ => "Deferred replay failed. Check vault storage and repeat the import to retry.",
        })
    }
}

pub(crate) fn applied(peer: Id, sealed: &[u8]) -> DeliveryOp {
    DeliveryOp::Applied {
        peer,
        digest: *blake3::hash(sealed).as_bytes(),
    }
}

impl<W: WalletBackend, T: Transport> Coordinator<W, T> {
    pub(crate) fn export_cvmsg(&self, peer: Id) -> Result<Vec<u8>, AppError> {
        let frames = self.store().pending_for(peer, MAX_FRAMES)?;
        if frames.is_empty() {
            return Err(AppError::InvalidState(
                "no pending offline frames for peer".into(),
            ));
        }
        cvmsg::encode(
            &Bundle {
                vault_id: self.state().vault_id,
                frames,
            },
            false,
        )
        .map_err(|e| AppError::InvalidInput(e.to_string()))
    }

    pub(crate) async fn import_cvmsg(
        &mut self,
        clock: &impl Clock,
        data: &[u8],
    ) -> Result<ImportReport, AppError> {
        crate::transfer::validate_total(data.len())?;
        if !data.starts_with(b"CVMSG") {
            return Err(AppError::InvalidInput("expected binary CVMSG".into()));
        }
        let bundle = cvmsg::decode(data).map_err(|e| AppError::InvalidInput(e.to_string()))?;
        if bundle.vault_id != self.state().vault_id {
            return Err(AppError::InvalidInput(
                "bundle belongs to a different vault".into(),
            ));
        }
        let mut report = ImportReport::default();
        let mut remaining = IMPORT_BUDGET;
        let peer = self.state().local_keys.sig_pk;
        let mut pending = if self.k_vault().is_none() {
            self.store().deferred_for(peer)?
        } else {
            Vec::new()
        };
        let mut bytes: usize = pending.iter().map(Vec::len).sum();
        for sealed in bundle.frames {
            let frame = match self.decode_original(&sealed, &mut remaining) {
                Ok(f) => f,
                // Before roster derivation, a correctly sized opaque frame may
                // be future traffic. It has no delivery or approval authority.
                Err(CryptoError::Aead(_)) if self.k_vault().is_none() && sealed.len() >= 40 => {
                    if !pending.contains(&sealed) {
                        if pending.len() >= MAX_FRAMES || bytes + sealed.len() > MAX_BINARY_BYTES {
                            return Err(AppError::InvalidState(
                                "deferred ciphertext queue full".into(),
                            ));
                        }
                        self.store().commit_transition(&TransitionBatch {
                            delivery: vec![DeliveryOp::Defer {
                                peer,
                                sealed_frame: sealed.clone(),
                            }],
                            ..Default::default()
                        })?;
                        bytes += sealed.len();
                        pending.push(sealed);
                    }
                    report.deferred += 1;
                    continue;
                }
                Err(CryptoError::FrameTooLarge) if remaining != 0 => {
                    return Err(AppError::InvalidInput(
                        "sealed frame exceeds 4 MiB decompressed limit".into(),
                    ));
                }
                Err(_) => {
                    report.rejected += 1;
                    continue;
                }
            };
            self.apply_original(clock, frame, &sealed, &mut report, &mut remaining)
                .await?;
        }
        // Process incoming receipts first so they can relieve quota pressure.
        // Re-read the durable queue because this import can itself have
        // accepted and removed an earlier deferred original.
        if self.deferred_replay != DeferredReplay::Complete && self.k_vault().is_some() {
            self.retry_deferred(clock, &mut remaining).await?;
        }
        Ok(report)
    }

    pub(crate) fn decode_original(
        &self,
        sealed: &[u8],
        remaining: &mut usize,
    ) -> Result<ConclaveFrame, CryptoError> {
        let vault = &self.state().vault_id;
        match unseal_bounded(sealed, vault, self.bootstrap().k_bootstrap(), remaining) {
            Ok(frame) if bootstrap_payload(&frame.payload) => Ok(frame),
            Ok(_) => Err(CryptoError::InvalidFrame(
                "unexpected bootstrap frame".into(),
            )),
            Err(err @ CryptoError::Aead(_)) => {
                let frame = unseal_bounded(sealed, vault, &self.k_vault().ok_or(err)?, remaining)?;
                if bootstrap_payload(&frame.payload) {
                    return Err(CryptoError::InvalidFrame("unexpected vault frame".into()));
                }
                Ok(frame)
            }
            Err(e) => Err(e),
        }
    }

    async fn apply_original(
        &mut self,
        clock: &impl Clock,
        frame: ConclaveFrame,
        sealed: &[u8],
        report: &mut ImportReport,
        remaining: &mut usize,
    ) -> Result<bool, AppError> {
        let id = compute_msg_id(&frame)?;
        match self
            .accept_bounded(clock.now_ms(), frame, sealed, true, remaining)
            .await
        {
            Ok(true) => {
                if self.store().is_frame_applied(id)? {
                    report.applied += 1;
                } else {
                    report.deferred += 1; // authenticated future frame in the FSM snapshot
                }
                Ok(true)
            }
            Ok(false) => {
                report.duplicate += 1;
                Ok(false)
            }
            Err(
                AppError::Transition(_)
                | AppError::Protocol(_)
                | AppError::Crypto(_)
                | AppError::Verification(_),
            ) => {
                report.rejected += 1;
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    pub(crate) async fn pump_deferred(&mut self, clock: &impl Clock) {
        if self.deferred_replay == DeferredReplay::Pending && self.k_vault().is_some() {
            let mut budget = IMPORT_BUDGET;
            // retry_deferred records any failure for status and suspends ticks.
            let _ = self.retry_deferred(clock, &mut budget).await;
        }
    }

    async fn retry_deferred(
        &mut self,
        clock: &impl Clock,
        remaining: &mut usize,
    ) -> Result<(), AppError> {
        let result = self.replay_ciphertext(clock, remaining).await;
        self.deferred_replay = match &result {
            Ok(true) => DeferredReplay::Pending,
            Ok(false) => DeferredReplay::Complete,
            Err(err) => DeferredReplay::blocked(err),
        };
        result.map(|_| ())
    }

    async fn replay_ciphertext(
        &mut self,
        clock: &impl Clock,
        remaining: &mut usize,
    ) -> Result<bool, AppError> {
        let pending = self.store().deferred_for(self.state().local_keys.sig_pk)?;
        let mut more = false;
        let mut discard = TransitionBatch::default();
        let mut report = ImportReport::default();
        for sealed in pending.into_iter().take(MAX_FRAMES) {
            // Never discard a valid future frame due to an exhausted import.
            if *remaining < conclave_crypto::frame::MAX_FRAME_DECOMPRESSED_BYTES {
                more = true;
                break;
            }
            if let Ok(frame) = self.decode_original(&sealed, remaining) {
                if self
                    .apply_original(clock, frame, &sealed, &mut report, remaining)
                    .await?
                {
                    continue; // removed atomically with acceptance
                }
            }
            discard
                .delivery
                .push(applied(self.state().local_keys.sig_pk, &sealed));
        }
        if !discard.delivery.is_empty() {
            self.store().commit_transition(&discard)?;
        }
        Ok(more)
    }
}
