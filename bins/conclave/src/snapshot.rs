//! Serial output agreement and recovery under the existing vault lock.
use super::{Coordinator, PendingBatch};
use crate::effects::AppError;
use conclave_core::types::{Effect, VaultInput, View, WalletEvent};
use conclave_store::{
    DeliveryOp,
    schema::{PendingEffect, PendingEffectKind},
};
use conclave_transport::traits::Transport;
use conclave_wallet::backend::WalletBackend;

impl<W: WalletBackend, T: Transport> Coordinator<W, T> {
    /// Poll online members. Offline signers only change views via signed frames.
    pub async fn sync_outputs(&mut self, now_ms: u64) -> Result<(), AppError> {
        let state = &self.state;
        let source = state.hybrid.agreement.as_ref().and_then(|a| a.source);
        if state.current_epoch() == 0 || source.is_none() || state.local_offline() {
            return Err(AppError::InvalidState(
                "output polling requires an active online hybrid member".into(),
            ));
        }
        if state.hybrid.outputs.conflict || self.is_halted_pending_recovery() {
            return Ok(());
        }
        self.wallet.refresh().await?;
        let fingerprint = self.wallet.hybrid_output_fingerprint().await?;
        // Do not ask an unfunded wallet to produce multisig info.
        let empty = blake3::derive_key(
            "conclave.wallet.hybrid-output-fingerprint.v1",
            &0u64.to_le_bytes(),
        );
        let export = source == state.local_index
            && state.hybrid.outputs.candidate.is_none()
            && state
                .accepted_view()
                .is_none_or(|v| v.fingerprint != fingerprint)
            && fingerprint != empty;
        // Invalidate eligibility before asking the wallet to export. A failed
        // RPC or full delivery queue must not leave a stale head usable.
        self.apply_without_flush(
            now_ms,
            VaultInput::Wallet(WalletEvent::OutputObserved {
                fingerprint,
                outputs: None,
            }),
        )
        .await?;
        if !export || self.state.hybrid.outputs.conflict {
            return Ok(());
        }

        let data = self.wallet.export_outputs().await?;
        if self.wallet.hybrid_output_fingerprint().await? != fingerprint {
            return Err(AppError::InvalidState(
                "wallet outputs changed during export".into(),
            ));
        }
        self.apply_without_flush(
            now_ms,
            VaultInput::Wallet(WalletEvent::OutputObserved {
                fingerprint,
                outputs: Some(data),
            }),
        )
        .await
    }

    /// Check both sides of a wallet sync. An online wallet can refresh while
    /// importing peer data. An offline wallet must retain its exact head.
    pub(super) async fn check_local_view(&mut self) -> Result<u64, AppError> {
        let view = self
            .state
            .usable_view()
            .ok_or_else(|| AppError::Protocol("no agreed output view for partial images".into()))?;
        let (fingerprint, count) = self.wallet.hybrid_output_view().await?;
        if fingerprint != view.fingerprint {
            if self.state.local_offline() {
                self.output_halted = true;
                self.halted_recovery_epochs.insert(view.epoch);
                return Err(AppError::HaltedPendingRecovery { epoch: view.epoch });
            }
            return Err(AppError::InvalidState(
                "wallet changed during view synchronization".into(),
            ));
        }
        Ok(count)
    }

    pub(super) async fn confirm_outputs(
        &mut self,
        now_ms: u64,
        view: View,
        batch: &mut PendingBatch,
    ) -> Result<Vec<Effect>, AppError> {
        if !self.state.output_consensus(view) {
            return Err(AppError::Protocol("output consensus unavailable".into()));
        }
        let fingerprint = if self.state.local_offline() {
            if self
                .store
                .pending_effects()?
                .iter()
                .any(|p| matches!(p.kind, PendingEffectKind::OutputImport { .. }))
            {
                return Err(AppError::HaltedPendingRecovery { epoch: view.epoch });
            }
            let pending = PendingEffect::new(
                PendingEffectKind::OutputImport {
                    prior: self.state.accepted_view().copied(),
                    candidate: view,
                },
                now_ms,
            )?;
            let id = pending.id;
            batch.pending_effects.push(pending);
            batch.dispatch.reserve(&self.state, id);
            batch.snapshot_dirty = true;
            self.commit_checkpoint(batch, None, None)?;
            // A dropped future or any later error must leave the epoch halted.
            self.output_halted = true;
            self.halted_recovery_epochs.insert(view.epoch);
            let s = self
                .state
                .hybrid
                .outputs
                .snapshot
                .as_ref()
                .ok_or_else(|| AppError::InvalidState("missing output snapshot".into()))?;
            let actual = self.wallet.import_outputs(&s.data).await?;
            if actual != view.fingerprint {
                return Err(AppError::HaltedPendingRecovery { epoch: view.epoch });
            }
            batch
                .dispatch
                .delivery
                .push(DeliveryOp::Unreserve { effect_id: id });
            batch.remove_pending_effects.push(id);
            batch.confirmed_import = Some(view.epoch);
            actual
        } else {
            self.wallet.hybrid_output_fingerprint().await?
        };
        self.step_and_collect(
            now_ms,
            VaultInput::Wallet(WalletEvent::OutputConfirmed { view, fingerprint }),
            batch,
        )
    }

    pub(super) async fn reconcile_outputs(
        &mut self,
        id: [u8; 32],
        now_ms: u64,
        prior: Option<View>,
        candidate: View,
    ) -> Result<(), AppError> {
        let epoch = self.state.current_epoch();
        self.halted_recovery_epochs.insert(epoch);
        if !self.state.local_offline()
            || self.state.accepted_view().copied() != prior
            || !self.state.output_consensus(candidate)
            || self.wallet.hybrid_output_fingerprint().await.ok() != Some(candidate.fingerprint)
        {
            return Err(AppError::HaltedPendingRecovery { epoch });
        }
        let mut batch = PendingBatch {
            confirmed_import: Some(epoch),
            ..PendingBatch::default()
        };
        batch
            .dispatch
            .delivery
            .push(DeliveryOp::Unreserve { effect_id: id });
        batch.remove_pending_effects.push(id);
        let effects = self.step_and_collect(
            now_ms,
            VaultInput::Wallet(WalletEvent::OutputConfirmed {
                view: candidate,
                fingerprint: candidate.fingerprint,
            }),
            &mut batch,
        )?;
        self.execute_effects(now_ms, effects, Some(batch)).await
    }
}
