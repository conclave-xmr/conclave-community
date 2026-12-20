use std::collections::BTreeSet;

use conclave_core::baton::active_baton_owner;
use conclave_core::error::TransitionError;
use conclave_core::types::{
    CanonicalSpendIntent, EpochSubState, FramePayload, MemberIndex, ProposalId,
    UnsignedConclaveFrame, VaultId, VaultPhase, VaultState, VerifiedTransferSummary,
    WalletKexOutput, compute_verified_intent_hash,
};
use conclave_crypto::error::CryptoError;
use conclave_crypto::frame::{seal_frame, sign_frame};
use conclave_crypto::identity::{MemberIdentity, RoomBootstrapSecrets};
use conclave_store::error::StoreError;
use conclave_store::store::{OutboxBatchItem, TransitionBatch, VaultStore};
use conclave_transport::traits::{OutboundEnvelope, Transport, TransportError};
use conclave_wallet::backend::{KexStepOutput, WalletBackend, WalletError};
use conclave_wallet::verifier::{TransferVerifier, VerificationFailure, VerifierConfig};
use rand::rngs::OsRng;

/// Typed coordinator and application error for `conclave` / `cv`.
///
/// Error messages intentionally omit wallet passwords, seeds, keys, transaction sets,
/// invite strings, and raw JSON-RPC bodies.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("state machine transition error: {0}")]
    Transition(#[from] TransitionError),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("wallet error: {0}")]
    Wallet(#[from] WalletError),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("transfer verification failed: {0}")]
    Verification(#[from] VerificationFailure),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("vault halted pending recovery for epoch {epoch}")]
    HaltedPendingRecovery { epoch: u64 },
    #[error("invalid coordinator state: {0}")]
    InvalidState(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// Runtime policy controlling zero-trust transfer verification and automatic post-spend sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorConfig {
    pub verifier: VerifierConfig,
    pub auto_sync_post_spend: bool,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            verifier: VerifierConfig::default(),
            auto_sync_post_spend: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedBatonAttestation {
    pub(crate) epoch: u64,
    pub(crate) proposal_id: ProposalId,
    pub(crate) step: u16,
    pub(crate) txset_hash: [u8; 32],
    pub(crate) verified_intent_hash: [u8; 32],
}

pub(crate) struct FrameSealContext<'a> {
    pub(crate) state: &'a VaultState,
    pub(crate) bootstrap: &'a RoomBootstrapSecrets,
    pub(crate) identity: &'a MemberIdentity,
    pub(crate) k_vault: Option<[u8; 32]>,
    pub(crate) seq_hint: &'a mut u64,
}

pub(crate) fn seal_outgoing(
    ctx: FrameSealContext<'_>,
    now_ms: u64,
    epoch: u64,
    mut payload: FramePayload,
) -> Result<(conclave_core::types::ConclaveFrame, Vec<u8>), AppError> {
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
        *join_auth_mac = ctx
            .bootstrap
            .compute_join_proof(member_sig_pk, member_nostr_pk);
    }

    let use_bootstrap_key = crate::delivery::bootstrap_payload(&payload);

    *ctx.seq_hint = ctx.seq_hint.saturating_add(1);
    let unsigned = UnsignedConclaveFrame {
        version: 1,
        vault_id: ctx.state.vault_id,
        epoch,
        seq_hint: *ctx.seq_hint,
        created_at_ms: now_ms,
        sender_sig_pk: ctx.identity.sig_verifying_key_bytes(),
        payload,
    };
    let signed = sign_frame(unsigned, &ctx.identity.sig_signing_key())?;

    let key = if use_bootstrap_key {
        *ctx.bootstrap.k_bootstrap()
    } else {
        ctx.k_vault.ok_or_else(|| {
            AppError::InvalidState("missing k_vault for post-roster frame sealing".into())
        })?
    };

    let mut rng = OsRng;
    let sealed = seal_frame(&signed, &key, &mut rng)?;

    Ok((signed, sealed))
}

pub(crate) async fn flush_outbox_entries<T: Transport>(
    store: &VaultStore,
    transport: &T,
) -> Result<usize, AppError> {
    let entries = store.list_outbox()?;
    if entries.is_empty() {
        return Ok(0);
    }

    let mut published_count = 0usize;
    let mut to_remove = Vec::new();
    let mut to_requeue = Vec::new();
    let mut first_err: Option<TransportError> = None;

    for entry in entries {
        if entry.recipient_nostr_pks.is_empty() {
            to_remove.push(entry.seq);
            continue;
        }
        let mut remaining_pks = Vec::new();
        for &pk in &entry.recipient_nostr_pks {
            match transport
                .publish(OutboundEnvelope {
                    recipient_nostr_pk: pk,
                    sealed_frame: entry.sealed_frame.clone(),
                })
                .await
            {
                Ok(_) => {
                    published_count = published_count.saturating_add(1);
                }
                Err(err) => {
                    remaining_pks.push(pk);
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if remaining_pks.is_empty() {
            to_remove.push(entry.seq);
        } else if remaining_pks.len() < entry.recipient_nostr_pks.len() {
            to_remove.push(entry.seq);
            to_requeue.push(OutboxBatchItem {
                epoch: entry.epoch,
                recipient_nostr_pks: remaining_pks,
                sealed_frame: entry.sealed_frame,
                created_at_ms: entry.created_at_ms,
            });
        }
    }

    if !to_remove.is_empty() || !to_requeue.is_empty() {
        store.commit_transition(&TransitionBatch {
            outbox: to_requeue,
            remove_outbox: to_remove,
            ..TransitionBatch::default()
        })?;
    }

    if let Some(err) = first_err {
        return Err(AppError::Transport(err));
    }
    Ok(published_count)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_constructed_transfer(
    vault_id: &VaultId,
    epoch: u64,
    vault_primary_address: &str,
    destinations: &[(String, u64)],
    eligible_signers: BTreeSet<MemberIndex>,
    encrypted_memo: Vec<u8>,
    summary: &VerifiedTransferSummary,
    verifier_cfg: &VerifierConfig,
) -> Result<[u8; 32], AppError> {
    if vault_primary_address.trim().is_empty() {
        return Err(AppError::InvalidState(
            "vault primary address is empty during transfer verification".into(),
        ));
    }
    let change_address = if summary.change_amount > 0 {
        vault_primary_address.to_string()
    } else {
        summary.change_address.clone()
    };
    let expected_intent = CanonicalSpendIntent {
        recipients: destinations.to_vec(),
        fee: summary.fee,
        change_address,
        change_amount: summary.change_amount,
        unlock_time: 0,
        eligible_signers,
        encrypted_memo,
    }
    .canonicalized();

    let expected_hash = compute_verified_intent_hash(vault_id, epoch, summary)?;
    let verified_hash = TransferVerifier::verify(
        vault_id,
        epoch,
        vault_primary_address,
        &expected_intent,
        &expected_hash,
        std::slice::from_ref(summary),
        verifier_cfg,
    )?;
    Ok(verified_hash)
}

pub(crate) struct BatonSigningCheck<'a> {
    pub(crate) epoch: u64,
    pub(crate) proposal_id: ProposalId,
    pub(crate) target_step: u16,
    pub(crate) txset_hex: &'a str,
    pub(crate) verified_intent_hash: [u8; 32],
}

/// The tentative signing state already marks the local signer exhausted.
/// Reconstruct the pre-reservation eligible set for the live clock check.
pub(crate) fn owns_signing_baton(state: &VaultState, now_ms: u64) -> bool {
    let (
        Some(local_idx),
        VaultPhase::Active {
            substate: EpochSubState::Signing { active },
            ..
        },
    ) = (state.local_index, &state.phase)
    else {
        return false;
    };
    let eligible_remaining: Vec<MemberIndex> = active
        .intent
        .eligible_signers
        .iter()
        .copied()
        .filter(|idx| {
            !active.baton.signers.contains(idx)
                && (*idx == local_idx || !state.exhausted_signers.contains(idx))
        })
        .collect();
    active_baton_owner(&active.baton, &eligible_remaining, now_ms, &state.config) == Some(local_idx)
}

pub(crate) async fn verify_baton_before_signing<W: WalletBackend>(
    state: &VaultState,
    store: &VaultStore,
    wallet: &W,
    verifier_cfg: &VerifierConfig,
    check: BatonSigningCheck<'_>,
    last_verified: Option<&VerifiedBatonAttestation>,
) -> Result<[u8; 32], AppError> {
    let local_idx = state
        .local_index
        .ok_or_else(|| AppError::InvalidState("local_index unset during signing".into()))?;
    let active = match &state.phase {
        VaultPhase::Active {
            epoch: cur_epoch,
            substate: EpochSubState::Signing { active },
        } if *cur_epoch == check.epoch => active,
        _ => {
            return Err(AppError::InvalidState(
                "signing requested outside matching EpochSubState::Signing".into(),
            ));
        }
    };

    state.check_selected_signer()?;
    if active.proposal_id != check.proposal_id
        || active.baton.txset_hex != check.txset_hex
        || active.baton.step.saturating_add(1) != check.target_step
        || active.verified_intent_hash != check.verified_intent_hash
        || active.baton.signers.contains(&local_idx)
        || active.rejections.contains_key(&local_idx)
    {
        return Err(AppError::InvalidState(
            "active baton checkpoint does not match signing request".into(),
        ));
    }

    let approval = store
        .load_approval_intent(check.epoch, check.proposal_id)?
        .ok_or_else(|| {
            AppError::InvalidState("missing durable LocalApprovalIntent before signing".into())
        })?;
    if approval.vault_id != state.vault_id
        || approval.epoch != check.epoch
        || approval.proposal_id != check.proposal_id
        || approval.verified_intent_hash != check.verified_intent_hash
    {
        return Err(AppError::Verification(
            VerificationFailure::IntentHashMismatch,
        ));
    }

    let input_hash = *blake3::hash(check.txset_hex.as_bytes()).as_bytes();
    let already_verified = last_verified.is_some_and(|v| {
        v.epoch == check.epoch
            && v.proposal_id == check.proposal_id
            && v.step == active.baton.step
            && v.txset_hash == input_hash
            && v.verified_intent_hash == check.verified_intent_hash
    });
    if !already_verified {
        let vault_addr = state
            .vault_primary_address
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                AppError::InvalidState("missing vault primary address before signing".into())
            })?;
        let summary = wallet.describe_multisig_tx(check.txset_hex).await?;
        TransferVerifier::verify(
            &state.vault_id,
            check.epoch,
            vault_addr,
            &active.intent,
            &check.verified_intent_hash,
            std::slice::from_ref(&summary),
            verifier_cfg,
        )?;
    }

    Ok(input_hash)
}

pub(crate) fn validate_kex_step_output(
    expected_threshold: u16,
    expected_total: u16,
    out: KexStepOutput,
) -> Result<(WalletKexOutput, Option<String>), AppError> {
    if !out.status.is_multisig
        || out.status.threshold != expected_threshold
        || out.status.total != expected_total
    {
        return Err(AppError::Wallet(WalletError::InvalidResponse(
            "KEX multisig status does not match vault configuration".into(),
        )));
    }
    if out.status.ready {
        return Ok((
            WalletKexOutput {
                ready: true,
                next_multisig_info: None,
            },
            out.address,
        ));
    }
    let info = out
        .next_multisig_info
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            AppError::Wallet(WalletError::InvalidResponse(
                "incomplete KEX step returned empty multisig_info".into(),
            ))
        })?;
    Ok((
        WalletKexOutput {
            ready: false,
            next_multisig_info: Some(info),
        },
        None,
    ))
}
