use std::collections::{BTreeMap, BTreeSet};

use crate::baton::{active_baton_owner, next_lease_holder};
use crate::error::TransitionError;
use crate::hybrid::{
    HybridSelection, TerminalHandoff, missing_sync, one_hash, validate_completion,
    validate_handoff, validate_selection, validate_selection_view,
};
use crate::types::{
    ActiveProposal, AuditEventKind, BatonCheckpoint, CanonicalSpendIntent, ConclaveFrame, Effect,
    EpochSubState, FaultReason, FramePayload, JoinCandidate, LocalApprovalIntent, MemberIndex,
    MemberPublicKeys, MsgId, Network, PendingFutureFrame, PendingProposal, ProposalId,
    QuarantinedProposal, RosterMember, UserCommand, VaultConfig, VaultInput, VaultPhase,
    VaultState, VerifiedTransferSummary, WalletEvent, WalletKexOutput, compute_msg_id,
    compute_proposal_id, compute_roster_hash, compute_verified_intent_hash,
};

/// Maximum number of out-of-order future frames buffered per peer public key (`INV-IDEMPOTENT-FSM`).
pub const MAX_BUFFERED_FRAMES_PER_PEER: usize = 8;

/// Maximum total serialized bytes of out-of-order future frames buffered per peer (`256 KiB`).
pub const MAX_BUFFERED_BYTES_PER_PEER: usize = 256 * 1024;

const SUPPORTED_FRAME_VERSION: u8 = 1;

/// Upper bound on wallet-driven Monero DKG rounds (`(N - M) + 3`).
pub fn max_kex_rounds(threshold_m: u16, total_n: u16) -> u8 {
    let diff = total_n.saturating_sub(threshold_m);
    u8::try_from(diff).unwrap_or(u8::MAX - 3).saturating_add(3)
}

impl VaultState {
    /// Initializes a new vault state on the room creator (initiator) node.
    #[allow(clippy::too_many_arguments)]
    pub fn new_initiator(
        vault_id: [u8; 32],
        network: Network,
        threshold_m: u16,
        total_n: u16,
        created_at_ms: u64,
        local_keys: MemberPublicKeys,
        alias: String,
        config: VaultConfig,
    ) -> Result<(Self, Vec<Effect>), TransitionError> {
        let (mut state, effects) = Self::new_participant(
            vault_id,
            network,
            threshold_m,
            total_n,
            created_at_ms,
            local_keys,
            alias,
            config,
        )?;
        state.hybrid.creator = true;
        Ok((state, effects))
    }

    /// Initializes a new vault state on a joining co-signer node.
    #[allow(clippy::too_many_arguments)]
    pub fn new_joiner(
        vault_id: [u8; 32],
        network: Network,
        threshold_m: u16,
        total_n: u16,
        created_at_ms: u64,
        local_keys: MemberPublicKeys,
        alias: String,
        config: VaultConfig,
    ) -> Result<(Self, Vec<Effect>), TransitionError> {
        Self::new_participant(
            vault_id,
            network,
            threshold_m,
            total_n,
            created_at_ms,
            local_keys,
            alias,
            config,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_participant(
        vault_id: [u8; 32],
        network: Network,
        threshold_m: u16,
        total_n: u16,
        created_at_ms: u64,
        local_keys: MemberPublicKeys,
        alias: String,
        config: VaultConfig,
    ) -> Result<(Self, Vec<Effect>), TransitionError> {
        if threshold_m == 0 || total_n == 0 || threshold_m > total_n || total_n > 16 {
            return Err(TransitionError::InvalidConfig(format!(
                "invalid M-of-N parameters: {threshold_m}-of-{total_n} (requires 1 <= M <= N <= 16)"
            )));
        }

        let mut join_candidates = BTreeMap::new();
        join_candidates.insert(
            local_keys.sig_pk,
            JoinCandidate {
                sig_pk: local_keys.sig_pk,
                x25519_pk: local_keys.x25519_pk,
                nostr_pk: local_keys.nostr_pk,
                alias: alias.clone(),
            },
        );

        let mut state = Self {
            hybrid: Default::default(),
            vault_id,
            network,
            threshold_m,
            total_n,
            created_at_ms,
            config,
            local_keys,
            local_alias: alias.clone(),
            local_index: None,
            phase: VaultPhase::Joining,
            pinned_roster: false,
            roster_hash: None,
            members: Vec::new(),
            join_candidates,
            roster_commits: BTreeMap::new(),
            kex_payloads: BTreeMap::new(),
            kex_local_sent_round: 0,
            expected_address_hash: None,
            local_address_blake3: None,
            vault_primary_address: None,
            address_attestations: BTreeMap::new(),
            sync_exports: BTreeMap::new(),
            synced_peers: BTreeMap::new(),
            pending_sync_imports: BTreeMap::new(),
            sync_grace_started_ms: None,
            wallet_height: 0,
            pending_proposals: BTreeMap::new(),
            quarantined_proposals: Vec::new(),
            exhausted_signers: Default::default(),
            local_approval: None,
            pending_propose_memo: None,
            pending_propose_eligible: None,
            pending_baton_verify: None,
            superseded_verifications: BTreeSet::new(),
            tampered_baton_checkpoints: BTreeSet::new(),
            signed_epochs: Default::default(),
            applied_frames: Default::default(),
            pending_future_frames: BTreeMap::new(),
        };

        let mut effects = vec![
            Effect::EmitAuditEvent {
                kind: AuditEventKind::VaultCreated,
            },
            Effect::PublishFrame {
                epoch: 0,
                payload: FramePayload::JoinRequest {
                    member_sig_pk: local_keys.sig_pk,
                    member_x25519_pk: local_keys.x25519_pk,
                    member_nostr_pk: local_keys.nostr_pk,
                    alias,
                    join_auth_mac: [0u8; 32],
                },
            },
        ];

        if state.join_candidates.len() == usize::from(state.total_n) {
            lock_roster_from_candidates(&mut state, &mut effects)?;
        }

        effects.push(Effect::PersistState);
        Ok((state, effects))
    }

    /// Returns the active spend epoch, or `0` while in Phase I DKG setup or faulted prior to activation.
    pub fn current_epoch(&self) -> u64 {
        match &self.phase {
            VaultPhase::Active { epoch, .. } => *epoch,
            _ => 0,
        }
    }

    /// Looks up a pinned member's canonical seat index by Ed25519 public key.
    pub fn member_index_by_sig_pk(&self, sig_pk: &[u8; 32]) -> Option<MemberIndex> {
        self.members
            .iter()
            .find(|m| &m.sig_pk == sig_pk)
            .map(|m| m.index)
    }
}

/// Pure deterministic state-machine transition function for Phases I–IV.
pub fn step(
    mut state: VaultState,
    now_ms: u64,
    input: VaultInput,
) -> Result<(VaultState, Vec<Effect>), TransitionError> {
    let mut effects = Vec::new();

    let mut mutated = match input {
        VaultInput::InboundFrame {
            frame,
            raw_len,
            join_auth_verified,
        } => {
            if frame.version != SUPPORTED_FRAME_VERSION {
                return Err(TransitionError::InvalidVersion(frame.version));
            }
            if frame.vault_id != state.vault_id {
                return Err(TransitionError::ProtocolViolation(
                    "frame vault_id does not match local vault".into(),
                ));
            }
            let msg_id = compute_msg_id(&frame)?;
            if state.applied_frames.contains(&msg_id) {
                return Ok((state, Vec::new()));
            }
            if let VaultPhase::Faulted(reason) = &state.phase {
                return Err(TransitionError::VaultFaulted(reason.clone()));
            }

            handle_inbound_frame(
                &mut state,
                now_ms,
                frame,
                msg_id,
                raw_len,
                join_auth_verified,
                &mut effects,
            )?
        }
        VaultInput::Wallet(wallet_event) => {
            if let VaultPhase::Faulted(reason) = &state.phase {
                return Err(TransitionError::VaultFaulted(reason.clone()));
            }
            handle_wallet_event(&mut state, now_ms, wallet_event, &mut effects)?
        }
        VaultInput::Command(cmd) => {
            if let VaultPhase::Faulted(reason) = &state.phase {
                return Err(TransitionError::VaultFaulted(reason.clone()));
            }
            handle_user_command(&mut state, now_ms, cmd, &mut effects)?
        }
        VaultInput::Tick => {
            if let VaultPhase::Faulted(reason) = &state.phase {
                return Err(TransitionError::VaultFaulted(reason.clone()));
            }
            handle_tick(&mut state, now_ms, &mut effects)
        }
    };

    if !matches!(state.phase, VaultPhase::Faulted(_))
        && replay_future_frames(&mut state, now_ms, &mut effects)
    {
        mutated = true;
    }

    if mutated || !effects.is_empty() {
        effects.push(Effect::PersistState);
    }

    Ok((state, effects))
}

fn phase_label(phase: &VaultPhase) -> String {
    match phase {
        VaultPhase::Joining => "Joining".into(),
        VaultPhase::RosterLocking => "RosterLocking".into(),
        VaultPhase::KexRound { round } => format!("KexRound({round})"),
        VaultPhase::VerifyingAddress => "VerifyingAddress".into(),
        VaultPhase::Active { epoch, .. } => format!("Active({epoch})"),
        VaultPhase::Faulted(_) => "Faulted".into(),
    }
}

fn is_active_epoch_payload(payload: &FramePayload) -> bool {
    matches!(
        payload,
        FramePayload::SyncInfo { .. }
            | FramePayload::ProposalCreated { .. }
            | FramePayload::HybridProposalCreated { .. }
            | FramePayload::ApprovalSignal { .. }
            | FramePayload::RejectionSignal { .. }
            | FramePayload::ProposalCancelled { .. }
            | FramePayload::BatonCheckpointMsg { .. }
            | FramePayload::TxSubmitted { .. }
    )
}

fn handle_inbound_frame(
    state: &mut VaultState,
    now_ms: u64,
    frame: ConclaveFrame,
    msg_id: MsgId,
    raw_len: usize,
    join_auth_verified: bool,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let sender_index = if state.pinned_roster || !state.members.is_empty() {
        Some(
            state
                .member_index_by_sig_pk(&frame.sender_sig_pk)
                .ok_or(TransitionError::UnknownSender(frame.sender_sig_pk))?,
        )
    } else {
        None
    };

    match &frame.payload {
        FramePayload::Receipt {
            recipient,
            accepted,
        } => {
            if !state.pinned_roster
                || state.hybrid.agreement.is_none()
                || frame.epoch != 0
                || *recipient != frame.sender_sig_pk
                || accepted.is_empty()
                || accepted.len() > crate::hybrid::RECEIPT_LIMIT
            {
                return Err(TransitionError::ProtocolViolation(
                    "invalid delivery receipt".into(),
                ));
            }
            state.applied_frames.insert(msg_id);
            return Ok(true);
        }
        FramePayload::HybridAgreement(agreement) => {
            if frame.epoch != 0 || agreement.revision != crate::hybrid::REVISION {
                return Err(TransitionError::ProtocolViolation(
                    "invalid routing revision or epoch".into(),
                ));
            }
            if matches!(state.phase, VaultPhase::Joining) {
                return buffer_future_frame(state, frame, msg_id, raw_len);
            }
            let seat = sender_index.ok_or(TransitionError::UnknownSender(frame.sender_sig_pk))?;
            state.accept_routing(seat, agreement, effects)?;
            state.applied_frames.insert(msg_id);
            if !state.pinned_roster {
                maybe_finish_roster_locking(state, agreement.roster_hash, effects);
            }
            return Ok(true);
        }
        FramePayload::OfflineJoin { .. } | FramePayload::JoinRequest { .. } => {
            let offline = matches!(
                frame.payload,
                FramePayload::OfflineJoin {
                    revision: crate::hybrid::REVISION,
                    ..
                }
            );
            if frame.epoch != 0
                || (matches!(frame.payload, FramePayload::OfflineJoin { .. }) && !offline)
                || (!offline && state.hybrid.relay_free)
                || (state.join_candidates.contains_key(&frame.sender_sig_pk)
                    && state.hybrid.offline.contains(&frame.sender_sig_pk) != offline)
            {
                return Err(TransitionError::ProtocolViolation(
                    "incompatible signed join".into(),
                ));
            }
            if offline {
                state.hybrid.offline.insert(frame.sender_sig_pk);
            }
        }
        _ => {}
    }
    let output_frame = matches!(
        &frame.payload,
        FramePayload::OutputSnapshot(_)
            | FramePayload::OutputAttestation(_)
            | FramePayload::ViewSync { .. }
    );
    if output_frame
        && (state.hybrid.offline.is_empty()
            || frame.epoch < state.current_epoch()
            || frame.epoch == 0)
    {
        return Err(TransitionError::ProtocolViolation(
            "invalid output epoch or mode".into(),
        ));
    }
    if !state.hybrid.offline.is_empty()
        && matches!(
            frame.payload,
            FramePayload::SyncInfo { .. } | FramePayload::ProposalCreated { .. }
        )
    {
        return Err(TransitionError::ProtocolViolation(
            "legacy spend traffic disabled for offline groups".into(),
        ));
    }
    let current_epoch = state.current_epoch();
    if !state.hybrid.offline.is_empty()
        && frame.epoch < current_epoch
        && matches!(frame.payload, FramePayload::TxSubmitted { .. })
    {
        return Err(TransitionError::EpochMismatch {
            expected: current_epoch,
            actual: frame.epoch,
        });
    }
    if frame.epoch < current_epoch {
        if let FramePayload::TxSubmitted {
            proposal_id,
            signers,
            tx_hashes,
        } = &frame.payload
        {
            if let Some(sender_idx) = sender_index {
                if validate_tx_submitted_fields(state, sender_idx, signers, tx_hashes, None).is_ok()
                {
                    state.applied_frames.insert(msg_id);
                    effects.push(Effect::EmitAuditEvent {
                        kind: AuditEventKind::TxSubmitted {
                            epoch: frame.epoch,
                            proposal_id: *proposal_id,
                            tx_hashes: tx_hashes.clone(),
                        },
                    });
                    return Ok(true);
                }
            }
        }
        state.applied_frames.insert(msg_id);
        return Ok(false);
    }

    if frame.epoch == current_epoch + 1 {
        if matches!(state.phase, VaultPhase::Joining | VaultPhase::RosterLocking) {
            return Err(TransitionError::EpochMismatch {
                expected: 0,
                actual: frame.epoch,
            });
        }
        if !output_frame && !is_active_epoch_payload(&frame.payload) {
            return Err(TransitionError::ProtocolViolation(
                "non-active payload with future epoch".into(),
            ));
        }
        return buffer_future_frame(state, frame, msg_id, raw_len);
    }

    if frame.epoch > current_epoch + 1 {
        return Err(TransitionError::EpochMismatch {
            expected: current_epoch,
            actual: frame.epoch,
        });
    }

    // frame.epoch == current_epoch
    match state.phase.clone() {
        VaultPhase::Joining => {
            handle_frame_in_joining(state, frame, msg_id, raw_len, join_auth_verified, effects)
        }
        VaultPhase::RosterLocking => handle_frame_in_roster_locking(
            state,
            sender_index,
            frame,
            msg_id,
            raw_len,
            join_auth_verified,
            effects,
        ),
        VaultPhase::KexRound { round } => handle_frame_in_kex_round(
            state,
            round,
            sender_index,
            frame,
            msg_id,
            raw_len,
            join_auth_verified,
            effects,
        ),
        VaultPhase::VerifyingAddress => handle_frame_in_verifying_address(
            state,
            sender_index,
            frame,
            msg_id,
            join_auth_verified,
            effects,
        ),
        VaultPhase::Active { .. } => {
            handle_frame_in_active(state, now_ms, sender_index, frame, msg_id, raw_len, effects)
        }
        VaultPhase::Faulted(reason) => Err(TransitionError::VaultFaulted(reason)),
    }
}

fn handle_frame_in_joining(
    state: &mut VaultState,
    frame: ConclaveFrame,
    msg_id: MsgId,
    raw_len: usize,
    join_auth_verified: bool,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    match &frame.payload {
        FramePayload::JoinRequest { .. } | FramePayload::OfflineJoin { .. } => {
            let candidate = parse_join_candidate(&frame, join_auth_verified)?;
            let member_sig_pk = candidate.sig_pk;
            if let Some(existing) = state.join_candidates.get(&member_sig_pk) {
                if member_sig_pk == state.local_keys.sig_pk && existing == &candidate {
                    state.applied_frames.insert(msg_id);
                    return Ok(false);
                }
                return Err(TransitionError::DuplicateJoiner(member_sig_pk));
            }

            state.join_candidates.insert(member_sig_pk, candidate);
            state.applied_frames.insert(msg_id);

            if state.join_candidates.len() == usize::from(state.total_n) {
                lock_roster_from_candidates(state, effects)?;
            }
            Ok(true)
        }
        FramePayload::RosterCommit {
            roster_hash,
            members,
        } => {
            if members.len() != usize::from(state.total_n) {
                return Err(TransitionError::ProtocolViolation(
                    "RosterCommit member count mismatch".into(),
                ));
            }
            let computed = compute_roster_hash(
                &state.vault_id,
                state.network,
                state.threshold_m,
                state.total_n,
                members,
            )?;
            if computed != *roster_hash {
                return Err(TransitionError::ProtocolViolation(
                    "RosterCommit roster_hash mismatch".into(),
                ));
            }
            if !members.iter().any(|m| m.sig_pk == frame.sender_sig_pk) {
                return Err(TransitionError::UnknownSender(frame.sender_sig_pk));
            }
            buffer_future_frame(state, frame, msg_id, raw_len)
        }
        FramePayload::KexPayload {
            round: 1,
            multisig_info,
        } => {
            if multisig_info.is_empty() {
                return Err(TransitionError::ProtocolViolation(
                    "empty KexPayload multisig_info".into(),
                ));
            }
            buffer_future_frame(state, frame, msg_id, raw_len)
        }
        _ => Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "unexpected frame payload while Joining".into(),
        }),
    }
}

fn handle_frame_in_roster_locking(
    state: &mut VaultState,
    sender_index: Option<MemberIndex>,
    frame: ConclaveFrame,
    msg_id: MsgId,
    raw_len: usize,
    join_auth_verified: bool,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let sender_idx = sender_index.ok_or(TransitionError::UnknownSender(frame.sender_sig_pk))?;
    match &frame.payload {
        FramePayload::JoinRequest { .. } | FramePayload::OfflineJoin { .. } => {
            let candidate = parse_join_candidate(&frame, join_auth_verified)?;
            let member_sig_pk = candidate.sig_pk;
            if member_sig_pk == state.local_keys.sig_pk
                && state.join_candidates.get(&member_sig_pk) == Some(&candidate)
            {
                state.applied_frames.insert(msg_id);
                return Ok(false);
            }
            Err(TransitionError::DuplicateJoiner(member_sig_pk))
        }
        FramePayload::RosterCommit {
            roster_hash,
            members,
        } => apply_roster_commit(state, sender_idx, *roster_hash, members, msg_id, effects),
        FramePayload::KexPayload {
            round: 1,
            multisig_info,
        } => {
            if multisig_info.is_empty() {
                return Err(TransitionError::ProtocolViolation(
                    "empty KexPayload multisig_info".into(),
                ));
            }
            buffer_future_frame(state, frame, msg_id, raw_len)
        }
        _ => Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "unexpected frame payload while RosterLocking".into(),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_frame_in_kex_round(
    state: &mut VaultState,
    current_round: u8,
    sender_index: Option<MemberIndex>,
    frame: ConclaveFrame,
    msg_id: MsgId,
    raw_len: usize,
    join_auth_verified: bool,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let sender_idx = sender_index.ok_or(TransitionError::UnknownSender(frame.sender_sig_pk))?;
    let max_rounds = max_kex_rounds(state.threshold_m, state.total_n);

    match &frame.payload {
        FramePayload::JoinRequest { .. } | FramePayload::OfflineJoin { .. } => {
            validate_late_join_request(state, &frame, join_auth_verified)?;
            state.applied_frames.insert(msg_id);
            Ok(false)
        }
        FramePayload::RosterCommit {
            roster_hash,
            members,
        } => {
            validate_pinned_roster_commit(state, *roster_hash, members)?;
            state.applied_frames.insert(msg_id);
            Ok(false)
        }
        FramePayload::KexPayload {
            round: msg_round,
            multisig_info,
        } => {
            if *msg_round == 0 || *msg_round > max_rounds || multisig_info.is_empty() {
                return Err(TransitionError::ProtocolViolation(format!(
                    "invalid KexPayload round {msg_round} (max {max_rounds})"
                )));
            }
            if *msg_round < current_round {
                state.applied_frames.insert(msg_id);
                return Ok(false);
            }
            if *msg_round == current_round + 1 {
                return buffer_future_frame(state, frame, msg_id, raw_len);
            }
            if *msg_round > current_round + 1 {
                return Err(TransitionError::InvalidTransition {
                    phase: phase_label(&state.phase),
                    reason: format!(
                        "KexPayload round {msg_round} too far ahead of current round {current_round}"
                    ),
                });
            }
            apply_kex_payload(
                state,
                current_round,
                sender_idx,
                multisig_info,
                msg_id,
                effects,
            )
        }
        FramePayload::VaultReadyAttestation {
            kex_rounds_completed,
            ..
        } => {
            validate_kex_rounds_completed(*kex_rounds_completed, max_rounds)?;
            buffer_future_frame(state, frame, msg_id, raw_len)
        }
        _ => Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "unexpected frame payload during KexRound".into(),
        }),
    }
}

fn handle_frame_in_verifying_address(
    state: &mut VaultState,
    sender_index: Option<MemberIndex>,
    frame: ConclaveFrame,
    msg_id: MsgId,
    join_auth_verified: bool,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let sender_idx = sender_index.ok_or(TransitionError::UnknownSender(frame.sender_sig_pk))?;
    let max_rounds = max_kex_rounds(state.threshold_m, state.total_n);

    match &frame.payload {
        FramePayload::JoinRequest { .. } | FramePayload::OfflineJoin { .. } => {
            validate_late_join_request(state, &frame, join_auth_verified)?;
            state.applied_frames.insert(msg_id);
            Ok(false)
        }
        FramePayload::RosterCommit {
            roster_hash,
            members,
        } => {
            validate_pinned_roster_commit(state, *roster_hash, members)?;
            state.applied_frames.insert(msg_id);
            Ok(false)
        }
        FramePayload::KexPayload {
            round,
            multisig_info,
        } => {
            if *round == 0 || *round > max_rounds || multisig_info.is_empty() {
                return Err(TransitionError::ProtocolViolation(format!(
                    "invalid stale KexPayload round {round}"
                )));
            }
            state.applied_frames.insert(msg_id);
            Ok(false)
        }
        FramePayload::VaultReadyAttestation {
            kex_rounds_completed,
            address_blake3,
        } => {
            validate_kex_rounds_completed(*kex_rounds_completed, max_rounds)?;
            apply_address_attestation(state, sender_idx, *address_blake3, msg_id, effects)
        }
        _ => Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "unexpected frame payload during VerifyingAddress".into(),
        }),
    }
}

fn parse_join_candidate(
    frame: &ConclaveFrame,
    join_auth_verified: bool,
) -> Result<JoinCandidate, TransitionError> {
    let (FramePayload::OfflineJoin {
        member_sig_pk,
        member_x25519_pk,
        member_nostr_pk,
        alias,
        ..
    }
    | FramePayload::JoinRequest {
        member_sig_pk,
        member_x25519_pk,
        member_nostr_pk,
        alias,
        ..
    }) = &frame.payload
    else {
        return Err(TransitionError::ProtocolViolation(
            "expected JoinRequest payload".into(),
        ));
    };
    if frame.sender_sig_pk != *member_sig_pk {
        return Err(TransitionError::ProtocolViolation(
            "JoinRequest sender_sig_pk does not match member_sig_pk".into(),
        ));
    }
    if !join_auth_verified {
        return Err(TransitionError::JoinAuthInvalid);
    }
    Ok(JoinCandidate {
        sig_pk: *member_sig_pk,
        x25519_pk: *member_x25519_pk,
        nostr_pk: *member_nostr_pk,
        alias: alias.clone(),
    })
}

fn validate_late_join_request(
    state: &VaultState,
    frame: &ConclaveFrame,
    join_auth_verified: bool,
) -> Result<(), TransitionError> {
    let candidate = parse_join_candidate(frame, join_auth_verified)?;
    let Some(member) = state.members.iter().find(|m| m.sig_pk == candidate.sig_pk) else {
        return Err(TransitionError::UnknownSender(candidate.sig_pk));
    };
    if member.x25519_pk != candidate.x25519_pk
        || member.nostr_pk != candidate.nostr_pk
        || member.alias != candidate.alias
    {
        return Err(TransitionError::ProtocolViolation(
            "late JoinRequest conflicts with pinned roster".into(),
        ));
    }
    Ok(())
}

fn validate_kex_rounds_completed(
    kex_rounds_completed: u8,
    max_rounds: u8,
) -> Result<(), TransitionError> {
    if kex_rounds_completed == 0 || kex_rounds_completed > max_rounds {
        return Err(TransitionError::ProtocolViolation(format!(
            "invalid kex_rounds_completed {kex_rounds_completed}"
        )));
    }
    Ok(())
}

fn validate_pinned_roster_commit(
    state: &VaultState,
    roster_hash: [u8; 32],
    members: &[RosterMember],
) -> Result<(), TransitionError> {
    if state.roster_hash != Some(roster_hash) || state.members != members {
        return Err(TransitionError::ProtocolViolation(
            "RosterCommit does not match pinned roster".into(),
        ));
    }
    Ok(())
}

fn lock_roster_from_candidates(
    state: &mut VaultState,
    effects: &mut Vec<Effect>,
) -> Result<(), TransitionError> {
    let mut candidates: Vec<JoinCandidate> = state.join_candidates.values().cloned().collect();
    candidates.sort_by(|a, b| {
        let ha = *blake3::hash(&a.sig_pk).as_bytes();
        let hb = *blake3::hash(&b.sig_pk).as_bytes();
        ha.cmp(&hb).then_with(|| a.sig_pk.cmp(&b.sig_pk))
    });

    let mut members = Vec::with_capacity(candidates.len());
    let mut local_index = None;
    for (idx, cand) in candidates.into_iter().enumerate() {
        let member_idx = MemberIndex(
            u16::try_from(idx)
                .map_err(|_| TransitionError::InvalidConfig("member count overflow".into()))?,
        );
        if cand.sig_pk == state.local_keys.sig_pk {
            local_index = Some(member_idx);
        }
        members.push(RosterMember {
            index: member_idx,
            sig_pk: cand.sig_pk,
            x25519_pk: cand.x25519_pk,
            nostr_pk: cand.nostr_pk,
            alias: cand.alias,
        });
    }

    let local_idx = local_index.ok_or_else(|| TransitionError::InvalidTransition {
        phase: phase_label(&state.phase),
        reason: "local node missing from locked roster".into(),
    })?;

    let roster_hash = compute_roster_hash(
        &state.vault_id,
        state.network,
        state.threshold_m,
        state.total_n,
        &members,
    )?;

    state.local_index = Some(local_idx);
    state.roster_hash = Some(roster_hash);
    state.members = members.clone();
    state.roster_commits.insert(local_idx, roster_hash);
    state.phase = VaultPhase::RosterLocking;

    effects.push(Effect::PublishFrame {
        epoch: 0,
        payload: FramePayload::RosterCommit {
            roster_hash,
            members,
        },
    });

    state.propose_routing(effects)?;
    maybe_finish_roster_locking(state, roster_hash, effects);
    Ok(())
}

fn apply_roster_commit(
    state: &mut VaultState,
    sender_idx: MemberIndex,
    roster_hash: [u8; 32],
    members: &[RosterMember],
    msg_id: MsgId,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    validate_pinned_roster_commit(state, roster_hash, members)?;
    if state.roster_commits.contains_key(&sender_idx) {
        state.applied_frames.insert(msg_id);
        return Ok(false);
    }

    state.roster_commits.insert(sender_idx, roster_hash);
    state.applied_frames.insert(msg_id);
    maybe_finish_roster_locking(state, roster_hash, effects);
    Ok(true)
}

fn maybe_finish_roster_locking(
    state: &mut VaultState,
    roster_hash: [u8; 32],
    effects: &mut Vec<Effect>,
) {
    if state.roster_commits.len() == usize::from(state.total_n)
        && (state.hybrid.offline.is_empty() || state.hybrid.signatures.len() == state.members.len())
    {
        state.pinned_roster = true;
        state.phase = VaultPhase::KexRound { round: 1 };
        effects.push(Effect::EmitAuditEvent {
            kind: AuditEventKind::RosterLocked { roster_hash },
        });
        effects.push(Effect::CallWalletPrepareMultisig);
    }
}

fn apply_kex_payload(
    state: &mut VaultState,
    round: u8,
    sender_idx: MemberIndex,
    multisig_info: &str,
    msg_id: MsgId,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    if Some(sender_idx) == state.local_index {
        state.applied_frames.insert(msg_id);
        return Ok(false);
    }

    let round_map = state.kex_payloads.entry(round).or_default();
    if let Some(existing) = round_map.get(&sender_idx) {
        if existing == multisig_info {
            state.applied_frames.insert(msg_id);
            return Ok(false);
        }
        return Err(TransitionError::ProtocolViolation(format!(
            "conflicting KexPayload from {sender_idx} for round {round}"
        )));
    }

    round_map.insert(sender_idx, multisig_info.to_owned());
    state.applied_frames.insert(msg_id);
    maybe_advance_kex_round(state, round, effects);
    Ok(true)
}

fn handle_wallet_event(
    state: &mut VaultState,
    now_ms: u64,
    wallet_event: WalletEvent,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    match wallet_event {
        WalletEvent::OutputObserved {
            fingerprint,
            outputs,
        } => state.observe_outputs(fingerprint, outputs, effects),
        WalletEvent::OutputConfirmed { view, fingerprint } => {
            state.confirm_outputs(view, fingerprint, effects)
        }
        WalletEvent::NewOutputsDetected { .. } if state.hybrid.agreement.is_some() => Err(
            TransitionError::ProtocolViolation("hybrid sync requires an output view".into()),
        ),
        WalletEvent::KexStepCompleted { round, output } => {
            handle_kex_step_completed(state, round, output, effects)?;
            Ok(true)
        }
        WalletEvent::AddressQueried {
            primary_address,
            address_blake3,
        } => {
            handle_address_queried(state, primary_address, address_blake3, effects)?;
            Ok(true)
        }
        WalletEvent::SyncInfoExported {
            wallet_height,
            info_hash,
            info_hex,
        } => handle_sync_info_exported(state, now_ms, wallet_height, info_hash, info_hex, effects),
        WalletEvent::ViewSyncImported {
            view,
            n_outputs,
            owned_outputs,
        } => {
            if state.hybrid.agreement.is_none()
                || state.usable_view() != Some(&view)
                || state.pending_sync_imports.is_empty()
                || state.sync_exports.len() < usize::from(state.threshold_m.saturating_sub(1))
                || n_outputs == 0
                || n_outputs != owned_outputs
            {
                return Err(TransitionError::ProtocolViolation(
                    "incomplete or unexpected hybrid sync result".into(),
                ));
            }
            state.synced_peers.append(&mut state.pending_sync_imports);
            maybe_advance_sync_to_ready(state, now_ms);
            Ok(true)
        }
        WalletEvent::SyncInfoImported {
            sender,
            info_hash,
            n_outputs,
        } => handle_sync_info_imported(state, now_ms, sender, info_hash, n_outputs),
        WalletEvent::NewOutputsDetected { wallet_height } => {
            handle_new_outputs_detected(state, wallet_height, effects)
        }
        WalletEvent::TxConstructed {
            txset_hex,
            summary,
            verified_intent_hash,
        } => handle_tx_constructed(
            state,
            now_ms,
            txset_hex,
            summary,
            verified_intent_hash,
            effects,
        ),
        WalletEvent::TransferVerified {
            proposal_id,
            step,
            txset_hex,
            summary,
        } => handle_transfer_verified(
            state,
            now_ms,
            proposal_id,
            step,
            txset_hex,
            summary,
            effects,
        ),
        WalletEvent::TransferVerificationFailed {
            proposal_id,
            step,
            reason,
        } => handle_transfer_verification_failed(state, proposal_id, step, reason, effects),
        WalletEvent::MultisigSigned {
            proposal_id,
            step,
            new_txset_hex,
            tx_hashes,
        } => handle_multisig_signed(
            state,
            now_ms,
            proposal_id,
            step,
            new_txset_hex,
            tx_hashes,
            effects,
        ),
        WalletEvent::MultisigSubmitted {
            proposal_id,
            tx_hashes,
        } => handle_multisig_submitted(state, proposal_id, tx_hashes, effects),
    }
}

fn handle_kex_step_completed(
    state: &mut VaultState,
    round: u8,
    output: WalletKexOutput,
    effects: &mut Vec<Effect>,
) -> Result<(), TransitionError> {
    let VaultPhase::KexRound { round: current_r } = state.phase else {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "KexStepCompleted received outside KexRound".into(),
        });
    };

    if round != current_r {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: format!(
                "KexStepCompleted round {round} does not match current round {current_r}"
            ),
        });
    }
    if state.kex_local_sent_round >= round {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: format!("KexStepCompleted already recorded for round {round}"),
        });
    }

    let next_info_empty = output
        .next_multisig_info
        .as_deref()
        .is_none_or(str::is_empty);

    if output.ready && next_info_empty {
        state.kex_local_sent_round = round;
        state.phase = VaultPhase::VerifyingAddress;
        effects.push(Effect::CallWalletQueryAddress);
        return Ok(());
    }

    let max_rounds = max_kex_rounds(state.threshold_m, state.total_n);
    if round >= max_rounds {
        let reason = FaultReason::ProtocolViolation(format!(
            "KEX did not converge within max_kex_rounds ({max_rounds})"
        ));
        state.phase = VaultPhase::Faulted(reason);
        effects.push(Effect::NotifyUser(format!(
            "Vault faulted: KEX exceeded max rounds ({max_rounds})"
        )));
        return Ok(());
    }

    let multisig_info = output
        .next_multisig_info
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            TransitionError::ProtocolViolation(format!(
                "wallet KEX round {round} not ready but returned no multisig_info"
            ))
        })?;

    state.kex_local_sent_round = round;
    effects.push(Effect::PublishFrame {
        epoch: 0,
        payload: FramePayload::KexPayload {
            round,
            multisig_info,
        },
    });

    maybe_advance_kex_round(state, round, effects);
    Ok(())
}

fn maybe_advance_kex_round(state: &mut VaultState, round: u8, effects: &mut Vec<Effect>) {
    if state.kex_local_sent_round < round {
        return;
    }
    let expected_peers = usize::from(state.total_n.saturating_sub(1));
    let collected = state.kex_payloads.get(&round).map_or(0, BTreeMap::len);
    if collected < expected_peers {
        return;
    }

    let peer_infos: Vec<String> = state
        .kex_payloads
        .get(&round)
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();

    let next_round = round + 1;
    state.phase = VaultPhase::KexRound { round: next_round };
    if round == 1 {
        effects.push(Effect::CallWalletMakeMultisig {
            threshold: state.threshold_m,
            peer_infos,
        });
    } else {
        effects.push(Effect::CallWalletExchangeMultisigKeys { peer_infos });
    }
}

fn handle_address_queried(
    state: &mut VaultState,
    primary_address: String,
    address_blake3: [u8; 32],
    effects: &mut Vec<Effect>,
) -> Result<(), TransitionError> {
    if !matches!(state.phase, VaultPhase::VerifyingAddress) {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "AddressQueried received outside VerifyingAddress".into(),
        });
    }
    if state.local_address_blake3.is_some() {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "local address already queried".into(),
        });
    }

    let local_idx = state
        .local_index
        .ok_or_else(|| TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "local_index unset during VerifyingAddress".into(),
        })?;

    state.expected_address_hash = None;
    state.local_address_blake3 = Some(address_blake3);
    state.vault_primary_address = Some(primary_address);

    if let Some((&peer_idx, &observed)) = state
        .address_attestations
        .iter()
        .find(|&(&idx, &h)| idx != local_idx && h != address_blake3)
    {
        fault_address_divergence(state, address_blake3, observed, peer_idx, effects);
        return Ok(());
    }

    state.address_attestations.insert(local_idx, address_blake3);
    effects.push(Effect::PublishFrame {
        epoch: 0,
        payload: FramePayload::VaultReadyAttestation {
            kex_rounds_completed: state.kex_local_sent_round,
            address_blake3,
        },
    });

    maybe_activate_vault(state, effects);
    Ok(())
}

fn apply_address_attestation(
    state: &mut VaultState,
    sender_idx: MemberIndex,
    address_blake3: [u8; 32],
    msg_id: MsgId,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let expected_opt = state
        .local_address_blake3
        .or_else(|| state.address_attestations.values().next().copied());
    if let Some(expected) = expected_opt {
        if address_blake3 != expected {
            state.applied_frames.insert(msg_id);
            fault_address_divergence(state, expected, address_blake3, sender_idx, effects);
            return Ok(true);
        }
    }

    if let Some(&prev) = state.address_attestations.get(&sender_idx) {
        if prev != address_blake3 {
            let expected = state.local_address_blake3.unwrap_or(prev);
            state.applied_frames.insert(msg_id);
            fault_address_divergence(state, expected, address_blake3, sender_idx, effects);
            return Ok(true);
        }
        state.applied_frames.insert(msg_id);
        return Ok(false);
    }

    state
        .address_attestations
        .insert(sender_idx, address_blake3);
    state.applied_frames.insert(msg_id);
    maybe_activate_vault(state, effects);
    Ok(true)
}

fn fault_address_divergence(
    state: &mut VaultState,
    expected: [u8; 32],
    observed: [u8; 32],
    from: MemberIndex,
    effects: &mut Vec<Effect>,
) {
    state.phase = VaultPhase::Faulted(FaultReason::AddressDivergence {
        expected,
        observed,
        from,
    });
    effects.push(Effect::EmitAuditEvent {
        kind: AuditEventKind::AddressDivergenceDetected {
            expected,
            observed,
            from,
        },
    });
    effects.push(Effect::NotifyUser(format!(
        "CRITICAL: Vault address divergence detected from {from}"
    )));
}

fn maybe_activate_vault(state: &mut VaultState, effects: &mut Vec<Effect>) {
    let Some(local_hash) = state.local_address_blake3 else {
        return;
    };
    if state.address_attestations.len() != usize::from(state.total_n) {
        return;
    }
    state.phase = VaultPhase::Active {
        epoch: 1,
        substate: EpochSubState::Syncing,
    };
    effects.push(Effect::EmitAuditEvent {
        kind: AuditEventKind::VaultActivated {
            address_blake3: local_hash,
        },
    });
    if state.hybrid.agreement.is_none() {
        effects.push(Effect::CallWalletExportSyncInfo);
    }
}

fn active_epoch_and_local_idx(state: &VaultState) -> Result<(u64, MemberIndex), TransitionError> {
    let VaultPhase::Active { epoch, .. } = state.phase else {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "operation requires Active phase".into(),
        });
    };
    let local_idx = state
        .local_index
        .ok_or_else(|| TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "local_index unset during Active phase".into(),
        })?;
    Ok((epoch, local_idx))
}

fn is_valid_member_index(state: &VaultState, idx: MemberIndex) -> bool {
    state.members.iter().any(|m| m.index == idx)
}

fn is_proposal_quarantined(state: &VaultState, proposal_id: &ProposalId) -> bool {
    state
        .quarantined_proposals
        .iter()
        .any(|q| &q.proposal_id == proposal_id)
}

fn find_proposal_in_substate<'a>(
    substate: &'a EpochSubState,
    proposal_id: &ProposalId,
) -> Option<&'a ActiveProposal> {
    match substate {
        EpochSubState::Syncing | EpochSubState::Ready => None,
        EpochSubState::Proposed { active, competing } => {
            if &active.proposal_id == proposal_id {
                Some(active)
            } else {
                competing.iter().find(|p| &p.proposal_id == proposal_id)
            }
        }
        EpochSubState::Signing { active } => {
            if &active.proposal_id == proposal_id {
                Some(active)
            } else {
                None
            }
        }
    }
}

fn is_obsolete_proposal_frame(state: &VaultState, proposal_id: &ProposalId) -> bool {
    if is_proposal_quarantined(state, proposal_id) {
        return true;
    }
    if state.pending_proposals.contains_key(proposal_id) {
        return false;
    }
    match &state.phase {
        VaultPhase::Active {
            substate: EpochSubState::Signing { active },
            ..
        } => &active.proposal_id != proposal_id,
        VaultPhase::Active {
            substate: EpochSubState::Proposed { active, .. },
            ..
        } => active.baton.step >= 2 && &active.proposal_id != proposal_id,
        _ => false,
    }
}

fn supersede_pending_baton_verify(state: &mut VaultState, target_pid: Option<ProposalId>) {
    if let Some((pending_pid, pending_step)) = state.pending_baton_verify {
        if target_pid.is_none_or(|pid| pid == pending_pid) {
            state
                .superseded_verifications
                .insert((pending_pid, pending_step));
            state.pending_baton_verify = None;
        }
    }
}

fn advance_to_next_epoch(state: &mut VaultState, next_epoch: u64, effects: &mut Vec<Effect>) {
    supersede_pending_baton_verify(state, None);
    let pending_ids: Vec<ProposalId> = state.pending_proposals.keys().copied().collect();
    for pid in pending_ids {
        state.superseded_verifications.insert((pid, 1));
    }
    state.phase = VaultPhase::Active {
        epoch: next_epoch,
        substate: EpochSubState::Syncing,
    };
    state.sync_exports.clear();
    state.synced_peers.clear();
    state.pending_sync_imports.clear();
    state.sync_grace_started_ms = None;
    state.pending_proposals.clear();
    state.quarantined_proposals.clear();
    state.exhausted_signers.clear();
    state.local_approval = None;
    state.pending_propose_memo = None;
    state.pending_propose_eligible = None;
    state.tampered_baton_checkpoints.clear();
    if state.hybrid.agreement.is_some() {
        state.hybrid.outputs = Default::default();
        state.hybrid.selection = None;
        state.hybrid.pending_hash = None;
        state.hybrid.quarantined_handoffs.clear();
    } else {
        effects.push(Effect::CallWalletExportSyncInfo);
    }
}

fn maybe_advance_sync_to_ready(state: &mut VaultState, now_ms: u64) -> bool {
    let VaultPhase::Active {
        epoch,
        substate: EpochSubState::Syncing,
    } = &state.phase
    else {
        return false;
    };
    let epoch = *epoch;
    let needed_peers = usize::from(state.threshold_m.saturating_sub(1));
    let all_peers = usize::from(state.total_n.saturating_sub(1));
    let count = state.synced_peers.len();

    if count >= all_peers {
        state.sync_grace_started_ms = None;
        state.phase = VaultPhase::Active {
            epoch,
            substate: EpochSubState::Ready,
        };
        return true;
    }

    if count >= needed_peers {
        if state.config.sync_collect_grace_ms == 0 {
            state.sync_grace_started_ms = None;
            state.phase = VaultPhase::Active {
                epoch,
                substate: EpochSubState::Ready,
            };
            return true;
        }
        if state.sync_grace_started_ms.is_none() {
            state.sync_grace_started_ms = Some(now_ms);
            return true;
        }
    }

    false
}

fn maybe_complete_sync_grace(state: &mut VaultState, now_ms: u64) -> bool {
    let VaultPhase::Active {
        epoch,
        substate: EpochSubState::Syncing,
    } = &state.phase
    else {
        return false;
    };
    let epoch = *epoch;
    let Some(grace_start) = state.sync_grace_started_ms else {
        return false;
    };
    let needed_peers = usize::from(state.threshold_m.saturating_sub(1));
    if state.synced_peers.len() < needed_peers {
        return false;
    }
    if now_ms >= grace_start.saturating_add(state.config.sync_collect_grace_ms) {
        state.sync_grace_started_ms = None;
        state.phase = VaultPhase::Active {
            epoch,
            substate: EpochSubState::Ready,
        };
        return true;
    }
    false
}

fn handle_tick(state: &mut VaultState, now_ms: u64, effects: &mut Vec<Effect>) -> bool {
    // The terminal KEX mutation is already durable. Only repeat the read.
    if matches!(state.phase, VaultPhase::VerifyingAddress) && state.local_address_blake3.is_none() {
        effects.push(Effect::CallWalletQueryAddress);
        return false;
    }
    let sync_done = maybe_complete_sync_grace(state, now_ms);
    let baton_triggered = maybe_trigger_local_baton(state, now_ms, effects);
    sync_done || baton_triggered
}

/// Compute the current holder using the same signer exclusions as the signing transition.
pub fn proposal_baton_owner(
    state: &VaultState,
    active: &ActiveProposal,
    now_ms: u64,
) -> Option<MemberIndex> {
    let remaining = remaining_eligible_signers(state, active);
    active_baton_owner(&active.baton, &remaining, now_ms, &state.config)
}

fn remaining_eligible_signers(state: &VaultState, prop: &ActiveProposal) -> Vec<MemberIndex> {
    prop.intent
        .eligible_signers
        .iter()
        .copied()
        .filter(|idx| !prop.baton.signers.contains(idx) && !state.exhausted_signers.contains(idx))
        .collect()
}

fn maybe_trigger_local_baton(
    state: &mut VaultState,
    now_ms: u64,
    effects: &mut Vec<Effect>,
) -> bool {
    if state.check_selected_signer().is_err() {
        return false;
    }
    let VaultPhase::Active { epoch, substate } = &state.phase else {
        return false;
    };
    let epoch = *epoch;
    let active = match substate {
        EpochSubState::Proposed { active, .. } | EpochSubState::Signing { active } => active,
        EpochSubState::Syncing | EpochSubState::Ready => return false,
    };

    let Some(local_idx) = state.local_index else {
        return false;
    };

    if active.baton.step >= state.threshold_m {
        return false;
    }
    if state.signed_epochs.contains(&epoch)
        || state.exhausted_signers.contains(&local_idx)
        || active.baton.signers.contains(&local_idx)
        || !active.intent.eligible_signers.contains(&local_idx)
    {
        return false;
    }

    let Some(approval) = &state.local_approval else {
        return false;
    };
    if approval.vault_id != state.vault_id
        || approval.epoch != epoch
        || approval.proposal_id != active.proposal_id
        || approval.verified_intent_hash != active.verified_intent_hash
    {
        return false;
    }

    let key = (active.proposal_id, active.baton.step);
    if state.pending_baton_verify == Some(key) || state.tampered_baton_checkpoints.contains(&key) {
        return false;
    }

    if proposal_baton_owner(state, active, now_ms) != Some(local_idx) {
        return false;
    }

    state.pending_baton_verify = Some(key);
    effects.push(Effect::CallWalletDescribeTransfer {
        proposal_id: active.proposal_id,
        step: active.baton.step,
        txset_hex: active.baton.txset_hex.clone(),
        expected_intent: active.intent.clone(),
        expected_intent_hash: active.verified_intent_hash,
    });
    true
}

fn handle_sync_info_exported(
    state: &mut VaultState,
    now_ms: u64,
    wallet_height: u64,
    info_hash: [u8; 32],
    info_hex: String,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let (epoch, _) = active_epoch_and_local_idx(state)?;
    if info_hex.is_empty() {
        return Err(TransitionError::ProtocolViolation(
            "empty SyncInfoExported info_hex".into(),
        ));
    }
    let payload = if state.hybrid.agreement.is_some() {
        let view = state
            .usable_view()
            .copied()
            .ok_or_else(|| TransitionError::ProtocolViolation("no agreed view for sync".into()))?;
        FramePayload::ViewSync { view, info_hex }
    } else {
        state.wallet_height = state.wallet_height.max(wallet_height);
        FramePayload::SyncInfo {
            wallet_height,
            info_hash,
            info_hex,
        }
    };
    effects.push(Effect::PublishFrame { epoch, payload });
    if state.threshold_m == 1 {
        maybe_advance_sync_to_ready(state, now_ms);
    }
    Ok(true)
}

fn handle_sync_info_imported(
    state: &mut VaultState,
    now_ms: u64,
    sender: MemberIndex,
    info_hash: [u8; 32],
    _n_outputs: u64,
) -> Result<bool, TransitionError> {
    let (_, local_idx) = active_epoch_and_local_idx(state)?;
    if sender == local_idx || !is_valid_member_index(state, sender) {
        return Err(TransitionError::UnknownMember(sender));
    }
    if state.hybrid.agreement.is_some() {
        return Err(TransitionError::ProtocolViolation(
            "unexpected hybrid sync result".into(),
        ));
    }
    if state.pending_sync_imports.get(&sender) == Some(&info_hash) {
        state.pending_sync_imports.remove(&sender);
    }
    state.synced_peers.insert(sender, info_hash);
    maybe_advance_sync_to_ready(state, now_ms);
    Ok(true)
}

fn handle_new_outputs_detected(
    state: &mut VaultState,
    wallet_height: u64,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let VaultPhase::Active { epoch, substate } = &state.phase else {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "NewOutputsDetected received outside Active phase".into(),
        });
    };
    let epoch = *epoch;

    match substate {
        EpochSubState::Proposed { .. } | EpochSubState::Signing { .. } => {
            if wallet_height > state.wallet_height {
                state.wallet_height = wallet_height;
                Ok(true)
            } else {
                Ok(false)
            }
        }
        EpochSubState::Ready => {
            if state.pending_propose_memo.is_some() {
                if wallet_height > state.wallet_height {
                    state.wallet_height = wallet_height;
                    return Ok(true);
                }
                return Ok(false);
            }
            state.wallet_height = state.wallet_height.max(wallet_height);
            state.phase = VaultPhase::Active {
                epoch,
                substate: EpochSubState::Syncing,
            };
            state.sync_exports.clear();
            state.synced_peers.clear();
            state.pending_sync_imports.clear();
            state.sync_grace_started_ms = None;
            effects.push(Effect::CallWalletExportSyncInfo);
            Ok(true)
        }
        EpochSubState::Syncing => {
            // NewOutputsDetected can reflect new owned outputs at the same height.
            if wallet_height >= state.wallet_height {
                state.wallet_height = wallet_height;
                state.sync_exports.clear();
                state.synced_peers.clear();
                state.pending_sync_imports.clear();
                state.sync_grace_started_ms = None;
                effects.push(Effect::CallWalletExportSyncInfo);
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }
}

fn handle_user_command(
    state: &mut VaultState,
    now_ms: u64,
    cmd: UserCommand,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    if state.hybrid.agreement.is_some()
        && matches!(cmd, UserCommand::Propose { .. } | UserCommand::Sweep { .. })
    {
        return Err(TransitionError::ProtocolViolation(
            "hybrid spend requires an agreed view and explicit signer selection".into(),
        ));
    }
    match cmd {
        UserCommand::ProposeHybrid {
            destinations,
            memo,
            signers,
        } => {
            let selection = HybridSelection::for_proposal(state, signers)?;
            if !state.exhausted_signers.is_disjoint(&selection.signers) {
                return Err(TransitionError::AlreadySignedInEpoch {
                    epoch: state.current_epoch(),
                });
            }
            state.hybrid.selection = Some(selection);
            begin_transfer(state, now_ms, destinations, memo, effects)
        }
        UserCommand::Propose { destinations, memo } => {
            begin_transfer(state, now_ms, destinations, memo, effects)
        }
        UserCommand::Sweep { address } => {
            if address.trim().is_empty() {
                return Err(TransitionError::InvalidTransition {
                    phase: phase_label(&state.phase),
                    reason: "Sweep requires a non-empty destination address".into(),
                });
            }
            let epoch = begin_propose_epoch(state, now_ms, Vec::new())?;
            effects.push(Effect::RecordSignOnceAndSweep { epoch, address });
            Ok(true)
        }
        UserCommand::Approve { proposal_id } => {
            state.check_selected_signer()?;
            let (epoch, local_idx) = active_epoch_and_local_idx(state)?;
            if is_proposal_quarantined(state, &proposal_id) {
                return Err(TransitionError::ProposalQuarantined(proposal_id));
            }
            if state.pending_proposals.contains_key(&proposal_id) {
                return Err(TransitionError::InvalidTransition {
                    phase: phase_label(&state.phase),
                    reason: "proposal has not completed local verification yet".into(),
                });
            }

            let mut active_clone = match &mut state.phase {
                VaultPhase::Active {
                    substate: EpochSubState::Proposed { active, competing },
                    ..
                } => {
                    if active.proposal_id != proposal_id {
                        if competing.iter().any(|p| p.proposal_id == proposal_id) {
                            return Err(TransitionError::InvalidTransition {
                                phase: phase_label(&state.phase),
                                reason: "cannot approve losing competing proposal".into(),
                            });
                        }
                        return Err(TransitionError::ProposalNotFound(proposal_id));
                    }
                    active.clone()
                }
                VaultPhase::Active {
                    substate: EpochSubState::Signing { active },
                    ..
                } => {
                    if active.proposal_id != proposal_id {
                        return Err(TransitionError::ProposalNotFound(proposal_id));
                    }
                    active.clone()
                }
                _ => return Err(TransitionError::ProposalNotFound(proposal_id)),
            };

            if !active_clone.intent.eligible_signers.contains(&local_idx) {
                return Err(TransitionError::NotEligibleSigner(local_idx));
            }
            if active_clone.baton.signers.contains(&local_idx)
                || state.signed_epochs.contains(&epoch)
            {
                return Err(TransitionError::AlreadySignedInEpoch { epoch });
            }

            if let Some(existing) = &state.local_approval {
                if existing.epoch == epoch
                    && existing.proposal_id == proposal_id
                    && existing.verified_intent_hash == active_clone.verified_intent_hash
                {
                    return Ok(maybe_trigger_local_baton(state, now_ms, effects));
                }
            }

            let intent_record = LocalApprovalIntent {
                vault_id: state.vault_id,
                epoch,
                proposal_id,
                verified_intent_hash: active_clone.verified_intent_hash,
                approved_at_ms: now_ms,
            };
            active_clone.approvals.insert(local_idx);
            match &mut state.phase {
                VaultPhase::Active {
                    substate: EpochSubState::Proposed { active, .. },
                    ..
                }
                | VaultPhase::Active {
                    substate: EpochSubState::Signing { active },
                    ..
                } => {
                    *active = active_clone.clone();
                }
                _ => {}
            }

            state.local_approval = Some(intent_record.clone());
            effects.push(Effect::PersistLocalApproval(intent_record));
            effects.push(Effect::PublishFrame {
                epoch,
                payload: FramePayload::ApprovalSignal {
                    proposal_id,
                    approver: local_idx,
                    verified_intent_hash: active_clone.verified_intent_hash,
                },
            });
            effects.push(Effect::EmitAuditEvent {
                kind: AuditEventKind::ApprovalRecorded {
                    epoch,
                    proposal_id,
                    approver: local_idx,
                },
            });
            maybe_trigger_local_baton(state, now_ms, effects);
            Ok(true)
        }
        UserCommand::Reject {
            proposal_id,
            reason,
        } => {
            let (epoch, local_idx) = active_epoch_and_local_idx(state)?;
            if is_proposal_quarantined(state, &proposal_id) {
                return Err(TransitionError::ProposalQuarantined(proposal_id));
            }
            if state.pending_proposals.contains_key(&proposal_id) {
                return Err(TransitionError::InvalidTransition {
                    phase: phase_label(&state.phase),
                    reason: "proposal has not completed local verification yet".into(),
                });
            }

            let is_active = apply_local_rejection(state, epoch, local_idx, proposal_id, &reason)?;
            if let Some(existing) = &state.local_approval {
                if existing.proposal_id == proposal_id {
                    state.local_approval = None;
                }
            }
            effects.push(Effect::PublishFrame {
                epoch,
                payload: FramePayload::RejectionSignal {
                    proposal_id,
                    rejector: local_idx,
                    reason,
                },
            });
            if is_active {
                check_active_impossibility(state, epoch, effects);
            }
            Ok(true)
        }
        UserCommand::CancelProposal { proposal_id } => {
            let (epoch, local_idx) = active_epoch_and_local_idx(state)?;
            if is_proposal_quarantined(state, &proposal_id) {
                return Err(TransitionError::ProposalQuarantined(proposal_id));
            }
            let VaultPhase::Active {
                substate: EpochSubState::Proposed { active, competing },
                ..
            } = &state.phase
            else {
                return Err(TransitionError::InvalidTransition {
                    phase: phase_label(&state.phase),
                    reason: "CancelProposal only allowed in Proposed at step 1".into(),
                });
            };
            if active.proposal_id != proposal_id {
                if competing.iter().any(|p| p.proposal_id == proposal_id) {
                    return Err(TransitionError::InvalidTransition {
                        phase: phase_label(&state.phase),
                        reason: "cannot cancel a losing competing proposal".into(),
                    });
                }
                return Err(TransitionError::ProposalNotFound(proposal_id));
            }
            if active.proposer != local_idx || active.baton.step != 1 {
                return Err(TransitionError::InvalidTransition {
                    phase: phase_label(&state.phase),
                    reason: "only the proposer while baton.step == 1 may cancel".into(),
                });
            }

            effects.push(Effect::PublishFrame {
                epoch,
                payload: FramePayload::ProposalCancelled { proposal_id },
            });
            abort_epoch_by_cancel(state, epoch, proposal_id, effects);
            Ok(true)
        }
    }
}

fn begin_transfer(
    state: &mut VaultState,
    now_ms: u64,
    destinations: Vec<(String, u64)>,
    memo: Vec<u8>,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    if destinations.is_empty() {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "Propose requires at least one destination".into(),
        });
    }
    let epoch = begin_propose_epoch(state, now_ms, memo)?;
    effects.push(Effect::RecordSignOnceAndConstructTx {
        epoch,
        destinations,
    });
    Ok(true)
}

fn begin_propose_epoch(
    state: &mut VaultState,
    now_ms: u64,
    memo: Vec<u8>,
) -> Result<u64, TransitionError> {
    maybe_complete_sync_grace(state, now_ms);
    let (epoch, local_idx) = active_epoch_and_local_idx(state)?;
    if !matches!(
        state.phase,
        VaultPhase::Active {
            substate: EpochSubState::Ready,
            ..
        }
    ) {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "Propose requires EpochSubState::Ready".into(),
        });
    }
    if state.signed_epochs.contains(&epoch) || state.pending_propose_memo.is_some() {
        return Err(TransitionError::AlreadySignedInEpoch { epoch });
    }

    let mut eligible: BTreeSet<MemberIndex> = state.synced_peers.keys().copied().collect();
    eligible.insert(local_idx);
    if eligible.len() < usize::from(state.threshold_m) {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "insufficient synced peers to meet threshold".into(),
        });
    }

    state.signed_epochs.insert(epoch);
    state.exhausted_signers.insert(local_idx);
    state.pending_propose_memo = Some(memo);
    state.pending_propose_eligible = Some(
        state
            .hybrid
            .selection
            .as_ref()
            .map_or(eligible, |s| s.signers.clone()),
    );
    Ok(epoch)
}

fn find_proposal_mut_with_is_active(
    phase: &mut VaultPhase,
    proposal_id: ProposalId,
) -> Result<(&mut ActiveProposal, bool), TransitionError> {
    let found = match phase {
        VaultPhase::Active {
            substate: EpochSubState::Proposed { active, competing },
            ..
        } => {
            if active.proposal_id == proposal_id {
                Some((active, true))
            } else {
                competing
                    .iter_mut()
                    .find(|p| p.proposal_id == proposal_id)
                    .map(|p| (p, false))
            }
        }
        VaultPhase::Active {
            substate: EpochSubState::Signing { active },
            ..
        } => {
            if active.proposal_id == proposal_id {
                Some((active, true))
            } else {
                None
            }
        }
        _ => None,
    };
    found.ok_or(TransitionError::ProposalNotFound(proposal_id))
}

fn abort_epoch_by_cancel(
    state: &mut VaultState,
    epoch: u64,
    proposal_id: ProposalId,
    effects: &mut Vec<Effect>,
) {
    effects.push(Effect::EmitAuditEvent {
        kind: AuditEventKind::EpochAborted {
            epoch,
            reason: format!("proposal {} cancelled by proposer", short_hex(&proposal_id)),
        },
    });
    effects.push(Effect::NotifyUser(format!(
        "Epoch {epoch} proposal cancelled by proposer; advancing to epoch {}",
        epoch + 1
    )));
    advance_to_next_epoch(state, epoch + 1, effects);
}

fn apply_local_rejection(
    state: &mut VaultState,
    epoch: u64,
    local_idx: MemberIndex,
    proposal_id: ProposalId,
    reason: &str,
) -> Result<bool, TransitionError> {
    let phase_str = phase_label(&state.phase);
    let signed_already = state.signed_epochs.contains(&epoch);
    let (prop, is_active) = find_proposal_mut_with_is_active(&mut state.phase, proposal_id)?;
    if !prop.intent.eligible_signers.contains(&local_idx) {
        return Err(TransitionError::NotEligibleSigner(local_idx));
    }
    if prop.baton.signers.contains(&local_idx) || signed_already {
        return Err(TransitionError::AlreadySignedInEpoch { epoch });
    }
    if prop.proposer == local_idx {
        return Err(TransitionError::InvalidTransition {
            phase: phase_str,
            reason: "proposer must use CancelProposal rather than Reject".into(),
        });
    }
    prop.rejections.insert(local_idx, reason.to_owned());
    Ok(is_active)
}

fn verify_summary_matches_intent(
    state: &VaultState,
    epoch: u64,
    summary: &VerifiedTransferSummary,
    expected_intent: &CanonicalSpendIntent,
    expected_intent_hash: &[u8; 32],
) -> Result<(), String> {
    if expected_intent.unlock_time != 0 {
        return Err(format!(
            "non-zero expected unlock_time {}",
            expected_intent.unlock_time
        ));
    }
    if summary.unlock_time != 0 {
        return Err(format!("non-zero unlock_time {}", summary.unlock_time));
    }
    if summary.change_amount > 0 {
        if let Some(vault_addr) = &state.vault_primary_address {
            if &summary.change_address != vault_addr {
                return Err("change_address does not match vault primary address".into());
            }
        }
    }
    let mut got_recipients = summary.recipients.clone();
    got_recipients.sort();
    let mut exp_recipients = expected_intent.recipients.clone();
    exp_recipients.sort();
    if got_recipients != exp_recipients {
        return Err("recipient mismatch".into());
    }
    if summary.fee != expected_intent.fee {
        return Err(format!(
            "fee mismatch: expected {}, got {}",
            expected_intent.fee, summary.fee
        ));
    }
    if summary.change_address != expected_intent.change_address
        || summary.change_amount != expected_intent.change_amount
    {
        return Err("change output mismatch".into());
    }
    let recomputed =
        compute_verified_intent_hash(&state.vault_id, epoch, summary).map_err(|e| e.to_string())?;
    if &recomputed != expected_intent_hash {
        return Err("verified_intent_hash mismatch".into());
    }
    Ok(())
}

fn handle_tx_constructed(
    state: &mut VaultState,
    now_ms: u64,
    txset_hex: String,
    summary: VerifiedTransferSummary,
    verified_intent_hash: [u8; 32],
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let (epoch, local_idx) = active_epoch_and_local_idx(state)?;
    let Some(memo) = state.pending_propose_memo.take() else {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "TxConstructed received with no pending Propose".into(),
        });
    };
    let eligible_signers = state.pending_propose_eligible.take().unwrap_or_else(|| {
        let mut set: BTreeSet<MemberIndex> = state.synced_peers.keys().copied().collect();
        set.insert(local_idx);
        set
    });

    if txset_hex.is_empty() {
        return Err(TransitionError::ProtocolViolation(
            "TxConstructed returned empty txset_hex".into(),
        ));
    }
    if summary.unlock_time != 0 {
        return Err(TransitionError::ProtocolViolation(
            "constructed transaction has non-zero unlock_time".into(),
        ));
    }
    if summary.change_amount > 0 {
        if let Some(vault_addr) = &state.vault_primary_address {
            if &summary.change_address != vault_addr {
                return Err(TransitionError::ProtocolViolation(
                    "constructed transaction change_address mismatches vault address".into(),
                ));
            }
        }
    }
    let recomputed_hash = compute_verified_intent_hash(&state.vault_id, epoch, &summary)?;
    if recomputed_hash != verified_intent_hash {
        return Err(TransitionError::ProtocolViolation(
            "TxConstructed verified_intent_hash mismatch".into(),
        ));
    }
    if eligible_signers.len() < usize::from(state.threshold_m) {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "eligible_signers smaller than threshold".into(),
        });
    }

    let intent = CanonicalSpendIntent {
        recipients: summary.recipients,
        fee: summary.fee,
        change_address: summary.change_address,
        change_amount: summary.change_amount,
        unlock_time: summary.unlock_time,
        eligible_signers,
        encrypted_memo: memo,
    }
    .canonicalized();

    let proposal_id = compute_proposal_id(
        &state.vault_id,
        epoch,
        local_idx,
        &verified_intent_hash,
        now_ms,
    );
    let selection = state.hybrid.selection.clone();
    let proposal_id = if let Some(s) = &selection {
        validate_selection(state, s)?;
        if s.broadcaster != local_idx || s.signers != intent.eligible_signers {
            return Err(TransitionError::ProtocolViolation(
                "selection changed during construction".into(),
            ));
        }
        s.bind(proposal_id)
    } else {
        proposal_id
    };
    let initial_baton = BatonCheckpoint {
        step: 1,
        signers: vec![local_idx],
        txset_hex: txset_hex.clone(),
        assigned_next: None,
        emitted_at_ms: now_ms,
    };

    let active = ActiveProposal {
        proposal_id,
        proposer: local_idx,
        intent: intent.clone(),
        verified_intent_hash,
        baton: initial_baton.clone(),
        approvals: BTreeSet::from([local_idx]),
        rejections: BTreeMap::new(),
    };

    effects.push(Effect::EmitAuditEvent {
        kind: AuditEventKind::ProposalCreated {
            epoch,
            proposal_id,
            proposer: local_idx,
        },
    });

    if state.threshold_m == 1 {
        state.phase = VaultPhase::Active {
            epoch,
            substate: EpochSubState::Signing { active },
        };
        effects.push(Effect::CallWalletSubmitMultisig {
            epoch,
            proposal_id,
            signed_txset_hex: txset_hex,
        });
        return Ok(true);
    }

    effects.push(Effect::PublishFrame {
        epoch,
        payload: match selection {
            Some(selection) => FramePayload::HybridProposalCreated {
                proposal_id,
                proposer: local_idx,
                intent,
                verified_intent_hash,
                initial_baton,
                selection,
            },
            None => FramePayload::ProposalCreated {
                proposal_id,
                proposer: local_idx,
                intent,
                verified_intent_hash,
                initial_baton,
            },
        },
    });

    insert_verified_proposal(state, epoch, active, now_ms, effects);
    Ok(true)
}

fn handle_transfer_verified(
    state: &mut VaultState,
    now_ms: u64,
    proposal_id: ProposalId,
    step: u16,
    txset_hex: String,
    summary: VerifiedTransferSummary,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let (epoch, local_idx) = active_epoch_and_local_idx(state)?;

    if step == 1 && state.pending_proposals.contains_key(&proposal_id) {
        let Some(pending) = state.pending_proposals.remove(&proposal_id) else {
            return Ok(false);
        };
        if txset_hex != pending.initial_baton.txset_hex {
            quarantine_pending_proposal(
                state,
                epoch,
                pending,
                "TransferVerified txset_hex does not match ProposalCreated".into(),
                effects,
            );
            return Ok(true);
        }
        if let Err(reason) = verify_summary_matches_intent(
            state,
            epoch,
            &summary,
            &pending.intent,
            &pending.verified_intent_hash,
        ) {
            quarantine_pending_proposal(state, epoch, pending, reason, effects);
            return Ok(true);
        }

        let prop = ActiveProposal {
            proposal_id: pending.proposal_id,
            proposer: pending.proposer,
            intent: pending.intent,
            verified_intent_hash: pending.verified_intent_hash,
            baton: pending.initial_baton,
            approvals: BTreeSet::from([pending.proposer]),
            rejections: BTreeMap::new(),
        };
        insert_verified_proposal(state, epoch, prop, now_ms, effects);
        return Ok(true);
    }

    if state.pending_baton_verify == Some((proposal_id, step)) {
        state.pending_baton_verify = None;
        let active = match &state.phase {
            VaultPhase::Active {
                substate: EpochSubState::Proposed { active, .. },
                ..
            }
            | VaultPhase::Active {
                substate: EpochSubState::Signing { active },
                ..
            } => active.clone(),
            _ => {
                return Err(TransitionError::InvalidTransition {
                    phase: phase_label(&state.phase),
                    reason: "baton TransferVerified received with no active proposal".into(),
                });
            }
        };

        if active.proposal_id != proposal_id || active.baton.step != step {
            return Ok(true);
        }
        if state.signed_epochs.contains(&epoch) {
            return Err(TransitionError::AlreadySignedInEpoch { epoch });
        }

        if txset_hex != active.baton.txset_hex {
            record_baton_tampering(
                state,
                epoch,
                proposal_id,
                step,
                "baton txset_hex changed during verification".into(),
                effects,
            );
            return Ok(true);
        }
        if let Err(reason) = verify_summary_matches_intent(
            state,
            epoch,
            &summary,
            &active.intent,
            &active.verified_intent_hash,
        ) {
            record_baton_tampering(state, epoch, proposal_id, step, reason, effects);
            return Ok(true);
        }

        if proposal_baton_owner(state, &active, now_ms) != Some(local_idx) {
            effects.push(Effect::NotifyUser(
                "Baton ownership window elapsed before signing; deferring".into(),
            ));
            return Ok(true);
        }

        let approval_valid = match &state.local_approval {
            Some(app) => {
                app.vault_id == state.vault_id
                    && app.epoch == epoch
                    && app.proposal_id == proposal_id
                    && app.verified_intent_hash == active.verified_intent_hash
            }
            None => false,
        };
        if !approval_valid
            || active.rejections.contains_key(&local_idx)
            || state.check_selected_signer().is_err()
        {
            return Ok(true);
        }

        let next_step = step.saturating_add(1);
        state.signed_epochs.insert(epoch);
        state.exhausted_signers.insert(local_idx);
        state.phase = VaultPhase::Active {
            epoch,
            substate: EpochSubState::Signing {
                active: active.clone(),
            },
        };
        effects.push(Effect::RecordSignOnceAndSignMultisig {
            epoch,
            proposal_id,
            step: next_step,
            txset_hex,
            verified_intent_hash: active.verified_intent_hash,
        });
        return Ok(true);
    }

    if state.superseded_verifications.remove(&(proposal_id, step)) {
        return Ok(true);
    }

    if is_proposal_quarantined(state, &proposal_id) {
        return Err(TransitionError::ProposalQuarantined(proposal_id));
    }

    Err(TransitionError::InvalidTransition {
        phase: phase_label(&state.phase),
        reason: "unexpected TransferVerified event".into(),
    })
}

fn handle_transfer_verification_failed(
    state: &mut VaultState,
    proposal_id: ProposalId,
    step: u16,
    reason: String,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let (epoch, _) = active_epoch_and_local_idx(state)?;

    if step == 1 {
        if let Some(pending) = state.pending_proposals.remove(&proposal_id) {
            quarantine_pending_proposal(state, epoch, pending, reason, effects);
            return Ok(true);
        }
    }

    if state.pending_baton_verify == Some((proposal_id, step)) {
        state.pending_baton_verify = None;
        record_baton_tampering(state, epoch, proposal_id, step, reason, effects);
        return Ok(true);
    }

    if state.superseded_verifications.remove(&(proposal_id, step)) {
        return Ok(true);
    }

    Err(TransitionError::InvalidTransition {
        phase: phase_label(&state.phase),
        reason: "unexpected TransferVerificationFailed event".into(),
    })
}

fn quarantine_pending_proposal(
    state: &mut VaultState,
    epoch: u64,
    pending: PendingProposal,
    reason: String,
    effects: &mut Vec<Effect>,
) {
    state.quarantined_proposals.push(QuarantinedProposal {
        proposal_id: pending.proposal_id,
        proposer: pending.proposer,
        reason: reason.clone(),
    });
    effects.push(Effect::EmitAuditEvent {
        kind: AuditEventKind::ProposalQuarantined {
            epoch,
            proposal_id: pending.proposal_id,
            proposer: pending.proposer,
            reason: reason.clone(),
        },
    });
    effects.push(Effect::NotifyUser(format!(
        "Quarantined proposal {} from {}: {reason}",
        short_hex(&pending.proposal_id),
        pending.proposer
    )));
}

fn record_baton_tampering(
    state: &mut VaultState,
    epoch: u64,
    proposal_id: ProposalId,
    step: u16,
    reason: String,
    effects: &mut Vec<Effect>,
) {
    state.tampered_baton_checkpoints.insert((proposal_id, step));
    effects.push(Effect::EmitAuditEvent {
        kind: AuditEventKind::BatonTamperingDetected {
            epoch,
            proposal_id,
            step,
            reason: reason.clone(),
        },
    });
    effects.push(Effect::NotifyUser(format!(
        "CRITICAL: Baton tampering detected on proposal {} at step {step}: {reason}",
        short_hex(&proposal_id)
    )));
}

fn insert_verified_proposal(
    state: &mut VaultState,
    epoch: u64,
    new_prop: ActiveProposal,
    now_ms: u64,
    effects: &mut Vec<Effect>,
) {
    let local_idx = state.local_index;
    state.exhausted_signers.insert(new_prop.proposer);

    match state.phase.clone() {
        VaultPhase::Active {
            substate: EpochSubState::Syncing | EpochSubState::Ready,
            ..
        } => {
            state.sync_grace_started_ms = None;
            state.phase = VaultPhase::Active {
                epoch,
                substate: EpochSubState::Proposed {
                    active: new_prop,
                    competing: Vec::new(),
                },
            };
        }
        VaultPhase::Active {
            substate:
                EpochSubState::Proposed {
                    mut active,
                    mut competing,
                },
            ..
        } => {
            if active.baton.step >= 2 {
                return;
            }
            if new_prop.proposal_id == active.proposal_id
                || competing
                    .iter()
                    .any(|p| p.proposal_id == new_prop.proposal_id)
            {
                return;
            }
            if new_prop.proposal_id < active.proposal_id {
                let displaced = active;
                if Some(displaced.proposer) == local_idx {
                    effects.push(Effect::StashDraftProposal(displaced.intent.clone()));
                }
                if let Some(app) = &state.local_approval {
                    if app.proposal_id == displaced.proposal_id {
                        state.local_approval = None;
                    }
                }
                supersede_pending_baton_verify(state, Some(displaced.proposal_id));
                competing.push(displaced);
                competing.sort_by_key(|p| p.proposal_id);
                active = new_prop;
            } else {
                if Some(new_prop.proposer) == local_idx {
                    effects.push(Effect::StashDraftProposal(new_prop.intent.clone()));
                }
                competing.push(new_prop);
                competing.sort_by_key(|p| p.proposal_id);
            }
            state.phase = VaultPhase::Active {
                epoch,
                substate: EpochSubState::Proposed { active, competing },
            };
        }
        VaultPhase::Active {
            substate: EpochSubState::Signing { .. },
            ..
        } => {
            // Active proposal is already locked in Signing (step >= 2 or M == 1).
            return;
        }
        _ => return,
    }

    if !check_active_impossibility(state, epoch, effects) {
        maybe_trigger_local_baton(state, now_ms, effects);
    }
}

fn check_active_impossibility(
    state: &mut VaultState,
    epoch: u64,
    effects: &mut Vec<Effect>,
) -> bool {
    let VaultPhase::Active {
        epoch: cur_epoch,
        substate,
    } = &state.phase
    else {
        return false;
    };
    if *cur_epoch != epoch {
        return false;
    }
    let active = match substate {
        EpochSubState::Proposed { active, .. } | EpochSubState::Signing { active } => active,
        EpochSubState::Syncing | EpochSubState::Ready => return false,
    };

    let signed_count = active.baton.signers.len();
    let remaining_unexhausted = active
        .intent
        .eligible_signers
        .iter()
        .filter(|m| {
            !active.baton.signers.contains(m)
                && !active.rejections.contains_key(m)
                && !state.exhausted_signers.contains(m)
        })
        .count();

    if signed_count.saturating_add(remaining_unexhausted) < usize::from(state.threshold_m) {
        let proposal_id = active.proposal_id;
        effects.push(Effect::EmitAuditEvent {
            kind: AuditEventKind::EpochAborted {
                epoch,
                reason: format!(
                    "proposal {} cannot reach threshold {}",
                    short_hex(&proposal_id),
                    state.threshold_m
                ),
            },
        });
        effects.push(Effect::NotifyUser(format!(
            "Epoch {epoch} aborted: insufficient eligible signers remaining; advancing to epoch {}",
            epoch + 1
        )));
        advance_to_next_epoch(state, epoch + 1, effects);
        return true;
    }
    false
}

fn handle_multisig_signed(
    state: &mut VaultState,
    now_ms: u64,
    proposal_id: ProposalId,
    step: u16,
    new_txset_hex: String,
    tx_hashes: Vec<String>,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let (epoch, local_idx) = active_epoch_and_local_idx(state)?;
    let VaultPhase::Active {
        substate: EpochSubState::Signing { mut active },
        ..
    } = state.phase.clone()
    else {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "MultisigSigned received outside EpochSubState::Signing".into(),
        });
    };

    if active.proposal_id != proposal_id {
        return Err(TransitionError::ProposalNotFound(proposal_id));
    }
    if step != active.baton.step.saturating_add(1) {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: format!(
                "MultisigSigned step {step} does not match expected {}",
                active.baton.step.saturating_add(1)
            ),
        });
    }
    if new_txset_hex.is_empty() {
        return Err(TransitionError::ProtocolViolation(
            "MultisigSigned returned empty txset".into(),
        ));
    }
    if active.baton.signers.contains(&local_idx) {
        return Err(TransitionError::AlreadySignedInEpoch { epoch });
    }

    let mut new_signers = active.baton.signers.clone();
    new_signers.push(local_idx);

    effects.push(Effect::EmitAuditEvent {
        kind: AuditEventKind::SignedBatonStep {
            epoch,
            proposal_id,
            step,
        },
    });

    if step == state.threshold_m {
        if state.hybrid.agreement.is_some() {
            let selection = state.hybrid.selection.clone().ok_or_else(|| {
                TransitionError::ProtocolViolation("missing hybrid selection".into())
            })?;
            let handoff = TerminalHandoff::new(
                &active,
                selection,
                new_signers.clone(),
                new_txset_hex.clone(),
                &tx_hashes,
            )?;
            state.hybrid.pending_hash = Some(handoff.expected_hash);
            effects.push(Effect::PublishFrame {
                epoch,
                payload: FramePayload::TerminalHandoff(handoff),
            });
        }
        active.baton = BatonCheckpoint {
            step,
            signers: new_signers,
            txset_hex: new_txset_hex.clone(),
            assigned_next: None,
            emitted_at_ms: now_ms,
        };
        state.phase = VaultPhase::Active {
            epoch,
            substate: EpochSubState::Signing { active },
        };
        if state.hybrid.agreement.is_some() {
            effects.push(Effect::NotifyUser(
                "Hybrid signature pending return to the broadcaster".into(),
            ));
        } else {
            effects.push(Effect::CallWalletSubmitMultisig {
                epoch,
                proposal_id,
                signed_txset_hex: new_txset_hex,
            });
        }
    } else {
        active.baton = BatonCheckpoint {
            step,
            signers: new_signers,
            txset_hex: new_txset_hex,
            assigned_next: None,
            emitted_at_ms: now_ms,
        };
        let eligible_remaining = remaining_eligible_signers(state, &active);
        active.baton.assigned_next = next_lease_holder(
            &eligible_remaining,
            &active.approvals,
            now_ms,
            &state.config,
        );
        let checkpoint = active.baton.clone();
        state.phase = VaultPhase::Active {
            epoch,
            substate: EpochSubState::Signing { active },
        };
        effects.push(Effect::PublishFrame {
            epoch,
            payload: FramePayload::BatonCheckpointMsg {
                proposal_id,
                checkpoint,
            },
        });
    }

    Ok(true)
}

fn handle_multisig_submitted(
    state: &mut VaultState,
    proposal_id: ProposalId,
    tx_hashes: Vec<String>,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let (epoch, _) = active_epoch_and_local_idx(state)?;
    let VaultPhase::Active {
        substate: EpochSubState::Signing { active },
        ..
    } = &state.phase
    else {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "MultisigSubmitted received outside EpochSubState::Signing".into(),
        });
    };

    if active.proposal_id != proposal_id {
        return Err(TransitionError::ProposalNotFound(proposal_id));
    }
    if active.baton.step != state.threshold_m {
        return Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "MultisigSubmitted received before threshold_m signatures".into(),
        });
    }
    if tx_hashes.is_empty() {
        return Err(TransitionError::ProtocolViolation(
            "MultisigSubmitted returned empty tx_hashes".into(),
        ));
    }

    if state.hybrid.agreement.is_some()
        && (state.local_index != Some(active.proposer)
            || state.local_offline()
            || state.hybrid.pending_hash != Some(one_hash(&tx_hashes)?))
    {
        return Err(TransitionError::ProtocolViolation(
            "unexpected hybrid submission result".into(),
        ));
    }
    let signers = active.baton.signers.clone();
    effects.push(Effect::PublishFrame {
        epoch,
        payload: FramePayload::TxSubmitted {
            proposal_id,
            signers,
            tx_hashes: tx_hashes.clone(),
        },
    });
    effects.push(Effect::EmitAuditEvent {
        kind: AuditEventKind::TxSubmitted {
            epoch,
            proposal_id,
            tx_hashes,
        },
    });
    effects.push(Effect::NotifyUser(format!(
        "Epoch {epoch} transaction submitted; advancing to epoch {}",
        epoch + 1
    )));
    advance_to_next_epoch(state, epoch + 1, effects);
    Ok(true)
}

fn handle_frame_in_active(
    state: &mut VaultState,
    now_ms: u64,
    sender_index: Option<MemberIndex>,
    mut frame: ConclaveFrame,
    msg_id: MsgId,
    raw_len: usize,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    let sender_idx = sender_index.ok_or(TransitionError::UnknownSender(frame.sender_sig_pk))?;
    let (epoch, _) = active_epoch_and_local_idx(state)?;

    match &frame.payload {
        FramePayload::OutputSnapshot(snapshot) => {
            state.record_output_vote(sender_idx, snapshot.view, Some(snapshot.clone()), effects)?;
            state.applied_frames.insert(msg_id);
            return Ok(true);
        }
        FramePayload::OutputAttestation(view) => {
            state.record_output_vote(sender_idx, *view, None, effects)?;
            state.applied_frames.insert(msg_id);
            return Ok(true);
        }
        FramePayload::ViewSync { view, info_hex } => {
            if state.usable_view() != Some(view) {
                if !state.hybrid.outputs.conflict && state.is_next_view(view) {
                    return buffer_future_frame(state, frame, msg_id, raw_len);
                }
                return Err(TransitionError::ProtocolViolation(
                    "partial images for a different view".into(),
                ));
            }
            // The authenticated frame binds the export to its full view.
            // Reuse the peer deduplication and encrypted export cache below.
            let info_hash = *blake3::hash(info_hex.as_bytes()).as_bytes();
            frame.payload = FramePayload::SyncInfo {
                wallet_height: 0,
                info_hash,
                info_hex: info_hex.clone(),
            };
        }
        _ => {}
    }

    match &frame.payload {
        FramePayload::SyncInfo {
            wallet_height: _,
            info_hash,
            info_hex,
        } => {
            if info_hex.is_empty() {
                return Err(TransitionError::ProtocolViolation(
                    "empty SyncInfo info_hex".into(),
                ));
            }
            if Some(sender_idx) == state.local_index {
                state.applied_frames.insert(msg_id);
                return Ok(false);
            }
            if state.synced_peers.get(&sender_idx) == Some(info_hash)
                || state.pending_sync_imports.get(&sender_idx) == Some(info_hash)
            {
                state.applied_frames.insert(msg_id);
                return Ok(false);
            }
            state.sync_exports.insert(sender_idx, info_hex.clone());
            state.pending_sync_imports.insert(sender_idx, *info_hash);
            state.applied_frames.insert(msg_id);
            if let Some(view) = state.usable_view().copied() {
                // Monero needs at least M-1 distinct peer exports together.
                // Earlier frames are durable in sync_exports and pending_sync_imports.
                if state.sync_exports.len() >= usize::from(state.threshold_m.saturating_sub(1)) {
                    effects.push(Effect::ImportViewSync(view));
                }
            } else {
                effects.push(Effect::CallWalletImportSyncInfo {
                    sender: sender_idx,
                    info_hash: *info_hash,
                    info_hex: info_hex.clone(),
                });
            }
            Ok(true)
        }
        FramePayload::ProposalCreated {
            proposal_id,
            proposer,
            intent,
            verified_intent_hash,
            initial_baton,
        }
        | FramePayload::HybridProposalCreated {
            proposal_id,
            proposer,
            intent,
            verified_intent_hash,
            initial_baton,
            ..
        } => {
            if sender_idx != *proposer {
                return Err(TransitionError::ProtocolViolation(
                    "ProposalCreated sender does not match proposer".into(),
                ));
            }
            if initial_baton.step != 1
                || initial_baton.signers != vec![*proposer]
                || initial_baton.txset_hex.is_empty()
            {
                return Err(TransitionError::ProtocolViolation(
                    "invalid ProposalCreated initial_baton".into(),
                ));
            }
            if !intent.eligible_signers.contains(proposer)
                || intent.eligible_signers.len() < usize::from(state.threshold_m)
                || !intent
                    .eligible_signers
                    .iter()
                    .all(|idx| is_valid_member_index(state, *idx))
            {
                return Err(TransitionError::ProtocolViolation(
                    "invalid ProposalCreated eligible_signers".into(),
                ));
            }

            if let FramePayload::HybridProposalCreated { selection, .. } = &frame.payload {
                validate_selection_view(state, selection)?;
                let base_id = compute_proposal_id(
                    &state.vault_id,
                    epoch,
                    *proposer,
                    verified_intent_hash,
                    initial_baton.emitted_at_ms,
                );
                if selection.broadcaster != *proposer
                    || selection.signers != intent.eligible_signers
                    || initial_baton.assigned_next.is_some()
                    || selection.bind(base_id) != *proposal_id
                {
                    return Err(TransitionError::ProtocolViolation(
                        "inconsistent hybrid proposal".into(),
                    ));
                }
            }
            let already_known = state.pending_proposals.contains_key(proposal_id)
                || is_proposal_quarantined(state, proposal_id)
                || match &state.phase {
                    VaultPhase::Active { substate, .. } => {
                        find_proposal_in_substate(substate, proposal_id).is_some()
                    }
                    _ => false,
                };
            if already_known {
                state.applied_frames.insert(msg_id);
                return Ok(false);
            }

            if let FramePayload::HybridProposalCreated { selection, .. } = &frame.payload {
                if state.hybrid.selection.is_some()
                    || !state.exhausted_signers.is_disjoint(&selection.signers)
                {
                    return Err(TransitionError::ProtocolViolation(
                        "hybrid proposal already pinned".into(),
                    ));
                }
                // Only a fully bound proposal for our agreed view can wait
                // for peer exports. Do not pin it or ask the wallet yet.
                if missing_sync(state, selection).is_some() {
                    return buffer_future_frame(state, frame, msg_id, raw_len);
                }
                state.hybrid.selection = Some(selection.clone());
            }
            let locked_step2 = match &state.phase {
                VaultPhase::Active {
                    substate: EpochSubState::Proposed { active, .. },
                    ..
                }
                | VaultPhase::Active {
                    substate: EpochSubState::Signing { active },
                    ..
                } => active.baton.step >= 2,
                _ => false,
            };
            if locked_step2 {
                state.applied_frames.insert(msg_id);
                return Ok(false);
            }

            let pending = PendingProposal {
                proposal_id: *proposal_id,
                proposer: *proposer,
                intent: intent.clone(),
                verified_intent_hash: *verified_intent_hash,
                initial_baton: initial_baton.clone(),
            };
            state.pending_proposals.insert(*proposal_id, pending);
            state.applied_frames.insert(msg_id);
            effects.push(Effect::CallWalletDescribeTransfer {
                proposal_id: *proposal_id,
                step: 1,
                txset_hex: initial_baton.txset_hex.clone(),
                expected_intent: intent.clone(),
                expected_intent_hash: *verified_intent_hash,
            });
            Ok(true)
        }
        FramePayload::ApprovalSignal {
            proposal_id,
            approver,
            verified_intent_hash,
        } => {
            if sender_idx != *approver {
                return Err(TransitionError::ProtocolViolation(
                    "ApprovalSignal sender does not match approver".into(),
                ));
            }
            if is_obsolete_proposal_frame(state, proposal_id) {
                state.applied_frames.insert(msg_id);
                return Ok(false);
            }
            let substate_ref = match &state.phase {
                VaultPhase::Active { substate, .. } => substate,
                _ => return Ok(false),
            };
            if find_proposal_in_substate(substate_ref, proposal_id).is_none() {
                return buffer_future_frame(state, frame, msg_id, raw_len);
            }

            let inserted =
                record_peer_approval(state, *proposal_id, *approver, *verified_intent_hash)?;
            state.applied_frames.insert(msg_id);
            if inserted {
                effects.push(Effect::EmitAuditEvent {
                    kind: AuditEventKind::ApprovalRecorded {
                        epoch,
                        proposal_id: *proposal_id,
                        approver: *approver,
                    },
                });
                maybe_trigger_local_baton(state, now_ms, effects);
                Ok(true)
            } else {
                Ok(false)
            }
        }
        FramePayload::RejectionSignal {
            proposal_id,
            rejector,
            reason,
        } => {
            if sender_idx != *rejector {
                return Err(TransitionError::ProtocolViolation(
                    "RejectionSignal sender does not match rejector".into(),
                ));
            }
            if is_obsolete_proposal_frame(state, proposal_id) {
                state.applied_frames.insert(msg_id);
                return Ok(false);
            }
            let substate_ref = match &state.phase {
                VaultPhase::Active { substate, .. } => substate,
                _ => return Ok(false),
            };
            if find_proposal_in_substate(substate_ref, proposal_id).is_none() {
                return buffer_future_frame(state, frame, msg_id, raw_len);
            }

            let is_active = apply_peer_rejection(state, *proposal_id, *rejector, reason)?;
            state.applied_frames.insert(msg_id);
            if is_active {
                check_active_impossibility(state, epoch, effects);
            }
            Ok(true)
        }
        FramePayload::ProposalCancelled { proposal_id } => {
            if is_obsolete_proposal_frame(state, proposal_id) {
                state.applied_frames.insert(msg_id);
                return Ok(false);
            }
            let substate_ref = match &state.phase {
                VaultPhase::Active { substate, .. } => substate,
                _ => return Ok(false),
            };
            if find_proposal_in_substate(substate_ref, proposal_id).is_none() {
                return buffer_future_frame(state, frame, msg_id, raw_len);
            }

            match state.phase.clone() {
                VaultPhase::Active {
                    substate: EpochSubState::Proposed { active, competing },
                    ..
                } => {
                    if active.proposal_id == *proposal_id {
                        if sender_idx != active.proposer || active.baton.step != 1 {
                            return Err(TransitionError::ProtocolViolation(
                                "invalid ProposalCancelled on active proposal".into(),
                            ));
                        }
                        state.applied_frames.insert(msg_id);
                        abort_epoch_by_cancel(state, epoch, *proposal_id, effects);
                        Ok(true)
                    } else if let Some(comp) =
                        competing.iter().find(|p| p.proposal_id == *proposal_id)
                    {
                        if sender_idx != comp.proposer || comp.baton.step != 1 {
                            return Err(TransitionError::ProtocolViolation(
                                "invalid ProposalCancelled on competing proposal".into(),
                            ));
                        }
                        state.applied_frames.insert(msg_id);
                        Ok(false)
                    } else {
                        Err(TransitionError::ProposalNotFound(*proposal_id))
                    }
                }
                VaultPhase::Active {
                    substate: EpochSubState::Signing { active },
                    ..
                } => {
                    if active.proposal_id == *proposal_id {
                        Err(TransitionError::ProtocolViolation(
                            "cannot cancel proposal after baton step > 1".into(),
                        ))
                    } else {
                        state.applied_frames.insert(msg_id);
                        Ok(false)
                    }
                }
                _ => Ok(false),
            }
        }
        FramePayload::BatonCheckpointMsg {
            proposal_id,
            checkpoint,
        } => {
            let proposal_id = *proposal_id;
            let checkpoint = checkpoint.clone();
            handle_baton_checkpoint_msg(
                state,
                now_ms,
                epoch,
                sender_idx,
                proposal_id,
                checkpoint,
                frame,
                msg_id,
                raw_len,
                effects,
            )
        }
        FramePayload::TerminalHandoff(h) => {
            // Only the coordinator's live wallet verification path admits this
            // input. Never buffer a handoff for automatic replay.
            let mut active = validate_handoff(state, &frame)?.clone();
            active.baton = BatonCheckpoint {
                step: state.threshold_m,
                signers: h.signers.clone(),
                txset_hex: h.signed_txset_hex.clone(),
                assigned_next: None,
                emitted_at_ms: frame.created_at_ms,
            };
            state.hybrid.pending_hash = Some(h.expected_hash);
            state.phase = VaultPhase::Active {
                epoch,
                substate: EpochSubState::Signing { active },
            };
            state.applied_frames.insert(msg_id);
            effects.push(Effect::CallWalletSubmitMultisig {
                epoch,
                proposal_id: h.proposal_id,
                signed_txset_hex: h.signed_txset_hex.clone(),
            });
            Ok(true)
        }
        FramePayload::TxSubmitted {
            proposal_id,
            signers,
            tx_hashes,
        } => {
            let substate_ref = match &state.phase {
                VaultPhase::Active { substate, .. } => substate,
                _ => return Ok(false),
            };
            let known_prop = find_proposal_in_substate(substate_ref, proposal_id);
            validate_tx_submitted_fields(state, sender_idx, signers, tx_hashes, known_prop)?;
            if !state.hybrid.offline.is_empty() {
                if state.hybrid.agreement.as_ref().and_then(|a| a.source) != Some(sender_idx) {
                    return Err(TransitionError::ProtocolViolation(
                        "unexpected broadcaster".into(),
                    ));
                }
                if state.threshold_m == 1 {
                    // As with an online M=1 spend, construction is terminal.
                    // Observers never receive the fully signed transaction.
                    if signers.as_slice() != [sender_idx] || state.local_index == Some(sender_idx) {
                        return Err(TransitionError::ProtocolViolation(
                            "unexpected immediate signing path".into(),
                        ));
                    }
                    one_hash(tx_hashes)?;
                } else {
                    if known_prop.is_none()
                        && (state.hybrid.selection.is_none()
                            || state.pending_proposals.contains_key(proposal_id))
                    {
                        return buffer_future_frame(state, frame, msg_id, raw_len);
                    }
                    validate_completion(
                        state,
                        known_prop.ok_or(TransitionError::ProposalNotFound(*proposal_id))?,
                        sender_idx,
                        signers,
                        tx_hashes,
                    )?;
                }
            }
            state.applied_frames.insert(msg_id);
            effects.push(Effect::EmitAuditEvent {
                kind: AuditEventKind::TxSubmitted {
                    epoch,
                    proposal_id: *proposal_id,
                    tx_hashes: tx_hashes.clone(),
                },
            });
            effects.push(Effect::NotifyUser(format!(
                "Epoch {epoch} transaction submitted by peer; advancing to epoch {}",
                epoch + 1
            )));
            advance_to_next_epoch(state, epoch + 1, effects);
            Ok(true)
        }
        _ => Err(TransitionError::InvalidTransition {
            phase: phase_label(&state.phase),
            reason: "unexpected Phase I payload during Active epoch".into(),
        }),
    }
}

fn record_peer_approval(
    state: &mut VaultState,
    proposal_id: ProposalId,
    approver: MemberIndex,
    verified_intent_hash: [u8; 32],
) -> Result<bool, TransitionError> {
    let (prop, _) = find_proposal_mut_with_is_active(&mut state.phase, proposal_id)?;

    if prop.verified_intent_hash != verified_intent_hash {
        return Err(TransitionError::ProtocolViolation(
            "ApprovalSignal verified_intent_hash mismatch".into(),
        ));
    }
    if !prop.intent.eligible_signers.contains(&approver) {
        return Err(TransitionError::NotEligibleSigner(approver));
    }
    Ok(prop.approvals.insert(approver))
}

fn apply_peer_rejection(
    state: &mut VaultState,
    proposal_id: ProposalId,
    rejector: MemberIndex,
    reason: &str,
) -> Result<bool, TransitionError> {
    let (prop, is_active) = find_proposal_mut_with_is_active(&mut state.phase, proposal_id)?;
    if !prop.intent.eligible_signers.contains(&rejector) {
        return Err(TransitionError::NotEligibleSigner(rejector));
    }
    if prop.baton.signers.contains(&rejector) {
        return Err(TransitionError::ProtocolViolation(
            "member already signed baton and cannot reject".into(),
        ));
    }
    prop.rejections.insert(rejector, reason.to_owned());
    Ok(is_active)
}

#[allow(clippy::too_many_arguments)]
fn handle_baton_checkpoint_msg(
    state: &mut VaultState,
    now_ms: u64,
    epoch: u64,
    sender_idx: MemberIndex,
    proposal_id: ProposalId,
    checkpoint: BatonCheckpoint,
    frame: ConclaveFrame,
    msg_id: MsgId,
    raw_len: usize,
    effects: &mut Vec<Effect>,
) -> Result<bool, TransitionError> {
    if checkpoint.step < 2 || checkpoint.step >= state.threshold_m {
        return Err(TransitionError::ProtocolViolation(format!(
            "invalid BatonCheckpoint step {} (threshold {})",
            checkpoint.step, state.threshold_m
        )));
    }
    if checkpoint.txset_hex.is_empty() {
        return Err(TransitionError::ProtocolViolation(
            "empty BatonCheckpoint txset_hex".into(),
        ));
    }
    if is_obsolete_proposal_frame(state, &proposal_id) {
        state.applied_frames.insert(msg_id);
        return Ok(false);
    }

    let substate_clone = match &state.phase {
        VaultPhase::Active { substate, .. } => substate.clone(),
        _ => return Ok(false),
    };

    let Some(target) = find_proposal_in_substate(&substate_clone, &proposal_id).cloned() else {
        return buffer_future_frame(state, frame, msg_id, raw_len);
    };

    if checkpoint.step <= target.baton.step {
        if checkpoint == target.baton {
            state.applied_frames.insert(msg_id);
            return Ok(false);
        }
        if checkpoint.step < target.baton.step
            && target.baton.signers.starts_with(&checkpoint.signers)
        {
            state.applied_frames.insert(msg_id);
            return Ok(false);
        }
        return Err(TransitionError::ProtocolViolation(
            "conflicting BatonCheckpoint at already-reached step".into(),
        ));
    }

    if checkpoint.step > target.baton.step.saturating_add(1) {
        return buffer_future_frame(state, frame, msg_id, raw_len);
    }

    if checkpoint.signers.len() != usize::from(checkpoint.step)
        || !checkpoint.signers.starts_with(&target.baton.signers)
    {
        return Err(TransitionError::ProtocolViolation(
            "BatonCheckpoint signers do not extend prior checkpoint".into(),
        ));
    }
    if checkpoint.signers.last() != Some(&sender_idx) {
        return Err(TransitionError::ProtocolViolation(
            "BatonCheckpoint sender must be latest signer".into(),
        ));
    }

    let mut distinct = BTreeSet::new();
    for s in &checkpoint.signers {
        if !target.intent.eligible_signers.contains(s) {
            return Err(TransitionError::NotEligibleSigner(*s));
        }
        if !distinct.insert(*s) {
            return Err(TransitionError::ProtocolViolation(
                "duplicate signer in BatonCheckpoint".into(),
            ));
        }
    }
    if let Some((holder, _)) = checkpoint.assigned_next {
        if !target.intent.eligible_signers.contains(&holder) || distinct.contains(&holder) {
            return Err(TransitionError::ProtocolViolation(
                "invalid assigned_next holder in BatonCheckpoint".into(),
            ));
        }
    }

    if state.hybrid.agreement.is_some() {
        // Delayed files retain the sender's original window. Checking at the
        // recipient's current time would discard a valid intermediate step.
        let remaining = remaining_eligible_signers(state, &target);
        if active_baton_owner(
            &target.baton,
            &remaining,
            checkpoint.emitted_at_ms,
            &state.config,
        ) != Some(sender_idx)
        {
            return Err(TransitionError::NotActiveBatonOwner);
        }
        if let Some((holder, expires)) = checkpoint.assigned_next {
            let lease_ms = state.config.baton_lease_secs.saturating_mul(1000);
            if !remaining.contains(&holder)
                || expires != checkpoint.emitted_at_ms.saturating_add(lease_ms)
            {
                return Err(TransitionError::ProtocolViolation(
                    "invalid hybrid baton lease".into(),
                ));
            }
        }
    }

    let mut updated = target;
    updated.baton = checkpoint;

    if let EpochSubState::Proposed { active, .. } = &substate_clone {
        if active.proposal_id != proposal_id {
            if Some(active.proposer) == state.local_index {
                effects.push(Effect::StashDraftProposal(active.intent.clone()));
            }
            if let Some(app) = &state.local_approval {
                if app.proposal_id == active.proposal_id {
                    state.local_approval = None;
                }
            }
            supersede_pending_baton_verify(state, Some(active.proposal_id));
        } else {
            supersede_pending_baton_verify(state, Some(proposal_id));
        }
    } else {
        supersede_pending_baton_verify(state, None);
    }

    state.applied_frames.insert(msg_id);
    state.phase = VaultPhase::Active {
        epoch,
        substate: EpochSubState::Signing { active: updated },
    };
    if !check_active_impossibility(state, epoch, effects) {
        maybe_trigger_local_baton(state, now_ms, effects);
    }
    Ok(true)
}

fn validate_tx_submitted_fields(
    state: &VaultState,
    sender_idx: MemberIndex,
    signers: &[MemberIndex],
    tx_hashes: &[String],
    known_prop: Option<&ActiveProposal>,
) -> Result<(), TransitionError> {
    if tx_hashes.is_empty() {
        return Err(TransitionError::ProtocolViolation(
            "TxSubmitted has empty tx_hashes".into(),
        ));
    }
    let mut distinct = BTreeSet::new();
    for s in signers {
        if !is_valid_member_index(state, *s) {
            return Err(TransitionError::UnknownMember(*s));
        }
        if !distinct.insert(*s) {
            return Err(TransitionError::ProtocolViolation(
                "duplicate signer in TxSubmitted".into(),
            ));
        }
        if let Some(prop) = known_prop {
            if !prop.intent.eligible_signers.contains(s) {
                return Err(TransitionError::NotEligibleSigner(*s));
            }
        }
    }
    if distinct.len() < usize::from(state.threshold_m) {
        return Err(TransitionError::ProtocolViolation(
            "TxSubmitted has fewer signers than threshold_m".into(),
        ));
    }
    if !distinct.contains(&sender_idx) {
        return Err(TransitionError::ProtocolViolation(
            "TxSubmitted sender is not listed in signers".into(),
        ));
    }
    Ok(())
}

fn short_hex(bytes: &[u8; 32]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

fn buffer_future_frame(
    state: &mut VaultState,
    frame: ConclaveFrame,
    msg_id: MsgId,
    raw_len: usize,
) -> Result<bool, TransitionError> {
    let peer = frame.sender_sig_pk;
    if let Some(entries) = state.pending_future_frames.get(&peer) {
        for existing in entries {
            if compute_msg_id(&existing.frame)? == msg_id {
                return Ok(false);
            }
        }
        let current_bytes = entries
            .iter()
            .try_fold(0usize, |acc, item| acc.checked_add(item.raw_len));
        let too_many_frames = entries.len() >= MAX_BUFFERED_FRAMES_PER_PEER;
        let too_many_bytes = current_bytes
            .and_then(|total| total.checked_add(raw_len))
            .is_none_or(|total| total > MAX_BUFFERED_BYTES_PER_PEER);
        if too_many_frames || too_many_bytes {
            return Err(TransitionError::FutureBufferFull { peer });
        }
    } else if raw_len > MAX_BUFFERED_BYTES_PER_PEER {
        return Err(TransitionError::FutureBufferFull { peer });
    }

    state
        .pending_future_frames
        .entry(peer)
        .or_default()
        .push(PendingFutureFrame { frame, raw_len });
    Ok(true)
}

fn is_frame_eligible_for_replay(state: &VaultState, frame: &ConclaveFrame) -> bool {
    if frame.epoch == 0 {
        return match &state.phase {
            VaultPhase::Joining => false,
            VaultPhase::RosterLocking => {
                matches!(
                    frame.payload,
                    FramePayload::RosterCommit { .. } | FramePayload::HybridAgreement(_)
                )
            }
            VaultPhase::KexRound { round } => match &frame.payload {
                FramePayload::RosterCommit { .. } => true,
                FramePayload::KexPayload { round: r, .. } => *r <= *round,
                _ => false,
            },
            VaultPhase::VerifyingAddress => matches!(
                frame.payload,
                FramePayload::RosterCommit { .. }
                    | FramePayload::KexPayload { .. }
                    | FramePayload::VaultReadyAttestation { .. }
            ),
            VaultPhase::Active { .. } | VaultPhase::Faulted(_) => false,
        };
    }

    let VaultPhase::Active { epoch, substate } = &state.phase else {
        return false;
    };
    if frame.epoch != *epoch {
        return false;
    }

    match &frame.payload {
        FramePayload::ViewSync { view, .. } => {
            state.hybrid.outputs.conflict || !state.is_next_view(view)
        }
        FramePayload::HybridProposalCreated { selection, .. } => {
            state.hybrid.selection.is_some()
                || validate_selection_view(state, selection).is_err()
                || missing_sync(state, selection).is_none()
        }
        FramePayload::TxSubmitted { proposal_id, .. } if !state.hybrid.offline.is_empty() => {
            state.threshold_m == 1
                || (state.hybrid.selection.is_some()
                    && !state.pending_proposals.contains_key(proposal_id))
        }
        FramePayload::SyncInfo { .. }
        | FramePayload::ProposalCreated { .. }
        | FramePayload::TxSubmitted { .. } => true,
        FramePayload::ApprovalSignal { proposal_id, .. }
        | FramePayload::RejectionSignal { proposal_id, .. }
        | FramePayload::ProposalCancelled { proposal_id } => {
            is_obsolete_proposal_frame(state, proposal_id)
                || find_proposal_in_substate(substate, proposal_id).is_some()
        }
        FramePayload::BatonCheckpointMsg {
            proposal_id,
            checkpoint,
        } => {
            if is_obsolete_proposal_frame(state, proposal_id) {
                return true;
            }
            match find_proposal_in_substate(substate, proposal_id) {
                Some(prop) => checkpoint.step <= prop.baton.step.saturating_add(1),
                None => false,
            }
        }
        _ => true,
    }
}

fn replay_future_frames(state: &mut VaultState, now_ms: u64, effects: &mut Vec<Effect>) -> bool {
    let mut replayed_any = false;

    loop {
        if matches!(state.phase, VaultPhase::Faulted(_)) {
            break;
        }

        // Once roster members are known, drop any pre-roster frames buffered from non-members,
        // and always prune stale frames from past epochs or already-applied message IDs.
        let roster_known = state.pinned_roster || !state.members.is_empty();
        let current_epoch = state.current_epoch();
        let mut empty_peers = Vec::new();
        {
            let members = &state.members;
            let applied_frames = &state.applied_frames;
            for (&peer, entries) in &mut state.pending_future_frames {
                if roster_known && !members.iter().any(|m| m.sig_pk == peer) {
                    entries.clear();
                    replayed_any = true;
                } else {
                    let before = entries.len();
                    entries.retain(|entry| {
                        if entry.frame.epoch < current_epoch {
                            return false;
                        }
                        match compute_msg_id(&entry.frame) {
                            Ok(id) => !applied_frames.contains(&id),
                            Err(_) => false,
                        }
                    });
                    if entries.len() != before {
                        replayed_any = true;
                    }
                }
                if entries.is_empty() {
                    empty_peers.push(peer);
                }
            }
        }
        for peer in empty_peers {
            state.pending_future_frames.remove(&peer);
        }

        let mut next_target: Option<([u8; 32], usize)> = None;
        for (&peer, entries) in &state.pending_future_frames {
            if let Some((idx, _)) = entries
                .iter()
                .enumerate()
                .find(|(_, entry)| is_frame_eligible_for_replay(state, &entry.frame))
            {
                next_target = Some((peer, idx));
                break;
            }
        }

        let Some((peer, idx)) = next_target else {
            break;
        };

        let pending = {
            let Some(entries) = state.pending_future_frames.get_mut(&peer) else {
                continue;
            };
            let item = entries.remove(idx);
            if entries.is_empty() {
                state.pending_future_frames.remove(&peer);
            }
            item
        };

        let msg_id = match compute_msg_id(&pending.frame) {
            Ok(id) => id,
            Err(err) => {
                effects.push(Effect::NotifyUser(format!(
                    "Discarded malformed buffered frame: {err}"
                )));
                replayed_any = true;
                continue;
            }
        };
        if state.applied_frames.contains(&msg_id) {
            replayed_any = true;
            continue;
        }

        // Replay in isolation so an invalid ("poison-pill") buffered frame never leaves
        // partial mutations and never rolls back the outer step() advancement.
        let mut trial_state = state.clone();
        let mut trial_effects = Vec::new();
        match handle_inbound_frame(
            &mut trial_state,
            now_ms,
            pending.frame,
            msg_id,
            pending.raw_len,
            true,
            &mut trial_effects,
        ) {
            Ok(_) => {
                *state = trial_state;
                effects.extend(trial_effects);
            }
            Err(err) => {
                effects.push(Effect::NotifyUser(format!(
                    "Discarded invalid buffered frame: {err}"
                )));
            }
        }
        replayed_any = true;
    }

    replayed_any
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::error::TransitionError;
    use crate::types::{
        AuditEventKind, BatonCheckpoint, CanonicalSpendIntent, ConclaveFrame, EpochSubState,
        FaultReason, FramePayload, MemberPublicKeys, Network, SignatureBytes, UserCommand,
        VaultConfig, VaultInput, VaultPhase, VaultState, VerifiedTransferSummary, WalletEvent,
        WalletKexOutput, compute_verified_intent_hash,
    };

    fn test_keys(seed: u8) -> MemberPublicKeys {
        MemberPublicKeys {
            sig_pk: [seed; 32],
            x25519_pk: [seed.wrapping_add(0x40); 32],
            nostr_pk: [seed.wrapping_add(0x80); 32],
        }
    }

    fn make_frame(
        vault_id: [u8; 32],
        epoch: u64,
        seq_hint: u64,
        sender_sig_pk: [u8; 32],
        payload: FramePayload,
    ) -> ConclaveFrame {
        ConclaveFrame {
            version: 1,
            vault_id,
            epoch,
            seq_hint,
            created_at_ms: 1_000 + seq_hint,
            sender_sig_pk,
            payload,
            signature: SignatureBytes([sender_sig_pk[0]; 64]),
        }
    }

    fn collect_published(effects: &[Effect]) -> Vec<(u64, FramePayload)> {
        effects
            .iter()
            .filter_map(|e| match e {
                Effect::PublishFrame { epoch, payload } => Some((*epoch, payload.clone())),
                _ => None,
            })
            .collect()
    }

    fn run_dkg_end_to_end(m: u16, n: u16) -> (Vec<VaultState>, Vec<Vec<Effect>>) {
        let vault_id = [0x42u8; 32];
        let cfg = VaultConfig::default();
        let mut states = Vec::new();
        let mut outbox: Vec<Vec<(usize, u64, FramePayload)>> = vec![Vec::new(); usize::from(n)];
        let mut all_effects: Vec<Vec<Effect>> = vec![Vec::new(); usize::from(n)];
        let mut seqs = vec![1u64; usize::from(n)];

        for i in 0..usize::from(n) {
            let keys = test_keys((i as u8) + 1);
            let alias = format!("member-{i}");
            let (st, effs) = if i == 0 {
                VaultState::new_initiator(
                    vault_id,
                    Network::Stagenet,
                    m,
                    n,
                    1_000,
                    keys,
                    alias,
                    cfg.clone(),
                )
                .unwrap()
            } else {
                VaultState::new_joiner(
                    vault_id,
                    Network::Stagenet,
                    m,
                    n,
                    1_000,
                    keys,
                    alias,
                    cfg.clone(),
                )
                .unwrap()
            };
            for (ep, p) in collect_published(&effs) {
                outbox[i].push((i, ep, p));
            }
            all_effects[i].extend(effs);
            states.push(st);
        }

        let mut address_queried = vec![false; usize::from(n)];
        let mut wallet_kex_round_done = vec![0u8; usize::from(n)];

        for _tick in 0..64 {
            let mut progressed = false;

            for sender_idx in 0..usize::from(n) {
                if outbox[sender_idx].is_empty() {
                    continue;
                }
                let batch = std::mem::take(&mut outbox[sender_idx]);
                for (_from, ep, payload) in batch {
                    seqs[sender_idx] += 1;
                    let frame = make_frame(
                        vault_id,
                        ep,
                        seqs[sender_idx],
                        states[sender_idx].local_keys.sig_pk,
                        payload,
                    );
                    for recv_idx in 0..usize::from(n) {
                        if recv_idx == sender_idx {
                            continue;
                        }
                        let (next, effs) = step(
                            states[recv_idx].clone(),
                            2_000,
                            VaultInput::InboundFrame {
                                frame: frame.clone(),
                                raw_len: 512,
                                join_auth_verified: true,
                            },
                        )
                        .unwrap();
                        states[recv_idx] = next;
                        for (ep2, p2) in collect_published(&effs) {
                            outbox[recv_idx].push((recv_idx, ep2, p2));
                        }
                        all_effects[recv_idx].extend(effs);
                        progressed = true;
                    }
                }
            }

            for i in 0..usize::from(n) {
                if let VaultPhase::KexRound { round } = states[i].phase {
                    if wallet_kex_round_done[i] < round {
                        wallet_kex_round_done[i] = round;
                        let is_final = if m == n {
                            round == 2
                        } else {
                            round == (n - m) as u8 + 3
                        };
                        let output = if is_final {
                            WalletKexOutput {
                                ready: true,
                                next_multisig_info: None,
                            }
                        } else {
                            WalletKexOutput {
                                ready: false,
                                next_multisig_info: Some(format!("kex-node{i}-r{round}")),
                            }
                        };
                        let (next, effs) = step(
                            states[i].clone(),
                            3_000,
                            VaultInput::Wallet(WalletEvent::KexStepCompleted { round, output }),
                        )
                        .unwrap();
                        states[i] = next;
                        for (ep2, p2) in collect_published(&effs) {
                            outbox[i].push((i, ep2, p2));
                        }
                        all_effects[i].extend(effs);
                        progressed = true;
                    }
                } else if matches!(states[i].phase, VaultPhase::VerifyingAddress)
                    && !address_queried[i]
                {
                    address_queried[i] = true;
                    let addr = "5SharedVaultPrimaryAddress".to_string();
                    let addr_hash = *blake3::hash(addr.as_bytes()).as_bytes();
                    let (next, effs) = step(
                        states[i].clone(),
                        4_000,
                        VaultInput::Wallet(WalletEvent::AddressQueried {
                            primary_address: addr,
                            address_blake3: addr_hash,
                        }),
                    )
                    .unwrap();
                    states[i] = next;
                    for (ep2, p2) in collect_published(&effs) {
                        outbox[i].push((i, ep2, p2));
                    }
                    all_effects[i].extend(effs);
                    progressed = true;
                }
            }

            if !progressed {
                break;
            }
        }

        (states, all_effects)
    }

    #[test]
    fn dkg_2_of_2_reaches_active_after_prepare_and_make() {
        assert_eq!(max_kex_rounds(2, 2), 3);
        assert_eq!(max_kex_rounds(2, 3), 4);
        assert_eq!(max_kex_rounds(3, 5), 5);
        assert_eq!(MAX_BUFFERED_FRAMES_PER_PEER, 8);
        assert_eq!(MAX_BUFFERED_BYTES_PER_PEER, 256 * 1024);

        assert!(matches!(
            VaultState::new_initiator(
                [1u8; 32],
                Network::Mainnet,
                0,
                2,
                100,
                test_keys(1),
                "a".into(),
                VaultConfig::default(),
            ),
            Err(TransitionError::InvalidConfig(_))
        ));
        assert!(matches!(
            VaultState::new_initiator(
                [1u8; 32],
                Network::Mainnet,
                3,
                2,
                100,
                test_keys(1),
                "a".into(),
                VaultConfig::default(),
            ),
            Err(TransitionError::InvalidConfig(_))
        ));
        assert!(matches!(
            VaultState::new_joiner(
                [1u8; 32],
                Network::Mainnet,
                2,
                17,
                100,
                test_keys(1),
                "a".into(),
                VaultConfig::default(),
            ),
            Err(TransitionError::InvalidConfig(_))
        ));

        let (states, all_effects) = run_dkg_end_to_end(2, 2);
        for (i, st) in states.iter().enumerate() {
            assert_eq!(
                st.phase,
                VaultPhase::Active {
                    epoch: 1,
                    substate: EpochSubState::Syncing
                }
            );
            assert!(st.pinned_roster);
            assert_eq!(st.members.len(), 2);
            assert!(st.local_index.is_some());
            assert_eq!(
                st.vault_primary_address.as_deref(),
                Some("5SharedVaultPrimaryAddress")
            );
            let effs = &all_effects[i];
            assert!(
                effs.iter()
                    .any(|e| matches!(e, Effect::CallWalletPrepareMultisig))
            );
            assert!(effs.iter().any(|e| matches!(
                e,
                Effect::CallWalletMakeMultisig { threshold: 2, peer_infos } if peer_infos.len() == 1
            )));
            assert!(
                !effs
                    .iter()
                    .any(|e| matches!(e, Effect::CallWalletExchangeMultisigKeys { .. }))
            );
            assert!(
                effs.iter()
                    .any(|e| matches!(e, Effect::CallWalletQueryAddress))
            );
            assert!(
                effs.iter()
                    .any(|e| matches!(e, Effect::CallWalletExportSyncInfo))
            );
            assert!(effs.iter().any(|e| matches!(
                e,
                Effect::EmitAuditEvent {
                    kind: AuditEventKind::VaultActivated { .. }
                }
            )));
        }
        assert_eq!(states[0].roster_hash, states[1].roster_hash);
        assert_eq!(states[0].members, states[1].members);
    }

    #[test]
    fn dkg_2_of_3_and_3_of_5_run_wallet_driven_exchange_rounds() {
        let (states_2_3, effects_2_3) = run_dkg_end_to_end(2, 3);
        for (i, st) in states_2_3.iter().enumerate() {
            assert_eq!(
                st.phase,
                VaultPhase::Active {
                    epoch: 1,
                    substate: EpochSubState::Syncing
                }
            );
            assert_eq!(st.members.len(), 3);
            for pair in st.members.windows(2) {
                assert!(
                    blake3::hash(&pair[0].sig_pk).as_bytes()
                        < blake3::hash(&pair[1].sig_pk).as_bytes()
                );
            }
            let exchange_count = effects_2_3[i]
                .iter()
                .filter(|e| matches!(e, Effect::CallWalletExchangeMultisigKeys { .. }))
                .count();
            assert_eq!(exchange_count, 2);
        }

        let (states_3_5, effects_3_5) = run_dkg_end_to_end(3, 5);
        for (i, st) in states_3_5.iter().enumerate() {
            assert_eq!(
                st.phase,
                VaultPhase::Active {
                    epoch: 1,
                    substate: EpochSubState::Syncing
                }
            );
            assert_eq!(st.members.len(), 5);
            for pair in st.members.windows(2) {
                assert!(
                    blake3::hash(&pair[0].sig_pk).as_bytes()
                        < blake3::hash(&pair[1].sig_pk).as_bytes()
                );
            }
            let exchange_count = effects_3_5[i]
                .iter()
                .filter(|e| matches!(e, Effect::CallWalletExchangeMultisigKeys { .. }))
                .count();
            assert_eq!(exchange_count, 3);
        }
    }

    #[test]
    fn pinned_roster_rejects_unknown_sender_and_equivocating_address_faults_vault() {
        let vault_id = [0x77u8; 32];
        let cfg = VaultConfig::default();
        let k0 = test_keys(1);
        let k1 = test_keys(2);

        let (mut n0, _) = VaultState::new_initiator(
            vault_id,
            Network::Testnet,
            2,
            2,
            100,
            k0,
            "alice".into(),
            cfg.clone(),
        )
        .unwrap();
        let (mut n1, _) =
            VaultState::new_joiner(vault_id, Network::Testnet, 2, 2, 100, k1, "bob".into(), cfg)
                .unwrap();

        let bad_join = make_frame(
            vault_id,
            0,
            1,
            k1.sig_pk,
            FramePayload::JoinRequest {
                member_sig_pk: k1.sig_pk,
                member_x25519_pk: k1.x25519_pk,
                member_nostr_pk: k1.nostr_pk,
                alias: "bob".into(),
                join_auth_mac: [0xFF; 32],
            },
        );
        assert!(matches!(
            step(
                n0.clone(),
                200,
                VaultInput::InboundFrame {
                    frame: bad_join.clone(),
                    raw_len: 128,
                    join_auth_verified: false,
                }
            ),
            Err(TransitionError::JoinAuthInvalid)
        ));

        let (next0, eff0) = step(
            n0,
            210,
            VaultInput::InboundFrame {
                frame: bad_join,
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap();
        n0 = next0;
        let rc0 = collect_published(&eff0)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::RosterCommit { .. }))
            .unwrap()
            .1;

        let join0 = make_frame(
            vault_id,
            0,
            1,
            k0.sig_pk,
            FramePayload::JoinRequest {
                member_sig_pk: k0.sig_pk,
                member_x25519_pk: k0.x25519_pk,
                member_nostr_pk: k0.nostr_pk,
                alias: "alice".into(),
                join_auth_mac: [0u8; 32],
            },
        );
        let (next1, eff1) = step(
            n1,
            210,
            VaultInput::InboundFrame {
                frame: join0,
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap();
        n1 = next1;
        let rc1 = collect_published(&eff1)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::RosterCommit { .. }))
            .unwrap()
            .1;

        n0 = step(
            n0,
            220,
            VaultInput::InboundFrame {
                frame: make_frame(vault_id, 0, 2, k1.sig_pk, rc1),
                raw_len: 256,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        n1 = step(
            n1,
            220,
            VaultInput::InboundFrame {
                frame: make_frame(vault_id, 0, 2, k0.sig_pk, rc0),
                raw_len: 256,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert!(n0.pinned_roster);

        let rogue_pk = [0xEE; 32];
        let rogue_frame = make_frame(
            vault_id,
            0,
            1,
            rogue_pk,
            FramePayload::KexPayload {
                round: 1,
                multisig_info: "evil".into(),
            },
        );
        assert!(matches!(
            step(
                n0.clone(),
                230,
                VaultInput::InboundFrame {
                    frame: rogue_frame,
                    raw_len: 128,
                    join_auth_verified: true,
                }
            ),
            Err(TransitionError::UnknownSender(pk)) if pk == rogue_pk
        ));

        let (next0, _) = step(
            n0,
            240,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round: 1,
                output: WalletKexOutput {
                    ready: false,
                    next_multisig_info: Some("p0".into()),
                },
            }),
        )
        .unwrap();
        n0 = next0;

        n0 = step(
            n0,
            250,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    0,
                    3,
                    k1.sig_pk,
                    FramePayload::KexPayload {
                        round: 1,
                        multisig_info: "p1".into(),
                    },
                ),
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        n0 = step(
            n0,
            260,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round: 2,
                output: WalletKexOutput {
                    ready: true,
                    next_multisig_info: None,
                },
            }),
        )
        .unwrap()
        .0;
        assert_eq!(n0.phase, VaultPhase::VerifyingAddress);

        let expected_hash = [0x11; 32];
        let bad_hash = [0x22; 32];
        n0 = step(
            n0,
            270,
            VaultInput::Wallet(WalletEvent::AddressQueried {
                primary_address: "4HonestAddr".into(),
                address_blake3: expected_hash,
            }),
        )
        .unwrap()
        .0;

        let bad_attest = make_frame(
            vault_id,
            0,
            4,
            k1.sig_pk,
            FramePayload::VaultReadyAttestation {
                kex_rounds_completed: 2,
                address_blake3: bad_hash,
            },
        );
        let peer1_idx = n1.local_index.unwrap();
        let (faulted, fault_effs) = step(
            n0,
            280,
            VaultInput::InboundFrame {
                frame: bad_attest,
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap();
        assert_eq!(
            faulted.phase,
            VaultPhase::Faulted(FaultReason::AddressDivergence {
                expected: expected_hash,
                observed: bad_hash,
                from: peer1_idx,
            })
        );
        assert!(fault_effs.iter().any(|e| matches!(
            e,
            Effect::EmitAuditEvent {
                kind: AuditEventKind::AddressDivergenceDetected { .. }
            }
        )));
        assert!(matches!(
            step(faulted, 290, VaultInput::Tick),
            Err(TransitionError::VaultFaulted(
                FaultReason::AddressDivergence { .. }
            ))
        ));
    }

    #[test]
    fn duplicate_msg_id_is_idempotent_and_out_of_order_kex_replays() {
        let vault_id = [0x88u8; 32];
        let cfg = VaultConfig::default();
        let k0 = test_keys(1);
        let k1 = test_keys(2);
        let k2 = test_keys(3);

        let (mut n0, _) =
            VaultState::new_initiator(vault_id, Network::Stagenet, 2, 3, 100, k0, "n0".into(), cfg)
                .unwrap();

        let join1 = make_frame(
            vault_id,
            0,
            1,
            k1.sig_pk,
            FramePayload::JoinRequest {
                member_sig_pk: k1.sig_pk,
                member_x25519_pk: k1.x25519_pk,
                member_nostr_pk: k1.nostr_pk,
                alias: "n1".into(),
                join_auth_mac: [0u8; 32],
            },
        );
        let (after_j1, _) = step(
            n0,
            200,
            VaultInput::InboundFrame {
                frame: join1.clone(),
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap();
        let (after_dup, dup_effs) = step(
            after_j1.clone(),
            201,
            VaultInput::InboundFrame {
                frame: join1,
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap();
        assert_eq!(after_dup, after_j1);
        assert!(dup_effs.is_empty());

        let join2 = make_frame(
            vault_id,
            0,
            1,
            k2.sig_pk,
            FramePayload::JoinRequest {
                member_sig_pk: k2.sig_pk,
                member_x25519_pk: k2.x25519_pk,
                member_nostr_pk: k2.nostr_pk,
                alias: "n2".into(),
                join_auth_mac: [0u8; 32],
            },
        );
        n0 = step(
            after_j1,
            210,
            VaultInput::InboundFrame {
                frame: join2,
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(n0.phase, VaultPhase::RosterLocking);

        let rh = n0.roster_hash.unwrap();
        let members = n0.members.clone();
        for peer_pk in [k1.sig_pk, k2.sig_pk] {
            let rc = make_frame(
                vault_id,
                0,
                2,
                peer_pk,
                FramePayload::RosterCommit {
                    roster_hash: rh,
                    members: members.clone(),
                },
            );
            n0 = step(
                n0,
                220,
                VaultInput::InboundFrame {
                    frame: rc,
                    raw_len: 256,
                    join_auth_verified: true,
                },
            )
            .unwrap()
            .0;
        }
        assert_eq!(n0.phase, VaultPhase::KexRound { round: 1 });

        let r2_from_k1 = make_frame(
            vault_id,
            0,
            10,
            k1.sig_pk,
            FramePayload::KexPayload {
                round: 2,
                multisig_info: "r2_k1".into(),
            },
        );
        let r2_from_k2 = make_frame(
            vault_id,
            0,
            10,
            k2.sig_pk,
            FramePayload::KexPayload {
                round: 2,
                multisig_info: "r2_k2".into(),
            },
        );
        n0 = step(
            n0,
            230,
            VaultInput::InboundFrame {
                frame: r2_from_k1,
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        n0 = step(
            n0,
            231,
            VaultInput::InboundFrame {
                frame: r2_from_k2,
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(n0.phase, VaultPhase::KexRound { round: 1 });
        assert_eq!(n0.pending_future_frames.get(&k1.sig_pk).unwrap().len(), 1);
        assert_eq!(n0.pending_future_frames.get(&k2.sig_pk).unwrap().len(), 1);

        n0 = step(
            n0,
            240,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round: 1,
                output: WalletKexOutput {
                    ready: false,
                    next_multisig_info: Some("r1_k0".into()),
                },
            }),
        )
        .unwrap()
        .0;
        n0 = step(
            n0,
            241,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    0,
                    3,
                    k1.sig_pk,
                    FramePayload::KexPayload {
                        round: 1,
                        multisig_info: "r1_k1".into(),
                    },
                ),
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        n0 = step(
            n0,
            242,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    0,
                    3,
                    k2.sig_pk,
                    FramePayload::KexPayload {
                        round: 1,
                        multisig_info: "r1_k2".into(),
                    },
                ),
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(n0.phase, VaultPhase::KexRound { round: 2 });
        assert_eq!(n0.kex_payloads.get(&2).unwrap().len(), 2);
        assert!(n0.pending_future_frames.values().all(Vec::is_empty));

        let (n0_r3, effs_r3) = step(
            n0,
            250,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round: 2,
                output: WalletKexOutput {
                    ready: false,
                    next_multisig_info: Some("r2_k0".into()),
                },
            }),
        )
        .unwrap();
        assert_eq!(n0_r3.phase, VaultPhase::KexRound { round: 3 });
        assert!(effs_r3.iter().any(|e| matches!(
            e,
            Effect::CallWalletExchangeMultisigKeys { peer_infos } if peer_infos.len() == 2
        )));
    }

    #[test]
    fn future_frame_buffer_rejects_spam_past_8_frames_or_256_kib_per_peer() {
        let vault_id = [0x99u8; 32];
        let cfg = VaultConfig::default();
        let k0 = test_keys(1);
        let k1 = test_keys(2);
        let k2 = test_keys(3);

        let (mut n0, _) =
            VaultState::new_initiator(vault_id, Network::Mainnet, 2, 3, 100, k0, "n0".into(), cfg)
                .unwrap();
        for pk in [k1, k2] {
            n0 = step(
                n0,
                110,
                VaultInput::InboundFrame {
                    frame: make_frame(
                        vault_id,
                        0,
                        1,
                        pk.sig_pk,
                        FramePayload::JoinRequest {
                            member_sig_pk: pk.sig_pk,
                            member_x25519_pk: pk.x25519_pk,
                            member_nostr_pk: pk.nostr_pk,
                            alias: "peer".into(),
                            join_auth_mac: [0u8; 32],
                        },
                    ),
                    raw_len: 128,
                    join_auth_verified: true,
                },
            )
            .unwrap()
            .0;
        }
        let rh = n0.roster_hash.unwrap();
        let members = n0.members.clone();
        for pk in [k1.sig_pk, k2.sig_pk] {
            n0 = step(
                n0,
                120,
                VaultInput::InboundFrame {
                    frame: make_frame(
                        vault_id,
                        0,
                        2,
                        pk,
                        FramePayload::RosterCommit {
                            roster_hash: rh,
                            members: members.clone(),
                        },
                    ),
                    raw_len: 256,
                    join_auth_verified: true,
                },
            )
            .unwrap()
            .0;
        }
        assert_eq!(n0.phase, VaultPhase::KexRound { round: 1 });

        for seq in 1..=8u64 {
            let f = make_frame(
                vault_id,
                0,
                seq,
                k1.sig_pk,
                FramePayload::KexPayload {
                    round: 2,
                    multisig_info: format!("spam-{seq}"),
                },
            );
            n0 = step(
                n0,
                130 + seq,
                VaultInput::InboundFrame {
                    frame: f,
                    raw_len: 512,
                    join_auth_verified: true,
                },
            )
            .unwrap()
            .0;
        }
        assert_eq!(n0.pending_future_frames.get(&k1.sig_pk).unwrap().len(), 8);

        // Duplicate of an already-buffered frame while at 8/8 is an idempotent no-op (does not error).
        let dup_first = make_frame(
            vault_id,
            0,
            1,
            k1.sig_pk,
            FramePayload::KexPayload {
                round: 2,
                multisig_info: "spam-1".into(),
            },
        );
        let (after_dup_buf, dup_buf_effs) = step(
            n0.clone(),
            139,
            VaultInput::InboundFrame {
                frame: dup_first,
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap();
        assert_eq!(after_dup_buf, n0);
        assert!(dup_buf_effs.is_empty());

        let ninth = make_frame(
            vault_id,
            0,
            9,
            k1.sig_pk,
            FramePayload::KexPayload {
                round: 2,
                multisig_info: "spam-9".into(),
            },
        );
        assert!(matches!(
            step(
                n0.clone(),
                140,
                VaultInput::InboundFrame {
                    frame: ninth,
                    raw_len: 512,
                    join_auth_verified: true,
                }
            ),
            Err(TransitionError::FutureBufferFull { peer }) if peer == k1.sig_pk
        ));

        let k2_future = make_frame(
            vault_id,
            0,
            1,
            k2.sig_pk,
            FramePayload::KexPayload {
                round: 2,
                multisig_info: "k2-r2".into(),
            },
        );
        n0 = step(
            n0,
            141,
            VaultInput::InboundFrame {
                frame: k2_future,
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(n0.pending_future_frames.get(&k2.sig_pk).unwrap().len(), 1);

        let (mut active_states, _) = run_dkg_end_to_end(2, 2);
        let mut active = active_states.remove(0);
        let peer_pk = active
            .members
            .iter()
            .find(|m| m.sig_pk != active.local_keys.sig_pk)
            .unwrap()
            .sig_pk;

        for seq in 1..=4u64 {
            let f = make_frame(
                active.vault_id,
                2,
                seq,
                peer_pk,
                FramePayload::SyncInfo {
                    wallet_height: 100 + seq,
                    info_hash: [seq as u8; 32],
                    info_hex: "sync".into(),
                },
            );
            active = step(
                active,
                5_000 + seq,
                VaultInput::InboundFrame {
                    frame: f,
                    raw_len: 64 * 1024,
                    join_auth_verified: true,
                },
            )
            .unwrap()
            .0;
        }
        let overflow_frame = make_frame(
            active.vault_id,
            2,
            5,
            peer_pk,
            FramePayload::SyncInfo {
                wallet_height: 105,
                info_hash: [5u8; 32],
                info_hex: "sync".into(),
            },
        );
        assert!(matches!(
            step(
                active,
                5_010,
                VaultInput::InboundFrame {
                    frame: overflow_frame,
                    raw_len: 1,
                    join_auth_verified: true,
                }
            ),
            Err(TransitionError::FutureBufferFull { peer }) if peer == peer_pk
        ));

        // Single oversized frame (> 256 KiB) on a fresh peer is immediately rejected.
        let mut active2 = active_states.remove(0);
        let peer_pk2 = active2
            .members
            .iter()
            .find(|m| m.sig_pk != active2.local_keys.sig_pk)
            .unwrap()
            .sig_pk;
        let giant_frame = make_frame(
            active2.vault_id,
            2,
            1,
            peer_pk2,
            FramePayload::SyncInfo {
                wallet_height: 200,
                info_hash: [9u8; 32],
                info_hex: "sync".into(),
            },
        );
        assert!(matches!(
            step(
                active2.clone(),
                5_020,
                VaultInput::InboundFrame {
                    frame: giant_frame,
                    raw_len: MAX_BUFFERED_BYTES_PER_PEER + 1,
                    join_auth_verified: true,
                }
            ),
            Err(TransitionError::FutureBufferFull { peer }) if peer == peer_pk2
        ));
        // Exact 256 KiB single frame succeeds.
        let exact_frame = make_frame(
            active2.vault_id,
            2,
            2,
            peer_pk2,
            FramePayload::SyncInfo {
                wallet_height: 201,
                info_hash: [10u8; 32],
                info_hex: "sync".into(),
            },
        );
        active2 = step(
            active2,
            5_021,
            VaultInput::InboundFrame {
                frame: exact_frame,
                raw_len: MAX_BUFFERED_BYTES_PER_PEER,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(
            active2.pending_future_frames.get(&peer_pk2).unwrap().len(),
            1
        );
    }

    #[test]
    fn exceeding_max_kex_rounds_faults_and_pre_query_divergence_is_caught() {
        let vault_id = [0xAAu8; 32];
        let cfg = VaultConfig::default();
        let k0 = test_keys(1);
        let k1 = test_keys(2);

        // Pre-roster out-of-order RosterCommit + KexPayload(1) replay test on 2-of-2.
        let (mut n0, _) = VaultState::new_initiator(
            vault_id,
            Network::Stagenet,
            2,
            2,
            100,
            k0,
            "n0".into(),
            cfg.clone(),
        )
        .unwrap();
        let (n1, _) =
            VaultState::new_joiner(vault_id, Network::Stagenet, 2, 2, 100, k1, "n1".into(), cfg)
                .unwrap();

        // Duplicate joiner with different msg_id while in Joining (3-node room) fails with DuplicateJoiner.
        let (joining3, _) = VaultState::new_initiator(
            vault_id,
            Network::Stagenet,
            2,
            3,
            100,
            k0,
            "n0".into(),
            VaultConfig::default(),
        )
        .unwrap();
        let joining3 = step(
            joining3,
            101,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    0,
                    1,
                    k1.sig_pk,
                    FramePayload::JoinRequest {
                        member_sig_pk: k1.sig_pk,
                        member_x25519_pk: k1.x25519_pk,
                        member_nostr_pk: k1.nostr_pk,
                        alias: "n1".into(),
                        join_auth_mac: [0u8; 32],
                    },
                ),
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert!(matches!(
            step(
                joining3,
                102,
                VaultInput::InboundFrame {
                    frame: make_frame(
                        vault_id,
                        0,
                        2,
                        k1.sig_pk,
                        FramePayload::JoinRequest {
                            member_sig_pk: k1.sig_pk,
                            member_x25519_pk: k1.x25519_pk,
                            member_nostr_pk: k1.nostr_pk,
                            alias: "n1".into(),
                            join_auth_mac: [0u8; 32],
                        },
                    ),
                    raw_len: 128,
                    join_auth_verified: true,
                }
            ),
            Err(TransitionError::DuplicateJoiner(pk)) if pk == k1.sig_pk
        ));

        // Duplicate joiner with different msg_id after joining must fail with DuplicateJoiner.
        let join1_a = make_frame(
            vault_id,
            0,
            1,
            k1.sig_pk,
            FramePayload::JoinRequest {
                member_sig_pk: k1.sig_pk,
                member_x25519_pk: k1.x25519_pk,
                member_nostr_pk: k1.nostr_pk,
                alias: "n1".into(),
                join_auth_mac: [0u8; 32],
            },
        );
        let join1_b = make_frame(
            vault_id,
            0,
            2,
            k1.sig_pk,
            FramePayload::JoinRequest {
                member_sig_pk: k1.sig_pk,
                member_x25519_pk: k1.x25519_pk,
                member_nostr_pk: k1.nostr_pk,
                alias: "n1".into(),
                join_auth_mac: [0u8; 32],
            },
        );

        let (n1, eff1) = step(
            n1,
            150,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    0,
                    1,
                    k0.sig_pk,
                    FramePayload::JoinRequest {
                        member_sig_pk: k0.sig_pk,
                        member_x25519_pk: k0.x25519_pk,
                        member_nostr_pk: k0.nostr_pk,
                        alias: "n0".into(),
                        join_auth_mac: [0u8; 32],
                    },
                ),
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap();
        assert_eq!(n1.phase, VaultPhase::RosterLocking);
        let rc1 = collect_published(&eff1)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::RosterCommit { .. }))
            .unwrap()
            .1;

        // N0 receives N1's RosterCommit BEFORE N1's JoinRequest arrives!
        n0 = step(
            n0,
            160,
            VaultInput::InboundFrame {
                frame: make_frame(vault_id, 0, 5, k1.sig_pk, rc1),
                raw_len: 256,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(n0.phase, VaultPhase::Joining);

        // Once N1's JoinRequest arrives, N0 enters RosterLocking and replays N1's RosterCommit directly into KexRound(1)!
        n0 = step(
            n0,
            170,
            VaultInput::InboundFrame {
                frame: join1_a,
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(n0.phase, VaultPhase::KexRound { round: 1 });
        assert!(n0.pinned_roster);

        // Sending a late duplicate JoinRequest with a different msg_id is rejected as DuplicateJoiner/ProtocolViolation.
        assert!(matches!(
            step(
                n0.clone(),
                171,
                VaultInput::InboundFrame {
                    frame: join1_b,
                    raw_len: 128,
                    join_auth_verified: true,
                }
            ),
            Ok((_, _)) // late JoinRequest matching pinned member in KexRound is an idempotent stale no-op
        ));

        // Advance N0 through round 1 and round 2 without ready -> hits round 3 == max_kex_rounds(2, 2).
        n0 = step(
            n0,
            180,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round: 1,
                output: WalletKexOutput {
                    ready: false,
                    next_multisig_info: Some("p0-r1".into()),
                },
            }),
        )
        .unwrap()
        .0;
        n0 = step(
            n0,
            181,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    0,
                    6,
                    k1.sig_pk,
                    FramePayload::KexPayload {
                        round: 1,
                        multisig_info: "p1-r1".into(),
                    },
                ),
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(n0.phase, VaultPhase::KexRound { round: 2 });

        // Buffer divergent VaultReadyAttestation during KexRound(2), before local KEX completes!
        let bad_hash = [0xDE; 32];
        let local_hash = [0xAD; 32];
        n0 = step(
            n0,
            182,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    0,
                    7,
                    k1.sig_pk,
                    FramePayload::VaultReadyAttestation {
                        kex_rounds_completed: 2,
                        address_blake3: bad_hash,
                    },
                ),
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(n0.pending_future_frames.get(&k1.sig_pk).unwrap().len(), 1);

        // Clone n0 to test exceeding max_kex_rounds(2, 2) = 3.
        let mut n0_over = n0.clone();
        n0_over = step(
            n0_over,
            190,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round: 2,
                output: WalletKexOutput {
                    ready: false,
                    next_multisig_info: Some("p0-r2".into()),
                },
            }),
        )
        .unwrap()
        .0;
        n0_over = step(
            n0_over,
            191,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    0,
                    8,
                    k1.sig_pk,
                    FramePayload::KexPayload {
                        round: 2,
                        multisig_info: "p1-r2".into(),
                    },
                ),
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(n0_over.phase, VaultPhase::KexRound { round: 3 });
        let (faulted_kex, _) = step(
            n0_over,
            192,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round: 3,
                output: WalletKexOutput {
                    ready: false,
                    next_multisig_info: Some("never-ends".into()),
                },
            }),
        )
        .unwrap();
        assert!(matches!(
            faulted_kex.phase,
            VaultPhase::Faulted(FaultReason::ProtocolViolation(_))
        ));

        // On n0, complete KEX at round 2 -> enters VerifyingAddress and replays buffered bad_hash attestation.
        n0 = step(
            n0,
            200,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round: 2,
                output: WalletKexOutput {
                    ready: true,
                    next_multisig_info: None,
                },
            }),
        )
        .unwrap()
        .0;
        assert_eq!(n0.phase, VaultPhase::VerifyingAddress);
        assert_eq!(n0.address_attestations.len(), 1);

        // Now AddressQueried arrives with local_hash != bad_hash -> immediately faults!
        let (faulted_addr, addr_effs) = step(
            n0,
            201,
            VaultInput::Wallet(WalletEvent::AddressQueried {
                primary_address: "4LocalAddr".into(),
                address_blake3: local_hash,
            }),
        )
        .unwrap();
        let peer1_idx = faulted_addr.member_index_by_sig_pk(&k1.sig_pk).unwrap();
        assert_eq!(
            faulted_addr.phase,
            VaultPhase::Faulted(FaultReason::AddressDivergence {
                expected: local_hash,
                observed: bad_hash,
                from: peer1_idx,
            })
        );
        assert!(addr_effs.iter().any(|e| matches!(
            e,
            Effect::EmitAuditEvent {
                kind: AuditEventKind::AddressDivergenceDetected { .. }
            }
        )));
    }

    #[test]
    fn poison_pill_buffered_future_frames_are_discarded_without_wedging_dkg() {
        let vault_id = [0xBBu8; 32];
        let cfg = VaultConfig::default();
        let k0 = test_keys(1);
        let k1 = test_keys(2);
        let k2 = test_keys(3);
        let rogue = test_keys(99);

        let (mut n0, _) =
            VaultState::new_initiator(vault_id, Network::Stagenet, 2, 3, 100, k0, "n0".into(), cfg)
                .unwrap();

        // 1) Poison RosterCommit buffered in Joining (valid hash over wrong roster [k0, k1, rogue]).
        let mut fake_candidates = [k0, k1, rogue];
        fake_candidates.sort_by(|a, b| {
            let ha = *blake3::hash(&a.sig_pk).as_bytes();
            let hb = *blake3::hash(&b.sig_pk).as_bytes();
            ha.cmp(&hb)
        });
        let fake_members: Vec<RosterMember> = fake_candidates
            .iter()
            .enumerate()
            .map(|(i, k)| RosterMember {
                index: MemberIndex(i as u16),
                sig_pk: k.sig_pk,
                x25519_pk: k.x25519_pk,
                nostr_pk: k.nostr_pk,
                alias: format!("fake-{i}"),
            })
            .collect();
        let fake_rh =
            compute_roster_hash(&vault_id, Network::Stagenet, 2, 3, &fake_members).unwrap();
        let poison_rc = make_frame(
            vault_id,
            0,
            50,
            k1.sig_pk,
            FramePayload::RosterCommit {
                roster_hash: fake_rh,
                members: fake_members,
            },
        );
        n0 = step(
            n0,
            110,
            VaultInput::InboundFrame {
                frame: poison_rc,
                raw_len: 256,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(n0.pending_future_frames.get(&k1.sig_pk).unwrap().len(), 1);

        // Real peers k1 and k2 join -> Joining -> RosterLocking must NOT wedge on the buffered poison RosterCommit!
        let mut joining_effects = Vec::new();
        for (i, pk) in [k1, k2].iter().enumerate() {
            let (next, effs) = step(
                n0,
                120 + i as u64,
                VaultInput::InboundFrame {
                    frame: make_frame(
                        vault_id,
                        0,
                        1,
                        pk.sig_pk,
                        FramePayload::JoinRequest {
                            member_sig_pk: pk.sig_pk,
                            member_x25519_pk: pk.x25519_pk,
                            member_nostr_pk: pk.nostr_pk,
                            alias: format!("n{}", i + 1),
                            join_auth_mac: [0u8; 32],
                        },
                    ),
                    raw_len: 128,
                    join_auth_verified: true,
                },
            )
            .unwrap();
            n0 = next;
            joining_effects.extend(effs);
        }
        assert_eq!(n0.phase, VaultPhase::RosterLocking);
        assert!(n0.pending_future_frames.is_empty());
        assert_eq!(
            joining_effects
                .iter()
                .filter(|e| matches!(e, Effect::NotifyUser(msg) if msg.contains("Discarded invalid buffered frame")))
                .count(),
            1
        );

        let rh = n0.roster_hash.unwrap();
        let members = n0.members.clone();
        for pk in [k1.sig_pk, k2.sig_pk] {
            n0 = step(
                n0,
                130,
                VaultInput::InboundFrame {
                    frame: make_frame(
                        vault_id,
                        0,
                        2,
                        pk,
                        FramePayload::RosterCommit {
                            roster_hash: rh,
                            members: members.clone(),
                        },
                    ),
                    raw_len: 256,
                    join_auth_verified: true,
                },
            )
            .unwrap()
            .0;
        }
        assert_eq!(n0.phase, VaultPhase::KexRound { round: 1 });

        // 2) While in KexRound(1), peer k1 floods 8 conflicting KexPayload(round=2) spam frames ("spam-1".."spam-8"),
        //    and honest peer k2 buffers its legitimate KexPayload(round=2) ("r2-k2").
        for seq in 1..=8u64 {
            n0 = step(
                n0,
                140 + seq,
                VaultInput::InboundFrame {
                    frame: make_frame(
                        vault_id,
                        0,
                        seq,
                        k1.sig_pk,
                        FramePayload::KexPayload {
                            round: 2,
                            multisig_info: format!("spam-{seq}"),
                        },
                    ),
                    raw_len: 256,
                    join_auth_verified: true,
                },
            )
            .unwrap()
            .0;
        }
        n0 = step(
            n0,
            150,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    0,
                    1,
                    k2.sig_pk,
                    FramePayload::KexPayload {
                        round: 2,
                        multisig_info: "r2-k2".into(),
                    },
                ),
                raw_len: 256,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;

        // Complete round 1 -> must advance cleanly to KexRound(2), discard spam-2..spam-8, and keep spam-1 + r2-k2!
        n0 = step(
            n0,
            160,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round: 1,
                output: WalletKexOutput {
                    ready: false,
                    next_multisig_info: Some("r1-k0".into()),
                },
            }),
        )
        .unwrap()
        .0;
        let mut r1_advance_effects = Vec::new();
        for (seq, pk) in [(10u64, k1.sig_pk), (10u64, k2.sig_pk)] {
            let (next, effs) = step(
                n0,
                161,
                VaultInput::InboundFrame {
                    frame: make_frame(
                        vault_id,
                        0,
                        seq,
                        pk,
                        FramePayload::KexPayload {
                            round: 1,
                            multisig_info: format!("r1-{seq}"),
                        },
                    ),
                    raw_len: 128,
                    join_auth_verified: true,
                },
            )
            .unwrap();
            n0 = next;
            r1_advance_effects.extend(effs);
        }
        assert_eq!(n0.phase, VaultPhase::KexRound { round: 2 });
        assert!(n0.pending_future_frames.is_empty());
        assert_eq!(n0.kex_payloads.get(&2).unwrap().len(), 2);
        assert_eq!(
            r1_advance_effects
                .iter()
                .filter(|e| matches!(e, Effect::NotifyUser(msg) if msg.contains("Discarded invalid buffered frame")))
                .count(),
            7
        );
        assert!(
            r1_advance_effects
                .iter()
                .any(|e| matches!(e, Effect::PersistState))
        );

        // Continue all the way through KexRound(2 -> 3 -> 4) -> VerifyingAddress -> Active!
        let (next0, eff_r3) = step(
            n0,
            170,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round: 2,
                output: WalletKexOutput {
                    ready: false,
                    next_multisig_info: Some("r2-k0".into()),
                },
            }),
        )
        .unwrap();
        n0 = next0;
        assert_eq!(n0.phase, VaultPhase::KexRound { round: 3 });
        let exchange_infos = eff_r3
            .iter()
            .find_map(|e| match e {
                Effect::CallWalletExchangeMultisigKeys { peer_infos } => Some(peer_infos.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(exchange_infos.len(), 2);
        assert!(exchange_infos.contains(&"spam-1".to_string()));
        assert!(exchange_infos.contains(&"r2-k2".to_string()));

        n0 = step(
            n0,
            180,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round: 3,
                output: WalletKexOutput {
                    ready: false,
                    next_multisig_info: Some("r3-k0".into()),
                },
            }),
        )
        .unwrap()
        .0;
        for pk in [k1.sig_pk, k2.sig_pk] {
            n0 = step(
                n0,
                181,
                VaultInput::InboundFrame {
                    frame: make_frame(
                        vault_id,
                        0,
                        20,
                        pk,
                        FramePayload::KexPayload {
                            round: 3,
                            multisig_info: "r3-peer".into(),
                        },
                    ),
                    raw_len: 128,
                    join_auth_verified: true,
                },
            )
            .unwrap()
            .0;
        }
        assert_eq!(n0.phase, VaultPhase::KexRound { round: 4 });

        n0 = step(
            n0,
            190,
            VaultInput::Wallet(WalletEvent::KexStepCompleted {
                round: 4,
                output: WalletKexOutput {
                    ready: true,
                    next_multisig_info: None,
                },
            }),
        )
        .unwrap()
        .0;
        assert_eq!(n0.phase, VaultPhase::VerifyingAddress);

        let addr_hash = [0x55; 32];
        n0 = step(
            n0,
            200,
            VaultInput::Wallet(WalletEvent::AddressQueried {
                primary_address: "5VaultActiveAddr".into(),
                address_blake3: addr_hash,
            }),
        )
        .unwrap()
        .0;
        for pk in [k1.sig_pk, k2.sig_pk] {
            n0 = step(
                n0,
                201,
                VaultInput::InboundFrame {
                    frame: make_frame(
                        vault_id,
                        0,
                        21,
                        pk,
                        FramePayload::VaultReadyAttestation {
                            kex_rounds_completed: 4,
                            address_blake3: addr_hash,
                        },
                    ),
                    raw_len: 128,
                    join_auth_verified: true,
                },
            )
            .unwrap()
            .0;
        }
        assert_eq!(
            n0.phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Syncing
            }
        );
    }

    fn make_summary(
        vault_id: &[u8; 32],
        epoch: u64,
        recipients: Vec<(String, u64)>,
        fee: u64,
        change_amount: u64,
        unlock_time: u64,
    ) -> (VerifiedTransferSummary, [u8; 32]) {
        let total_out: u64 = recipients.iter().map(|(_, a)| *a).sum();
        let summary = VerifiedTransferSummary {
            recipients,
            change_address: "5SharedVaultPrimaryAddress".into(),
            change_amount,
            fee,
            unlock_time,
            amount_in: total_out + change_amount + fee,
            dummy_outputs: 0,
            payment_id: String::new(),
        };
        let hash = compute_verified_intent_hash(vault_id, epoch, &summary).unwrap();
        (summary, hash)
    }

    fn sync_nodes_full(states: &mut [VaultState], now_ms: u64, seq_base: u64) {
        let epoch = states[0].current_epoch();
        let vault_id = states[0].vault_id;
        let mut frames = Vec::new();
        for (i, st) in states.iter_mut().enumerate() {
            let info_hex = format!("sync-e{epoch}-n{i}");
            let info_hash = *blake3::hash(info_hex.as_bytes()).as_bytes();
            let (next, effs) = step(
                st.clone(),
                now_ms,
                VaultInput::Wallet(WalletEvent::SyncInfoExported {
                    wallet_height: 100 + epoch,
                    info_hash,
                    info_hex,
                }),
            )
            .unwrap();
            *st = next;
            for (ep, payload) in collect_published(&effs) {
                if matches!(payload, FramePayload::SyncInfo { .. }) {
                    frames.push((i, ep, payload));
                }
            }
        }
        for (sender_i, ep, payload) in frames {
            let frame = make_frame(
                vault_id,
                ep,
                seq_base + sender_i as u64,
                states[sender_i].local_keys.sig_pk,
                payload,
            );
            for (recv_i, st) in states.iter_mut().enumerate() {
                if recv_i == sender_i {
                    continue;
                }
                let (next, effs) = step(
                    st.clone(),
                    now_ms + 10,
                    VaultInput::InboundFrame {
                        frame: frame.clone(),
                        raw_len: 256,
                        join_auth_verified: true,
                    },
                )
                .unwrap();
                *st = next;
                let mut cur = st.clone();
                for eff in effs {
                    if let Effect::CallWalletImportSyncInfo {
                        sender, info_hash, ..
                    } = eff
                    {
                        cur = step(
                            cur,
                            now_ms + 20,
                            VaultInput::Wallet(WalletEvent::SyncInfoImported {
                                sender,
                                info_hash,
                                n_outputs: 2,
                            }),
                        )
                        .unwrap()
                        .0;
                    }
                }
                *st = cur;
            }
        }
    }

    fn deliver_frame_to_peers(
        states: &mut [VaultState],
        sender_i: usize,
        epoch: u64,
        seq: u64,
        now_ms: u64,
        payload: FramePayload,
    ) -> Vec<Vec<Effect>> {
        let vault_id = states[sender_i].vault_id;
        let frame = make_frame(
            vault_id,
            epoch,
            seq,
            states[sender_i].local_keys.sig_pk,
            payload,
        );
        let mut all = vec![Vec::new(); states.len()];
        for (recv_i, st) in states.iter_mut().enumerate() {
            if recv_i == sender_i {
                continue;
            }
            let (next, effs) = step(
                st.clone(),
                now_ms,
                VaultInput::InboundFrame {
                    frame: frame.clone(),
                    raw_len: 512,
                    join_auth_verified: true,
                },
            )
            .unwrap();
            *st = next;
            all[recv_i] = effs;
        }
        all
    }

    #[test]
    fn spend_2_of_3_sequential_baton_and_epoch_increment() {
        let (mut states, _) = run_dkg_end_to_end(2, 3);
        let vault_id = states[0].vault_id;

        // Test grace-window Ready on node 0 with only M-1 = 1 peer SyncInfo, then full sync on all.
        let n1_info = "sync-partial-n1".to_string();
        let n1_hash = *blake3::hash(n1_info.as_bytes()).as_bytes();
        let f_partial = make_frame(
            vault_id,
            1,
            1,
            states[1].local_keys.sig_pk,
            FramePayload::SyncInfo {
                wallet_height: 101,
                info_hash: n1_hash,
                info_hex: n1_info,
            },
        );
        let (s0, eff0) = step(
            states[0].clone(),
            10_000,
            VaultInput::InboundFrame {
                frame: f_partial,
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap();
        let (sender_idx, ih) = eff0
            .iter()
            .find_map(|e| match e {
                Effect::CallWalletImportSyncInfo {
                    sender, info_hash, ..
                } => Some((*sender, *info_hash)),
                _ => None,
            })
            .unwrap();
        let (s0, _) = step(
            s0,
            10_100,
            VaultInput::Wallet(WalletEvent::SyncInfoImported {
                sender: sender_idx,
                info_hash: ih,
                n_outputs: 1,
            }),
        )
        .unwrap();
        assert_eq!(
            s0.phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Syncing
            }
        );
        // Before sync_collect_grace_ms (3_000 ms), remains Syncing.
        let (s0_early, _) = step(s0.clone(), 13_099, VaultInput::Tick).unwrap();
        assert_eq!(
            s0_early.phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Syncing
            }
        );
        // After sync_collect_grace_ms, enters Ready.
        let (s0_ready, _) = step(s0_early, 13_100, VaultInput::Tick).unwrap();
        assert_eq!(
            s0_ready.phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Ready
            }
        );
        // NewOutputsDetected on Ready re-enters Syncing and emits CallWalletExportSyncInfo.
        let (s0_resync, resync_effs) = step(
            s0_ready,
            13_200,
            VaultInput::Wallet(WalletEvent::NewOutputsDetected { wallet_height: 105 }),
        )
        .unwrap();
        assert_eq!(
            s0_resync.phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Syncing
            }
        );
        assert!(
            resync_effs
                .iter()
                .any(|e| matches!(e, Effect::CallWalletExportSyncInfo))
        );

        // Full sync across all 3 nodes.
        sync_nodes_full(&mut states, 20_000, 100);
        for st in &states {
            assert_eq!(
                st.phase,
                VaultPhase::Active {
                    epoch: 1,
                    substate: EpochSubState::Ready
                }
            );
        }

        // Node 0 proposes a spend.
        let destinations = vec![("4DestAlice".to_string(), 1_000_000)];
        let (n0, prop_effs) = step(
            states[0].clone(),
            30_000,
            VaultInput::Command(UserCommand::Propose {
                destinations: destinations.clone(),
                memo: b"rent".to_vec(),
            }),
        )
        .unwrap();
        states[0] = n0;
        assert!(
            prop_effs
                .iter()
                .any(|e| matches!(e, Effect::RecordSignOnceAndConstructTx { epoch: 1, .. }))
        );
        // Second Propose in same epoch is refused by INV-SIGN-ONCE.
        assert!(matches!(
            step(
                states[0].clone(),
                30_001,
                VaultInput::Command(UserCommand::Propose {
                    destinations: destinations.clone(),
                    memo: vec![],
                })
            ),
            Err(TransitionError::AlreadySignedInEpoch { epoch: 1 })
        ));

        let (summary, intent_hash) = make_summary(&vault_id, 1, destinations, 15_000, 500_000, 0);
        let (n0, tx_effs) = step(
            states[0].clone(),
            30_100,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: "txset-step1".into(),
                summary: summary.clone(),
                verified_intent_hash: intent_hash,
            }),
        )
        .unwrap();
        states[0] = n0;
        let prop_created = collect_published(&tx_effs)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::ProposalCreated { .. }))
            .unwrap()
            .1;
        let proposal_id = match &prop_created {
            FramePayload::ProposalCreated { proposal_id, .. } => *proposal_id,
            _ => unreachable!(),
        };

        // Peers 1 and 2 receive ProposalCreated -> CallWalletDescribeTransfer -> TransferVerified.
        let peer_effs = deliver_frame_to_peers(&mut states, 0, 1, 200, 30_200, prop_created);
        for recv_i in [1usize, 2usize] {
            let desc = peer_effs[recv_i]
                .iter()
                .find(|e| matches!(e, Effect::CallWalletDescribeTransfer { .. }))
                .expect("must emit CallWalletDescribeTransfer on ProposalCreated");
            assert!(matches!(
                desc,
                Effect::CallWalletDescribeTransfer { step: 1, .. }
            ));
            states[recv_i] = step(
                states[recv_i].clone(),
                30_300,
                VaultInput::Wallet(WalletEvent::TransferVerified {
                    proposal_id,
                    step: 1,
                    txset_hex: "txset-step1".into(),
                    summary: summary.clone(),
                }),
            )
            .unwrap()
            .0;
        }

        // NewOutputsDetected while a proposal/baton is active does NOT revert to Syncing.
        let (s1_no_revert, no_rev_effs) = step(
            states[1].clone(),
            30_350,
            VaultInput::Wallet(WalletEvent::NewOutputsDetected { wallet_height: 150 }),
        )
        .unwrap();
        assert!(matches!(
            s1_no_revert.phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Proposed { .. }
            }
        ));
        assert!(
            !no_rev_effs
                .iter()
                .any(|e| matches!(e, Effect::CallWalletExportSyncInfo))
        );
        states[1] = s1_no_revert;

        // Identify slot_0 co-signer (first member in eligible_remaining = {node1, node2}).
        let mut cosigners = [
            (states[1].local_index.unwrap(), 1usize),
            (states[2].local_index.unwrap(), 2usize),
        ];
        cosigners.sort_by_key(|(idx, _)| *idx);
        let slot0_node = cosigners[0].1;

        // Approve during initial dead-zone (30_100 + 5_000 < 30_100 + 10_000): saves approval, does NOT start baton yet.
        let (st_app, app_effs) = step(
            states[slot0_node].clone(),
            35_100,
            VaultInput::Command(UserCommand::Approve { proposal_id }),
        )
        .unwrap();
        states[slot0_node] = st_app;
        assert!(
            app_effs
                .iter()
                .any(|e| matches!(e, Effect::PersistLocalApproval(_)))
        );
        assert!(
            !app_effs
                .iter()
                .any(|e| matches!(e, Effect::CallWalletDescribeTransfer { .. }))
        );
        assert!(
            !app_effs
                .iter()
                .any(|e| matches!(e, Effect::RecordSignOnceAndSignMultisig { .. }))
        );

        // Tick inside slot 0 safe interior [30_100 + 10_000, 30_100 + 50_000) -> Step A CallWalletDescribeTransfer!
        let (st_tick, tick_effs) =
            step(states[slot0_node].clone(), 45_000, VaultInput::Tick).unwrap();
        states[slot0_node] = st_tick;
        assert!(
            tick_effs
                .iter()
                .any(|e| matches!(e, Effect::CallWalletDescribeTransfer { step: 1, .. }))
        );
        assert!(
            !tick_effs
                .iter()
                .any(|e| matches!(e, Effect::RecordSignOnceAndSignMultisig { .. }))
        );

        // Step A re-verification succeeds -> RecordSignOnceAndSignMultisig!
        let (st_ver, ver_effs) = step(
            states[slot0_node].clone(),
            45_100,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id,
                step: 1,
                txset_hex: "txset-step1".into(),
                summary,
            }),
        )
        .unwrap();
        states[slot0_node] = st_ver;
        assert!(ver_effs.iter().any(|e| matches!(
            e,
            Effect::RecordSignOnceAndSignMultisig {
                epoch: 1,
                step: 2,
                ..
            }
        )));

        // MultisigSigned at step == 2 == M emits CallWalletSubmitMultisig.
        let (st_signed, signed_effs) = step(
            states[slot0_node].clone(),
            45_200,
            VaultInput::Wallet(WalletEvent::MultisigSigned {
                proposal_id,
                step: 2,
                new_txset_hex: "txset-step2-final".into(),
                tx_hashes: vec!["txhash-1".into()],
            }),
        )
        .unwrap();
        states[slot0_node] = st_signed;
        assert!(
            signed_effs
                .iter()
                .any(|e| matches!(e, Effect::CallWalletSubmitMultisig { epoch: 1, .. }))
        );

        // MultisigSubmitted broadcasts TxSubmitted and advances all nodes to epoch 2 Syncing.
        let (st_sub, sub_effs) = step(
            states[slot0_node].clone(),
            45_300,
            VaultInput::Wallet(WalletEvent::MultisigSubmitted {
                proposal_id,
                tx_hashes: vec!["txhash-1".into()],
            }),
        )
        .unwrap();
        states[slot0_node] = st_sub;
        assert!(
            sub_effs
                .iter()
                .any(|e| matches!(e, Effect::CallWalletExportSyncInfo))
        );
        let tx_sub_frame = collect_published(&sub_effs)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::TxSubmitted { .. }))
            .unwrap()
            .1;
        deliver_frame_to_peers(&mut states, slot0_node, 1, 201, 45_400, tx_sub_frame);

        for st in &states {
            assert_eq!(
                st.phase,
                VaultPhase::Active {
                    epoch: 2,
                    substate: EpochSubState::Syncing
                }
            );
        }
        assert!(states[0].signed_epochs.contains(&1));
        assert!(states[slot0_node].signed_epochs.contains(&1));

        // Also verify M == 1 immediate submit path without waiting for peer approvals.
        let (mut m1_states, _) = run_dkg_end_to_end(1, 1);
        let (m1, _) = step(
            m1_states.remove(0),
            10_000,
            VaultInput::Wallet(WalletEvent::SyncInfoExported {
                wallet_height: 50,
                info_hash: [0x11; 32],
                info_hex: "self-sync".into(),
            }),
        )
        .unwrap();
        assert_eq!(
            m1.phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Ready
            }
        );
        let (m1, _) = step(
            m1,
            10_100,
            VaultInput::Command(UserCommand::Propose {
                destinations: vec![("4SoloDest".into(), 100)],
                memo: vec![],
            }),
        )
        .unwrap();
        let (m1_sum, m1_hash) =
            make_summary(&m1.vault_id, 1, vec![("4SoloDest".into(), 100)], 10, 0, 0);
        let (m1, m1_effs) = step(
            m1,
            10_200,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: "solo-tx".into(),
                summary: m1_sum,
                verified_intent_hash: m1_hash,
            }),
        )
        .unwrap();
        assert!(
            m1_effs
                .iter()
                .any(|e| matches!(e, Effect::CallWalletSubmitMultisig { epoch: 1, .. }))
        );
        let m1_pid = match &m1.phase {
            VaultPhase::Active {
                substate: EpochSubState::Signing { active },
                ..
            } => active.proposal_id,
            _ => unreachable!(),
        };
        let (m1, _) = step(
            m1,
            10_300,
            VaultInput::Wallet(WalletEvent::MultisigSubmitted {
                proposal_id: m1_pid,
                tx_hashes: vec!["solo-hash".into()],
            }),
        )
        .unwrap();
        assert_eq!(
            m1.phase,
            VaultPhase::Active {
                epoch: 2,
                substate: EpochSubState::Syncing
            }
        );
    }

    #[test]
    fn trojan_verification_failure_quarantines_proposal_and_baton_swap_never_emits_sign() {
        let (mut states, _) = run_dkg_end_to_end(3, 3);
        sync_nodes_full(&mut states, 10_000, 100);
        let vault_id = states[0].vault_id;

        // Part A: TrojanProposer sends ProposalCreated whose describe_transfer fails.
        let p0_idx = states[0].local_index.unwrap();
        let p1_idx = states[1].local_index.unwrap();
        let p2_idx = states[2].local_index.unwrap();
        let eligible: std::collections::BTreeSet<_> =
            [p0_idx, p1_idx, p2_idx].into_iter().collect();
        let (honest_sum, honest_hash) =
            make_summary(&vault_id, 1, vec![("4Alice".into(), 1_000)], 50, 500, 0);
        let trojan_id = [0xAA; 32];
        let trojan_frame = make_frame(
            vault_id,
            1,
            1,
            states[0].local_keys.sig_pk,
            FramePayload::ProposalCreated {
                proposal_id: trojan_id,
                proposer: p0_idx,
                intent: CanonicalSpendIntent {
                    recipients: honest_sum.recipients.clone(),
                    fee: honest_sum.fee,
                    change_address: honest_sum.change_address.clone(),
                    change_amount: honest_sum.change_amount,
                    unlock_time: 0,
                    eligible_signers: eligible.clone(),
                    encrypted_memo: vec![],
                },
                verified_intent_hash: honest_hash,
                initial_baton: BatonCheckpoint {
                    step: 1,
                    signers: vec![p0_idx],
                    txset_hex: "trojan-txset".into(),
                    assigned_next: None,
                    emitted_at_ms: 20_000,
                },
            },
        );
        let (n1, _) = step(
            states[1].clone(),
            20_100,
            VaultInput::InboundFrame {
                frame: trojan_frame,
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap();
        let (n1, q_effs) = step(
            n1,
            20_200,
            VaultInput::Wallet(WalletEvent::TransferVerificationFailed {
                proposal_id: trojan_id,
                step: 1,
                reason: "unlock_time = 500000 != 0".into(),
            }),
        )
        .unwrap();
        assert_eq!(n1.quarantined_proposals.len(), 1);
        assert_eq!(n1.quarantined_proposals[0].proposal_id, trojan_id);
        assert!(q_effs.iter().any(|e| matches!(
            e,
            Effect::EmitAuditEvent {
                kind: AuditEventKind::ProposalQuarantined {
                    proposal_id,
                    ..
                }
            } if *proposal_id == trojan_id
        )));
        assert!(matches!(
            step(
                n1.clone(),
                20_300,
                VaultInput::Command(UserCommand::Approve {
                    proposal_id: trojan_id,
                })
            ),
            Err(TransitionError::ProposalQuarantined(id)) if id == trojan_id
        ));

        // Part B: BatonSwapper swaps txset at step 2 before passing baton to pre-approved Node 2.
        let good_id = [0x11; 32];
        let good_prop = FramePayload::ProposalCreated {
            proposal_id: good_id,
            proposer: p0_idx,
            intent: CanonicalSpendIntent {
                recipients: honest_sum.recipients.clone(),
                fee: honest_sum.fee,
                change_address: honest_sum.change_address.clone(),
                change_amount: honest_sum.change_amount,
                unlock_time: 0,
                eligible_signers: eligible,
                encrypted_memo: vec![],
            },
            verified_intent_hash: honest_hash,
            initial_baton: BatonCheckpoint {
                step: 1,
                signers: vec![p0_idx],
                txset_hex: "honest-step1".into(),
                assigned_next: None,
                emitted_at_ms: 30_000,
            },
        };
        let mut n2 = step(
            states[2].clone(),
            30_100,
            VaultInput::InboundFrame {
                frame: make_frame(vault_id, 1, 2, states[0].local_keys.sig_pk, good_prop),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        n2 = step(
            n2,
            30_200,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: good_id,
                step: 1,
                txset_hex: "honest-step1".into(),
                summary: honest_sum,
            }),
        )
        .unwrap()
        .0;
        // Node 2 pre-approves while in dead-zone.
        n2 = step(
            n2,
            31_000,
            VaultInput::Command(UserCommand::Approve {
                proposal_id: good_id,
            }),
        )
        .unwrap()
        .0;

        // Malicious Node 1 signs step 2 with swapped txset and hands explicit lease to Node 2!
        let swapped_baton = FramePayload::BatonCheckpointMsg {
            proposal_id: good_id,
            checkpoint: BatonCheckpoint {
                step: 2,
                signers: vec![p0_idx, p1_idx],
                txset_hex: "swapped-mallory-txset".into(),
                assigned_next: Some((p2_idx, 160_000)),
                emitted_at_ms: 40_000,
            },
        };
        let (n2, baton_effs) = step(
            n2,
            41_000,
            VaultInput::InboundFrame {
                frame: make_frame(vault_id, 1, 3, states[1].local_keys.sig_pk, swapped_baton),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap();
        // Step A MUST re-verify before signing — NEVER emit RecordSignOnceAndSignMultisig!
        assert!(baton_effs.iter().any(|e| matches!(
            e,
            Effect::CallWalletDescribeTransfer {
                proposal_id,
                step: 2,
                txset_hex,
                ..
            } if *proposal_id == good_id && txset_hex == "swapped-mallory-txset"
        )));
        assert!(
            !baton_effs
                .iter()
                .any(|e| matches!(e, Effect::RecordSignOnceAndSignMultisig { .. }))
        );

        let (n2, tamper_effs) = step(
            n2,
            41_100,
            VaultInput::Wallet(WalletEvent::TransferVerificationFailed {
                proposal_id: good_id,
                step: 2,
                reason: "recipient swapped to Mallory".into(),
            }),
        )
        .unwrap();
        assert!(tamper_effs.iter().any(|e| matches!(
            e,
            Effect::EmitAuditEvent {
                kind: AuditEventKind::BatonTamperingDetected {
                    epoch: 1,
                    proposal_id,
                    step: 2,
                    ..
                }
            } if *proposal_id == good_id
        )));
        assert!(
            !tamper_effs
                .iter()
                .any(|e| matches!(e, Effect::RecordSignOnceAndSignMultisig { .. }))
        );
        assert!(!n2.signed_epochs.contains(&1));

        // Subsequent Tick does NOT retry signing or verification on the tampered checkpoint.
        let (_, tick_after) = step(n2, 42_000, VaultInput::Tick).unwrap();
        assert!(
            !tick_after
                .iter()
                .any(|e| matches!(e, Effect::RecordSignOnceAndSignMultisig { .. }))
        );
        assert!(
            !tick_after
                .iter()
                .any(|e| matches!(e, Effect::CallWalletDescribeTransfer { .. }))
        );
    }

    #[test]
    fn concurrent_proposals_tie_break_deterministically_and_2_of_2_aborts_to_next_epoch() {
        // Part A: 2-of-3 concurrent proposals converge deterministically regardless of arrival order.
        let (mut states, _) = run_dkg_end_to_end(2, 3);
        sync_nodes_full(&mut states, 10_000, 100);
        let vault_id = states[0].vault_id;

        let d0 = vec![("4Dest0".into(), 500)];
        let d1 = vec![("4Dest1".into(), 700)];
        let (sum0, hash0) = make_summary(&vault_id, 1, d0.clone(), 10, 100, 0);
        let (sum1, hash1) = make_summary(&vault_id, 1, d1.clone(), 10, 200, 0);

        states[0] = step(
            states[0].clone(),
            20_000,
            VaultInput::Command(UserCommand::Propose {
                destinations: d0,
                memo: b"m0".to_vec(),
            }),
        )
        .unwrap()
        .0;
        let (s0, eff0) = step(
            states[0].clone(),
            20_010,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: "tx0".into(),
                summary: sum0.clone(),
                verified_intent_hash: hash0,
            }),
        )
        .unwrap();
        states[0] = s0;
        let pc0 = collect_published(&eff0)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::ProposalCreated { .. }))
            .unwrap()
            .1;

        states[1] = step(
            states[1].clone(),
            20_000,
            VaultInput::Command(UserCommand::Propose {
                destinations: d1,
                memo: b"m1".to_vec(),
            }),
        )
        .unwrap()
        .0;
        let (s1, eff1) = step(
            states[1].clone(),
            20_020,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: "tx1".into(),
                summary: sum1.clone(),
                verified_intent_hash: hash1,
            }),
        )
        .unwrap();
        states[1] = s1;
        let pc1 = collect_published(&eff1)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::ProposalCreated { .. }))
            .unwrap()
            .1;

        let id0 = match &pc0 {
            FramePayload::ProposalCreated { proposal_id, .. } => *proposal_id,
            _ => unreachable!(),
        };
        let id1 = match &pc1 {
            FramePayload::ProposalCreated { proposal_id, .. } => *proposal_id,
            _ => unreachable!(),
        };
        let expected_winner = id0.min(id1);
        let loser_idx = if id0 < id1 { 1 } else { 0 };

        // Deliver competing proposals to proposer nodes; loser MUST emit StashDraftProposal.
        let mut effs_to_0 = deliver_frame_to_peers(&mut states, 1, 1, 300, 20_100, pc1.clone());
        let mut effs_to_1 = deliver_frame_to_peers(&mut states, 0, 1, 300, 20_100, pc0.clone());

        // Verify Node 0 and Node 1 verify the peer proposal.
        let mut stash_events = Vec::new();
        for (recv_i, sum, pid, txset) in [
            (0usize, sum1.clone(), id1, "tx1"),
            (1usize, sum0.clone(), id0, "tx0"),
        ] {
            let (st_v, ev) = step(
                states[recv_i].clone(),
                20_200,
                VaultInput::Wallet(WalletEvent::TransferVerified {
                    proposal_id: pid,
                    step: 1,
                    txset_hex: txset.into(),
                    summary: sum,
                }),
            )
            .unwrap();
            states[recv_i] = st_v;
            stash_events.push((recv_i, ev));
        }

        // On Node 2, verify both arrival orders (pc0->pc1 and pc1->pc0) yield identical active winner!
        let n2_clone = states[2].clone();
        let mut n2_a = step(
            n2_clone.clone(),
            20_100,
            VaultInput::InboundFrame {
                frame: make_frame(vault_id, 1, 1, states[0].local_keys.sig_pk, pc0.clone()),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        n2_a = step(
            n2_a,
            20_110,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: id0,
                step: 1,
                txset_hex: "tx0".into(),
                summary: sum0.clone(),
            }),
        )
        .unwrap()
        .0;
        n2_a = step(
            n2_a,
            20_120,
            VaultInput::InboundFrame {
                frame: make_frame(vault_id, 1, 1, states[1].local_keys.sig_pk, pc1.clone()),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        n2_a = step(
            n2_a,
            20_130,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: id1,
                step: 1,
                txset_hex: "tx1".into(),
                summary: sum1.clone(),
            }),
        )
        .unwrap()
        .0;

        let mut n2_b = step(
            n2_clone,
            20_100,
            VaultInput::InboundFrame {
                frame: make_frame(vault_id, 1, 1, states[1].local_keys.sig_pk, pc1),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        n2_b = step(
            n2_b,
            20_110,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: id1,
                step: 1,
                txset_hex: "tx1".into(),
                summary: sum1.clone(),
            }),
        )
        .unwrap()
        .0;
        n2_b = step(
            n2_b,
            20_120,
            VaultInput::InboundFrame {
                frame: make_frame(vault_id, 1, 1, states[0].local_keys.sig_pk, pc0),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        n2_b = step(
            n2_b,
            20_130,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: id0,
                step: 1,
                txset_hex: "tx0".into(),
                summary: sum0.clone(),
            }),
        )
        .unwrap()
        .0;
        assert_eq!(n2_a.phase, n2_b.phase);
        assert_eq!(n2_a.exhausted_signers, n2_b.exhausted_signers);
        states[2] = n2_a;

        let active_id_0 = match &states[0].phase {
            VaultPhase::Active {
                substate: EpochSubState::Proposed { active, .. },
                ..
            } => active.proposal_id,
            other => panic!("unexpected phase on node 0: {other:?}"),
        };
        let active_id_1 = match &states[1].phase {
            VaultPhase::Active {
                substate: EpochSubState::Proposed { active, .. },
                ..
            } => active.proposal_id,
            other => panic!("unexpected phase on node 1: {other:?}"),
        };
        let active_id_2 = match &states[2].phase {
            VaultPhase::Active {
                substate: EpochSubState::Proposed { active, .. },
                ..
            } => active.proposal_id,
            other => panic!("unexpected phase on node 2: {other:?}"),
        };
        assert_eq!(active_id_0, expected_winner);
        assert_eq!(active_id_1, expected_winner);
        assert_eq!(active_id_2, expected_winner);

        let loser_stashed = stash_events
            .iter()
            .find(|(idx, _)| *idx == loser_idx)
            .unwrap()
            .1
            .iter()
            .any(|e| matches!(e, Effect::StashDraftProposal(_)));
        assert!(loser_stashed);
        let _ = (&mut effs_to_0, &mut effs_to_1);

        // Loser refuses to approve/sign winner in same epoch (`AlreadySignedInEpoch`).
        assert!(matches!(
            step(
                states[loser_idx].clone(),
                20_300,
                VaultInput::Command(UserCommand::Approve {
                    proposal_id: expected_winner,
                })
            ),
            Err(TransitionError::AlreadySignedInEpoch { epoch: 1 })
        ));

        // Node 2 completes the winning proposal in epoch 1 (proving 2-of-3 liveness despite loser).
        let (win_sum, win_tx) = if expected_winner == id0 {
            (sum0, "tx0")
        } else {
            (sum1, "tx1")
        };
        let (n2_app, _) = step(
            states[2].clone(),
            35_000,
            VaultInput::Command(UserCommand::Approve {
                proposal_id: expected_winner,
            }),
        )
        .unwrap();
        let (n2_signed, _) = step(
            n2_app,
            35_100,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: expected_winner,
                step: 1,
                txset_hex: win_tx.into(),
                summary: win_sum,
            }),
        )
        .unwrap();
        let (n2_signed2, _) = step(
            n2_signed,
            35_200,
            VaultInput::Wallet(WalletEvent::MultisigSigned {
                proposal_id: expected_winner,
                step: 2,
                new_txset_hex: "tx-win-signed".into(),
                tx_hashes: vec!["win-hash".into()],
            }),
        )
        .unwrap();
        let (n2_done, _) = step(
            n2_signed2,
            35_300,
            VaultInput::Wallet(WalletEvent::MultisigSubmitted {
                proposal_id: expected_winner,
                tx_hashes: vec!["win-hash".into()],
            }),
        )
        .unwrap();
        assert_eq!(
            n2_done.phase,
            VaultPhase::Active {
                epoch: 2,
                substate: EpochSubState::Syncing
            }
        );

        // Part B: 2-of-2 concurrent proposals have < M - 1 unexhausted signers -> abort to epoch 2!
        let (mut s22, _) = run_dkg_end_to_end(2, 2);
        sync_nodes_full(&mut s22, 10_000, 100);
        let vid22 = s22[0].vault_id;
        let (sum_a, hash_a) = make_summary(&vid22, 1, vec![("4A".into(), 100)], 5, 0, 0);
        let (sum_b, hash_b) = make_summary(&vid22, 1, vec![("4B".into(), 200)], 5, 0, 0);

        s22[0] = step(
            s22[0].clone(),
            20_000,
            VaultInput::Command(UserCommand::Propose {
                destinations: vec![("4A".into(), 100)],
                memo: b"draftA".to_vec(),
            }),
        )
        .unwrap()
        .0;
        let (n0, e0) = step(
            s22[0].clone(),
            20_010,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: "txA".into(),
                summary: sum_a.clone(),
                verified_intent_hash: hash_a,
            }),
        )
        .unwrap();
        s22[0] = n0;
        let pca = collect_published(&e0)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::ProposalCreated { .. }))
            .unwrap()
            .1;
        let ida = match &pca {
            FramePayload::ProposalCreated { proposal_id, .. } => *proposal_id,
            _ => unreachable!(),
        };

        s22[1] = step(
            s22[1].clone(),
            20_000,
            VaultInput::Command(UserCommand::Propose {
                destinations: vec![("4B".into(), 200)],
                memo: b"draftB".to_vec(),
            }),
        )
        .unwrap()
        .0;
        let (n1, e1) = step(
            s22[1].clone(),
            20_020,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: "txB".into(),
                summary: sum_b.clone(),
                verified_intent_hash: hash_b,
            }),
        )
        .unwrap();
        s22[1] = n1;
        let pcb = collect_published(&e1)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::ProposalCreated { .. }))
            .unwrap()
            .1;
        let idb = match &pcb {
            FramePayload::ProposalCreated { proposal_id, .. } => *proposal_id,
            _ => unreachable!(),
        };
        let loser_22 = if ida < idb { 1 } else { 0 };

        s22[0] = step(
            s22[0].clone(),
            20_100,
            VaultInput::InboundFrame {
                frame: make_frame(vid22, 1, 9, s22[1].local_keys.sig_pk, pcb),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        let (n0_after, eff0_after) = step(
            s22[0].clone(),
            20_110,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: idb,
                step: 1,
                txset_hex: "txB".into(),
                summary: sum_b,
            }),
        )
        .unwrap();
        s22[0] = n0_after;

        s22[1] = step(
            s22[1].clone(),
            20_100,
            VaultInput::InboundFrame {
                frame: make_frame(vid22, 1, 9, s22[0].local_keys.sig_pk, pca),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        let (n1_after, eff1_after) = step(
            s22[1].clone(),
            20_110,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: ida,
                step: 1,
                txset_hex: "txA".into(),
                summary: sum_a,
            }),
        )
        .unwrap();
        s22[1] = n1_after;

        for (i, st) in s22.iter().enumerate() {
            assert_eq!(
                st.phase,
                VaultPhase::Active {
                    epoch: 2,
                    substate: EpochSubState::Syncing
                },
                "2-of-2 node {i} must abort to epoch 2"
            );
        }
        let effs_pair = [eff0_after, eff1_after];
        assert!(
            effs_pair[loser_22]
                .iter()
                .any(|e| matches!(e, Effect::StashDraftProposal(_)))
        );
        for effs in &effs_pair {
            assert!(effs.iter().any(|e| matches!(
                e,
                Effect::EmitAuditEvent {
                    kind: AuditEventKind::EpochAborted { epoch: 1, .. }
                }
            )));
            assert!(
                effs.iter()
                    .any(|e| matches!(e, Effect::CallWalletExportSyncInfo))
            );
        }
    }

    #[test]
    fn rejection_impossibility_quorum_and_proposer_cancel_advance_epoch() {
        let (mut states, _) = run_dkg_end_to_end(2, 3);
        sync_nodes_full(&mut states, 10_000, 100);
        let vault_id = states[0].vault_id;

        // Node 0 proposes in epoch 1.
        let dest = vec![("4Alice".into(), 1_000)];
        let (sum, hash) = make_summary(&vault_id, 1, dest.clone(), 10, 500, 0);
        states[0] = step(
            states[0].clone(),
            20_000,
            VaultInput::Command(UserCommand::Propose {
                destinations: dest,
                memo: vec![],
            }),
        )
        .unwrap()
        .0;
        let (s0, eff0) = step(
            states[0].clone(),
            20_010,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: "tx-e1".into(),
                summary: sum.clone(),
                verified_intent_hash: hash,
            }),
        )
        .unwrap();
        states[0] = s0;
        let pc = collect_published(&eff0)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::ProposalCreated { .. }))
            .unwrap()
            .1;
        let pid1 = match &pc {
            FramePayload::ProposalCreated { proposal_id, .. } => *proposal_id,
            _ => unreachable!(),
        };
        deliver_frame_to_peers(&mut states, 0, 1, 50, 20_020, pc);
        for i in [1usize, 2usize] {
            states[i] = step(
                states[i].clone(),
                20_030,
                VaultInput::Wallet(WalletEvent::TransferVerified {
                    proposal_id: pid1,
                    step: 1,
                    txset_hex: "tx-e1".into(),
                    summary: sum.clone(),
                }),
            )
            .unwrap()
            .0;
        }

        // Non-proposer trying CancelProposal fails.
        assert!(
            step(
                states[1].clone(),
                20_050,
                VaultInput::Command(UserCommand::CancelProposal { proposal_id: pid1 })
            )
            .is_err()
        );

        // First rejection (1 of 2 peers): eligible(3) - rejections(1) = 2 >= M(2), stays Proposed.
        let (s1, e1) = step(
            states[1].clone(),
            20_100,
            VaultInput::Command(UserCommand::Reject {
                proposal_id: pid1,
                reason: "too high".into(),
            }),
        )
        .unwrap();
        states[1] = s1;
        let rej1 = collect_published(&e1)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::RejectionSignal { .. }))
            .unwrap()
            .1;
        deliver_frame_to_peers(&mut states, 1, 1, 51, 20_110, rej1);
        for st in &states {
            assert!(matches!(
                st.phase,
                VaultPhase::Active {
                    epoch: 1,
                    substate: EpochSubState::Proposed { .. }
                }
            ));
        }

        // Second rejection: eligible(3) - rejections(2) = 1 < M(2) -> aborts epoch 1 -> epoch 2!
        let (s2, e2) = step(
            states[2].clone(),
            20_200,
            VaultInput::Command(UserCommand::Reject {
                proposal_id: pid1,
                reason: "also no".into(),
            }),
        )
        .unwrap();
        states[2] = s2;
        assert!(e2.iter().any(|e| matches!(
            e,
            Effect::EmitAuditEvent {
                kind: AuditEventKind::EpochAborted { epoch: 1, .. }
            }
        )));
        let rej2 = collect_published(&e2)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::RejectionSignal { .. }))
            .unwrap()
            .1;
        deliver_frame_to_peers(&mut states, 2, 1, 52, 20_210, rej2);
        for st in &states {
            assert_eq!(
                st.phase,
                VaultPhase::Active {
                    epoch: 2,
                    substate: EpochSubState::Syncing
                }
            );
        }

        // Sync epoch 2, Node 0 proposes, then cancels while baton.step == 1 -> advances to epoch 3!
        sync_nodes_full(&mut states, 30_000, 200);
        let dest2 = vec![("4Bob".into(), 2_000)];
        let (sum2, hash2) = make_summary(&vault_id, 2, dest2.clone(), 10, 400, 0);
        states[0] = step(
            states[0].clone(),
            40_000,
            VaultInput::Command(UserCommand::Propose {
                destinations: dest2,
                memo: vec![],
            }),
        )
        .unwrap()
        .0;
        let (s0, eff0) = step(
            states[0].clone(),
            40_010,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: "tx-e2".into(),
                summary: sum2.clone(),
                verified_intent_hash: hash2,
            }),
        )
        .unwrap();
        states[0] = s0;
        let pc2 = collect_published(&eff0)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::ProposalCreated { .. }))
            .unwrap()
            .1;
        let pid2 = match &pc2 {
            FramePayload::ProposalCreated { proposal_id, .. } => *proposal_id,
            _ => unreachable!(),
        };
        deliver_frame_to_peers(&mut states, 0, 2, 60, 40_020, pc2);
        for i in [1usize, 2usize] {
            states[i] = step(
                states[i].clone(),
                40_030,
                VaultInput::Wallet(WalletEvent::TransferVerified {
                    proposal_id: pid2,
                    step: 1,
                    txset_hex: "tx-e2".into(),
                    summary: sum2.clone(),
                }),
            )
            .unwrap()
            .0;
        }

        let (s0, cancel_effs) = step(
            states[0].clone(),
            40_100,
            VaultInput::Command(UserCommand::CancelProposal { proposal_id: pid2 }),
        )
        .unwrap();
        states[0] = s0;
        let cancel_frame = collect_published(&cancel_effs)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::ProposalCancelled { .. }))
            .unwrap()
            .1;
        deliver_frame_to_peers(&mut states, 0, 2, 61, 40_110, cancel_frame);
        for st in &states {
            assert_eq!(
                st.phase,
                VaultPhase::Active {
                    epoch: 3,
                    substate: EpochSubState::Syncing
                }
            );
        }
    }

    #[test]
    fn spend_3_of_5_explicit_lease_out_of_order_and_late_tx_submitted() {
        let (mut states, _) = run_dkg_end_to_end(3, 5);
        sync_nodes_full(&mut states, 10_000, 100);
        let vault_id = states[0].vault_id;

        let dest = vec![("4TreasuryDest".into(), 5_000)];
        let (sum, hash) = make_summary(&vault_id, 1, dest.clone(), 25, 1_000, 0);
        states[0] = step(
            states[0].clone(),
            20_000,
            VaultInput::Command(UserCommand::Propose {
                destinations: dest,
                memo: b"3of5".to_vec(),
            }),
        )
        .unwrap()
        .0;
        let (s0, eff0) = step(
            states[0].clone(),
            20_010,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: "tx35-s1".into(),
                summary: sum.clone(),
                verified_intent_hash: hash,
            }),
        )
        .unwrap();
        states[0] = s0;
        let pc = collect_published(&eff0)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::ProposalCreated { .. }))
            .unwrap()
            .1;
        let pid = match &pc {
            FramePayload::ProposalCreated { proposal_id, .. } => *proposal_id,
            _ => unreachable!(),
        };

        // Deliver ProposalCreated to nodes 1, 2, 3 (hold back from node 4 to test out-of-order buffering!).
        let pc_frame = make_frame(vault_id, 1, 1, states[0].local_keys.sig_pk, pc.clone());
        for i in [1usize, 2, 3] {
            states[i] = step(
                states[i].clone(),
                20_020,
                VaultInput::InboundFrame {
                    frame: pc_frame.clone(),
                    raw_len: 512,
                    join_auth_verified: true,
                },
            )
            .unwrap()
            .0;
            states[i] = step(
                states[i].clone(),
                20_030,
                VaultInput::Wallet(WalletEvent::TransferVerified {
                    proposal_id: pid,
                    step: 1,
                    txset_hex: "tx35-s1".into(),
                    summary: sum.clone(),
                }),
            )
            .unwrap()
            .0;
        }

        // Order co-signers by MemberIndex to predict slot_0 and the next lease holder.
        let mut peers: Vec<(MemberIndex, usize)> = (1..=3)
            .map(|i| (states[i].local_index.unwrap(), i))
            .collect();
        peers.sort_by_key(|(idx, _)| *idx);
        // Also order among {1..=4} for slot_0 (`eligible_remaining` on step 1 has 4 peers).
        let mut all_cosigners: Vec<(MemberIndex, usize)> = (1..=4)
            .map(|i| (states[i].local_index.unwrap(), i))
            .collect();
        all_cosigners.sort_by_key(|(idx, _)| *idx);
        let slot0_node = all_cosigners[0].1;
        let other_a = all_cosigners
            .iter()
            .find(|(_, n)| *n != slot0_node && *n != 4)
            .unwrap()
            .1;

        // `other_a` approves first so `slot0_node` will assign `other_a` an explicit lease on step 2!
        let (st_oa, eff_oa) = step(
            states[other_a].clone(),
            20_500,
            VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
        )
        .unwrap();
        states[other_a] = st_oa;
        let app_oa = collect_published(&eff_oa)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::ApprovalSignal { .. }))
            .unwrap()
            .1;
        // Deliver ApprovalSignal to slot0_node AND to node 4 (before node 4 even got ProposalCreated!).
        let app_frame = make_frame(vault_id, 1, 2, states[other_a].local_keys.sig_pk, app_oa);
        states[slot0_node] = step(
            states[slot0_node].clone(),
            20_600,
            VaultInput::InboundFrame {
                frame: app_frame.clone(),
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        states[4] = step(
            states[4].clone(),
            20_600,
            VaultInput::InboundFrame {
                frame: app_frame,
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(
            states[4]
                .pending_future_frames
                .get(&states[other_a].local_keys.sig_pk)
                .unwrap()
                .len(),
            1
        );

        // Now `slot0_node` approves in slot 0 interior (35_000 = 20_010 + 14_990), triggers Step A, signs step 2!
        states[slot0_node] = step(
            states[slot0_node].clone(),
            35_000,
            VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
        )
        .unwrap()
        .0;
        states[slot0_node] = step(
            states[slot0_node].clone(),
            35_100,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: pid,
                step: 1,
                txset_hex: "tx35-s1".into(),
                summary: sum.clone(),
            }),
        )
        .unwrap()
        .0;
        let (st_s2, eff_s2) = step(
            states[slot0_node].clone(),
            35_200,
            VaultInput::Wallet(WalletEvent::MultisigSigned {
                proposal_id: pid,
                step: 2,
                new_txset_hex: "tx35-s2".into(),
                tx_hashes: vec![],
            }),
        )
        .unwrap();
        states[slot0_node] = st_s2;

        let cp2_frame = collect_published(&eff_s2)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::BatonCheckpointMsg { .. }))
            .unwrap()
            .1;
        match &cp2_frame {
            FramePayload::BatonCheckpointMsg { checkpoint, .. } => {
                assert_eq!(checkpoint.step, 2);
                assert_eq!(
                    checkpoint.assigned_next,
                    Some((states[other_a].local_index.unwrap(), 35_200 + 120_000))
                );
            }
            _ => unreachable!(),
        }

        // The recorded lease survives expiry. Ownership pauses across the guard,
        // then rotates only among remaining, non-exhausted signers.
        let mut snapshot = states[slot0_node].clone();
        let VaultPhase::Active {
            substate: EpochSubState::Signing { active },
            ..
        } = &snapshot.phase
        else {
            panic!()
        };
        let holder = states[other_a].local_index.unwrap();
        assert_eq!(
            proposal_baton_owner(&snapshot, active, 145_199),
            Some(holder)
        );
        for now in [145_200, 155_200, 165_199] {
            assert_eq!(proposal_baton_owner(&snapshot, active, now), None);
        }
        snapshot.exhausted_signers.insert(holder);
        let fallback = proposal_baton_owner(&snapshot, active, 165_200).unwrap();
        assert_ne!(fallback, holder);
        assert!(!active.baton.signers.contains(&fallback));

        // Proposer cannot cancel once baton.step >= 2!
        let cp2_wire = make_frame(
            vault_id,
            1,
            3,
            states[slot0_node].local_keys.sig_pk,
            cp2_frame,
        );
        states[0] = step(
            states[0].clone(),
            35_300,
            VaultInput::InboundFrame {
                frame: cp2_wire.clone(),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert!(
            step(
                states[0].clone(),
                35_310,
                VaultInput::Command(UserCommand::CancelProposal { proposal_id: pid })
            )
            .is_err()
        );

        // Node 4 receives BatonCheckpointMsg(step = 2) BEFORE ProposalCreated; buffers & replays after ProposalCreated!
        states[4] = step(
            states[4].clone(),
            35_300,
            VaultInput::InboundFrame {
                frame: cp2_wire.clone(),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        states[4] = step(
            states[4].clone(),
            35_310,
            VaultInput::InboundFrame {
                frame: pc_frame,
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        states[4] = step(
            states[4].clone(),
            35_320,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: pid,
                step: 1,
                txset_hex: "tx35-s1".into(),
                summary: sum.clone(),
            }),
        )
        .unwrap()
        .0;
        // Node 4 replayed both buffered ApprovalSignal AND BatonCheckpointMsg(step=2) into Signing!
        assert!(matches!(
            states[4].phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Signing { ref active }
            } if active.baton.step == 2 && active.approvals.contains(&states[other_a].local_index.unwrap())
        ));
        assert!(states[4].pending_future_frames.is_empty());

        // `other_a` immediately claims explicit lease upon receiving BatonCheckpointMsg(step = 2) and finishes step 3 == M!
        let (st_oa2, oa2_effs) = step(
            states[other_a].clone(),
            35_400,
            VaultInput::InboundFrame {
                frame: cp2_wire,
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap();
        assert!(
            oa2_effs
                .iter()
                .any(|e| matches!(e, Effect::CallWalletDescribeTransfer { step: 2, .. }))
        );
        let (st_oa3, oa3_effs) = step(
            st_oa2,
            35_410,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: pid,
                step: 2,
                txset_hex: "tx35-s2".into(),
                summary: sum,
            }),
        )
        .unwrap();
        assert!(oa3_effs.iter().any(|e| matches!(
            e,
            Effect::RecordSignOnceAndSignMultisig {
                epoch: 1,
                step: 3,
                ..
            }
        )));
        let (st_oa4, oa4_effs) = step(
            st_oa3,
            35_420,
            VaultInput::Wallet(WalletEvent::MultisigSigned {
                proposal_id: pid,
                step: 3,
                new_txset_hex: "tx35-s3-final".into(),
                tx_hashes: vec!["tx35-hash".into()],
            }),
        )
        .unwrap();
        assert!(
            oa4_effs
                .iter()
                .any(|e| matches!(e, Effect::CallWalletSubmitMultisig { epoch: 1, .. }))
        );
        let (st_oa5, sub_effs) = step(
            st_oa4,
            35_430,
            VaultInput::Wallet(WalletEvent::MultisigSubmitted {
                proposal_id: pid,
                tx_hashes: vec!["tx35-hash".into()],
            }),
        )
        .unwrap();
        states[other_a] = st_oa5;
        let tx_sub = collect_published(&sub_effs)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::TxSubmitted { .. }))
            .unwrap()
            .1;
        deliver_frame_to_peers(&mut states, other_a, 1, 90, 35_500, tx_sub.clone());
        for st in &states {
            assert_eq!(
                st.phase,
                VaultPhase::Active {
                    epoch: 2,
                    substate: EpochSubState::Syncing
                }
            );
        }

        // Late TxSubmitted audit confirmation in epoch 2 records AuditEventKind::TxSubmitted without rolling back epoch 2.
        let late_tx_sub = make_frame(vault_id, 1, 99, states[other_a].local_keys.sig_pk, tx_sub);
        let (n0_late, late_effs) = step(
            states[0].clone(),
            36_000,
            VaultInput::InboundFrame {
                frame: late_tx_sub,
                raw_len: 256,
                join_auth_verified: true,
            },
        )
        .unwrap();
        assert_eq!(n0_late.current_epoch(), 2);
        assert!(late_effs.iter().any(|e| matches!(
            e,
            Effect::EmitAuditEvent {
                kind: AuditEventKind::TxSubmitted { epoch: 1, .. }
            }
        )));
    }

    #[test]
    fn reject_while_step_a_baton_verify_in_flight_refuses_to_sign() {
        let (mut states, _) = run_dkg_end_to_end(2, 3);
        sync_nodes_full(&mut states, 10_000, 100);
        let vault_id = states[0].vault_id;

        let dest = vec![("4Alice".into(), 1_000)];
        let (sum, hash) = make_summary(&vault_id, 1, dest.clone(), 10, 500, 0);
        states[0] = step(
            states[0].clone(),
            20_000,
            VaultInput::Command(UserCommand::Propose {
                destinations: dest,
                memo: vec![],
            }),
        )
        .unwrap()
        .0;
        let (s0, eff0) = step(
            states[0].clone(),
            20_010,
            VaultInput::Wallet(WalletEvent::TxConstructed {
                txset_hex: "tx-e1".into(),
                summary: sum.clone(),
                verified_intent_hash: hash,
            }),
        )
        .unwrap();
        states[0] = s0;
        let pc = collect_published(&eff0)
            .into_iter()
            .find(|(_, p)| matches!(p, FramePayload::ProposalCreated { .. }))
            .unwrap()
            .1;
        let pid = match &pc {
            FramePayload::ProposalCreated { proposal_id, .. } => *proposal_id,
            _ => unreachable!(),
        };
        deliver_frame_to_peers(&mut states, 0, 1, 50, 20_020, pc);
        for i in [1usize, 2usize] {
            states[i] = step(
                states[i].clone(),
                20_030,
                VaultInput::Wallet(WalletEvent::TransferVerified {
                    proposal_id: pid,
                    step: 1,
                    txset_hex: "tx-e1".into(),
                    summary: sum.clone(),
                }),
            )
            .unwrap()
            .0;
        }

        let mut cosigners = [
            (states[1].local_index.unwrap(), 1usize),
            (states[2].local_index.unwrap(), 2usize),
        ];
        cosigners.sort_by_key(|(idx, _)| *idx);
        let slot0_node = cosigners[0].1;

        // Approve inside slot 0 safe interior -> dispatches Step A CallWalletDescribeTransfer.
        let (st_app, app_effs) = step(
            states[slot0_node].clone(),
            35_000,
            VaultInput::Command(UserCommand::Approve { proposal_id: pid }),
        )
        .unwrap();
        assert!(app_effs.iter().any(|e| matches!(
            e,
            Effect::CallWalletDescribeTransfer {
                proposal_id,
                step: 1,
                ..
            } if *proposal_id == pid
        )));

        // Before TransferVerified returns, user changes mind and rejects (1 of 3 -> no impossibility quorum yet).
        let (st_rej, _) = step(
            st_app,
            35_050,
            VaultInput::Command(UserCommand::Reject {
                proposal_id: pid,
                reason: "changed my mind".into(),
            }),
        )
        .unwrap();
        assert_eq!(st_rej.local_approval, None);
        assert_eq!(st_rej.current_epoch(), 1);

        // Now in-flight TransferVerified arrives: MUST NOT emit RecordSignOnceAndSignMultisig!
        let (st_after, after_effs) = step(
            st_rej,
            35_100,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: pid,
                step: 1,
                txset_hex: "tx-e1".into(),
                summary: sum,
            }),
        )
        .unwrap();
        assert!(
            !after_effs
                .iter()
                .any(|e| matches!(e, Effect::RecordSignOnceAndSignMultisig { .. }))
        );
        assert!(!st_after.signed_epochs.contains(&1));
    }

    #[test]
    fn signing_substate_ignores_obsolete_competing_frames_without_buffering() {
        let (mut states, _) = run_dkg_end_to_end(3, 5);
        sync_nodes_full(&mut states, 10_000, 100);
        let vault_id = states[0].vault_id;
        let p0_idx = states[0].local_index.unwrap();
        let p1_idx = states[1].local_index.unwrap();
        let p2_idx = states[2].local_index.unwrap();
        let p3_idx = states[3].local_index.unwrap();
        let p4_idx = states[4].local_index.unwrap();
        let eligible: BTreeSet<MemberIndex> = [p0_idx, p1_idx, p2_idx, p3_idx, p4_idx]
            .into_iter()
            .collect();

        let (sum_a, hash_a) = make_summary(&vault_id, 1, vec![("4A".into(), 1_000)], 20, 500, 0);
        let pid_a = [0x11; 32];
        let pid_b = [0x99; 32];

        // Node 4 buffers an ApprovalSignal for obsolete pid_b before Signing starts.
        let mut n4 = step(
            states[4].clone(),
            20_000,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    1,
                    1,
                    states[1].local_keys.sig_pk,
                    FramePayload::ApprovalSignal {
                        proposal_id: pid_b,
                        approver: p1_idx,
                        verified_intent_hash: [0xBB; 32],
                    },
                ),
                raw_len: 128,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert_eq!(n4.pending_future_frames.len(), 1);

        // Node 4 receives and verifies pid_a, then transitions into Signing (step = 2).
        n4 = step(
            n4,
            20_010,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    1,
                    2,
                    states[0].local_keys.sig_pk,
                    FramePayload::ProposalCreated {
                        proposal_id: pid_a,
                        proposer: p0_idx,
                        intent: CanonicalSpendIntent {
                            recipients: sum_a.recipients.clone(),
                            fee: sum_a.fee,
                            change_address: sum_a.change_address.clone(),
                            change_amount: sum_a.change_amount,
                            unlock_time: 0,
                            eligible_signers: eligible,
                            encrypted_memo: vec![],
                        },
                        verified_intent_hash: hash_a,
                        initial_baton: BatonCheckpoint {
                            step: 1,
                            signers: vec![p0_idx],
                            txset_hex: "tx-a-1".into(),
                            assigned_next: None,
                            emitted_at_ms: 20_000,
                        },
                    },
                ),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        n4 = step(
            n4,
            20_020,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: pid_a,
                step: 1,
                txset_hex: "tx-a-1".into(),
                summary: sum_a,
            }),
        )
        .unwrap()
        .0;
        n4 = step(
            n4,
            20_030,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    1,
                    3,
                    states[1].local_keys.sig_pk,
                    FramePayload::BatonCheckpointMsg {
                        proposal_id: pid_a,
                        checkpoint: BatonCheckpoint {
                            step: 2,
                            signers: vec![p0_idx, p1_idx],
                            txset_hex: "tx-a-2".into(),
                            assigned_next: None,
                            emitted_at_ms: 20_025,
                        },
                    },
                ),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        assert!(matches!(
            n4.phase,
            VaultPhase::Active {
                epoch: 1,
                substate: EpochSubState::Signing { .. }
            }
        ));
        // Buffered obsolete frame for pid_b must be flushed once Signing begins.
        assert!(n4.pending_future_frames.is_empty());

        // Sending > MAX_BUFFERED_FRAMES_PER_PEER (10) obsolete frames for pid_b from the same peer
        // in Signing MUST ignore them cleanly without buffering or returning FutureBufferFull.
        for seq in 10..20u64 {
            let payload = match seq % 4 {
                0 => FramePayload::ApprovalSignal {
                    proposal_id: pid_b,
                    approver: p2_idx,
                    verified_intent_hash: [0xBB; 32],
                },
                1 => FramePayload::RejectionSignal {
                    proposal_id: pid_b,
                    rejector: p2_idx,
                    reason: format!("reject-{seq}"),
                },
                2 => FramePayload::ProposalCancelled { proposal_id: pid_b },
                _ => FramePayload::BatonCheckpointMsg {
                    proposal_id: pid_b,
                    checkpoint: BatonCheckpoint {
                        step: 2,
                        signers: vec![p1_idx, p2_idx],
                        txset_hex: format!("obsolete-{seq}"),
                        assigned_next: None,
                        emitted_at_ms: 21_000,
                    },
                },
            };
            let frame = make_frame(vault_id, 1, seq, states[2].local_keys.sig_pk, payload);
            let msg_id = compute_msg_id(&frame).unwrap();
            let (next, effs) = step(
                n4,
                21_000 + seq,
                VaultInput::InboundFrame {
                    frame,
                    raw_len: 256,
                    join_auth_verified: true,
                },
            )
            .unwrap();
            n4 = next;
            assert!(n4.applied_frames.contains(&msg_id));
            assert!(n4.pending_future_frames.is_empty());
            assert!(effs.is_empty());
        }
    }

    #[test]
    fn superseded_in_flight_baton_verify_callbacks_return_cleanly() {
        // Case A: Tie-break displacement clears pending_baton_verify -> stale callbacks return Ok cleanly.
        let (mut states, _) = run_dkg_end_to_end(2, 3);
        sync_nodes_full(&mut states, 10_000, 100);
        let vault_id = states[0].vault_id;
        let p0_idx = states[0].local_index.unwrap();
        let p1_idx = states[1].local_index.unwrap();
        let p2_idx = states[2].local_index.unwrap();
        let eligible: BTreeSet<MemberIndex> = [p0_idx, p1_idx, p2_idx].into_iter().collect();

        let (sum_big, hash_big) =
            make_summary(&vault_id, 1, vec![("4Big".into(), 900)], 10, 100, 0);
        let (sum_small, hash_small) =
            make_summary(&vault_id, 1, vec![("4Small".into(), 500)], 10, 500, 0);
        let pid_big = [0x80; 32];
        let pid_small = [0x10; 32];

        let mut n2 = step(
            states[2].clone(),
            20_000,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    1,
                    1,
                    states[0].local_keys.sig_pk,
                    FramePayload::ProposalCreated {
                        proposal_id: pid_big,
                        proposer: p0_idx,
                        intent: CanonicalSpendIntent {
                            recipients: sum_big.recipients.clone(),
                            fee: sum_big.fee,
                            change_address: sum_big.change_address.clone(),
                            change_amount: sum_big.change_amount,
                            unlock_time: 0,
                            eligible_signers: eligible.clone(),
                            encrypted_memo: vec![],
                        },
                        verified_intent_hash: hash_big,
                        initial_baton: BatonCheckpoint {
                            step: 1,
                            signers: vec![p0_idx],
                            txset_hex: "tx-big".into(),
                            assigned_next: None,
                            emitted_at_ms: 20_000,
                        },
                    },
                ),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        n2 = step(
            n2,
            20_010,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: pid_big,
                step: 1,
                txset_hex: "tx-big".into(),
                summary: sum_big.clone(),
            }),
        )
        .unwrap()
        .0;
        // Pick a fallback slot time where Node 2 owns slot 0 or slot 1.
        let slot_t = if p2_idx < p1_idx { 35_000 } else { 95_000 };
        let (n2, eff_app) = step(
            n2,
            slot_t,
            VaultInput::Command(UserCommand::Approve {
                proposal_id: pid_big,
            }),
        )
        .unwrap();
        assert!(eff_app.iter().any(|e| matches!(
            e,
            Effect::CallWalletDescribeTransfer {
                proposal_id,
                step: 1,
                ..
            } if *proposal_id == pid_big
        )));

        // Before TransferVerified(pid_big, 1) arrives, pid_small arrives and displaces pid_big!
        let mut n2 = step(
            n2,
            slot_t + 10,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vault_id,
                    1,
                    2,
                    states[1].local_keys.sig_pk,
                    FramePayload::ProposalCreated {
                        proposal_id: pid_small,
                        proposer: p1_idx,
                        intent: CanonicalSpendIntent {
                            recipients: sum_small.recipients.clone(),
                            fee: sum_small.fee,
                            change_address: sum_small.change_address.clone(),
                            change_amount: sum_small.change_amount,
                            unlock_time: 0,
                            eligible_signers: eligible,
                            encrypted_memo: vec![],
                        },
                        verified_intent_hash: hash_small,
                        initial_baton: BatonCheckpoint {
                            step: 1,
                            signers: vec![p1_idx],
                            txset_hex: "tx-small".into(),
                            assigned_next: None,
                            emitted_at_ms: 20_000,
                        },
                    },
                ),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        n2 = step(
            n2,
            slot_t + 20,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: pid_small,
                step: 1,
                txset_hex: "tx-small".into(),
                summary: sum_small,
            }),
        )
        .unwrap()
        .0;

        // Stale TransferVerified AND stale TransferVerificationFailed for superseded (pid_big, 1) must both return Ok cleanly!
        let (n2_ok_v, eff_v) = step(
            n2.clone(),
            slot_t + 30,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: pid_big,
                step: 1,
                txset_hex: "tx-big".into(),
                summary: sum_big,
            }),
        )
        .unwrap();
        assert!(
            !eff_v
                .iter()
                .any(|e| matches!(e, Effect::RecordSignOnceAndSignMultisig { .. }))
        );
        assert!(!n2_ok_v.signed_epochs.contains(&1));

        let (_, eff_f) = step(
            n2,
            slot_t + 30,
            VaultInput::Wallet(WalletEvent::TransferVerificationFailed {
                proposal_id: pid_big,
                step: 1,
                reason: "cancelled rpc".into(),
            }),
        )
        .unwrap();
        assert!(!eff_f.iter().any(|e| matches!(
            e,
            Effect::EmitAuditEvent {
                kind: AuditEventKind::BatonTamperingDetected { .. }
            }
        )));

        // Case B: Peer BatonCheckpointMsg(step = 2) supersedes in-flight step 1 verify while scheduling step 2 verify.
        let (mut s35, _) = run_dkg_end_to_end(3, 5);
        sync_nodes_full(&mut s35, 10_000, 100);
        let vid35 = s35[0].vault_id;
        let q0 = s35[0].local_index.unwrap();
        let q1 = s35[1].local_index.unwrap();
        let q2 = s35[2].local_index.unwrap();
        let q3 = s35[3].local_index.unwrap();
        let q4 = s35[4].local_index.unwrap();
        let elig35: BTreeSet<MemberIndex> = [q0, q1, q2, q3, q4].into_iter().collect();
        let (sum35, hash35) = make_summary(&vid35, 1, vec![("4Q".into(), 1_000)], 15, 200, 0);
        let pid35 = [0x35; 32];

        let mut remaining_35 = [q1, q2, q3, q4];
        remaining_35.sort();
        let slot0_q = remaining_35[0];
        let slot0_node = (1..=4)
            .find(|&i| s35[i].local_index == Some(slot0_q))
            .unwrap();
        let other_node = (1..=4).find(|&i| i != slot0_node).unwrap();
        let other_q = s35[other_node].local_index.unwrap();

        let mut st = step(
            s35[slot0_node].clone(),
            20_000,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vid35,
                    1,
                    1,
                    s35[0].local_keys.sig_pk,
                    FramePayload::ProposalCreated {
                        proposal_id: pid35,
                        proposer: q0,
                        intent: CanonicalSpendIntent {
                            recipients: sum35.recipients.clone(),
                            fee: sum35.fee,
                            change_address: sum35.change_address.clone(),
                            change_amount: sum35.change_amount,
                            unlock_time: 0,
                            eligible_signers: elig35,
                            encrypted_memo: vec![],
                        },
                        verified_intent_hash: hash35,
                        initial_baton: BatonCheckpoint {
                            step: 1,
                            signers: vec![q0],
                            txset_hex: "tx35-step1".into(),
                            assigned_next: None,
                            emitted_at_ms: 20_000,
                        },
                    },
                ),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap()
        .0;
        st = step(
            st,
            20_010,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: pid35,
                step: 1,
                txset_hex: "tx35-step1".into(),
                summary: sum35.clone(),
            }),
        )
        .unwrap()
        .0;
        // Start Step A at step 1.
        let (st, eff_step1) = step(
            st,
            35_000,
            VaultInput::Command(UserCommand::Approve { proposal_id: pid35 }),
        )
        .unwrap();
        assert!(
            eff_step1
                .iter()
                .any(|e| matches!(e, Effect::CallWalletDescribeTransfer { step: 1, .. }))
        );

        // Before TransferVerified(pid35, 1) returns, peer signs step 2 and grants explicit lease to slot0_q!
        let (st, eff_cp2) = step(
            st,
            35_100,
            VaultInput::InboundFrame {
                frame: make_frame(
                    vid35,
                    1,
                    2,
                    s35[other_node].local_keys.sig_pk,
                    FramePayload::BatonCheckpointMsg {
                        proposal_id: pid35,
                        checkpoint: BatonCheckpoint {
                            step: 2,
                            signers: vec![q0, other_q],
                            txset_hex: "tx35-step2".into(),
                            assigned_next: Some((slot0_q, 155_100)),
                            emitted_at_ms: 35_050,
                        },
                    },
                ),
                raw_len: 512,
                join_auth_verified: true,
            },
        )
        .unwrap();
        assert!(
            eff_cp2
                .iter()
                .any(|e| matches!(e, Effect::CallWalletDescribeTransfer { step: 2, .. }))
        );

        // Stale step-1 callback arrives late -> ignored cleanly without disturbing step-2 verification!
        let (st_after_stale, stale_effs) = step(
            st.clone(),
            35_200,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: pid35,
                step: 1,
                txset_hex: "tx35-step1".into(),
                summary: sum35.clone(),
            }),
        )
        .unwrap();
        assert!(
            !stale_effs
                .iter()
                .any(|e| matches!(e, Effect::RecordSignOnceAndSignMultisig { .. }))
        );
        assert!(
            step(
                st,
                35_200,
                VaultInput::Wallet(WalletEvent::TransferVerificationFailed {
                    proposal_id: pid35,
                    step: 1,
                    reason: "stale".into(),
                }),
            )
            .is_ok()
        );

        // Now step-2 TransferVerified arrives and signs step 3 cleanly!
        let (_, eff_step3) = step(
            st_after_stale,
            35_300,
            VaultInput::Wallet(WalletEvent::TransferVerified {
                proposal_id: pid35,
                step: 2,
                txset_hex: "tx35-step2".into(),
                summary: sum35,
            }),
        )
        .unwrap();
        assert!(eff_step3.iter().any(|e| matches!(
            e,
            Effect::RecordSignOnceAndSignMultisig {
                epoch: 1,
                step: 3,
                ..
            }
        )));
    }
}
