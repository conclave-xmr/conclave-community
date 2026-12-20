//! Negotiation is independent of transport and checked before wallet key exchange.
use crate::error::TransitionError;
use crate::types::{
    ActiveProposal, BatonCheckpoint, ConclaveFrame, Effect, EpochSubState, FramePayload,
    MemberIndex, MsgId, ProposalId, VaultId, VaultPhase, VaultState, canonical_cbor,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const REVISION: u16 = 1;
pub const RECEIPT_LIMIT: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryMode {
    Online,
    Offline,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridAgreement {
    pub roster_hash: [u8; 32],
    pub modes: BTreeMap<MemberIndex, DeliveryMode>,
    pub source: Option<MemberIndex>,
    pub observers: BTreeSet<MemberIndex>,
    pub revision: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridState {
    #[serde(default)]
    pub outputs: OutputConsensus,
    /// Only the agreed source may propose, once per epoch.
    #[serde(default)]
    pub selection: Option<HybridSelection>,
    /// Pending terminal bytes and path are in the active signing checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_hash: Option<Id>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantined_handoffs: Vec<MsgId>,
    pub creator: bool,
    pub relay_free: bool,
    pub offline: BTreeSet<[u8; 32]>,
    pub agreement: Option<HybridAgreement>,
    pub signatures: BTreeSet<MemberIndex>,
    /// Bounded receipt window and identities of replaceable control frames.
    pub accepted: Vec<MsgId>,
    pub receipts: BTreeMap<[u8; 32], MsgId>,
}

fn invalid() -> TransitionError {
    TransitionError::ProtocolViolation("inconsistent offline delivery agreement".into())
}

impl VaultState {
    /// Replace the initial legacy join before the first signature is created.
    pub fn declare_offline(
        &mut self,
        effects: &mut [Effect],
        relay_free: bool,
    ) -> Result<(), TransitionError> {
        if self.phase != VaultPhase::Joining || self.join_candidates.len() != 1 {
            return Err(invalid());
        }
        for effect in effects {
            if let Effect::PublishFrame { payload, .. } = effect {
                if let FramePayload::JoinRequest {
                    member_sig_pk,
                    member_x25519_pk,
                    member_nostr_pk,
                    alias,
                    join_auth_mac,
                } = payload
                {
                    *payload = FramePayload::OfflineJoin {
                        revision: REVISION,
                        member_sig_pk: *member_sig_pk,
                        member_x25519_pk: *member_x25519_pk,
                        member_nostr_pk: *member_nostr_pk,
                        alias: alias.clone(),
                        join_auth_mac: *join_auth_mac,
                    };
                    self.hybrid.offline.insert(self.local_keys.sig_pk);
                    self.hybrid.relay_free = relay_free;
                    return Ok(());
                }
            }
        }
        Err(invalid())
    }

    pub fn local_offline(&self) -> bool {
        self.hybrid.offline.contains(&self.local_keys.sig_pk)
    }

    fn routing(&self, source: Option<MemberIndex>) -> Result<HybridAgreement, TransitionError> {
        let mut modes = BTreeMap::new();
        let mut observers = BTreeSet::new();
        for m in &self.members {
            let mode = if self.hybrid.offline.contains(&m.sig_pk) {
                DeliveryMode::Offline
            } else {
                observers.insert(m.index);
                DeliveryMode::Online
            };
            modes.insert(m.index, mode);
        }
        match source {
            Some(s) if observers.remove(&s) && !self.hybrid.relay_free => {}
            None if observers.is_empty() => {}
            _ => return Err(invalid()),
        }
        Ok(HybridAgreement {
            modes,
            source,
            observers,
            roster_hash: self.roster_hash.ok_or_else(invalid)?,
            revision: REVISION,
        })
    }

    fn endorse(
        &mut self,
        agreement: HybridAgreement,
        effects: &mut Vec<Effect>,
    ) -> Result<(), TransitionError> {
        self.hybrid
            .signatures
            .insert(self.local_index.ok_or_else(invalid)?);
        self.hybrid.agreement = Some(agreement.clone());
        effects.push(Effect::PublishFrame {
            epoch: 0,
            payload: FramePayload::HybridAgreement(agreement),
        });
        Ok(())
    }

    pub(crate) fn propose_routing(
        &mut self,
        effects: &mut Vec<Effect>,
    ) -> Result<(), TransitionError> {
        if self.hybrid.offline.is_empty() {
            return Ok(());
        }
        if self.hybrid.offline.len() == self.members.len() {
            self.endorse(self.routing(None)?, effects)?;
        } else if self.hybrid.creator {
            self.endorse(self.routing(self.local_index)?, effects)?;
        }
        Ok(())
    }

    pub(crate) fn accept_routing(
        &mut self,
        seat: MemberIndex,
        agreement: &HybridAgreement,
        effects: &mut Vec<Effect>,
    ) -> Result<(), TransitionError> {
        if self.hybrid.offline.is_empty() || self.routing(agreement.source)? != *agreement {
            return Err(invalid());
        }
        match &self.hybrid.agreement {
            Some(known) if known != agreement => return Err(invalid()),
            None => self.endorse(agreement.clone(), effects)?,
            _ => {}
        }
        self.hybrid.signatures.insert(seat);
        Ok(())
    }
}

type Id = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct View {
    pub epoch: u64,
    pub sequence: u64,
    pub previous: Id,
    pub fingerprint: Id,
}

impl View {
    pub fn digest(&self, vault: VaultId) -> Id {
        let mut h = blake3::Hasher::new_derive_key("conclave.hybrid.output-view.v1");
        h.update(&vault);
        h.update(&self.epoch.to_be_bytes());
        h.update(&self.sequence.to_be_bytes());
        h.update(&self.previous);
        h.update(&self.fingerprint);
        h.finalize().into()
    }
}

/// Signed as part of the original frame. Never include wallet data in diagnostics.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputSnapshot {
    pub view: View,
    pub recipient: MemberIndex,
    pub digest: Id,
    pub data: Vec<u8>,
}

impl std::fmt::Debug for OutputSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputSnapshot")
            .field("view", &self.view)
            .field("recipient", &self.recipient)
            .finish_non_exhaustive()
    }
}

impl OutputSnapshot {
    pub fn new(
        vault: VaultId,
        view: View,
        source: MemberIndex,
        recipient: MemberIndex,
        data: Vec<u8>,
    ) -> Self {
        let mut snapshot = Self {
            view,
            recipient,
            digest: [0; 32],
            data,
        };
        snapshot.digest = snapshot.commitment(vault, source);
        snapshot
    }
    fn commitment(&self, vault: VaultId, source: MemberIndex) -> Id {
        let mut h = blake3::Hasher::new_derive_key("conclave.hybrid.output-snapshot.v1");
        h.update(&self.view.digest(vault));
        h.update(&source.0.to_be_bytes());
        h.update(&self.recipient.0.to_be_bytes());
        h.update(&self.data);
        h.finalize().into()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputConsensus {
    pub head: Option<View>,
    head_blob: Option<Id>,
    pub candidate: Option<View>,
    votes: BTreeSet<MemberIndex>,
    pub snapshot: Option<OutputSnapshot>,
    /// The local online wallet no longer matches the pending signed view.
    /// Retain the votes and sequence until a refresh matches that exact view.
    #[serde(default)]
    candidate_mismatch: bool,
    pub conflict: bool,
    pub stale: bool,
}

fn bad_view() -> TransitionError {
    TransitionError::ProtocolViolation("invalid or stale hybrid output view".into())
}

impl VaultState {
    pub fn accepted_view(&self) -> Option<&View> {
        self.hybrid.outputs.head.as_ref()
    }

    /// An accepted head remains visible for reconciliation while use is blocked.
    pub fn usable_view(&self) -> Option<&View> {
        let o = &self.hybrid.outputs;
        o.head.as_ref().filter(|v| {
            v.epoch == self.current_epoch() && !o.conflict && !o.stale && o.candidate.is_none()
        })
    }

    /// Use every authenticated export for the current view. A singleton
    /// update would discard previously imported peers in the wallet.
    pub fn view_sync_exports(&self, view: View) -> Result<Vec<String>, TransitionError> {
        if self.usable_view() != Some(&view) || self.pending_sync_imports.is_empty() {
            // Several buffered frames can replay in one transition. An earlier
            // effect may already have imported the whole batch or changed views.
            return Ok(Vec::new());
        }
        let mut exports = Vec::with_capacity(self.sync_exports.len());
        for (peer, export) in &self.sync_exports {
            let hash = self
                .pending_sync_imports
                .get(peer)
                .or_else(|| self.synced_peers.get(peer));
            if hash != Some(blake3::hash(export.as_bytes()).as_bytes()) {
                return Err(bad_view());
            }
            exports.push(export.clone());
        }
        if exports.len() < usize::from(self.threshold_m.saturating_sub(1))
            || !self
                .pending_sync_imports
                .keys()
                .all(|peer| self.sync_exports.contains_key(peer))
        {
            return Err(bad_view());
        }
        Ok(exports)
    }

    pub fn output_sync_halt(&self) -> Option<&'static str> {
        if self.hybrid.outputs.conflict {
            return Some(
                "Conflicting signed output views. Stop signing and preserve the vault and wallet for recovery.",
            );
        }
        self.hybrid.outputs.candidate_mismatch.then_some(
            "Output sync halted. Local outputs differ from the signed candidate. Check online wallet synchronization with all observers. If the mismatch persists, stop funding and preserve the vault and wallet for recovery. Do not reset the sequence."
        )
    }

    pub fn single_source_warning(&self) -> Option<&'static str> {
        let a = self.hybrid.agreement.as_ref()?;
        (a.source.is_some() && a.observers.is_empty())
            .then_some("Single output source. No independent observer.")
    }

    fn output_agreement(&self) -> Result<&HybridAgreement, TransitionError> {
        let a = self.hybrid.agreement.as_ref().ok_or_else(invalid)?;
        let address = self.local_address_blake3.ok_or_else(invalid)?;
        if !self.pinned_roster
            || self.current_epoch() == 0
            || a.source.is_none()
            || self.members.len() != usize::from(self.total_n)
            || self.routing(a.source)? != *a
            || self.members.iter().any(|m| {
                !self.hybrid.signatures.contains(&m.index)
                    || self.roster_commits.get(&m.index) != Some(&a.roster_hash)
                    || self.address_attestations.get(&m.index) != Some(&address)
            })
        {
            return Err(invalid());
        }
        Ok(a)
    }

    fn next_view(&self, fingerprint: Id) -> Result<View, TransitionError> {
        let (sequence, previous) = match self.accepted_view() {
            Some(head) => (
                head.sequence.checked_add(1).ok_or_else(bad_view)?,
                head.digest(self.vault_id),
            ),
            None => (1, [0; 32]),
        };
        Ok(View {
            epoch: self.current_epoch(),
            sequence,
            previous,
            fingerprint,
        })
    }

    pub(crate) fn is_next_view(&self, v: &View) -> bool {
        self.next_view(v.fingerprint).as_ref() == Ok(v)
    }

    fn pinned_view(&self) -> bool {
        !matches!(
            self.phase,
            VaultPhase::Active {
                substate: EpochSubState::Syncing | EpochSubState::Ready,
                ..
            }
        ) || self.pending_propose_eligible.is_some()
            || !self.pending_proposals.is_empty()
    }

    fn invalidate_sync(&mut self) {
        if !self.pinned_view() {
            self.phase = VaultPhase::Active {
                epoch: self.current_epoch(),
                substate: EpochSubState::Syncing,
            };
            self.synced_peers.clear();
            self.sync_exports.clear();
            self.pending_sync_imports.clear();
            self.sync_grace_started_ms = None;
        }
    }

    fn quarantine_outputs(&mut self, effects: &mut Vec<Effect>) {
        self.hybrid.outputs.conflict = true;
        // Several buffered votes can replay in one transition. A fork after
        // the last matching vote must cancel the queued import in that step.
        effects.retain(|e| !matches!(e, Effect::ConfirmOutputs(_)));
        self.invalidate_sync();
        effects.push(Effect::NotifyUser(
            "Conflicting output views. Signing blocked for this epoch.".into(),
        ));
    }

    pub(crate) fn observe_outputs(
        &mut self,
        fingerprint: Id,
        outputs: Option<Vec<u8>>,
        effects: &mut Vec<Effect>,
    ) -> Result<bool, TransitionError> {
        let a = self.output_agreement()?;
        let local = self.local_index.ok_or_else(invalid)?;
        let source = a.source.ok_or_else(invalid)?;
        if self.local_offline() || self.hybrid.outputs.conflict {
            return Err(bad_view());
        }
        if let Some(view) = self.hybrid.outputs.candidate {
            let mismatch = fingerprint != view.fingerprint;
            let changed = mismatch != self.hybrid.outputs.candidate_mismatch;
            self.hybrid.outputs.candidate_mismatch = mismatch;
            if mismatch {
                if changed {
                    if let Some(message) = self.output_sync_halt() {
                        effects.push(Effect::NotifyUser(message.into()));
                    }
                }
                return Ok(changed);
            }
            if self.hybrid.outputs.votes.contains(&local) {
                // A delayed final vote may have arrived during the halt.
                // Resume only this candidate, without a second signature.
                if changed && self.output_consensus(view) {
                    effects.push(Effect::ConfirmOutputs(view));
                }
                return Ok(changed);
            }
            if !self.hybrid.outputs.votes.contains(&source) {
                return Ok(changed);
            }
            effects.push(Effect::PublishFrame {
                epoch: view.epoch,
                payload: FramePayload::OutputAttestation(view),
            });
            return self.record_output_vote(local, view, None, effects);
        }
        if let Some(head) = self.accepted_view().copied() {
            if head.fingerprint == fingerprint {
                if self.hybrid.outputs.stale {
                    self.hybrid.outputs.stale = false;
                    effects.push(Effect::CallWalletExportSyncInfo);
                    return Ok(true);
                }
                return Ok(false);
            }
            if self.pinned_view() {
                self.quarantine_outputs(effects);
                return Ok(true);
            }
            self.invalidate_sync();
            self.hybrid.outputs.stale = true;
        }
        if source != local {
            return Ok(self.hybrid.outputs.stale);
        }
        let Some(data) = outputs.filter(|data| !data.is_empty()) else {
            return Ok(self.hybrid.outputs.stale);
        };
        let view = self.next_view(fingerprint)?;
        effects.push(Effect::PublishFrame {
            epoch: view.epoch,
            payload: FramePayload::OutputAttestation(view),
        });
        for member in &self.members {
            if self.hybrid.offline.contains(&member.sig_pk) {
                let snapshot =
                    OutputSnapshot::new(self.vault_id, view, local, member.index, data.clone());
                effects.push(Effect::PublishFrame {
                    epoch: view.epoch,
                    payload: FramePayload::OutputSnapshot(snapshot),
                });
            }
        }
        self.record_output_vote(local, view, None, effects)
    }

    pub(crate) fn record_output_vote(
        &mut self,
        sender: MemberIndex,
        view: View,
        snapshot: Option<OutputSnapshot>,
        effects: &mut Vec<Effect>,
    ) -> Result<bool, TransitionError> {
        let a = self.output_agreement()?;
        let source = a.source.ok_or_else(invalid)?;
        if view.epoch != self.current_epoch() || view.sequence == 0 || self.hybrid.outputs.conflict
        {
            return Err(bad_view());
        }
        match &snapshot {
            Some(s)
                if sender == source
                    && self.local_offline()
                    && self.local_index == Some(s.recipient)
                    && !s.data.is_empty()
                    && s.commitment(self.vault_id, sender) == s.digest => {}
            None if a.observers.contains(&sender)
                || (sender == source && !self.local_offline()) => {}
            _ => return Err(bad_view()),
        }
        let o = &self.hybrid.outputs;
        if let Some(head) = o.head {
            if view.sequence < head.sequence {
                return Err(bad_view());
            }
            if view.sequence == head.sequence {
                if view != head || snapshot.is_some_and(|s| Some(s.digest) != o.head_blob) {
                    self.quarantine_outputs(effects);
                }
                return Ok(true);
            }
        }
        let expected = self.next_view(view.fingerprint)?;
        if view.sequence != expected.sequence {
            return Err(bad_view());
        }
        if view.previous != expected.previous
            || self.pinned_view()
            || o.candidate.is_some_and(|v| v != view)
            || snapshot
                .as_ref()
                .zip(o.snapshot.as_ref())
                .is_some_and(|(new, old)| new.digest != old.digest)
        {
            self.quarantine_outputs(effects);
            return Ok(true);
        }
        if o.votes.contains(&sender) {
            return Ok(true);
        }
        self.invalidate_sync();
        let o = &mut self.hybrid.outputs;
        o.candidate = Some(view);
        if snapshot.is_some() {
            o.snapshot = snapshot;
        }
        o.votes.insert(sender);
        if self.output_consensus(view) {
            effects.push(Effect::ConfirmOutputs(view));
        }
        Ok(true)
    }

    pub fn output_consensus(&self, view: View) -> bool {
        let o = &self.hybrid.outputs;
        self.output_agreement().is_ok_and(|a| {
            a.source.is_some_and(|s| o.votes.contains(&s)) && a.observers.is_subset(&o.votes)
        }) && !o.conflict
            && !o.candidate_mismatch
            && o.candidate == Some(view)
            && self.is_next_view(&view)
            && !self.pinned_view()
            && (!self.local_offline() || o.snapshot.as_ref().is_some_and(|s| s.view == view))
    }

    pub(crate) fn confirm_outputs(
        &mut self,
        view: View,
        fingerprint: Id,
        effects: &mut Vec<Effect>,
    ) -> Result<bool, TransitionError> {
        if !self.output_consensus(view) || view.fingerprint != fingerprint {
            return Err(bad_view());
        }
        self.hybrid.outputs = OutputConsensus {
            head: Some(view),
            head_blob: self.hybrid.outputs.snapshot.as_ref().map(|s| s.digest),
            ..Default::default()
        };
        if let Some(msg) = self.single_source_warning() {
            effects.push(Effect::NotifyUser(msg.into()));
        }
        effects.push(Effect::CallWalletExportSyncInfo);
        Ok(true)
    }
}

/// The source and signing pool are fixed from construction through completion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSelection {
    pub broadcaster: MemberIndex,
    #[serde(deserialize_with = "distinct_signers")]
    pub signers: BTreeSet<MemberIndex>,
    pub view: Id,
}

pub(crate) fn distinct_signers<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeSet<MemberIndex>, D::Error> {
    let raw = Vec::<MemberIndex>::deserialize(d)?;
    let mut seats = BTreeSet::new();
    for seat in raw {
        if !seats.insert(seat) {
            return Err(serde::de::Error::custom("duplicate signer"));
        }
    }
    Ok(seats)
}

impl HybridSelection {
    pub(crate) fn for_proposal(
        state: &VaultState,
        peers: Vec<MemberIndex>,
    ) -> Result<Self, TransitionError> {
        let broadcaster = state.local_index.ok_or_else(invalid)?;
        let mut signers = BTreeSet::from([broadcaster]);
        for peer in peers {
            if !signers.insert(peer) {
                return Err(TransitionError::ProtocolViolation(
                    "duplicate signer".into(),
                ));
            }
        }
        let selection = Self {
            broadcaster,
            signers,
            view: state
                .usable_view()
                .ok_or_else(bad_view)?
                .digest(state.vault_id),
        };
        validate_selection(state, &selection)?;
        Ok(selection)
    }

    /// Approval and sign-once records already pin the proposal ID. Include
    /// the selection in that ID without changing the wallet intent hash.
    pub(crate) fn bind(&self, base_id: Id) -> Id {
        let mut h = blake3::Hasher::new_derive_key("conclave.hybrid.proposal.v1");
        h.update(&base_id);
        h.update(&self.view);
        h.update(&self.broadcaster.0.to_be_bytes());
        for seat in &self.signers {
            h.update(&seat.0.to_be_bytes());
        }
        h.finalize().into()
    }
}

pub fn validate_selection(
    state: &VaultState,
    selection: &HybridSelection,
) -> Result<(), TransitionError> {
    validate_selection_view(state, selection)?;
    if let Some(seat) = missing_sync(state, selection) {
        return Err(TransitionError::NotEligibleSigner(seat));
    }
    Ok(())
}

pub(crate) fn missing_sync(state: &VaultState, selection: &HybridSelection) -> Option<MemberIndex> {
    selection
        .signers
        .iter()
        .copied()
        .find(|seat| Some(*seat) != state.local_index && !state.synced_peers.contains_key(seat))
}

pub(crate) fn validate_selection_view(
    state: &VaultState,
    selection: &HybridSelection,
) -> Result<(), TransitionError> {
    let a = state.output_agreement()?;
    if a.source != Some(selection.broadcaster)
        || a.modes.get(&selection.broadcaster) != Some(&DeliveryMode::Online)
        || selection.signers.len() != usize::from(state.threshold_m)
        || !selection.signers.contains(&selection.broadcaster)
    {
        return Err(TransitionError::ProtocolViolation(
            "hybrid proposal requires the online source and exactly M signers".into(),
        ));
    }
    if state
        .usable_view()
        .ok_or_else(bad_view)?
        .digest(state.vault_id)
        != selection.view
    {
        return Err(bad_view());
    }
    for seat in &selection.signers {
        if !a.modes.contains_key(seat) {
            return Err(TransitionError::NotEligibleSigner(*seat));
        }
    }
    Ok(())
}

impl VaultState {
    /// Gate approval and wallet inspection of a signing request, including
    /// after a restart or a later conflict on the pinned view.
    pub fn check_selected_signer(&self) -> Result<(), TransitionError> {
        if self.hybrid.agreement.is_none() {
            return Ok(());
        }
        let selection = self.hybrid.selection.as_ref().ok_or_else(invalid)?;
        validate_selection(self, selection)?;
        let local = self.local_index.ok_or_else(invalid)?;
        if !selection.signers.contains(&local) {
            return Err(TransitionError::NotEligibleSigner(local));
        }
        Ok(())
    }
}

/// The enclosing signed frame supplies the vault, epoch, sender and emission time.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerminalHandoff {
    pub proposal_id: ProposalId,
    pub verified_intent_hash: Id,
    pub prior_baton_digest: Id,
    pub signers: Vec<MemberIndex>,
    pub selection: HybridSelection,
    pub signed_set_digest: Id,
    pub signed_txset_hex: String,
    pub expected_hash: Id,
}

impl std::fmt::Debug for TerminalHandoff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalHandoff")
            .field("signers", &self.signers)
            .finish_non_exhaustive()
    }
}

fn bad_handoff() -> TransitionError {
    TransitionError::ProtocolViolation("inconsistent terminal handoff or completion".into())
}

pub(crate) fn one_hash(hashes: &[String]) -> Result<Id, TransitionError> {
    let [value] = hashes else {
        return Err(bad_handoff());
    };
    let mut hash = [0; 32];
    hex::decode_to_slice(value, &mut hash).map_err(|_| bad_handoff())?;
    Ok(hash)
}

fn baton_digest(baton: &BatonCheckpoint) -> Result<Id, TransitionError> {
    Ok(blake3::derive_key(
        "conclave.hybrid.prior-baton.v1",
        &canonical_cbor(baton)?,
    ))
}

fn set_digest(set: &str) -> Result<Id, TransitionError> {
    if set.is_empty() {
        return Err(bad_handoff());
    }
    let bytes = hex::decode(set).map_err(|_| bad_handoff())?;
    Ok(blake3::derive_key("conclave.hybrid.signed-set.v1", &bytes))
}

impl TerminalHandoff {
    pub(crate) fn new(
        active: &ActiveProposal,
        selection: HybridSelection,
        signers: Vec<MemberIndex>,
        signed_txset_hex: String,
        hashes: &[String],
    ) -> Result<Self, TransitionError> {
        Ok(Self {
            proposal_id: active.proposal_id,
            verified_intent_hash: active.verified_intent_hash,
            prior_baton_digest: baton_digest(&active.baton)?,
            signers,
            selection,
            signed_set_digest: set_digest(&signed_txset_hex)?,
            signed_txset_hex,
            expected_hash: one_hash(hashes)?,
        })
    }
}

/// Validate continuity against the broadcaster's own active proposal. The caller
/// authenticates the enclosing frame and independently checks the wallet bytes.
pub fn validate_handoff<'a>(
    state: &'a VaultState,
    frame: &ConclaveFrame,
) -> Result<&'a ActiveProposal, TransitionError> {
    let FramePayload::TerminalHandoff(h) = &frame.payload else {
        return Err(bad_handoff());
    };
    let VaultPhase::Active {
        epoch,
        substate: EpochSubState::Proposed { active, .. } | EpochSubState::Signing { active },
    } = &state.phase
    else {
        return Err(bad_handoff());
    };
    let sender = state
        .member_index_by_sig_pk(&frame.sender_sig_pk)
        .ok_or_else(bad_handoff)?;
    let path = &h.signers;
    let prior = &active.baton;
    let selection = state.hybrid.selection.as_ref().ok_or_else(bad_handoff)?;
    validate_selection(state, selection)?;
    if frame.vault_id != state.vault_id
        || frame.epoch != *epoch
        || !state.signed_epochs.contains(epoch)
        || state.local_index != Some(selection.broadcaster)
        || state.local_offline()
        || selection.broadcaster != active.proposer
        || selection != &h.selection
        || selection.signers != active.intent.eligible_signers
        || active.proposal_id != h.proposal_id
        || active.verified_intent_hash != h.verified_intent_hash
        || prior.step.checked_add(1) != Some(state.threshold_m)
        || prior.signers.len() != usize::from(prior.step)
        || path.len() != usize::from(state.threshold_m)
        || !path.starts_with(&prior.signers)
        || path.first() != Some(&active.proposer)
        || path.last() != Some(&sender)
        || path.iter().copied().collect::<BTreeSet<_>>() != selection.signers
        || state.exhausted_signers.contains(&sender)
        || active.rejections.contains_key(&sender)
        || crate::baton::active_baton_owner(prior, &[sender], frame.created_at_ms, &state.config)
            != Some(sender)
        || baton_digest(prior)? != h.prior_baton_digest
        || set_digest(&h.signed_txset_hex)? != h.signed_set_digest
    {
        return Err(bad_handoff());
    }
    Ok(active)
}

pub(crate) fn validate_completion(
    state: &VaultState,
    active: &ActiveProposal,
    sender: MemberIndex,
    path: &[MemberIndex],
    hashes: &[String],
) -> Result<(), TransitionError> {
    let selection = state.hybrid.selection.as_ref().ok_or_else(bad_handoff)?;
    let hash = one_hash(hashes)?;
    if selection.broadcaster != sender
        || active.proposer != sender
        || state.local_index == Some(sender)
        || path.first() != Some(&sender)
        || path.len() != usize::from(state.threshold_m)
        || !path.starts_with(&active.baton.signers)
        || selection.signers != active.intent.eligible_signers
        || state.local_index == path.last().copied() && state.hybrid.pending_hash != Some(hash)
        || state
            .hybrid
            .pending_hash
            .is_some_and(|expected| expected != hash || path != active.baton.signers)
    {
        return Err(bad_handoff());
    }
    Ok(())
}
