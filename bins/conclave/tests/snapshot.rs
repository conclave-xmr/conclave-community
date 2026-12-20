#![allow(clippy::unwrap_used, clippy::expect_used)]

use conclave::{Coordinator, offline::OfflineTransport};
use conclave_core::types::*;
use conclave_crypto::{
    frame::{seal_frame, sign_frame, unseal_frame},
    identity::{MemberIdentity, RoomBootstrapSecrets},
};
use conclave_store::{
    at_rest::{KdfParams, MasterKey},
    schema::{PendingEffectKind, VaultSecrets},
    store::VaultStore,
};
use conclave_wallet::backend::*;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::SeqCst},
};
use tempfile::TempDir;

type Id = [u8; 32];
type Node = Coordinator<ArcWallet, OfflineTransport>;
const A: MemberIndex = MemberIndex(0);
const B: MemberIndex = MemberIndex(1);
const C: MemberIndex = MemberIndex(2);
#[derive(Default, Clone)]
struct ArcWallet(Arc<Calls>);
#[derive(Default)]
struct Calls {
    fingerprint: AtomicUsize,
    failure: AtomicUsize,
    imports: AtomicUsize,
    partials: AtomicUsize,
    exports: AtomicUsize,
    reads: AtomicUsize,
}
impl WalletBackend for ArcWallet {
    fn signing_topology(&self) -> SigningTopology {
        SigningTopology::SequentialBaton
    }
    async fn refresh(&self) -> Result<u64, WalletError> {
        Ok(123)
    }
    async fn hybrid_output_view(&self) -> Result<(Id, u64), WalletError> {
        self.0.reads.fetch_add(1, SeqCst);
        Ok(([self.0.fingerprint.load(SeqCst) as u8; 32], 1))
    }
    async fn export_outputs(&self) -> Result<Vec<u8>, WalletError> {
        Ok(vec![self.0.fingerprint.load(SeqCst) as u8])
    }
    async fn import_outputs(&self, data: &[u8]) -> Result<Id, WalletError> {
        self.0.imports.fetch_add(1, SeqCst);
        let failure = self.0.failure.load(SeqCst);
        if failure != 1 {
            self.0
                .fingerprint
                .store(if failure == 3 { 90 } else { data[0] as usize }, SeqCst);
        }
        if failure != 0 {
            return Err(WalletError::Backend("interrupted".into()));
        }
        self.hybrid_output_fingerprint().await
    }
    async fn export_sync_info(&self) -> Result<String, WalletError> {
        self.0.exports.fetch_add(1, SeqCst);
        Ok(format!("partial-{}", self.0.fingerprint.load(SeqCst)))
    }
    async fn import_sync_info(&self, infos: &[String]) -> Result<u64, WalletError> {
        self.0.partials.fetch_add(1, SeqCst);
        assert!(
            infos
                .iter()
                .all(|s| s == &format!("partial-{}", self.0.fingerprint.load(SeqCst)))
        );
        Ok(1)
    }
    async fn create_or_open_vault_wallet(&self, _: &Id) -> Result<(), WalletError> {
        unreachable!()
    }
    async fn multisig_status(&self) -> Result<MultisigStatus, WalletError> {
        unreachable!()
    }
    async fn primary_address(&self) -> Result<String, WalletError> {
        unreachable!()
    }
    async fn balance(&self) -> Result<(u64, u64), WalletError> {
        unreachable!()
    }
    async fn prepare_multisig(&self) -> Result<String, WalletError> {
        unreachable!()
    }
    async fn make_multisig(&self, _: u16, _: &[String]) -> Result<KexStepOutput, WalletError> {
        unreachable!()
    }
    async fn exchange_multisig_keys(&self, _: &[String]) -> Result<KexStepOutput, WalletError> {
        unreachable!()
    }
    async fn construct_multisig_tx(
        &self,
        _: &[(String, u64)],
        _: &[u32],
    ) -> Result<String, WalletError> {
        unreachable!()
    }
    async fn describe_multisig_tx(&self, _: &str) -> Result<VerifiedTransferSummary, WalletError> {
        unreachable!()
    }
    async fn sign_multisig_tx(&self, _: &str) -> Result<(String, Vec<String>), WalletError> {
        unreachable!()
    }
    async fn submit_multisig_tx(&self, _: &str) -> Result<Vec<String>, WalletError> {
        unreachable!()
    }
}
fn identity(i: MemberIndex) -> MemberIdentity {
    MemberIdentity::from_master_secret([i.0 as u8 + 1; 32])
}
fn keys(i: MemberIndex) -> MemberPublicKeys {
    let id = identity(i);
    MemberPublicKeys {
        sig_pk: id.sig_verifying_key_bytes(),
        x25519_pk: id.x25519_public_bytes(),
        nostr_pk: id.nostr_pubkey().unwrap(),
    }
}
fn store(root: &TempDir, i: MemberIndex) -> VaultStore {
    let key = MasterKey::derive_from_passphrase(b"fixture", &[4; 32], KdfParams::fast_for_tests())
        .unwrap();
    VaultStore::open(
        &root.path().join(i.0.to_string()),
        RoomBootstrapSecrets::from_seed([42; 32]).vault_id(),
        &key,
    )
    .unwrap()
}
fn node(root: &TempDir, i: MemberIndex, observer: bool) -> Node {
    let boot = RoomBootstrapSecrets::from_seed([42; 32]);
    let seats = [A, B, C];
    let (mut state, _) = VaultState::new_joiner(
        boot.vault_id(),
        Network::Stagenet,
        2,
        seats.len() as u16,
        1,
        keys(i),
        "member".into(),
        VaultConfig::default(),
    )
    .unwrap();
    state.phase = VaultPhase::Active {
        epoch: 1,
        substate: EpochSubState::Syncing,
    };
    state.pinned_roster = true;
    state.local_index = Some(i);
    state.local_address_blake3 = Some([3; 32]);
    state.roster_hash = Some([2; 32]);
    for seat in seats {
        let k = keys(seat);
        state.members.push(RosterMember {
            index: seat,
            sig_pk: k.sig_pk,
            x25519_pk: k.x25519_pk,
            nostr_pk: k.nostr_pk,
            alias: seat.to_string(),
        });
        state.roster_commits.insert(seat, [2; 32]);
        state.address_attestations.insert(seat, [3; 32]);
        state.hybrid.signatures.insert(seat);
    }
    state.hybrid.offline.insert(keys(C).sig_pk);
    if !observer {
        state.hybrid.offline.insert(keys(B).sig_pk);
    }
    state.hybrid.agreement = Some(HybridAgreement {
        revision: 1,
        roster_hash: [2; 32],
        source: Some(A),
        observers: if observer {
            [B].into()
        } else {
            Default::default()
        },
        modes: state
            .members
            .iter()
            .map(|m| {
                (
                    m.index,
                    if state.hybrid.offline.contains(&m.sig_pk) {
                        DeliveryMode::Offline
                    } else {
                        DeliveryMode::Online
                    },
                )
            })
            .collect(),
    });
    let store = store(root, i);
    let id = identity(i);
    store
        .save_secrets(&VaultSecrets {
            room_seed: *boot.room_seed(),
            member_master_secret: *id.master_secret(),
            wallet_password: String::new(),
        })
        .unwrap();
    Node::new(
        state,
        store,
        ArcWallet::default(),
        OfflineTransport,
        boot,
        id,
    )
    .unwrap()
}
fn seal(n: &Node, i: MemberIndex, payload: FramePayload, t: u64) -> Vec<u8> {
    let f = sign_frame(
        UnsignedConclaveFrame {
            version: 1,
            vault_id: n.state().vault_id,
            epoch: 1,
            seq_hint: t,
            created_at_ms: t,
            sender_sig_pk: keys(i).sig_pk,
            payload,
        },
        &identity(i).sig_signing_key(),
    )
    .unwrap();
    seal_frame(&f, &n.k_vault().unwrap(), &mut rand::rngs::OsRng).unwrap()
}
fn first() -> View {
    View {
        epoch: 1,
        sequence: 1,
        previous: [0; 32],
        fingerprint: [7; 32],
    }
}
fn snapshot(n: &Node, v: View, recipient: MemberIndex) -> FramePayload {
    FramePayload::OutputSnapshot(OutputSnapshot::new(
        n.state().vault_id,
        v,
        A,
        recipient,
        vec![v.fingerprint[0]],
    ))
}
async fn accept(n: &mut Node, sender: MemberIndex, p: FramePayload, t: u64) -> bool {
    n.accept_sealed(t, &seal(n, sender, p, t), true)
        .await
        .is_ok()
}
#[tokio::test]
async fn snapshot_consensus() {
    let root = TempDir::new().unwrap();
    let mut c = node(&root, C, true);
    let v = first();
    let calls = c.wallet().0.clone();
    let snapshot1 = snapshot(&c, v, C);
    let wrong = snapshot(&c, v, B);
    assert!(!accept(&mut c, B, snapshot1.clone(), 1).await);
    assert!(!accept(&mut c, A, wrong, 2).await);
    let mut tampered = snapshot1.clone();
    if let FramePayload::OutputSnapshot(ref mut s) = tampered {
        s.digest = [9; 32];
    }
    assert!(!accept(&mut c, A, tampered, 3).await);
    let gap = snapshot(&c, View { sequence: 2, ..v }, C);
    assert!(!accept(&mut c, A, gap, 4).await);
    assert!(accept(&mut c, A, snapshot1.clone(), 5).await);
    assert_eq!(c.state().accepted_view(), None);
    assert_eq!(calls.imports.load(SeqCst), 0);
    let sync = FramePayload::ViewSync {
        view: v,
        info_hex: "partial-7".into(),
    };
    assert!(accept(&mut c, A, sync.clone(), 6).await);
    assert_eq!(calls.partials.load(SeqCst), 0);
    assert!(accept(&mut c, B, FramePayload::OutputAttestation(v), 7).await);
    assert_eq!(c.state().accepted_view(), Some(&v));
    assert!(accept(&mut c, A, snapshot1.clone(), 8).await);
    assert_eq!(calls.imports.load(SeqCst), 1);
    assert_eq!(calls.exports.load(SeqCst), 1);
    assert_eq!(calls.partials.load(SeqCst), 1);
    assert!(c.state().synced_peers.contains_key(&A));
    let next = View {
        sequence: 2,
        previous: v.digest(c.state().vault_id),
        fingerprint: [8; 32],
        ..v
    };
    assert!(accept(&mut c, B, FramePayload::OutputAttestation(next), 9).await);
    assert!(c.state().synced_peers.is_empty());
    let second = snapshot(&c, next, C);
    assert!(accept(&mut c, A, second, 10).await);
    assert_eq!(c.state().accepted_view(), Some(&next));
    assert!(!accept(&mut c, A, snapshot1, 11).await);
    assert!(!accept(&mut c, A, sync, 12).await);
    assert_eq!(calls.partials.load(SeqCst), 1);
    let fork = snapshot(
        &c,
        View {
            fingerprint: [9; 32],
            ..next
        },
        C,
    );
    accept(&mut c, A, fork, 13).await;
    assert!(c.state().hybrid.outputs.conflict);
    assert_eq!(calls.imports.load(SeqCst), 2);
    assert_eq!(c.state().accepted_view(), Some(&next));
}
#[tokio::test]
async fn snapshot_crash() {
    for failure in 1..=3 {
        let root = TempDir::new().unwrap();
        let mut c = node(&root, C, false);
        let wallet = c.wallet().clone();
        wallet.0.failure.store(failure, SeqCst);
        let p = snapshot(&c, first(), C);
        assert!(!accept(&mut c, A, p.clone(), 1).await);
        assert!(matches!(
            c.store().pending_effects().unwrap()[0].kind,
            PendingEffectKind::OutputImport { prior: None, .. }
        ));
        assert_eq!(c.state().accepted_view(), None);
        drop(c);
        let mut c = Node::open(store(&root, C), wallet.clone(), OfflineTransport).unwrap();
        assert_eq!(c.recover_local().await.is_ok(), failure == 2);
        assert_eq!(
            c.state().accepted_view().copied(),
            (failure == 2).then_some(first())
        );
        assert_eq!(c.is_halted_pending_recovery(), failure != 2);
        assert_eq!(
            c.store().pending_effects().unwrap().is_empty(),
            failure == 2
        );
        accept(&mut c, A, p, 2).await;
        assert_eq!(wallet.0.imports.load(SeqCst), 1);
        assert_eq!(wallet.0.exports.load(SeqCst), usize::from(failure == 2));
        assert!(wallet.0.reads.load(SeqCst) > 0);
        assert!(c.state().single_source_warning().is_some());
    }
}
#[tokio::test]
async fn independent_observer() {
    let root = TempDir::new().unwrap();
    let mut a = node(&root, A, true);
    let mut b = node(&root, B, true);
    a.wallet().0.fingerprint.store(7, SeqCst);
    a.sync_outputs(1).await.unwrap();
    let out = a.store().list_outbox().unwrap();
    assert_eq!(out.len(), 1);
    b.accept_sealed(2, &out[0].sealed_frame, false)
        .await
        .unwrap();
    b.sync_outputs(3).await.unwrap();
    assert!(b.state().accepted_view().is_none());
    b.wallet().0.fingerprint.store(7, SeqCst);
    b.sync_outputs(4).await.unwrap();
    assert_eq!(b.state().accepted_view(), Some(&first()));
    for entry in b.store().list_outbox().unwrap() {
        a.accept_sealed(5, &entry.sealed_frame, false)
            .await
            .unwrap();
    }
    assert_eq!(a.state().accepted_view(), Some(&first()));
    assert!(a.state().single_source_warning().is_none());
    let mut c = node(&root, C, true);
    // Reverse delivery to exercise authenticated exports arriving ahead of
    // their snapshot and the observer vote.
    for frame in a
        .store()
        .pending_for(keys(C).sig_pk, 256)
        .unwrap()
        .iter()
        .rev()
    {
        c.accept_sealed(6, frame, true).await.unwrap();
    }
    assert_eq!(c.state().accepted_view(), Some(&first()));
    assert_eq!(c.state().synced_peers.len(), 2);
    for frame in c.store().pending_for(keys(A).sig_pk, 256).unwrap() {
        a.accept_sealed(7, &frame, true).await.unwrap();
    }
    assert!(a.state().synced_peers.contains_key(&C));
    a.wallet().0.fingerprint.store(8, SeqCst);
    a.sync_outputs(6).await.unwrap();
    let queued = a.store().pending_for(keys(C).sig_pk, 256).unwrap();
    assert!(queued.iter().any(|data| {
        let frame = unseal_frame(data, &a.state().vault_id, &a.k_vault().unwrap()).unwrap();
        matches!(frame.payload,FramePayload::OutputSnapshot(s) if s.view.sequence==2)
    }));
    assert!(a.state().synced_peers.is_empty());
}

#[test]
fn digest_vectors() {
    let view = first();
    assert_eq!(
        hex::encode(view.digest([1; 32])),
        "e7422e4184bf6ef7745f427cb4db1c45e64bc2d38d62b6588478d1bf9cf0d46a"
    );
    let s = OutputSnapshot::new([1; 32], view, A, C, vec![7]);
    assert_eq!(
        hex::encode(s.digest),
        "eccc5b260b1e9acb4a5b0b06d18d36db821ece3a54e40ee49227f5d023a230b4"
    );
}

#[tokio::test]
async fn crash_preserves_prior_head() {
    let root = TempDir::new().unwrap();
    let mut c = node(&root, C, false);
    let wallet = c.wallet().clone();
    let initial = snapshot(&c, first(), C);
    assert!(accept(&mut c, A, initial, 1).await);
    let next = View {
        sequence: 2,
        previous: first().digest(c.state().vault_id),
        fingerprint: [8; 32],
        ..first()
    };
    let payload = snapshot(&c, next, C);
    wallet.0.failure.store(1, SeqCst);
    assert!(!accept(&mut c, A, payload, 2).await);
    assert_eq!(c.state().accepted_view(), Some(&first()));
    assert_eq!(c.state().usable_view(), None);
    assert!(
        matches!(c.store().pending_effects().unwrap()[0].kind,PendingEffectKind::OutputImport{prior:Some(prior),candidate} if prior==first() && candidate==next)
    );
    drop(c);
    let mut c = Node::open(store(&root, C), wallet.clone(), OfflineTransport).unwrap();
    assert!(c.recover_local().await.is_err());
    assert_eq!(wallet.0.imports.load(SeqCst), 2);
    assert_eq!(c.state().usable_view(), None);
}

#[tokio::test]
async fn wallet_rollback_on_restart() {
    let root = TempDir::new().unwrap();
    let mut c = node(&root, C, false);
    let wallet = c.wallet().clone();
    let initial = snapshot(&c, first(), C);
    assert!(accept(&mut c, A, initial, 1).await);
    drop(c);
    wallet.0.fingerprint.store(0, SeqCst);
    let mut c = Node::open(store(&root, C), wallet.clone(), OfflineTransport).unwrap();
    assert!(c.recover_local().await.is_err());
    assert!(c.is_halted_pending_recovery());
    assert_eq!(wallet.0.imports.load(SeqCst), 1);
}

#[tokio::test]
async fn wrong_history_or_missing_unanimity() {
    let root = TempDir::new().unwrap();
    let mut c = node(&root, C, true);
    let mut state = c.state().clone();
    state.address_attestations.remove(&A);
    let FramePayload::OutputSnapshot(s) = snapshot(&c, first(), C) else {
        unreachable!()
    };
    let raw = seal(&c, A, FramePayload::OutputSnapshot(s), 1);
    let frame = unseal_frame(&raw, &state.vault_id, &c.k_vault().unwrap()).unwrap();
    assert!(
        conclave_core::fsm::step(
            state,
            1,
            VaultInput::InboundFrame {
                frame,
                raw_len: raw.len(),
                join_auth_verified: true
            }
        )
        .is_err()
    );
    let incompatible = snapshot(
        &c,
        View {
            previous: [1; 32],
            ..first()
        },
        C,
    );
    accept(&mut c, A, incompatible, 1).await;
    assert!(c.state().hybrid.outputs.conflict);
    assert!(c.state().usable_view().is_none());
    assert_eq!(c.wallet().0.imports.load(SeqCst), 0);
}

#[tokio::test]
async fn local_outputs_changed_before_partial_import() {
    let root = TempDir::new().unwrap();
    let mut c = node(&root, C, false);
    let initial = snapshot(&c, first(), C);
    assert!(accept(&mut c, A, initial, 1).await);
    let calls = c.wallet().0.clone();
    calls.fingerprint.store(8, SeqCst);
    let sync = FramePayload::ViewSync {
        view: first(),
        info_hex: "partial-7".into(),
    };
    assert!(!accept(&mut c, A, sync, 2).await);
    assert_eq!(calls.partials.load(SeqCst), 0);
    assert!(c.state().synced_peers.is_empty());
}

#[tokio::test]
async fn active_view_pinned_on_conflict() {
    use conclave_core::fsm::step;
    let root = TempDir::new().unwrap();
    let mut c = node(&root, C, false);
    let initial = snapshot(&c, first(), C);
    assert!(accept(&mut c, A, initial, 1).await);
    let mut state = c.state().clone();
    let proposal_id = [15; 32];
    let active = ActiveProposal {
        proposal_id,
        proposer: A,
        verified_intent_hash: [16; 32],
        intent: CanonicalSpendIntent {
            recipients: vec![("recipient".into(), 1)],
            fee: 1,
            change_address: "change".into(),
            change_amount: 1,
            unlock_time: 0,
            eligible_signers: [A, C].into(),
            encrypted_memo: vec![],
        },
        approvals: [A].into(),
        rejections: Default::default(),
        baton: BatonCheckpoint {
            step: 1,
            signers: vec![A],
            txset_hex: "01".into(),
            assigned_next: Some((C, 2)),
            emitted_at_ms: 2,
        },
    };
    let pinned = VaultPhase::Active {
        epoch: 1,
        substate: EpochSubState::Proposed {
            active,
            competing: vec![],
        },
    };
    state.phase = pinned.clone();
    let next = View {
        sequence: 2,
        previous: first().digest(state.vault_id),
        fingerprint: [8; 32],
        ..first()
    };
    let raw = seal(&c, A, snapshot(&c, next, C), 3);
    let frame = unseal_frame(&raw, &state.vault_id, &c.k_vault().unwrap()).unwrap();
    let (state, effects) = step(
        state,
        3,
        VaultInput::InboundFrame {
            frame,
            raw_len: raw.len(),
            join_auth_verified: true,
        },
    )
    .unwrap();
    assert_eq!(state.phase, pinned);
    assert!(state.hybrid.outputs.conflict);
    assert_eq!(state.accepted_view(), Some(&first()));
    assert!(state.usable_view().is_none());
    assert!(
        !effects
            .iter()
            .any(|e| matches!(e, Effect::ConfirmOutputs(_)))
    );
    assert!(
        step(
            state,
            4,
            VaultInput::Command(UserCommand::Approve { proposal_id })
        )
        .is_err()
    );
}

#[tokio::test]
async fn superseded_before_observer_vote() {
    let root = TempDir::new().unwrap();
    let mut a = node(&root, A, true);
    let mut b = node(&root, B, true);
    let wallet = a.wallet().clone();
    wallet.0.fingerprint.store(7, SeqCst);
    a.sync_outputs(1).await.unwrap();
    let announcement = a.store().list_outbox().unwrap().pop().unwrap();
    b.accept_sealed(2, &announcement.sealed_frame, false)
        .await
        .unwrap();

    // Both wallets now see an additional output. B never saw the first
    // candidate independently and must withhold its vote.
    wallet.0.fingerprint.store(8, SeqCst);
    b.wallet().0.fingerprint.store(8, SeqCst);
    b.sync_outputs(3).await.unwrap();
    a.sync_outputs(4).await.unwrap();
    let halt = a.state().output_sync_halt().unwrap();
    assert!(halt.contains("stop funding"));
    assert_eq!(a.notifications(), &[halt]);
    assert_eq!(b.state().output_sync_halt(), Some(halt));
    assert!(!b.notifications().is_empty(), "observer silently stopped");
    a.take_notifications();
    a.sync_outputs(5).await.unwrap();
    assert!(a.notifications().is_empty());
    assert!(a.state().usable_view().is_none());
    assert!(b.state().usable_view().is_none());
    assert_eq!(wallet.0.exports.load(SeqCst), 0);
    assert_eq!(a.store().list_outbox().unwrap().len(), 1);
    assert!(b.store().list_outbox().unwrap().iter().all(|entry| {
        let f = unseal_frame(
            &entry.sealed_frame,
            &b.state().vault_id,
            &b.k_vault().unwrap(),
        )
        .unwrap();
        matches!(f.payload, FramePayload::Receipt { .. })
    }));

    drop(a);
    let mut a = Node::open(store(&root, A), wallet.clone(), OfflineTransport).unwrap();
    a.recover_local().await.unwrap();
    assert_eq!(a.state().output_sync_halt(), Some(halt));
    a.sync_outputs(6).await.unwrap();
    assert_eq!(a.state().hybrid.outputs.candidate, Some(first()));
    assert!(a.state().accepted_view().is_none());
    assert_eq!(a.store().list_outbox().unwrap().len(), 1);

    // Even a delayed authentic vote cannot commit against the wrong wallet.
    assert!(accept(&mut a, B, FramePayload::OutputAttestation(first()), 7).await);
    assert!(a.state().accepted_view().is_none());
    assert_eq!(wallet.0.exports.load(SeqCst), 0);

    // Only an exact local match can complete that signed candidate. A later
    // change then follows the ordinary predecessor chain.
    wallet.0.fingerprint.store(7, SeqCst);
    a.sync_outputs(8).await.unwrap();
    assert_eq!(a.state().output_sync_halt(), None);
    assert_eq!(a.state().usable_view(), Some(&first()));
    assert_eq!(wallet.0.exports.load(SeqCst), 1);
    wallet.0.fingerprint.store(8, SeqCst);
    a.sync_outputs(9).await.unwrap();
    let next = a.state().hybrid.outputs.candidate.unwrap();
    assert_eq!(next.sequence, 2);
    assert_eq!(next.previous, first().digest(a.state().vault_id));
}
