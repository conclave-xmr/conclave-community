#![allow(clippy::unwrap_used, clippy::expect_used)]

use conclave::{Coordinator, offline::OfflineTransport};
use conclave_airgap::{
    cvmsg::{self, Bundle},
    qr_stream::{Decoder, Encoder},
};
use conclave_core::types::*;
use conclave_crypto::{
    frame::{seal_frame, sign_frame, unseal_frame},
    identity::{MemberIdentity, RoomBootstrapSecrets},
};
use conclave_store::{
    at_rest::{KdfParams, MasterKey},
    schema::{SignOnceRecord, VaultSecrets},
    store::VaultStore,
};
use conclave_wallet::backend::*;
use futures_util::FutureExt;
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
    signs: AtomicUsize,
    submits: AtomicUsize,
    hashes: AtomicUsize,
    descriptions: AtomicUsize,
    fault: AtomicUsize,
    imports: AtomicUsize,
    now: AtomicUsize,
}
impl WalletBackend for ArcWallet {
    fn signing_topology(&self) -> SigningTopology {
        SigningTopology::SequentialBaton
    }
    async fn refresh(&self) -> Result<u64, WalletError> {
        Ok(123)
    }
    async fn hybrid_output_view(&self) -> Result<(Id, u64), WalletError> {
        if self.0.fault.load(SeqCst) == 12 {
            self.0.now.store(51_000, SeqCst);
        }
        Ok(([7; 32], 2))
    }
    async fn export_sync_info(&self) -> Result<String, WalletError> {
        unreachable!()
    }
    async fn import_sync_info(&self, infos: &[String]) -> Result<u64, WalletError> {
        self.0.imports.fetch_add(1, SeqCst);
        match self.0.fault.load(SeqCst) {
            13 => Ok(0),
            14 => Ok(1),
            15 if infos.len() != 2 || infos[0] == infos[1] => {
                Err(WalletError::InvalidState("wrong number of sources".into()))
            }
            _ => Ok(2),
        }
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
        Ok(if matches!(self.0.fault.load(SeqCst), 10 | 11) {
            "bb"
        } else {
            "aa"
        }
        .into())
    }
    async fn describe_multisig_tx(&self, _: &str) -> Result<VerifiedTransferSummary, WalletError> {
        self.0.descriptions.fetch_add(1, SeqCst);
        let fault = self.0.fault.load(SeqCst);
        if fault == 1 {
            return Err(WalletError::Verification(
                conclave_wallet::verifier::VerificationFailure::BatchCountNotOne(2),
            ));
        }
        Ok(VerifiedTransferSummary {
            recipients: vec![("dest".into(), 400)],
            fee: 10,
            change_address: if fault == 2 { "other" } else { "vault" }.into(),
            change_amount: 90,
            amount_in: 500,
            unlock_time: 0,
            dummy_outputs: 0,
            payment_id: String::new(),
        })
    }
    async fn sign_multisig_tx(&self, set: &str) -> Result<(String, Vec<String>), WalletError> {
        assert!(set == "aa");
        if self.0.fault.load(SeqCst) == 8 {
            std::future::pending::<()>().await;
        }
        self.0.signs.fetch_add(1, SeqCst);
        match self.0.fault.load(SeqCst) {
            3 => Err(WalletError::Transport("sign interrupted".into())),
            4 => Ok(("bb".into(), vec![])),
            _ => Ok(("bb".into(), vec![hex::encode([8; 32])])),
        }
    }
    async fn signed_tx_hash(&mut self, set: &str) -> Result<Id, WalletError> {
        self.0.hashes.fetch_add(1, SeqCst);
        if self.0.fault.load(SeqCst) == 5 {
            // The pinned CLI adapter reports a timed-out export as InvalidResponse.
            return Err(WalletError::InvalidResponse("export interrupted".into()));
        }
        Ok(if set == "bb" { [8; 32] } else { [9; 32] })
    }
    async fn submit_multisig_tx(&self, set: &str) -> Result<Vec<String>, WalletError> {
        assert!(set == "bb");
        if self.0.fault.load(SeqCst) == 9 {
            std::future::pending::<()>().await;
        }
        self.0.submits.fetch_add(1, SeqCst);
        match self.0.fault.load(SeqCst) {
            6 => Err(WalletError::Transport("submit interrupted".into())),
            7 | 11 => Ok(vec![hex::encode([9; 32])]),
            _ => Ok(vec![hex::encode([8; 32])]),
        }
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
fn node(root: &TempDir, i: MemberIndex) -> Node {
    node_with_threshold(root, i, 2)
}
fn node_with_threshold(root: &TempDir, i: MemberIndex, threshold: u16) -> Node {
    with_sync(root, i, threshold, &[A, B, C])
}
fn with_sync(root: &TempDir, i: MemberIndex, threshold: u16, synced: &[MemberIndex]) -> Node {
    let boot = RoomBootstrapSecrets::from_seed([42; 32]);
    let seats = [A, B, C];
    let (mut state, _) = VaultState::new_joiner(
        boot.vault_id(),
        Network::Stagenet,
        threshold,
        seats.len() as u16,
        1,
        keys(i),
        "member".into(),
        VaultConfig::default(),
    )
    .unwrap();
    state.phase = VaultPhase::Active {
        epoch: 1,
        substate: if synced.is_empty() {
            EpochSubState::Syncing
        } else {
            EpochSubState::Ready
        },
    };
    state.pinned_roster = true;
    state.vault_primary_address = Some("vault".into());
    state.hybrid.outputs.head = Some(View {
        epoch: 1,
        sequence: 1,
        previous: [0; 32],
        fingerprint: [7; 32],
    });
    for &peer in synced {
        if peer != i {
            state.synced_peers.insert(peer, [1; 32]);
        }
    }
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
    state.hybrid.agreement = Some(HybridAgreement {
        revision: 1,
        roster_hash: [2; 32],
        source: Some(A),
        observers: [B].into(),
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
fn decode(n: &Node, data: &[u8]) -> FramePayload {
    unseal_frame(data, &n.state().vault_id, &n.k_vault().unwrap())
        .unwrap()
        .payload
}
fn pending(n: &Node, peer: MemberIndex) -> Vec<Vec<u8>> {
    n.store().pending_for(keys(peer).sig_pk, 256).unwrap()
}
fn reopen(root: &TempDir, n: Node) -> Node {
    let wallet = n.wallet().clone();
    let seat = n.state().local_index.unwrap();
    drop(n);
    Node::open(store(root, seat), wallet, OfflineTransport).unwrap()
}
async fn proposal(root: &TempDir) -> (Node, Node, Node, ProposalId) {
    let (mut a, mut b, mut c) = (node(root, A), node(root, B), node(root, C));
    a.apply_without_flush(
        1000,
        VaultInput::Command(UserCommand::ProposeHybrid {
            destinations: vec![("dest".into(), 400)],
            memo: vec![],
            signers: vec![C],
        }),
    )
    .await
    .unwrap();
    let proposal = pending(&a, C).pop().unwrap();
    b.accept_sealed(2000, &proposal, false).await.unwrap();
    c.accept_sealed(2000, &proposal, true).await.unwrap();
    let FramePayload::HybridProposalCreated { proposal_id, .. } = decode(&a, &proposal) else {
        panic!()
    };
    (a, b, c, proposal_id)
}
async fn sign(c: &mut Node, id: ProposalId) -> Result<(), conclave::AppError> {
    c.apply_without_flush(
        12000,
        VaultInput::Command(UserCommand::Approve { proposal_id: id }),
    )
    .await
}
fn handoff(c: &Node) -> Vec<u8> {
    pending(c, A)
        .into_iter()
        .find(|f| matches!(decode(c, f), FramePayload::TerminalHandoff(_)))
        .unwrap()
}
#[tokio::test]
async fn handoff_once() {
    let root = TempDir::new().unwrap();
    let (mut a, mut b, c, id) = proposal(&root).await;
    let mut c = reopen(&root, c);
    c.recover_local().await.unwrap();
    sign(&mut c, id).await.unwrap();
    let mut c = reopen(&root, c);
    c.recover_local().await.unwrap();
    assert!(matches!(
        c.store().sign_once_state(1).unwrap(),
        Some(SignOnceRecord::Completed { .. })
    ));
    let file = cvmsg::encode(
        &Bundle {
            vault_id: c.state().vault_id,
            frames: vec![handoff(&c)],
        },
        false,
    )
    .unwrap();
    let mut encoder = Encoder::new(&file).unwrap();
    let mut decoder = Decoder::default();
    let qr = (0..encoder.fragment_count() * 3)
        .find_map(|t| {
            decoder
                .push(&encoder.next_part().unwrap(), t as u64)
                .unwrap()
        })
        .unwrap();
    assert!(
        pending(&c, B)
            .iter()
            .all(|f| !matches!(decode(&c, f), FramePayload::TerminalHandoff(_)))
    );
    for (i, bytes) in [&file, &qr, &file].into_iter().enumerate() {
        if i > 0 {
            a = reopen(&root, a);
            a.recover_local().await.unwrap();
        }
        let frame = cvmsg::decode(bytes).unwrap().frames.pop().unwrap();
        assert_eq!(a.accept_sealed(500000, &frame, true).await.unwrap(), i == 0);
    }
    assert_eq!(a.wallet().0.submits.load(SeqCst), 1);
    assert_eq!(a.wallet().0.hashes.load(SeqCst), 1);
    assert_eq!(a.wallet().0.descriptions.load(SeqCst), 2);
    assert_eq!(c.state().current_epoch(), 1);
    let completion = pending(&a, C)
        .into_iter()
        .find(|f| matches!(decode(&a, f), FramePayload::TxSubmitted { .. }))
        .unwrap();
    c.accept_sealed(600000, &completion, true).await.unwrap();
    b.accept_sealed(600000, &completion, false).await.unwrap();
    assert_eq!(c.wallet().0.signs.load(SeqCst), 1);
    assert_eq!(c.wallet().0.submits.load(SeqCst), 0);
    assert_eq!(b.wallet().0.signs.load(SeqCst), 0);
    for n in [&a, &b, &c] {
        assert_eq!(n.state().current_epoch(), 2);
        n.store().verify_audit_chain().unwrap();
        assert!(n.store().pending_effects().unwrap().is_empty());
    }
}
#[tokio::test]
async fn handoff_faults() {
    let root = TempDir::new().unwrap();
    let (mut a, mut b, mut c, id) = proposal(&root).await;
    sign(&mut c, id).await.unwrap();
    let original = handoff(&c);
    let FramePayload::TerminalHandoff(h) = decode(&c, &original) else {
        panic!()
    };
    for i in 0..11 {
        let mut bad = h.clone();
        match i {
            0 => bad.prior_baton_digest[0] ^= 1,
            1 => bad.proposal_id[0] ^= 1,
            2 => bad.verified_intent_hash[0] ^= 1,
            3 => bad.signers = vec![C, C],
            4 => bad.selection.broadcaster = B,
            5 => bad.signed_set_digest[0] ^= 1,
            6 => bad.expected_hash[0] ^= 1,
            7 => bad.signed_txset_hex = "cc".into(),
            8 => bad.selection.view[0] ^= 1,
            _ => {}
        }
        let bytes = seal(
            &a,
            if i == 9 { B } else { C },
            FramePayload::TerminalHandoff(bad),
            if i == 10 { 1001 } else { 12000 },
        );
        assert!(a.accept_sealed(90000, &bytes, true).await.is_err(), "{i}");
    }
    for fault in [1, 2] {
        a.wallet().0.fault.store(fault, SeqCst);
        let bytes = seal(
            &a,
            C,
            FramePayload::TerminalHandoff(h.clone()),
            13000 + fault as u64,
        );
        assert!(a.accept_sealed(90000, &bytes, true).await.is_err());
    }
    assert_eq!(a.wallet().0.submits.load(SeqCst), 0);
    assert!(a.store().pending_effects().unwrap().is_empty());
    assert!(!a.state().hybrid.quarantined_handoffs.is_empty());
    for (sender, pid, path, hash) in [
        (B, id, vec![A, C], 8),
        (A, [1; 32], vec![A, C], 8),
        (A, id, vec![C, A], 8),
        (A, id, vec![A, C], 9),
    ] {
        let bad = seal(
            &c,
            sender,
            FramePayload::TxSubmitted {
                proposal_id: pid,
                signers: path,
                tx_hashes: vec![hex::encode([hash; 32])],
            },
            19000,
        );
        assert!(c.accept_sealed(20000, &bad, true).await.is_err());
        if hash == 8 {
            assert!(!matches!(
                b.accept_sealed(20000, &bad, false).await,
                Ok(true)
            ));
        }
    }
    assert_eq!(c.state().current_epoch(), 1);
    assert_eq!(b.state().current_epoch(), 1);
    for fault in 3..=7 {
        let tmp = TempDir::new().unwrap();
        let (mut a, _, mut c, id) = proposal(&tmp).await;
        if fault <= 4 {
            c.wallet().0.fault.store(fault, SeqCst);
            assert!(sign(&mut c, id).await.is_err());
            let mut c = reopen(&tmp, c);
            assert!(c.recover_local().await.is_err());
            assert!(sign(&mut c, id).await.is_err());
            assert_eq!(c.wallet().0.signs.load(SeqCst), 1);
            assert_eq!(c.wallet().0.submits.load(SeqCst), 0);
            continue;
        }
        sign(&mut c, id).await.unwrap();
        let frame = handoff(&c);
        a.wallet().0.fault.store(fault, SeqCst);
        assert!(a.accept_sealed(90000, &frame, true).await.is_err());
        let mut a = reopen(&tmp, a);
        assert_eq!(a.recover_local().await.is_ok(), fault == 5);
        assert_eq!(a.wallet().0.submits.load(SeqCst), usize::from(fault != 5));
        a.wallet().0.fault.store(0, SeqCst);
        let _ = a.accept_sealed(90001, &frame, true).await;
        assert_eq!(a.wallet().0.submits.load(SeqCst), 1);
        assert_eq!(a.state().current_epoch(), if fault == 5 { 2 } else { 1 });
        assert_eq!(a.store().pending_effects().unwrap().is_empty(), fault == 5);
        if fault != 5 {
            assert!(
                pending(&a, C)
                    .iter()
                    .all(|f| !matches!(decode(&a, f), FramePayload::TxSubmitted { .. }))
            );
        }
    }
}

#[tokio::test]
async fn interrupted_reservations() {
    // Drop the actor after its durable checkpoint, just before the mock
    // would send the corresponding mutation to the wallet.
    let root = TempDir::new().unwrap();
    let (_, _, mut c, id) = proposal(&root).await;
    c.wallet().0.fault.store(8, SeqCst);
    assert!(sign(&mut c, id).now_or_never().is_none());
    let mut c = reopen(&root, c);
    c.wallet().0.fault.store(0, SeqCst);
    assert!(c.recover_local().await.is_err());
    assert!(sign(&mut c, id).await.is_err());
    assert_eq!(c.wallet().0.signs.load(SeqCst), 0);

    let root = TempDir::new().unwrap();
    let (mut a, _, mut c, id) = proposal(&root).await;
    sign(&mut c, id).await.unwrap();
    let frame = handoff(&c);
    a.wallet().0.fault.store(9, SeqCst);
    assert!(
        a.accept_sealed(90000, &frame, true)
            .now_or_never()
            .is_none()
    );
    let mut a = reopen(&root, a);
    a.wallet().0.fault.store(0, SeqCst);
    assert!(a.recover_local().await.is_err());
    assert!(!a.accept_sealed(90001, &frame, true).await.unwrap());
    assert_eq!(a.wallet().0.submits.load(SeqCst), 0);
    assert_eq!(a.store().pending_effects().unwrap().len(), 1);
}

#[tokio::test]
async fn observer_checks_proposal_before_reordered_completion() {
    let root = TempDir::new().unwrap();
    let (mut a, _, mut c, id) = proposal(&root).await;
    let proposal = pending(&a, C).pop().unwrap();
    sign(&mut c, id).await.unwrap();
    a.accept_sealed(90000, &handoff(&c), true).await.unwrap();
    let completion = pending(&a, C)
        .into_iter()
        .find(|f| matches!(decode(&a, f), FramePayload::TxSubmitted { .. }))
        .unwrap();
    let observer_root = TempDir::new().unwrap();
    let mut b = node(&observer_root, B);
    b.accept_sealed(91000, &completion, false).await.unwrap();
    assert_eq!(b.state().current_epoch(), 1);
    b.accept_sealed(92000, &proposal, false).await.unwrap();
    assert_eq!(b.state().current_epoch(), 2);
    assert_eq!(b.wallet().0.signs.load(SeqCst), 0);
}

#[tokio::test]
async fn immediate_hybrid_submission_has_only_the_source_signature() {
    let root = TempDir::new().unwrap();
    let mut a = node_with_threshold(&root, A, 1);
    let mut c = node_with_threshold(&root, C, 1);
    a.wallet().0.fault.store(10, SeqCst);
    a.apply_without_flush(
        1000,
        VaultInput::Command(UserCommand::ProposeHybrid {
            destinations: vec![("dest".into(), 400)],
            memo: vec![],
            signers: vec![],
        }),
    )
    .await
    .unwrap();
    assert_eq!(a.wallet().0.hashes.load(SeqCst), 1);
    assert_eq!(a.wallet().0.descriptions.load(SeqCst), 2);
    let completion = pending(&a, C)
        .into_iter()
        .find(|f| matches!(decode(&a, f), FramePayload::TxSubmitted { .. }))
        .unwrap();
    let FramePayload::TxSubmitted {
        proposal_id,
        tx_hashes,
        ..
    } = decode(&a, &completion)
    else {
        panic!()
    };
    let forged = seal(
        &a,
        A,
        FramePayload::TxSubmitted {
            proposal_id,
            tx_hashes,
            signers: vec![A, C],
        },
        1001,
    );
    assert!(c.accept_sealed(2000, &forged, true).await.is_err());
    c.accept_sealed(3000, &completion, true).await.unwrap();
    assert_eq!(c.state().current_epoch(), 2);
    assert_eq!(c.wallet().0.signs.load(SeqCst), 0);

    let root = TempDir::new().unwrap();
    let mut a = node_with_threshold(&root, A, 1);
    a.wallet().0.fault.store(11, SeqCst);
    assert!(
        a.apply_without_flush(
            1000,
            VaultInput::Command(UserCommand::ProposeHybrid {
                destinations: vec![("dest".into(), 400)],
                memo: vec![],
                signers: vec![]
            })
        )
        .await
        .is_err()
    );
    let mut a = reopen(&root, a);
    assert!(a.recover_local().await.is_err());
    assert_eq!(a.state().current_epoch(), 1);
    assert_eq!(a.wallet().0.submits.load(SeqCst), 1);
    assert!(pending(&a, C).is_empty());
}

fn view_sync(n: &Node, sender: MemberIndex, t: u64) -> Vec<u8> {
    seal(
        n,
        sender,
        FramePayload::ViewSync {
            view: *n.state().usable_view().unwrap(),
            info_hex: format!("export-{}", sender.0),
        },
        t,
    )
}

#[tokio::test]
async fn view_sync_waits_for_distinct_peers_across_restart() {
    let root = TempDir::new().unwrap();
    let mut c = with_sync(&root, C, 3, &[]);
    c.wallet().0.fault.store(15, SeqCst);
    for t in [1, 2] {
        c.accept_sealed(t, &view_sync(&c, A, t), true)
            .await
            .unwrap();
    }
    assert_eq!(c.wallet().0.imports.load(SeqCst), 0);
    let mut c = reopen(&root, c);
    assert!(c.state().synced_peers.is_empty());
    assert_eq!(c.state().pending_sync_imports.len(), 1);
    c.accept_sealed(3, &view_sync(&c, B, 3), true)
        .await
        .unwrap();
    assert_eq!(c.wallet().0.imports.load(SeqCst), 1);
    let expected_view = *c.state().usable_view().unwrap();
    let audit = c.store().read_audit_log().unwrap();
    assert!(audit.iter().any(|e| matches!(
        e.kind,
        AuditEventKind::ViewKeyImagesImported { view, n_outputs: 2 } if view == expected_view
    )));
    assert_eq!(c.state().synced_peers.len(), 2);
    assert!(c.state().pending_sync_imports.is_empty());
    assert!(matches!(
        c.state().phase,
        VaultPhase::Active {
            substate: EpochSubState::Ready,
            ..
        }
    ));
}

#[tokio::test]
async fn view_sync_rejects_zero_and_short_imports() {
    for fault in [13, 14] {
        let root = TempDir::new().unwrap();
        let mut c = with_sync(&root, C, 2, &[]);
        c.wallet().0.fault.store(fault, SeqCst);
        let frame = view_sync(&c, A, 1);
        assert!(c.accept_sealed(1, &frame, true).await.is_err());
        assert!(c.state().synced_peers.is_empty());
        c.wallet().0.fault.store(0, SeqCst);
        c.accept_sealed(2, &frame, true).await.unwrap();
        assert!(c.state().synced_peers.contains_key(&A));
    }
}

#[tokio::test]
async fn observer_defers_proposal_and_completion_until_selected_peer_sync() {
    let root = TempDir::new().unwrap();
    let (mut a, _, mut c, id) = proposal(&root).await;
    let proposal = pending(&a, C).pop().unwrap();
    sign(&mut c, id).await.unwrap();
    a.accept_sealed(90000, &handoff(&c), true).await.unwrap();
    let completion = pending(&a, C)
        .into_iter()
        .find(|f| matches!(decode(&a, f), FramePayload::TxSubmitted { .. }))
        .unwrap();
    let dir = TempDir::new().unwrap();
    let mut b = with_sync(&dir, B, 2, &[A]);
    let mut invalid = decode(&b, &proposal);
    if let FramePayload::HybridProposalCreated { proposal_id, .. } = &mut invalid {
        proposal_id[0] ^= 1;
    }
    assert!(
        b.accept_sealed(90500, &seal(&b, A, invalid, 90500), false)
            .await
            .is_err()
    );
    assert!(b.state().pending_future_frames.is_empty());
    b.accept_sealed(91000, &proposal, false).await.unwrap();
    b.accept_sealed(92000, &completion, false).await.unwrap();
    assert_eq!(b.state().current_epoch(), 1);
    assert_eq!(b.wallet().0.descriptions.load(SeqCst), 0);
    let mut b = reopen(&dir, b);
    b.accept_sealed(93000, &view_sync(&b, C, 93000), true)
        .await
        .unwrap();
    assert_eq!(b.wallet().0.descriptions.load(SeqCst), 1);
    assert_eq!(b.state().current_epoch(), 2);
    assert_eq!(b.wallet().0.signs.load(SeqCst), 0);
}

impl conclave::Clock for ArcWallet {
    fn now_ms(&self) -> u64 {
        self.0.now.load(SeqCst) as u64
    }
}

#[tokio::test]
async fn signing_rechecks_clock_after_wallet_reads_and_retries_on_tick() {
    let root = TempDir::new().unwrap();
    let (_, _, mut c, id) = proposal(&root).await;
    c.set_clock(c.wallet().clone());
    c.wallet().0.now.store(12_000, SeqCst);
    c.wallet().0.fault.store(12, SeqCst);
    sign(&mut c, id).await.unwrap();
    assert_eq!(c.wallet().0.signs.load(SeqCst), 0);
    assert!(c.store().sign_once_state(1).unwrap().is_none());
    assert!(c.store().load_approval_intent(1, id).unwrap().is_some());
    let mut c = reopen(&root, c);
    c.set_clock(c.wallet().clone());
    assert!(c.state().local_approval.is_some());
    c.wallet().0.fault.store(0, SeqCst);
    c.wallet().0.now.store(71_000, SeqCst);
    c.apply_without_flush(71_000, VaultInput::Tick)
        .await
        .unwrap();
    assert_eq!(c.wallet().0.signs.load(SeqCst), 1);
}

#[test]
fn inspection_omits_other_proposals_signers_and_window() {
    use conclave::ipc::{AirgapStatus, SelectedSigner, SigningWindow};
    let status = AirgapStatus {
        selected_signers: vec![SelectedSigner {
            seat: 2,
            alias: "c".into(),
            sig_pk: "key".into(),
        }],
        next_signing_window: Some(SigningWindow {
            start_ms: 11_000,
            end_exclusive_ms: 51_000,
        }),
        pending_handoff: true,
        view_sequence: Some(1),
        ..Default::default()
    };
    assert_eq!(status.clone().for_inspection(true), status);
    let other = status.for_inspection(false);
    assert!(other.selected_signers.is_empty());
    assert!(other.next_signing_window.is_none());
    assert!(!other.pending_handoff);
    assert_eq!(other.view_sequence, Some(1));
}
