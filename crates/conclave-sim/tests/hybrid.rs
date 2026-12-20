#![allow(clippy::unwrap_used)]
use conclave_core::error::TransitionError;
use conclave_core::fsm::step;
use conclave_core::hybrid::validate_selection;
use conclave_core::types::*;
use conclave_crypto::frame::sign_frame;
use conclave_sim::network::ChaosConfig;
use conclave_sim::runner::{SimConfig, SimError, SimRunner};
use conclave_wallet::backend::WalletBackend;

async fn ready(m: u16, n: u16) -> SimRunner {
    let mut config = SimConfig::new(10031, m, n, ChaosConfig::default());
    config.offline_nodes.insert(2);
    config.clock_skews_ms.fill(0);
    let mut r = SimRunner::new(config).await.unwrap();
    r.run_dkg(120_000).await.unwrap();
    r.fund_vault(10_000_000_000_000).await.unwrap();
    r.sync_all_ready(120_000).await.unwrap();
    assert!(r.node(2).state().local_offline());
    assert!(r.nodes().iter().all(|n| n.state().usable_view().is_some()));
    r
}

fn seat(r: &SimRunner, node: usize) -> MemberIndex {
    r.node(node).state().local_index.unwrap()
}

fn propose(signers: Vec<MemberIndex>) -> VaultInput {
    VaultInput::Command(UserCommand::ProposeHybrid {
        destinations: vec![(
            "5ExternalAliceRecipient11111111111111111111111".into(),
            3_000_000_000_000,
        )],
        memo: vec![],
        signers,
    })
}

fn active(r: &SimRunner, node: usize) -> &ActiveProposal {
    match &r.node(node).state().phase {
        VaultPhase::Active {
            substate: EpochSubState::Proposed { active, .. } | EpochSubState::Signing { active },
            ..
        } => active,
        _ => panic!("expected active proposal"),
    }
}

fn inbound(r: &SimRunner, sender: usize, payload: FramePayload) -> VaultInput {
    let n = r.node(sender);
    let frame = sign_frame(
        UnsignedConclaveFrame {
            version: 1,
            vault_id: n.state().vault_id,
            epoch: 1,
            seq_hint: 200,
            created_at_ms: r.virtual_now_ms(),
            sender_sig_pk: n.state().local_keys.sig_pk,
            payload,
        },
        &n.identity().sig_signing_key(),
    )
    .unwrap();
    VaultInput::InboundFrame {
        raw_len: canonical_cbor(&frame).unwrap().len(),
        frame,
        join_auth_verified: true,
    }
}

async fn create(r: &mut SimRunner, peers: Vec<MemberIndex>) -> ProposalId {
    let now = r.virtual_now_ms();
    r.node_mut(0)
        .apply_input(now, propose(peers))
        .await
        .unwrap();
    let pid = active(r, 0).proposal_id;
    r.run_until(5_000, |r| {
        r.nodes().iter().all(|n| n.has_verified_proposal(&pid))
    })
    .await
    .unwrap();
    pid
}

#[tokio::test]
async fn hybrid_slots() {
    let mut r = ready(2, 3).await;
    let (a, b, c) = (seat(&r, 0), seat(&r, 1), seat(&r, 2));
    let start = r.virtual_now_ms();
    for (node, cmd) in [
        (0, propose(vec![c, c])),
        (0, propose(vec![a])),
        (0, propose(vec![])),
        (0, propose(vec![MemberIndex(99)])),
        (1, propose(vec![c])),
        (2, propose(vec![a])),
        (
            2,
            VaultInput::Command(UserCommand::Sweep {
                address: "recipient".into(),
            }),
        ),
        (
            0,
            VaultInput::Command(UserCommand::Propose {
                destinations: vec![("recipient".into(), 1)],
                memo: vec![],
            }),
        ),
    ] {
        assert!(matches!(
            r.node_mut(node).apply_input(start, cmd).await,
            Err(SimError::Transition(_))
        ));
        assert!(
            r.node(node)
                .store()
                .unwrap()
                .sign_once_state(1)
                .unwrap()
                .is_none()
        );
        assert!(r.ledger().sign_calls().is_empty());
    }
    let mut missing = r.node(0).state().clone();
    missing.synced_peers.remove(&c);
    assert!(step(missing, start, propose(vec![c])).is_err());
    let mut stale = r.node(0).state().clone();
    stale.hybrid.outputs.stale = true;
    assert!(step(stale, start, propose(vec![c])).is_err());

    // A wallet may change between the last poll and a local command.
    let source = r.node(0).wallet().export_outputs().await.unwrap();
    let empty = canonical_cbor(&Vec::<u64>::new()).unwrap();
    r.node(0).wallet().import_outputs(&empty).await.unwrap();
    assert!(
        r.node_mut(0)
            .apply_input(start, propose(vec![c]))
            .await
            .is_err()
    );
    assert!(
        r.node(0)
            .store()
            .unwrap()
            .sign_once_state(1)
            .unwrap()
            .is_none()
    );
    r.node(0).wallet().import_outputs(&source).await.unwrap();
    let pid = create(&mut r, vec![c]).await;
    let expected = HybridSelection {
        broadcaster: a,
        signers: [a, c].into(),
        view: r
            .node(0)
            .state()
            .usable_view()
            .unwrap()
            .digest(r.node(0).state().vault_id),
    };
    for node in r.nodes() {
        assert_eq!(node.state().hybrid.selection.as_ref(), Some(&expected));
        validate_selection(node.state(), &expected).unwrap();
    }
    r.advance_and_settle(80_000).await.unwrap();
    for restart in [false, true] {
        if restart {
            r.restart_node(1).await.unwrap();
        }
        assert!(
            matches!(r.approve(1,pid).await, Err(SimError::Transition(TransitionError::NotEligibleSigner(s))) if s==b)
        );
        assert!(
            r.node(1)
                .store()
                .unwrap()
                .sign_once_state(1)
                .unwrap()
                .is_none()
        );
        assert_eq!(r.ledger().sign_calls_for(b, 1), 0);
    }
    assert_eq!(active(&r, 0).baton.signers, vec![a]);
    assert!(r.ledger().submitted_txs().is_empty());
    r.cancel_proposal(0, pid).await.unwrap();
    r.run_until(5_000, |r| {
        r.nodes().iter().all(|n| n.state().current_epoch() == 2)
    })
    .await
    .unwrap();
    assert!(
        r.nodes()
            .iter()
            .all(|n| n.state().hybrid.selection.is_none())
    );
}

#[tokio::test]
async fn hybrid_intermediate() {
    let mut r = ready(3, 5).await;
    let (a, b, c, d) = (seat(&r, 0), seat(&r, 1), seat(&r, 2), seat(&r, 3));
    let before = r.node(1).state().clone();
    let emitted = r.virtual_now_ms();
    let pid = create(&mut r, vec![d, c]).await;
    let origin = active(&r, 0).clone();
    let selection = r.node(0).state().hybrid.selection.clone().unwrap();
    let proposal = |s: HybridSelection| FramePayload::HybridProposalCreated {
        proposal_id: pid,
        proposer: a,
        verified_intent_hash: origin.verified_intent_hash,
        initial_baton: origin.baton.clone(),
        intent: CanonicalSpendIntent {
            eligible_signers: s.signers.clone(),
            ..origin.intent.clone()
        },
        selection: s,
    };
    for bad in [
        HybridSelection {
            view: [0; 32],
            ..selection.clone()
        },
        HybridSelection {
            broadcaster: b,
            ..selection.clone()
        },
        HybridSelection {
            signers: [a, b, c].into(),
            ..selection.clone()
        },
    ] {
        assert!(step(before.clone(), emitted, inbound(&r, 0, proposal(bad))).is_err());
    }
    assert!(
        step(
            before.clone(),
            emitted,
            inbound(&r, 1, proposal(selection.clone()))
        )
        .is_err()
    );
    let mut unsynced = before.clone();
    unsynced.synced_peers.remove(&c);
    let (waiting, effects) = step(
        unsynced,
        emitted,
        inbound(&r, 0, proposal(selection.clone())),
    )
    .unwrap();
    assert!(waiting.hybrid.selection.is_none());
    assert!(!waiting.pending_future_frames.is_empty());
    assert!(
        !effects
            .iter()
            .any(|e| matches!(e, Effect::CallWalletDescribeTransfer { .. }))
    );
    // Check sender membership, ownership at emission (not delivery), and lease bounds.
    let slot = emitted + if c < d { 0 } else { 60_000 };
    for (sender, at, lease) in [
        (1, slot + 10_000, None),
        (2, slot + 9_999, None),
        (2, slot + 10_000, Some((d, slot + 130_001))),
    ] {
        let checkpoint = BatonCheckpoint {
            step: 2,
            signers: vec![a, seat(&r, sender)],
            txset_hex: "00".into(),
            emitted_at_ms: at,
            assigned_next: lease,
        };
        let frame = inbound(
            &r,
            sender,
            FramePayload::BatonCheckpointMsg {
                proposal_id: pid,
                checkpoint,
            },
        );
        assert!(
            step(r.node(3).state().clone(), slot + 300_000, frame).is_err(),
            "accepted invalid step from node {sender} at {at}"
        );
    }
    r.approve(2, pid).await.unwrap();
    r.restart_node(2).await.unwrap();
    r.advance_and_settle(slot + 9_999 - r.virtual_now_ms())
        .await
        .unwrap();
    assert_eq!(r.ledger().sign_calls_for(c, 1), 0);
    r.advance_and_settle(15_000).await.unwrap();
    let checkpoint = active(&r, 2).baton.clone();
    assert_eq!(checkpoint.signers, vec![a, c]);
    assert_eq!(active(&r, 3).baton, checkpoint);
    assert_eq!(r.ledger().sign_calls_for(c, 1), 1);
    let now = r.virtual_now_ms();
    let (early, effects) = step(
        before,
        now,
        inbound(
            &r,
            2,
            FramePayload::BatonCheckpointMsg {
                proposal_id: pid,
                checkpoint: checkpoint.clone(),
            },
        ),
    )
    .unwrap();
    assert!(
        !effects
            .iter()
            .any(|e| matches!(e, Effect::CallWalletDescribeTransfer { .. }))
    );
    let (pending, _) = step(early, now, inbound(&r, 0, proposal(selection))).unwrap();
    let summary = r
        .node(1)
        .wallet()
        .describe_multisig_tx(&origin.baton.txset_hex)
        .await
        .unwrap();
    let (replayed, _) = step(
        pending,
        now,
        VaultInput::Wallet(WalletEvent::TransferVerified {
            proposal_id: pid,
            step: 1,
            txset_hex: origin.baton.txset_hex,
            summary,
        }),
    )
    .unwrap();
    assert!(
        matches!(replayed.phase,VaultPhase::Active{substate:EpochSubState::Signing{active},..} if active.baton==checkpoint)
    );
    r.restart_node(2).await.unwrap();
    r.advance_and_settle(180_000).await.unwrap();
    assert_eq!(r.ledger().sign_calls_for(c, 1), 1);
    assert!(!r.node(1).is_eligible_for(&pid));
    assert!(r.cancel_proposal(0, pid).await.is_err());
    r.reject(3, pid, "abort".into()).await.unwrap();
    r.run_until(5_000, |r| {
        r.nodes().iter().all(|n| n.state().current_epoch() == 2)
    })
    .await
    .unwrap();
}

#[test]
fn duplicate_selection_on_wire() {
    #[derive(serde::Serialize)]
    struct RawSelection {
        broadcaster: MemberIndex,
        signers: Vec<MemberIndex>,
        view: [u8; 32],
    }
    let raw = RawSelection {
        broadcaster: MemberIndex(0),
        signers: vec![MemberIndex(0), MemberIndex(2), MemberIndex(2)],
        view: [0; 32],
    };
    let bytes = canonical_cbor(&raw).unwrap();
    assert!(ciborium::from_reader::<HybridSelection, _>(bytes.as_slice()).is_err());
}

#[tokio::test]
async fn offline_sync_exports_only_imported_outputs() {
    let mut r = ready(2, 3).await;
    assert!(r.node(2).wallet().refresh().await.is_err());
    let imported = r.node(2).wallet().known_utxo_ids();
    r.fund_vault(1_000_000_000_000).await.unwrap();
    r.node(2).wallet().export_sync_info().await.unwrap();
    assert_eq!(r.node(2).wallet().known_utxo_ids(), imported);
}
