#![allow(clippy::unwrap_used, clippy::expect_used)]

use conclave::{
    Coordinator,
    delivery::{Destination, route},
    offline::OfflineTransport,
};
use conclave_core::types::*;
use conclave_crypto::frame::{seal_frame, sign_frame, unseal_frame, verify_frame};
use conclave_crypto::identity::{MemberIdentity, RoomBootstrapSecrets};
use conclave_sim::mock_wallet::{MockLedger, MockMoneroWallet};
use conclave_store::{
    at_rest::{KdfParams, MasterKey},
    schema::VaultSecrets,
    store::VaultStore,
};
use conclave_wallet::backend::WalletBackend;
use tempfile::TempDir;

type Node = Coordinator<MockMoneroWallet, OfflineTransport>;
type Id = [u8; 32];

fn key() -> MasterKey {
    MasterKey::derive_from_passphrase(b"fixture", &[4; 32], KdfParams::fast_for_tests()).unwrap()
}
fn peer(n: &Node) -> Id {
    n.state().local_keys.sig_pk
}
async fn setup(root: &TempDir, all_offline: bool) -> Vec<Node> {
    let ledger = MockLedger::new(42);
    let mut nodes = Vec::new();
    for i in 0..3 {
        let boot = RoomBootstrapSecrets::from_seed([22; 32]);
        let id = MemberIdentity::from_master_secret([i + 1; 32]);
        let keys = MemberPublicKeys {
            sig_pk: id.sig_verifying_key_bytes(),
            x25519_pk: id.x25519_public_bytes(),
            nostr_pk: id.nostr_pubkey().unwrap(),
        };
        let init = if i == 0 {
            VaultState::new_initiator
        } else {
            VaultState::new_joiner
        };
        let (mut state, mut effects) = init(
            boot.vault_id(),
            Network::Stagenet,
            2,
            3,
            1,
            keys,
            i.to_string(),
            VaultConfig::default(),
        )
        .unwrap();
        if all_offline || i == 2 {
            state.declare_offline(&mut effects, all_offline).unwrap();
        }
        let wallet = MockMoneroWallet::new(ledger.clone(), Network::Stagenet).unwrap();
        wallet
            .create_or_open_vault_wallet(&state.vault_id)
            .await
            .unwrap();
        let store =
            VaultStore::open(&root.path().join(i.to_string()), state.vault_id, &key()).unwrap();
        store
            .save_secrets(&VaultSecrets {
                room_seed: *boot.room_seed(),
                member_master_secret: *id.master_secret(),
                wallet_password: String::new(),
            })
            .unwrap();
        nodes.push(
            Node::create_without_flush(
                state,
                effects,
                1,
                store,
                wallet,
                OfflineTransport,
                boot,
                id,
                Default::default(),
            )
            .await
            .unwrap(),
        );
    }
    nodes
}
fn decode(node: &Node, bytes: &[u8]) -> ConclaveFrame {
    unseal_frame(
        bytes,
        &node.state().vault_id,
        node.bootstrap().k_bootstrap(),
    )
    .or_else(|_| unseal_frame(bytes, &node.state().vault_id, &node.k_vault().unwrap()))
    .unwrap()
}
fn pending(node: &Node, dest: Id) -> Vec<Vec<u8>> {
    node.store().pending_for(dest, 256).unwrap()
}
async fn files(nodes: &mut [Node], from: usize, to: usize) {
    let frames = pending(&nodes[from], peer(&nodes[to]));
    for f in frames {
        nodes[to].accept_sealed(3, &f, true).await.unwrap();
    }
}
async fn relay(nodes: &mut [Node], from: usize, to: usize) {
    for entry in nodes[from].store().list_outbox().unwrap() {
        let recipient = entry.recipient_nostr_pks[0];
        assert!(
            recipient == nodes[to].state().local_keys.nostr_pk
                || recipient == nodes[to].bootstrap().rendezvous_nostr_pk().unwrap()
        );
        nodes[to]
            .accept_sealed(2, &entry.sealed_frame, false)
            .await
            .unwrap();
        nodes[from].store().remove_outbox(entry.seq).unwrap();
    }
}
fn signed(n: &Node, payload: FramePayload) -> ConclaveFrame {
    sign_frame(
        UnsignedConclaveFrame {
            version: 1,
            vault_id: n.state().vault_id,
            epoch: 0,
            seq_hint: 123,
            created_at_ms: 3,
            sender_sig_pk: peer(n),
            payload,
        },
        &n.identity().sig_signing_key(),
    )
    .unwrap()
}
fn sealed(n: &Node, f: &ConclaveFrame) -> Vec<u8> {
    seal_frame(f, &n.k_vault().unwrap(), &mut rand::rngs::OsRng).unwrap()
}
#[tokio::test]
async fn courier_dkg() {
    for all_offline in [false, true] {
        let root = TempDir::new().unwrap();
        let mut n = setup(&root, all_offline).await;
        if !all_offline {
            relay(&mut n, 1, 0).await;
            relay(&mut n, 0, 1).await;
            assert_eq!(pending(&n[0], peer(&n[2])).len(), 2);
            let cjoin = pending(&n[2], peer(&n[0]))[0].clone();
            let mut stripped = decode(&n[2], &cjoin);
            let FramePayload::OfflineJoin {
                member_sig_pk,
                member_nostr_pk,
                member_x25519_pk,
                alias,
                join_auth_mac,
                ..
            } = stripped.payload
            else {
                panic!()
            };
            stripped.payload = FramePayload::JoinRequest {
                member_sig_pk,
                member_nostr_pk,
                member_x25519_pk,
                alias,
                join_auth_mac,
            };
            assert!(verify_frame(&stripped).is_err());
            files(&mut n, 2, 0).await;
            files(&mut n, 2, 0).await;
            let out = n[0].store().list_outbox().unwrap();
            assert_eq!(out.iter().filter(|e| e.sealed_frame == cjoin).count(), 1);
            let mut original = None;
            for e in out {
                if e.sealed_frame == cjoin {
                    original = Some(e.sealed_frame);
                } else {
                    n[1].accept_sealed(3, &e.sealed_frame, false).await.unwrap();
                }
                n[0].store().remove_outbox(e.seq).unwrap();
            }
            assert!(!n[1].state().pinned_roster);
            n[1].accept_sealed(4, &original.unwrap(), false)
                .await
                .unwrap();
            let agreement = n[0].state().hybrid.agreement.clone().unwrap();
            assert_eq!(agreement.source, n[0].state().local_index);
            assert_eq!(
                agreement.observers,
                [n[1].state().local_index.unwrap()].into()
            );
            for change in 0..3 {
                let mut bad = agreement.clone();
                match change {
                    0 => bad.revision = 2,
                    1 => bad.roster_hash = [9; 32],
                    _ => bad.observers.clear(),
                }
                let frame = signed(&n[1], FramePayload::HybridAgreement(bad));
                let bytes = seal_frame(
                    &frame,
                    n[1].bootstrap().k_bootstrap(),
                    &mut rand::rngs::OsRng,
                )
                .unwrap();
                assert!(n[0].accept_sealed(4, &bytes, true).await.is_err());
                assert!(!n[0].state().pinned_roster);
            }
        }
        for _ in 0..12 {
            if all_offline {
                for a in 0..3 {
                    for b in 0..3 {
                        if a != b {
                            files(&mut n, a, b).await;
                        }
                    }
                }
            } else {
                relay(&mut n, 0, 1).await;
                relay(&mut n, 1, 0).await;
                files(&mut n, 0, 2).await;
                files(&mut n, 2, 0).await;
            }
        }
        for node in &n {
            for dest in &n {
                if peer(node) != peer(dest) {
                    for item in pending(node, peer(dest)) {
                        assert!(
                            matches!(decode(node, &item).payload, FramePayload::Receipt { .. }),
                            "unacknowledged original {} -> {}",
                            node.state().local_alias,
                            dest.state().local_alias
                        );
                    }
                }
            }
            assert!(matches!(
                node.state().phase,
                VaultPhase::Active { epoch: 1, .. }
            ));
            assert_eq!(node.state().hybrid.agreement, n[0].state().hybrid.agreement);
            assert_eq!(
                node.state()
                    .hybrid
                    .agreement
                    .as_ref()
                    .unwrap()
                    .source
                    .is_none(),
                all_offline
            );
            assert_eq!(
                node.state().vault_primary_address,
                n[0].state().vault_primary_address
            );
            assert_eq!(node.state().hybrid.signatures.len(), 3);
        }
    }
}

#[tokio::test]
async fn receipt_replay() {
    let root = TempDir::new().unwrap();
    let mut n = setup(&root, true).await;
    let target = peer(&n[2]);
    let first = pending(&n[0], target)[0].clone();
    let id = verify_frame(&decode(&n[0], &first)).unwrap();
    for _ in 0..2 {
        for i in 0..3 {
            for j in 0..3 {
                if i != j {
                    files(&mut n, i, j).await;
                }
            }
        }
    }
    assert!(n.iter().all(|x| x.state().pinned_roster));
    let a = peer(&n[0]);
    let original = pending(&n[0], target)
        .into_iter()
        .find(|x| !matches!(decode(&n[0], x).payload, FramePayload::Receipt { .. }))
        .unwrap_or(first);
    let msg = verify_frame(&decode(&n[0], &original)).unwrap();
    n[0].store()
        .commit_transition(&conclave_store::store::TransitionBatch {
            delivery: vec![conclave_store::DeliveryOp::Retain {
                peer: target,
                msg_id: msg,
                sealed_frame: original.clone(),
            }],
            ..Default::default()
        })
        .unwrap();
    let forged = signed(
        &n[1],
        FramePayload::Receipt {
            recipient: target,
            accepted: vec![id, msg],
        },
    );
    assert!(route(n[0].state(), &forged).is_err());
    let bytes = sealed(&n[1], &forged);
    assert!(n[0].accept_sealed(10, &bytes, true).await.is_err());
    assert!(pending(&n[0], target).contains(&original));
    let valid = signed(
        &n[1],
        FramePayload::Receipt {
            recipient: peer(&n[1]),
            accepted: vec![msg],
        },
    );
    assert!(
        !route(n[0].state(), &valid)
            .unwrap()
            .contains(&Destination::File(target))
    );
    let bytes = sealed(&n[1], &valid);
    n[0].accept_sealed(11, &bytes, true).await.unwrap();
    assert!(pending(&n[0], target).contains(&original));
    n[2].accept_sealed(12, &original, true).await.unwrap();
    let lost=pending(&n[2],a).into_iter().find(|x|matches!(decode(&n[2],x).payload,FramePayload::Receipt{ref accepted,..} if accepted.contains(&msg))).unwrap();
    let before = n[2].state().kex_local_sent_round;
    let c = n.pop().unwrap();
    let wallet = c.wallet().clone();
    let vault_id = c.state().vault_id;
    drop(c);
    let mut c = Node::open(
        VaultStore::open(&root.path().join("2"), vault_id, &key()).unwrap(),
        wallet,
        OfflineTransport,
    )
    .unwrap();
    assert!(!c.accept_sealed(13, &original, true).await.unwrap());
    let receipt=pending(&c,a).into_iter().find(|x| matches!(decode(&c,x).payload,FramePayload::Receipt{ref accepted,..} if accepted.contains(&msg))).unwrap();
    assert!(lost != receipt);
    assert_eq!(c.state().kex_local_sent_round, before);
    n[0].accept_sealed(14, &receipt, true).await.unwrap();
    n[0].accept_sealed(15, &receipt, true).await.unwrap();
    assert!(!pending(&n[0], target).contains(&original));
}
#[test]
fn legacy_vectors() {
    let join = FramePayload::JoinRequest {
        member_sig_pk: [1; 32],
        member_nostr_pk: [2; 32],
        member_x25519_pk: [3; 32],
        alias: "A".into(),
        join_auth_mac: [4; 32],
    };
    let mut expected = b"\xa1\x6bJoinRequest\xa5\x65alias\x61A".to_vec();
    for (field, value) in [
        ("join_auth_mac", 4),
        ("member_sig_pk", 1),
        ("member_nostr_pk", 2),
        ("member_x25519_pk", 3),
    ] {
        expected.push(0x60 + field.len() as u8);
        expected.extend(field.as_bytes());
        expected.extend([0x98, 32]);
        expected.extend([value; 32]);
    }
    assert_eq!(canonical_cbor(&join).unwrap(), expected);
    assert_eq!(
        canonical_cbor(&FramePayload::KexPayload {
            round: 1,
            multisig_info: "X".into()
        })
        .unwrap(),
        b"\xa1\x6aKexPayload\xa2\x65round\x01\x6dmultisig_info\x61X"
    );
}
#[tokio::test]
async fn quota_before_wallet() {
    use conclave_store::{DeliveryOp, error::StoreError, store::TransitionBatch};
    let root = TempDir::new().unwrap();
    let mut n = setup(&root, true).await;
    let pressure = [89; 32];
    n[0].store()
        .commit_transition(&TransitionBatch {
            delivery: vec![DeliveryOp::Reserve {
                effect_id: pressure,
                bytes: 57 * 1024 * 1024,
            }],
            ..Default::default()
        })
        .unwrap();
    files(&mut n, 0, 1).await;
    files(&mut n, 0, 2).await;
    files(&mut n, 1, 2).await;
    files(&mut n, 2, 1).await;
    let mut frames = pending(&n[1], peer(&n[0]));
    frames.extend(pending(&n[2], peer(&n[0])));
    let mut blocked = false;
    for f in frames {
        match n[0].accept_sealed(25, &f, true).await {
            Ok(_) => continue,
            Err(conclave::AppError::Store(StoreError::DeliveryQuota)) => {}
            Err(e) => panic!("unexpected delivery error {e}"),
        }
        {
            assert!(!n[0].state().pinned_roster);
            assert!(n[0].store().pending_effects().unwrap().is_empty());
            assert!(
                !n[0]
                    .store()
                    .is_frame_applied(verify_frame(&decode(&n[2], &f)).unwrap())
                    .unwrap()
            );
            n[0].store()
                .commit_transition(&TransitionBatch {
                    delivery: vec![DeliveryOp::Unreserve {
                        effect_id: pressure,
                    }],
                    ..Default::default()
                })
                .unwrap();
            assert!(n[0].accept_sealed(26, &f, true).await.unwrap());
            assert_eq!(n[0].state().kex_local_sent_round, 1);
            blocked = true;
            break;
        }
    }
    assert!(blocked);
}

#[tokio::test]
async fn commit_before_offline_join() {
    let root = TempDir::new().unwrap();
    let mut n = setup(&root, false).await;
    relay(&mut n, 1, 0).await;
    relay(&mut n, 0, 1).await;
    files(&mut n, 0, 2).await;
    let frames = pending(&n[2], peer(&n[0]));
    let commit = frames
        .iter()
        .find(|f| matches!(decode(&n[2], f).payload, FramePayload::RosterCommit { .. }))
        .unwrap();
    n[0].accept_sealed(4, commit, true).await.unwrap();
    n[0].accept_sealed(5, commit, true).await.unwrap();
    files(&mut n, 2, 0).await;
    assert_eq!(
        n[0].store()
            .list_outbox()
            .unwrap()
            .iter()
            .filter(|entry| &entry.sealed_frame == commit)
            .count(),
        1
    );
    for _ in 0..10 {
        relay(&mut n, 0, 1).await;
        relay(&mut n, 1, 0).await;
        files(&mut n, 0, 2).await;
        files(&mut n, 2, 0).await;
    }
    assert!(n.iter().all(|node| node.state().current_epoch() == 1));
}

#[tokio::test]
async fn missing_observer_receipt_after_restart() {
    let root = TempDir::new().unwrap();
    let mut nodes = setup(&root, false).await;
    let destination = peer(&nodes[1]);
    let join = pending(&nodes[2], destination)[0].clone();
    let original_id = verify_frame(&decode(&nodes[2], &join)).unwrap();
    let mut dropped = 0;
    for _ in 0..10 {
        relay(&mut nodes, 0, 1).await;
        // Lose every B receipt containing C's join, including later cumulative receipts.
        for entry in nodes[1].store().list_outbox().unwrap() {
            if let FramePayload::Receipt { accepted, .. } =
                decode(&nodes[1], &entry.sealed_frame).payload
            {
                if accepted.contains(&original_id) {
                    nodes[1].store().remove_outbox(entry.seq).unwrap();
                    dropped += 1;
                }
            }
        }
        relay(&mut nodes, 1, 0).await;
        files(&mut nodes, 0, 2).await;
        files(&mut nodes, 2, 0).await;
    }
    assert!(dropped > 0);
    assert!(nodes.iter().all(|node| node.state().current_epoch() == 1));
    assert!(!pending(&nodes[2], peer(&nodes[0])).contains(&join));
    assert!(pending(&nodes[2], destination).contains(&join));

    // Reopen all three stores. C hands its copy for B to courier A.
    for (i, node) in std::mem::take(&mut nodes).into_iter().enumerate() {
        let wallet = node.wallet().clone();
        let vault_id = node.state().vault_id;
        drop(node);
        nodes.push(
            Node::open(
                VaultStore::open(&root.path().join(i.to_string()), vault_id, &key()).unwrap(),
                wallet,
                OfflineTransport,
            )
            .unwrap(),
        );
    }
    let before: Vec<_> = nodes
        .iter()
        .map(|node| node.state().kex_local_sent_round)
        .collect();
    for at in 100..105 {
        assert!(!nodes[0].accept_sealed(at, &join, true).await.unwrap());
    }
    let out = nodes[0].store().list_outbox().unwrap();
    let attempts: Vec<_> = out
        .iter()
        .filter(|entry| entry.sealed_frame == join)
        .collect();
    assert_eq!(attempts.len(), 1);
    assert_eq!(
        attempts[0].recipient_nostr_pks,
        vec![nodes[1].state().local_keys.nostr_pk]
    );
    assert!(out.len() <= 2);
    relay(&mut nodes, 0, 1).await;
    for at in 110..114 {
        assert!(!nodes[1].accept_sealed(at, &join, false).await.unwrap());
    }
    let replies = nodes[1].store().list_outbox().unwrap();
    assert_eq!(replies.len(), 1);
    let reply = decode(&nodes[1], &replies[0].sealed_frame);
    assert_eq!(reply.sender_sig_pk, destination);
    assert!(
        matches!(reply.payload,FramePayload::Receipt{accepted,..} if accepted.contains(&original_id))
    );
    relay(&mut nodes, 1, 0).await;
    files(&mut nodes, 0, 2).await;
    assert!(!pending(&nodes[2], destination).contains(&join));
    for (node, round) in nodes.iter().zip(before) {
        assert_eq!(node.state().kex_local_sent_round, round);
        assert_eq!(node.state().current_epoch(), 1);
        assert!(node.store().list_outbox().unwrap().is_empty());
    }
}
