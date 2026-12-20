#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use conclave_core::types::{
    AuditEventKind, CanonicalSpendIntent, LocalApprovalIntent, MemberIndex, MemberPublicKeys,
    Network, VaultConfig, VaultId, VaultState, canonical_cbor,
};
use conclave_store::DeliveryOp;
use conclave_store::at_rest::{KdfParams, MasterKey, VaultCipher, ensure_private_dir};
use conclave_store::error::StoreError;
use conclave_store::schema::{
    APPLIED_FRAMES, APPROVAL_INTENTS, AUDIT_LOG, AuditEntry, DRAFT_PROPOSALS, FSM_SNAPSHOT,
    FUTURE_FRAMES, OUTBOX, OutboxEntry, PENDING_EFFECTS, PendingEffect, PendingEffectKind,
    RELAY_WATERMARKS, SEEN_OUTER_EVENTS, SIGN_ONCE_GUARD, SignOnceRecord, VAULT_SECRETS,
    VaultSecrets, compute_audit_entry_hash,
};
use conclave_store::store::{
    OutboxBatchItem, SignOnceCompletion, TransitionBatch, VaultStore, WatermarkCursor,
};
use redb::{ReadableTable, TableHandle};

fn test_master_key(passphrase: &[u8]) -> MasterKey {
    let salt = [0x42u8; 32];
    MasterKey::derive_from_passphrase(passphrase, &salt, KdfParams::fast_for_tests()).unwrap()
}

fn test_vault_state(vault_id: VaultId, alias: &str, primary_addr: &str) -> VaultState {
    let keys = MemberPublicKeys {
        sig_pk: [0x11; 32],
        x25519_pk: [0x22; 32],
        nostr_pk: [0x33; 32],
    };
    let (mut state, _effects) = VaultState::new_initiator(
        vault_id,
        Network::Stagenet,
        2,
        3,
        1_000,
        keys,
        alias.to_string(),
        VaultConfig::default(),
    )
    .unwrap();
    state.vault_primary_address = Some(primary_addr.to_string());
    state
}

fn test_spend_intent(addr: &str) -> CanonicalSpendIntent {
    let mut eligible = BTreeSet::new();
    eligible.insert(MemberIndex(0));
    eligible.insert(MemberIndex(1));
    CanonicalSpendIntent {
        recipients: vec![(addr.to_string(), 1_000_000_000_000)],
        fee: 20_000_000,
        change_address: addr.to_string(),
        change_amount: 500_000_000_000,
        unlock_time: 0,
        eligible_signers: eligible,
        encrypted_memo: b"secret-memo-bytes".to_vec(),
    }
}

#[test]
fn delivery_crash() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault-delivery-crash");
    let vault_id = [0xA1; 32];
    let mk = test_master_key(b"delivery-crash-pass");

    let state_v1 = test_vault_state(vault_id, "alice", "4AddrBaselineV1");
    let mut state_v2 = test_vault_state(vault_id, "alice", "4AddrAdvancedV2");
    state_v2.wallet_height = 42_000;

    let proposal_1 = [0x11; 32];
    let proposal_2 = [0x22; 32];
    let wrong_proposal = [0x99; 32];
    let outer_1 = [0x31; 32];
    let outer_2 = [0x32; 32];
    let msg_1 = [0x41; 32];
    let msg_2 = [0x42; 32];
    let mailbox_1 = [0x51; 32];

    let approval_1 = LocalApprovalIntent {
        vault_id,
        epoch: 1,
        proposal_id: proposal_1,
        verified_intent_hash: [0x61; 32],
        approved_at_ms: 1_050,
    };
    let approval_2 = LocalApprovalIntent {
        vault_id,
        epoch: 2,
        proposal_id: proposal_2,
        verified_intent_hash: [0x62; 32],
        approved_at_ms: 2_050,
    };

    let draft_1 = test_spend_intent("4AddrDraftOne");
    let draft_2 = test_spend_intent("4AddrDraftTwo");

    let kex_pending_1 = PendingEffect::new(
        PendingEffectKind::Kex {
            round: 1,
            operation: "make_multisig".to_string(),
            payload: b"kex-r1-payload".to_vec(),
        },
        1_010,
    )
    .unwrap();
    let submit_pending_1 = PendingEffect::new(
        PendingEffectKind::Submission {
            epoch: 1,
            proposal_id: proposal_1,
            signed_txset_hash: [0x71; 32],
            payload: b"txset-bytes-1".to_vec(),
        },
        1_020,
    )
    .unwrap();
    let kex_pending_2 = PendingEffect::new(
        PendingEffectKind::Kex {
            round: 2,
            operation: "exchange_multisig_keys".to_string(),
            payload: b"kex-r2-payload".to_vec(),
        },
        2_010,
    )
    .unwrap();

    // Verify deterministic stable IDs across repeated construction.
    let kex_pending_1_dup = PendingEffect::new(
        PendingEffectKind::Kex {
            round: 1,
            operation: "make_multisig".to_string(),
            payload: b"kex-r1-payload".to_vec(),
        },
        9_999,
    )
    .unwrap();
    assert_eq!(kex_pending_1.id, kex_pending_1_dup.id);
    assert_ne!(kex_pending_1.id, kex_pending_2.id);

    let draft_1_id;
    let outbox_1_seq;
    {
        let store = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
        store
            .reserve_sign_once(1, proposal_1, [0x81; 32], 1_000)
            .unwrap();

        let baseline = TransitionBatch {
            snapshot: Some(state_v1.clone()),
            seen_outer_events: vec![(outer_1, 100)],
            applied_frames: vec![(msg_1, 1_000)],
            audit_events: vec![(1_000, AuditEventKind::VaultCreated)],
            approvals: vec![approval_1.clone()],
            drafts: vec![draft_1.clone()],
            outbox: vec![OutboxBatchItem {
                epoch: 1,
                recipient_nostr_pks: vec![[0xA0; 32]],
                sealed_frame: b"sealed-baseline-frame".to_vec(),
                created_at_ms: 1_000,
            }],
            pending_effects: vec![kex_pending_1.clone(), submit_pending_1.clone()],
            remove_outbox: vec![],
            delivery: vec![],
            remove_drafts: vec![],
            remove_pending_effects: vec![],
            sign_once_completion: Some(SignOnceCompletion {
                epoch: 1,
                proposal_id: proposal_1,
                signed_txset_hex: "signed_hex_1".to_string(),
                tx_hashes: vec!["txhash_1".to_string()],
                completed_at_ms: 1_100,
            }),
            watermarks: vec![WatermarkCursor {
                relay: "ws://relay-a.local".to_string(),
                mailbox: mailbox_1,
                watermark_unix_secs: 500,
                updated_at_ms: 1_100,
            }],
        };
        store.commit_transition(&baseline).unwrap();

        let drafts = store.list_drafts().unwrap();
        assert_eq!(drafts.len(), 1);
        draft_1_id = drafts[0].0;

        let outbox = store.list_outbox().unwrap();
        assert_eq!(outbox.len(), 1);
        outbox_1_seq = outbox[0].seq;

        // Failure BEFORE commit: reserve epoch 2, then attempt a full batch that fails on
        // mismatched `sign_once_completion.proposal_id` after mutating every table in the txn.
        store
            .reserve_sign_once(2, proposal_2, [0x82; 32], 2_000)
            .unwrap();

        let failing_batch = TransitionBatch {
            snapshot: Some(state_v2.clone()),
            seen_outer_events: vec![(outer_2, 200)],
            applied_frames: vec![(msg_2, 2_000)],
            audit_events: vec![
                (
                    2_000,
                    AuditEventKind::SignedBatonStep {
                        epoch: 2,
                        proposal_id: proposal_2,
                        step: 1,
                    },
                ),
                (
                    2_001,
                    AuditEventKind::TxSubmitted {
                        epoch: 2,
                        proposal_id: proposal_2,
                        tx_hashes: vec!["txhash_2".to_string()],
                    },
                ),
            ],
            approvals: vec![approval_2.clone()],
            drafts: vec![draft_2.clone()],
            outbox: vec![OutboxBatchItem {
                epoch: 2,
                recipient_nostr_pks: vec![[0xB0; 32]],
                sealed_frame: b"sealed-rolled-back-frame".to_vec(),
                created_at_ms: 2_000,
            }],
            pending_effects: vec![kex_pending_2.clone()],
            remove_outbox: vec![outbox_1_seq],
            delivery: vec![],
            remove_drafts: vec![draft_1_id],
            remove_pending_effects: vec![kex_pending_1.id],
            sign_once_completion: Some(SignOnceCompletion {
                epoch: 2,
                proposal_id: wrong_proposal,
                signed_txset_hex: "should_rollback".to_string(),
                tx_hashes: vec!["txhash_bad".to_string()],
                completed_at_ms: 2_100,
            }),
            watermarks: vec![WatermarkCursor {
                relay: "ws://relay-a.local".to_string(),
                mailbox: mailbox_1,
                watermark_unix_secs: 900,
                updated_at_ms: 2_100,
            }],
        };

        assert!(store.commit_transition(&failing_batch).is_err());
        // Simulate immediate process crash right after failed transaction.
    }

    // Reopen after pre-commit failure and verify full rollback across every table.
    {
        let reopened = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
        assert_eq!(reopened.load_fsm_snapshot().unwrap(), Some(state_v1));
        assert!(reopened.is_outer_event_seen(outer_1).unwrap());
        assert!(!reopened.is_outer_event_seen(outer_2).unwrap());
        assert!(reopened.is_frame_applied(msg_1).unwrap());
        assert!(!reopened.is_frame_applied(msg_2).unwrap());
        assert_eq!(
            reopened.load_approval_intent(1, proposal_1).unwrap(),
            Some(approval_1)
        );
        assert_eq!(reopened.load_approval_intent(2, proposal_2).unwrap(), None);
        assert_eq!(
            reopened.list_drafts().unwrap(),
            vec![(draft_1_id, draft_1.clone())]
        );
        let outbox = reopened.list_outbox().unwrap();
        assert_eq!(outbox.len(), 1);
        assert_eq!(outbox[0].seq, outbox_1_seq);
        assert_eq!(outbox[0].sealed_frame, b"sealed-baseline-frame");

        reopened.verify_audit_chain().unwrap();
        assert_eq!(reopened.read_audit_log().unwrap().len(), 1);

        let pending = reopened.pending_effects().unwrap();
        assert_eq!(pending.len(), 2);
        assert!(pending.contains(&kex_pending_1));
        assert!(pending.contains(&submit_pending_1));

        assert_eq!(
            reopened.watermark("ws://relay-a.local", mailbox_1).unwrap(),
            Some(500)
        );
        assert!(matches!(
            reopened.sign_once_state(2).unwrap(),
            Some(SignOnceRecord::PendingRpc {
                proposal_id,
                ..
            }) if proposal_id == proposal_2
        ));
        assert!(matches!(
            reopened.reserve_sign_once(2, proposal_2, [0x82; 32], 2_500),
            Err(StoreError::HaltedPendingRecovery { epoch: 2 })
        ));

        // Now commit a valid transition batch (failure AFTER commit: drop immediately after Ok).
        let valid_batch = TransitionBatch {
            snapshot: Some(state_v2.clone()),
            seen_outer_events: vec![(outer_2, 200)],
            applied_frames: vec![(msg_2, 2_000)],
            audit_events: vec![
                (
                    2_000,
                    AuditEventKind::SignedBatonStep {
                        epoch: 2,
                        proposal_id: proposal_2,
                        step: 1,
                    },
                ),
                (
                    2_001,
                    AuditEventKind::TxSubmitted {
                        epoch: 2,
                        proposal_id: proposal_2,
                        tx_hashes: vec!["txhash_2".to_string()],
                    },
                ),
            ],
            approvals: vec![approval_2.clone()],
            drafts: vec![draft_2.clone()],
            outbox: vec![OutboxBatchItem {
                epoch: 2,
                recipient_nostr_pks: vec![[0xB0; 32]],
                sealed_frame: b"sealed-committed-frame".to_vec(),
                created_at_ms: 2_000,
            }],
            pending_effects: vec![kex_pending_2.clone()],
            remove_outbox: vec![outbox_1_seq],
            delivery: vec![],
            remove_drafts: vec![draft_1_id],
            remove_pending_effects: vec![kex_pending_1.id],
            sign_once_completion: Some(SignOnceCompletion {
                epoch: 2,
                proposal_id: proposal_2,
                signed_txset_hex: "signed_hex_2".to_string(),
                tx_hashes: vec!["txhash_2".to_string()],
                completed_at_ms: 2_100,
            }),
            watermarks: vec![WatermarkCursor {
                relay: "ws://relay-a.local".to_string(),
                mailbox: mailbox_1,
                watermark_unix_secs: 900,
                updated_at_ms: 2_100,
            }],
        };
        reopened.commit_transition(&valid_batch).unwrap();
        // Simulated crash immediately after commit.
    }

    // Reopen after post-commit crash and verify complete durability.
    let recovered = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
    assert_eq!(recovered.load_fsm_snapshot().unwrap(), Some(state_v2));
    assert!(recovered.is_outer_event_seen(outer_1).unwrap());
    assert!(recovered.is_outer_event_seen(outer_2).unwrap());
    assert!(recovered.is_frame_applied(msg_1).unwrap());
    assert!(recovered.is_frame_applied(msg_2).unwrap());
    assert_eq!(
        recovered.load_approval_intent(2, proposal_2).unwrap(),
        Some(approval_2)
    );

    let drafts_after = recovered.list_drafts().unwrap();
    assert_eq!(drafts_after.len(), 1);
    assert!(drafts_after[0].0 > draft_1_id);
    assert_eq!(drafts_after[0].1, draft_2);

    let outbox_after = recovered.list_outbox().unwrap();
    assert_eq!(outbox_after.len(), 1);
    assert!(outbox_after[0].seq > outbox_1_seq);
    assert_eq!(outbox_after[0].sealed_frame, b"sealed-committed-frame");

    recovered.verify_audit_chain().unwrap();
    let audit = recovered.read_audit_log().unwrap();
    assert_eq!(audit.len(), 3);
    assert_eq!(audit[1].prev_entry_blake3, audit[0].entry_blake3);
    assert_eq!(audit[2].prev_entry_blake3, audit[1].entry_blake3);

    let pending_after = recovered.pending_effects().unwrap();
    assert_eq!(pending_after.len(), 2);
    assert!(pending_after.contains(&submit_pending_1));
    assert!(pending_after.contains(&kex_pending_2));
    assert!(!pending_after.contains(&kex_pending_1));

    assert_eq!(
        recovered
            .watermark("ws://relay-a.local", mailbox_1)
            .unwrap(),
        Some(900)
    );
    assert_eq!(
        recovered.sign_once_state(2).unwrap(),
        Some(SignOnceRecord::Completed {
            proposal_id: proposal_2,
            signed_txset_hex: "signed_hex_2".to_string(),
            tx_hashes: vec!["txhash_2".to_string()],
            completed_at_ms: 2_100,
        })
    );
    assert!(matches!(
        recovered.reserve_sign_once(2, proposal_2, [0x82; 32], 3_000),
        Err(StoreError::AlreadySignedInEpoch { epoch: 2 })
    ));

    // Reconcile the remaining submission pending effect.
    recovered
        .commit_transition(&TransitionBatch {
            remove_pending_effects: vec![submit_pending_1.id],
            ..TransitionBatch::default()
        })
        .unwrap();
    assert_eq!(recovered.pending_effects().unwrap(), vec![kex_pending_2]);
}

#[test]
fn delivery_watermark() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault-watermark");
    let vault_id = [0xB2; 32];
    let mk = test_master_key(b"watermark-pass");

    let mb1 = [0x01; 32];
    let mb2 = [0x02; 32];
    let relay_1 = "wss://relay-one.invalid:7443";
    let relay_2 = "wss://relay-two.invalid:7443";

    // 1. Relay/mailbox isolation + zero plaintext relay URLs on disk.
    {
        let store = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
        store
            .commit_transition(&TransitionBatch {
                watermarks: vec![
                    WatermarkCursor {
                        relay: relay_1.to_string(),
                        mailbox: mb1,
                        watermark_unix_secs: 1_000,
                        updated_at_ms: 10,
                    },
                    WatermarkCursor {
                        relay: relay_1.to_string(),
                        mailbox: mb2,
                        watermark_unix_secs: 2_000,
                        updated_at_ms: 20,
                    },
                    WatermarkCursor {
                        relay: relay_2.to_string(),
                        mailbox: mb1,
                        watermark_unix_secs: 3_000,
                        updated_at_ms: 30,
                    },
                ],
                ..TransitionBatch::default()
            })
            .unwrap();

        assert_eq!(store.watermark(relay_1, mb1).unwrap(), Some(1_000));
        assert_eq!(store.watermark(relay_1, mb2).unwrap(), Some(2_000));
        assert_eq!(store.watermark(relay_2, mb1).unwrap(), Some(3_000));
        assert_eq!(store.watermark(relay_2, mb2).unwrap(), None);

        // 2. Monotonicity: lower or equal updates do not regress; intra-batch max wins.
        store
            .commit_transition(&TransitionBatch {
                watermarks: vec![
                    WatermarkCursor {
                        relay: relay_1.to_string(),
                        mailbox: mb1,
                        watermark_unix_secs: 900,
                        updated_at_ms: 40,
                    },
                    WatermarkCursor {
                        relay: relay_1.to_string(),
                        mailbox: mb1,
                        watermark_unix_secs: 1_500,
                        updated_at_ms: 50,
                    },
                    WatermarkCursor {
                        relay: relay_1.to_string(),
                        mailbox: mb1,
                        watermark_unix_secs: 1_200,
                        updated_at_ms: 60,
                    },
                    WatermarkCursor {
                        relay: relay_1.to_string(),
                        mailbox: mb2,
                        watermark_unix_secs: 2_000,
                        updated_at_ms: 70,
                    },
                    WatermarkCursor {
                        relay: relay_2.to_string(),
                        mailbox: mb1,
                        watermark_unix_secs: 3_500,
                        updated_at_ms: 80,
                    },
                ],
                ..TransitionBatch::default()
            })
            .unwrap();

        assert_eq!(store.watermark(relay_1, mb1).unwrap(), Some(1_500));
        assert_eq!(store.watermark(relay_1, mb2).unwrap(), Some(2_000));
        assert_eq!(store.watermark(relay_2, mb1).unwrap(), Some(3_500));

        // 3. Replay after partial bundle: EOSE during incomplete bundle commits NO watermark advance.
        let chunk1_outer = [0xC1; 32];
        let chunk2_outer = [0xC2; 32];
        let bundle_msg_id = [0xD1; 32];
        store
            .commit_transition(&TransitionBatch {
                // Only seen chunk1 or state unrelated to watermark advancement; watermark remains 1_500.
                pending_effects: vec![
                    PendingEffect::new(
                        PendingEffectKind::Custom {
                            tag: "partial_bundle".to_string(),
                            epoch: Some(1),
                            payload: vec![1, 2, 3],
                        },
                        90,
                    )
                    .unwrap(),
                ],
                ..TransitionBatch::default()
            })
            .unwrap();
        assert_eq!(store.watermark(relay_1, mb1).unwrap(), Some(1_500));
        assert!(!store.is_outer_event_seen(chunk1_outer).unwrap());
        assert!(!store.is_frame_applied(bundle_msg_id).unwrap());

        // After restart/replay, all chunks arrive and bundle commits together with new EOSE watermark.
        drop(store);
        let replayed = VaultStore::open(&vault_dir, vault_id, &mk).unwrap();
        assert_eq!(replayed.watermark(relay_1, mb1).unwrap(), Some(1_500));
        let partial_effects = replayed.pending_effects().unwrap();
        assert_eq!(partial_effects.len(), 1);

        replayed
            .commit_transition(&TransitionBatch {
                seen_outer_events: vec![(chunk1_outer, 4_000), (chunk2_outer, 4_001)],
                applied_frames: vec![(bundle_msg_id, 4_002)],
                remove_pending_effects: vec![partial_effects[0].id],
                watermarks: vec![WatermarkCursor {
                    relay: relay_1.to_string(),
                    mailbox: mb1,
                    watermark_unix_secs: 4_000,
                    updated_at_ms: 4_002,
                }],
                ..TransitionBatch::default()
            })
            .unwrap();
        assert_eq!(replayed.watermark(relay_1, mb1).unwrap(), Some(4_000));
        assert!(replayed.is_outer_event_seen(chunk1_outer).unwrap());
        assert!(replayed.is_outer_event_seen(chunk2_outer).unwrap());
        assert!(replayed.is_frame_applied(bundle_msg_id).unwrap());
        assert!(replayed.pending_effects().unwrap().is_empty());
    }

    // Relay URLs must not appear in plaintext anywhere inside `state.redb`.
    let raw_db = std::fs::read(vault_dir.join("state.redb")).unwrap();
    assert!(
        !raw_db
            .windows(relay_1.len())
            .any(|w| w == relay_1.as_bytes())
    );
    assert!(
        !raw_db
            .windows(relay_2.len())
            .any(|w| w == relay_2.as_bytes())
    );

    // 4. Swapped ciphertext detection on `relay_watermarks` and `pending_effects`.
    let swap_dir = tmp.path().join("vault-swap-delivery");
    {
        let store = VaultStore::open(&swap_dir, vault_id, &mk).unwrap();
        let pe1 = PendingEffect::new(
            PendingEffectKind::Kex {
                round: 1,
                operation: "prepare_multisig".to_string(),
                payload: vec![1],
            },
            100,
        )
        .unwrap();
        let pe2 = PendingEffect::new(
            PendingEffectKind::Kex {
                round: 2,
                operation: "make_multisig".to_string(),
                payload: vec![2],
            },
            200,
        )
        .unwrap();
        store
            .commit_transition(&TransitionBatch {
                pending_effects: vec![pe1, pe2],
                watermarks: vec![
                    WatermarkCursor {
                        relay: relay_1.to_string(),
                        mailbox: mb1,
                        watermark_unix_secs: 100,
                        updated_at_ms: 100,
                    },
                    WatermarkCursor {
                        relay: relay_2.to_string(),
                        mailbox: mb2,
                        watermark_unix_secs: 200,
                        updated_at_ms: 200,
                    },
                ],
                ..TransitionBatch::default()
            })
            .unwrap();
    }

    // Cross-key swap inside `relay_watermarks`.
    {
        let db = redb::Database::open(swap_dir.join("state.redb")).unwrap();
        let write_txn = db.begin_write().unwrap();
        {
            let mut wm_tbl = write_txn.open_table(RELAY_WATERMARKS).unwrap();
            let entries: Vec<([u8; 32], Vec<u8>)> = wm_tbl
                .iter()
                .unwrap()
                .map(|r| {
                    let (k, v) = r.unwrap();
                    (*k.value(), v.value().to_vec())
                })
                .collect();
            assert_eq!(entries.len(), 2);
            wm_tbl
                .insert(&entries[0].0, entries[1].1.as_slice())
                .unwrap();
        }
        write_txn.commit().unwrap();
        drop(db);

        let reopened = VaultStore::open(&swap_dir, vault_id, &mk).unwrap();
        let res1 = reopened.watermark(relay_1, mb1);
        let res2 = reopened.watermark(relay_2, mb2);
        assert!(
            matches!(res1, Err(StoreError::InvalidKeyOrCorrupt))
                || matches!(res2, Err(StoreError::InvalidKeyOrCorrupt))
        );
    }

    // Cross-key swap inside `pending_effects`, then cross-table swap from `relay_watermarks`.
    {
        let db = redb::Database::open(swap_dir.join("state.redb")).unwrap();
        let write_txn = db.begin_write().unwrap();
        let orig_pe_entries: Vec<([u8; 32], Vec<u8>)>;
        {
            let mut pe_tbl = write_txn.open_table(PENDING_EFFECTS).unwrap();
            orig_pe_entries = pe_tbl
                .iter()
                .unwrap()
                .map(|r| {
                    let (k, v) = r.unwrap();
                    (*k.value(), v.value().to_vec())
                })
                .collect();
            assert_eq!(orig_pe_entries.len(), 2);
            pe_tbl
                .insert(&orig_pe_entries[0].0, orig_pe_entries[1].1.as_slice())
                .unwrap();
        }
        write_txn.commit().unwrap();
        drop(db);

        let reopened = VaultStore::open(&swap_dir, vault_id, &mk).unwrap();
        assert!(matches!(
            reopened.pending_effects(),
            Err(StoreError::InvalidKeyOrCorrupt)
        ));
        drop(reopened);

        // Restore `pending_effects` and test cross-table swap from `relay_watermarks`.
        let db = redb::Database::open(swap_dir.join("state.redb")).unwrap();
        let write_txn = db.begin_write().unwrap();
        {
            let wm_tbl = write_txn.open_table(RELAY_WATERMARKS).unwrap();
            let wm_blob = wm_tbl
                .iter()
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .1
                .value()
                .to_vec();
            let mut pe_tbl = write_txn.open_table(PENDING_EFFECTS).unwrap();
            pe_tbl
                .insert(&orig_pe_entries[0].0, orig_pe_entries[0].1.as_slice())
                .unwrap();
            pe_tbl
                .insert(&orig_pe_entries[1].0, wm_blob.as_slice())
                .unwrap();
        }
        write_txn.commit().unwrap();
        drop(db);

        let reopened = VaultStore::open(&swap_dir, vault_id, &mk).unwrap();
        assert!(matches!(
            reopened.pending_effects(),
            Err(StoreError::InvalidKeyOrCorrupt)
        ));
    }

    // 5. Existing Milestone 0 `state.redb` database (only the 10 M0 tables) remains readable and upgradable.
    let m0_dir = tmp.path().join("vault-m0-schema");
    ensure_private_dir(&m0_dir).unwrap();
    let m0_db_path = m0_dir.join("state.redb");
    let m0_vault_id = [0xE0; 32];
    let m0_cipher = VaultCipher::for_vault(&mk, &m0_vault_id);
    let m0_secrets = VaultSecrets {
        room_seed: [0x12; 32],
        member_master_secret: [0x34; 32],
        wallet_password: "m0-wallet-password".to_string(),
    };
    let m0_state = test_vault_state(m0_vault_id, "m0-alice", "4AddrM0Vault");
    let m0_proposal = [0x77; 32];
    let m0_approval = LocalApprovalIntent {
        vault_id: m0_vault_id,
        epoch: 1,
        proposal_id: m0_proposal,
        verified_intent_hash: [0x88; 32],
        approved_at_ms: 500,
    };
    let m0_draft = test_spend_intent("4AddrM0Draft");
    let m0_outbox = OutboxEntry {
        seq: 1,
        epoch: 1,
        recipient_nostr_pks: vec![[0xAA; 32]],
        sealed_frame: b"m0-sealed-frame".to_vec(),
        created_at_ms: 600,
    };
    let m0_audit_hash =
        compute_audit_entry_hash(1, 100, &AuditEventKind::VaultCreated, &[0u8; 32]).unwrap();
    let m0_audit = AuditEntry {
        seq: 1,
        timestamp_ms: 100,
        kind: AuditEventKind::VaultCreated,
        prev_entry_blake3: [0u8; 32],
        entry_blake3: m0_audit_hash,
    };
    let m0_msg_id = [0x91; 32];
    let m0_outer_id = [0x92; 32];

    {
        let db = redb::Database::create(&m0_db_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&m0_db_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let write_txn = db.begin_write().unwrap();
        {
            let mut t_sec = write_txn.open_table(VAULT_SECRETS).unwrap();
            let ct = m0_cipher
                .encrypt(
                    VAULT_SECRETS.name(),
                    b"identity",
                    &canonical_cbor(&m0_secrets).unwrap(),
                )
                .unwrap();
            t_sec.insert("identity", ct.as_slice()).unwrap();

            let mut t_fsm = write_txn.open_table(FSM_SNAPSHOT).unwrap();
            let ct = m0_cipher
                .encrypt(
                    FSM_SNAPSHOT.name(),
                    &[0u8],
                    &canonical_cbor(&m0_state).unwrap(),
                )
                .unwrap();
            t_fsm.insert(&0u8, ct.as_slice()).unwrap();

            let mut t_guard = write_txn.open_table(SIGN_ONCE_GUARD).unwrap();
            let rec = SignOnceRecord::Completed {
                proposal_id: m0_proposal,
                signed_txset_hex: "m0_txset".to_string(),
                tx_hashes: vec!["m0_tx".to_string()],
                completed_at_ms: 700,
            };
            let ct = m0_cipher
                .encrypt(
                    SIGN_ONCE_GUARD.name(),
                    &1u64.to_be_bytes(),
                    &canonical_cbor(&rec).unwrap(),
                )
                .unwrap();
            t_guard.insert(&1u64, ct.as_slice()).unwrap();

            let mut t_app = write_txn.open_table(APPROVAL_INTENTS).unwrap();
            let mut pair_key = [0u8; 40];
            pair_key[..8].copy_from_slice(&1u64.to_be_bytes());
            pair_key[8..].copy_from_slice(&m0_proposal);
            let ct = m0_cipher
                .encrypt(
                    APPROVAL_INTENTS.name(),
                    &pair_key,
                    &canonical_cbor(&m0_approval).unwrap(),
                )
                .unwrap();
            t_app.insert((1u64, &m0_proposal), ct.as_slice()).unwrap();

            let mut t_applied = write_txn.open_table(APPLIED_FRAMES).unwrap();
            t_applied.insert(&m0_msg_id, &500u64).unwrap();

            let mut t_seen = write_txn.open_table(SEEN_OUTER_EVENTS).unwrap();
            t_seen.insert(&m0_outer_id, &500u64).unwrap();

            let _t_future = write_txn.open_table(FUTURE_FRAMES).unwrap();

            let mut t_outbox = write_txn.open_table(OUTBOX).unwrap();
            let ct = m0_cipher
                .encrypt(
                    OUTBOX.name(),
                    &1u64.to_be_bytes(),
                    &canonical_cbor(&m0_outbox).unwrap(),
                )
                .unwrap();
            t_outbox.insert(&1u64, ct.as_slice()).unwrap();

            let mut t_drafts = write_txn.open_table(DRAFT_PROPOSALS).unwrap();
            let ct = m0_cipher
                .encrypt(
                    DRAFT_PROPOSALS.name(),
                    &1u64.to_be_bytes(),
                    &canonical_cbor(&m0_draft).unwrap(),
                )
                .unwrap();
            t_drafts.insert(&1u64, ct.as_slice()).unwrap();

            let mut t_audit = write_txn.open_table(AUDIT_LOG).unwrap();
            let ct = m0_cipher
                .encrypt(
                    AUDIT_LOG.name(),
                    &1u64.to_be_bytes(),
                    &canonical_cbor(&m0_audit).unwrap(),
                )
                .unwrap();
            t_audit.insert(&1u64, ct.as_slice()).unwrap();
        }
        write_txn.commit().unwrap();
        // Verify M0 DB truly lacks M1 tables before VaultStore::open.
        let read_txn = db.begin_read().unwrap();
        assert!(read_txn.open_table(PENDING_EFFECTS).is_err());
        assert!(read_txn.open_table(RELAY_WATERMARKS).is_err());
    }

    let upgraded = VaultStore::open(&m0_dir, m0_vault_id, &mk).unwrap();
    assert_eq!(upgraded.load_secrets().unwrap(), Some(m0_secrets));
    assert_eq!(upgraded.load_fsm_snapshot().unwrap(), Some(m0_state));
    assert_eq!(
        upgraded.load_approval_intent(1, m0_proposal).unwrap(),
        Some(m0_approval)
    );
    assert!(upgraded.is_frame_applied(m0_msg_id).unwrap());
    assert!(upgraded.is_outer_event_seen(m0_outer_id).unwrap());
    assert_eq!(upgraded.list_outbox().unwrap(), vec![m0_outbox]);
    assert_eq!(upgraded.list_drafts().unwrap(), vec![(1, m0_draft)]);
    upgraded.verify_audit_chain().unwrap();
    assert_eq!(upgraded.watermark(relay_1, mb1).unwrap(), None);
    assert!(upgraded.pending_effects().unwrap().is_empty());

    // Continue writing M1 transition onto upgraded M0 DB and verify full continuity.
    let m1_effect = PendingEffect::new(
        PendingEffectKind::Submission {
            epoch: 2,
            proposal_id: [0x55; 32],
            signed_txset_hash: [0x66; 32],
            payload: vec![9, 9],
        },
        1_000,
    )
    .unwrap();
    upgraded
        .commit_transition(&TransitionBatch {
            audit_events: vec![(
                1_000,
                AuditEventKind::VaultActivated {
                    address_blake3: [0xAB; 32],
                },
            )],
            pending_effects: vec![m1_effect.clone()],
            watermarks: vec![WatermarkCursor {
                relay: relay_1.to_string(),
                mailbox: mb1,
                watermark_unix_secs: 7_777,
                updated_at_ms: 1_000,
            }],
            ..TransitionBatch::default()
        })
        .unwrap();
    drop(upgraded);

    let reopened_upgraded = VaultStore::open(&m0_dir, m0_vault_id, &mk).unwrap();
    reopened_upgraded.verify_audit_chain().unwrap();
    assert_eq!(reopened_upgraded.read_audit_log().unwrap().len(), 2);
    assert_eq!(
        reopened_upgraded.watermark(relay_1, mb1).unwrap(),
        Some(7_777)
    );
    assert_eq!(
        reopened_upgraded.pending_effects().unwrap(),
        vec![m1_effect]
    );
}

fn delivery(ops: Vec<DeliveryOp>) -> TransitionBatch {
    TransitionBatch {
        delivery: ops,
        ..TransitionBatch::default()
    }
}

fn retain(peer: [u8; 32], msg_id: [u8; 32], sealed_frame: &[u8]) -> DeliveryOp {
    DeliveryOp::Retain {
        peer,
        msg_id,
        sealed_frame: sealed_frame.to_vec(),
    }
}

#[test]
fn delivery_atomic() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("atomic");
    let mk = test_master_key(b"atomic");
    let vault = [0x81; 32];
    let open = || VaultStore::open(&dir, vault, &mk).unwrap();
    let (b, c, local) = ([2; 32], [3; 32], [1; 32]);
    let (msg_id, proposal_id) = ([9; 32], [5; 32]);
    let incoming = b"deferred sealed bytes";
    let digest = *blake3::hash(incoming).as_bytes();
    let defer = DeliveryOp::Defer {
        peer: local,
        sealed_frame: incoming.to_vec(),
    };
    let store = open();
    store
        .commit_transition(&delivery(vec![
            defer.clone(),
            defer,
            DeliveryOp::Applied { peer: b, digest },
        ]))
        .unwrap();
    store.reserve_sign_once(1, proposal_id, [8; 32], 0).unwrap();
    let frame = b"original sealed bytes";
    let state = test_vault_state(vault, "alice", "4Address");
    let mut batch = TransitionBatch {
        snapshot: Some(state.clone()),
        audit_events: vec![(1, AuditEventKind::VaultCreated)],
        applied_frames: vec![(msg_id, 1)],
        sign_once_completion: Some(SignOnceCompletion {
            epoch: 1,
            proposal_id: [0; 32],
            signed_txset_hex: String::new(),
            tx_hashes: vec![],
            completed_at_ms: 1,
        }),
        outbox: vec![OutboxBatchItem {
            epoch: 1,
            recipient_nostr_pks: vec![[6; 32]],
            sealed_frame: frame.to_vec(),
            created_at_ms: 1,
        }],
        ..delivery(vec![
            DeliveryOp::Applied {
                peer: local,
                digest,
            },
            retain(b, msg_id, frame),
            retain(c, msg_id, frame),
            retain(c, [4; 32], b"second"),
            retain(c, msg_id, frame),
        ])
    };
    assert!(store.commit_transition(&batch).is_err());
    drop(store);
    let store = open();
    assert!(store.pending_for(c, 256).unwrap().is_empty());
    assert_eq!(store.deferred_for(local).unwrap(), [incoming.to_vec()]);
    assert!(!store.is_frame_applied(msg_id).unwrap());
    assert!(store.read_audit_log().unwrap().is_empty());
    assert!(store.load_fsm_snapshot().unwrap().is_none());
    batch.sign_once_completion.as_mut().unwrap().proposal_id = proposal_id;
    store.commit_transition(&batch).unwrap();
    drop(store);
    let store = open();
    store
        .remove_outbox(store.list_outbox().unwrap()[0].seq)
        .unwrap();
    store
        .commit_transition(&delivery(vec![DeliveryOp::Release {
            peer: local,
            msg_id,
        }]))
        .unwrap();
    drop(store);
    let store = open();
    assert!(store.list_outbox().unwrap().is_empty());
    assert!(store.is_frame_applied(msg_id).unwrap());
    assert!(store.deferred_for(local).unwrap().is_empty());
    assert_eq!(store.read_audit_log().unwrap().len(), 1);
    assert_eq!(store.load_fsm_snapshot().unwrap(), Some(state));
    assert!(matches!(
        store.sign_once_state(1).unwrap(),
        Some(SignOnceRecord::Completed { .. })
    ));
    assert_eq!(store.pending_for(b, 256).unwrap(), [frame.to_vec()]);
    assert!(store.pending_for(c, 0).unwrap().is_empty());
    assert_eq!(store.pending_for(c, 1).unwrap(), [frame.to_vec()]);
    let release = DeliveryOp::Release { peer: b, msg_id };
    store
        .commit_transition(&delivery(vec![release.clone(), release]))
        .unwrap();
    assert!(store.pending_for(b, 256).unwrap().is_empty());
    assert_eq!(
        store.pending_for(c, 256).unwrap(),
        [frame.to_vec(), b"second".to_vec()]
    );
}

#[test]
fn delivery_quota() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("quota");
    let mk = test_master_key(b"quota");
    let open = || VaultStore::open(&dir, [5; 32], &mk).unwrap();
    let store = open();
    let peer = [3; 32];
    let effect_id = [1; 32];
    let reserve = DeliveryOp::Reserve {
        effect_id,
        bytes: 4 * 1024 * 1024,
    };
    let block = vec![7; 4 * 1024 * 1024];
    let mut ops = vec![
        reserve.clone(),
        reserve,
        DeliveryOp::Defer {
            peer,
            sealed_frame: block.clone(),
        },
    ];
    for i in 0..14 {
        ops.push(retain(peer, [i; 32], &block));
    }
    store.commit_transition(&delivery(ops)).unwrap();
    drop(store);
    let store = open();
    store
        .commit_transition(&delivery(vec![retain(peer, [1; 32], &block)]))
        .unwrap();
    for op in [
        retain(peer, [15; 32], b"x"),
        DeliveryOp::Defer {
            peer,
            sealed_frame: vec![9],
        },
        DeliveryOp::Reserve {
            effect_id: [2; 32],
            bytes: u64::MAX,
        },
        DeliveryOp::Reserve {
            effect_id: [2; 32],
            bytes: 1,
        },
    ] {
        assert!(matches!(
            store.commit_transition(&delivery(vec![op])),
            Err(StoreError::DeliveryQuota)
        ));
    }
    let unreserve = DeliveryOp::Unreserve { effect_id };
    let mut batch = delivery(vec![
        unreserve,
        retain(peer, [14; 32], &block),
        retain(peer, [15; 32], b"x"),
    ]);
    assert!(matches!(
        store.commit_transition(&batch),
        Err(StoreError::DeliveryQuota)
    ));
    batch.delivery.pop();
    store.commit_transition(&batch).unwrap();
    assert_eq!(
        store.pending_for(peer, 256).unwrap(),
        std::slice::from_ref(&block)
    );
    store
        .commit_transition(&delivery(vec![
            DeliveryOp::Applied {
                peer,
                digest: *blake3::hash(&block).as_bytes(),
            },
            retain(peer, [15; 32], &block),
        ]))
        .unwrap();
    assert!(store.deferred_for(peer).unwrap().is_empty());
    assert!(matches!(
        store.commit_transition(&delivery(vec![retain(peer, [16; 32], b"x")])),
        Err(StoreError::DeliveryQuota)
    ));
    store
        .commit_transition(&delivery(vec![
            DeliveryOp::Release {
                peer,
                msg_id: [0; 32],
            },
            retain(peer, [16; 32], &block),
        ]))
        .unwrap();
}

#[test]
fn delivery_bootstrap_and_limits() {
    let store = VaultStore::open_in_memory([9; 32], &test_master_key(b"boot")).unwrap();
    let (b, c, d) = ([2; 32], [3; 32], [4; 32]);
    let early = DeliveryOp::Bootstrap {
        origin: b,
        msg_id: [9; 32],
        sealed_frame: b"early".to_vec(),
    };
    store
        .commit_transition(&delivery(vec![
            early.clone(),
            early,
            retain(c, [1; 32], b"late"),
        ]))
        .unwrap();
    assert_eq!(
        store.pending_for(c, 256).unwrap(),
        [b"early".to_vec(), b"late".to_vec()]
    );
    assert!(store.pending_for(b, 256).unwrap().is_empty());
    store
        .commit_transition(&delivery(vec![
            DeliveryOp::Release {
                peer: c,
                msg_id: [9; 32],
            },
            DeliveryOp::RouteBootstrap {
                peers: vec![b, c, d],
            },
        ]))
        .unwrap();
    assert!(store.pending_for(b, 256).unwrap().is_empty());
    assert!(store.pending_for([5; 32], 256).unwrap().is_empty());
    assert_eq!(
        store.pending_for(c, 256).unwrap(),
        [b"early".to_vec(), b"late".to_vec()]
    );
    store
        .commit_transition(&delivery(vec![DeliveryOp::Release {
            peer: c,
            msg_id: [9; 32],
        }]))
        .unwrap();
    assert_eq!(store.pending_for(c, 256).unwrap(), [b"late"]);
    assert_eq!(store.pending_for(d, 256).unwrap(), [b"early"]);
    let ops = (0u64..257)
        .map(|i| retain(b, *blake3::hash(&i.to_le_bytes()).as_bytes(), b"x"))
        .collect();
    store.commit_transition(&delivery(ops)).unwrap();
    assert_eq!(store.pending_for(b, usize::MAX).unwrap().len(), 256);
    let max_len = 8 * 1024 * 1024 - 72 - 4;
    assert!(matches!(
        store.commit_transition(&delivery(vec![retain(d, [2; 32], &vec![0; max_len + 1])])),
        Err(StoreError::DeliveryFrameTooLarge)
    ));
    let single = vec![1; max_len];
    store
        .commit_transition(&delivery(vec![
            retain([6; 32], [2; 32], &single),
            retain([6; 32], [3; 32], b"x"),
        ]))
        .unwrap();
    assert_eq!(store.pending_for([6; 32], 256).unwrap(), [single]);
}

#[test]
fn delivery_ciphertext_binding() {
    use conclave_store::schema::DELIVERY_FRAMES;

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("binding");
    let mk = test_master_key(b"binding");
    let vault = [0x45; 32];
    let store = VaultStore::open(&dir, vault, &mk).unwrap();
    let path = store.db_path().to_owned();
    let (b, c) = ([0x31; 32], [0x32; 32]);
    let frame = b"test sealed group frame for two peers";
    store
        .commit_transition(&delivery(vec![
            retain(b, [9; 32], frame),
            retain(c, [9; 32], frame),
        ]))
        .unwrap();
    drop(store);
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.windows(frame.len()).any(|w| w == frame));
    for peer in [b, c] {
        assert!(!bytes.windows(peer.len()).any(|w| w == peer));
    }

    let wrong_vault = VaultStore::open(&dir, [0x46; 32], &mk).unwrap();
    assert!(matches!(
        wrong_vault.pending_for(b, 1),
        Err(StoreError::InvalidKeyOrCorrupt)
    ));
    drop(wrong_vault);
    let db = redb::Database::open(&path).unwrap();
    let txn = db.begin_write().unwrap();
    {
        let mut frames = txn.open_table(DELIVERY_FRAMES).unwrap();
        let entries: Vec<_> = frames
            .iter()
            .unwrap()
            .map(|row| {
                let (k, v) = row.unwrap();
                (*k.value(), v.value().to_vec())
            })
            .collect();
        assert_eq!(entries.len(), 2);
        frames
            .insert(&entries[0].0, entries[1].1.as_slice())
            .unwrap();
        frames
            .insert(&entries[1].0, entries[0].1.as_slice())
            .unwrap();
    }
    txn.commit().unwrap();
    drop(db);
    let store = VaultStore::open(&dir, vault, &mk).unwrap();
    for peer in [b, c] {
        assert!(matches!(
            store.pending_for(peer, 1),
            Err(StoreError::InvalidKeyOrCorrupt)
        ));
    }
}
