#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::OnceLock;

use conclave_core::baton::active_baton_owner;
use conclave_core::fsm::step;
use conclave_core::types::{
    BatonCheckpoint, ConclaveFrame, Effect, EpochSubState, FramePayload, MemberIndex,
    SignatureBytes, VaultConfig, VaultInput, VaultPhase,
};
use conclave_sim::byzantine::{
    TrojanVariant, run_baton_swapper, run_equivocating_joiner, run_racing_proposers,
    run_trojan_proposer, shared_sim_master_key,
};
use conclave_sim::network::ChaosConfig;
use conclave_sim::runner::{SimConfig, SimRunner};
use conclave_wallet::verifier::{TransferVerifier, VerifierConfig};
use proptest::prelude::*;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

const MN_PAIRS: [(u16, u16); 3] = [(2, 2), (2, 3), (3, 5)];
const MAX_SKEW_MS: i64 = 8_000;

fn shared_runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("failed to build tokio test runtime")
    })
}

fn build_skews(seed: u64, n: u16, profile: u8) -> Vec<i64> {
    let count = usize::from(n);
    match profile {
        0 => vec![0; count],
        1 => (0..count)
            .map(|i| {
                if i % 2 == 0 {
                    -MAX_SKEW_MS
                } else {
                    MAX_SKEW_MS
                }
            })
            .collect(),
        2 => {
            const PATTERN: [i64; 5] = [-8_000, 8_000, -7_999, 7_999, 0];
            (0..count).map(|i| PATTERN[i % PATTERN.len()]).collect()
        }
        _ => {
            let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x51A7_C10C_A001);
            (0..count)
                .map(|_| rng.gen_range(-MAX_SKEW_MS..=MAX_SKEW_MS))
                .collect()
        }
    }
}

fn assert_skew_safety(skews_ms: &[i64], n: u16) {
    let cfg = VaultConfig::default();
    let eligible: Vec<MemberIndex> = (1..n).map(MemberIndex).collect();
    let base_emitted = 1_000_000_000u64;
    let lease_until = base_emitted + cfg.baton_lease_secs * 1_000;

    let cp_leased = BatonCheckpoint {
        step: 1,
        signers: vec![MemberIndex(0)],
        txset_hex: "sim-tx".into(),
        assigned_next: eligible.first().map(|&h| (h, lease_until)),
        emitted_at_ms: base_emitted,
    };
    let cp_unleased = BatonCheckpoint {
        assigned_next: None,
        ..cp_leased.clone()
    };

    let guard_ms = cfg.clock_skew_guard_secs * 1_000;
    let slot_ms = cfg.baton_fallback_slot_secs * 1_000;

    // Check dead-zone boundary around lease expiry and across 4 fallback slots under generated ±8s skews.
    for cp in [&cp_leased, &cp_unleased] {
        let start = base_emitted.saturating_sub(10_000);
        let end = lease_until + slot_ms * 4 + guard_ms;
        for virtual_t in (start..=end).step_by(1_000) {
            let mut observed_owner: Option<MemberIndex> = None;
            for &skew in skews_ms {
                let local_t = virtual_t.saturating_add_signed(skew);
                if let Some(owner) = active_baton_owner(cp, &eligible, local_t, &cfg) {
                    if let Some(prev) = observed_owner {
                        assert_eq!(
                            prev, owner,
                            "baton owner collision under skews {skews_ms:?} at virtual_t={virtual_t}"
                        );
                    } else {
                        observed_owner = Some(owner);
                    }
                }
            }
        }

        // Explicitly probe dead zones without skew.
        let base_fallback = cp
            .assigned_next
            .map_or(cp.emitted_at_ms, |(_, until)| until);
        for slot in 0u64..=4 {
            let edge = base_fallback + slot * slot_ms;
            for dead_t in [edge - guard_ms, edge, edge + guard_ms - 1] {
                assert_eq!(active_baton_owner(cp, &eligible, dead_t, &cfg), None);
            }
        }
    }
}

// Keep all generation here so CONCLAVE_SIM_SEED reproduces the entire case.
async fn run_chaos_case(seed: u64) {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let (m, n) = MN_PAIRS[rng.gen_range(0..MN_PAIRS.len())];
    let drop_pct = rng.gen_range(0u16..=25);
    let dup_pct = rng.gen_range(0u16..=35);
    let latency_mode = rng.gen_range(0u8..4);
    let skew_profile = rng.gen_range(0u8..4);
    let scenario_mode = rng.gen_range(0u8..16);
    let skews = build_skews(seed, n, skew_profile);
    assert_skew_safety(&skews, n);

    match scenario_mode {
        13 => {
            let variant = match (seed % 3) as u8 {
                0 => TrojanVariant::WrongRecipient,
                1 => TrojanVariant::RedirectedChange,
                _ => TrojanVariant::NonZeroUnlockTime500k,
            };
            run_trojan_proposer(seed, variant).await.unwrap();
            return;
        }
        14 => {
            if seed % 2 == 0 {
                run_baton_swapper(seed).await.unwrap();
            } else {
                run_equivocating_joiner(seed).await.unwrap();
            }
            return;
        }
        15 => {
            run_racing_proposers(seed, m, n).await.unwrap();
            return;
        }
        _ => {}
    }

    let latency_range_ms = match latency_mode {
        0 => 10..40,
        1 => 20..300,
        2 => 50..2_500,
        _ => 50..12_000,
    };
    let chaos = ChaosConfig {
        drop_rate: f64::from(drop_pct) / 100.0,
        duplicate_rate: f64::from(dup_pct) / 100.0,
        latency_range_ms,
        partitions: Vec::new(),
    };
    let mut cfg = SimConfig::new(seed, m, n, chaos);
    cfg.clock_skews_ms = skews;
    cfg.in_memory_store = true;
    cfg.shared_master_key = Some(shared_sim_master_key().unwrap());

    let mut runner = SimRunner::new(cfg).await.unwrap();
    runner.run_dkg(120 * 60_000).await.unwrap();

    // INV-UNANIMOUS-ADDRESS
    let expected_addr = runner
        .node(0)
        .state()
        .vault_primary_address
        .clone()
        .expect("primary address after DKG");
    let expected_hash = runner
        .node(0)
        .state()
        .local_address_blake3
        .expect("local address hash after DKG");
    for i in 0..usize::from(n) {
        let st = runner.node(i).state();
        assert_eq!(
            st.vault_primary_address.as_deref(),
            Some(expected_addr.as_str())
        );
        assert_eq!(st.local_address_blake3, Some(expected_hash));
        assert_eq!(st.address_attestations.len(), usize::from(n));
        assert!(
            st.address_attestations
                .values()
                .all(|hash| *hash == expected_hash)
        );
    }

    runner.fund_vault(10_000_000_000_000).await.unwrap();
    runner.sync_all_ready(120 * 60_000).await.unwrap();

    let proposer = rng.gen_range(0..usize::from(n));
    let destinations = vec![(
        "5ChaosProptestRecipient111111111111111111111111".to_owned(),
        2_500_000_000_000,
    )];
    let pid = runner
        .propose(
            proposer,
            destinations.clone(),
            format!("chaos-{seed}").into_bytes(),
        )
        .await
        .unwrap();

    runner
        .run_until(120 * 60_000, |r| {
            (0..usize::from(n))
                .filter(|&i| i != proposer)
                .all(|i| r.node(i).has_verified_proposal(&pid))
        })
        .await
        .unwrap();

    // Pin the verified proposal before approval, independently of what gets submitted.
    let VaultPhase::Active {
        epoch: 1,
        substate: EpochSubState::Proposed { active, .. } | EpochSubState::Signing { active },
    } = &runner.node(proposer).state().phase
    else {
        panic!("expected active proposal");
    };
    assert_eq!(active.proposal_id, pid);
    let expected_intent = active.intent.clone();
    let expected_hash = active.verified_intent_hash;
    assert_eq!(expected_intent.recipients, destinations);

    // Delay some approvals into the fallback window.
    if scenario_mode % 3 == 1 {
        runner.advance_and_settle(12_000).await.unwrap();
    }

    let mut approved_count = 0u16;
    for i in 0..usize::from(n) {
        if i == proposer {
            continue;
        }
        if runner.node(i).is_eligible_for(&pid) {
            runner.approve(i, pid).await.unwrap();
            approved_count += 1;
            if approved_count >= m - 1 {
                break;
            }
        }
    }

    runner
        .run_until(180 * 60_000, |r| {
            r.ledger().submitted_tx_hashes().len() == 1
                && (0..usize::from(n)).all(|i| r.node(i).state().current_epoch() == 2)
        })
        .await
        .unwrap();

    // INV-EPOCH-LOCK & INV-ZERO-TRUST-VERIFY
    let submitted = runner.ledger().submitted_txs();
    assert_eq!(submitted.len(), 1);
    assert_eq!(submitted[0].epoch, 1);

    let sub_summary = &submitted[0].summary;
    let vault_id = runner.node(0).state().vault_id;
    assert_eq!(submitted[0].vault_id, vault_id);
    assert_eq!(submitted[0].signer_members.len(), usize::from(m));
    for signer in &submitted[0].signer_members {
        assert!(expected_intent.eligible_signers.contains(signer));
        assert_eq!(runner.ledger().sign_calls_for(*signer, 1), 1);
    }
    TransferVerifier::verify(
        &vault_id,
        1,
        &expected_addr,
        &expected_intent,
        &expected_hash,
        std::slice::from_ref(sub_summary),
        &VerifierConfig::default(),
    )
    .unwrap();
    let mut tampered = sub_summary.clone();
    tampered.unlock_time = 500_000;
    assert!(
        TransferVerifier::verify(
            &vault_id,
            1,
            &expected_addr,
            &expected_intent,
            &expected_hash,
            &[tampered],
            &VerifierConfig::default(),
        )
        .is_err()
    );

    // INV-SIGN-ONCE & INV-IDEMPOTENT-FSM
    runner.ledger().assert_sign_once_invariant();
    for i in 0..usize::from(n) {
        let node = runner.node(i);
        node.store().unwrap().verify_audit_chain().unwrap();
        assert!(matches!(
            node.state().phase,
            VaultPhase::Active {
                epoch: 2,
                substate: EpochSubState::Syncing | EpochSubState::Ready
            }
        ));
    }

    // Exercise a new sync import followed by an exact duplicate on a cloned FSM.
    let sample_st = runner.node(0).state().clone();
    let sender = runner.node(1).state().local_keys.sig_pk;
    let now = runner.virtual_now_ms();
    let sample_frame = ConclaveFrame {
        version: 1,
        vault_id: sample_st.vault_id,
        epoch: 2,
        seq_hint: 999,
        created_at_ms: now,
        sender_sig_pk: sender,
        payload: FramePayload::SyncInfo {
            wallet_height: sample_st.wallet_height,
            info_hash: [42; 32],
            info_hex: "abcd".into(),
        },
        signature: SignatureBytes([0x11; 64]),
    };
    let (once_state, first_effects) = step(
        sample_st,
        now,
        VaultInput::InboundFrame {
            frame: sample_frame.clone(),
            raw_len: 256,
            join_auth_verified: true,
        },
    )
    .unwrap();
    assert!(
        first_effects
            .iter()
            .any(|e| matches!(e, Effect::CallWalletImportSyncInfo { .. }))
    );
    let (dup_state, dup_effs) = step(
        once_state.clone(),
        now + 1,
        VaultInput::InboundFrame {
            frame: sample_frame,
            raw_len: 256,
            join_auth_verified: true,
        },
    )
    .unwrap();
    assert_eq!(once_state, dup_state);
    assert!(dup_effs.is_empty());
}

#[test]
fn replay_single_seed_from_env() {
    let seed = SimRunner::seed_from_env(0xC0AC_1A7E_9999);
    shared_runtime().block_on(run_chaos_case(seed));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]
    #[test]
    fn chaos_proptest_1000_seeds(seed in any::<u64>()) {
        shared_runtime().block_on(run_chaos_case(seed));
    }
}

#[tokio::test]
async fn disk_restart_with_simulation_key() {
    let mut cfg = SimConfig::new(42, 2, 2, ChaosConfig::default());
    cfg.shared_master_key = Some(shared_sim_master_key().unwrap());
    let mut runner = SimRunner::new(cfg).await.unwrap();
    runner.run_dkg(600_000).await.unwrap();
    let before = runner.node(0).state().clone();
    runner.restart_node(0).await.unwrap();
    assert_eq!(runner.node(0).state(), &before);
}
