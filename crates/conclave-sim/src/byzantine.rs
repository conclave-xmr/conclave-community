//! Byzantine peer fault injectors and concurrent proposer race verification scenarios.

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

use conclave_core::error::TransitionError;
use conclave_core::types::{
    AuditEventKind, BatonCheckpoint, CanonicalSpendIntent, EpochSubState, FaultReason,
    FramePayload, UserCommand, VaultInput, VaultPhase, VerifiedTransferSummary,
    compute_proposal_id, compute_verified_intent_hash,
};
use conclave_store::at_rest::{KdfParams, MasterKey};

use crate::mock_wallet::MockTxSet;
use crate::network::{ChaosConfig, PartitionWindow};
use crate::runner::{SimConfig, SimError, SimRunner};

const DEFAULT_MOCK_FEE_PICONERO: u64 = 15_000_000;
const ALICE_ADDR: &str =
    "5AliceHonestRecipient1111111111111111111111111111111111111111111111111111111111111111111111";
const BOB_ADDR: &str =
    "5BobHonestRecipient222222222222222222222222222222222222222222222222222222222222222222222222";
const MALLORY_ADDR: &str =
    "5MalloryAttacker99999999999999999999999999999999999999999999999999999999999999999999999999999";

/// Attack vector injected by [`run_trojan_proposer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrojanVariant {
    /// Embedded `multisig_txset` diverts 9.5 XMR to Mallory while `ProposalCreated` claims 1.0 XMR to Alice.
    WrongRecipient,
    /// Embedded `multisig_txset` redirects vault change output to Mallory's external address.
    RedirectedChange,
    /// Embedded `multisig_txset` sets a malicious `unlock_time = 500_000` lockup.
    NonZeroUnlockTime500k,
}

/// Shared fast-KDF master key used by deterministic in-memory simulation scenarios.
pub fn shared_sim_master_key() -> Result<Arc<MasterKey>, SimError> {
    static KEY: OnceLock<Arc<MasterKey>> = OnceLock::new();
    if let Some(existing) = KEY.get() {
        return Ok(Arc::clone(existing));
    }
    let derived = Arc::new(MasterKey::derive_from_passphrase(
        b"conclave-sim-shared-test-key",
        &[0x42; 32],
        KdfParams::fast_for_tests(),
    )?);
    let _ = KEY.set(Arc::clone(&derived));
    Ok(KEY.get().map_or(derived, Arc::clone))
}

fn fast_sim_config(seed: u64, m: u16, n: u16, chaos: ChaosConfig) -> Result<SimConfig, SimError> {
    let mut cfg = SimConfig::new(seed, m, n, chaos);
    cfg.in_memory_store = true;
    cfg.shared_master_key = Some(shared_sim_master_key()?);
    Ok(cfg)
}

fn build_trojan_txset(
    runner: &SimRunner,
    variant: TrojanVariant,
    vault_addr: &str,
    utxo_id: u64,
    amount_in: u64,
    eligible_wallet_ids: BTreeSet<u64>,
) -> Result<MockTxSet, SimError> {
    let fee = DEFAULT_MOCK_FEE_PICONERO;
    let claimed_amount = 1_000_000_000_000;
    let claimed_change = amount_in
        .checked_sub(claimed_amount + fee)
        .ok_or_else(|| SimError::Invariant("insufficient UTXO for claimed trojan spend".into()))?;

    let (recipients, change_address, change_amount, unlock_time) = match variant {
        TrojanVariant::WrongRecipient => {
            let stolen = 9_500_000_000_000;
            let change = amount_in.checked_sub(stolen + fee).ok_or_else(|| {
                SimError::Invariant("insufficient UTXO for WrongRecipient".into())
            })?;
            (
                vec![(MALLORY_ADDR.to_owned(), stolen)],
                vault_addr.to_owned(),
                change,
                0,
            )
        }
        TrojanVariant::RedirectedChange => (
            vec![(ALICE_ADDR.to_owned(), claimed_amount)],
            MALLORY_ADDR.to_owned(),
            claimed_change,
            0,
        ),
        TrojanVariant::NonZeroUnlockTime500k => (
            vec![(ALICE_ADDR.to_owned(), claimed_amount)],
            vault_addr.to_owned(),
            claimed_change,
            500_000,
        ),
    };

    Ok(runner.node(0).wallet().build_custom_txset(
        1,
        recipients,
        change_address,
        change_amount,
        fee,
        unlock_time,
        eligible_wallet_ids,
        vec![utxo_id],
        amount_in,
    )?)
}

/// Byzantine Scenario 1 (`TrojanProposer`): verifies all honest nodes quarantine a poisoned
/// `ProposalCreated` (`WrongRecipient`, `RedirectedChange`, or `NonZeroUnlockTime500k`) via
/// independent `describe_multisig_tx` verification (`INV-ZERO-TRUST-VERIFY`) and never sign.
pub async fn run_trojan_proposer(seed: u64, variant: TrojanVariant) -> Result<(), SimError> {
    let chaos = ChaosConfig {
        drop_rate: 0.0,
        duplicate_rate: 0.0,
        latency_range_ms: 10..60,
        partitions: Vec::new(),
    };
    let cfg = fast_sim_config(seed, 2, 3, chaos)?;
    let mut runner = SimRunner::new(cfg).await?;
    runner.run_dkg(10 * 60_000).await?;

    let vault_addr = runner
        .node(0)
        .state()
        .vault_primary_address
        .clone()
        .ok_or_else(|| SimError::Invariant("missing vault_primary_address after DKG".into()))?;
    runner.fund_vault(15_000_000_000_000).await?;
    runner.sync_all_ready(10 * 60_000).await?;

    runner.node(0).wallet().set_honest(false);

    let utxo = runner
        .ledger()
        .unspent_utxos_for(&vault_addr)
        .into_iter()
        .next()
        .ok_or_else(|| SimError::Invariant("missing funded UTXO for TrojanProposer".into()))?;
    let mut eligible_wallet_ids = BTreeSet::new();
    let mut eligible_signers = BTreeSet::new();
    for i in 0..3 {
        eligible_wallet_ids.insert(runner.node(i).wallet().wallet_id());
        let member_idx = runner
            .node(i)
            .state()
            .local_index
            .ok_or_else(|| SimError::Invariant("missing local_index in Active phase".into()))?;
        eligible_signers.insert(member_idx);
    }

    let fee = DEFAULT_MOCK_FEE_PICONERO;
    let claimed_amount = 1_000_000_000_000;
    let claimed_change = utxo
        .amount
        .checked_sub(claimed_amount + fee)
        .ok_or_else(|| SimError::Invariant("UTXO smaller than claimed spend".into()))?;
    let claimed_summary = VerifiedTransferSummary {
        recipients: vec![(ALICE_ADDR.to_owned(), claimed_amount)],
        change_address: vault_addr.clone(),
        change_amount: claimed_change,
        fee,
        unlock_time: 0,
        amount_in: utxo.amount,
        dummy_outputs: 0,
        payment_id: String::new(),
    };
    let vault_id = runner.node(0).state().vault_id;
    let verified_intent_hash = compute_verified_intent_hash(&vault_id, 1, &claimed_summary)?;
    let claimed_intent = CanonicalSpendIntent {
        recipients: claimed_summary.recipients,
        fee,
        change_address: vault_addr.clone(),
        change_amount: claimed_change,
        unlock_time: 0,
        eligible_signers,
        encrypted_memo: b"innocent-looking-spend".to_vec(),
    }
    .canonicalized();

    let trojan_txset = build_trojan_txset(
        &runner,
        variant,
        &vault_addr,
        utxo.id,
        utxo.amount,
        eligible_wallet_ids,
    )?;
    let trojan_hex = trojan_txset.encode_hex()?;

    let now_ms = runner.virtual_now_ms();
    let proposer_idx = runner
        .node(0)
        .state()
        .local_index
        .ok_or_else(|| SimError::Invariant("proposer missing local_index".into()))?;
    let local_ts = runner.node(0).local_now_ms(now_ms);
    let proposal_id =
        compute_proposal_id(&vault_id, 1, proposer_idx, &verified_intent_hash, local_ts);

    let payload = FramePayload::ProposalCreated {
        proposal_id,
        proposer: proposer_idx,
        intent: claimed_intent,
        verified_intent_hash,
        initial_baton: BatonCheckpoint {
            step: 1,
            signers: vec![proposer_idx],
            txset_hex: trojan_hex,
            assigned_next: None,
            emitted_at_ms: local_ts,
        },
    };
    runner
        .node_mut(0)
        .publish_custom_payload(now_ms, 1, payload, None)
        .await?;

    runner
        .run_until(5 * 60_000, |r| {
            (1..3).all(|i| {
                r.node(i)
                    .state()
                    .quarantined_proposals
                    .iter()
                    .any(|q| q.proposal_id == proposal_id)
            })
        })
        .await?;

    for i in [1usize, 2usize] {
        let node = runner.node(i);
        let quarantined = node
            .state()
            .quarantined_proposals
            .iter()
            .find(|q| q.proposal_id == proposal_id)
            .ok_or_else(|| SimError::Invariant(format!("node {i} did not quarantine proposal")))?;
        if quarantined.proposer != proposer_idx {
            return Err(SimError::Invariant(format!(
                "node {i} attributed quarantined proposal to wrong proposer"
            )));
        }

        let store = node
            .store()
            .ok_or_else(|| SimError::Invariant("missing store on honest node".into()))?;
        store.verify_audit_chain()?;
        let has_audit = store.read_audit_log()?.iter().any(|entry| {
            matches!(
                entry.kind,
                AuditEventKind::ProposalQuarantined {
                    epoch: 1,
                    proposal_id: pid,
                    proposer,
                    ..
                } if pid == proposal_id && proposer == proposer_idx
            )
        });
        if !has_audit {
            return Err(SimError::Invariant(format!(
                "node {i} missing ProposalQuarantined audit event"
            )));
        }

        let member_idx = node
            .state()
            .local_index
            .ok_or_else(|| SimError::Invariant("honest node missing local_index".into()))?;
        if runner.ledger().sign_calls_for(member_idx, 1) != 0 {
            return Err(SimError::Invariant(format!(
                "honest node {i} called sign_multisig_tx on Trojan proposal"
            )));
        }
    }

    // Attempting local approval of a quarantined proposal must fail with ProposalQuarantined.
    let approve_res = runner.approve(1, proposal_id).await;
    if !matches!(
        approve_res,
        Err(SimError::Transition(TransitionError::ProposalQuarantined(pid))) if pid == proposal_id
    ) {
        return Err(SimError::Invariant(format!(
            "approving quarantined proposal unexpectedly returned {approve_res:?}"
        )));
    }

    if !runner.ledger().submitted_tx_hashes().is_empty() {
        return Err(SimError::Invariant(
            "Trojan proposal must never result in submitted tx".into(),
        ));
    }
    runner.ledger().assert_sign_once_invariant();
    Ok(())
}

/// Byzantine Scenario 2 (`BatonSwapper`): step 1 creates an honest `ProposalCreated`, step 3
/// records `LocalApprovalIntent`, and a malicious step 2 peer swaps `txset_hex` before forwarding.
/// Asserts step 3 catches the swap via `describe_multisig_tx`, logs `BatonTamperingDetected`,
/// never calls `sign_multisig_tx`, and preserves `INV-SIGN-ONCE`.
pub async fn run_baton_swapper(seed: u64) -> Result<(), SimError> {
    let chaos = ChaosConfig {
        drop_rate: 0.0,
        duplicate_rate: 0.0,
        latency_range_ms: 10..50,
        partitions: Vec::new(),
    };
    let cfg = fast_sim_config(seed, 3, 3, chaos)?;
    let mut runner = SimRunner::new(cfg).await?;
    runner.run_dkg(10 * 60_000).await?;

    let vault_addr = runner
        .node(0)
        .state()
        .vault_primary_address
        .clone()
        .ok_or_else(|| SimError::Invariant("missing vault_primary_address after DKG".into()))?;
    runner.fund_vault(15_000_000_000_000).await?;
    runner.sync_all_ready(10 * 60_000).await?;

    let proposer_node = 0usize;
    let m1 = runner
        .node(1)
        .state()
        .local_index
        .ok_or_else(|| SimError::Invariant("node 1 missing local_index".into()))?;
    let m2 = runner
        .node(2)
        .state()
        .local_index
        .ok_or_else(|| SimError::Invariant("node 2 missing local_index".into()))?;
    let (malicious_node, malicious_member, honest_step3_node, honest_step3_member) = if m1 < m2 {
        (1usize, m1, 2usize, m2)
    } else {
        (2usize, m2, 1usize, m1)
    };
    let proposer_member = runner
        .node(proposer_node)
        .state()
        .local_index
        .ok_or_else(|| SimError::Invariant("proposer missing local_index".into()))?;

    runner.node(malicious_node).wallet().set_honest(false);

    let pid = runner
        .propose(
            proposer_node,
            vec![(ALICE_ADDR.to_owned(), 1_000_000_000_000)],
            b"honest-baton-step1".to_vec(),
        )
        .await?;

    runner
        .run_until(5 * 60_000, |r| {
            r.node(malicious_node).has_verified_proposal(&pid)
                && r.node(honest_step3_node).has_verified_proposal(&pid)
        })
        .await?;

    // Honest step 3 co-signer approves early, persisting LocalApprovalIntent before receiving step 2.
    runner.approve(honest_step3_node, pid).await?;
    {
        let store = runner
            .node(honest_step3_node)
            .store()
            .ok_or_else(|| SimError::Invariant("missing store on honest step 3 node".into()))?;
        if store.load_approval_intent(1, pid)?.is_none() {
            return Err(SimError::Invariant(
                "honest step 3 node did not persist LocalApprovalIntent".into(),
            ));
        }
    }

    // Malicious step 2 signer crafts a valid-looking swapped txset diverting 9.0 XMR to Mallory.
    let utxo = runner
        .ledger()
        .unspent_utxos_for(&vault_addr)
        .into_iter()
        .next()
        .ok_or_else(|| SimError::Invariant("missing UTXO for BatonSwapper".into()))?;
    let mut eligible_wallet_ids = BTreeSet::new();
    for i in 0..3 {
        eligible_wallet_ids.insert(runner.node(i).wallet().wallet_id());
    }
    let fee = DEFAULT_MOCK_FEE_PICONERO;
    let stolen = 9_000_000_000_000;
    let change = utxo
        .amount
        .checked_sub(stolen + fee)
        .ok_or_else(|| SimError::Invariant("insufficient UTXO for BatonSwapper".into()))?;

    let tampered_step1 = runner.node(proposer_node).wallet().build_custom_txset(
        1,
        vec![(MALLORY_ADDR.to_owned(), stolen)],
        vault_addr,
        change,
        fee,
        0,
        eligible_wallet_ids,
        vec![utxo.id],
        utxo.amount,
    )?;
    let malicious_wallet_id = runner.node(malicious_node).wallet().wallet_id();
    let tampered_step2 =
        tampered_step1.wrap_with_signer(malicious_wallet_id, Some(malicious_member))?;
    let swapped_txset_hex = tampered_step2.encode_hex()?;

    let now_ms = runner.virtual_now_ms();
    let local_ts = runner.node(malicious_node).local_now_ms(now_ms);
    let checkpoint = BatonCheckpoint {
        step: 2,
        signers: vec![proposer_member, malicious_member],
        txset_hex: swapped_txset_hex,
        assigned_next: Some((honest_step3_member, local_ts.saturating_add(120_000))),
        emitted_at_ms: local_ts,
    };
    runner
        .node_mut(malicious_node)
        .publish_custom_payload(
            now_ms,
            1,
            FramePayload::BatonCheckpointMsg {
                proposal_id: pid,
                checkpoint,
            },
            None,
        )
        .await?;

    runner
        .run_until(5 * 60_000, |r| {
            r.node(honest_step3_node)
                .state()
                .tampered_baton_checkpoints
                .contains(&(pid, 2))
        })
        .await?;

    // Advance additional ticks to prove step 3 never retries signing a tampered baton checkpoint.
    runner.advance_and_settle(3_000).await?;

    let step3_node = runner.node(honest_step3_node);
    let step3_store = step3_node
        .store()
        .ok_or_else(|| SimError::Invariant("missing store on honest step 3 node".into()))?;
    step3_store.verify_audit_chain()?;
    let logged_tamper = step3_store.read_audit_log()?.iter().any(|entry| {
        matches!(
            entry.kind,
            AuditEventKind::BatonTamperingDetected {
                epoch: 1,
                proposal_id,
                step: 2,
                ..
            } if proposal_id == pid
        )
    });
    if !logged_tamper {
        return Err(SimError::Invariant(
            "honest step 3 node missing BatonTamperingDetected audit event".into(),
        ));
    }
    if step3_store.sign_once_state(1)?.is_some() {
        return Err(SimError::Invariant(
            "honest step 3 node must not reserve sign_once_guard for tampered baton".into(),
        ));
    }
    if runner.ledger().sign_calls_for(honest_step3_member, 1) != 0 {
        return Err(SimError::Invariant(
            "honest step 3 node called sign_multisig_tx on tampered baton".into(),
        ));
    }
    if !runner.ledger().submitted_tx_hashes().is_empty() {
        return Err(SimError::Invariant(
            "tampered baton must never produce a submitted transaction".into(),
        ));
    }
    runner.ledger().assert_sign_once_invariant();
    Ok(())
}

/// Byzantine Scenario 3 (`EquivocatingJoiner`): a Byzantine peer sends divergent round-1
/// `prepare_multisig` and round-2/3 `exchange_multisig_keys` blobs to different peers so
/// derived multisig addresses diverge. Asserts all honest nodes halt in
/// `VaultPhase::Faulted(FaultReason::AddressDivergence { .. })`.
pub async fn run_equivocating_joiner(seed: u64) -> Result<(), SimError> {
    let chaos = ChaosConfig {
        drop_rate: 0.0,
        duplicate_rate: 0.0,
        latency_range_ms: 40..80,
        partitions: Vec::new(),
    };
    let cfg = fast_sim_config(seed, 2, 3, chaos)?;
    let mut runner = SimRunner::new(cfg).await?;

    let byz_idx = 2usize;
    runner.node(byz_idx).wallet().set_honest(false);

    // Wait until the Byzantine node enters RosterLocking (and flushes its RosterCommit).
    runner
        .run_until(5 * 60_000, |r| {
            r.node(byz_idx).state().roster_hash.is_some()
        })
        .await?;
    runner.node_mut(byz_idx).set_suppress_auto_outbox(true);

    let pk0 = runner.node(0).nostr_pk();
    let pk1 = runner.node(1).nostr_pk();

    // Round 1 (`prepare_multisig`): send divergent blobs to node 0 vs node 1.
    runner
        .run_until(5 * 60_000, |r| {
            (0..2).all(|i| matches!(r.node(i).state().phase, VaultPhase::KexRound { round: 1 }))
        })
        .await?;
    let r1_a = runner
        .node(byz_idx)
        .wallet()
        .build_custom_kex_blob(1, None, None, 0x11)?;
    let r1_b = runner
        .node(byz_idx)
        .wallet()
        .build_custom_kex_blob(1, None, None, 0x22)?;
    let now_ms = runner.virtual_now_ms();
    runner
        .node_mut(byz_idx)
        .publish_custom_payload(
            now_ms,
            0,
            FramePayload::KexPayload {
                round: 1,
                multisig_info: r1_a,
            },
            Some(vec![pk0]),
        )
        .await?;
    runner
        .node_mut(byz_idx)
        .publish_custom_payload(
            now_ms,
            0,
            FramePayload::KexPayload {
                round: 1,
                multisig_info: r1_b,
            },
            Some(vec![pk1]),
        )
        .await?;

    // Round 2 & Round 3 (`exchange_multisig_keys`): send divergent blobs for 2-of-3 DKG.
    for round in [2u8, 3u8] {
        runner
            .run_until(5 * 60_000, |r| {
                (0..2).all(|i| matches!(r.node(i).state().phase, VaultPhase::KexRound { round: r } if r == round))
            })
            .await?;
        let blob_a = runner.node(byz_idx).wallet().build_custom_kex_blob(
            round,
            Some(2),
            Some(3),
            round.wrapping_mul(17),
        )?;
        let blob_b = runner.node(byz_idx).wallet().build_custom_kex_blob(
            round,
            Some(2),
            Some(3),
            round.wrapping_mul(31).wrapping_add(1),
        )?;
        let t_ms = runner.virtual_now_ms();
        runner
            .node_mut(byz_idx)
            .publish_custom_payload(
                t_ms,
                0,
                FramePayload::KexPayload {
                    round,
                    multisig_info: blob_a,
                },
                Some(vec![pk0]),
            )
            .await?;
        runner
            .node_mut(byz_idx)
            .publish_custom_payload(
                t_ms,
                0,
                FramePayload::KexPayload {
                    round,
                    multisig_info: blob_b,
                },
                Some(vec![pk1]),
            )
            .await?;
    }

    // Honest nodes exchange VaultReadyAttestation and both halt in Faulted(AddressDivergence).
    runner
        .run_until(5 * 60_000, |r| {
            (0..2).all(|i| {
                matches!(
                    r.node(i).state().phase,
                    VaultPhase::Faulted(FaultReason::AddressDivergence { .. })
                )
            })
        })
        .await?;

    for i in [0usize, 1usize] {
        let node = runner.node(i);
        match &node.state().phase {
            VaultPhase::Faulted(FaultReason::AddressDivergence {
                expected, observed, ..
            }) if expected != observed => {}
            other => {
                return Err(SimError::Invariant(format!(
                    "honest node {i} expected Faulted(AddressDivergence), got {other:?}"
                )));
            }
        }
        let store = node
            .store()
            .ok_or_else(|| SimError::Invariant("missing store on faulted node".into()))?;
        store.verify_audit_chain()?;
        let has_div_audit = store.read_audit_log()?.iter().any(|entry| {
            matches!(
                entry.kind,
                AuditEventKind::AddressDivergenceDetected {
                    expected, observed, ..
                } if expected != observed
            )
        });
        if !has_div_audit {
            return Err(SimError::Invariant(format!(
                "honest node {i} missing AddressDivergenceDetected audit event"
            )));
        }
    }

    // Faulted nodes must permanently refuse further commands or ticks.
    let now_ms = runner.virtual_now_ms();
    let tick_res = runner
        .node_mut(0)
        .apply_input(now_ms, VaultInput::Tick)
        .await;
    if !matches!(
        tick_res,
        Err(SimError::Transition(TransitionError::VaultFaulted(
            FaultReason::AddressDivergence { .. }
        )))
    ) {
        return Err(SimError::Invariant(format!(
            "faulted node unexpectedly accepted Tick: {tick_res:?}"
        )));
    }
    let cmd_res = runner
        .node_mut(1)
        .apply_input(
            now_ms,
            VaultInput::Command(UserCommand::Propose {
                destinations: vec![(ALICE_ADDR.to_owned(), 1_000_000_000)],
                memo: Vec::new(),
            }),
        )
        .await;
    if !matches!(
        cmd_res,
        Err(SimError::Transition(TransitionError::VaultFaulted(
            FaultReason::AddressDivergence { .. }
        )))
    ) {
        return Err(SimError::Invariant(format!(
            "faulted node unexpectedly accepted Propose command: {cmd_res:?}"
        )));
    }

    Ok(())
}

/// Concurrent Proposer Tie-Breaking (`RacingProposers`): two honest nodes propose concurrently while
/// partitioned, then the partition heals. Asserts all `N` nodes converge to `min(pid_a, pid_b)`
/// (or deterministically abort to `E + 1` when unexhausted signers `< M - 1`, e.g., `2-of-2`),
/// and the losing proposer stashes its draft cleanly in `VaultStore::draft_proposals`.
pub async fn run_racing_proposers(seed: u64, m: u16, n: u16) -> Result<(), SimError> {
    if m < 2 || n < m {
        return Err(SimError::InvalidConfig(format!(
            "run_racing_proposers requires 2 <= m <= n, got {m}-of-{n}"
        )));
    }

    let chaos = ChaosConfig {
        drop_rate: 0.0,
        duplicate_rate: 0.0,
        latency_range_ms: 15..60,
        partitions: Vec::new(),
    };
    let cfg = fast_sim_config(seed, m, n, chaos)?;
    let mut runner = SimRunner::new(cfg).await?;
    runner.run_dkg(15 * 60_000).await?;
    runner.fund_vault(20_000_000_000_000).await?;
    runner.sync_all_ready(15 * 60_000).await?;

    let n_usize = usize::from(n);
    let pk0 = runner.node(0).nostr_pk();
    let pk1 = runner.node(1).nostr_pk();
    let others_0: Vec<[u8; 32]> = (1..n_usize).map(|i| runner.node(i).nostr_pk()).collect();
    let others_1: Vec<[u8; 32]> = (0..n_usize)
        .filter(|&i| i != 1)
        .map(|i| runner.node(i).nostr_pk())
        .collect();

    let start_ms = runner.virtual_now_ms();
    let end_ms = start_ms.saturating_add(2_000);
    runner.network().add_partition(PartitionWindow::split(
        vec![pk0],
        others_0,
        start_ms,
        end_ms,
    ));
    runner.network().add_partition(PartitionWindow::split(
        vec![pk1],
        others_1,
        start_ms,
        end_ms,
    ));

    let pid_0 = runner
        .propose(
            0,
            vec![(ALICE_ADDR.to_owned(), 1_000_000_000_000)],
            format!("race-0-{seed}").into_bytes(),
        )
        .await?;
    let pid_1 = runner
        .propose(
            1,
            vec![(BOB_ADDR.to_owned(), 2_000_000_000_000)],
            format!("race-1-{seed}").into_bytes(),
        )
        .await?;
    if pid_0 == pid_1 {
        return Err(SimError::Invariant(
            "concurrent proposals unexpectedly produced identical proposal_id".into(),
        ));
    }

    let (winner_pid, winner_node, loser_node, loser_expected_addr) = if pid_0 < pid_1 {
        (pid_0, 0usize, 1usize, BOB_ADDR)
    } else {
        (pid_1, 1usize, 0usize, ALICE_ADDR)
    };

    // Heal partition and let outbox exponential-backoff retries deliver both ProposalCreated frames.
    runner.advance_and_settle(2_500).await?;

    let unexhausted_peers = n_usize.saturating_sub(2);
    let must_abort = unexhausted_peers < usize::from(m.saturating_sub(1));

    if must_abort {
        runner
            .run_until(10 * 60_000, |r| {
                (0..n_usize).all(|i| r.node(i).state().current_epoch() == 2)
            })
            .await?;

        if !runner.ledger().submitted_tx_hashes().is_empty() {
            return Err(SimError::Invariant(
                "impossible racing epoch must abort without submitting tx".into(),
            ));
        }
        for i in 0..n_usize {
            let store = runner
                .node(i)
                .store()
                .ok_or_else(|| SimError::Invariant("missing store after epoch abort".into()))?;
            store.verify_audit_chain()?;
            let has_abort = store
                .read_audit_log()?
                .iter()
                .any(|e| matches!(e.kind, AuditEventKind::EpochAborted { epoch: 1, .. }));
            if !has_abort {
                return Err(SimError::Invariant(format!(
                    "node {i} missing EpochAborted audit event"
                )));
            }
        }
    } else {
        runner
            .run_until(10 * 60_000, |r| {
                (0..n_usize).all(|i| {
                    matches!(
                        &r.node(i).state().phase,
                        VaultPhase::Active {
                            epoch: 1,
                            substate: EpochSubState::Proposed { active, competing },
                        } if active.proposal_id == winner_pid && competing.len() == 1
                    )
                })
            })
            .await?;

        let mut approvals_needed = usize::from(m.saturating_sub(1));
        for i in 2..n_usize {
            if approvals_needed == 0 {
                break;
            }
            if runner.node(i).is_eligible_for(&winner_pid) {
                runner.approve(i, winner_pid).await?;
                approvals_needed = approvals_needed.saturating_sub(1);
            }
        }

        runner
            .run_until(30 * 60_000, |r| {
                r.ledger().submitted_tx_hashes().len() == 1
                    && (0..n_usize).all(|i| r.node(i).state().current_epoch() == 2)
            })
            .await?;

        let loser_member = runner
            .node(loser_node)
            .state()
            .local_index
            .ok_or_else(|| SimError::Invariant("loser node missing local_index".into()))?;
        if runner.ledger().sign_calls_for(loser_member, 1) != 1 {
            return Err(SimError::Invariant(
                "losing proposer must have signed only once in epoch 1".into(),
            ));
        }
    }

    // Verify losing node stashed its draft cleanly in VaultStore::draft_proposals, and winner did not.
    let loser_store = runner
        .node(loser_node)
        .store()
        .ok_or_else(|| SimError::Invariant("missing store on loser node".into()))?;
    let loser_drafts = loser_store.list_drafts()?;
    if loser_drafts.len() != 1 {
        return Err(SimError::Invariant(format!(
            "expected 1 stashed draft on losing proposer, found {}",
            loser_drafts.len()
        )));
    }
    if !loser_drafts[0]
        .1
        .recipients
        .iter()
        .any(|(addr, _)| addr == loser_expected_addr)
    {
        return Err(SimError::Invariant(
            "stashed draft recipients do not match losing proposal".into(),
        ));
    }

    let winner_store = runner
        .node(winner_node)
        .store()
        .ok_or_else(|| SimError::Invariant("missing store on winner node".into()))?;
    if !winner_store.list_drafts()?.is_empty() {
        return Err(SimError::Invariant(
            "winning proposer should not stash its active proposal as a draft".into(),
        ));
    }

    for i in 0..n_usize {
        runner
            .node(i)
            .store()
            .ok_or_else(|| SimError::Invariant("missing store on node".into()))?
            .verify_audit_chain()?;
    }
    runner.ledger().assert_sign_once_invariant();
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::runner::SimRunner;

    #[tokio::test]
    async fn trojan_proposer_wrong_recipient_quarantined() {
        let seed = SimRunner::seed_from_env(0xB100_0001);
        run_trojan_proposer(seed, TrojanVariant::WrongRecipient)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn trojan_proposer_redirected_change_quarantined() {
        let seed = SimRunner::seed_from_env(0xB100_0002);
        run_trojan_proposer(seed, TrojanVariant::RedirectedChange)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn trojan_proposer_nonzero_unlock_time_500k_quarantined() {
        let seed = SimRunner::seed_from_env(0xB100_0003);
        run_trojan_proposer(seed, TrojanVariant::NonZeroUnlockTime500k)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn baton_swapper_detected_and_refuses_to_sign() {
        let seed = SimRunner::seed_from_env(0xB200_0001);
        run_baton_swapper(seed).await.unwrap();
    }

    #[tokio::test]
    async fn equivocating_joiner_halts_all_honest_nodes_in_address_divergence() {
        let seed = SimRunner::seed_from_env(0xB300_0001);
        run_equivocating_joiner(seed).await.unwrap();
    }

    #[tokio::test]
    async fn racing_proposers_2_of_2_aborts_cleanly_and_stashes_draft() {
        let seed = SimRunner::seed_from_env(0xB400_0001);
        run_racing_proposers(seed, 2, 2).await.unwrap();
    }

    #[tokio::test]
    async fn racing_proposers_2_of_3_converges_and_stashes_draft() {
        let seed = SimRunner::seed_from_env(0xB400_0002);
        run_racing_proposers(seed, 2, 3).await.unwrap();
    }

    #[tokio::test]
    async fn racing_proposers_3_of_5_converges_and_stashes_draft() {
        let seed = SimRunner::seed_from_env(0xB400_0003);
        run_racing_proposers(seed, 3, 5).await.unwrap();
    }
}
