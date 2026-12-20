//! Redacted projection shared by ordinary rows and oversized row fragments.
use conclave_core::types::AuditEventKind;
use conclave_store::schema::AuditEntry;
use serde_json::{Value, json};

pub(crate) fn project(entry: &AuditEntry) -> Value {
    use AuditEventKind::*;
    // Reasons may include untrusted text or internal wallet errors.
    let mut row = match &entry.kind {
        VaultCreated => json!({"kind":"vault_created"}),
        RosterLocked { roster_hash } => {
            json!({"kind":"roster_locked","roster_hash":hex::encode(roster_hash)})
        }
        VaultActivated { address_blake3 } => {
            json!({"kind":"vault_activated","address_blake3":hex::encode(address_blake3)})
        }
        AddressDivergenceDetected {
            expected,
            observed,
            from,
        } => {
            json!({"kind":"address_divergence_detected","expected":hex::encode(expected),"observed":hex::encode(observed),"from":from.0})
        }
        ProposalCreated {
            epoch,
            proposal_id,
            proposer,
        } => {
            json!({"kind":"proposal_created","epoch":epoch.to_string(),"proposal_id":hex::encode(proposal_id),"proposer":proposer.0})
        }
        ProposalQuarantined {
            epoch,
            proposal_id,
            proposer,
            ..
        } => {
            json!({"kind":"proposal_quarantined","epoch":epoch.to_string(),"proposal_id":hex::encode(proposal_id),"proposer":proposer.0})
        }
        ApprovalRecorded {
            epoch,
            proposal_id,
            approver,
        } => {
            json!({"kind":"approval_recorded","epoch":epoch.to_string(),"proposal_id":hex::encode(proposal_id),"approver":approver.0})
        }
        BatonTamperingDetected {
            epoch,
            proposal_id,
            step,
            ..
        } => {
            json!({"kind":"baton_tampering_detected","epoch":epoch.to_string(),"proposal_id":hex::encode(proposal_id),"step":step})
        }
        SignedBatonStep {
            epoch,
            proposal_id,
            step,
        } => {
            json!({"kind":"signed_baton_step","epoch":epoch.to_string(),"proposal_id":hex::encode(proposal_id),"step":step})
        }
        TxSubmitted {
            epoch,
            proposal_id,
            tx_hashes,
        } => {
            json!({"kind":"tx_submitted","epoch":epoch.to_string(),"proposal_id":hex::encode(proposal_id),"tx_hashes":tx_hashes})
        }
        EpochAborted { epoch, .. } => json!({"kind":"epoch_aborted","epoch":epoch.to_string()}),
        DkgRoundCompleted { round } => json!({"kind":"dkg_round_completed","round":round}),
        KeyImagesImported {
            epoch,
            sender,
            info_hash,
            n_outputs,
        } => {
            json!({"kind":"key_images_imported","epoch":epoch.to_string(),"sender":sender.0,"info_hash":hex::encode(info_hash),"n_outputs":n_outputs.to_string()})
        }
        ViewKeyImagesImported { view, n_outputs } => {
            json!({"kind":"view_key_images_imported","epoch":view.epoch.to_string(),"sequence":view.sequence.to_string(),"previous":hex::encode(view.previous),"fingerprint":hex::encode(view.fingerprint),"n_outputs":n_outputs.to_string()})
        }
        IntentVerified {
            epoch,
            proposal_id,
            step,
            verified_intent_hash,
        } => {
            json!({"kind":"intent_verified","epoch":epoch.to_string(),"proposal_id":hex::encode(proposal_id),"step":step,"verified_intent_hash":hex::encode(verified_intent_hash)})
        }
    };
    row["seq"] = json!(entry.seq.to_string());
    row["timestamp_ms"] = json!(entry.timestamp_ms.to_string());
    row["prev_entry_blake3"] = json!(hex::encode(entry.prev_entry_blake3));
    row["entry_blake3"] = json!(hex::encode(entry.entry_blake3));
    row
}
