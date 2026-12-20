//! Explicit public projections. Never forward raw daemon errors or reports.
use crate::ipc::{self, EpochSubStateSummary as Sub, VaultPhaseSummary as Phase};
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use std::path::Path;

// Serde's derived struct visitors also accept positional sequences. Require a
// map at the HTTP boundary while preserving duplicate and unknown field checks.
pub(super) struct Object<T>(pub T);

impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MapOnly<T>(std::marker::PhantomData<T>);
        impl<'de, T: serde::Deserialize<'de>> serde::de::Visitor<'de> for MapOnly<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        deserializer.deserialize_map(MapOnly(std::marker::PhantomData))
    }
}

pub(super) struct ApiError(pub ipc::ErrorCategory);
pub(super) const INVALID: ApiError = ApiError(ipc::ErrorCategory::InvalidInput);
pub(super) const INTERNAL: ApiError = ApiError(ipc::ErrorCategory::Operational);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        use ipc::ErrorCategory::*;
        let status = match self.0 {
            InvalidInput => StatusCode::BAD_REQUEST,
            SecurityVerification => StatusCode::UNPROCESSABLE_ENTITY,
            PreconditionNotReady => StatusCode::CONFLICT,
            NetworkTorUnreachable => StatusCode::SERVICE_UNAVAILABLE,
            Operational => StatusCode::BAD_GATEWAY,
        };
        (status, Json(json!({"error":self.0}))).into_response()
    }
}

pub(super) async fn request(root: &Path, req: ipc::Request) -> Result<ipc::Response, ApiError> {
    match ipc::request(root, req).await {
        Ok(ipc::Response::Error(e)) => Err(ApiError(e.category)),
        Ok(reply) => Ok(reply),
        Err(_) => Err(INTERNAL),
    }
}

pub(super) fn id(value: &str) -> Result<[u8; 32], ApiError> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| INVALID)?;
    Ok(bytes)
}

fn phase(value: &Phase) -> Value {
    match value {
        Phase::Active { epoch, substate } => {
            let sub = match substate {
                Sub::Proposed {
                    active_proposal_id,
                    competing_count,
                } => {
                    json!({
                        "substate": "proposed",
                        "active_proposal_id": hex::encode(active_proposal_id),
                        "competing_count": competing_count
                    })
                }
                Sub::Signing { active_proposal_id } => {
                    json!({
                        "substate": "signing",
                        "active_proposal_id": hex::encode(active_proposal_id)
                    })
                }
                Sub::Syncing | Sub::Ready => json!(substate),
            };
            json!({
                "phase": "active",
                "epoch": epoch.to_string(),
                "substate": sub
            })
        }
        Phase::Faulted { reason } => {
            let code = if reason.starts_with("AddressDivergence") {
                "address_divergence"
            } else {
                "protocol_violation"
            };
            json!({
                "phase": "faulted",
                "reason": code
            })
        }
        Phase::Joining
        | Phase::RosterLocking
        | Phase::KexRound { .. }
        | Phase::VerifyingAddress => json!(value),
    }
}
fn amount(value: Option<u64>) -> Option<String> {
    value.map(|v| v.to_string())
}

pub(super) fn summary(v: &ipc::VaultSummary) -> Value {
    json!({
        "vault_id": hex::encode(v.vault_id),
        "name": v.name,
        "network": v.network.as_str(),
        "threshold_m": v.threshold_m,
        "total_n": v.total_n,
        "phase": phase(&v.phase),
        "current_epoch": v.current_epoch.to_string(),
        "pending_actions": v.pending_actions,
        "balance_piconero": amount(v.balance_piconero),
        "unlocked_balance_piconero": amount(v.unlocked_balance_piconero),
        "transport_status": v.transport_status,
        "halted_pending_recovery": v.halted_pending_recovery
    })
}

pub(super) fn status(v: &ipc::VaultStatusReport) -> Value {
    let members = v
        .roster_members
        .iter()
        .map(|m| {
            json!({
                "index": m.index,
                "alias": m.alias,
                "synced": m.synced,
                "sig_pk": hex::encode(m.sig_pk),
                "nostr_pk": hex::encode(m.nostr_pk)
            })
        })
        .collect::<Vec<_>>();
    let sync_available = matches!(v.phase, Phase::Active { .. })
        && matches!(
            v.transport_status,
            ipc::TransportStatusSummary::Online | ipc::TransportStatusSummary::Ready
        )
        && !v.halted_pending_recovery;
    let recovery = v
        .recovery
        .as_ref()
        .map(|r| json!({"epoch":r.epoch.to_string(),"operation":r.operation}));
    json!({
        "vault_id": hex::encode(v.vault_id),
        "name": v.name,
        "network": v.network.as_str(),
        "threshold_m": v.threshold_m,
        "total_n": v.total_n,
        "phase": phase(&v.phase),
        "active_proposal": v.active_proposal.as_ref().map(super::spend::active),
        "pending_proposals": v.pending_proposals.iter().map(|p| json!({
            "proposal_id":hex::encode(p.proposal_id),"proposer":p.proposer
        })).collect::<Vec<_>>(),
        "quarantined_proposals": v.quarantined_proposals.iter().map(|p| json!({
            "proposal_id":hex::encode(p.proposal_id),"proposer":p.proposer
        })).collect::<Vec<_>>(),
        "local_alias": v.local_alias,
        "local_index": v.local_index,
        "primary_address": v.primary_address,
        "roster_members": members,
        "airgap": {"peers": v.airgap.peers},
        "roster_hash": v.roster_hash.map(hex::encode),
        "sas_words": v.sas_words,
        "balance_piconero": amount(v.balance_piconero),
        "unlocked_balance_piconero": amount(v.unlocked_balance_piconero),
        "wallet_height": v.wallet_height.to_string(),
        "synced_peers_count": v.synced_peers_count,
        "required_sync_peers": v.required_sync_peers,
        "sync_available": sync_available,
        "transport_status": v.transport_status,
        "transport_error": v.last_transport_error.is_some(),
        "wallet_error": v.last_wallet_error.is_some(),
        "pending_outbox_len": v.pending_outbox_len,
        "halted_pending_recovery": v.halted_pending_recovery,
        "recovery": recovery,
        "halted_recovery_epochs": v.halted_recovery_epochs.iter().map(u64::to_string).collect::<Vec<_>>()
    })
}
