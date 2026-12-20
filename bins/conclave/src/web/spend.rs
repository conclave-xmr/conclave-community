use super::dto::Object;
use super::dto::{self, ApiError, INTERNAL, INVALID, id, request};
use crate::{
    format_xmr,
    ipc::{self, ErrorCategory, Request, Response},
    parse_xmr, validate_monero_address,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State, rejection::JsonRejection},
    http::StatusCode,
    response::IntoResponse,
    routing::post,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::PathBuf};

pub(super) fn routes(root: &std::path::Path) -> Router {
    Router::new()
        .route("/api/vaults/{v}/proposals", post(propose))
        .route("/api/vaults/{v}/proposals/{p}/inspect", post(inspect))
        .route("/api/vaults/{v}/proposals/{p}/approve", post(approve))
        .route("/api/vaults/{v}/proposals/{p}/reject", post(reject))
        .route("/api/vaults/{v}/proposals/{p}/cancel", post(cancel))
        .layer(DefaultBodyLimit::max(16384))
        .with_state(root.to_owned())
}

fn assigned(next: Option<(u16, u64)>) -> Option<Value> {
    next.map(|(seat, ts)| json!({"seat":seat,"timestamp_ms":ts.to_string()}))
}
pub(super) fn active(v: &ipc::ActiveProposalSummary) -> Value {
    json!({
    "proposal_id":hex::encode(v.proposal_id),"proposer":v.proposer,
    "verified_intent_hash":hex::encode(v.verified_intent_hash),
    "baton_step":v.baton_step,"baton_signers":v.baton_signers,
    "baton_owner":v.baton_owner,
    "assigned_next":assigned(v.assigned_next),"approvals":v.approvals,
    "rejections":v.rejections.iter().map(|(seat,_)|*seat).collect::<Vec<_>>(),
    "local_approved":v.local_approved
    })
}

type Reply = Result<Json<Value>, ApiError>;
type Body<T> = Result<Json<Object<T>>, JsonRejection>;
type Target = Path<(String, String)>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    address: String,
    amount_xmr: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Compose {
    destinations: Vec<Object<Destination>>,
    memo: Option<String>,
    signers: Option<Vec<u16>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    epoch: String,
    verified_intent_hash: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reject {
    reason: String,
}

async fn propose(State(root): State<PathBuf>, Path(v): Path<String>, body: Body<Compose>) -> Reply {
    let vault_id = id(&v)?;
    let Json(Object(input)) = body.map_err(|_| INVALID)?;
    if input.destinations.is_empty() {
        return Err(INVALID);
    }
    let Response::Status(status) = request(
        &root,
        Request::Status {
            vault_id,
            verify_roster: false,
        },
    )
    .await?
    else {
        return Err(INTERNAL);
    };
    if status.halted_pending_recovery
        || !matches!(status.phase, ipc::VaultPhaseSummary::Active { .. })
    {
        return Err(ApiError(ErrorCategory::PreconditionNotReady));
    }
    let mut destinations = Vec::new();
    let mut total = 0u64;
    for Object(d) in input.destinations {
        let address = d.address.trim();
        validate_monero_address(address, status.network).map_err(|_| INVALID)?;
        let amount = parse_xmr(&d.amount_xmr).map_err(|_| INVALID)?;
        total = total.checked_add(amount).ok_or(INVALID)?;
        destinations.push((address.to_owned(), amount));
    }
    let memo = input.memo.unwrap_or_default().into_bytes();
    let req = if let Some(signers) = input.signers {
        if signers.len() + 1 != usize::from(status.threshold_m)
            || signers.iter().collect::<BTreeSet<_>>().len() != signers.len()
            || signers
                .iter()
                .any(|&s| s >= status.total_n || Some(s) == status.local_index)
        {
            return Err(INVALID);
        }
        Request::ProposeHybrid {
            vault_id,
            destinations,
            memo,
            signers,
        }
    } else {
        Request::Propose {
            vault_id,
            destinations,
            memo,
        }
    };
    let Response::ProposalCreated(report) = request(&root, req).await? else {
        return Err(INTERNAL);
    };
    Ok(Json(dto::status(&report)))
}

async fn inspect(State(root): State<PathBuf>, Path((v, p)): Target, body: Body<Empty>) -> Reply {
    let Json(Object(Empty {})) = body.map_err(|_| INVALID)?;
    let vault_id = id(&v)?;
    let proposal_id = id(&p)?;
    let Response::Inspected(i) = request(
        &root,
        Request::Inspect {
            vault_id,
            proposal_id: Some(proposal_id),
        },
    )
    .await?
    else {
        return Err(INTERNAL);
    };
    if !i.verified_locally || i.proposal_id != proposal_id || i.unlock_time != 0 {
        return Err(ApiError(ErrorCategory::SecurityVerification));
    }
    let recipients = i
        .recipients
        .iter()
        .map(|(address, amount)| {
            json!({
            "address":address,"amount_piconero":amount.to_string(),"amount_xmr":format_xmr(*amount)
            })
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({
    "vault_id":hex::encode(vault_id),"proposal_id":hex::encode(i.proposal_id),
    "verified_locally":i.verified_locally,"epoch":i.epoch.to_string(),
    "verified_intent_hash":hex::encode(i.verified_intent_hash),"proposer":i.proposer,
    "recipients":recipients,"fee_piconero":i.fee.to_string(),"fee_xmr":format_xmr(i.fee),
    "change_address":i.change_address,"change_piconero":i.change_amount.to_string(),
    "change_xmr":format_xmr(i.change_amount),"change_verified":i.change_amount>0,
    "unlock_time":i.unlock_time.to_string(),"amount_in_piconero":i.amount_in.to_string(),
    "eligible_signers":i.eligible_signers,"baton_step":i.baton_step,"baton_signers":i.baton_signers,
    "assigned_next":assigned(i.assigned_next),"memo":std::str::from_utf8(&i.encrypted_memo).ok().filter(|m|!m.is_empty())
    })))
}

async fn approve(
    State(root): State<PathBuf>,
    Path((v, p)): Target,
    body: Body<Review>,
) -> Result<axum::response::Response, ApiError> {
    let Json(Object(review)) = body.map_err(|_| INVALID)?;
    let epoch = review.epoch.parse::<u64>().map_err(|_| INVALID)?;
    if epoch.to_string() != review.epoch {
        return Err(INVALID);
    }
    let cmd = Request::ApproveReviewed {
        vault_id: id(&v)?,
        proposal_id: id(&p)?,
        epoch,
        verified_intent_hash: id(&review.verified_intent_hash)?,
    };
    // Older daemons reject unknown IPC variants as InvalidInput. Never retry an approval.
    match ipc::request(&root, cmd).await {
        Ok(Response::Approved(r)) => Ok(Json(dto::status(&r)).into_response()),
        Ok(Response::Error(e))
            if e.category == ErrorCategory::InvalidInput
                && e.message.starts_with(
                    "invalid input: invalid IPC request JSON: unknown variant `approve_reviewed`",
                ) =>
        {
            Ok((
                StatusCode::BAD_GATEWAY,
                Json(json!({"error":"daemon_upgrade_required"})),
            )
                .into_response())
        }
        Ok(Response::Error(e)) => Err(ApiError(e.category)),
        _ => Err(INTERNAL),
    }
}

async fn reject(State(root): State<PathBuf>, Path((v, p)): Target, body: Body<Reject>) -> Reply {
    let Json(Object(Reject { reason })) = body.map_err(|_| INVALID)?;
    let Response::Rejected(r) = request(
        &root,
        Request::Reject {
            vault_id: id(&v)?,
            proposal_id: Some(id(&p)?),
            reason,
        },
    )
    .await?
    else {
        return Err(INTERNAL);
    };
    Ok(Json(dto::status(&r)))
}

async fn cancel(State(root): State<PathBuf>, Path((v, p)): Target, body: Body<Empty>) -> Reply {
    let Json(Object(Empty {})) = body.map_err(|_| INVALID)?;
    let Response::Cancelled(r) = request(
        &root,
        Request::Cancel {
            vault_id: id(&v)?,
            proposal_id: Some(id(&p)?),
        },
    )
    .await?
    else {
        return Err(INTERNAL);
    };
    Ok(Json(dto::status(&r)))
}
