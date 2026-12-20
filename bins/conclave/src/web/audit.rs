use super::dto::{ApiError, INTERNAL, INVALID, id, request};
use crate::ipc::audit::project;
use crate::ipc::{AuditCursor, Request, Response};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::Uri,
    routing::get,
};
use serde_json::{Value, json};
use std::path::PathBuf;

pub(super) fn routes(root: &std::path::Path) -> Router {
    Router::new()
        .route("/api/vaults/{v}/audit", get(audit))
        .with_state(root.to_owned())
}

fn cursor(query: &str) -> Result<AuditCursor, ApiError> {
    let (seq, head) = query
        .strip_prefix("after=")
        .and_then(|s| s.split_once('.'))
        .ok_or(INVALID)?;
    let (head, offset) = match head.split_once('.') {
        Some((head, offset))
            if offset.bytes().all(|b| b.is_ascii_digit()) && !offset.starts_with('0') =>
        {
            (head, offset.parse().map_err(|_| INVALID)?)
        }
        None => (head, 0),
        _ => return Err(INVALID),
    };
    if seq.starts_with('0') || !seq.bytes().all(|b| b.is_ascii_digit()) {
        return Err(INVALID);
    }
    Ok(AuditCursor {
        seq: seq.parse().map_err(|_| INVALID)?,
        head: id(head)?,
        offset,
    })
}

async fn audit(
    State(root): State<PathBuf>,
    Path(v): Path<String>,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    let vault_id = id(&v)?;
    let after = uri.query().map(cursor).transpose()?;
    let Response::AuditPage(page) = request(&root, Request::AuditPage { vault_id, after }).await?
    else {
        return Err(INTERNAL);
    };
    if page.vault_id != vault_id {
        return Err(INTERNAL);
    }
    let next = page.next.map(|c| {
        let prefix = format!("{}.{}", c.seq, hex::encode(c.head));
        if c.offset == 0 {
            prefix
        } else {
            format!("{prefix}.{}", c.offset)
        }
    });
    let fragment=page.fragment.map(|f|json!({"seq":f.seq.to_string(),"offset":f.offset.to_string(),"text":f.text,"last":f.last}));
    Ok(Json(json!({
    "vault_id":hex::encode(vault_id),
    "chain_valid":page.head.is_some(),
    "diagnostic":page.head.is_none().then_some("invalid_audit_chain"),
    "head":page.head.map(hex::encode),"next":next,
    "fragment":fragment,
    "entries":page.entries.iter().map(project).collect::<Vec<_>>()
    })))
}
