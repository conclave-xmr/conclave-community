use super::dto::Object;
use super::dto::{self, ApiError, INTERNAL, INVALID, request};
use crate::ipc::{Request, Response};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State, rejection::JsonRejection},
    routing::{get, post},
};
use conclave_core::types::Network;
use qrcode::{Color, QrCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fmt::Write, path::PathBuf};

pub(super) fn routes(root: &std::path::Path) -> Router {
    Router::new()
        .route("/api/vaults", get(list))
        .route("/api/vaults/init", post(init))
        .route("/api/vaults/join", post(join))
        .route("/api/vaults/{v}/status", get(status))
        .route("/api/vaults/{v}/sync", post(sync))
        .layer(DefaultBodyLimit::max(16384))
        .with_state(root.to_owned())
}
type Reply = Result<Json<Value>, ApiError>;
type Body<T> = Result<Json<Object<T>>, JsonRejection>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Init {
    name: Option<String>,
    threshold_m: u16,
    total_n: u16,
    network: Option<String>,
    alias: String,
    #[serde(default)]
    airgap_only: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Join {
    invite: String,
    alias: String,
    #[serde(default)]
    airgap: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sync {}

fn label(value: &str) -> Result<(), ApiError> {
    if value.trim().is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
        return Err(INVALID);
    }
    Ok(())
}

// Only numeric module coordinates enter the SVG. Leave a four-module quiet zone.
pub(super) fn qr_svg(data: &str) -> Option<String> {
    let code = QrCode::new(data.as_bytes()).ok()?;
    let size = code.width() + 8;
    let mut svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="white"/><path fill="black" d=""#
    );
    for y in 0..code.width() {
        for x in 0..code.width() {
            if code[(x, y)] == Color::Dark {
                write!(svg, "M{} {}h1v1h-1z", x + 4, y + 4).ok()?;
            }
        }
    }
    svg.push_str("\"/></svg>");
    Some(svg)
}

async fn init(State(root): State<PathBuf>, body: Body<Init>) -> Reply {
    let Json(Object(v)) = body.map_err(|_| INVALID)?;
    label(&v.alias)?;
    if let Some(name) = &v.name {
        label(name)?;
    }
    let network = v
        .network
        .as_deref()
        .map(|s| Network::from_str_name(s).ok_or(INVALID))
        .transpose()?;
    let req = Request::Init {
        name: v.name,
        threshold_m: v.threshold_m,
        total_n: v.total_n,
        network,
        alias: v.alias,
        relays: None,
        airgap_only: v.airgap_only,
    };
    let Response::Initialized(i) = request(&root, req).await? else {
        return Err(INTERNAL);
    };
    Ok(Json(json!({
        "vault_id": hex::encode(i.vault_id),
        "name": i.name,
        "threshold_m": i.threshold_m,
        "total_n": i.total_n,
        "network": i.network.as_str(),
        "invite": i.invite_token,
        "invite_qr_svg": qr_svg(&i.invite_token)
    })))
}

async fn join(State(root): State<PathBuf>, body: Body<Join>) -> Reply {
    let Json(Object(Join {
        alias,
        invite,
        airgap,
    })) = body.map_err(|_| INVALID)?;
    label(&alias)?;
    let req = if airgap {
        Request::JoinAirgap { invite, alias }
    } else {
        Request::Join { invite, alias }
    };
    let Response::Joined(v) = request(&root, req).await? else {
        return Err(INTERNAL);
    };
    Ok(Json(dto::summary(&v)))
}
async fn list(State(root): State<PathBuf>) -> Reply {
    let Response::VaultList { vaults } = request(&root, Request::List).await? else {
        return Err(INTERNAL);
    };
    Ok(Json(json!({
        "vaults": vaults.iter().map(dto::summary).collect::<Vec<_>>()
    })))
}
async fn status(State(root): State<PathBuf>, Path(id): Path<String>) -> Reply {
    let vault_id = dto::id(&id)?;
    let Response::Status(v) = request(
        &root,
        Request::Status {
            vault_id,
            verify_roster: true,
        },
    )
    .await?
    else {
        return Err(INTERNAL);
    };
    Ok(Json(dto::status(&v)))
}
async fn sync(State(root): State<PathBuf>, Path(id): Path<String>, body: Body<Sync>) -> Reply {
    let Json(Object(Sync {})) = body.map_err(|_| INVALID)?;
    let vault_id = dto::id(&id)?;
    let Response::Synced(v) = request(
        &root,
        Request::Sync {
            vault_id,
            wait: false,
        },
    )
    .await?
    else {
        return Err(INTERNAL);
    };
    Ok(Json(dto::status(&v)))
}
