//! Bounded optical sessions. Only complete, validated CVMSG crosses the daemon boundary.
use super::dto::Object;
use super::{dto, vaults::qr_svg};
use crate::{cli, ipc, transfer};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Request, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode as Code, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use conclave_airgap::{
    AirgapError, cvmsg,
    qr_stream::{Decoder, Encoder, MAX_QR_BYTES},
};
use conclave_core::types::VaultId;
use rand::{RngCore, rngs::OsRng};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, Once},
};
use tokio::{
    sync::Semaphore,
    time::{Instant, sleep},
};

const LIMIT: usize = 4;
const BAD: Code = Code::BAD_REQUEST;
const LARGE: Code = Code::PAYLOAD_TOO_LARGE;
const INTERNAL: Code = Code::BAD_GATEWAY;
const BUSY: Code = Code::TOO_MANY_REQUESTS;
type Result<T> = std::result::Result<T, Code>;
type Body<T> = std::result::Result<Json<Object<T>>, JsonRejection>;
type Sessions = HashMap<String, Stream>;

#[derive(Clone)]
struct Bridge {
    root: PathBuf,
    streams: Arc<Mutex<Sessions>>,
    reaper: Arc<Once>,
}

enum Direction {
    Import(Decoder),
    Export(Encoder),
}
struct Stream {
    vault: VaultId,
    // The authorization middleware has already checked this unique session proof.
    proof: axum::http::HeaderValue,
    last: Instant,
    direction: Direction,
}

impl Bridge {
    fn sessions(&self) -> Result<MutexGuard<'_, Sessions>> {
        let mut streams = self.streams.lock().map_err(|_| INTERNAL)?;
        streams.retain(|_, s| s.last.elapsed() < transfer::IDLE);
        Ok(streams)
    }
}

fn stream<'a>(
    streams: &'a mut Sessions,
    handle: &str,
    vault: &str,
    headers: &HeaderMap,
) -> Result<&'a mut Stream> {
    let id = vault_id(vault)?;
    streams
        .get_mut(handle)
        .filter(|s| s.vault == id && Some(&s.proof) == headers.get("x-conclave-csrf"))
        .ok_or(Code::GONE)
}

async fn bound(State(limit): State<Arc<Semaphore>>, req: Request, next: Next) -> Result<Response> {
    let _permit = limit.try_acquire().map_err(|_| BUSY)?;
    Ok(next.run(req).await)
}

pub(super) fn routes(root: &std::path::Path) -> Router {
    Router::new()
        .route("/api/vaults/{v}/airgap/export", post(export))
        .route("/api/vaults/{v}/airgap/qr/start", post(start))
        .route("/api/vaults/{v}/airgap/qr/next", post(next))
        .route("/api/vaults/{v}/airgap/qr/push", post(push))
        .route("/api/vaults/{v}/airgap/qr/stop", post(stop))
        .layer(DefaultBodyLimit::max(4096))
        .route(
            "/api/vaults/{v}/airgap/import",
            post(import).layer(DefaultBodyLimit::max(cvmsg::MAX_ARMOR_BYTES)),
        )
        .layer(middleware::from_fn_with_state(
            Arc::new(Semaphore::new(LIMIT)),
            bound,
        ))
        .with_state(Bridge {
            root: root.to_owned(),
            streams: Arc::default(),
            reaper: Arc::new(Once::new()),
        })
}

fn body<T>(b: Body<T>) -> Result<T> {
    b.map(|Json(Object(v))| v)
        .map_err(|e| if e.status() == LARGE { LARGE } else { BAD })
}
fn vault_id(v: &str) -> Result<VaultId> {
    dto::id(v).map_err(|_| BAD)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    peer: Option<u16>,
}
#[derive(Deserialize)]
#[serde(tag = "direction", rename_all = "snake_case", deny_unknown_fields)]
enum Start {
    Import {},
    Export { peer: Option<u16> },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Handle {
    handle: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Push {
    handle: String,
    symbol: String,
}

async fn outgoing(b: &Bridge, vault: VaultId, peer: Option<u16>) -> Result<Vec<u8>> {
    let status = dto::request(
        &b.root,
        ipc::Request::Status {
            vault_id: vault,
            verify_roster: false,
        },
    )
    .await
    .map_err(|e| e.into_response().status())?;
    let ipc::Response::Status(status) = status else {
        return Err(INTERNAL);
    };
    let (_, key) = cli::file_destination(&status, peer).map_err(|_| BAD)?;
    let bytes = transfer::export_bundle(&b.root, vault, key)
        .await
        .map_err(|_| INTERNAL)?;
    if cvmsg::decode(&bytes).map_err(|_| INTERNAL)?.vault_id != vault {
        return Err(INTERNAL);
    }
    Ok(bytes)
}

async fn export(
    State(b): State<Bridge>,
    Path(v): Path<String>,
    input: Body<Export>,
) -> Result<impl IntoResponse> {
    let bytes = outgoing(&b, vault_id(&v)?, body(input)?.peer).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=conclave.cvmsg",
            ),
        ],
        bytes,
    ))
}

async fn incoming(b: &Bridge, vault: VaultId, data: &[u8]) -> Result<transfer::ImportReport> {
    let bundle = cvmsg::decode(data).map_err(|e| match e {
        AirgapError::BundleTooLarge | AirgapError::ArmorTooLarge => LARGE,
        _ => BAD,
    })?;
    if bundle.vault_id != vault {
        return Err(BAD);
    }
    let binary = cvmsg::encode(&bundle, false).map_err(|_| BAD)?;
    transfer::import_bundle(&b.root, vault, &binary)
        .await
        .map_err(|_| INTERNAL)
}

async fn import(
    State(b): State<Bridge>,
    Path(v): Path<String>,
    data: Bytes,
) -> Result<Json<transfer::ImportReport>> {
    Ok(Json(incoming(&b, vault_id(&v)?, &data).await?))
}

async fn start(
    State(b): State<Bridge>,
    Path(v): Path<String>,
    headers: HeaderMap,
    input: Body<Start>,
) -> Result<Json<Value>> {
    let vault = vault_id(&v)?;
    let proof = headers
        .get("x-conclave-csrf")
        .ok_or(Code::FORBIDDEN)?
        .clone();
    let direction = match body(input)? {
        Start::Import {} => Direction::Import(Decoder::default()),
        Start::Export { peer } => {
            let bytes = outgoing(&b, vault, peer).await?;
            if bytes.len() > MAX_QR_BYTES {
                return Err(LARGE);
            }
            Direction::Export(Encoder::with_fragment_size(&bytes, 160).map_err(|_| INTERNAL)?)
        }
    };
    let mut streams = b.sessions()?;
    if streams.len() >= LIMIT {
        return Err(BUSY);
    }
    let mut nonce = [0; 32];
    OsRng.fill_bytes(&mut nonce);
    let handle = hex::encode(nonce);
    b.reaper.call_once(|| {
        // One reaper for this router. A stopped server releases all buffers.
        let weak = Arc::downgrade(&b.streams);
        tokio::spawn(async move {
            loop {
                sleep(transfer::IDLE).await;
                let Some(state) = weak.upgrade() else { break };
                let Ok(mut streams) = state.lock() else { break };
                streams.retain(|_, s| s.last.elapsed() < transfer::IDLE);
            }
        });
    });
    streams.insert(
        handle.clone(),
        Stream {
            vault,
            proof,
            last: Instant::now(),
            direction,
        },
    );
    Ok(Json(json!({"handle":handle})))
}

async fn next(
    State(b): State<Bridge>,
    Path(v): Path<String>,
    headers: HeaderMap,
    input: Body<Handle>,
) -> Result<impl IntoResponse> {
    let symbol = {
        let mut streams = b.sessions()?;
        let s = stream(&mut streams, &body(input)?.handle, &v, &headers)?;
        let Direction::Export(e) = &mut s.direction else {
            return Err(Code::CONFLICT);
        };
        s.last = Instant::now();
        e.next_part().map_err(|_| INTERNAL)?
    };
    let svg = qr_svg(&symbol.to_ascii_uppercase()).ok_or(INTERNAL)?;
    Ok(([(header::CONTENT_TYPE, "image/svg+xml")], svg))
}

async fn push(
    State(b): State<Bridge>,
    Path(v): Path<String>,
    headers: HeaderMap,
    input: Body<Push>,
) -> Result<Json<Value>> {
    let Push { handle, symbol } = body(input)?;
    let bytes = {
        let mut streams = b.sessions()?;
        let s = stream(&mut streams, &handle, &v, &headers)?;
        let Direction::Import(d) = &mut s.direction else {
            return Err(Code::CONFLICT);
        };
        let before = d.progress();
        // The outer session timer expires on lack of independent blocks.
        let result = d.push(&symbol, 0).map_err(|e| {
            if e == AirgapError::QrSessionMismatch {
                Code::CONFLICT
            } else {
                BAD
            }
        })?;
        let Some(bytes) = result else {
            if before != d.progress() {
                s.last = Instant::now();
            }
            let (received, total) = d.progress().ok_or(INTERNAL)?;
            return Ok(Json(json!({ "received":received,"total":total })));
        };
        streams.remove(&handle);
        bytes
    };
    let report = incoming(&b, vault_id(&v)?, &bytes).await?;
    Ok(Json(json!({"report":report})))
}

async fn stop(
    State(b): State<Bridge>,
    Path(v): Path<String>,
    headers: HeaderMap,
    input: Body<Handle>,
) -> Result<Code> {
    let handle = body(input)?.handle;
    let mut streams = b.sessions()?;
    stream(&mut streams, &handle, &v, &headers)?;
    streams.remove(&handle);
    Ok(Code::NO_CONTENT)
}
