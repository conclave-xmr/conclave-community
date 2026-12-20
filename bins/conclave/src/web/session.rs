use super::dto::Object;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

fn secret() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

// Hold the descriptor until redemption. Never remove a file belonging to
// another launch, including when this router is dropped without redemption.
struct Pending {
    path: Option<PathBuf>,
    file: File,
    token: String,
}

impl Pending {
    fn remove(&mut self) -> io::Result<()> {
        // Claim exactly once, even if validation fails. Drop must never try
        // to claim a second launch's token after the first rename.
        let Some(path) = self.path.take() else {
            return Ok(());
        };
        let root = path
            .parent()
            .ok_or_else(|| io::Error::other("missing token directory"))?;
        let staging = tempfile::Builder::new()
            .prefix(".ui-token-")
            .tempdir_in(root)?;
        fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700))?;
        let candidate = staging.path().join("candidate");
        fs::rename(&path, &candidate)?;
        // Disable recursive cleanup. If restoring an unexpected entry fails,
        // preserve it in staging without overwriting a new launch's file.
        let directory = staging.keep();
        let result = self.validate_candidate(&candidate);
        if result.is_ok() || fs::hard_link(&candidate, &path).is_ok() {
            fs::remove_file(candidate)?;
            fs::remove_dir(directory)?;
        }
        result
    }

    fn validate_candidate(&self, candidate: &Path) -> io::Result<()> {
        let current = fs::symlink_metadata(candidate)?;
        let original = self.file.metadata()?;
        if current.dev() != original.dev()
            || current.ino() != original.ino()
            || current.nlink() != 1
            || current.mode() & 0o7777 != 0o600
        {
            return Err(io::Error::other("unsafe UI token file"));
        }
        Ok(())
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

enum Phase {
    Pending(Pending),
    Active { cookie: String, csrf: String },
    Closed,
}

struct LocalSession {
    name: String,
    phase: Mutex<Phase>,
}
type Session = Arc<LocalSession>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bootstrap {
    token: String,
}

#[derive(Serialize)]
struct Credentials {
    csrf: String,
}

async fn bootstrap(
    State(session): State<Session>,
    payload: Result<Json<Object<Bootstrap>>, JsonRejection>,
) -> Result<Response, StatusCode> {
    let Json(Object(input)) = payload.map_err(|err| match err.status() {
        StatusCode::PAYLOAD_TOO_LARGE => StatusCode::PAYLOAD_TOO_LARGE,
        _ => StatusCode::BAD_REQUEST,
    })?;
    let mut phase = session
        .phase
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let Phase::Pending(pending) = &*phase else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if !bool::from(pending.token.as_bytes().ct_eq(input.token.as_bytes())) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let Phase::Pending(mut pending) = std::mem::replace(&mut *phase, Phase::Closed) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    pending
        .remove()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let cookie = secret();
    let csrf = secret();
    let header = format!(
        "{}={cookie}; HttpOnly; SameSite=Strict; Path=/",
        session.name
    );
    *phase = Phase::Active {
        cookie,
        csrf: csrf.clone(),
    };
    Ok(([(header::SET_COOKIE, header)], Json(Credentials { csrf })).into_response())
}

async fn logout(State(session): State<Session>) -> Result<impl IntoResponse, StatusCode> {
    *session
        .phase
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)? = Phase::Closed;
    Ok((
        StatusCode::NO_CONTENT,
        [(
            header::SET_COOKIE,
            format!(
                "{}=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/",
                session.name
            ),
        )],
    ))
}

async fn restore(State(session): State<Session>) -> Result<Json<Credentials>, StatusCode> {
    match &*session
        .phase
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    {
        Phase::Active { csrf, .. } => Ok(Json(Credentials { csrf: csrf.clone() })),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

fn check(name: &str, phase: &Phase, headers: &HeaderMap, mutation: bool) -> Result<(), StatusCode> {
    let Phase::Active { cookie, csrf } = phase else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let mut cookies = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|s| s.trim().split_once('='))
        .filter_map(|(key, value)| (key == name).then_some(value));
    if !cookies
        .next()
        .is_some_and(|v| bool::from(cookie.as_bytes().ct_eq(v.as_bytes())))
        || cookies.next().is_some()
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if mutation {
        let mut proofs = headers.get_all("x-conclave-csrf").iter();
        if !proofs
            .next()
            .is_some_and(|p| bool::from(csrf.as_bytes().ct_eq(p.as_bytes())))
            || proofs.next().is_some()
        {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(())
}

async fn authorize(
    State(session): State<Session>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    {
        let phase = session
            .phase
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        check(
            &session.name,
            &phase,
            request.headers(),
            super::mutation(request.method()),
        )?;
    }
    Ok(next.run(request).await)
}

pub(super) fn routes(root: &Path, port: u16, api: Router) -> io::Result<(Router, String)> {
    let dir = fs::symlink_metadata(root)?;
    if !dir.is_dir() || dir.mode() & 0o077 != 0 || dir.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(io::Error::other("UI requires a private data directory"));
    }
    let path = root.join("ui_session.token");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    let mut pending = Pending {
        path: Some(path),
        file,
        token: secret(),
    };
    pending
        .file
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    let metadata = pending.file.metadata()?;
    if metadata.mode() & 0o7777 != 0o600 || metadata.nlink() != 1 {
        return Err(io::Error::other("unsafe UI token file"));
    }
    pending.file.write_all(pending.token.as_bytes())?;
    let launch = pending.token.clone();
    let session = Arc::new(LocalSession {
        name: format!("conclave_session_{port}"),
        phase: Mutex::new(Phase::Pending(pending)),
    });
    let protected = Router::new()
        .route("/api/session", get(restore))
        .route("/api/session/logout", post(logout))
        .with_state(session.clone())
        .merge(api)
        .layer(middleware::from_fn_with_state(session.clone(), authorize));
    let public = Router::new()
        .route("/api/session/bootstrap", post(bootstrap))
        .layer(DefaultBodyLimit::max(1024))
        .with_state(session);
    Ok((public.merge(protected), launch))
}
