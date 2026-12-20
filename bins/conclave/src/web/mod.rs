//! IPv4-only embedded console and authenticated daemon bridge.
mod airgap;
mod audit;
mod dto;
mod session;
mod spend;
mod vaults;

/// Production daemon routes. Pass to bind to apply the session boundary.
pub fn api(root: &Path) -> Router {
    vaults::routes(root)
        .merge(audit::routes(root))
        .merge(spend::routes(root))
        .merge(airgap::routes(root))
}

use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use rust_embed::RustEmbed;
use std::{
    future::Future,
    io,
    net::Ipv4Addr,
    path::Path,
    process::{Command, Stdio},
};
use tokio::{
    net::TcpListener,
    sync::oneshot,
    time::{Duration, sleep},
};

use crate::{AppError, Config, daemon, ipc};

const CSP: &str = "default-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data: blob:; font-src 'self'; frame-ancestors 'none'";

#[derive(RustEmbed)]
#[folder = "../../web/dist/"]
struct Assets;

async fn asset(uri: Uri) -> Result<impl IntoResponse, StatusCode> {
    let path = match uri.path() {
        "/" | "/index.html" => "index.html",
        p if p.starts_with("/assets/") => &p[1..],
        _ => return Err(StatusCode::NOT_FOUND),
    };
    let mime = match path.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") if path == "index.html" => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("woff2") => "font/woff2",
        Some("png") => "image/png",
        _ => return Err(StatusCode::NOT_FOUND),
    };
    let file = Assets::get(path).ok_or(StatusCode::NOT_FOUND)?;
    Ok(([(header::CONTENT_TYPE, mime)], file.data))
}

fn mutation(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD)
}

fn local(req: &Request, port: u16) -> bool {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let Some(host) = hosts.next().and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if hosts.next().is_some()
        || (host != format!("127.0.0.1:{port}") && host != format!("localhost:{port}"))
        || req.uri().authority().is_some()
    {
        return false;
    }
    let mut origins = req.headers().get_all(header::ORIGIN).iter();
    match origins.next() {
        Some(origin) => origin == format!("http://{host}").as_str() && origins.next().is_none(),
        None => !mutation(req.method()),
    }
}

async fn protect(State(port): State<u16>, req: Request, next: Next) -> Response {
    let mut response = if local(&req, port) {
        next.run(req).await
    } else {
        StatusCode::FORBIDDEN.into_response()
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Wrap every application endpoint with session and CSRF checks.
pub async fn bind(root: &Path, port: u16, api: Router) -> io::Result<(TcpListener, Router)> {
    let (listener, app, _) = prepare(root, port, api).await?;
    Ok((listener, app))
}

async fn prepare(root: &Path, port: u16, api: Router) -> io::Result<(TcpListener, Router, String)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let port = listener.local_addr()?.port();
    let (routes, token) = session::routes(root, port, api)?;
    let app = routes
        .fallback_service(get(asset))
        .layer(middleware::from_fn_with_state(port, protect));
    Ok((listener, app, token))
}

async fn attached(root: &Path) -> bool {
    matches!(
        ipc::request(root, ipc::Request::Ping).await,
        Ok(ipc::Response::Pong(_))
    )
}

pub(crate) async fn run(
    config: &Config,
    shutdown: impl Future<Output = ()>,
) -> Result<(), AppError> {
    let root = config.ensure_data_dir()?;
    if attached(root).await {
        return serve(config, shutdown).await;
    }

    // Own an in-process daemon only when no existing daemon is available.
    let (stop, rx) = oneshot::channel();
    let owner = daemon::serve(config.clone(), rx);
    tokio::pin!(owner);
    let ui = async {
        while !attached(root).await {
            sleep(Duration::from_millis(25)).await;
        }
        serve(config, shutdown).await
    };
    tokio::select! {
        result=&mut owner=>result,
        result=ui=>{
            let _=stop.send(());
            owner.await?;
            result
        }
    }
}

async fn serve(config: &Config, shutdown: impl Future<Output = ()>) -> Result<(), AppError> {
    let root = &config.general.data_dir;
    let (listener, app, token) = prepare(root, config.ui.listen_addr.port(), api(root)).await?;
    let addr = listener.local_addr()?;
    eprintln!("http://{addr}/#token=<contents of ui_session.token in the data directory>");
    if config.ui.open_browser {
        let program = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };

        let launch = Command::new(program)
            .arg(format!("http://{addr}/#token={token}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        match launch {
            Ok(mut child) => {
                std::thread::spawn(move || {
                    if !child.wait().is_ok_and(|s| s.success()) {
                        eprintln!("Unable to open browser");
                    }
                });
            }
            Err(_) => eprintln!("Unable to open browser"),
        }
    }
    tokio::select! {
        result=axum::serve(listener,app).into_future()=>result?,
        _=shutdown=>{}
    }
    Ok(())
}
