//! One bounded CVMSG transfer per authenticated local connection. The connection
//! owns the token, offset and staging buffer. There is no resumable session table.
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use conclave_airgap::cvmsg::MAX_BINARY_BYTES;
use conclave_core::types::VaultId;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::net::UnixStream;
use tokio::time::timeout;

use crate::AppError;
use crate::ipc::{
    self, ErrorCategory, IPC_PROTOCOL_VERSION, IpcError, IpcRequestEnvelope, Request,
};

type Id = [u8; 32];
const CHUNK: usize = 128 * 1024;
pub(crate) const IDLE: Duration = Duration::from_secs(60);

pub use conclave_store::store::ImportReport;

#[derive(PartialEq, Eq, Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Direction {
    Import,
    Export,
}

#[derive(PartialEq, Eq, Serialize, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
struct Token {
    id: Id,
    vault_id: VaultId,
    direction: Direction,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Step {
    Read {
        token: Token,
        offset: usize,
    },
    Write {
        token: Token,
        offset: usize,
        data: Vec<u8>,
    },
    Finish {
        token: Token,
        offset: usize,
    },
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    version: u16,
    response: Reply,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Reply {
    Ready { token: Token, total: usize },
    Data { data: Vec<u8> },
    Accepted,
    Exported,
    Imported(ImportReport),
    Error(IpcError),
}

fn invalid() -> AppError {
    AppError::InvalidInput("invalid transfer session, offset or length".into())
}

pub(crate) fn validate_total(total: usize) -> Result<(), AppError> {
    if !(1..=MAX_BINARY_BYTES).contains(&total) {
        return Err(AppError::InvalidInput(
            "expected 1 byte to 8 MiB of binary CVMSG".into(),
        ));
    }
    Ok(())
}

pub(crate) fn authenticate(s: &UnixStream, root: &Path) -> Result<(), AppError> {
    if s.peer_cred()?.uid() != std::fs::metadata(root)?.uid() {
        return Err(AppError::Protocol("unexpected local peer".into()));
    }
    Ok(())
}

async fn send(s: &mut UnixStream, value: &impl Serialize) -> Result<(), AppError> {
    let bytes = serde_json::to_vec(value).map_err(|_| invalid())?;
    timeout(IDLE, ipc::write_frame(s, &bytes))
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

async fn receive<T: DeserializeOwned>(s: &mut UnixStream) -> Result<T, AppError> {
    let bytes = timeout(IDLE, ipc::read_frame(s))
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
        .map_err(ipc::FrameReadError::into_app_error)?;
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}

async fn reply(s: &mut UnixStream, response: Reply) -> Result<(), AppError> {
    send(
        s,
        &Envelope {
            version: IPC_PROTOCOL_VERSION,
            response,
        },
    )
    .await
}

/// Return a complete upload only after a matching Finish. Exports always
/// leave custody unchanged, including on disconnect before the final reply.
pub(crate) async fn stream(
    s: &mut UnixStream,
    vault_id: VaultId,
    total: usize,
    export: Option<Vec<u8>>,
) -> Result<Option<Vec<u8>>, AppError> {
    validate_total(total)?;
    let direction = if export.is_some() {
        Direction::Export
    } else {
        Direction::Import
    };
    let mut data = export.unwrap_or_default();
    let mut id = [0; 32];
    OsRng.fill_bytes(&mut id);
    let token = Token {
        id,
        vault_id,
        direction,
    };
    reply(s, Reply::Ready { token, total }).await?;
    let mut offset = 0;
    loop {
        let response = match receive(s).await? {
            Step::Write {
                token: t,
                offset: o,
                data: chunk,
            } if t == token
                && o == offset
                && direction == Direction::Import
                && (1..=CHUNK.min(total - offset)).contains(&chunk.len()) =>
            {
                data.extend_from_slice(&chunk);
                offset = data.len();
                Reply::Accepted
            }
            Step::Read {
                token: t,
                offset: o,
            } if t == token && o == offset && direction == Direction::Export && offset < total => {
                let end = (offset + CHUNK).min(total);
                let chunk = data[offset..end].to_vec();
                offset = end;
                Reply::Data { data: chunk }
            }
            Step::Finish {
                token: t,
                offset: o,
            } if t == token && o == offset && offset == total => {
                return Ok((direction == Direction::Import).then_some(data));
            }
            _ => return Err(invalid()),
        };
        reply(s, response).await?;
    }
}

pub(crate) async fn complete(
    s: &mut UnixStream,
    result: Option<ImportReport>,
) -> Result<(), AppError> {
    reply(s, result.map_or(Reply::Exported, Reply::Imported)).await
}

pub(crate) fn app_error(e: IpcError) -> AppError {
    match e.category {
        ErrorCategory::InvalidInput => AppError::InvalidInput(e.message),
        ErrorCategory::PreconditionNotReady => AppError::InvalidState(e.message),
        ErrorCategory::SecurityVerification => AppError::Protocol(e.message),
        ErrorCategory::Operational => AppError::Io(std::io::Error::other(e.message)),
        ErrorCategory::NetworkTorUnreachable => {
            AppError::Transport(conclave_transport::traits::TransportError::ConnectionClosed)
        }
    }
}

async fn exchange(s: &mut UnixStream, value: &impl Serialize) -> Result<Reply, AppError> {
    send(s, value).await?;
    let Envelope { version, response } = receive(s).await?;
    if version != IPC_PROTOCOL_VERSION {
        return Err(invalid());
    }
    match response {
        Reply::Error(e) => Err(app_error(e)),
        reply => Ok(reply),
    }
}

async fn begin(
    root: &Path,
    vault: VaultId,
    direction: Direction,
    command: Request,
) -> Result<(UnixStream, Token, usize), AppError> {
    let path = ipc::socket_path(root);
    ipc::validate_client_socket_path(&path)?;
    let mut s = UnixStream::connect(path).await?;
    authenticate(&s, root)?;
    let request = IpcRequestEnvelope {
        version: IPC_PROTOCOL_VERSION,
        command,
    };
    let Reply::Ready { token, total } = exchange(&mut s, &request).await? else {
        return Err(invalid());
    };
    if token.direction != direction || token.vault_id != vault {
        return Err(invalid());
    }
    validate_total(total)?;
    Ok((s, token, total))
}

/// Download one stable batch for a peer's signing key.
pub async fn export_bundle(root: &Path, vault: VaultId, peer: Id) -> Result<Vec<u8>, AppError> {
    let (mut s, token, total) = begin(
        root,
        vault,
        Direction::Export,
        Request::BeginExport {
            vault_id: vault,
            peer,
        },
    )
    .await?;
    let mut data = Vec::with_capacity(total);
    while data.len() < total {
        let offset = data.len();
        let Reply::Data { data: chunk } = exchange(&mut s, &Step::Read { token, offset }).await?
        else {
            return Err(invalid());
        };
        if !(1..=CHUNK.min(total - offset)).contains(&chunk.len()) {
            return Err(invalid());
        }
        data.extend(chunk);
    }
    if !matches!(
        exchange(
            &mut s,
            &Step::Finish {
                token,
                offset: total
            }
        )
        .await?,
        Reply::Exported
    ) {
        return Err(invalid());
    }
    Ok(data)
}

/// Upload a binary bundle. File paths and armor stay on the client.
pub async fn import_bundle(
    root: &Path,
    vault: VaultId,
    data: &[u8],
) -> Result<ImportReport, AppError> {
    validate_total(data.len())?;
    let (mut s, token, total) = begin(
        root,
        vault,
        Direction::Import,
        Request::BeginImport {
            vault_id: vault,
            total: data.len(),
        },
    )
    .await?;
    if total != data.len() {
        return Err(invalid());
    }
    for (i, chunk) in data.chunks(CHUNK).enumerate() {
        let step = Step::Write {
            token,
            offset: i * CHUNK,
            data: chunk.to_vec(),
        };
        if !matches!(exchange(&mut s, &step).await?, Reply::Accepted) {
            return Err(invalid());
        }
    }
    match exchange(
        &mut s,
        &Step::Finish {
            token,
            offset: total,
        },
    )
    .await?
    {
        Reply::Imported(report) => Ok(report),
        _ => Err(invalid()),
    }
}
