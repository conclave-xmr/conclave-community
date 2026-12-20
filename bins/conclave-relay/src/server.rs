use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt as _, StreamExt as _};
use nostr::event::{Event, EventId, Kind};
use nostr::filter::{Filter, MatchEventOptions, SingleLetterTag};
use nostr::key::PublicKey;
use nostr::message::{ClientMessage, RelayMessage, SubscriptionId};
use nostr::nips::nip40::Nip40Tag;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::store::{MAX_EVENT_BYTES, Mailbox, RelayError};

/// Default maximum Nostr WebSocket message / frame size (`8 MiB`).
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = MAX_EVENT_BYTES as usize;

/// Default bounded per-connection outbound queue capacity for slow-reader protection.
pub const DEFAULT_OUTBOUND_QUEUE_CAP: usize = 64;

/// Default interval between background NIP-40 expiration pruning passes.
pub const DEFAULT_PRUNE_INTERVAL: Duration = Duration::from_secs(60);

const BROADCAST_CAPACITY: usize = 4096;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const HTTP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const REPLAY_ENQUEUE_TIMEOUT: Duration = Duration::from_secs(2);
const WRITER_CLOSE_TIMEOUT: Duration = Duration::from_millis(200);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_SUBSCRIPTIONS_PER_CONN: usize = 32;
const MAX_FILTERS_PER_REQ: usize = 16;
const MAX_SEEN_IDS_PER_SUB: usize = 16_384;
const MAX_ACTIVE_CONNS: usize = 1024;

/// Configuration options for the `conclave-relay` WebSocket and NIP-11 server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayServerConfig {
    /// Maximum incoming WebSocket message/frame size and advertised NIP-11 `max_message_length`.
    pub max_message_bytes: usize,
    /// Bounded outbound queue capacity per WebSocket connection before lagging sockets are closed.
    pub outbound_queue_capacity: usize,
    /// Interval between background NIP-40 `mailbox.prune(...)` sweeps.
    pub prune_interval: Duration,
}

impl Default for RelayServerConfig {
    fn default() -> Self {
        Self {
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            outbound_queue_capacity: DEFAULT_OUTBOUND_QUEUE_CAP,
            prune_interval: DEFAULT_PRUNE_INTERVAL,
        }
    }
}

impl RelayServerConfig {
    /// Creates a [`RelayServerConfig`] with default limits (`8 MiB` messages, `64`-slot queues).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum WebSocket message/frame size in bytes.
    pub fn with_max_message_bytes(mut self, max_message_bytes: usize) -> Self {
        self.max_message_bytes = max_message_bytes;
        self
    }

    /// Sets the per-connection bounded outbound queue capacity.
    pub fn with_outbound_queue_capacity(mut self, capacity: usize) -> Self {
        self.outbound_queue_capacity = capacity;
        self
    }

    /// Sets the periodic NIP-40 expiration pruning interval.
    pub fn with_prune_interval(mut self, interval: Duration) -> Self {
        self.prune_interval = interval;
        self
    }
}

struct ServerState {
    mailbox: Arc<Mailbox>,
    config: RelayServerConfig,
    broadcast_tx: broadcast::Sender<Arc<Event>>,
}

/// Serves NIP-11 metadata and NIP-01/59 WebSocket subscriptions on `listener` until `shutdown` fires.
pub async fn serve(
    listener: TcpListener,
    mailbox: Arc<Mailbox>,
    shutdown: oneshot::Receiver<()>,
) -> Result<(), RelayError> {
    serve_with_config(listener, mailbox, RelayServerConfig::default(), shutdown).await
}

/// Serves NIP-11 metadata and NIP-01/59 WebSocket subscriptions with explicit [`RelayServerConfig`].
pub async fn serve_with_config(
    listener: TcpListener,
    mailbox: Arc<Mailbox>,
    config: RelayServerConfig,
    mut shutdown: oneshot::Receiver<()>,
) -> Result<(), RelayError> {
    if config.max_message_bytes == 0 || config.max_message_bytes as u64 > MAX_EVENT_BYTES {
        return Err(RelayError::InvalidEvent(format!(
            "max_message_bytes must be within 1..={MAX_EVENT_BYTES}"
        )));
    }
    if config.outbound_queue_capacity == 0 {
        return Err(RelayError::InvalidEvent(
            "outbound_queue_capacity must be at least 1".into(),
        ));
    }
    if config.prune_interval.is_zero() {
        return Err(RelayError::InvalidEvent(
            "prune_interval must be greater than zero".into(),
        ));
    }

    let (broadcast_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
    let state = Arc::new(ServerState {
        mailbox: Arc::clone(&mailbox),
        config: config.clone(),
        broadcast_tx,
    });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let conn_permits = Arc::new(Semaphore::new(MAX_ACTIVE_CONNS));

    let prune_mailbox = Arc::clone(&mailbox);
    let mut prune_shutdown_rx = shutdown_rx.clone();
    let prune_interval = config.prune_interval;
    let prune_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(prune_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let mb = Arc::clone(&prune_mailbox);
                    let now = current_unix_secs();
                    let _ = tokio::task::spawn_blocking(move || mb.prune(now)).await;
                }
                changed = prune_shutdown_rx.changed() => {
                    if changed.is_err() || *prune_shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let mut conn_tasks = JoinSet::new();
    let mut accept_err: Option<RelayError> = None;

    loop {
        while let Some(_done) = conn_tasks.try_join_next() {}

        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, _peer)) => {
                        let Ok(permit) = Arc::clone(&conn_permits).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let st = Arc::clone(&state);
                        let rx = shutdown_rx.clone();
                        conn_tasks.spawn(async move {
                            handle_tcp_connection(stream, st, rx, permit).await;
                        });
                    }
                    Err(err) => {
                        if is_transient_accept_error(&err) {
                            continue;
                        }
                        accept_err = Some(RelayError::Io(err));
                        break;
                    }
                }
            }
        }
    }

    let _ = shutdown_tx.send(true);
    prune_task.abort();
    let _ = prune_task.await;

    let drain_res = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
        while conn_tasks.join_next().await.is_some() {}
    })
    .await;
    if drain_res.is_err() {
        conn_tasks.abort_all();
        while conn_tasks.join_next().await.is_some() {}
    }

    match accept_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn is_transient_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    )
}

/// Resolves the bound socket address of `listener` for non-sensitive startup reporting.
pub fn local_addr(listener: &TcpListener) -> Result<SocketAddr, RelayError> {
    Ok(listener.local_addr()?)
}

struct PrefixedStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: TcpStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.offset += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ParsedHttpHead {
    method: String,
    path: String,
    is_ws_upgrade: bool,
    accepts_nostr_json: bool,
}

async fn handle_tcp_connection(
    mut stream: TcpStream,
    state: Arc<ServerState>,
    shutdown_rx: watch::Receiver<bool>,
    _permit: OwnedSemaphorePermit,
) {
    let _ = stream.set_nodelay(true);

    let read_res =
        tokio::time::timeout(HTTP_HANDSHAKE_TIMEOUT, read_http_head(&mut stream)).await;
    let Ok(Ok(Some((head_bytes, head)))) = read_res else {
        return;
    };

    if head.is_ws_upgrade {
        let prefixed = PrefixedStream {
            prefix: head_bytes,
            offset: 0,
            inner: stream,
        };
        let ws_cfg = WebSocketConfig::default()
            .max_message_size(Some(state.config.max_message_bytes))
            .max_frame_size(Some(state.config.max_message_bytes));
        let Ok(ws) = tokio_tungstenite::accept_async_with_config(prefixed, Some(ws_cfg)).await
        else {
            return;
        };
        run_ws_session(ws, state, shutdown_rx).await;
        return;
    }

    serve_http_request(&mut stream, &head, state.config.max_message_bytes).await;
}

async fn read_http_head(
    stream: &mut TcpStream,
) -> Result<Option<(Vec<u8>, ParsedHttpHead)>, std::io::Error> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Ok(None);
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        let allowed = MAX_HTTP_HEADER_BYTES.saturating_sub(buf.len());
        if n > allowed {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let Ok(head_str) = std::str::from_utf8(&buf[..header_end]) else {
        return Ok(None);
    };
    let Some(parsed) = parse_http_head(head_str) else {
        return Ok(None);
    };
    Ok(Some((buf, parsed)))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_head(head_str: &str) -> Option<ParsedHttpHead> {
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next()?;
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next()?.to_ascii_uppercase();
    let raw_target = req_parts.next()?;
    let version = req_parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }

    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut has_upgrade_ws = false;
    let mut has_conn_upgrade = false;
    let mut accepts_nostr_json = false;

    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") && value.eq_ignore_ascii_case("websocket") {
            has_upgrade_ws = true;
        } else if name.eq_ignore_ascii_case("connection")
            && value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        {
            has_conn_upgrade = true;
        } else if name.eq_ignore_ascii_case("accept")
            && value.split(',').any(|media| {
                let media_type = media.split(';').next().unwrap_or("").trim();
                media_type.eq_ignore_ascii_case("application/nostr+json")
            })
        {
            accepts_nostr_json = true;
        }
    }

    Some(ParsedHttpHead {
        method,
        path,
        is_ws_upgrade: has_upgrade_ws && has_conn_upgrade,
        accepts_nostr_json,
    })
}

#[derive(Serialize)]
struct Nip11Document<'a> {
    name: &'a str,
    description: &'a str,
    supported_nips: [u16; 4],
    software: &'a str,
    version: &'a str,
    limitation: Nip11Limitation,
}

#[derive(Serialize)]
struct Nip11Limitation {
    max_message_length: usize,
    max_subscriptions: usize,
    max_filters: usize,
    payment_required: bool,
    auth_required: bool,
}

async fn serve_http_request(
    stream: &mut TcpStream,
    head: &ParsedHttpHead,
    max_message_bytes: usize,
) {
    let response = if head.method != "GET" {
        "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_string()
    } else if head.path != "/" {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
    } else if head.accepts_nostr_json {
        let doc = Nip11Document {
            name: "conclave-relay",
            description: "Minimal NIP-59 gift-wrap mailbox relay for Conclave",
            supported_nips: [1, 11, 40, 59],
            software: "conclave-relay",
            version: env!("CARGO_PKG_VERSION"),
            limitation: Nip11Limitation {
                max_message_length: max_message_bytes,
                max_subscriptions: MAX_SUBSCRIPTIONS_PER_CONN,
                max_filters: MAX_FILTERS_PER_REQ,
                payment_required: false,
                auth_required: false,
            },
        };
        match serde_json::to_string(&doc) {
            Ok(body) => format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
            Err(_) => {
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            }
        }
    } else {
        "HTTP/1.1 426 Upgrade Required\r\nUpgrade: websocket\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_string()
    };

    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

struct BoundedSeenIds {
    set: HashSet<EventId>,
    order: VecDeque<EventId>,
}

impl BoundedSeenIds {
    fn new() -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn insert(&mut self, id: EventId) -> bool {
        if !self.set.insert(id) {
            return false;
        }
        self.order.push_back(id);
        while self.order.len() > MAX_SEEN_IDS_PER_SUB {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        true
    }
}

struct ActiveSubscription {
    filters: Vec<Filter>,
    seen: BoundedSeenIds,
}

impl ActiveSubscription {
    fn matches(&self, event: &Event) -> bool {
        let opts = MatchEventOptions::new().nip50(false);
        self.filters
            .iter()
            .any(|filter| filter.match_event(event, opts))
    }
}

struct ValidatedFilter {
    filter: Filter,
    recipients: Vec<[u8; 32]>,
    since: u64,
}

async fn run_ws_session(
    ws: WebSocketStream<PrefixedStream>,
    state: Arc<ServerState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (outbound_tx, mut outbound_rx) =
        mpsc::channel::<Message>(state.config.outbound_queue_capacity);
    let (abort_tx, mut abort_rx) = oneshot::channel::<()>();

    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut abort_rx => {
                    break;
                }
                maybe_msg = outbound_rx.recv() => {
                    let Some(msg) = maybe_msg else {
                        let _ = tokio::time::timeout(WRITER_CLOSE_TIMEOUT, ws_sink.close()).await;
                        break;
                    };
                    let is_close = matches!(msg, Message::Close(_));
                    if ws_sink.send(msg).await.is_err() {
                        break;
                    }
                    if is_close {
                        break;
                    }
                }
            }
        }
    });

    // Subscribe to live broadcast before handling any REQ so snapshot + live overlap has zero gaps.
    let mut broadcast_rx = state.broadcast_tx.subscribe();
    let mut active_subs: HashMap<SubscriptionId, ActiveSubscription> = HashMap::new();
    let mut abort_writer = false;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            bcast = broadcast_rx.recv() => {
                match bcast {
                    Ok(ev) => {
                        let now = current_unix_secs();
                        if is_event_expired(&ev, now) {
                            continue;
                        }
                        for (sub_id, sub) in &mut active_subs {
                            if sub.matches(&ev) && sub.seen.insert(ev.id) {
                                let json = RelayMessage::event(sub_id.clone(), (*ev).clone()).as_json();
                                if !try_enqueue_text(&outbound_tx, json) {
                                    abort_writer = true;
                                    break;
                                }
                            }
                        }
                        if abort_writer {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        if !active_subs.is_empty() {
                            abort_writer = true;
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        break;
                    }
                }
            }
            ws_item = ws_stream.next() => {
                let Some(frame_res) = ws_item else {
                    break;
                };
                let Ok(msg) = frame_res else {
                    abort_writer = true;
                    break;
                };
                match msg {
                    Message::Close(_) => {
                        let _ = outbound_tx.try_send(Message::Close(None));
                        break;
                    }
                    Message::Ping(payload) => {
                        if outbound_tx.try_send(Message::Pong(payload)).is_err() {
                            abort_writer = true;
                            break;
                        }
                    }
                    Message::Pong(_) => {}
                    Message::Binary(_) | Message::Frame(_) => {
                        if !try_enqueue_relay_msg(
                            &outbound_tx,
                            RelayMessage::notice("unsupported frame type; expected UTF-8 text"),
                        ) {
                            abort_writer = true;
                            break;
                        }
                    }
                    Message::Text(txt) => {
                        if txt.len() > state.config.max_message_bytes {
                            let _ = try_enqueue_relay_msg(
                                &outbound_tx,
                                RelayMessage::notice("message exceeds maximum allowed size"),
                            );
                            abort_writer = true;
                            break;
                        }
                        let ok = handle_client_text(
                            txt.as_str(),
                            &state,
                            &outbound_tx,
                            &mut active_subs,
                        )
                        .await;
                        if !ok {
                            abort_writer = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    if abort_writer {
        let _ = abort_tx.send(());
    }
    drop(outbound_tx);
    let _ = writer_task.await;
}

async fn handle_client_text(
    txt: &str,
    state: &Arc<ServerState>,
    outbound_tx: &mpsc::Sender<Message>,
    active_subs: &mut HashMap<SubscriptionId, ActiveSubscription>,
) -> bool {
    let Ok(client_msg) = ClientMessage::from_json(txt) else {
        return try_enqueue_relay_msg(
            outbound_tx,
            RelayMessage::notice("malformed NIP-01 client message"),
        );
    };

    match client_msg {
        ClientMessage::Event(event) => {
            handle_event_cmd(event.into_owned(), state, outbound_tx).await
        }
        ClientMessage::Req {
            subscription_id,
            filters,
        } => {
            handle_req_cmd(
                subscription_id.into_owned(),
                filters.into_iter().map(|f| f.into_owned()).collect(),
                state,
                outbound_tx,
                active_subs,
            )
            .await
        }
        ClientMessage::Close(sub_id) => {
            active_subs.remove(sub_id.as_ref());
            true
        }
        _ => try_enqueue_relay_msg(
            outbound_tx,
            RelayMessage::notice("unsupported NIP-01 command"),
        ),
    }
}

async fn handle_event_cmd(
    event: Event,
    state: &Arc<ServerState>,
    outbound_tx: &mpsc::Sender<Message>,
) -> bool {
    let event_id = event.id;
    let serialized_len = event.as_json().len();
    if serialized_len > state.config.max_message_bytes {
        return try_enqueue_relay_msg(
            outbound_tx,
            RelayMessage::ok(
                event_id,
                false,
                "invalid: event exceeds configured max_message_length",
            ),
        );
    }

    let now = current_unix_secs();
    let mailbox = Arc::clone(&state.mailbox);
    let event_for_bcast = event.clone();
    let accept_res = tokio::task::spawn_blocking(move || mailbox.accept(event, now)).await;

    let reply = match accept_res {
        Ok(Ok(true)) => {
            let _ = state.broadcast_tx.send(Arc::new(event_for_bcast));
            RelayMessage::ok(event_id, true, "")
        }
        Ok(Ok(false)) => RelayMessage::ok(event_id, true, "duplicate: event already stored"),
        Ok(Err(RelayError::InvalidEvent(reason))) => {
            RelayMessage::ok(event_id, false, format!("invalid: {reason}"))
        }
        Ok(Err(RelayError::OversizedEvent { .. })) => {
            RelayMessage::ok(event_id, false, "invalid: event exceeds storage budget")
        }
        Ok(Err(_)) | Err(_) => {
            RelayMessage::ok(event_id, false, "error: internal storage failure")
        }
    };

    try_enqueue_relay_msg(outbound_tx, reply)
}

async fn handle_req_cmd(
    sub_id: SubscriptionId,
    filters: Vec<Filter>,
    state: &Arc<ServerState>,
    outbound_tx: &mpsc::Sender<Message>,
    active_subs: &mut HashMap<SubscriptionId, ActiveSubscription>,
) -> bool {
    if filters.is_empty() || filters.len() > MAX_FILTERS_PER_REQ {
        return try_enqueue_relay_msg(
            outbound_tx,
            RelayMessage::notice(format!(
                "invalid REQ: filter count must be within 1..={MAX_FILTERS_PER_REQ}"
            )),
        );
    }

    if !active_subs.contains_key(&sub_id) && active_subs.len() >= MAX_SUBSCRIPTIONS_PER_CONN {
        return try_enqueue_relay_msg(
            outbound_tx,
            RelayMessage::closed(sub_id, "restricted: too many active subscriptions"),
        );
    }

    let validated = match validate_filters(&filters) {
        Ok(v) => v,
        Err(reason) => {
            return try_enqueue_relay_msg(
                outbound_tx,
                RelayMessage::closed(sub_id, format!("invalid: {reason}")),
            );
        }
    };

    let mailbox = Arc::clone(&state.mailbox);
    let now = current_unix_secs();
    let snapshot_res =
        tokio::task::spawn_blocking(move || query_snapshot(&mailbox, &validated, now)).await;

    let snapshot = match snapshot_res {
        Ok(Ok(events)) => events,
        Ok(Err(_)) | Err(_) => {
            return try_enqueue_relay_msg(
                outbound_tx,
                RelayMessage::closed(sub_id, "error: failed to query mailbox"),
            );
        }
    };

    let mut seen = BoundedSeenIds::new();
    for ev in snapshot {
        if !seen.insert(ev.id) {
            continue;
        }
        let json = RelayMessage::event(sub_id.clone(), ev).as_json();
        if !enqueue_replay_text(outbound_tx, json).await {
            return false;
        }
    }

    let eose_json = RelayMessage::eose(sub_id.clone()).as_json();
    if !enqueue_replay_text(outbound_tx, eose_json).await {
        return false;
    }

    active_subs.insert(sub_id, ActiveSubscription { filters, seen });
    true
}

fn validate_filters(filters: &[Filter]) -> Result<Vec<ValidatedFilter>, String> {
    let mut out = Vec::with_capacity(filters.len());
    for filter in filters {
        if filter.search.is_some() {
            return Err("NIP-50 search is unsupported on gift-wrap mailbox relays".into());
        }
        let Some(p_values) = filter.generic_tags.get(&SingleLetterTag::LOWERCASE_P) else {
            return Err("REQ filter must include at least one #p recipient pubkey".into());
        };
        if p_values.is_empty() {
            return Err("REQ #p filter must not be empty".into());
        }
        let mut recipients = Vec::with_capacity(p_values.len());
        for hex_pk in p_values {
            if hex_pk.len() != 64 {
                return Err("REQ #p pubkey must be 32-byte hex".into());
            }
            let pk = PublicKey::from_hex(hex_pk)
                .map_err(|_| "REQ #p pubkey is not valid hex".to_string())?;
            pk.xonly()
                .map_err(|_| "REQ #p pubkey is not a valid secp256k1 x-only key".to_string())?;
            recipients.push(pk.to_bytes());
        }
        let since = filter.since.map(|t| t.as_secs()).unwrap_or(0);
        out.push(ValidatedFilter {
            filter: filter.clone(),
            recipients,
            since,
        });
    }
    Ok(out)
}

fn query_snapshot(
    mailbox: &Mailbox,
    validated: &[ValidatedFilter],
    now: u64,
) -> Result<Vec<Event>, RelayError> {
    let opts = MatchEventOptions::new().nip50(false);
    let mut combined = Vec::new();
    let mut seen_ids = HashSet::new();

    for vf in validated {
        let allows_giftwrap = vf
            .filter
            .kinds
            .as_ref()
            .is_none_or(|kinds| kinds.is_empty() || kinds.contains(&Kind::GiftWrap));
        if !allows_giftwrap {
            continue;
        }
        if vf.filter.limit == Some(0) {
            continue;
        }

        let mut per_filter = Vec::new();
        for &recipient in &vf.recipients {
            let events = mailbox.query(recipient, vf.since, now)?;
            for ev in events {
                if vf.filter.match_event(&ev, opts) {
                    per_filter.push(ev);
                }
            }
        }

        if vf.recipients.len() > 1 {
            per_filter.sort_by_key(|ev| ev.created_at);
        }

        if let Some(limit) = vf.filter.limit {
            if per_filter.len() > limit {
                let start = per_filter.len() - limit;
                per_filter.drain(..start);
            }
        }

        for ev in per_filter {
            if seen_ids.insert(ev.id) {
                combined.push(ev);
            }
        }
    }

    Ok(combined)
}

fn is_event_expired(event: &Event, now: u64) -> bool {
    for tag in event.tags.iter() {
        if tag.kind() == "expiration" {
            if let Ok(Nip40Tag::Expiration(ts)) = Nip40Tag::try_from(tag) {
                if ts.as_secs() <= now {
                    return true;
                }
            }
        }
    }
    false
}

fn try_enqueue_relay_msg(outbound_tx: &mpsc::Sender<Message>, msg: RelayMessage<'_>) -> bool {
    try_enqueue_text(outbound_tx, msg.as_json())
}

fn try_enqueue_text(outbound_tx: &mpsc::Sender<Message>, json: String) -> bool {
    match outbound_tx.try_send(Message::Text(json.into())) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => false,
    }
}

async fn enqueue_replay_text(outbound_tx: &mpsc::Sender<Message>, json: String) -> bool {
    matches!(
        tokio::time::timeout(
            REPLAY_ENQUEUE_TIMEOUT,
            outbound_tx.send(Message::Text(json.into())),
        )
        .await,
        Ok(Ok(()))
    )
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
