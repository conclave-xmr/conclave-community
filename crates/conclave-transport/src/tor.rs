use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream, client_async_tls_with_config};
use url::{Host, Url};

use crate::discovery::{RelayLimits, fetch_relay_limits};
use crate::traits::TransportError;

/// Default Tor daemon SOCKS5h proxy endpoint (`socks5h://127.0.0.1:9050`).
pub const DEFAULT_TOR_PROXY_URL: &str = "socks5h://127.0.0.1:9050";

/// Tor Browser SOCKS5h proxy endpoint (`socks5h://127.0.0.1:9150`).
pub const TOR_BROWSER_PROXY_URL: &str = "socks5h://127.0.0.1:9150";

/// Fixed SOCKS5 authentication username used for Tor stream isolation (`IsolateSOCKSAuth`).
pub const SOCKS5_AUTH_USERNAME: &str = "conclave";

/// Default timeout for establishing a SOCKS5h / TCP connection.
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Default timeout for WebSocket upgrade / NIP-11 HTTP discovery exchanges.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Routing mode controlling Tor SOCKS5h enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TorMode {
    /// Fail closed if the Tor SOCKS5h proxy is unreachable or rejects authentication.
    #[default]
    Required,
    /// Try Tor SOCKS5h first; fall back to direct TCP only for non-`.onion` clearnet endpoints.
    Preferred,
    /// Direct TCP connections only (restricted to isolated local tests; `.onion` is still rejected).
    Disabled,
}

/// Observable Tor transport reachability status surfaced to callers and UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportStatus {
    /// Dialer is configured and ready; no Tor dial has completed yet.
    #[default]
    Ready,
    /// Most recent routed dial succeeded.
    Online,
    /// Tor SOCKS5h proxy was unreachable or rejected authentication (fail-closed).
    OfflineTorUnreachable,
}

impl TransportStatus {
    /// Returns `true` when Tor is currently unreachable.
    pub fn is_offline(&self) -> bool {
        matches!(self, Self::OfflineTorUnreachable)
    }

    fn as_u8(self) -> u8 {
        match self {
            Self::Ready => 0,
            Self::Online => 1,
            Self::OfflineTorUnreachable => 2,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Online,
            2 => Self::OfflineTorUnreachable,
            _ => Self::Ready,
        }
    }
}

impl fmt::Display for TransportStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ready => f.write_str("ready"),
            Self::Online => f.write_str("online"),
            Self::OfflineTorUnreachable => f.write_str("offline (Tor unreachable)"),
        }
    }
}

/// Per-vault Tor routing policy specifying mode, SOCKS5h proxy URL, and stream-isolation tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePolicy {
    pub mode: TorMode,
    pub socks5_proxy: Url,
    pub vault_tag: String,
}

impl Default for RoutePolicy {
    fn default() -> Self {
        Self {
            mode: TorMode::Required,
            socks5_proxy: default_proxy_url(),
            vault_tag: "default".to_string(),
        }
    }
}

impl RoutePolicy {
    /// Builds and validates a [`RoutePolicy`].
    pub fn new(
        mode: TorMode,
        socks5_proxy: Url,
        vault_tag: impl Into<String>,
    ) -> Result<Self, TransportError> {
        let policy = Self {
            mode,
            socks5_proxy,
            vault_tag: vault_tag.into(),
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Creates a fail-closed [`TorMode::Required`] policy using the default `127.0.0.1:9050` proxy.
    pub fn required(vault_tag: impl Into<String>) -> Result<Self, TransportError> {
        Self::new(TorMode::Required, default_proxy_url(), vault_tag)
    }

    /// Creates a fail-closed [`TorMode::Required`] policy with an explicit SOCKS5h proxy URL.
    pub fn required_with_proxy(
        socks5_proxy: Url,
        vault_tag: impl Into<String>,
    ) -> Result<Self, TransportError> {
        Self::new(TorMode::Required, socks5_proxy, vault_tag)
    }

    /// Creates a fail-closed [`TorMode::Required`] policy targeting Tor Browser's `127.0.0.1:9150`.
    pub fn tor_browser(vault_tag: impl Into<String>) -> Result<Self, TransportError> {
        let proxy = Url::parse(TOR_BROWSER_PROXY_URL).map_err(|e| {
            TransportError::Other(format!("invalid Tor Browser proxy URL constant: {e}"))
        })?;
        Self::new(TorMode::Required, proxy, vault_tag)
    }

    /// Creates a [`TorMode::Preferred`] policy (clearnet direct fallback only; `.onion` still fails closed).
    pub fn preferred(
        socks5_proxy: Url,
        vault_tag: impl Into<String>,
    ) -> Result<Self, TransportError> {
        Self::new(TorMode::Preferred, socks5_proxy, vault_tag)
    }

    /// Creates a [`TorMode::Disabled`] policy for isolated local tests.
    pub fn disabled() -> Self {
        Self {
            mode: TorMode::Disabled,
            socks5_proxy: default_proxy_url(),
            vault_tag: "disabled".to_string(),
        }
    }

    /// Validates proxy scheme, literal proxy address (zero local DNS), and RFC 1929 vault tag bounds.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.mode != TorMode::Disabled {
            parse_proxy_socket_addr(&self.socks5_proxy)?;
            if self.vault_tag.is_empty() || self.vault_tag.len() > 255 {
                return Err(TransportError::TorUnreachable(
                    "vault_tag must be 1..=255 UTF-8 bytes for SOCKS5 stream isolation".into(),
                ));
            }
        }
        Ok(())
    }

    /// Constructs a [`TorDialer`] enforcing this policy with WebPKI root CAs.
    pub fn dialer(&self) -> Result<TorDialer, TransportError> {
        TorDialer::new(self.clone())
    }
}

/// Authenticated WebSocket connection to a Nostr relay established through [`TorDialer`].
pub struct RelaySocket {
    inner: WebSocketStream<MaybeTlsStream<TcpStream>>,
    relay: Url,
}

impl fmt::Debug for RelaySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySocket")
            .field("relay", &self.relay.as_str())
            .finish_non_exhaustive()
    }
}

impl RelaySocket {
    /// Returns the relay URL associated with this socket.
    pub fn relay(&self) -> &Url {
        &self.relay
    }

    /// Sends a UTF-8 text WebSocket frame to the relay.
    pub async fn send_text(&mut self, text: impl Into<String>) -> Result<(), TransportError> {
        self.send(Message::Text(text.into().into())).await
    }

    /// Receives the next UTF-8 text frame, skipping ping/pong control frames and returning `None` on close.
    pub async fn recv_text(&mut self) -> Result<Option<String>, TransportError> {
        while let Some(msg) = self.recv().await? {
            match msg {
                Message::Text(txt) => return Ok(Some(txt.to_string())),
                Message::Close(_) => return Ok(None),
                Message::Ping(_) | Message::Pong(_) => continue,
                Message::Binary(_) | Message::Frame(_) => {
                    return Err(TransportError::Relay(
                        "unexpected non-text WebSocket frame from Nostr relay".into(),
                    ));
                }
            }
        }
        Ok(None)
    }

    /// Sends a raw WebSocket [`Message`].
    pub async fn send(&mut self, msg: Message) -> Result<(), TransportError> {
        self.inner
            .send(msg)
            .await
            .map_err(|e| TransportError::Relay(format!("WebSocket send error: {e}")))
    }

    /// Receives the next raw WebSocket [`Message`], returning `None` when the stream ends.
    pub async fn recv(&mut self) -> Result<Option<Message>, TransportError> {
        match self.inner.next().await {
            Some(Ok(msg)) => Ok(Some(msg)),
            Some(Err(e)) => Err(TransportError::Relay(format!("WebSocket recv error: {e}"))),
            None => Ok(None),
        }
    }

    /// Gracefully closes the WebSocket connection.
    pub async fn close(&mut self) -> Result<(), TransportError> {
        self.inner
            .close(None)
            .await
            .map_err(|e| TransportError::Relay(format!("WebSocket close error: {e}")))
    }

    /// Unwraps the underlying `tokio-tungstenite` [`WebSocketStream`].
    pub fn into_inner(self) -> WebSocketStream<MaybeTlsStream<TcpStream>> {
        self.inner
    }
}

/// Shared Tor SOCKS5h dialer used for both WebSocket relay connections and NIP-11 HTTP discovery.
#[derive(Clone)]
pub struct TorDialer {
    policy: RoutePolicy,
    status: Arc<AtomicU8>,
    tls_config: Arc<rustls::ClientConfig>,
    dial_timeout: Duration,
    request_timeout: Duration,
}

impl fmt::Debug for TorDialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TorDialer")
            .field("policy", &self.policy)
            .field("status", &self.status())
            .field("dial_timeout", &self.dial_timeout)
            .field("request_timeout", &self.request_timeout)
            .finish_non_exhaustive()
    }
}

impl TorDialer {
    /// Creates a [`TorDialer`] enforcing `policy` with standard WebPKI root certificates.
    pub fn new(policy: RoutePolicy) -> Result<Self, TransportError> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_root_certs(policy, roots)
    }

    /// Creates a [`TorDialer`] enforcing `policy` with a caller-supplied TLS [`RootCertStore`].
    pub fn with_root_certs(
        policy: RoutePolicy,
        roots: RootCertStore,
    ) -> Result<Self, TransportError> {
        policy.validate()?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| TransportError::Other(format!("failed to configure TLS versions: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        Ok(Self {
            policy,
            status: Arc::new(AtomicU8::new(TransportStatus::Ready.as_u8())),
            tls_config: Arc::new(tls_config),
            dial_timeout: DEFAULT_DIAL_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        })
    }

    /// Returns the active [`RoutePolicy`].
    pub fn policy(&self) -> &RoutePolicy {
        &self.policy
    }

    /// Returns the most recently observed [`TransportStatus`].
    pub fn status(&self) -> TransportStatus {
        TransportStatus::from_u8(self.status.load(Ordering::Acquire))
    }

    /// Connects to a `ws://` or `wss://` relay through the shared Tor SOCKS5h dialer.
    ///
    /// TLS server names are validated for `wss://`, and HTTP redirects are never followed.
    pub async fn connect(&self, relay: &Url) -> Result<RelaySocket, TransportError> {
        match relay.scheme() {
            "ws" | "wss" => {}
            other => {
                return Err(TransportError::Relay(format!(
                    "unsupported WebSocket relay scheme '{other}'"
                )));
            }
        }

        let tcp = self.dial_tcp(relay).await?;
        let connector = Connector::Rustls(Arc::clone(&self.tls_config));
        let handshake = client_async_tls_with_config(relay.as_str(), tcp, None, Some(connector));
        let (ws, _response) = tokio::time::timeout(self.request_timeout, handshake)
            .await
            .map_err(|_| {
                TransportError::Relay(format!(
                    "WebSocket handshake timed out for relay {}",
                    relay.as_str()
                ))
            })?
            .map_err(|e| TransportError::Relay(format!("WebSocket handshake failed: {e}")))?;

        Ok(RelaySocket {
            inner: ws,
            relay: relay.clone(),
        })
    }

    /// Queries NIP-11 relay limits over `http://` or `https://` using the exact same Tor dialer.
    pub async fn limits(&self, relay: &Url) -> Result<RelayLimits, TransportError> {
        fetch_relay_limits(self, relay).await
    }

    pub(crate) fn tls_connector(&self) -> TlsConnector {
        TlsConnector::from(Arc::clone(&self.tls_config))
    }

    pub(crate) fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Single shared TCP dialer used by both WebSocket connections and NIP-11 discovery.
    pub(crate) async fn dial_tcp(&self, target: &Url) -> Result<TcpStream, TransportError> {
        let (host, port) = extract_host_and_port(target)?;
        let is_onion = is_onion_url(target);

        match self.policy.mode {
            TorMode::Disabled => {
                if is_onion {
                    return Err(TransportError::TorUnreachable(
                        "cannot reach .onion endpoint with Tor disabled".into(),
                    ));
                }
                self.dial_direct(&host, port).await
            }
            TorMode::Required => match self.dial_socks5h(&host, port).await {
                Ok(stream) => {
                    self.set_status(TransportStatus::Online);
                    Ok(stream)
                }
                Err(err) => {
                    if matches!(err, TransportError::TorUnreachable(_)) {
                        self.set_status(TransportStatus::OfflineTorUnreachable);
                    }
                    Err(err)
                }
            },
            TorMode::Preferred => match self.dial_socks5h(&host, port).await {
                Ok(stream) => {
                    self.set_status(TransportStatus::Online);
                    Ok(stream)
                }
                Err(err) => {
                    if matches!(err, TransportError::TorUnreachable(_)) {
                        self.set_status(TransportStatus::OfflineTorUnreachable);
                    }
                    if is_onion {
                        return Err(err);
                    }
                    if matches!(err, TransportError::TorUnreachable(_)) {
                        self.dial_direct(&host, port).await
                    } else {
                        Err(err)
                    }
                }
            },
        }
    }

    async fn dial_socks5h(
        &self,
        host: &Host<String>,
        port: u16,
    ) -> Result<TcpStream, TransportError> {
        let proxy_addr = parse_proxy_socket_addr(&self.policy.socks5_proxy)?;
        let fut = socks5h_handshake(proxy_addr, host, port, SOCKS5_AUTH_USERNAME, &self.policy.vault_tag);
        tokio::time::timeout(self.dial_timeout, fut)
            .await
            .map_err(|_| {
                TransportError::TorUnreachable(format!(
                    "Tor SOCKS5h proxy at {proxy_addr} timed out"
                ))
            })?
    }

    async fn dial_direct(
        &self,
        host: &Host<String>,
        port: u16,
    ) -> Result<TcpStream, TransportError> {
        let fut = async {
            match host {
                Host::Domain(domain) => TcpStream::connect((domain.as_str(), port)).await,
                Host::Ipv4(ip) => TcpStream::connect(SocketAddr::new(IpAddr::V4(*ip), port)).await,
                Host::Ipv6(ip) => TcpStream::connect(SocketAddr::new(IpAddr::V6(*ip), port)).await,
            }
        };
        tokio::time::timeout(self.dial_timeout, fut)
            .await
            .map_err(|_| TransportError::Relay("direct TCP connection timed out".into()))?
            .map_err(TransportError::Io)
    }

    fn set_status(&self, status: TransportStatus) {
        self.status.store(status.as_u8(), Ordering::Release);
    }
}

/// Returns `true` when `url` targets a Tor `.onion` hidden service.
pub fn is_onion_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => {
            let trimmed = domain.trim_end_matches('.');
            trimmed.eq_ignore_ascii_case("onion")
                || trimmed.to_ascii_lowercase().ends_with(".onion")
        }
        _ => false,
    }
}

pub(crate) fn extract_host_and_port(url: &Url) -> Result<(Host<String>, u16), TransportError> {
    let host = url
        .host()
        .ok_or_else(|| TransportError::Relay(format!("relay URL missing host: {url}")))?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| TransportError::Relay(format!("relay URL missing port: {url}")))?;
    Ok((host, port))
}

pub(crate) fn server_name_for_url(url: &Url) -> Result<ServerName<'static>, TransportError> {
    match url.host() {
        Some(Host::Domain(domain)) => ServerName::try_from(domain.to_owned()).map_err(|_| {
            TransportError::Relay(format!("invalid TLS DNS server name '{domain}'"))
        }),
        Some(Host::Ipv4(ip)) => Ok(ServerName::IpAddress(ip.into())),
        Some(Host::Ipv6(ip)) => Ok(ServerName::IpAddress(ip.into())),
        None => Err(TransportError::Relay(format!(
            "missing host for TLS server name validation: {url}"
        ))),
    }
}

fn parse_proxy_socket_addr(proxy: &Url) -> Result<SocketAddr, TransportError> {
    if proxy.scheme() != "socks5h" {
        return Err(TransportError::TorUnreachable(format!(
            "Tor proxy must use socks5h:// scheme for remote DNS, got '{}'",
            proxy.scheme()
        )));
    }
    let port = proxy
        .port()
        .ok_or_else(|| TransportError::TorUnreachable("Tor SOCKS5h proxy URL missing port".into()))?;
    let ip = match proxy.host() {
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip),
        Some(Host::Domain(d)) => {
            if d.eq_ignore_ascii_case("localhost") {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                let stripped = d.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(d);
                stripped.parse::<IpAddr>().map_err(|_| {
                    TransportError::TorUnreachable(
                        "Tor SOCKS5h proxy host must be a literal IP address or localhost".into(),
                    )
                })?
            }
        }
        None => {
            return Err(TransportError::TorUnreachable(
                "Tor SOCKS5h proxy URL missing host".into(),
            ));
        }
    };
    Ok(SocketAddr::new(ip, port))
}

async fn socks5h_handshake(
    proxy_addr: SocketAddr,
    host: &Host<String>,
    port: u16,
    username: &str,
    password: &str,
) -> Result<TcpStream, TransportError> {
    let username_bytes = username.as_bytes();
    let password_bytes = password.as_bytes();
    let ulen = u8::try_from(username_bytes.len()).map_err(|_| {
        TransportError::TorUnreachable("SOCKS5h username exceeds 255 bytes".into())
    })?;
    let plen = u8::try_from(password_bytes.len()).map_err(|_| {
        TransportError::TorUnreachable("SOCKS5h password exceeds 255 bytes".into())
    })?;
    if ulen == 0 || plen == 0 {
        return Err(TransportError::TorUnreachable(
            "SOCKS5h username and password must be non-empty".into(),
        ));
    }

    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| socks_io_err("Tor SOCKS5h proxy unreachable", e))?;

    // RFC 1928 method negotiation: offer ONLY username/password authentication (0x02).
    stream
        .write_all(&[0x05, 0x01, 0x02])
        .await
        .map_err(|e| socks_io_err("failed sending SOCKS5h method greeting", e))?;

    let mut method_reply = [0u8; 2];
    stream
        .read_exact(&mut method_reply)
        .await
        .map_err(|e| socks_io_err("failed reading SOCKS5h method selection", e))?;
    if method_reply[0] != 0x05 {
        return Err(TransportError::TorUnreachable(format!(
            "invalid SOCKS5h method reply version 0x{:02x}",
            method_reply[0]
        )));
    }
    if method_reply[1] != 0x02 {
        return Err(TransportError::TorUnreachable(format!(
            "SOCKS5h proxy rejected mandatory username/password auth (selected method 0x{:02x})",
            method_reply[1]
        )));
    }

    // RFC 1929 username/password subnegotiation.
    let mut auth_req = Vec::with_capacity(3 + usize::from(ulen) + usize::from(plen));
    auth_req.push(0x01);
    auth_req.push(ulen);
    auth_req.extend_from_slice(username_bytes);
    auth_req.push(plen);
    auth_req.extend_from_slice(password_bytes);
    stream
        .write_all(&auth_req)
        .await
        .map_err(|e| socks_io_err("failed sending RFC 1929 SOCKS5h credentials", e))?;

    let mut auth_reply = [0u8; 2];
    stream
        .read_exact(&mut auth_reply)
        .await
        .map_err(|e| socks_io_err("failed reading RFC 1929 SOCKS5h auth reply", e))?;
    if auth_reply[0] != 0x01 {
        return Err(TransportError::TorUnreachable(format!(
            "invalid RFC 1929 auth reply version 0x{:02x}",
            auth_reply[0]
        )));
    }
    if auth_reply[1] != 0x00 {
        return Err(TransportError::TorUnreachable(format!(
            "SOCKS5h proxy rejected vault credentials (status 0x{:02x})",
            auth_reply[1]
        )));
    }

    // RFC 1928 CONNECT request: never resolve domains locally; forward as ATYP=0x03.
    let mut connect_req = Vec::with_capacity(32);
    connect_req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match host {
        Host::Domain(domain) => {
            let domain_bytes = domain.as_bytes();
            if domain_bytes.is_empty() {
                return Err(TransportError::TorUnreachable(
                    "SOCKS5h target domain must not be empty".into(),
                ));
            }
            let dlen = u8::try_from(domain_bytes.len()).map_err(|_| {
                TransportError::TorUnreachable("SOCKS5h target domain exceeds 255 bytes".into())
            })?;
            connect_req.push(0x03);
            connect_req.push(dlen);
            connect_req.extend_from_slice(domain_bytes);
        }
        Host::Ipv4(ip) => {
            connect_req.push(0x01);
            connect_req.extend_from_slice(&ip.octets());
        }
        Host::Ipv6(ip) => {
            connect_req.push(0x04);
            connect_req.extend_from_slice(&ip.octets());
        }
    }
    connect_req.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&connect_req)
        .await
        .map_err(|e| socks_io_err("failed sending SOCKS5h CONNECT request", e))?;
    stream
        .flush()
        .await
        .map_err(|e| socks_io_err("failed flushing SOCKS5h CONNECT request", e))?;

    // RFC 1928 CONNECT reply: [VER, REP, RSV, ATYP, BND.ADDR..., BND.PORT(2)].
    let mut rep_hdr = [0u8; 4];
    stream
        .read_exact(&mut rep_hdr)
        .await
        .map_err(|e| socks_io_err("failed reading SOCKS5h CONNECT reply", e))?;
    if rep_hdr[0] != 0x05 || rep_hdr[2] != 0x00 {
        return Err(TransportError::TorUnreachable(format!(
            "invalid SOCKS5h CONNECT reply header (ver=0x{:02x}, rsv=0x{:02x})",
            rep_hdr[0], rep_hdr[2]
        )));
    }
    if rep_hdr[1] != 0x00 {
        return Err(TransportError::Relay(format!(
            "SOCKS5h target connect failed: {} (rep 0x{:02x})",
            socks_reply_reason(rep_hdr[1]),
            rep_hdr[1]
        )));
    }

    match rep_hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| socks_io_err("failed reading SOCKS5h IPv4 BND.ADDR", e))?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| socks_io_err("failed reading SOCKS5h domain BND.ADDR len", e))?;
            let mut rest = vec![0u8; usize::from(len_buf[0]) + 2];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| socks_io_err("failed reading SOCKS5h domain BND.ADDR", e))?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| socks_io_err("failed reading SOCKS5h IPv6 BND.ADDR", e))?;
        }
        other => {
            return Err(TransportError::TorUnreachable(format!(
                "invalid SOCKS5h reply ATYP 0x{other:02x}"
            )));
        }
    }

    Ok(stream)
}

fn socks_io_err(context: &str, err: std::io::Error) -> TransportError {
    TransportError::TorUnreachable(format!("{context}: {err}"))
}

fn socks_reply_reason(rep: u8) -> &'static str {
    match rep {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown SOCKS5 error",
    }
}

fn default_proxy_url() -> Url {
    Url::parse(DEFAULT_TOR_PROXY_URL).unwrap_or_else(|_| {
        // Fallback unreachable outside malformed compile-time constant.
        Url::from_directory_path("/").unwrap_or_else(|()| {
            // Reachable only if both static URL and root path parse fail.
            unreachable!("valid static DEFAULT_TOR_PROXY_URL")
        })
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn route_policy_validation_rejects_non_socks5h_and_empty_tag() {
        let bad_scheme = Url::parse("socks5://127.0.0.1:9050").unwrap();
        assert!(RoutePolicy::required_with_proxy(bad_scheme, "vault-1").is_err());

        let good_proxy = Url::parse(DEFAULT_TOR_PROXY_URL).unwrap();
        assert!(RoutePolicy::required_with_proxy(good_proxy.clone(), "").is_err());
        let too_long = "x".repeat(256);
        assert!(RoutePolicy::required_with_proxy(good_proxy, too_long).is_err());
    }

    #[test]
    fn onion_detection_handles_case_and_trailing_dot() {
        assert!(is_onion_url(&Url::parse("ws://abc.onion:7448").unwrap()));
        assert!(is_onion_url(&Url::parse("ws://ABC.ONION.").unwrap()));
        assert!(!is_onion_url(&Url::parse("wss://nos.lol").unwrap()));
        assert!(!is_onion_url(&Url::parse("ws://127.0.0.1:7448").unwrap()));
    }
}
